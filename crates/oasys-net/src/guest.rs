//! Réseau des pods non Linux (ADR-010, ADR-012) :
//! - macOS : ruleset pf de l'ancre `com.apple/oasys`, chargé par l'agent invité ;
//! - Windows : redirections TCP `netsh interface portproxy` et DNS vers les endpoints du DNS
//!   du cluster (le client DNS Windows ne passe pas par un proxy TCP).

use crate::policy::{
    IngressPort, IngressRule, IngressSource, NamespaceView, PodView, ingress_rules,
};
use crate::services::ServiceView;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Pare-feu d'un pod selon son invité.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GuestNetwork {
    /// Pod-VM Linux : ruleset nftables.
    #[default]
    Linux,
    /// VM macOS : ruleset pf.
    MacOs,
    /// VM Windows : portproxy + DNS.
    Windows,
    /// Runtime Darwin : réseau de l'hôte, rien à programmer.
    Host,
}

/// Règles à appliquer dans un pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodRules {
    Nftables(String),
    Pf(String),
    Windows {
        proxies: Vec<PortProxyView>,
        dns_servers: Vec<Ipv4Addr>,
    },
}

/// Redirection TCP ClusterIP:port → endpoint (un seul endpoint : portproxy n'équilibre pas).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortProxyView {
    pub listen: Ipv4Addr,
    pub listen_port: u16,
    pub connect: Ipv4Addr,
    pub connect_port: u16,
}

fn pf_proto(protocol: &str) -> &'static str {
    match protocol.to_ascii_uppercase().as_str() {
        "UDP" => "udp",
        "SCTP" => "sctp",
        _ => "tcp",
    }
}

fn pf_rule(index: usize, rule: &IngressRule, tables: &mut String) -> String {
    let from = match &rule.source {
        IngressSource::Any => "any".to_string(),
        IngressSource::Pods(ips) => {
            let _ = writeln!(
                tables,
                "table <oasys_src_{index}> const {{ {} }}",
                ips.iter()
                    .map(Ipv4Addr::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            format!("<oasys_src_{index}>")
        }
        IngressSource::Block { cidr, except } => {
            // Les tables pf gèrent la négation (correspondance la plus précise).
            let negated: Vec<String> = except.iter().map(|e| format!("!{e}")).collect();
            let _ = writeln!(
                tables,
                "table <oasys_src_{index}> const {{ {cidr} {} }}",
                negated.join(" ")
            );
            format!("<oasys_src_{index}>")
        }
    };
    let (proto, port) = match &rule.port {
        IngressPort::Any => (String::new(), String::new()),
        IngressPort::Protocol(protocol) => {
            (format!(" proto {}", pf_proto(protocol)), String::new())
        }
        IngressPort::Ports {
            protocol,
            from,
            to: Some(to),
        } => (
            format!(" proto {}", pf_proto(protocol)),
            format!(" port {from}:{to}"),
        ),
        IngressPort::Ports {
            protocol,
            from,
            to: None,
        } => (
            format!(" proto {}", pf_proto(protocol)),
            format!(" port {from}"),
        ),
    };
    format!(
        "pass in quick inet{proto} from {from} to any{port} keep state # {}\n",
        rule.policy
    )
}

/// Ruleset pf d'une VM macOS. pf ne traduit pas le trafic local sortant : les ClusterIP sont
/// routées vers `lo0` (`route-to`) où `rdr` les redirige vers les endpoints (round-robin).
pub fn render_pf_ruleset(
    pod: &PodView,
    node_hosts: &[Ipv4Addr],
    services: &[ServiceView],
    policies: &[NetworkPolicy],
    pods: &[PodView],
    namespaces: &[NamespaceView],
) -> String {
    let mut tables = String::new();
    let mut translation = String::new();
    let mut filter = String::from("pass in quick on lo0 all\n");
    for service in services {
        for port in &service.ports {
            let proto = pf_proto(&port.protocol);
            let target = format!(
                "inet proto {proto} from any to {} port {}",
                service.cluster_ip, port.port
            );
            let comment = format!("{}/{}:{}", service.namespace, service.name, port.name);
            let Some(&(_, target_port)) = port.endpoints.first() else {
                let _ = writeln!(
                    filter,
                    "block return out quick {target} # {comment} sans endpoint"
                );
                continue;
            };
            // Un pool rdr n'a qu'un port cible : endpoints de ce port (cas général).
            let pool: Vec<String> = port
                .endpoints
                .iter()
                .filter(|(_, p)| *p == target_port)
                .map(|(ip, _)| ip.to_string())
                .collect();
            let pool = if pool.len() == 1 {
                pool[0].clone()
            } else {
                format!("{{ {} }} round-robin", pool.join(", "))
            };
            let _ = writeln!(
                translation,
                "rdr pass on lo0 {target} -> {pool} port {target_port} # {comment}"
            );
            let _ = writeln!(
                filter,
                "pass out quick route-to (lo0 127.0.0.1) {target} keep state # {comment}"
            );
        }
    }
    for host in node_hosts {
        let _ = writeln!(filter, "pass in quick inet from {host} to any keep state");
    }
    match ingress_rules(pod, policies, pods, namespaces) {
        None => filter.push_str("pass in all keep state\n"),
        Some(rules) => {
            for (index, rule) in rules.iter().enumerate() {
                filter.push_str(&pf_rule(index, rule, &mut tables));
            }
            filter.push_str("block in all\n");
        }
    }
    filter.push_str("pass out all keep state\n");
    format!("{tables}{translation}{filter}")
}

/// Redirections TCP et serveurs DNS d'une VM Windows. Les DNS sont les endpoints des Services
/// dont la ClusterIP figure dans `cluster_dns` (port 53).
pub fn windows_rules(services: &[ServiceView], cluster_dns: &[Ipv4Addr]) -> PodRules {
    let mut proxies = BTreeSet::new();
    let mut dns = Vec::new();
    for service in services {
        for port in &service.ports {
            if cluster_dns.contains(&service.cluster_ip) && port.port == 53 {
                for (ip, _) in &port.endpoints {
                    if !dns.contains(ip) {
                        dns.push(*ip);
                    }
                }
            }
            if !port.protocol.eq_ignore_ascii_case("TCP") {
                continue;
            }
            if let Some(&(connect, connect_port)) = port.endpoints.first() {
                proxies.insert(PortProxyView {
                    listen: service.cluster_ip,
                    listen_port: port.port,
                    connect,
                    connect_port,
                });
            }
        }
    }
    PodRules::Windows {
        proxies: proxies.into_iter().collect(),
        dns_servers: dns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::ServicePortView;
    use std::collections::BTreeMap;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().expect("ip")
    }

    fn services() -> Vec<ServiceView> {
        let port =
            |name: &str, protocol: &str, port: u16, endpoints: &[(&str, u16)]| ServicePortView {
                name: name.into(),
                protocol: protocol.into(),
                port,
                endpoints: endpoints.iter().map(|(a, p)| (ip(a), *p)).collect(),
            };
        vec![
            ServiceView {
                namespace: "kube-system".into(),
                name: "kube-dns".into(),
                cluster_ip: ip("10.96.0.10"),
                ports: vec![
                    port("dns", "UDP", 53, &[("10.244.0.2", 53)]),
                    port("dns-tcp", "TCP", 53, &[("10.244.0.2", 53)]),
                ],
            },
            ServiceView {
                namespace: "default".into(),
                name: "web".into(),
                cluster_ip: ip("10.96.0.20"),
                ports: vec![port(
                    "http",
                    "TCP",
                    80,
                    &[("10.244.0.5", 8080), ("10.244.0.6", 8080)],
                )],
            },
            ServiceView {
                namespace: "default".into(),
                name: "empty".into(),
                cluster_ip: ip("10.96.0.30"),
                ports: vec![port("http", "TCP", 80, &[])],
            },
        ]
    }

    fn pod() -> PodView {
        PodView {
            namespace: "ci".into(),
            name: "runner-0".into(),
            ip: ip("10.244.0.9"),
            labels: BTreeMap::from([("app".to_string(), "runner".to_string())]),
            named_ports: BTreeMap::new(),
        }
    }

    #[test]
    fn pf_redirects_services_through_loopback() {
        let ruleset = render_pf_ruleset(&pod(), &[ip("10.244.0.1")], &services(), &[], &[], &[]);
        assert!(ruleset.contains(
            "rdr pass on lo0 inet proto udp from any to 10.96.0.10 port 53 -> 10.244.0.2 port 53 # kube-system/kube-dns:dns\n"
        ));
        assert!(ruleset.contains(
            "rdr pass on lo0 inet proto tcp from any to 10.96.0.20 port 80 -> { 10.244.0.5, 10.244.0.6 } round-robin port 8080"
        ));
        assert!(ruleset.contains("pass out quick route-to (lo0 127.0.0.1) inet proto tcp from any to 10.96.0.20 port 80 keep state"));
        assert!(ruleset.contains("block return out quick inet proto tcp from any to 10.96.0.30 port 80 # default/empty:http sans endpoint"));
        assert!(ruleset.contains("pass in all keep state\n"));
        let rdr = ruleset.find("rdr ").expect("rdr");
        let pass = ruleset.find("pass ").expect("pass");
        assert!(rdr < pass, "pf exige la traduction avant le filtrage");
    }

    #[test]
    fn pf_isolates_selected_pods() {
        let policy: NetworkPolicy = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "allow-web", "namespace": "ci"},
            "spec": {"podSelector": {"matchLabels": {"app": "runner"}},
                     "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"]}}],
                                  "ports": [{"protocol": "TCP", "port": 22}]}]}
        }))
        .expect("policy");
        let ruleset = render_pf_ruleset(&pod(), &[ip("10.244.0.1")], &[], &[policy], &[], &[]);
        assert!(ruleset.starts_with("table <oasys_src_0> const { 10.0.0.0/8 !10.1.0.0/16 }\n"));
        assert!(ruleset.contains("pass in quick inet proto tcp from <oasys_src_0> to any port 22 keep state # ci/allow-web\n"));
        assert!(ruleset.contains("pass in quick inet from 10.244.0.1 to any keep state\n"));
        assert!(ruleset.contains("block in all\n"));
    }

    #[test]
    fn windows_gets_tcp_proxies_and_dns_endpoints() {
        let PodRules::Windows {
            proxies,
            dns_servers,
        } = windows_rules(&services(), &[ip("10.96.0.10")])
        else {
            panic!("règles Windows attendues");
        };
        assert_eq!(dns_servers, [ip("10.244.0.2")]);
        assert_eq!(proxies.len(), 2, "TCP avec endpoint uniquement");
        assert!(proxies.contains(&PortProxyView {
            listen: ip("10.96.0.20"),
            listen_port: 80,
            connect: ip("10.244.0.5"),
            connect_port: 8080
        }));
    }
}
