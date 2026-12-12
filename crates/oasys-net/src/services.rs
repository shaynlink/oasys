use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Port d'un Service ClusterIP et ses endpoints prêts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePortView {
    pub name: String,
    pub protocol: String,
    pub port: u16,
    pub endpoints: Vec<(Ipv4Addr, u16)>,
}

/// Service ClusterIP vu par le proxy (équivalent kube-proxy, une table par pod-vm).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceView {
    pub namespace: String,
    pub name: String,
    pub cluster_ip: Ipv4Addr,
    pub ports: Vec<ServicePortView>,
}

/// Construit les vues à partir des Services et EndpointSlices (endpoints prêts uniquement).
pub fn service_views(services: &[Service], slices: &[EndpointSlice]) -> Vec<ServiceView> {
    let mut views = Vec::new();
    for service in services {
        let Some(spec) = &service.spec else { continue };
        let Some(cluster_ip) = spec
            .cluster_ip
            .as_deref()
            .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let namespace = service.metadata.namespace.clone().unwrap_or_default();
        let name = service.metadata.name.clone().unwrap_or_default();
        let own_slices: Vec<&EndpointSlice> = slices
            .iter()
            .filter(|s| {
                s.metadata.namespace.as_deref() == Some(namespace.as_str())
                    && s.metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get("kubernetes.io/service-name"))
                        .is_some_and(|svc| svc == &name)
                    && s.address_type == "IPv4"
            })
            .collect();
        let ports = spec
            .ports
            .iter()
            .flatten()
            .filter_map(|port| {
                let port_name = port.name.clone().unwrap_or_default();
                let protocol = port.protocol.clone().unwrap_or_else(|| "TCP".into());
                let mut endpoints: Vec<(Ipv4Addr, u16)> = own_slices
                    .iter()
                    .flat_map(|slice| {
                        let target = slice
                            .ports
                            .iter()
                            .flatten()
                            .find(|p| p.name.clone().unwrap_or_default() == port_name)
                            .and_then(|p| p.port)
                            .and_then(|p| u16::try_from(p).ok());
                        slice
                            .endpoints
                            .iter()
                            .filter(|e| e.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true))
                            .flat_map(|e| e.addresses.iter())
                            .filter_map(move |addr| Some((addr.parse().ok()?, target?)))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                endpoints.sort();
                endpoints.dedup();
                Some(ServicePortView {
                    name: port_name,
                    protocol,
                    port: u16::try_from(port.port).ok()?,
                    endpoints,
                })
            })
            .collect();
        views.push(ServiceView {
            namespace,
            name,
            cluster_ip,
            ports,
        });
    }
    views.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    views
}

/// Règles DNAT ClusterIP → endpoints (répartition aléatoire `numgen`), chaîne `services`
/// de la table `ip oasys-nat`. Un service sans endpoint prêt est rejeté (ICMP/TCP reset).
pub fn render_service_rules(services: &[ServiceView]) -> String {
    let mut out = String::new();
    let mut rejects = BTreeMap::new();
    for service in services {
        for port in &service.ports {
            let proto = match port.protocol.as_str() {
                "UDP" => "udp",
                "SCTP" => "sctp",
                _ => "tcp",
            };
            let matcher = format!(
                "ip daddr {} {proto} dport {}",
                service.cluster_ip, port.port
            );
            let comment = format!("{}/{}:{}", service.namespace, service.name, port.name);
            match port.endpoints.as_slice() {
                [] => {
                    rejects.insert(matcher, comment);
                }
                [(ip, target)] => {
                    let _ = writeln!(
                        out,
                        "    {matcher} dnat ip to {ip}:{target} comment \"{comment}\""
                    );
                }
                many => {
                    let map = many
                        .iter()
                        .enumerate()
                        .map(|(i, (ip, target))| format!("{i} : {ip} . {target}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = writeln!(
                        out,
                        "    {matcher} dnat ip addr . port to numgen random mod {} map {{ {map} }} comment \"{comment}\"",
                        many.len()
                    );
                }
            }
        }
    }
    for (matcher, comment) in rejects {
        let _ = writeln!(
            out,
            "    {matcher} mark set 0x4f41 comment \"{comment} sans endpoint\""
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(name: &str, ip: &str, ports: &[(&str, i32)]) -> Service {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"clusterIP": ip, "ports": ports.iter().map(|(n, p)| serde_json::json!({"name": n, "port": p, "protocol": "TCP"})).collect::<Vec<_>>()}
        }))
        .expect("service")
    }

    fn slice(service: &str, port: (&str, i32), endpoints: &[(&str, bool)]) -> EndpointSlice {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": format!("{service}-x"), "namespace": "default", "labels": {"kubernetes.io/service-name": service}},
            "addressType": "IPv4",
            "ports": [{"name": port.0, "port": port.1, "protocol": "TCP"}],
            "endpoints": endpoints.iter().map(|(ip, ready)| serde_json::json!({"addresses": [ip], "conditions": {"ready": ready}})).collect::<Vec<_>>()
        }))
        .expect("slice")
    }

    #[test]
    fn views_keep_only_ready_endpoints() {
        let views = service_views(
            &[svc("web", "10.96.0.20", &[("http", 80)])],
            &[slice(
                "web",
                ("http", 8080),
                &[("10.244.0.5", true), ("10.244.0.6", false)],
            )],
        );
        assert_eq!(
            views[0].ports[0].endpoints,
            [(Ipv4Addr::new(10, 244, 0, 5), 8080)]
        );
    }

    #[test]
    fn ruleset_snapshot() {
        let views = service_views(
            &[
                svc("dns", "10.96.0.10", &[("dns-tcp", 53)]),
                svc("web", "10.96.0.20", &[("http", 80)]),
                svc("empty", "10.96.0.30", &[("http", 80)]),
                svc("headless", "None", &[("http", 80)]),
            ],
            &[
                slice("dns", ("dns-tcp", 53), &[("10.244.0.2", true)]),
                slice(
                    "web",
                    ("http", 8080),
                    &[("10.244.0.5", true), ("10.244.0.6", true)],
                ),
            ],
        );
        assert_eq!(views.len(), 3, "le service headless est ignoré");
        assert_eq!(
            render_service_rules(&views),
            "    ip daddr 10.96.0.10 tcp dport 53 dnat ip to 10.244.0.2:53 comment \"default/dns:dns-tcp\"\n\
             \x20   ip daddr 10.96.0.20 tcp dport 80 dnat ip addr . port to numgen random mod 2 map { 0 : 10.244.0.5 . 8080, 1 : 10.244.0.6 . 8080 } comment \"default/web:http\"\n\
             \x20   ip daddr 10.96.0.30 tcp dport 80 mark set 0x4f41 comment \"default/empty:http sans endpoint\"\n"
        );
    }
}
