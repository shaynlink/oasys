use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicyPeer, NetworkPolicyPort};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Pod vu par le moteur de politiques.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodView {
    pub namespace: String,
    pub name: String,
    pub ip: Ipv4Addr,
    pub labels: BTreeMap<String, String>,
    /// Ports nommés des conteneurs : nom → (protocole, port).
    pub named_ports: BTreeMap<String, (String, u16)>,
}

/// Namespace et ses labels (pour `namespaceSelector`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceView {
    pub name: String,
    pub labels: BTreeMap<String, String>,
}

/// Correspondance d'un `LabelSelector` (matchLabels + matchExpressions).
pub fn selector_matches(selector: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    let labels_ok = selector
        .match_labels
        .iter()
        .flatten()
        .all(|(k, v)| labels.get(k) == Some(v));
    let expressions_ok = selector.match_expressions.iter().flatten().all(|expr| {
        let value = labels.get(&expr.key);
        let values = expr.values.clone().unwrap_or_default();
        match expr.operator.as_str() {
            "In" => value.is_some_and(|v| values.contains(v)),
            "NotIn" => value.is_none_or(|v| !values.contains(v)),
            "Exists" => value.is_some(),
            "DoesNotExist" => value.is_none(),
            _ => false,
        }
    });
    labels_ok && expressions_ok
}

fn selects_ingress(policy: &NetworkPolicy, pod: &PodView) -> bool {
    let Some(spec) = &policy.spec else {
        return false;
    };
    if policy.metadata.namespace.as_deref() != Some(pod.namespace.as_str()) {
        return false;
    }
    let ingress_type = match &spec.policy_types {
        Some(types) => types.iter().any(|t| t == "Ingress"),
        None => true,
    };
    ingress_type
        && spec
            .pod_selector
            .as_ref()
            .is_none_or(|s| selector_matches(s, &pod.labels))
}

/// Sources autorisées par un pair : adresses de pods, ou un bloc CIDR avec exceptions.
enum Source {
    Pods(Vec<Ipv4Addr>),
    Block { cidr: String, except: Vec<String> },
}

fn peer_sources(
    peer: &NetworkPolicyPeer,
    policy_namespace: &str,
    pods: &[PodView],
    namespaces: &[NamespaceView],
) -> Source {
    if let Some(block) = &peer.ip_block {
        return Source::Block {
            cidr: block.cidr.clone(),
            except: block.except.clone().unwrap_or_default(),
        };
    }
    let namespace_ok = |ns: &str| match &peer.namespace_selector {
        Some(selector) => namespaces
            .iter()
            .find(|n| n.name == ns)
            .is_some_and(|n| selector_matches(selector, &n.labels)),
        None => ns == policy_namespace,
    };
    let ips = pods
        .iter()
        .filter(|p| namespace_ok(&p.namespace))
        .filter(|p| {
            peer.pod_selector
                .as_ref()
                .is_none_or(|s| selector_matches(s, &p.labels))
        })
        .map(|p| p.ip)
        .collect();
    Source::Pods(ips)
}

/// Source d'une règle d'entrée, indépendante du pare-feu cible (nftables ou pf).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressSource {
    Any,
    Pods(Vec<Ipv4Addr>),
    Block { cidr: String, except: Vec<String> },
}

/// Ports d'une règle d'entrée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressPort {
    Any,
    /// Tout le protocole (`tcp`, `udp`, `sctp`, en minuscules).
    Protocol(String),
    Ports {
        protocol: String,
        from: u16,
        to: Option<u16>,
    },
}

/// Règle d'entrée autorisée par une NetworkPolicy (`policy` = `namespace/nom`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRule {
    pub policy: String,
    pub source: IngressSource,
    pub port: IngressPort,
}

fn ingress_ports(ports: &[NetworkPolicyPort], pod: &PodView) -> Vec<IngressPort> {
    if ports.is_empty() {
        return vec![IngressPort::Any];
    }
    ports
        .iter()
        .filter_map(|p| {
            let protocol = p
                .protocol
                .clone()
                .unwrap_or_else(|| "TCP".into())
                .to_lowercase();
            match &p.port {
                None => Some(IngressPort::Protocol(protocol)),
                Some(IntOrString::Int(port)) => Some(IngressPort::Ports {
                    protocol,
                    from: u16::try_from(*port).ok()?,
                    to: p.end_port.and_then(|end| u16::try_from(end).ok()),
                }),
                Some(IntOrString::String(name)) => {
                    pod.named_ports
                        .get(name)
                        .map(|(proto, port)| IngressPort::Ports {
                            protocol: proto.to_lowercase(),
                            from: *port,
                            to: None,
                        })
                }
            }
        })
        .collect()
}

/// Règles d'entrée du pod. `None` : aucune politique ne le sélectionne (tout est accepté).
/// `Some(rules)` : le pod est isolé ; seules ces règles acceptent du trafic.
pub fn ingress_rules(
    pod: &PodView,
    policies: &[NetworkPolicy],
    pods: &[PodView],
    namespaces: &[NamespaceView],
) -> Option<Vec<IngressRule>> {
    let selecting: Vec<&NetworkPolicy> = policies
        .iter()
        .filter(|p| selects_ingress(p, pod))
        .collect();
    if selecting.is_empty() {
        return None;
    }
    let mut rules = Vec::new();
    for policy in selecting {
        let name = policy.metadata.name.clone().unwrap_or_default();
        let namespace = policy.metadata.namespace.clone().unwrap_or_default();
        for rule in policy.spec.iter().flat_map(|s| s.ingress.iter().flatten()) {
            let ports = ingress_ports(rule.ports.as_deref().unwrap_or_default(), pod);
            let sources: Vec<IngressSource> = match rule.from.as_deref() {
                None | Some([]) => vec![IngressSource::Any],
                Some(peers) => peers
                    .iter()
                    .filter_map(
                        |peer| match peer_sources(peer, &namespace, pods, namespaces) {
                            Source::Pods(ips) if ips.is_empty() => None,
                            Source::Pods(ips) => Some(IngressSource::Pods(ips)),
                            Source::Block { cidr, except } => {
                                Some(IngressSource::Block { cidr, except })
                            }
                        },
                    )
                    .collect(),
            };
            for source in &sources {
                for port in &ports {
                    rules.push(IngressRule {
                        policy: format!("{namespace}/{name}"),
                        source: source.clone(),
                        port: port.clone(),
                    });
                }
            }
        }
    }
    Some(rules)
}

fn nft_source(source: &IngressSource) -> String {
    match source {
        IngressSource::Any => String::new(),
        IngressSource::Pods(ips) => {
            let set = ips
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("ip saddr {{ {set} }}")
        }
        IngressSource::Block { cidr, except } if except.is_empty() => format!("ip saddr {cidr}"),
        IngressSource::Block { cidr, except } => {
            format!("ip saddr {cidr} ip saddr != {{ {} }}", except.join(", "))
        }
    }
}

fn nft_port(port: &IngressPort) -> String {
    match port {
        IngressPort::Any => String::new(),
        IngressPort::Protocol(protocol) => format!("meta l4proto {protocol}"),
        IngressPort::Ports {
            protocol,
            from,
            to: Some(to),
        } => format!("{protocol} dport {from}-{to}"),
        IngressPort::Ports {
            protocol,
            from,
            to: None,
        } => format!("{protocol} dport {from}"),
    }
}

/// Règles d'entrée nftables du pod (chaîne `policy` de la table `inet oasys-filter`).
/// `None` : aucune politique ne sélectionne le pod, tout est accepté.
/// `Some(rules)` : le pod est isolé ; seules les règles listées acceptent du trafic.
pub fn render_policy_rules(
    pod: &PodView,
    policies: &[NetworkPolicy],
    pods: &[PodView],
    namespaces: &[NamespaceView],
) -> Option<String> {
    let rules = ingress_rules(pod, policies, pods, namespaces)?;
    let mut out = String::new();
    for rule in rules {
        let matcher = [nft_source(&rule.source), nft_port(&rule.port)]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let sep = if matcher.is_empty() { "" } else { " " };
        let _ = writeln!(out, "    {matcher}{sep}accept comment \"{}\"", rule.policy);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(ns: &str, name: &str, ip: [u8; 4], labels: &[(&str, &str)]) -> PodView {
        PodView {
            namespace: ns.into(),
            name: name.into(),
            ip: Ipv4Addr::from(ip),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            named_ports: BTreeMap::from([("http".into(), ("TCP".into(), 8080))]),
        }
    }

    fn policy(json: serde_json::Value) -> NetworkPolicy {
        serde_json::from_value(json).expect("policy")
    }

    fn fixtures() -> (Vec<PodView>, Vec<NamespaceView>) {
        (
            vec![
                pod("app", "api", [10, 244, 0, 10], &[("app", "api")]),
                pod("app", "web", [10, 244, 0, 11], &[("app", "web")]),
                pod("ops", "probe", [10, 244, 0, 12], &[("app", "probe")]),
            ],
            vec![
                NamespaceView {
                    name: "app".into(),
                    labels: BTreeMap::from([("team".into(), "app".into())]),
                },
                NamespaceView {
                    name: "ops".into(),
                    labels: BTreeMap::from([("team".into(), "ops".into())]),
                },
            ],
        )
    }

    #[test]
    fn unselected_pods_are_not_isolated() {
        let (pods, namespaces) = fixtures();
        assert_eq!(render_policy_rules(&pods[0], &[], &pods, &namespaces), None);
    }

    #[test]
    fn deny_all_isolates_with_no_rules() {
        let (pods, namespaces) = fixtures();
        let deny = policy(serde_json::json!({
            "metadata": {"name": "deny", "namespace": "app"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}
        }));
        assert_eq!(
            render_policy_rules(&pods[0], &[deny], &pods, &namespaces),
            Some(String::new())
        );
    }

    #[test]
    fn pod_and_namespace_selectors_with_named_ports() {
        let (pods, namespaces) = fixtures();
        let allow = policy(serde_json::json!({
            "metadata": {"name": "allow-web", "namespace": "app"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "ingress": [
                    {"from": [{"podSelector": {"matchLabels": {"app": "web"}}}], "ports": [{"port": "http"}]},
                    {"from": [{"namespaceSelector": {"matchExpressions": [{"key": "team", "operator": "In", "values": ["ops"]}]}}],
                     "ports": [{"port": 9090, "protocol": "TCP"}]},
                    {"from": [{"ipBlock": {"cidr": "192.168.0.0/16", "except": ["192.168.1.0/24"]}}]}
                ]
            }
        }));
        let rules = render_policy_rules(&pods[0], std::slice::from_ref(&allow), &pods, &namespaces)
            .expect("isolated");
        assert_eq!(
            rules,
            "    ip saddr { 10.244.0.11 } tcp dport 8080 accept comment \"app/allow-web\"\n\
             \x20   ip saddr { 10.244.0.12 } tcp dport 9090 accept comment \"app/allow-web\"\n\
             \x20   ip saddr 192.168.0.0/16 ip saddr != { 192.168.1.0/24 } accept comment \"app/allow-web\"\n"
        );
        assert_eq!(
            render_policy_rules(&pods[1], &[allow], &pods, &namespaces),
            None
        );
    }

    #[test]
    fn egress_only_policies_do_not_isolate_ingress() {
        let (pods, namespaces) = fixtures();
        let egress = policy(serde_json::json!({
            "metadata": {"name": "egress", "namespace": "app"},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"]}
        }));
        assert_eq!(
            render_policy_rules(&pods[0], &[egress], &pods, &namespaces),
            None
        );
    }

    #[test]
    fn match_expressions_operators() {
        let labels = BTreeMap::from([("tier".to_string(), "db".to_string())]);
        let sel = |op: &str, values: &[&str]| -> LabelSelector {
            serde_json::from_value(serde_json::json!({"matchExpressions": [{"key": "tier", "operator": op, "values": values}]}))
                .expect("selector")
        };
        assert!(selector_matches(&sel("In", &["db"]), &labels));
        assert!(!selector_matches(&sel("NotIn", &["db"]), &labels));
        assert!(selector_matches(&sel("Exists", &[]), &labels));
        assert!(!selector_matches(&sel("DoesNotExist", &[]), &labels));
    }
}
