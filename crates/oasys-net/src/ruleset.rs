use crate::policy::{NamespaceView, PodView, render_policy_rules};
use crate::services::{ServiceView, render_service_rules};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Marque des paquets vers un Service sans endpoint (rejetés en sortie).
pub const NO_ENDPOINT_MARK: &str = "0x4f41";

/// Marque des connexions qu'oasys-vmd destine à une application n'écoutant que la boucle locale de sa
/// VM (`PortForward.swift`).
const LOOPBACK_DSCP: u8 = 0x2f;

/// Table qui mène ces connexions à 127.0.0.1, pour `gateway` (le Mac) seulement. La boucle locale
/// devient routable (`route_localnet`) : la seconde chaîne la refuse à tout le reste.
pub fn render_loopback_table(gateway: Ipv4Addr) -> String {
    format!(
        "table ip oasys-loopback {{\n  chain prerouting {{\n    type nat hook prerouting priority -100; policy accept;\n    ip saddr {gateway} ip dscp {LOOPBACK_DSCP:#x} meta l4proto tcp dnat to 127.0.0.1\n  }}\n  chain input {{\n    type filter hook input priority -10; policy accept;\n    iifname != \"lo\" ip daddr 127.0.0.0/8 ct status and dnat == 0 drop\n  }}\n}}\n"
    )
}

/// Ruleset nftables complet d'une pod-vm, appliqué atomiquement par `nft -f` :
/// - `ip oasys-nat` : DNAT des ClusterIP (équivalent kube-proxy) ;
/// - `inet oasys-filter` : rejet des Services vides et NetworkPolicy en entrée.
///   Le trafic des hôtes du nœud reste autorisé, comme dans Kubernetes : passerelle (Mac :
///   port-forward, streaming) et node-vm (kubelet : probes) ;
/// - `ip oasys-loopback` : port-forward vers la boucle locale. `gateway` est le Mac.
pub fn render_pod_ruleset(
    pod: &PodView,
    gateway: Ipv4Addr,
    node_hosts: &[Ipv4Addr],
    services: &[ServiceView],
    policies: &[NetworkPolicy],
    pods: &[PodView],
    namespaces: &[NamespaceView],
) -> String {
    let mut out = String::from(
        "flush ruleset\n\ntable ip oasys-nat {\n  chain output {\n    type nat hook output priority -100; policy accept;\n",
    );
    out.push_str(&render_service_rules(services));
    out.push_str("  }\n}\n\ntable inet oasys-filter {\n  chain output {\n    type filter hook output priority 0; policy accept;\n");
    let _ = writeln!(out, "    meta mark {NO_ENDPOINT_MARK} reject");
    out.push_str("  }\n  chain input {\n    type filter hook input priority 0; policy accept;\n");
    if let Some(rules) = render_policy_rules(pod, policies, pods, namespaces) {
        out.push_str("    ct state established,related accept\n    iifname \"lo\" accept\n");
        for host in node_hosts {
            let _ = writeln!(out, "    ip saddr {host} accept");
        }
        out.push_str(&rules);
        out.push_str("    drop\n");
    }
    out.push_str("  }\n}\n\n");
    out.push_str(&render_loopback_table(gateway));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 244, 0, 1);

    #[test]
    fn unisolated_pod_gets_nat_and_open_input() {
        let pod = PodView {
            namespace: "default".into(),
            name: "a".into(),
            ip: Ipv4Addr::new(10, 244, 0, 9),
            labels: BTreeMap::new(),
            named_ports: BTreeMap::new(),
        };
        let ruleset = render_pod_ruleset(&pod, GATEWAY, &[GATEWAY], &[], &[], &[], &[]);
        assert!(ruleset.starts_with("flush ruleset\n"));
        assert!(ruleset.contains("type nat hook output priority -100;"));
        assert!(ruleset.contains("meta mark 0x4f41 reject"));
        assert!(!ruleset.contains("    drop\n"));
    }

    #[test]
    fn isolated_pod_keeps_host_traffic_and_drops_the_rest() {
        let pod = PodView {
            namespace: "default".into(),
            name: "a".into(),
            ip: Ipv4Addr::new(10, 244, 0, 9),
            labels: BTreeMap::new(),
            named_ports: BTreeMap::new(),
        };
        let deny: NetworkPolicy = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "deny", "namespace": "default"},
            "spec": {"podSelector": {}}
        }))
        .expect("policy");
        let hosts = [
            Ipv4Addr::new(10, 244, 0, 1),
            Ipv4Addr::new(10, 244, 255, 253),
        ];
        let ruleset = render_pod_ruleset(&pod, GATEWAY, &hosts, &[], &[deny], &[], &[]);
        assert!(ruleset.contains("    ip saddr 10.244.0.1 accept\n"));
        assert!(ruleset.contains("    ip saddr 10.244.255.253 accept\n"));
        assert!(ruleset.contains("    drop\n  }\n}\n"));
    }

    #[test]
    fn only_the_mac_reaches_the_loopback_interface() {
        let table = render_loopback_table(GATEWAY);
        assert!(
            table.contains("ip saddr 10.244.0.1 ip dscp 0x2f meta l4proto tcp dnat to 127.0.0.1")
        );
        assert!(table.contains("ip daddr 127.0.0.0/8 ct status and dnat == 0 drop"));
    }
}
