//! Names and firewall shared by the machines of an environment. Each application has its own address;
//! only those of its environment, and the Mac, may reach it.

use crate::config::EgressPolicy;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// `/etc/hosts` of every machine: applications answer to the names Kubernetes would give them.
pub fn hosts(namespace: &str, addresses: &BTreeMap<String, Ipv4Addr>) -> String {
    let mut out = String::from("127.0.0.1 localhost\n::1 localhost\n");
    for (app, address) in addresses {
        let _ = writeln!(
            out,
            "{address} {app} {app}.{namespace} {app}.{namespace}.svc {app}.{namespace}.svc.cluster.local"
        );
    }
    out
}

/// Complete nftables ruleset of a machine, applied atomically by `nft -f`. `gateway` is the Mac: it
/// forwards ports, checks readiness and answers DNS.
pub fn ruleset(
    addresses: &BTreeMap<String, Ipv4Addr>,
    gateway: Ipv4Addr,
    egress: EgressPolicy,
) -> String {
    let peers = addresses
        .values()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let out = match egress {
        EgressPolicy::AllowAll => String::new(),
        EgressPolicy::DnsOnly | EgressPolicy::Deny => {
            let dns = if egress == EgressPolicy::DnsOnly {
                format!(
                    "    ip daddr {gateway} udp dport 53 accept\n    ip daddr {gateway} tcp dport 53 accept\n"
                )
            } else {
                String::new()
            };
            // Rejected rather than dropped: a forbidden connection fails at once.
            format!(
                "    ct state established,related accept\n    oifname \"lo\" accept\n    ip daddr {{ {peers} }} accept\n{dns}    reject\n"
            )
        }
    };
    format!(
        "flush ruleset\n\ntable inet oasys-native {{\n  chain input {{\n    type filter hook input priority 0; policy drop;\n    ct state established,related accept\n    iifname \"lo\" accept\n    ip saddr {{ {gateway}, {peers} }} accept\n  }}\n  chain output {{\n    type filter hook output priority 0; policy accept;\n{out}  }}\n}}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 245, 0, 1);

    fn addresses() -> BTreeMap<String, Ipv4Addr> {
        BTreeMap::from([
            ("api".to_string(), Ipv4Addr::new(10, 245, 0, 2)),
            ("web".to_string(), Ipv4Addr::new(10, 245, 0, 3)),
        ])
    }

    #[test]
    fn applications_keep_their_kubernetes_names() {
        let hosts = hosts("demo-dev", &addresses());
        assert!(hosts.contains("10.245.0.2 api api.demo-dev api.demo-dev.svc "));
        assert_eq!(hosts.lines().count(), 4);
    }

    #[test]
    fn only_the_environment_and_the_mac_get_in() {
        for egress in [
            EgressPolicy::Deny,
            EgressPolicy::DnsOnly,
            EgressPolicy::AllowAll,
        ] {
            let ruleset = ruleset(&addresses(), GATEWAY, egress);
            assert!(ruleset.contains("policy drop;"));
            assert!(ruleset.contains("ip saddr { 10.245.0.1, 10.245.0.2, 10.245.0.3 } accept"));
        }
    }

    #[test]
    fn egress_opens_only_what_the_policy_says() {
        let rules = |egress| ruleset(&addresses(), GATEWAY, egress);
        assert!(!rules(EgressPolicy::Deny).contains("dport 53"));
        assert!(rules(EgressPolicy::Deny).contains("    reject\n"));
        assert!(rules(EgressPolicy::DnsOnly).contains("ip daddr 10.245.0.1 udp dport 53 accept"));
        assert!(rules(EgressPolicy::DnsOnly).contains("    reject\n"));
        assert!(!rules(EgressPolicy::AllowAll).contains("reject"));
    }
}
