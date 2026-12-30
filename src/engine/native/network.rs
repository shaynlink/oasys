//! Names and firewall of the machines. Each application has its own address; only those of its
//! environment, the Mac, and for a shared service the environments using it, may reach it.

use crate::config::EgressPolicy;
use oasys_net::render_loopback_table;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::{Ipv4Addr, SocketAddrV4};

/// The names Kubernetes would give an application.
pub fn names(namespace: &str, app: &str) -> [String; 4] {
    [
        app.to_string(),
        format!("{app}.{namespace}"),
        format!("{app}.{namespace}.svc"),
        format!("{app}.{namespace}.svc.cluster.local"),
    ]
}

/// `/etc/hosts` of every machine of an environment. Each one comes as its namespace, its name and its address. `public` are the
/// hosts that applications serve themselves, certificate included.
pub fn hosts<'a>(
    apps: impl IntoIterator<Item = (&'a str, &'a str, Ipv4Addr)>,
    public: impl IntoIterator<Item = (&'a str, Ipv4Addr)>,
) -> String {
    let mut out = String::from("127.0.0.1 localhost\n::1 localhost\n");
    for (namespace, app, address) in apps {
        let _ = writeln!(out, "{address} {}", names(namespace, app).join(" "));
    }
    for (host, address) in public {
        let _ = writeln!(out, "{address} {host}");
    }
    out
}

/// What a machine may exchange, besides answering to the Mac.
#[derive(Clone, Default)]
pub struct Policy {
    /// Machines of its environment, itself included.
    pub peers: Vec<Ipv4Addr>,
    pub egress: EgressPolicy,
    /// Shared services it uses.
    pub services: Vec<SocketAddrV4>,
    /// Ports it serves to other environments, and their machines.
    pub clients: BTreeMap<u16, Vec<Ipv4Addr>>,
    /// Addresses standing for several machines, each connection going to one of them at random.
    /// None is ever without a machine.
    pub balanced: BTreeMap<Ipv4Addr, Vec<Ipv4Addr>>,
    /// Ports of the applications that run on the Mac, each with the one that leads there. No machine
    /// has their addresses.
    pub relayed: BTreeMap<SocketAddrV4, SocketAddrV4>,
}

impl Policy {
    /// Machines that may reach a port it serves.
    pub fn clients_of(&self, port: u16) -> Vec<Ipv4Addr> {
        let others = self.clients.get(&port).into_iter().flatten();
        self.peers.iter().chain(others).copied().collect()
    }
}

/// Table that leads connections where the application is, on the side of the client: it spreads them
/// over the machines that share an address, and nothing stands in between.
fn leading(policy: &Policy) -> String {
    let relayed = policy.relayed.iter().map(|(address, relay)| {
        format!(
            "    ip daddr {} tcp dport {} dnat to {relay}\n",
            address.ip(),
            address.port()
        )
    });
    let rules = policy
        .balanced
        .iter()
        .map(|(address, machines)| {
            let map = (0..)
                .zip(machines)
                .map(|(index, machine): (u32, _)| format!("{index} : {machine}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "    ip daddr {address} dnat to numgen random mod {} map {{ {map} }}\n",
                machines.len()
            )
        })
        .chain(relayed)
        .collect::<String>();
    if rules.is_empty() {
        return rules;
    }
    format!(
        "table ip oasys-balance {{\n  chain output {{\n    type nat hook output priority -100; policy accept;\n{rules}  }}\n}}\n\n"
    )
}

/// Complete nftables ruleset of a machine, applied atomically by `nft -f`. `gateway` is the Mac: it
/// forwards ports, checks readiness and answers DNS.
pub fn ruleset(policy: &Policy, gateway: Ipv4Addr) -> String {
    let peers = set(&policy.peers);
    let clients = policy
        .clients
        .iter()
        .filter(|(_, clients)| !clients.is_empty())
        .map(|(port, clients)| {
            format!(
                "    ip saddr {{ {} }} tcp dport {port} accept\n",
                set(clients)
            )
        })
        .collect::<String>();
    let out = match policy.egress {
        EgressPolicy::AllowAll => String::new(),
        EgressPolicy::DnsOnly | EgressPolicy::Deny => {
            let dns = if policy.egress == EgressPolicy::DnsOnly {
                format!(
                    "    ip daddr {gateway} udp dport 53 accept\n    ip daddr {gateway} tcp dport 53 accept\n"
                )
            } else {
                String::new()
            };
            // Once translated: the firewall comes after.
            let services = policy
                .services
                .iter()
                .chain(policy.relayed.values())
                .map(|service| {
                    format!(
                        "    ip daddr {} tcp dport {} accept\n",
                        service.ip(),
                        service.port()
                    )
                })
                .collect::<String>();
            // Rejected rather than dropped: a forbidden connection fails at once.
            format!(
                "    ct state established,related accept\n    oifname \"lo\" accept\n    ip daddr {{ {peers} }} accept\n{services}{dns}    reject\n"
            )
        }
    };
    format!(
        "flush ruleset\n\ntable inet oasys-native {{\n  chain input {{\n    type filter hook input priority 0; policy drop;\n    ct state established,related accept\n    iifname \"lo\" accept\n    ip saddr {{ {gateway}, {peers} }} accept\n{clients}  }}\n  chain output {{\n    type filter hook output priority 0; policy accept;\n{out}  }}\n}}\n\n{}{}",
        leading(policy),
        render_loopback_table(gateway)
    )
}

fn set(addresses: &[Ipv4Addr]) -> String {
    addresses
        .iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 245, 0, 1);
    const API: Ipv4Addr = Ipv4Addr::new(10, 245, 0, 2);
    const WEB: Ipv4Addr = Ipv4Addr::new(10, 245, 0, 3);
    const DATABASE: Ipv4Addr = Ipv4Addr::new(10, 245, 0, 9);

    fn rules(egress: EgressPolicy) -> String {
        let policy = Policy {
            peers: vec![API, WEB],
            egress,
            ..Default::default()
        };
        ruleset(&policy, GATEWAY)
    }

    #[test]
    fn applications_keep_their_kubernetes_names() {
        let apps = [("demo-dev", "api", API), ("demo-dev", "web", WEB)];
        assert!(hosts(apps, [("sso.demo", WEB)]).ends_with("\n10.245.0.3 sso.demo\n"));
        let hosts = hosts(apps, []);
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
            let ruleset = rules(egress);
            assert!(ruleset.contains("policy drop;"));
            assert!(ruleset.contains("ip saddr { 10.245.0.1, 10.245.0.2, 10.245.0.3 } accept"));
        }
    }

    #[test]
    fn egress_opens_only_what_the_policy_says() {
        assert!(!rules(EgressPolicy::Deny).contains("dport 53"));
        assert!(rules(EgressPolicy::Deny).contains("    reject\n"));
        assert!(rules(EgressPolicy::DnsOnly).contains("ip daddr 10.245.0.1 udp dport 53 accept"));
        assert!(rules(EgressPolicy::DnsOnly).contains("    reject\n"));
        assert!(!rules(EgressPolicy::AllowAll).contains("reject"));
    }

    #[test]
    fn connections_spread_over_the_machines_of_an_address() {
        let mut policy = Policy {
            peers: vec![API, WEB],
            ..Default::default()
        };
        assert!(!ruleset(&policy, GATEWAY).contains("numgen"));
        policy.balanced.insert(DATABASE, vec![API, WEB]);
        assert!(ruleset(&policy, GATEWAY).contains(
            "ip daddr 10.245.0.9 dnat to numgen random mod 2 map { 0 : 10.245.0.2, 1 : 10.245.0.3 }\n"
        ));
    }

    #[test]
    fn a_shared_service_opens_one_port_to_its_clients() {
        let client = Policy {
            peers: vec![API],
            egress: EgressPolicy::Deny,
            services: vec![SocketAddrV4::new(DATABASE, 5432)],
            ..Default::default()
        };
        assert!(ruleset(&client, GATEWAY).contains("ip daddr 10.245.0.9 tcp dport 5432 accept"));
        let mut server = Policy {
            peers: vec![DATABASE],
            clients: BTreeMap::from([(5432, vec![API])]),
            ..Default::default()
        };
        assert!(
            ruleset(&server, GATEWAY).contains("ip saddr { 10.245.0.2 } tcp dport 5432 accept")
        );
        // An empty set would be a syntax error, and leave the machine without a firewall.
        server.clients.insert(5432, Vec::new());
        assert!(!ruleset(&server, GATEWAY).contains("dport 5432"));
    }

    #[test]
    fn an_application_of_the_mac_is_found_at_its_own_address() {
        let relay = SocketAddrV4::new(GATEWAY, 50080);
        let policy = Policy {
            peers: vec![API, WEB],
            egress: EgressPolicy::Deny,
            relayed: BTreeMap::from([(SocketAddrV4::new(API, 8080), relay)]),
            ..Default::default()
        };
        let rules = ruleset(&policy, GATEWAY);
        assert!(rules.contains("ip daddr 10.245.0.2 tcp dport 8080 dnat to 10.245.0.1:50080\n"));
        // The firewall sees the translated address.
        assert!(rules.contains("ip daddr 10.245.0.1 tcp dport 50080 accept\n"));
    }
}
