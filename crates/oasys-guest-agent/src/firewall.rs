//! Services et NetworkPolicy dans le format natif de l'invité :
//! - macOS : ruleset pf chargé dans l'ancre `com.apple/oasys` (incluse par le `pf.conf` système
//!   via `anchor "com.apple/*"`), généré par oasys-net ;
//! - Windows : ClusterIP portées en /32 sur l'interface du pod + `netsh interface portproxy`
//!   (TCP uniquement ; pas de NetworkPolicy, ADR-012).

use crate::error::{AgentError, Result, run_command};
use crate::network::{CommandLine, run_all};
use oasys_cri_proto::guest::v1 as agent;
use std::collections::BTreeSet;
use std::sync::Mutex;

pub const PF_ANCHOR: &str = "com.apple/oasys";

/// Commandes Windows : adresses ClusterIP à ajouter/retirer et redirections à recréer.
/// Renvoie aussi l'ensemble des adresses portées après application.
pub fn windows_commands(
    interface: &str,
    previous: &BTreeSet<String>,
    proxies: &[agent::PortProxy],
) -> (Vec<CommandLine>, BTreeSet<String>) {
    let name = format!("name={interface}");
    let wanted: BTreeSet<String> = proxies.iter().map(|p| p.listen_address.clone()).collect();
    let mut commands = Vec::new();
    for stale in previous.difference(&wanted) {
        commands.push(
            [
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "address",
                &name,
                &format!("addr={stale}"),
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    for added in wanted.difference(previous) {
        commands.push(
            [
                "netsh",
                "interface",
                "ipv4",
                "add",
                "address",
                &name,
                added,
                "255.255.255.255",
            ]
            .map(String::from)
            .to_vec(),
        );
    }
    commands.push(
        ["netsh", "interface", "portproxy", "reset"]
            .map(String::from)
            .to_vec(),
    );
    for proxy in proxies {
        commands.push(
            [
                "netsh".to_string(),
                "interface".into(),
                "portproxy".into(),
                "add".into(),
                "v4tov4".into(),
                format!("listenaddress={}", proxy.listen_address),
                format!("listenport={}", proxy.listen_port),
                format!("connectaddress={}", proxy.connect_address),
                format!("connectport={}", proxy.connect_port),
            ]
            .to_vec(),
        );
    }
    (commands, wanted)
}

/// Applique les règles reçues de vmd ; garde la trace des ClusterIP portées (Windows).
pub struct Firewall {
    interface: String,
    addresses: Mutex<BTreeSet<String>>,
}

impl Firewall {
    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            addresses: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn apply(&self, rules: &agent::FirewallRules) -> Result<()> {
        if cfg!(target_os = "macos") {
            Self::apply_pf(&rules.pf_ruleset)
        } else if cfg!(windows) {
            let mut addresses = self
                .addresses
                .lock()
                .map_err(|_| AgentError::Unsupported("pare-feu (verrou empoisonné)"))?;
            let (commands, next) =
                windows_commands(&self.interface, &addresses, &rules.port_proxies);
            run_all(&commands)?;
            *addresses = next;
            Ok(())
        } else {
            Err(AgentError::Unsupported("ApplyFirewall"))
        }
    }

    fn apply_pf(ruleset: &str) -> Result<()> {
        if ruleset.trim().is_empty() {
            run_command("pfctl", &["-a", PF_ANCHOR, "-F", "all"])?;
            return Ok(());
        }
        let path = std::env::temp_dir().join("oasys-pf.conf");
        std::fs::write(&path, ruleset)?;
        let file = path.display().to_string();
        run_command("pfctl", &["-n", "-a", PF_ANCHOR, "-f", &file])?;
        run_command("pfctl", &["-a", PF_ANCHOR, "-f", &file])?;
        // `-E` incrémente le compteur de références de pf : activé tant que l'agent tourne.
        run_command("pfctl", &["-E"])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(ip: &str, port: u32, to: &str) -> agent::PortProxy {
        agent::PortProxy {
            listen_address: ip.into(),
            listen_port: port,
            connect_address: to.into(),
            connect_port: 8080,
        }
    }

    #[test]
    fn windows_tracks_cluster_ips_and_recreates_proxies() {
        let (first, held) = windows_commands(
            "Ethernet",
            &BTreeSet::new(),
            &[proxy("10.96.0.20", 80, "10.244.0.9")],
        );
        assert_eq!(first[0][7], "255.255.255.255");
        assert_eq!(first[1], ["netsh", "interface", "portproxy", "reset"]);
        assert!(first[2].contains(&"connectaddress=10.244.0.9".to_string()));
        let (second, held) = windows_commands(
            "Ethernet",
            &held,
            &[proxy("10.96.0.30", 443, "10.244.0.10")],
        );
        assert_eq!(
            second[0][5..],
            ["name=Ethernet".to_string(), "addr=10.96.0.20".to_string()]
        );
        assert_eq!(second[1][6], "10.96.0.30");
        assert_eq!(held.into_iter().collect::<Vec<_>>(), ["10.96.0.30"]);
    }
}
