//! Démarrage d'un invité Windows : le média de configuration d'oasys-vmd (ISO `OASYSCFG`)
//! porte `oasys/agent.crt`, `oasys/agent.key`, `oasys/ca.crt` et `oasys/network.conf`.
//! L'agent applique le réseau avant d'écouter en TCP : vmd le joint sur l'IP du pod.

use crate::error::{AgentError, Result};
use oasys_cri_proto::guest::v1 as agent;
use std::path::{Path, PathBuf};

/// `network.conf` : une clé=valeur par ligne (`address`, `gateway`, `dns`, `search`, `hostname`).
pub fn parse_network_conf(text: &str) -> Result<agent::NetworkConfig> {
    let mut config = agent::NetworkConfig::default();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (key, value) = line.split_once('=').ok_or_else(|| {
            AgentError::InvalidArgument(format!("network.conf : ligne invalide « {line} »"))
        })?;
        let value = value.trim().to_string();
        match key.trim() {
            "address" => config.address_cidr = value,
            "gateway" => config.gateway = value,
            "dns" => config.dns_servers.push(value),
            "search" => config.dns_search.push(value),
            "hostname" => config.hostname = value,
            other => {
                return Err(AgentError::InvalidArgument(format!(
                    "network.conf : clé inconnue {other}"
                )));
            }
        }
    }
    if config.address_cidr.is_empty() {
        return Err(AgentError::InvalidArgument(
            "network.conf : address manquante".into(),
        ));
    }
    Ok(config)
}

/// Premier dossier `<racine>/oasys` contenant `ca.crt` parmi `roots`.
pub fn find_config_dir(roots: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    roots
        .into_iter()
        .map(|root| root.join("oasys"))
        .find(|dir| dir.join("ca.crt").is_file())
}

/// Racines candidates : lecteurs `D:` à `Z:` sous Windows, `/Volumes/*` sinon.
pub fn candidate_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        (b'D'..=b'Z')
            .map(|letter| PathBuf::from(format!("{}:\\", letter as char)))
            .collect()
    } else {
        std::fs::read_dir("/Volumes")
            .map(|entries| entries.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default()
    }
}

/// Lit et applique `network.conf` du dossier de configuration.
pub fn apply_network(config_dir: &Path, interface: &str) -> Result<agent::NetworkConfig> {
    let config = parse_network_conf(&std::fs::read_to_string(config_dir.join("network.conf"))?)?;
    crate::network::configure(interface, &config)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_conf_round_trip() {
        let config = parse_network_conf(
            "address=10.244.0.9/16\ngateway=10.244.0.1\ndns=10.96.0.10\ndns=1.1.1.1\nsearch=svc.cluster.local\nhostname=runner-0\n",
        )
        .expect("conf");
        assert_eq!(config.address_cidr, "10.244.0.9/16");
        assert_eq!(config.dns_servers, ["10.96.0.10", "1.1.1.1"]);
        assert_eq!(config.hostname, "runner-0");
        assert!(parse_network_conf("gateway=1.2.3.4").is_err());
        assert!(parse_network_conf("address=1.2.3.4/8\ncolor=blue").is_err());
    }

    #[test]
    fn config_dir_is_found_on_the_first_volume_with_certificates() {
        let empty = tempfile::tempdir().expect("tmp");
        let media = tempfile::tempdir().expect("tmp");
        std::fs::create_dir(media.path().join("oasys")).expect("mkdir");
        std::fs::write(media.path().join("oasys/ca.crt"), b"pem").expect("write");
        let found = find_config_dir([empty.path().to_path_buf(), media.path().to_path_buf()]);
        assert_eq!(found, Some(media.path().join("oasys")));
        assert_eq!(find_config_dir([empty.path().to_path_buf()]), None);
    }
}
