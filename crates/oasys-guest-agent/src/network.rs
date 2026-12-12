//! Configuration réseau de l'interface du pod : commandes natives générées (fonctions pures,
//! testées sur tout hôte), puis exécutées sur l'invité.

use crate::error::{AgentError, Result, run_command};
use oasys_cri_proto::guest::v1 as agent;
use std::net::Ipv4Addr;

/// Commande système : programme + arguments.
pub type CommandLine = Vec<String>;

/// `10.244.0.7/16` → (adresse, masque).
pub fn split_cidr(cidr: &str) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let invalid = || AgentError::InvalidArgument(format!("adresse CIDR invalide : {cidr}"));
    let (address, prefix) = cidr.split_once('/').ok_or_else(invalid)?;
    let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
    let prefix: u32 = prefix.parse().map_err(|_| invalid())?;
    if prefix > 32 {
        return Err(invalid());
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok((address, Ipv4Addr::from(mask)))
}

/// Service réseau macOS (« Hardware Port ») du périphérique `device` dans la sortie de
/// `networksetup -listallhardwareports`.
pub fn macos_service_for_device(listing: &str, device: &str) -> Option<String> {
    let mut port = None;
    for line in listing.lines() {
        if let Some(name) = line.strip_prefix("Hardware Port: ") {
            port = Some(name.trim().to_string());
        } else if line.strip_prefix("Device: ").map(str::trim) == Some(device) {
            return port;
        }
    }
    None
}

fn strings(items: &[&str]) -> CommandLine {
    items.iter().map(|s| s.to_string()).collect()
}

/// Commandes macOS (`networksetup`, `scutil`) pour le service réseau `service`.
/// `address_cidr` vide : seuls le DNS et le nom d'hôte sont appliqués.
pub fn macos_commands(service: &str, config: &agent::NetworkConfig) -> Result<Vec<CommandLine>> {
    let mut commands = Vec::new();
    if !config.address_cidr.is_empty() {
        let (address, mask) = split_cidr(&config.address_cidr)?;
        commands.push(strings(&[
            "networksetup",
            "-setmanual",
            service,
            &address.to_string(),
            &mask.to_string(),
            &config.gateway,
        ]));
    }
    let mut dns = strings(&["networksetup", "-setdnsservers", service]);
    if config.dns_servers.is_empty() {
        dns.push("Empty".into());
    } else {
        dns.extend(config.dns_servers.iter().cloned());
    }
    commands.push(dns);
    let mut search = strings(&["networksetup", "-setsearchdomains", service]);
    if config.dns_search.is_empty() {
        search.push("Empty".into());
    } else {
        search.extend(config.dns_search.iter().cloned());
    }
    commands.push(search);
    if !config.hostname.is_empty() {
        for key in ["HostName", "LocalHostName", "ComputerName"] {
            commands.push(strings(&["scutil", "--set", key, &config.hostname]));
        }
    }
    Ok(commands)
}

/// Commandes Windows (`netsh`, PowerShell) pour l'interface `interface`. Le nom d'hôte n'est
/// pas modifié : un renommage Windows exige un redémarrage (ADR-012). `address_cidr` vide :
/// seul le DNS est appliqué (réglage à chaud sans couper la connexion mTLS de vmd).
pub fn windows_commands(
    interface: &str,
    config: &agent::NetworkConfig,
) -> Result<Vec<CommandLine>> {
    let name = format!("name={interface}");
    let mut commands = Vec::new();
    if !config.address_cidr.is_empty() {
        let (address, mask) = split_cidr(&config.address_cidr)?;
        commands.push(strings(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "address",
            &name,
            "static",
            &address.to_string(),
            &mask.to_string(),
            &config.gateway,
        ]));
    }
    match config.dns_servers.split_first() {
        None => commands.push(strings(&[
            "netsh",
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &name,
            "dhcp",
        ])),
        Some((first, rest)) => {
            commands.push(strings(&[
                "netsh",
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &name,
                "static",
                first,
                "primary",
            ]));
            for (index, server) in rest.iter().enumerate() {
                let index = format!("index={}", index + 2);
                commands.push(strings(&[
                    "netsh",
                    "interface",
                    "ipv4",
                    "add",
                    "dnsservers",
                    &name,
                    server,
                    &index,
                ]));
            }
        }
    }
    let suffixes = config
        .dns_search
        .iter()
        .map(|s| format!("'{}'", s.replace('\'', "")))
        .collect::<Vec<_>>()
        .join(",");
    commands.push(strings(&[
        "powershell",
        "-NoProfile",
        "-Command",
        &format!("Set-DnsClientGlobalSetting -SuffixSearchList @({suffixes})"),
    ]));
    Ok(commands)
}

/// Exécute une liste de commandes, dans l'ordre.
pub fn run_all(commands: &[CommandLine]) -> Result<()> {
    for command in commands {
        let (program, args) = command
            .split_first()
            .ok_or_else(|| AgentError::InvalidArgument("commande vide".into()))?;
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_command(program, &args)?;
    }
    Ok(())
}

/// Applique la configuration sur l'invité courant (`interface` : périphérique macOS, ex. `en0`,
/// ou nom d'interface Windows, ex. `Ethernet`).
pub fn configure(interface: &str, config: &agent::NetworkConfig) -> Result<()> {
    if cfg!(target_os = "macos") {
        let listing = run_command("networksetup", &["-listallhardwareports"])?;
        let service = macos_service_for_device(&listing, interface).ok_or_else(|| {
            AgentError::InvalidArgument(format!("aucun service réseau pour {interface}"))
        })?;
        run_all(&macos_commands(&service, config)?)
    } else if cfg!(windows) {
        run_all(&windows_commands(interface, config)?)
    } else {
        Err(AgentError::Unsupported("ConfigureNetwork"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> agent::NetworkConfig {
        agent::NetworkConfig {
            address_cidr: "10.244.0.7/16".into(),
            gateway: "10.244.0.1".into(),
            dns_servers: vec!["10.96.0.10".into(), "10.244.0.1".into()],
            dns_search: vec!["default.svc.cluster.local".into()],
            hostname: "runner-0".into(),
        }
    }

    #[test]
    fn cidr_masks() {
        assert_eq!(
            split_cidr("10.244.0.7/16").expect("cidr"),
            (Ipv4Addr::new(10, 244, 0, 7), Ipv4Addr::new(255, 255, 0, 0))
        );
        assert_eq!(
            split_cidr("1.2.3.4/0").expect("cidr").1,
            Ipv4Addr::UNSPECIFIED
        );
        assert!(split_cidr("1.2.3.4/33").is_err());
        assert!(split_cidr("1.2.3.4").is_err());
    }

    #[test]
    fn macos_service_lookup_and_commands() {
        let listing = "Hardware Port: Wi-Fi\nDevice: en1\nEthernet Address: x\n\nHardware Port: Ethernet\nDevice: en0\n";
        assert_eq!(
            macos_service_for_device(listing, "en0").as_deref(),
            Some("Ethernet")
        );
        assert_eq!(macos_service_for_device(listing, "en9"), None);
        let commands = macos_commands("Ethernet", &config()).expect("commands");
        assert_eq!(
            commands[0],
            strings(&[
                "networksetup",
                "-setmanual",
                "Ethernet",
                "10.244.0.7",
                "255.255.0.0",
                "10.244.0.1"
            ])
        );
        assert_eq!(
            commands[1],
            strings(&[
                "networksetup",
                "-setdnsservers",
                "Ethernet",
                "10.96.0.10",
                "10.244.0.1"
            ])
        );
        assert!(
            commands
                .iter()
                .any(|c| c == &strings(&["scutil", "--set", "HostName", "runner-0"]))
        );
    }

    #[test]
    fn windows_commands_set_address_and_ordered_dns() {
        let commands = windows_commands("Ethernet", &config()).expect("commands");
        assert_eq!(
            commands[0],
            strings(&[
                "netsh",
                "interface",
                "ipv4",
                "set",
                "address",
                "name=Ethernet",
                "static",
                "10.244.0.7",
                "255.255.0.0",
                "10.244.0.1"
            ])
        );
        assert_eq!(commands[1][7], "10.96.0.10");
        assert_eq!(
            commands[2],
            strings(&[
                "netsh",
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                "name=Ethernet",
                "10.244.0.1",
                "index=2"
            ])
        );
        assert!(commands[3][3].contains("'default.svc.cluster.local'"));
        let dns_only = agent::NetworkConfig {
            address_cidr: String::new(),
            ..config()
        };
        let commands = windows_commands("Ethernet", &dns_only).expect("dns");
        assert_eq!(commands[0][4], "dnsservers", "aucune commande d'adresse");
    }
}
