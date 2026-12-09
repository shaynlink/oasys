//! Pods non Linux (ADR-010, ADR-012) : le `runtime_handler` de la RuntimeClass choisit l'invité.
//!
//! - `""` / `oasys` : pod-VM Linux (Containerization), plusieurs conteneurs ;
//! - `macos` : VM macOS (Virtualization.framework), image OCI au format Tart ;
//! - `windows` : VM Windows ARM (QEMU + Hypervisor.framework), même format d'image ;
//! - `darwin` : processus confinés sur l'hôte, sans VM (option `--enable-darwin-runtime`).
//!
//! Hors Linux, un pod porte exactement un conteneur : l'image du conteneur est l'image de la
//! VM (ou la racine Darwin) et la commande est lancée par `oasys-guest-agent`. Les volumes du
//! kubelet ne sont pas propagés (ni virtiofs vers l'agent, ni montages Darwin).

use crate::config::{CriConfig, POD_VM_OVERHEAD_MIB, VM_LABEL};
use crate::error::{CriError, Result};
use crate::plan::{PlannedContainer, vm_size};
use oasys_cri_proto::runtime::v1 as cri;
use oasys_image::ImageRecord;
use oasys_vmd_client::proto;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub const HANDLER_LINUX: &str = "oasys";
pub const HANDLER_MACOS: &str = "macos";
pub const HANDLER_WINDOWS: &str = "windows";
pub const HANDLER_DARWIN: &str = "darwin";
/// Ressources étendues publiées sur le nœud : un pod macOS/Windows en demande une unité.
pub const MACOS_VM_RESOURCE: &str = "oasys.dev/macos-vm";
pub const WINDOWS_VM_RESOURCE: &str = "oasys.dev/windows-vm";
/// Licence macOS : au plus deux instances virtualisées par Mac (aussi imposé par vmd).
pub const MAX_MACOS_VMS: u32 = 2;

/// Invité d'un sandbox, déduit du `runtime_handler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuestKind {
    #[default]
    Linux,
    MacOs,
    Windows,
    Darwin,
}

/// Runtime Darwin activé : `run_as` = utilisateur dédié (`sudo -n -u`), sinon celui de vmd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DarwinRuntime {
    pub run_as: Option<String>,
}

impl GuestKind {
    pub fn from_handler(handler: &str, config: &CriConfig) -> Result<Self> {
        match handler {
            "" | HANDLER_LINUX => Ok(Self::Linux),
            HANDLER_MACOS => Ok(Self::MacOs),
            HANDLER_WINDOWS => Ok(Self::Windows),
            HANDLER_DARWIN if config.darwin_runtime.is_some() => Ok(Self::Darwin),
            HANDLER_DARWIN => Err(CriError::FailedPrecondition(
                "runtime darwin désactivé : relancer avec `oasys cri up --enable-darwin-runtime` (ADR-012)"
                    .into(),
            )),
            other => Err(CriError::InvalidArgument(format!(
                "runtime_handler {other} inconnu (oasys, macos, windows, darwin)"
            ))),
        }
    }

    /// Handlers servis, annoncés au kubelet par `Status`.
    pub fn handlers(config: &CriConfig) -> Vec<&'static str> {
        let mut handlers = vec!["", HANDLER_LINUX, HANDLER_MACOS, HANDLER_WINDOWS];
        if config.darwin_runtime.is_some() {
            handlers.push(HANDLER_DARWIN);
        }
        handlers
    }

    pub fn is_linux(self) -> bool {
        self == Self::Linux
    }

    pub fn network(self) -> oasys_net::GuestNetwork {
        match self {
            Self::Linux => oasys_net::GuestNetwork::Linux,
            Self::MacOs => oasys_net::GuestNetwork::MacOs,
            Self::Windows => oasys_net::GuestNetwork::Windows,
            Self::Darwin => oasys_net::GuestNetwork::Host,
        }
    }

    fn proto(self) -> proto::GuestOs {
        match self {
            Self::Linux => proto::GuestOs::Linux,
            Self::MacOs => proto::GuestOs::Macos,
            Self::Windows => proto::GuestOs::Windows,
            Self::Darwin => proto::GuestOs::Darwin,
        }
    }

    /// L'image convient-elle à cet invité ?
    pub fn check_image(self, image: &ImageRecord) -> Result<()> {
        let vm_os = image.vm.as_ref().map(|vm| vm.os.as_str());
        let ok = match self {
            Self::Linux => image.os == "linux",
            Self::MacOs => vm_os == Some("darwin"),
            Self::Windows => vm_os == Some("windows"),
            Self::Darwin => image.os == "darwin" && vm_os.is_none(),
        };
        if ok {
            return Ok(());
        }
        let expected = match self {
            Self::Linux => "une image de conteneur linux",
            Self::MacOs => "une image de VM macOS (format Tart)",
            Self::Windows => {
                "une image de VM Windows (format Tart, `oasys vm image build windows`)"
            }
            Self::Darwin => "une image de conteneur darwin/arm64",
        };
        Err(CriError::InvalidArgument(format!(
            "{} ({}) : {expected} est attendue",
            image.id,
            vm_os.map_or_else(|| image.os.clone(), |os| format!("VM {os}"))
        )))
    }
}

/// Hors Linux : un seul conteneur, sans conteneur d'init.
pub fn validate_plan(kind: GuestKind, planned: &[PlannedContainer]) -> Result<()> {
    if kind.is_linux() {
        return Ok(());
    }
    if planned.iter().any(|c| c.init) {
        return Err(CriError::InvalidArgument(
            "conteneurs d'init non pris en charge hors Linux (ADR-010)".into(),
        ));
    }
    if planned.len() > 1 {
        return Err(CriError::InvalidArgument(format!(
            "un pod {kind:?} porte exactement un conteneur ({} demandés)",
            planned.len()
        )));
    }
    Ok(())
}

/// Taille de la VM : requests/limits du pod, au moins la configuration de l'image.
pub fn foreign_size(
    config: &cri::PodSandboxConfig,
    planned: &[PlannedContainer],
    image: &ImageRecord,
) -> (u32, u64) {
    let (cpus, memory_mib) = vm_size(config, planned);
    let memory_mib = memory_mib.saturating_sub(POD_VM_OVERHEAD_MIB);
    match &image.vm {
        Some(vm) => (
            cpus.max(vm.cpu_count),
            memory_mib.max(vm.memory_bytes / (1024 * 1024)),
        ),
        None => (cpus, memory_mib),
    }
}

/// Entrées de la spécification d'une VM (ou d'un conteneur Darwin) hors Linux.
pub struct ForeignVm<'a> {
    pub id: &'a str,
    pub config: &'a cri::PodSandboxConfig,
    pub kind: GuestKind,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub cpus: u32,
    pub memory_mib: u64,
    pub boot: proto::vm_spec::Boot,
}

pub fn foreign_vm_spec(cri_config: &CriConfig, vm: ForeignVm<'_>) -> proto::VmSpec {
    let metadata = vm.config.metadata.clone().unwrap_or_default();
    let dns = vm.config.dns_config.clone().unwrap_or_default();
    let mut labels = HashMap::from([
        (VM_LABEL.to_string(), "true".to_string()),
        (
            "oasys.dev/namespace".to_string(),
            metadata.namespace.clone(),
        ),
        ("oasys.dev/pod".to_string(), metadata.name.clone()),
        ("oasys.dev/uid".to_string(), metadata.uid.clone()),
    ]);
    labels.retain(|_, v| !v.is_empty());
    let nics = match vm.kind {
        GuestKind::Darwin => vec![],
        _ => vec![proto::Nic {
            name: "eth0".into(),
            network: "oasys-pods".into(),
            mac_address: String::new(),
            address_cidr: format!("{}/{}", vm.ip, vm.prefix_len),
            gateway: vm.gateway.to_string(),
        }],
    };
    proto::VmSpec {
        id: vm.id.into(),
        cpus: vm.cpus,
        memory_mib: vm.memory_mib,
        nics,
        labels,
        dns_servers: if dns.servers.is_empty() {
            cri_config.cluster_dns.clone()
        } else {
            dns.servers
        },
        dns_search: dns.searches,
        hostname: if vm.config.hostname.is_empty() {
            metadata.name
        } else {
            vm.config.hostname.clone()
        },
        guest_os: vm.kind.proto() as i32,
        boot: Some(vm.boot),
        ..Default::default()
    }
}

/// Capacité publiée sur le nœud (`status.capacity`) pour les VM macOS et Windows.
pub fn node_capacity(windows_vms: u32) -> serde_json::Value {
    serde_json::json!({
        "status": {
            "capacity": {
                MACOS_VM_RESOURCE: MAX_MACOS_VMS.to_string(),
                WINDOWS_VM_RESOURCE: windows_vms.to_string(),
            }
        }
    })
}

/// Publie (et republie : le kubelet efface les ressources étendues à son réenregistrement)
/// la capacité macOS/Windows du nœud.
pub async fn publish_capacity(
    client: &kube::Client,
    node: &str,
    windows_vms: u32,
) -> std::result::Result<(), kube::Error> {
    use k8s_openapi::api::core::v1::Node;
    let api = kube::Api::<Node>::all(client.clone());
    api.patch_status(
        node,
        &kube::api::PatchParams::default(),
        &kube::api::Patch::Merge(node_capacity(windows_vms)),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::config;

    fn planned(name: &str, init: bool) -> PlannedContainer {
        PlannedContainer {
            name: name.into(),
            image: "ghcr.io/cirruslabs/macos-tahoe-base:latest".into(),
            memory_bytes: 0,
            cpu_millis: 0,
            init,
        }
    }

    #[test]
    fn handlers_route_to_guests() {
        let mut cri_config = config();
        assert_eq!(
            GuestKind::from_handler("", &cri_config).expect("linux"),
            GuestKind::Linux
        );
        assert_eq!(
            GuestKind::from_handler("macos", &cri_config).expect("macos"),
            GuestKind::MacOs
        );
        assert!(matches!(
            GuestKind::from_handler("darwin", &cri_config),
            Err(CriError::FailedPrecondition(_))
        ));
        assert!(matches!(
            GuestKind::from_handler("kata", &cri_config),
            Err(CriError::InvalidArgument(_))
        ));
        assert!(!GuestKind::handlers(&cri_config).contains(&"darwin"));
        cri_config.darwin_runtime = Some(DarwinRuntime { run_as: None });
        assert_eq!(
            GuestKind::from_handler("darwin", &cri_config).expect("darwin"),
            GuestKind::Darwin
        );
        assert!(GuestKind::handlers(&cri_config).contains(&"darwin"));
    }

    #[test]
    fn foreign_pods_hold_exactly_one_container() {
        assert!(
            validate_plan(GuestKind::Linux, &[planned("a", true), planned("b", false)]).is_ok()
        );
        assert!(validate_plan(GuestKind::MacOs, &[planned("runner", false)]).is_ok());
        assert!(
            validate_plan(
                GuestKind::MacOs,
                &[planned("a", false), planned("b", false)]
            )
            .is_err()
        );
        assert!(validate_plan(GuestKind::Windows, &[planned("setup", true)]).is_err());
    }

    #[test]
    fn macos_spec_boots_from_cloned_disk_without_linux_devices() {
        let cri_config = config();
        let sandbox = cri::PodSandboxConfig {
            metadata: Some(cri::PodSandboxMetadata {
                name: "runner-0".into(),
                namespace: "ci".into(),
                uid: "u1".into(),
                attempt: 0,
            }),
            ..Default::default()
        };
        let spec = foreign_vm_spec(
            &cri_config,
            ForeignVm {
                id: "s1",
                config: &sandbox,
                kind: GuestKind::MacOs,
                ip: Ipv4Addr::new(10, 244, 0, 9),
                prefix_len: 16,
                gateway: Ipv4Addr::new(10, 244, 0, 1),
                cpus: 4,
                memory_mib: 8192,
                boot: proto::vm_spec::Boot::Macos(proto::MacOsBoot {
                    disk: "/s/vm-disk.img".into(),
                    nvram: "/s/vm-nvram.bin".into(),
                    hardware_model: "aGFyZHdhcmU=".into(),
                    machine_identifier: String::new(),
                }),
            },
        );
        assert_eq!(spec.guest_os, proto::GuestOs::Macos as i32);
        assert!(spec.kernel.is_empty() && spec.disks.is_empty() && spec.mounts.is_empty());
        assert_eq!(spec.nics[0].address_cidr, "10.244.0.9/16");
        assert_eq!(spec.dns_servers, ["10.96.0.10"]);
        assert_eq!(spec.hostname, "runner-0");
        assert!(!spec.rosetta);
    }

    #[test]
    fn darwin_spec_has_no_nic_and_capacity_is_published() {
        let spec = foreign_vm_spec(
            &config(),
            ForeignVm {
                id: "s2",
                config: &cri::PodSandboxConfig::default(),
                kind: GuestKind::Darwin,
                ip: Ipv4Addr::new(10, 244, 0, 1),
                prefix_len: 16,
                gateway: Ipv4Addr::new(10, 244, 0, 1),
                cpus: 1,
                memory_mib: 512,
                boot: proto::vm_spec::Boot::Darwin(proto::DarwinHost {
                    root: "/s/runner.root".into(),
                    sandbox: true,
                    run_as: String::new(),
                }),
            },
        );
        assert!(spec.nics.is_empty());
        assert_eq!(
            node_capacity(3)["status"]["capacity"][WINDOWS_VM_RESOURCE],
            "3"
        );
        assert_eq!(
            node_capacity(3)["status"]["capacity"][MACOS_VM_RESOURCE],
            "2"
        );
    }
}
