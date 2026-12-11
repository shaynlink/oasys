use std::net::SocketAddr;
use std::path::PathBuf;

/// Chemin du kubelet dans la node-vm et dans chaque pod-vm (invariant I3).
pub const GUEST_KUBELET_ROOT: &str = "/var/lib/kubelet";
/// Journaux des pods vus par le kubelet dans la node-vm.
pub const GUEST_POD_LOGS: &str = "/var/log/pods";
/// Seuls chemins `hostPath` autorisés (partagés depuis `<state>/hostpaths`).
pub const GUEST_HOSTPATHS: &str = "/var/lib/oasys/hostpaths";
/// Volumes persistants d'oasys-csi (dossiers APFS `<state>/volumes/<pv>`), cibles des liens
/// symboliques posés sous `/var/lib/kubelet/pods/…/volumes` par `NodePublishVolume`.
pub const GUEST_VOLUMES: &str = "/var/lib/oasys/volumes";
/// Disque ext4 local de la pod-vm qui porte les emptyDir (ADR-009).
pub const GUEST_SCRATCH: &str = "/run/oasys/scratch";
/// Identifiant vmd du disque scratch (et pseudo-conteneur de son montage).
pub const SCRATCH_DISK_ID: &str = "oasys-scratch";
/// Capacité (creuse) du disque scratch, surchargée par l'annotation `oasys.dev/scratch-size`.
pub const DEFAULT_SCRATCH_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const SCRATCH_SIZE_ANNOTATION: &str = "oasys.dev/scratch-size";
/// Annotation d'activation de l'agent eBPF invité (PR 29).
pub const EBPF_ANNOTATION: &str = "oasys.dev/ebpf";
/// Label posé sur toutes les VM créées par oasys-cri (réconciliation I5).
pub const VM_LABEL: &str = "oasys.dev/cri";
/// Part fixe du surcoût mémoire d'une pod-vm, déclarée dans la `RuntimeClass oasys`
/// (`overhead.podFixed`). Mesurée dans l'invité (ADR-004) : ~45 MiB que le noyau ne rend pas
/// disponibles (`MemTotal`) et ~50 MiB occupés par le noyau, vminitd et l'initfs au repos.
pub const POD_VM_FIXED_OVERHEAD_MIB: u64 = 112;

/// Surcoût mémoire d'une pod-vm pour `pod_mib` MiB demandés par le pod : la part fixe, plus un
/// huitième pour ce qui croît avec la taille de la VM (tables de pages, structures du noyau, cache
/// de l'initfs). Sans lui, le conteneur n'a pas sa limite à disposition et, sans swap, le noyau
/// évince en boucle les pages de son exécutable (blocage silencieux, sans OOM).
pub fn pod_vm_overhead_mib(pod_mib: u64) -> u64 {
    POD_VM_FIXED_OVERHEAD_MIB + pod_mib.div_ceil(8)
}
/// Mémoire par défaut d'un conteneur sans requests ni limits.
pub const DEFAULT_CONTAINER_MEMORY_MIB: u64 = 128;

/// Configuration du démon.
#[derive(Debug, Clone)]
pub struct CriConfig {
    pub cri_socket: PathBuf,
    pub vmd_socket: PathBuf,
    /// Racine d'état : `kubelet/`, `pod-logs/`, `hostpaths/`, `images/`, `state.lilia`.
    pub state_dir: PathBuf,
    pub guest_kernel: PathBuf,
    pub guest_initfs: PathBuf,
    /// Disque d'outils invités (nft, agents eBPF) attaché en lecture seule à chaque pod-vm.
    pub guest_tools: Option<PathBuf>,
    pub pod_subnet: ipnet::Ipv4Net,
    pub cluster_dns: Vec<String>,
    pub registry_mirror: Option<String>,
    pub streaming_addr: SocketAddr,
    pub metrics_addr: SocketAddr,
    pub kubeconfig_context: Option<String>,
    /// Runtime Darwin sans VM (handler `darwin`), désactivé par défaut (ADR-012).
    pub darwin_runtime: Option<crate::guest::DarwinRuntime>,
    /// Nœud Kubernetes servi (publication des ressources `oasys.dev/*-vm`).
    pub node_name: String,
    /// VM Windows simultanées annoncées (`oasys.dev/windows-vm`).
    pub windows_vms: u32,
}

impl CriConfig {
    pub fn kubelet_root(&self) -> PathBuf {
        self.state_dir.join("kubelet")
    }
    pub fn pod_logs(&self) -> PathBuf {
        self.state_dir.join("pod-logs")
    }
    pub fn hostpaths(&self) -> PathBuf {
        self.state_dir.join("hostpaths")
    }
    pub fn volumes(&self) -> PathBuf {
        self.state_dir.join("volumes")
    }
    pub fn images(&self) -> PathBuf {
        self.state_dir.join("images")
    }
    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.lilia")
    }

    /// Traduit un chemin de la node-vm (kubelet) en chemin hôte partagé, si autorisé.
    pub fn guest_to_host(&self, guest: &str) -> Option<PathBuf> {
        let map = [
            (GUEST_KUBELET_ROOT, self.kubelet_root()),
            (GUEST_POD_LOGS, self.pod_logs()),
            (GUEST_HOSTPATHS, self.hostpaths()),
            (GUEST_VOLUMES, self.volumes()),
        ];
        let normalized = std::path::Path::new(guest);
        if normalized
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        map.into_iter().find_map(|(prefix, host)| {
            let rest = normalized.strip_prefix(prefix).ok()?;
            Some(host.join(rest))
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn config() -> CriConfig {
        CriConfig {
            cri_socket: "/var/run/oasys/cri.sock".into(),
            vmd_socket: "/var/run/oasys/vmd.sock".into(),
            state_dir: "/Users/me/.oasys/cri".into(),
            guest_kernel: "/k".into(),
            guest_initfs: "/i".into(),
            guest_tools: None,
            pod_subnet: "10.244.0.0/16".parse().expect("cidr"),
            cluster_dns: vec!["10.96.0.10".into()],
            registry_mirror: None,
            streaming_addr: "10.244.0.1:10010".parse().expect("addr"),
            metrics_addr: "127.0.0.1:9465".parse().expect("addr"),
            kubeconfig_context: None,
            darwin_runtime: None,
            node_name: "oasys-node".into(),
            windows_vms: 2,
        }
    }

    #[test]
    fn guest_paths_map_to_shared_host_directories() {
        let c = config();
        assert_eq!(
            c.guest_to_host("/var/log/pods/default_web_uid/app/0.log"),
            Some(PathBuf::from(
                "/Users/me/.oasys/cri/pod-logs/default_web_uid/app/0.log"
            ))
        );
        assert_eq!(
            c.guest_to_host("/var/lib/kubelet/pods/uid/etc-hosts"),
            Some(PathBuf::from(
                "/Users/me/.oasys/cri/kubelet/pods/uid/etc-hosts"
            ))
        );
        assert_eq!(c.guest_to_host("/etc/passwd"), None);
        assert_eq!(c.guest_to_host("/var/lib/kubelet/../../etc"), None);
    }
}
