use crate::config::{
    CriConfig, DEFAULT_CONTAINER_MEMORY_MIB, DEFAULT_SCRATCH_BYTES, EBPF_ANNOTATION,
    GUEST_HOSTPATHS, GUEST_KUBELET_ROOT, GUEST_POD_LOGS, GUEST_VOLUMES, SCRATCH_DISK_ID,
    SCRATCH_SIZE_ANNOTATION, VM_LABEL, pod_vm_overhead_mib,
};
use crate::error::{CriError, Result};
use k8s_openapi::api::core::v1::{Container, Pod};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_vmd_client::proto;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

/// Annotation de repli (pods hors API Kubernetes, ex. crictl) : `nom=image,nom2=image2`.
pub const IMAGES_ANNOTATION: &str = "oasys.dev/images";

/// Conteneur dont le disque rootfs doit exister au démarrage de la VM (ADR-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedContainer {
    pub name: String,
    pub image: String,
    pub memory_bytes: u64,
    pub cpu_millis: u64,
    /// Conteneur d'init : exécuté seul, avant les conteneurs applicatifs.
    pub init: bool,
}

/// Refuse ce qu'une pod-vm ne peut pas isoler (section 2.6). `privileged` est accepté :
/// il ne donne de droits que dans la pod-vm (ADR-008).
pub fn validate_sandbox(config: &cri::PodSandboxConfig) -> Result<()> {
    let metadata = config
        .metadata
        .as_ref()
        .ok_or_else(|| CriError::InvalidArgument("metadata du sandbox manquante".into()))?;
    if metadata.name.is_empty() || metadata.uid.is_empty() {
        return Err(CriError::InvalidArgument(
            "metadata.name et metadata.uid sont requis".into(),
        ));
    }
    let security = config
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref());
    if let Some(ns) = security.and_then(|s| s.namespace_options.as_ref()) {
        let node = cri::NamespaceMode::Node as i32;
        for (mode, what) in [
            (ns.network, "hostNetwork"),
            (ns.pid, "hostPID"),
            (ns.ipc, "hostIPC"),
        ] {
            if mode == node {
                return Err(CriError::InvalidArgument(format!(
                    "{what} refusé : chaque pod est une VM isolée"
                )));
            }
        }
    }
    Ok(())
}

fn quantity_bytes(q: &Quantity) -> Option<u64> {
    let s = q.0.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (number, suffix) = s.split_at(split);
    let value: f64 = number.parse().ok()?;
    let factor: f64 = match suffix {
        "" => 1.0,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0_f64.powi(4),
        "m" => 1e-3,
        _ => return None,
    };
    Some((value * factor).ceil() as u64)
}

fn quantity_millicpu(q: &Quantity) -> Option<u64> {
    let s = q.0.trim();
    match s.strip_suffix('m') {
        Some(m) => m.parse().ok(),
        None => s.parse::<f64>().ok().map(|c| (c * 1000.0).ceil() as u64),
    }
}

fn container_need(container: &Container) -> (u64, u64) {
    let resources = container.resources.as_ref();
    let pick = |key: &str| {
        resources
            .and_then(|r| r.limits.as_ref().and_then(|l| l.get(key)))
            .or_else(|| resources.and_then(|r| r.requests.as_ref().and_then(|l| l.get(key))))
    };
    let memory = pick("memory")
        .and_then(quantity_bytes)
        .unwrap_or(DEFAULT_CONTAINER_MEMORY_MIB * 1024 * 1024);
    let cpu = pick("cpu").and_then(quantity_millicpu).unwrap_or(0);
    (memory, cpu)
}

/// Conteneurs (init + applicatifs) d'un Pod de l'API.
pub fn plan_from_pod(pod: &Pod) -> Vec<PlannedContainer> {
    let Some(spec) = &pod.spec else { return vec![] };
    let init = spec.init_containers.iter().flatten().map(|c| (c, true));
    init.chain(spec.containers.iter().map(|c| (c, false)))
        .filter_map(|(c, init)| {
            let (memory_bytes, cpu_millis) = container_need(c);
            Some(PlannedContainer {
                name: c.name.clone(),
                image: c.image.clone()?,
                memory_bytes,
                cpu_millis,
                init,
            })
        })
        .collect()
}

/// Repli : annotation `oasys.dev/images` du sandbox.
pub fn plan_from_annotation(annotations: &HashMap<String, String>) -> Vec<PlannedContainer> {
    annotations
        .get(IMAGES_ANNOTATION)
        .map(|value| {
            value
                .split(',')
                .filter_map(|pair| pair.trim().split_once('='))
                .map(|(name, image)| PlannedContainer {
                    name: name.trim().into(),
                    image: image.trim().into(),
                    memory_bytes: DEFAULT_CONTAINER_MEMORY_MIB * 1024 * 1024,
                    cpu_millis: 0,
                    init: false,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Taille de la VM d'un pod Linux : besoins du pod plus le surcoût de la pod-vm (ADR-004).
pub fn vm_size(config: &cri::PodSandboxConfig, planned: &[PlannedContainer]) -> (u32, u64) {
    let (cpus, pod_mib) = pod_size(config, planned);
    (cpus, pod_mib + pod_vm_overhead_mib(pod_mib))
}

/// Besoins du pod (vCPU, MiB) : ressources fournies par le kubelet, sinon somme des conteneurs
/// (les init s'exécutent seuls : on garde le max entre le plus gros init et la somme applicative).
pub fn pod_size(config: &cri::PodSandboxConfig, planned: &[PlannedContainer]) -> (u32, u64) {
    let host_cpus = std::thread::available_parallelism().map_or(4, |n| n.get() as u32);
    let pod_resources = config.linux.as_ref().and_then(|l| l.resources.as_ref());
    let (app, init): (Vec<&PlannedContainer>, Vec<&PlannedContainer>) =
        planned.iter().partition(|c| !c.init);
    let app_memory: u64 = app.iter().map(|c| c.memory_bytes).sum();
    let init_memory = init.iter().map(|c| c.memory_bytes).max().unwrap_or(0);
    let mut memory_bytes = app_memory.max(init_memory);
    if let Some(r) = pod_resources
        && r.memory_limit_in_bytes > 0
    {
        memory_bytes = r.memory_limit_in_bytes as u64;
    }
    if memory_bytes == 0 {
        memory_bytes = DEFAULT_CONTAINER_MEMORY_MIB * 1024 * 1024;
    }
    let memory_mib = memory_bytes.div_ceil(1024 * 1024);
    let mut millis: u64 = app
        .iter()
        .map(|c| c.cpu_millis)
        .sum::<u64>()
        .max(init.iter().map(|c| c.cpu_millis).max().unwrap_or(0));
    if let Some(r) = pod_resources
        && r.cpu_quota > 0
        && r.cpu_period > 0
    {
        millis = (r.cpu_quota as u64 * 1000).div_ceil(r.cpu_period as u64);
    }
    let cpus = (millis.div_ceil(1000) as u32).clamp(1, host_cpus);
    (cpus, memory_mib)
}

/// Entrées de la spécification de VM d'un pod.
pub struct PodVm<'a> {
    pub id: &'a str,
    pub config: &'a cri::PodSandboxConfig,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disks: &'a BTreeMap<String, String>,
    /// Disque scratch des emptyDir (ADR-009).
    pub scratch: Option<&'a str>,
    pub rosetta: bool,
}

/// Chemin d'un emptyDir dans le disque scratch, `None` si le nom n'est pas un simple segment.
pub fn scratch_dir(name: &str) -> Option<String> {
    let valid = !name.is_empty() && !name.contains('/') && name != "." && name != "..";
    valid.then(|| format!("/empty-dir/{name}"))
}

/// emptyDir d'un pod (ADR-009) : dossier créé en 0777 au formatage du disque scratch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmptyDir {
    /// Chemin dans le disque scratch (`scratch_dir`).
    pub dir: String,
    /// `medium: Memory` : un tmpfs recouvre le dossier au démarrage de la pod-vm.
    pub memory: bool,
    /// `sizeLimit` en octets, appliqué au tmpfs.
    pub size_limit: Option<u64>,
}

impl EmptyDir {
    /// emptyDir sur disque, seul cas connu sans le Pod de l'API (repli sur les montages CRI).
    pub fn on_disk(dir: String) -> Self {
        Self {
            dir,
            memory: false,
            size_limit: None,
        }
    }

    /// tmpfs à monter par-dessus le dossier, pour un emptyDir `medium: Memory`.
    pub fn tmpfs(&self) -> Option<proto::TmpfsMount> {
        self.memory.then(|| proto::TmpfsMount {
            path: self.dir.clone(),
            size_bytes: self.size_limit.unwrap_or(0),
        })
    }
}

/// emptyDir du Pod.
pub fn empty_dirs_from_pod(pod: &Pod) -> Vec<EmptyDir> {
    pod.spec
        .iter()
        .flat_map(|spec| spec.volumes.iter().flatten())
        .filter_map(|volume| {
            let source = volume.empty_dir.as_ref()?;
            Some(EmptyDir {
                dir: scratch_dir(&volume.name)?,
                memory: source.medium.as_deref() == Some("Memory"),
                size_limit: source.size_limit.as_ref().and_then(quantity_bytes),
            })
        })
        .collect()
}

/// Volume visé par un montage `subPath` (ADR-016).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubPathVolume {
    /// Dossier peuplé par le kubelet : `volumes/<plugin>/<volume>` (configMap, secret…).
    Kubelet(&'static str),
    /// emptyDir sur le disque scratch de la pod-vm.
    EmptyDir,
    /// PVC (pilote CSI oasys) : nom de la claim.
    Claim(String),
}

/// Cible d'un montage `subPath` : volume du Pod et chemin relatif dans celui-ci.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubPathTarget {
    pub volume: String,
    pub kind: SubPathVolume,
    pub sub_path: String,
}

/// Le kubelet monte un `subPath` en bind dans la node-vm (`volume-subpaths/<volume>/
/// <conteneur>/<index>`), invisible de la pod-vm : la cible est relue dans le Pod, `index`
/// étant celui du montage dans `volumeMounts` du conteneur.
pub fn subpath_target(pod: &Pod, container: &str, index: usize) -> Result<SubPathTarget> {
    let spec = pod
        .spec
        .as_ref()
        .ok_or_else(|| CriError::InvalidArgument("Pod sans spec".into()))?;
    let mounts = spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .find(|c| c.name == container)
        .map(|c| c.volume_mounts.as_deref().unwrap_or_default())
        .or_else(|| {
            spec.ephemeral_containers
                .iter()
                .flatten()
                .find(|c| c.name == container)
                .map(|c| c.volume_mounts.as_deref().unwrap_or_default())
        })
        .ok_or_else(|| CriError::NotFound {
            kind: "conteneur du Pod",
            id: container.into(),
        })?;
    let mount = mounts.get(index).ok_or_else(|| {
        CriError::InvalidArgument(format!("{container} : volumeMounts[{index}] absent du Pod"))
    })?;
    if mount
        .sub_path_expr
        .as_deref()
        .is_some_and(|e| !e.is_empty())
    {
        return Err(CriError::Unimplemented {
            method: "CreateContainer",
            reason: "subPathExpr (seul subPath est pris en charge, ADR-016)",
        });
    }
    let sub_path = mount.sub_path.clone().unwrap_or_default();
    let valid = !sub_path.is_empty()
        && !sub_path.starts_with('/')
        && sub_path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..");
    if !valid {
        return Err(CriError::InvalidArgument(format!(
            "{container} : subPath {sub_path:?} invalide"
        )));
    }
    let volume = spec
        .volumes
        .iter()
        .flatten()
        .find(|v| v.name == mount.name)
        .ok_or_else(|| CriError::NotFound {
            kind: "volume du Pod",
            id: mount.name.clone(),
        })?;
    let kind = if volume.config_map.is_some() {
        SubPathVolume::Kubelet("kubernetes.io~configmap")
    } else if volume.secret.is_some() {
        SubPathVolume::Kubelet("kubernetes.io~secret")
    } else if volume.projected.is_some() {
        SubPathVolume::Kubelet("kubernetes.io~projected")
    } else if volume.downward_api.is_some() {
        SubPathVolume::Kubelet("kubernetes.io~downward-api")
    } else if volume.empty_dir.is_some() {
        SubPathVolume::EmptyDir
    } else if let Some(claim) = &volume.persistent_volume_claim {
        SubPathVolume::Claim(claim.claim_name.clone())
    } else {
        return Err(CriError::Unimplemented {
            method: "CreateContainer",
            reason: "subPath sur ce type de volume (configMap, secret, projected, downwardAPI, emptyDir, PVC seulement)",
        });
    };
    Ok(SubPathTarget {
        volume: volume.name.clone(),
        kind,
        sub_path,
    })
}

/// Capacité du disque scratch : annotation `oasys.dev/scratch-size` (quantité), sinon 20 GiB.
pub fn scratch_capacity(config: &cri::PodSandboxConfig) -> u64 {
    config
        .annotations
        .get(SCRATCH_SIZE_ANNOTATION)
        .and_then(|value| quantity_bytes(&Quantity(value.clone())))
        .filter(|bytes| *bytes > 0)
        .unwrap_or(DEFAULT_SCRATCH_BYTES)
}

/// Identifiant de disque (vmd) du conteneur `name`.
pub fn disk_id(name: &str) -> String {
    format!("c-{name}")
}

pub fn pod_vm_spec(cri_config: &CriConfig, vm: PodVm<'_>) -> proto::VmSpec {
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
    let mut disks: Vec<proto::Disk> = vm
        .disks
        .iter()
        .map(|(name, path)| proto::Disk {
            id: disk_id(name),
            host_path: path.clone(),
            read_only: false,
        })
        .collect();
    if let Some(scratch) = vm.scratch {
        disks.push(proto::Disk {
            id: SCRATCH_DISK_ID.into(),
            host_path: scratch.into(),
            read_only: false,
        });
    }
    if let Some(tools) = &cri_config.guest_tools {
        disks.push(proto::Disk {
            id: "oasys-tools".into(),
            host_path: tools.display().to_string(),
            read_only: true,
        });
    }
    proto::VmSpec {
        id: vm.id.into(),
        cpus: vm.cpus,
        memory_mib: vm.memory_mib,
        kernel: cri_config.guest_kernel.display().to_string(),
        initfs: cri_config.guest_initfs.display().to_string(),
        mounts: vec![
            proto::Mount {
                host_path: cri_config.kubelet_root().display().to_string(),
                guest_path: GUEST_KUBELET_ROOT.into(),
                read_only: false,
            },
            proto::Mount {
                host_path: cri_config.pod_logs().display().to_string(),
                guest_path: GUEST_POD_LOGS.into(),
                read_only: true,
            },
            proto::Mount {
                host_path: cri_config.hostpaths().display().to_string(),
                guest_path: GUEST_HOSTPATHS.into(),
                read_only: false,
            },
            proto::Mount {
                host_path: cri_config.volumes().display().to_string(),
                guest_path: GUEST_VOLUMES.into(),
                read_only: false,
            },
        ],
        nics: vec![proto::Nic {
            name: "eth0".into(),
            network: "oasys-pods".into(),
            mac_address: String::new(),
            address_cidr: format!("{}/{}", vm.ip, vm.prefix_len),
            gateway: vm.gateway.to_string(),
        }],
        vsock_ports: vec![],
        labels,
        rosetta: vm.rosetta,
        disks,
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
        guest_os: proto::GuestOs::Linux as i32,
        boot: None,
        display: None,
    }
}

/// Port TCP de l'agent inspektor-gadget, joignable depuis l'hôte sur l'IP du pod.
pub const EBPF_AGENT_PORT: u16 = 7474;
/// Identifiant du processus de l'agent dans la VM.
pub const EBPF_PROCESS_ID: &str = "oasys-ebpf";

/// Agent eBPF opt-in (`oasys.dev/ebpf: gadget`) : `ig daemon` du disque d'outils, lancé à la
/// racine de la pod-vm (hors conteneur), journalisé avec les logs du pod.
pub fn ebpf_agent(
    cri_config: &CriConfig,
    vm_id: &str,
    ip: &str,
    config: &cri::PodSandboxConfig,
) -> Option<proto::ProcessSpec> {
    if config.annotations.get(EBPF_ANNOTATION).map(String::as_str) != Some("gadget") {
        return None;
    }
    cri_config.guest_tools.as_ref()?;
    let log_dir = cri_config
        .guest_to_host(&config.log_directory)
        .unwrap_or_else(|| cri_config.pod_logs());
    Some(proto::ProcessSpec {
        vm_id: vm_id.to_string(),
        process_id: EBPF_PROCESS_ID.into(),
        args: vec![
            "/run/oasys/tools/ig".into(),
            "daemon".into(),
            format!("--host=tcp://{ip}:{EBPF_AGENT_PORT}"),
        ],
        env: vec!["HOST_ROOT=/".into()],
        cwd: "/".into(),
        user: Some(proto::User::default()),
        log_path: log_dir.join("oasys-ebpf.log").display().to_string(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> cri::PodSandboxConfig {
        cri::PodSandboxConfig {
            metadata: Some(cri::PodSandboxMetadata {
                name: "web".into(),
                uid: "u1".into(),
                namespace: "default".into(),
                attempt: 0,
            }),
            hostname: "web".into(),
            ..Default::default()
        }
    }

    fn pod() -> Pod {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "web", "namespace": "default", "uid": "u1"},
            "spec": {
                "initContainers": [{"name": "migrate", "image": "busybox", "resources": {"limits": {"memory": "512Mi"}}}],
                "containers": [
                    {"name": "app", "image": "nginx:1.27", "resources": {"limits": {"memory": "256Mi", "cpu": "1500m"}}},
                    {"name": "sidecar", "image": "busybox", "resources": {"requests": {"memory": "64Mi", "cpu": "0.25"}}}
                ]
            }
        }))
        .expect("pod")
    }

    #[test]
    fn subpath_targets_are_read_from_the_pod() {
        let pod: Pod = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "m", "namespace": "o", "uid": "u"},
            "spec": {
                "initContainers": [{"name": "init", "image": "busybox",
                    "volumeMounts": [{"name": "data", "mountPath": "/d", "subPath": "a/b"}]}],
                "containers": [{"name": "mimir", "image": "mimir", "volumeMounts": [
                    {"name": "config", "mountPath": "/etc/mimir/mimir.yaml", "subPath": "mimir.yaml"},
                    {"name": "pg", "mountPath": "/pg", "subPath": "pgdata"},
                    {"name": "config", "mountPath": "/x", "subPath": "../etc"},
                    {"name": "config", "mountPath": "/y", "subPathExpr": "$(POD)"}
                ]}],
                "volumes": [
                    {"name": "config", "configMap": {"name": "c"}},
                    {"name": "data", "emptyDir": {}},
                    {"name": "pg", "persistentVolumeClaim": {"claimName": "pg-0"}}
                ]
            }
        }))
        .expect("pod");
        assert_eq!(
            subpath_target(&pod, "mimir", 0).expect("configMap"),
            SubPathTarget {
                volume: "config".into(),
                kind: SubPathVolume::Kubelet("kubernetes.io~configmap"),
                sub_path: "mimir.yaml".into(),
            }
        );
        assert_eq!(
            subpath_target(&pod, "mimir", 1).expect("pvc").kind,
            SubPathVolume::Claim("pg-0".into())
        );
        assert_eq!(
            subpath_target(&pod, "init", 0).expect("emptyDir").kind,
            SubPathVolume::EmptyDir
        );
        assert!(matches!(
            subpath_target(&pod, "mimir", 2),
            Err(CriError::InvalidArgument(_))
        ));
        assert!(matches!(
            subpath_target(&pod, "mimir", 3),
            Err(CriError::Unimplemented { .. })
        ));
        assert!(subpath_target(&pod, "mimir", 9).is_err());
        assert!(subpath_target(&pod, "ghost", 0).is_err());
    }

    #[test]
    fn empty_dirs_of_the_pod_are_prepared_on_the_scratch_disk() {
        let db: Pod = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "db", "namespace": "default", "uid": "u2"},
            "spec": {
                "containers": [{"name": "pg", "image": "postgres"}],
                "volumes": [
                    {"name": "scratch-data", "emptyDir": {}},
                    {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}},
                    {"name": "cfg", "configMap": {"name": "c"}}
                ]
            }
        }))
        .expect("pod");
        let dirs = empty_dirs_from_pod(&db);
        assert_eq!(
            dirs,
            [
                EmptyDir::on_disk("/empty-dir/scratch-data".into()),
                EmptyDir {
                    dir: "/empty-dir/shm".into(),
                    memory: true,
                    size_limit: Some(64 << 20),
                },
            ]
        );
        assert_eq!(dirs[0].tmpfs(), None);
        assert_eq!(
            dirs[1].tmpfs(),
            Some(proto::TmpfsMount {
                path: "/empty-dir/shm".into(),
                size_bytes: 64 << 20,
            })
        );
        assert!(empty_dirs_from_pod(&pod()).is_empty());
        assert_eq!(scratch_dir(".."), None);
    }

    #[test]
    fn host_namespaces_are_refused_but_privileged_pods_run_in_their_vm() {
        assert!(validate_sandbox(&config()).is_ok());
        let mut privileged = config();
        privileged.linux = Some(cri::LinuxPodSandboxConfig {
            security_context: Some(cri::LinuxSandboxSecurityContext {
                privileged: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(validate_sandbox(&privileged).is_ok());
        let mut sized = config();
        sized
            .annotations
            .insert(SCRATCH_SIZE_ANNOTATION.into(), "50Gi".into());
        assert_eq!(scratch_capacity(&sized), 50 << 30);
        assert_eq!(scratch_capacity(&config()), DEFAULT_SCRATCH_BYTES);
        let mut host_net = config();
        host_net.linux = Some(cri::LinuxPodSandboxConfig {
            security_context: Some(cri::LinuxSandboxSecurityContext {
                namespace_options: Some(cri::NamespaceOption {
                    network: cri::NamespaceMode::Node as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            matches!(validate_sandbox(&host_net), Err(CriError::InvalidArgument(m)) if m.contains("hostNetwork"))
        );
        assert!(validate_sandbox(&cri::PodSandboxConfig::default()).is_err());
    }

    #[test]
    fn pod_plan_and_vm_size() {
        let planned = plan_from_pod(&pod());
        assert_eq!(
            planned.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            ["migrate", "app", "sidecar"]
        );
        assert_eq!(planned[1].cpu_millis, 1500);
        assert_eq!(planned[2].memory_bytes, 64 * 1024 * 1024);
        let (cpus, memory) = vm_size(&config(), &planned);
        assert_eq!(cpus, 2);
        assert_eq!(
            memory,
            512 + pod_vm_overhead_mib(512),
            "l'init (512Mi) dépasse la somme applicative (320Mi)"
        );
    }

    #[test]
    fn kubelet_pod_resources_take_precedence() {
        let mut c = config();
        c.linux = Some(cri::LinuxPodSandboxConfig {
            resources: Some(cri::LinuxContainerResources {
                memory_limit_in_bytes: 1024 * 1024 * 1024,
                cpu_quota: 50_000,
                cpu_period: 100_000,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(vm_size(&c, &[]), (1, 1024 + pod_vm_overhead_mib(1024)));
        assert_eq!(
            vm_size(&config(), &[]).1,
            DEFAULT_CONTAINER_MEMORY_MIB + pod_vm_overhead_mib(DEFAULT_CONTAINER_MEMORY_MIB)
        );
    }

    #[test]
    fn annotation_fallback() {
        let annotations = HashMap::from([(
            IMAGES_ANNOTATION.to_string(),
            "app=nginx:1.27, side = busybox".to_string(),
        )]);
        let planned = plan_from_annotation(&annotations);
        assert_eq!(
            planned[1],
            PlannedContainer {
                name: "side".into(),
                image: "busybox".into(),
                memory_bytes: 128 * 1024 * 1024,
                cpu_millis: 0,
                init: false
            }
        );
    }

    #[test]
    fn vm_spec_shares_kubelet_paths_and_labels_the_vm() {
        let cri_config = CriConfig {
            cri_socket: "/c".into(),
            vmd_socket: "/v".into(),
            state_dir: "/s".into(),
            guest_kernel: "/k".into(),
            guest_initfs: "/i".into(),
            guest_tools: Some("/t.ext4".into()),
            pod_subnet: "10.244.0.0/16".parse().expect("cidr"),
            cluster_dns: vec!["10.96.0.10".into()],
            registry_mirror: None,
            streaming_addr: "10.244.0.1:10010".parse().expect("addr"),
            metrics_addr: "127.0.0.1:9465".parse().expect("addr"),
            kubeconfig_context: None,
            darwin_runtime: None,
            node_name: "oasys-node".into(),
            windows_vms: 2,
        };
        let disks = BTreeMap::from([(
            "app".to_string(),
            "/s/images/containers/sb/app.ext4".to_string(),
        )]);
        let spec = pod_vm_spec(
            &cri_config,
            PodVm {
                id: "sb",
                config: &config(),
                ip: Ipv4Addr::new(10, 244, 0, 5),
                prefix_len: 16,
                gateway: Ipv4Addr::new(10, 244, 0, 1),
                cpus: 1,
                memory_mib: 176,
                disks: &disks,
                scratch: Some("/s/images/containers/sb/scratch.ext4"),
                rosetta: false,
            },
        );
        assert_eq!(spec.labels.get(VM_LABEL).map(String::as_str), Some("true"));
        assert_eq!(spec.mounts[0].guest_path, "/var/lib/kubelet");
        assert_eq!(spec.mounts[0].host_path, "/s/kubelet");
        assert_eq!(spec.nics[0].address_cidr, "10.244.0.5/16");
        assert_eq!(
            spec.disks.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            ["c-app", SCRATCH_DISK_ID, "oasys-tools"]
        );
        assert_eq!(spec.dns_servers, ["10.96.0.10"]);
        assert!(
            spec.mounts
                .iter()
                .any(|m| m.guest_path == GUEST_VOLUMES && m.host_path == "/s/volumes")
        );

        assert!(ebpf_agent(&cri_config, "sb", "10.244.0.5", &config()).is_none());
        let mut opted_in = config();
        opted_in
            .annotations
            .insert(EBPF_ANNOTATION.into(), "gadget".into());
        let agent = ebpf_agent(&cri_config, "sb", "10.244.0.5", &opted_in).expect("agent");
        assert!(
            agent.container_id.is_empty(),
            "l'agent tourne à la racine de la VM"
        );
        assert_eq!(
            agent.args,
            [
                "/run/oasys/tools/ig",
                "daemon",
                "--host=tcp://10.244.0.5:7474"
            ]
        );
        let without_tools = CriConfig {
            guest_tools: None,
            ..cri_config
        };
        assert!(ebpf_agent(&without_tools, "sb", "10.244.0.5", &opted_in).is_none());
    }
}
