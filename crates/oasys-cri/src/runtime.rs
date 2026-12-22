use crate::config::{CriConfig, GUEST_SCRATCH, SCRATCH_DISK_ID, VM_LABEL};
use crate::error::{CriError, Result, io};
use crate::guest::{ForeignVm, GuestKind, foreign_size, foreign_vm_spec, validate_plan};
use crate::kube_pods::{auth_for, fetch_pod};
use crate::plan::{
    EmptyDir, PlannedContainer, PodVm, ebpf_agent, plan_from_annotation, pod_vm_spec,
    scratch_capacity, validate_sandbox, vm_size,
};
use crate::reconcile::{VmObservation, reconcile};
use crate::state::{ContainerState, SandboxRecord, SandboxState, StateStore};
use crate::streaming::Sessions;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_cri_state::CriStore;
use oasys_image::{Ext4Builder, ImageRecord, ImageReference, ImageStore, Puller, RegistryAuth};
use oasys_net::Ipam;
use oasys_vmd_client::{VmdClient, proto};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

pub fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Identifiant CRI : 64 caractères hexadécimaux.
pub fn new_id() -> String {
    rand::random::<[u8; 32]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Construit les rootfs ext4 via `oasys-vmd` (formatter ext4 de Containerization).
pub struct VmdExt4Builder {
    pub vmd: VmdClient,
}

impl Ext4Builder for VmdExt4Builder {
    async fn build(
        &self,
        layers: Vec<(PathBuf, String)>,
        output: PathBuf,
        capacity_bytes: u64,
    ) -> std::result::Result<(), String> {
        let request = proto::BuildRootfsRequest {
            layers: layers
                .into_iter()
                .map(|(path, media_type)| proto::Layer {
                    path: path.display().to_string(),
                    media_type,
                })
                .collect(),
            output_path: output.display().to_string(),
            capacity_bytes,
            directories: vec![],
        };
        self.vmd
            .build_rootfs(request)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Cœur d'oasys-cri : état persisté, images, IPAM et pilotage d'oasys-vmd.
pub struct Runtime {
    pub config: CriConfig,
    pub vmd: VmdClient,
    pub state: StateStore,
    pub images: ImageStore,
    pub puller: Puller,
    pub ipam: Ipam,
    pub kube: Option<kube::Client>,
    pub events: broadcast::Sender<cri::ContainerEventResponse>,
    pub sessions: Sessions,
    pub(crate) cpu_samples: Mutex<HashMap<String, (i64, u64)>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    builder: VmdExt4Builder,
}

impl Runtime {
    pub fn new(config: CriConfig, vmd: VmdClient, kube: Option<kube::Client>) -> Result<Arc<Self>> {
        for dir in [
            config.state_dir.clone(),
            config.kubelet_root(),
            config.pod_logs(),
            config.hostpaths(),
            config.volumes(),
        ] {
            std::fs::create_dir_all(&dir).map_err(io(dir.display()))?;
        }
        let store = Arc::new(CriStore::open(&config.state_file())?);
        let images = ImageStore::new(config.images(), store.clone())?;
        let puller = Puller::new(images.clone(), config.registry_mirror.clone());
        let ipam = Ipam::new(config.pod_subnet, store.clone());
        let (events, _) = broadcast::channel(256);
        Ok(Arc::new(Self {
            sessions: Sessions::new(config.streaming_addr),
            builder: VmdExt4Builder { vmd: vmd.clone() },
            state: StateStore::new(store),
            config,
            vmd,
            images,
            puller,
            ipam,
            kube,
            events,
            cpu_samples: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
        }))
    }

    /// Verrou sérialisant les opérations sur un même sandbox.
    pub(crate) async fn lock(&self, sandbox_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(sandbox_id.to_string())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    fn forget_lock(&self, sandbox_id: &str) {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(sandbox_id);
    }

    pub(crate) fn sandbox(&self, id: &str) -> Result<SandboxRecord> {
        self.state.sandbox(id)?.ok_or_else(|| CriError::NotFound {
            kind: "sandbox",
            id: id.into(),
        })
    }

    /// Image présente dans le store, téléchargée sinon.
    pub(crate) async fn ensure_image(
        &self,
        image: &str,
        auths: &[(String, RegistryAuth)],
    ) -> Result<ImageRecord> {
        if let Some(record) = self.images.resolve(image)? {
            return Ok(record);
        }
        let reference = ImageReference::parse(image)?;
        Ok(self
            .puller
            .pull(&reference, &auth_for(auths, &reference.registry))
            .await?)
    }

    /// Rootfs de l'image construit (une fois) puis cloné pour le conteneur `name` du sandbox.
    pub(crate) async fn prepare_disk(
        &self,
        sandbox_id: &str,
        name: &str,
        image: &ImageRecord,
    ) -> Result<String> {
        self.images.ensure_rootfs(image, &self.builder).await?;
        Ok(self
            .images
            .clone_rootfs(image, sandbox_id, name)?
            .display()
            .to_string())
    }

    /// Disque ext4 vide (creux) qui porte les emptyDir du pod (ADR-009).
    async fn prepare_scratch(
        &self,
        sandbox_id: &str,
        config: &cri::PodSandboxConfig,
        empty_dirs: &[EmptyDir],
    ) -> Result<String> {
        let path = self.images.sandbox_dir(sandbox_id).join("scratch.ext4");
        let response = self
            .vmd
            .build_rootfs(proto::BuildRootfsRequest {
                layers: vec![],
                output_path: path.display().to_string(),
                capacity_bytes: scratch_capacity(config),
                directories: empty_dirs.iter().map(|dir| dir.dir.clone()).collect(),
            })
            .await?;
        Ok(response.output_path)
    }

    /// Crée et démarre la pod-vm avec tous les disques déjà préparés (puis l'agent eBPF demandé).
    /// `empty_dirs` : emptyDir à créer sur le disque scratch (tmpfs par-dessus si en mémoire).
    pub(crate) async fn boot_vm(
        &self,
        record: &mut SandboxRecord,
        config: &cri::PodSandboxConfig,
        planned: &[PlannedContainer],
        empty_dirs: &[EmptyDir],
    ) -> Result<()> {
        let (cpus, memory_mib) = vm_size(config, planned);
        let scratch = self.prepare_scratch(&record.id, config, empty_dirs).await?;
        let ip = record.ip.parse().map_err(|_| {
            CriError::FailedPrecondition(format!("IP de sandbox invalide: {}", record.ip))
        })?;
        let spec = pod_vm_spec(
            &self.config,
            PodVm {
                id: &record.id,
                config,
                ip,
                prefix_len: self.ipam.subnet().prefix_len(),
                gateway: self.ipam.gateway(),
                cpus,
                memory_mib,
                disks: &record.disks,
                scratch: Some(scratch.as_str()),
                rosetta: record.rosetta,
            },
        );
        self.vmd.create_vm(spec).await?;
        self.vmd.start_vm(&record.id).await?;
        self.vmd
            .mount_rootfs(proto::MountRootfsRequest {
                vm_id: record.id.clone(),
                container_id: SCRATCH_DISK_ID.into(),
                disk_id: SCRATCH_DISK_ID.into(),
                target: GUEST_SCRATCH.into(),
                tmpfs: empty_dirs.iter().filter_map(EmptyDir::tmpfs).collect(),
            })
            .await?;
        if let Some(spec) = ebpf_agent(&self.config, &record.id, record.ip.as_str(), config) {
            self.vmd.spawn(spec).await?;
        }
        record.booted = true;
        record.cpus = cpus;
        record.memory_mib = memory_mib;
        Ok(())
    }

    /// Crée et démarre la VM (ou le conteneur Darwin) d'un pod non Linux : un seul conteneur,
    /// disque et NVRAM clonés depuis l'image, pas de disque scratch ni de montage (ADR-010).
    pub(crate) async fn boot_foreign(
        &self,
        record: &mut SandboxRecord,
        config: &cri::PodSandboxConfig,
        planned: &PlannedContainer,
        image: &ImageRecord,
    ) -> Result<()> {
        let kind = record.guest;
        kind.check_image(image)?;
        let (cpus, memory_mib) = foreign_size(config, std::slice::from_ref(planned), image);
        let images = self.images.clone();
        let owned = image.clone();
        let sandbox_id = record.id.clone();
        let name = planned.name.clone();
        let run_as = self
            .config
            .darwin_runtime
            .as_ref()
            .and_then(|d| d.run_as.clone())
            .unwrap_or_default();
        // Décompression du disque (plusieurs Gio à la première utilisation) hors du runtime async.
        let (disk, boot) = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok(match kind {
                GuestKind::MacOs | GuestKind::Windows => {
                    let files = images.clone_vm(&owned, &sandbox_id)?;
                    let disk = files.disk.display().to_string();
                    let nvram = files.nvram.display().to_string();
                    let boot = if kind == GuestKind::MacOs {
                        proto::vm_spec::Boot::Macos(proto::MacOsBoot {
                            disk: disk.clone(),
                            nvram,
                            hardware_model: owned
                                .vm
                                .as_ref()
                                .map(|vm| vm.hardware_model.clone())
                                .unwrap_or_default(),
                            machine_identifier: String::new(),
                        })
                    } else {
                        proto::vm_spec::Boot::Uefi(proto::UefiBoot {
                            disk: disk.clone(),
                            firmware_vars: nvram,
                            config_disk: String::new(),
                        })
                    };
                    (disk, boot)
                }
                GuestKind::Darwin => {
                    let root = images
                        .clone_darwin_root(&owned, &sandbox_id, &name)?
                        .display()
                        .to_string();
                    let boot = proto::vm_spec::Boot::Darwin(proto::DarwinHost {
                        root: root.clone(),
                        sandbox: true,
                        run_as,
                    });
                    (root, boot)
                }
                GuestKind::Linux => {
                    return Err(CriError::FailedPrecondition(
                        "pod Linux démarré comme invité non Linux".into(),
                    ));
                }
            })
        })
        .await
        .map_err(|e| CriError::FailedPrecondition(format!("préparation de la VM : {e}")))??;
        let ip = record.ip.parse().map_err(|_| {
            CriError::FailedPrecondition(format!("IP de sandbox invalide: {}", record.ip))
        })?;
        let spec = foreign_vm_spec(
            &self.config,
            ForeignVm {
                id: &record.id,
                config,
                kind,
                ip,
                prefix_len: self.ipam.subnet().prefix_len(),
                gateway: self.ipam.gateway(),
                cpus,
                memory_mib,
                boot,
            },
        );
        self.vmd.create_vm(spec).await?;
        self.vmd.start_vm(&record.id).await?;
        record.disks.insert(planned.name.clone(), disk);
        record
            .planned_images
            .insert(planned.name.clone(), image.id.clone());
        record.booted = true;
        record.cpus = cpus;
        record.memory_mib = memory_mib;
        Ok(())
    }

    pub async fn run_sandbox(
        &self,
        config: cri::PodSandboxConfig,
        runtime_handler: String,
    ) -> Result<String> {
        validate_sandbox(&config)?;
        let guest = GuestKind::from_handler(&runtime_handler, &self.config)?;
        let id = new_id();
        let _guard = self.lock(&id).await;
        // Runtime Darwin : réseau de l'hôte, l'IP du pod est la passerelle (ADR-012).
        let ip = match guest {
            GuestKind::Darwin => self.ipam.gateway(),
            _ => self.ipam.allocate(&id)?,
        };
        match self
            .boot_sandbox(&id, &config, ip.to_string(), runtime_handler, guest)
            .await
        {
            Ok(()) => Ok(id),
            Err(error) => {
                tracing::warn!(sandbox = %id, %error, "échec de RunPodSandbox, nettoyage");
                let _ = self.vmd.delete_vm(&id).await;
                let _ = self.images.remove_sandbox(&id);
                let _ = self.ipam.release(&id);
                let _ = self.state.delete_sandbox(&id);
                Err(error)
            }
        }
    }

    async fn boot_sandbox(
        &self,
        id: &str,
        config: &cri::PodSandboxConfig,
        ip: String,
        runtime_handler: String,
        guest: GuestKind,
    ) -> Result<()> {
        let metadata = config.metadata.clone().unwrap_or_default();
        // API configurée mais injoignable : échec (Unavailable), le kubelet réessaie. Le repli
        // sur l'annotation démarrerait la pod-vm sans les conteneurs qu'elle ne nomme pas, et
        // une pod-vm ne reçoit pas de conteneur à chaud (ADR-003).
        let info = match &self.kube {
            Some(client) => {
                fetch_pod(client, &metadata.namespace, &metadata.name, &metadata.uid).await?
            }
            None => None,
        };
        let (planned, auths, empty_dirs) = match info {
            Some(info) => (info.planned, info.auths, info.empty_dirs),
            None => (plan_from_annotation(&config.annotations), vec![], vec![]),
        };
        validate_plan(guest, &planned)?;
        let mut record = SandboxRecord {
            id: id.into(),
            name: metadata.name.clone(),
            namespace: metadata.namespace.clone(),
            uid: metadata.uid.clone(),
            attempt: metadata.attempt,
            labels: config.labels.clone().into_iter().collect(),
            annotations: config.annotations.clone().into_iter().collect(),
            runtime_handler,
            log_directory: config.log_directory.clone(),
            hostname: if config.hostname.is_empty() {
                metadata.name.clone()
            } else {
                config.hostname.clone()
            },
            ip,
            state: SandboxState::Ready,
            created_at_ns: now_ns(),
            disks: BTreeMap::new(),
            planned_images: BTreeMap::new(),
            booted: false,
            rosetta: false,
            cpus: 0,
            memory_mib: 0,
            guest,
        };
        if !guest.is_linux() {
            if let Some(container) = planned.first() {
                let image = self.ensure_image(&container.image, &auths).await?;
                self.boot_foreign(&mut record, config, container, &image)
                    .await?;
            }
            self.state.put_sandbox(&record)?;
            tracing::info!(sandbox = %id, guest = ?guest, booted = record.booted, "sandbox prêt");
            return Ok(());
        }
        for container in &planned {
            let image = self.ensure_image(&container.image, &auths).await?;
            let disk = self.prepare_disk(id, &container.name, &image).await?;
            record.disks.insert(container.name.clone(), disk);
            record
                .planned_images
                .insert(container.name.clone(), image.id.clone());
            record.rosetta |= image.needs_rosetta();
        }
        if !planned.is_empty() {
            self.boot_vm(&mut record, config, &planned, &empty_dirs)
                .await?;
        }
        self.state.put_sandbox(&record)?;
        tracing::info!(sandbox = %id, pod = %format!("{}/{}", record.namespace, record.name), booted = record.booted, "sandbox prêt");
        Ok(())
    }

    /// Arrête tous les conteneurs et la VM ; libère l'IP. Idempotent.
    pub async fn stop_sandbox(&self, id: &str) -> Result<()> {
        let Some(mut record) = self.state.sandbox(id)? else {
            return Ok(());
        };
        let _guard = self.lock(id).await;
        for container in self
            .state
            .containers()?
            .into_iter()
            .filter(|c| c.sandbox_id == id)
        {
            if matches!(
                container.state,
                ContainerState::Running | ContainerState::Created
            ) {
                let was_running = container.state == ContainerState::Running;
                let updated = self.state.update_container(&container.id, |c| {
                    c.state = ContainerState::Exited;
                    c.finished_at_ns = now_ns();
                    if was_running {
                        c.exit_code = 137;
                        c.reason = "PodStopped".into();
                    }
                })?;
                if let Some(updated) = updated {
                    self.emit(&updated, cri::ContainerEventType::ContainerStoppedEvent);
                }
            }
        }
        if record.booted {
            match self.vmd.stop_vm(id, 10).await {
                Ok(_) => {}
                Err(error) if error.is_not_found() => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.ipam.release(id)?;
        record.state = SandboxState::NotReady;
        self.state.put_sandbox(&record)?;
        Ok(())
    }

    /// Supprime VM, disques, conteneurs et état. Idempotent.
    pub async fn remove_sandbox(&self, id: &str) -> Result<()> {
        let Some(record) = self.state.sandbox(id)? else {
            return Ok(());
        };
        if record.state == SandboxState::Ready {
            self.stop_sandbox(id).await?;
        }
        let _guard = self.lock(id).await;
        for container in self
            .state
            .containers()?
            .into_iter()
            .filter(|c| c.sandbox_id == id)
        {
            self.state.delete_container(&container.id)?;
            self.emit(&container, cri::ContainerEventType::ContainerDeletedEvent);
        }
        match self.vmd.delete_vm(id).await {
            Ok(_) => {}
            Err(error) if error.is_not_found() => {}
            Err(error) => return Err(error.into()),
        }
        self.images.remove_sandbox(id)?;
        self.ipam.release(id)?;
        self.state.delete_sandbox(id)?;
        drop(_guard);
        self.forget_lock(id);
        Ok(())
    }

    /// VM de pods connues d'oasys-vmd et leur état réel.
    async fn observe_vms(&self) -> Result<Vec<VmObservation>> {
        Ok(self
            .vmd
            .list_vms(HashMap::from([(VM_LABEL.to_string(), "true".to_string())]))
            .await?
            .into_iter()
            .filter_map(|vm| {
                let spec = vm.spec?;
                Some(VmObservation {
                    id: spec.id,
                    running: vm.state == proto::VmState::Running as i32,
                })
            })
            .collect())
    }

    /// Passe NOTREADY les sandboxes dont la VM s'est arrêtée sans `StopPodSandbox` (processus
    /// Virtualization tué par macOS, par exemple). Sans cela, le kubelet recrée sans fin les
    /// conteneurs dans une VM morte au lieu de recréer le pod. Renvoie les sandboxes perdues.
    pub async fn retire_lost_sandboxes(&self) -> Result<Vec<String>> {
        // Les sandboxes sont lues avant les VM : une VM démarrée entre les deux n'est pas perdue.
        let sandboxes = self.state.sandboxes()?;
        let candidates = reconcile(&sandboxes, &[], &self.observe_vms().await?).mark_not_ready;
        let mut lost = Vec::new();
        for id in candidates {
            let _guard = self.lock(&id).await;
            // Un arrêt ou une suppression a pu se terminer pendant l'attente du verrou.
            let Some(mut record) = self.state.sandbox(&id)? else {
                continue;
            };
            let vms = self.observe_vms().await?;
            if reconcile(std::slice::from_ref(&record), &[], &vms)
                .mark_not_ready
                .is_empty()
            {
                continue;
            }
            for container in self.state.containers()?.into_iter().filter(|c| {
                c.sandbox_id == id
                    && matches!(c.state, ContainerState::Running | ContainerState::Created)
            }) {
                let updated = self.state.update_container(&container.id, |c| {
                    c.state = ContainerState::Exited;
                    c.finished_at_ns = now_ns();
                    c.exit_code = 255;
                    c.reason = "Unknown".into();
                    c.message = "VM du pod arrêtée de façon inattendue".into();
                })?;
                if let Some(updated) = updated {
                    self.emit(&updated, cri::ContainerEventType::ContainerStoppedEvent);
                }
            }
            self.ipam.release(&id)?;
            record.state = SandboxState::NotReady;
            self.state.put_sandbox(&record)?;
            tracing::warn!(sandbox = %id, pod = %format!("{}/{}", record.namespace, record.name), "VM du pod arrêtée de façon inattendue, sandbox à recréer");
            lost.push(id);
        }
        Ok(lost)
    }

    /// Réaligne l'état persisté sur les VM réelles au démarrage (I5).
    pub async fn recover(self: &Arc<Self>) -> Result<()> {
        let vms = self.observe_vms().await?;
        let plan = reconcile(&self.state.sandboxes()?, &self.state.containers()?, &vms);
        for id in &plan.delete_vms {
            tracing::info!(vm = %id, "VM orpheline supprimée");
            let _ = self.vmd.delete_vm(id).await;
        }
        for id in &plan.mark_not_ready {
            if let Some(mut record) = self.state.sandbox(id)? {
                record.state = SandboxState::NotReady;
                self.state.put_sandbox(&record)?;
                self.ipam.release(id)?;
            }
        }
        for id in &plan.mark_exited {
            self.state.update_container(id, |c| {
                c.state = ContainerState::Exited;
                c.finished_at_ns = now_ns();
                c.exit_code = 255;
                c.reason = "Unknown".into();
                c.message = "VM du pod disparue pendant l'arrêt d'oasys-cri".into();
            })?;
        }
        for id in &plan.rewatch {
            if let Some(container) = self.state.container(id)? {
                self.watch_exit(container);
            }
        }
        tracing::info!(
            orphan_vms = plan.delete_vms.len(),
            lost_sandboxes = plan.mark_not_ready.len(),
            rewatched = plan.rewatch.len(),
            "réconciliation terminée"
        );
        Ok(())
    }
}

impl oasys_net::PodVmTarget for Runtime {
    fn local_pods(&self) -> Vec<oasys_net::LocalPod> {
        let nft = self.config.guest_tools.is_some();
        self.state
            .sandboxes()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.state == SandboxState::Ready && s.booted)
            // Sans disque d'outils, pas de `nft` dans les pod-VM Linux.
            .filter(|s| nft || !s.guest.is_linux())
            .filter_map(|s| {
                Some(oasys_net::LocalPod {
                    ip: s.ip.parse().ok()?,
                    sandbox_id: s.id,
                    namespace: s.namespace,
                    name: s.name,
                    guest: s.guest.network(),
                })
            })
            .collect()
    }

    async fn apply_rules(
        &self,
        sandbox_id: &str,
        rules: oasys_net::PodRules,
    ) -> std::result::Result<(), String> {
        let mut request = proto::ConfigureNetworkRequest {
            vm_id: sandbox_id.into(),
            ..Default::default()
        };
        match rules {
            oasys_net::PodRules::Nftables(ruleset) => request.nft_ruleset = ruleset,
            oasys_net::PodRules::Pf(ruleset) => request.pf_ruleset = ruleset,
            oasys_net::PodRules::Windows {
                proxies,
                dns_servers,
            } => {
                request.port_proxies = proxies
                    .into_iter()
                    .map(|p| proto::PortProxy {
                        listen_address: p.listen.to_string(),
                        listen_port: p.listen_port.into(),
                        connect_address: p.connect.to_string(),
                        connect_port: p.connect_port.into(),
                    })
                    .collect();
                request.dns_servers = dns_servers.iter().map(ToString::to_string).collect();
            }
        }
        self.vmd.configure_network(request).await.map_err(|e| {
            tracing::warn!(sandbox = %sandbox_id, error = %e, "règles réseau non appliquées");
            e.to_string()
        })
    }
}
