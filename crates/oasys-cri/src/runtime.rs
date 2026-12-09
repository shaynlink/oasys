use crate::config::{CriConfig, VM_LABEL};
use crate::error::{CriError, Result, io};
use crate::kube_pods::{auth_for, fetch_pod};
use crate::plan::{
    PlannedContainer, PodVm, ebpf_agent, plan_from_annotation, pod_vm_spec, validate_sandbox,
    vm_size,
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

    /// Crée et démarre la pod-vm avec tous les disques déjà préparés (puis l'agent eBPF demandé).
    pub(crate) async fn boot_vm(
        &self,
        record: &mut SandboxRecord,
        config: &cri::PodSandboxConfig,
        planned: &[PlannedContainer],
    ) -> Result<()> {
        let (cpus, memory_mib) = vm_size(config, planned);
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
                rosetta: record.rosetta,
            },
        );
        self.vmd.create_vm(spec).await?;
        self.vmd.start_vm(&record.id).await?;
        if let Some(spec) = ebpf_agent(&self.config, &record.id, record.ip.as_str(), config) {
            self.vmd.spawn(spec).await?;
        }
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
        let id = new_id();
        let _guard = self.lock(&id).await;
        let ip = self.ipam.allocate(&id)?;
        match self
            .boot_sandbox(&id, &config, ip.to_string(), runtime_handler)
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
    ) -> Result<()> {
        let metadata = config.metadata.clone().unwrap_or_default();
        let info = match &self.kube {
            Some(client) => {
                match fetch_pod(client, &metadata.namespace, &metadata.name, &metadata.uid).await {
                    Ok(info) => info,
                    Err(error) => {
                        tracing::warn!(%error, pod = %metadata.name, "Pod illisible dans l'API, repli sur l'annotation");
                        None
                    }
                }
            }
            None => None,
        };
        let (planned, auths) = match info {
            Some(info) => (info.planned, info.auths),
            None => (plan_from_annotation(&config.annotations), vec![]),
        };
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
        };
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
            self.boot_vm(&mut record, config, &planned).await?;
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

    /// Réaligne l'état persisté sur les VM réelles au démarrage (I5).
    pub async fn recover(self: &Arc<Self>) -> Result<()> {
        let vms = self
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
            .collect::<Vec<_>>();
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
        self.state
            .sandboxes()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.state == SandboxState::Ready && s.booted)
            .filter_map(|s| {
                Some(oasys_net::LocalPod {
                    ip: s.ip.parse().ok()?,
                    sandbox_id: s.id,
                    namespace: s.namespace,
                    name: s.name,
                })
            })
            .collect()
    }

    async fn apply_ruleset(
        &self,
        sandbox_id: &str,
        ruleset: String,
    ) -> std::result::Result<(), String> {
        let request = proto::ConfigureNetworkRequest {
            vm_id: sandbox_id.into(),
            nft_ruleset: ruleset,
            ..Default::default()
        };
        self.vmd.configure_network(request).await.map_err(|e| {
            tracing::warn!(sandbox = %sandbox_id, error = %e, "ruleset nftables non appliqué");
            e.to_string()
        })
    }
}
