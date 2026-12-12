use crate::error::{CriError, Result, io};
use crate::kube_pods::{claim_volume, get_pod};
use crate::plan::{PlannedContainer, SubPathVolume, disk_id, subpath_target};
use crate::process::{
    ContainerProcess, container_mounts, container_process, exec_process, rootfs_target,
    stop_signal, subpath_ref, subpath_source,
};
use crate::runtime::{Runtime, new_id, now_ns};
use crate::state::{ContainerRecord, ContainerState, MountRecord, SandboxRecord, SandboxState};
use base64::Engine;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_vmd_client::proto;
use prost::Message;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Délai entre deux tentatives d'attente de sortie quand le transport vers oasys-vmd est coupé.
const WAIT_RETRY_DELAY: Duration = Duration::from_secs(1);

fn encode_process(spec: &proto::ProcessSpec) -> String {
    base64::engine::general_purpose::STANDARD.encode(spec.encode_to_vec())
}

pub(crate) fn decode_process(record: &ContainerRecord) -> Result<proto::ProcessSpec> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&record.process)
        .map_err(|e| {
            CriError::FailedPrecondition(format!(
                "spécification du conteneur {} corrompue: {e}",
                record.id
            ))
        })?;
    proto::ProcessSpec::decode(bytes.as_slice()).map_err(|e| {
        CriError::FailedPrecondition(format!(
            "spécification du conteneur {} corrompue: {e}",
            record.id
        ))
    })
}

fn process_ref(record: &ContainerRecord) -> proto::ProcessRef {
    proto::ProcessRef {
        vm_id: record.sandbox_id.clone(),
        process_id: record.id.clone(),
        container_id: record.id.clone(),
    }
}

pub(crate) fn to_cri_container(record: &ContainerRecord) -> cri::Container {
    cri::Container {
        id: record.id.clone(),
        pod_sandbox_id: record.sandbox_id.clone(),
        metadata: Some(cri::ContainerMetadata {
            name: record.name.clone(),
            attempt: record.attempt,
        }),
        image: Some(cri::ImageSpec {
            image: record.image.clone(),
            ..Default::default()
        }),
        image_ref: record.image_ref.clone(),
        state: record.state.to_cri() as i32,
        created_at: record.created_at_ns,
        labels: record.labels.clone().into_iter().collect(),
        annotations: record.annotations.clone().into_iter().collect(),
        image_id: record.image_id.clone(),
    }
}

pub(crate) fn to_cri_status(record: &ContainerRecord) -> cri::ContainerStatus {
    cri::ContainerStatus {
        id: record.id.clone(),
        metadata: Some(cri::ContainerMetadata {
            name: record.name.clone(),
            attempt: record.attempt,
        }),
        state: record.state.to_cri() as i32,
        created_at: record.created_at_ns,
        started_at: record.started_at_ns,
        finished_at: record.finished_at_ns,
        exit_code: record.exit_code,
        image: Some(cri::ImageSpec {
            image: record.image.clone(),
            ..Default::default()
        }),
        image_ref: record.image_ref.clone(),
        reason: record.reason.clone(),
        message: record.message.clone(),
        labels: record.labels.clone().into_iter().collect(),
        annotations: record.annotations.clone().into_iter().collect(),
        mounts: record
            .mounts
            .iter()
            .map(|m| cri::Mount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                ..Default::default()
            })
            .collect(),
        log_path: record.log_path.clone(),
        resources: Some(cri::ContainerResources {
            linux: Some(cri::LinuxContainerResources {
                memory_limit_in_bytes: record.memory_limit_bytes,
                cpu_quota: record.cpu_quota,
                cpu_period: record.cpu_period,
                cpu_shares: record.cpu_shares,
                ..Default::default()
            }),
            ..Default::default()
        }),
        image_id: record.image_id.clone(),
        ..Default::default()
    }
}

fn labels_match(
    labels: &std::collections::BTreeMap<String, String>,
    selector: &std::collections::HashMap<String, String>,
) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

impl Runtime {
    pub(crate) fn emit(&self, record: &ContainerRecord, kind: cri::ContainerEventType) {
        let sandbox = self.state.sandbox(&record.sandbox_id).ok().flatten();
        let event = cri::ContainerEventResponse {
            container_id: record.id.clone(),
            container_event_type: kind as i32,
            created_at: now_ns(),
            pod_sandbox_status: sandbox.as_ref().map(|s| self.sandbox_status_of(s)),
            containers_statuses: vec![to_cri_status(record)],
        };
        let _ = self.events.send(event);
    }

    fn container(&self, id: &str) -> Result<ContainerRecord> {
        self.state.container(id)?.ok_or_else(|| CriError::NotFound {
            kind: "conteneur",
            id: id.into(),
        })
    }

    /// Sources des montages `subPath` (ADR-016), relues dans le Pod et ses PVC : le bind du
    /// kubelet reste dans la node-vm.
    async fn resolve_subpaths(
        &self,
        sandbox: &SandboxRecord,
        mounts: &[cri::Mount],
    ) -> Result<HashMap<String, proto::ProcessMount>> {
        let refs: Vec<_> = mounts
            .iter()
            .filter_map(|m| subpath_ref(&m.host_path).map(|r| (m.host_path.clone(), r)))
            .collect();
        if refs.is_empty() {
            return Ok(HashMap::new());
        }
        let client = self.kube.as_ref().ok_or_else(|| {
            CriError::FailedPrecondition("montage subPath sans API Kubernetes (ADR-016)".into())
        })?;
        let pod = get_pod(client, &sandbox.namespace, &sandbox.name, &sandbox.uid)
            .await?
            .ok_or_else(|| CriError::NotFound {
                kind: "Pod",
                id: format!("{}/{}", sandbox.namespace, sandbox.name),
            })?;
        let mut resolved = HashMap::new();
        for (host_path, reference) in refs {
            let target = subpath_target(&pod, &reference.container, reference.index)?;
            if reference.pod_uid != sandbox.uid || target.volume != reference.volume {
                return Err(CriError::InvalidArgument(format!(
                    "montage subPath {host_path} étranger au Pod {}",
                    sandbox.name
                )));
            }
            let pv = match &target.kind {
                SubPathVolume::Claim(claim) => {
                    claim_volume(client, &sandbox.namespace, claim).await?
                }
                _ => None,
            };
            resolved.insert(
                host_path,
                subpath_source(&reference.pod_uid, &target, pv.as_deref())?,
            );
        }
        Ok(resolved)
    }

    pub async fn create_container(&self, request: cri::CreateContainerRequest) -> Result<String> {
        let mut sandbox = self.sandbox(&request.pod_sandbox_id)?;
        if sandbox.state != SandboxState::Ready {
            return Err(CriError::FailedPrecondition(format!(
                "sandbox {} non prêt",
                sandbox.id
            )));
        }
        let config = request
            .config
            .ok_or_else(|| CriError::InvalidArgument("config du conteneur manquante".into()))?;
        let metadata = config
            .metadata
            .clone()
            .ok_or_else(|| CriError::InvalidArgument("metadata du conteneur manquante".into()))?;
        let image_name = config
            .image
            .as_ref()
            .map(|i| i.image.clone())
            .unwrap_or_default();
        let image = self
            .images
            .resolve(&image_name)?
            .ok_or_else(|| CriError::NotFound {
                kind: "image",
                id: image_name.clone(),
            })?;
        let linux = sandbox.guest.is_linux();
        // Hors Linux, les volumes du kubelet ne sont pas propagés (ADR-010).
        let mounts = if linux {
            let subpaths = self.resolve_subpaths(&sandbox, &config.mounts).await?;
            container_mounts(&self.config, &config.mounts, &subpaths)?
        } else {
            vec![]
        };
        let log_path_host = if config.log_path.is_empty() {
            String::new()
        } else {
            let guest = std::path::Path::new(&sandbox.log_directory).join(&config.log_path);
            let host = self
                .config
                .guest_to_host(&guest.to_string_lossy())
                .ok_or_else(|| {
                    CriError::InvalidArgument(format!(
                        "journal {} hors de /var/log/pods",
                        guest.display()
                    ))
                })?;
            if let Some(parent) = host.parent() {
                std::fs::create_dir_all(parent).map_err(io(parent.display()))?;
            }
            host.display().to_string()
        };

        let _guard = self.lock(&sandbox.id).await;
        let name = metadata.name.clone();
        if sandbox.booted {
            if !sandbox.disks.contains_key(&name) {
                return Err(CriError::FailedPrecondition(format!(
                    "le conteneur {name} n'existait pas au démarrage de la pod-vm : ajout à chaud impossible avec Virtualization.framework (ADR-003)"
                )));
            }
            if sandbox.planned_images.get(&name) != Some(&image.id) {
                return Err(CriError::FailedPrecondition(format!(
                    "l'image du conteneur {name} a changé depuis le démarrage de la pod-vm : recréer le pod (ADR-003)"
                )));
            }
        } else {
            let resources = config.linux.as_ref().and_then(|l| l.resources.as_ref());
            let planned = PlannedContainer {
                name: name.clone(),
                image: image_name.clone(),
                memory_bytes: resources
                    .map_or(0, |r| u64::try_from(r.memory_limit_in_bytes).unwrap_or(0)),
                cpu_millis: resources.filter(|r| r.cpu_period > 0).map_or(0, |r| {
                    (r.cpu_quota.max(0) as u64 * 1000).div_ceil(r.cpu_period as u64)
                }),
                init: false,
            };
            let sandbox_config = request.sandbox_config.unwrap_or_default();
            let booted = if linux {
                let disk = self.prepare_disk(&sandbox.id, &name, &image).await?;
                sandbox.disks.insert(name.clone(), disk);
                sandbox
                    .planned_images
                    .insert(name.clone(), image.id.clone());
                sandbox.rosetta = image.needs_rosetta();
                let empty_dirs = crate::process::scratch_directories(&mounts);
                self.boot_vm(&mut sandbox, &sandbox_config, &[planned], &empty_dirs)
                    .await
            } else {
                self.boot_foreign(&mut sandbox, &sandbox_config, &planned, &image)
                    .await
            };
            if let Err(error) = booted {
                let _ = self.vmd.delete_vm(&sandbox.id).await;
                return Err(error);
            }
            self.state.put_sandbox(&sandbox)?;
        }

        let id = new_id();
        let mut process = container_process(ContainerProcess {
            sandbox_id: &sandbox.id,
            container_id: &id,
            hostname: &sandbox.hostname,
            log_path_host,
            image: &image.config,
            config: &config,
            mounts,
        })?;
        if linux {
            self.vmd
                .mount_rootfs(proto::MountRootfsRequest {
                    vm_id: sandbox.id.clone(),
                    container_id: id.clone(),
                    disk_id: disk_id(&name),
                    target: rootfs_target(&id),
                    tmpfs: vec![],
                })
                .await?;
        } else {
            // L'agent invité exécute la commande à la racine de la VM (ou du conteneur Darwin).
            process.rootfs_target.clear();
        }
        let resources = config
            .linux
            .as_ref()
            .and_then(|l| l.resources.clone())
            .unwrap_or_default();
        let record = ContainerRecord {
            id: id.clone(),
            sandbox_id: sandbox.id.clone(),
            name,
            attempt: metadata.attempt,
            image: image_name,
            image_ref: image.id.clone(),
            image_id: image.id.clone(),
            labels: config.labels.clone().into_iter().collect(),
            annotations: config.annotations.clone().into_iter().collect(),
            log_path: if config.log_path.is_empty() {
                String::new()
            } else {
                std::path::Path::new(&sandbox.log_directory)
                    .join(&config.log_path)
                    .display()
                    .to_string()
            },
            mounts: config
                .mounts
                .iter()
                .filter(|_| linux)
                .map(|m| MountRecord {
                    container_path: m.container_path.clone(),
                    host_path: m.host_path.clone(),
                    readonly: m.readonly,
                })
                .collect(),
            state: ContainerState::Created,
            created_at_ns: now_ns(),
            started_at_ns: 0,
            finished_at_ns: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            stop_signal: stop_signal(config.stop_signal, &image.config),
            memory_limit_bytes: resources.memory_limit_in_bytes,
            cpu_quota: resources.cpu_quota,
            cpu_period: resources.cpu_period,
            cpu_shares: resources.cpu_shares,
            process: encode_process(&process),
        };
        self.state.put_container(&record)?;
        self.emit(&record, cri::ContainerEventType::ContainerCreatedEvent);
        Ok(id)
    }

    pub async fn start_container(self: &Arc<Self>, id: &str) -> Result<()> {
        let record = self.container(id)?;
        if record.state != ContainerState::Created {
            return Err(CriError::FailedPrecondition(format!(
                "conteneur {id} déjà démarré ou terminé"
            )));
        }
        let spec = decode_process(&record)?;
        if let Err(error) = self.vmd.spawn(spec).await {
            self.state.update_container(id, |c| {
                c.state = ContainerState::Exited;
                c.finished_at_ns = now_ns();
                c.exit_code = 128;
                c.reason = "StartError".into();
                c.message = error.to_string();
            })?;
            return Err(error.into());
        }
        let updated = self
            .state
            .update_container(id, |c| {
                c.state = ContainerState::Running;
                c.started_at_ns = now_ns();
            })?
            .ok_or_else(|| CriError::NotFound {
                kind: "conteneur",
                id: id.into(),
            })?;
        self.emit(&updated, cri::ContainerEventType::ContainerStartedEvent);
        self.watch_exit(updated);
        Ok(())
    }

    /// Attend la sortie du processus principal et enregistre code, date et raison.
    pub(crate) fn watch_exit(self: &Arc<Self>, record: ContainerRecord) {
        let runtime = self.clone();
        tokio::spawn(async move {
            // Une coupure du transport (redémarrage d'oasys-vmd ou d'oasys-cri) n'est pas une
            // sortie : le processus tourne toujours dans la VM, l'attente reprend.
            let outcome = loop {
                match runtime.vmd.wait(process_ref(&record)).await {
                    Err(error) if error.is_transport() => {
                        match runtime.state.container(&record.id) {
                            Ok(Some(c)) if c.state == ContainerState::Running => {}
                            _ => return,
                        }
                        tracing::debug!(container = %record.id, %error, "attente de sortie interrompue, reprise");
                        tokio::time::sleep(WAIT_RETRY_DELAY).await;
                    }
                    outcome => break outcome,
                }
            };
            let update = runtime.state.update_container(&record.id, |c| {
                if c.state != ContainerState::Running {
                    return;
                }
                c.state = ContainerState::Exited;
                match &outcome {
                    Ok(event) => {
                        c.exit_code = event.exit_code;
                        c.finished_at_ns = if event.finished_at_ns > 0 {
                            event.finished_at_ns
                        } else {
                            now_ns()
                        };
                        c.reason = if event.exit_code == 0 {
                            "Completed".into()
                        } else {
                            "Error".into()
                        };
                    }
                    Err(error) => {
                        c.exit_code = 255;
                        c.finished_at_ns = now_ns();
                        c.reason = "Unknown".into();
                        c.message = error.to_string();
                    }
                }
            });
            if let Ok(Some(updated)) = update
                && updated.state == ContainerState::Exited
            {
                runtime.emit(&updated, cri::ContainerEventType::ContainerStoppedEvent);
            }
        });
    }

    async fn wait_exited(&self, id: &str, timeout: Duration) -> Result<bool> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.state.container(id)? {
                Some(c) if c.state == ContainerState::Running => {}
                _ => return Ok(true),
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn signal(&self, record: &ContainerRecord, signal: i32) -> Result<()> {
        let request = proto::SignalRequest {
            vm_id: record.sandbox_id.clone(),
            process_id: record.id.clone(),
            signal,
            container_id: record.id.clone(),
        };
        match self.vmd.signal(request).await {
            Ok(()) => Ok(()),
            Err(error) if error.is_not_found() => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Signal d'arrêt, attente de `timeout`, puis SIGKILL.
    pub async fn stop_container(&self, id: &str, timeout_s: i64) -> Result<()> {
        let record = self.container(id)?;
        if record.state != ContainerState::Running {
            return Ok(());
        }
        let grace = Duration::from_secs(u64::try_from(timeout_s).unwrap_or(0));
        if !grace.is_zero() {
            self.signal(&record, record.stop_signal).await?;
            if self.wait_exited(id, grace).await? {
                return Ok(());
            }
        }
        self.signal(&record, 9).await?;
        if !self.wait_exited(id, Duration::from_secs(5)).await? {
            let updated = self.state.update_container(id, |c| {
                c.state = ContainerState::Exited;
                c.finished_at_ns = now_ns();
                c.exit_code = 137;
                c.reason = "Killed".into();
                c.message = "processus injoignable après SIGKILL".into();
            })?;
            if let Some(updated) = updated {
                self.emit(&updated, cri::ContainerEventType::ContainerStoppedEvent);
            }
        }
        Ok(())
    }

    pub async fn remove_container(&self, id: &str) -> Result<()> {
        let Some(record) = self.state.container(id)? else {
            return Ok(());
        };
        if record.state == ContainerState::Running {
            self.stop_container(id, 0).await?;
        }
        self.state.delete_container(id)?;
        self.emit(&record, cri::ContainerEventType::ContainerDeletedEvent);
        Ok(())
    }

    pub fn container_status(&self, id: &str) -> Result<cri::ContainerStatus> {
        Ok(to_cri_status(&self.container(id)?))
    }

    pub fn list_containers(
        &self,
        filter: Option<cri::ContainerFilter>,
    ) -> Result<Vec<cri::Container>> {
        let filter = filter.unwrap_or_default();
        Ok(self
            .state
            .containers()?
            .into_iter()
            .filter(|c| filter.id.is_empty() || c.id.starts_with(&filter.id))
            .filter(|c| {
                filter.pod_sandbox_id.is_empty() || c.sandbox_id.starts_with(&filter.pod_sandbox_id)
            })
            .filter(|c| {
                filter
                    .state
                    .as_ref()
                    .is_none_or(|s| c.state.to_cri() as i32 == s.state)
            })
            .filter(|c| labels_match(&c.labels, &filter.label_selector))
            .map(|c| to_cri_container(&c))
            .collect())
    }

    pub async fn exec_sync(
        &self,
        id: &str,
        cmd: Vec<String>,
        timeout_s: i64,
    ) -> Result<cri::ExecSyncResponse> {
        let record = self.container(id)?;
        if record.state != ContainerState::Running {
            return Err(CriError::FailedPrecondition(format!(
                "conteneur {id} non démarré"
            )));
        }
        if cmd.is_empty() {
            return Err(CriError::InvalidArgument("commande vide".into()));
        }
        let main = decode_process(&record)?;
        let exec = exec_process(&main, &format!("exec-{}", &new_id()[..16]), cmd, false);
        let timeout = Duration::from_secs(u64::try_from(timeout_s).unwrap_or(0));
        let output = self.vmd.exec_sync(exec, timeout).await?;
        Ok(cri::ExecSyncResponse {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.exit_code,
        })
    }

    pub async fn reopen_container_log(&self, id: &str) -> Result<()> {
        let record = self.container(id)?;
        if record.state != ContainerState::Running {
            return Err(CriError::FailedPrecondition(format!(
                "conteneur {id} non démarré"
            )));
        }
        Ok(self.vmd.reopen_log(process_ref(&record)).await?)
    }

    /// Spécification d'exec interactif (serveur de streaming).
    pub fn exec_spec(&self, id: &str, cmd: Vec<String>, tty: bool) -> Result<proto::ProcessSpec> {
        let record = self.container(id)?;
        if record.state != ContainerState::Running {
            return Err(CriError::FailedPrecondition(format!(
                "conteneur {id} non démarré"
            )));
        }
        let main = decode_process(&record)?;
        Ok(exec_process(
            &main,
            &format!("exec-{}", &new_id()[..16]),
            cmd,
            tty,
        ))
    }
}
