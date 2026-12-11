use crate::error::Result;
use crate::runtime::{Runtime, now_ns};
use crate::state::{ContainerRecord, ContainerState, SandboxRecord, SandboxState};
use oasys_cri_proto::runtime::v1 as cri;
use oasys_vmd_client::proto;
use std::collections::HashMap;
use std::path::Path;

fn value(v: u64) -> Option<cri::UInt64Value> {
    Some(cri::UInt64Value { value: v })
}

/// Octets alloués à un fichier (blocs APFS, partagés ou non avec un clone).
fn allocated_bytes(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| std::os::unix::fs::MetadataExt::blocks(&m) * 512)
}

/// Octets écrits par le conteneur : blocs du clone au-delà de ceux du rootfs de l'image.
///
/// Le clone APFS déclare tous les blocs qu'il partage avec l'image : les compter ferait évincer
/// par le kubelet tout pod dont la limite `ephemeral-storage` est plus petite que son image.
/// Une réécriture en place d'un bloc partagé (copie sur écriture) n'augmente pas ce compte.
fn written_bytes(clone: &Path, base: Option<&Path>) -> u64 {
    allocated_bytes(clone).saturating_sub(base.map_or(0, allocated_bytes))
}

impl Runtime {
    /// `usage_nano_cores` dérivé de l'échantillon précédent.
    fn nano_cores(&self, key: &str, timestamp: i64, cpu_ns: u64) -> Option<cri::UInt64Value> {
        let mut samples = self
            .cpu_samples
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = samples.insert(key.to_string(), (timestamp, cpu_ns));
        let (prev_ts, prev_cpu) = previous?;
        let elapsed = timestamp.checked_sub(prev_ts).filter(|d| *d > 0)? as u128;
        let used = cpu_ns.checked_sub(prev_cpu)? as u128;
        value((used * 1_000_000_000 / elapsed) as u64)
    }

    fn cpu_usage(&self, key: &str, timestamp: i64, cpu_ns: u64) -> cri::CpuUsage {
        cri::CpuUsage {
            timestamp,
            usage_core_nano_seconds: value(cpu_ns),
            usage_nano_cores: self.nano_cores(key, timestamp, cpu_ns),
            psi: None,
        }
    }

    fn container_stats_from(
        &self,
        record: &ContainerRecord,
        sandbox: &SandboxRecord,
        vm: Option<&proto::VmStats>,
    ) -> cri::ContainerStats {
        let timestamp = vm.map_or_else(now_ns, |s| s.timestamp_ns);
        let usage = vm.and_then(|s| s.containers.iter().find(|u| u.container_id == record.id));
        let memory_limit = u64::try_from(record.memory_limit_bytes)
            .ok()
            .filter(|l| *l > 0)
            .unwrap_or(sandbox.memory_mib * 1024 * 1024);
        cri::ContainerStats {
            attributes: Some(cri::ContainerAttributes {
                id: record.id.clone(),
                metadata: Some(cri::ContainerMetadata {
                    name: record.name.clone(),
                    attempt: record.attempt,
                }),
                labels: record.labels.clone().into_iter().collect(),
                annotations: record.annotations.clone().into_iter().collect(),
            }),
            cpu: usage.map(|u| self.cpu_usage(&record.id, timestamp, u.cpu_ns)),
            memory: usage.map(|u| cri::MemoryUsage {
                timestamp,
                working_set_bytes: value(u.mem_working_set_bytes),
                available_bytes: value(memory_limit.saturating_sub(u.mem_working_set_bytes)),
                usage_bytes: value(u.mem_used_bytes),
                ..Default::default()
            }),
            writable_layer: sandbox
                .disks
                .get(&record.name)
                .map(|disk| {
                    let base = sandbox
                        .planned_images
                        .get(&record.name)
                        .and_then(|image| self.images.rootfs_path(image).ok());
                    (disk, base)
                })
                .map(|(disk, base)| cri::FilesystemUsage {
                    timestamp,
                    // Le kubelet résout ce point de montage dans la node-vm : celui d'ImageFsInfo.
                    fs_id: Some(cri::FilesystemIdentifier {
                        mountpoint: crate::config::GUEST_KUBELET_ROOT.into(),
                    }),
                    used_bytes: value(written_bytes(Path::new(disk), base.as_deref())),
                    inodes_used: None,
                }),
            ..Default::default()
        }
    }

    async fn vm_stats(&self, sandbox: &SandboxRecord) -> Option<proto::VmStats> {
        if sandbox.state != SandboxState::Ready || !sandbox.booted {
            return None;
        }
        self.vmd.vm_stats(&sandbox.id).await.ok()
    }

    pub async fn container_stats(&self, id: &str) -> Result<cri::ContainerStats> {
        let record = self
            .state
            .container(id)?
            .ok_or_else(|| crate::error::CriError::NotFound {
                kind: "conteneur",
                id: id.into(),
            })?;
        let sandbox = self.sandbox(&record.sandbox_id)?;
        let vm = self.vm_stats(&sandbox).await;
        Ok(self.container_stats_from(&record, &sandbox, vm.as_ref()))
    }

    pub async fn list_container_stats(
        &self,
        filter: Option<cri::ContainerStatsFilter>,
    ) -> Result<Vec<cri::ContainerStats>> {
        let filter = filter.unwrap_or_default();
        let containers: Vec<ContainerRecord> = self
            .state
            .containers()?
            .into_iter()
            .filter(|c| c.state == ContainerState::Running)
            .filter(|c| filter.id.is_empty() || c.id.starts_with(&filter.id))
            .filter(|c| {
                filter.pod_sandbox_id.is_empty() || c.sandbox_id.starts_with(&filter.pod_sandbox_id)
            })
            .filter(|c| {
                filter
                    .label_selector
                    .iter()
                    .all(|(k, v)| c.labels.get(k) == Some(v))
            })
            .collect();
        let mut per_vm: HashMap<String, (SandboxRecord, Option<proto::VmStats>)> = HashMap::new();
        let mut out = Vec::with_capacity(containers.len());
        for container in &containers {
            if !per_vm.contains_key(&container.sandbox_id) {
                let Some(sandbox) = self.state.sandbox(&container.sandbox_id)? else {
                    continue;
                };
                let stats = self.vm_stats(&sandbox).await;
                per_vm.insert(sandbox.id.clone(), (sandbox, stats));
            }
            let (sandbox, stats) = &per_vm[&container.sandbox_id];
            out.push(self.container_stats_from(container, sandbox, stats.as_ref()));
        }
        Ok(out)
    }

    async fn sandbox_stats_of(&self, sandbox: &SandboxRecord) -> Result<cri::PodSandboxStats> {
        let vm = self.vm_stats(sandbox).await;
        let timestamp = vm.as_ref().map_or_else(now_ns, |s| s.timestamp_ns);
        let containers = self
            .state
            .containers()?
            .into_iter()
            .filter(|c| c.sandbox_id == sandbox.id && c.state == ContainerState::Running)
            .map(|c| self.container_stats_from(&c, sandbox, vm.as_ref()))
            .collect();
        Ok(cri::PodSandboxStats {
            attributes: Some(cri::PodSandboxAttributes {
                id: sandbox.id.clone(),
                metadata: Some(cri::PodSandboxMetadata {
                    name: sandbox.name.clone(),
                    uid: sandbox.uid.clone(),
                    namespace: sandbox.namespace.clone(),
                    attempt: sandbox.attempt,
                }),
                labels: sandbox.labels.clone().into_iter().collect(),
                annotations: sandbox.annotations.clone().into_iter().collect(),
            }),
            linux: Some(cri::LinuxPodSandboxStats {
                cpu: vm
                    .as_ref()
                    .map(|s| self.cpu_usage(&sandbox.id, timestamp, s.cpu_ns)),
                memory: vm.as_ref().map(|s| cri::MemoryUsage {
                    timestamp,
                    working_set_bytes: value(s.mem_used_bytes),
                    usage_bytes: value(s.mem_used_bytes),
                    available_bytes: value(
                        (sandbox.memory_mib * 1024 * 1024).saturating_sub(s.mem_used_bytes),
                    ),
                    ..Default::default()
                }),
                network: vm.as_ref().map(|s| {
                    let eth0 = cri::NetworkInterfaceUsage {
                        name: "eth0".into(),
                        rx_bytes: value(s.net_rx_bytes),
                        rx_errors: value(0),
                        tx_bytes: value(s.net_tx_bytes),
                        tx_errors: value(0),
                    };
                    cri::NetworkUsage {
                        timestamp,
                        default_interface: Some(eth0.clone()),
                        interfaces: vec![eth0],
                    }
                }),
                containers,
                ..Default::default()
            }),
            windows: None,
        })
    }

    pub async fn pod_sandbox_stats(&self, id: &str) -> Result<cri::PodSandboxStats> {
        let sandbox = self.sandbox(id)?;
        self.sandbox_stats_of(&sandbox).await
    }

    pub async fn list_pod_sandbox_stats(
        &self,
        filter: Option<cri::PodSandboxStatsFilter>,
    ) -> Result<Vec<cri::PodSandboxStats>> {
        let filter = filter.unwrap_or_default();
        let mut out = Vec::new();
        for sandbox in self.state.sandboxes()? {
            if sandbox.state != SandboxState::Ready
                || !(filter.id.is_empty() || sandbox.id.starts_with(&filter.id))
                || !filter
                    .label_selector
                    .iter()
                    .all(|(k, v)| sandbox.labels.get(k) == Some(v))
            {
                continue;
            }
            out.push(self.sandbox_stats_of(&sandbox).await?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::written_bytes;
    use std::io::Write;

    #[test]
    fn writable_layer_counts_only_blocks_beyond_the_image() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.ext4");
        let clone = dir.path().join("clone.ext4");
        std::fs::write(&base, vec![1u8; 1 << 20]).expect("base");
        std::fs::copy(&base, &clone).expect("clone");
        assert_eq!(written_bytes(&clone, Some(&base)), 0);

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&clone)
            .expect("clone");
        file.write_all(&vec![2u8; 1 << 20]).expect("write");
        file.sync_all().expect("sync");
        let written = written_bytes(&clone, Some(&base));
        assert!((1 << 20..2 << 20).contains(&written), "{written}");
        assert!(written_bytes(&clone, None) >= 2 << 20);
    }
}
