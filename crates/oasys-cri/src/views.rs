use crate::containers::to_cri_status;
use crate::error::Result;
use crate::runtime::{Runtime, now_ns};
use crate::state::{SandboxRecord, SandboxState};
use oasys_cri_proto::runtime::v1 as cri;
use std::collections::HashMap;

fn sandbox_state(state: SandboxState) -> cri::PodSandboxState {
    match state {
        SandboxState::Ready => cri::PodSandboxState::SandboxReady,
        SandboxState::NotReady => cri::PodSandboxState::SandboxNotready,
    }
}

fn metadata(record: &SandboxRecord) -> cri::PodSandboxMetadata {
    cri::PodSandboxMetadata {
        name: record.name.clone(),
        uid: record.uid.clone(),
        namespace: record.namespace.clone(),
        attempt: record.attempt,
    }
}

impl Runtime {
    pub(crate) fn sandbox_status_of(&self, record: &SandboxRecord) -> cri::PodSandboxStatus {
        let ip = if record.state == SandboxState::Ready {
            record.ip.clone()
        } else {
            String::new()
        };
        cri::PodSandboxStatus {
            id: record.id.clone(),
            metadata: Some(metadata(record)),
            state: sandbox_state(record.state) as i32,
            created_at: record.created_at_ns,
            network: Some(cri::PodSandboxNetworkStatus {
                ip,
                additional_ips: vec![],
            }),
            linux: Some(cri::LinuxPodSandboxStatus {
                namespaces: Some(cri::Namespace {
                    options: Some(cri::NamespaceOption::default()),
                }),
            }),
            labels: record.labels.clone().into_iter().collect(),
            annotations: record.annotations.clone().into_iter().collect(),
            runtime_handler: record.runtime_handler.clone(),
        }
    }

    pub fn sandbox_status(&self, id: &str, verbose: bool) -> Result<cri::PodSandboxStatusResponse> {
        let record = self.sandbox(id)?;
        let containers = self
            .state
            .containers()?
            .into_iter()
            .filter(|c| c.sandbox_id == record.id)
            .map(|c| to_cri_status(&c))
            .collect();
        let mut info = HashMap::new();
        if verbose {
            let detail = serde_json::json!({
                "vm": {"booted": record.booted, "cpus": record.cpus, "memoryMiB": record.memory_mib, "rosetta": record.rosetta},
                "disks": record.disks,
                "images": record.planned_images,
            });
            info.insert("info".to_string(), detail.to_string());
        }
        Ok(cri::PodSandboxStatusResponse {
            status: Some(self.sandbox_status_of(&record)),
            info,
            containers_statuses: containers,
            timestamp: now_ns(),
        })
    }

    pub fn list_sandboxes(
        &self,
        filter: Option<cri::PodSandboxFilter>,
    ) -> Result<Vec<cri::PodSandbox>> {
        let filter = filter.unwrap_or_default();
        Ok(self
            .state
            .sandboxes()?
            .into_iter()
            .filter(|s| filter.id.is_empty() || s.id.starts_with(&filter.id))
            .filter(|s| {
                filter
                    .state
                    .as_ref()
                    .is_none_or(|v| sandbox_state(s.state) as i32 == v.state)
            })
            .filter(|s| {
                filter
                    .label_selector
                    .iter()
                    .all(|(k, v)| s.labels.get(k) == Some(v))
            })
            .map(|s| cri::PodSandbox {
                id: s.id.clone(),
                metadata: Some(metadata(&s)),
                state: sandbox_state(s.state) as i32,
                created_at: s.created_at_ns,
                labels: s.labels.clone().into_iter().collect(),
                annotations: s.annotations.clone().into_iter().collect(),
                runtime_handler: s.runtime_handler.clone(),
            })
            .collect())
    }
}
