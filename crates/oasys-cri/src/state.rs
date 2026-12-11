use crate::error::Result;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_cri_state::{CriStore, SPACE_STATE};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxState {
    Ready,
    NotReady,
}

/// Sandbox CRI (= une pod-vm). Persisté pour survivre au redémarrage d'oasys-cri (I5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub uid: String,
    pub attempt: u32,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub runtime_handler: String,
    pub log_directory: String,
    pub hostname: String,
    pub ip: String,
    pub state: SandboxState,
    pub created_at_ns: i64,
    /// Nom de conteneur → disque rootfs attaché à la VM (`VmSpec.disks[].id`).
    pub disks: BTreeMap<String, String>,
    /// Nom de conteneur → ID de l'image dont le disque a été cloné.
    pub planned_images: BTreeMap<String, String>,
    /// VM créée et démarrée. Faux tant qu'un sandbox sans plan attend son premier conteneur.
    pub booted: bool,
    pub rosetta: bool,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Invité du sandbox (`runtime_handler`), Linux pour les états antérieurs.
    #[serde(default)]
    pub guest: crate::guest::GuestKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainerState {
    Created,
    Running,
    Exited,
    Unknown,
}

impl ContainerState {
    pub fn to_cri(self) -> cri::ContainerState {
        match self {
            Self::Created => cri::ContainerState::ContainerCreated,
            Self::Running => cri::ContainerState::ContainerRunning,
            Self::Exited => cri::ContainerState::ContainerExited,
            Self::Unknown => cri::ContainerState::ContainerUnknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRecord {
    pub container_path: String,
    pub host_path: String,
    pub readonly: bool,
}

/// Conteneur CRI (= un processus principal dans la pod-vm).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRecord {
    pub id: String,
    pub sandbox_id: String,
    pub name: String,
    pub attempt: u32,
    pub image: String,
    pub image_ref: String,
    pub image_id: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub log_path: String,
    pub mounts: Vec<MountRecord>,
    pub state: ContainerState,
    pub created_at_ns: i64,
    pub started_at_ns: i64,
    pub finished_at_ns: i64,
    pub exit_code: i32,
    pub reason: String,
    pub message: String,
    pub stop_signal: i32,
    pub memory_limit_bytes: i64,
    pub cpu_quota: i64,
    pub cpu_period: i64,
    /// Parts CPU demandées par le kubelet : il en déduit la requête CPU du conteneur. Sans elles,
    /// il croit la requête changée et lance un redimensionnement, qui le fait paniquer avec
    /// `cgroupsPerQOS: false`.
    #[serde(default)]
    pub cpu_shares: i64,
    /// Spécification de processus prête pour `Spawn` (encodée en protobuf, base64).
    pub process: String,
}

fn sandbox_key(id: &str) -> String {
    format!("sandbox/{id}")
}
fn container_key(id: &str) -> String {
    format!("container/{id}")
}

/// Accès typé à l'espace `cri_state`.
#[derive(Clone)]
pub struct StateStore {
    store: Arc<CriStore>,
}

impl StateStore {
    pub fn new(store: Arc<CriStore>) -> Self {
        Self { store }
    }

    pub fn put_sandbox(&self, record: &SandboxRecord) -> Result<()> {
        Ok(self
            .store
            .put(SPACE_STATE, &sandbox_key(&record.id), record)?)
    }
    pub fn sandbox(&self, id: &str) -> Result<Option<SandboxRecord>> {
        Ok(self.store.get(SPACE_STATE, &sandbox_key(id))?)
    }
    pub fn delete_sandbox(&self, id: &str) -> Result<bool> {
        Ok(self.store.delete(SPACE_STATE, &sandbox_key(id))?)
    }
    pub fn put_container(&self, record: &ContainerRecord) -> Result<()> {
        Ok(self
            .store
            .put(SPACE_STATE, &container_key(&record.id), record)?)
    }
    pub fn container(&self, id: &str) -> Result<Option<ContainerRecord>> {
        Ok(self.store.get(SPACE_STATE, &container_key(id))?)
    }
    pub fn delete_container(&self, id: &str) -> Result<bool> {
        Ok(self.store.delete(SPACE_STATE, &container_key(id))?)
    }

    pub fn sandboxes(&self) -> Result<Vec<SandboxRecord>> {
        Ok(self
            .store
            .scan::<serde_json::Value>(SPACE_STATE)?
            .into_iter()
            .filter(|(key, _)| key.starts_with("sandbox/"))
            .filter_map(|(_, value)| serde_json::from_value(value).ok())
            .collect())
    }

    pub fn containers(&self) -> Result<Vec<ContainerRecord>> {
        Ok(self
            .store
            .scan::<serde_json::Value>(SPACE_STATE)?
            .into_iter()
            .filter(|(key, _)| key.starts_with("container/"))
            .filter_map(|(_, value)| serde_json::from_value(value).ok())
            .collect())
    }

    /// Met à jour un conteneur sous verrou optimiste simple (lecture-modification-écriture).
    pub fn update_container(
        &self,
        id: &str,
        change: impl FnOnce(&mut ContainerRecord),
    ) -> Result<Option<ContainerRecord>> {
        let Some(mut record) = self.container(id)? else {
            return Ok(None);
        };
        change(&mut record);
        self.put_container(&record)?;
        Ok(Some(record))
    }
}
