//! What Oasys commands ask of whatever runs a project's environments.
//!
//! `plan`, `apply`, `dev` and `watch` go through [`Engine`] and see only the manifest and the types
//! below. Everything that knows about Kubernetes objects, namespaces on disk or `kubectl` stays
//! behind it, in [`kubernetes`]; [`native`] does
//! without. `branch` needs no engine: it only derives another manifest.

pub mod kubernetes;
pub mod native;

use crate::config::Manifest;
use crate::watch_logs::{LogFilter, LogLine};
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::Sender;

pub trait Engine {
    /// Compares the manifest with what runs, without changing either side.
    fn plan(&self, manifest: &Manifest) -> Result<ProjectPlan>;

    /// Carries out what `plan` announces. What the manifest no longer declares is deleted only
    /// with `prune`; data never is.
    fn apply(&self, manifest: &Manifest, prune: bool) -> Result<()>;

    /// Directory of the Mac that the environment's workloads see as `/workspace`.
    fn workspace(&self, manifest: &Manifest) -> PathBuf;

    /// Opens the loopback ports of `network.local`, until the result is dropped.
    fn forward_ports(&self, manifest: &Manifest) -> Result<PortForwards>;

    /// Publishes the current values of the `changed` secrets and restarts the workloads using them.
    fn reload_secrets(&self, manifest: &Manifest, changed: &BTreeSet<&str>) -> Result<()>;

    /// Starts sending logs and periodic snapshots, until their channels close. Must be called from
    /// within a Tokio runtime.
    fn observe(&self, request: ObserveRequest, observers: Observers) -> Result<()>;
}

pub struct ObserveRequest {
    pub filter: LogFilter,
    /// Past lines of each source to replay first.
    pub history: usize,
    pub interval: Duration,
}

pub struct Observers {
    pub logs: Sender<LogLine>,
    pub snapshots: Sender<Snapshot>,
}

/// Whatever holds the loopback ports open, stopped with its owner.
#[derive(Default)]
pub struct PortForwards {
    processes: Vec<Child>,
    /// Runtime whose tasks relay the connections.
    relay: Option<Runtime>,
}

impl Drop for PortForwards {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(relay) = self.relay.take() {
            relay.shutdown_background();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Create,
    Update,
    Delete,
}

impl Action {
    pub(crate) fn symbol(self) -> char {
        match self {
            Action::Create => '+',
            Action::Update => '~',
            Action::Delete => '-',
        }
    }
}

/// One pending change. `details` names what differs, never a secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub action: Action,
    pub resource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ProjectPlan {
    pub project: String,
    pub environment: String,
    pub namespace: String,
    pub changes: Vec<Change>,
    pub unchanged: usize,
}

/// `oasys plan --check` found a difference; the CLI exits with status 2.
#[derive(Debug, thiserror::Error)]
#[error("des changements sont en attente")]
pub struct PendingChanges;

impl ProjectPlan {
    pub(crate) fn pending(&mut self, action: Action, resource: String, details: Vec<String>) {
        self.changes.push(Change {
            action,
            resource,
            details,
        });
    }
}

impl fmt::Display for ProjectPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.changes.is_empty() {
            return write!(
                formatter,
                "{} : rien à changer ({} éléments à jour)",
                self.namespace, self.unchanged
            );
        }
        for change in &self.changes {
            writeln!(formatter, "{} {}", change.action.symbol(), change.resource)?;
            for detail in &change.details {
                writeln!(formatter, "    {detail}")?;
            }
        }
        let count = |action| {
            self.changes
                .iter()
                .filter(|change| change.action == action)
                .count()
        };
        write!(
            formatter,
            "{} : {} à créer, {} à modifier, {} à supprimer (seulement avec --prune), {} à jour",
            self.namespace,
            count(Action::Create),
            count(Action::Update),
            count(Action::Delete),
            self.unchanged
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PodHealth {
    Ready,
    Pending,
    Failing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodState {
    /// `<namespace>/<pod>`.
    pub name: String,
    pub health: PodHealth,
    pub reason: String,
    pub restarts: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PodUsage {
    pub name: String,
    /// Cœurs utilisés depuis le relevé précédent.
    pub cpu: Option<f64>,
    pub watts: Option<f64>,
    pub memory: Option<u64>,
    pub configured_memory: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiState {
    /// Premier relevé en cours, ou un échec isolé pas encore confirmé.
    Unknown,
    Up,
    Down(String),
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Démons du cluster et agents launchd installés.
    pub processes: Vec<(String, bool)>,
    pub api: ApiState,
    /// Dernier état connu quand l'API ne répond plus.
    pub nodes: Vec<(String, bool)>,
    pub pods: Vec<PodState>,
    /// `None` quand oasys-cri ne sert pas ses métriques.
    pub usage: Option<Vec<PodUsage>>,
    /// Événements `Warning` apparus depuis le relevé précédent : objet et message.
    pub warnings: Vec<(String, String)>,
}
