//! État du cluster vu par `oasys watch` : démons et agents du Mac, API, nœuds, pods,
//! consommation des pod-vms et événements Kubernetes, relevés à intervalle régulier.

use crate::cri_cluster::{kube, node_ready};
use crate::cri_infra::{CriLayout, DAEMONS, daemon_pid};
use crate::service::{self, Agent};
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use k8s_openapi::api::core::v1::{ContainerStatus, Event, Node, Pod};
use kube::api::ListParams;
use kube::{Api, ResourceExt};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

/// Adresse par défaut de `oasys-cri --metrics-addr`.
const METRICS_URL: &str = "http://127.0.0.1:9465/metrics";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Échecs consécutifs avant de déclarer l'API injoignable.
const API_FAILURES: u32 = 2;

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

/// Raison d'un conteneur en échec : attente anormale ou dernière sortie en erreur.
fn container_failure(status: &ContainerStatus) -> Option<String> {
    let state = status.state.as_ref()?;
    if let Some(waiting) = &state.waiting {
        let reason = waiting.reason.as_deref().unwrap_or_default();
        return (!matches!(reason, "" | "ContainerCreating" | "PodInitializing"))
            .then(|| reason.to_string());
    }
    let terminated = state.terminated.as_ref().filter(|t| t.exit_code != 0)?;
    let reason = terminated.reason.as_deref().unwrap_or("Error");
    Some(format!("{reason} (code {})", terminated.exit_code))
}

pub fn pod_state(pod: &Pod) -> PodState {
    let status = pod.status.as_ref();
    let phase = status.and_then(|s| s.phase.as_deref()).unwrap_or("Unknown");
    let containers = status
        .and_then(|s| s.container_statuses.as_deref())
        .unwrap_or_default();
    let init = status
        .and_then(|s| s.init_container_statuses.as_deref())
        .unwrap_or_default();
    let ready = containers.iter().filter(|c| c.ready).count();
    let total = pod
        .spec
        .as_ref()
        .map_or(containers.len(), |spec| spec.containers.len());
    let failure = init.iter().chain(containers).find_map(container_failure);
    let (health, reason) = if pod.metadata.deletion_timestamp.is_some() {
        (PodHealth::Pending, "Terminating".to_string())
    } else if phase == "Succeeded" {
        (PodHealth::Ready, "Completed".to_string())
    } else if let Some(reason) = failure {
        (PodHealth::Failing, reason)
    } else if phase == "Failed" {
        let reason = status.and_then(|s| s.reason.clone());
        (PodHealth::Failing, reason.unwrap_or_else(|| phase.into()))
    } else if phase == "Running" && ready == total {
        (PodHealth::Ready, phase.to_string())
    } else {
        (PodHealth::Pending, format!("{phase}, {ready}/{total} prêt"))
    };
    PodState {
        name: format!("{}/{}", pod.namespace().unwrap_or_default(), pod.name_any()),
        health,
        reason,
        restarts: init.iter().chain(containers).map(|c| c.restart_count).sum(),
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
struct VmCounters {
    name: String,
    cpu_seconds: Option<f64>,
    joules: Option<f64>,
    memory: Option<u64>,
    configured_memory: u64,
}

fn label<'a>(labels: &'a str, name: &str) -> Option<&'a str> {
    labels
        .split(',')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix("=\""))
        .and_then(|value| value.strip_suffix('"'))
}

/// Compteurs par pod-vm (clé : sandbox) lus dans l'exposition Prometheus d'oasys-cri.
fn parse_metrics(body: &str) -> HashMap<String, VmCounters> {
    let mut vms: HashMap<String, VmCounters> = HashMap::new();
    for line in body.lines().filter(|line| line.starts_with("oasys_pod_")) {
        let Some((metric, rest)) = line.split_once('{') else {
            continue;
        };
        let Some((labels, value)) = rest.rsplit_once("} ") else {
            continue;
        };
        let (Some(namespace), Some(pod), Some(sandbox), Ok(value)) = (
            label(labels, "namespace"),
            label(labels, "pod"),
            label(labels, "sandbox"),
            value.trim().parse::<f64>(),
        ) else {
            continue;
        };
        let vm = vms.entry(sandbox.to_string()).or_default();
        vm.name = format!("{namespace}/{pod}");
        match metric {
            "oasys_pod_cpu_seconds_total" => vm.cpu_seconds = Some(value),
            "oasys_pod_energy_joules_total" => vm.joules = Some(value),
            // 0 : oasys-vmd n'a pas encore pu mesurer l'empreinte de la VM.
            "oasys_pod_vm_memory_bytes" if value > 0.0 => vm.memory = Some(value as u64),
            "oasys_pod_vm_configured_memory_bytes" => vm.configured_memory = value as u64,
            _ => {}
        }
    }
    vms
}

/// Débit d'un compteur ; `None` au premier relevé ou après une remise à zéro.
fn rate(previous: Option<f64>, current: Option<f64>, elapsed: f64) -> Option<f64> {
    let delta = current? - previous?;
    (delta >= 0.0 && elapsed > 0.0).then(|| delta / elapsed)
}

fn usage(
    previous: &HashMap<String, VmCounters>,
    current: &HashMap<String, VmCounters>,
    elapsed: f64,
) -> Vec<PodUsage> {
    let mut pods: Vec<PodUsage> = current
        .iter()
        .map(|(sandbox, vm)| {
            let before = previous.get(sandbox);
            PodUsage {
                name: vm.name.clone(),
                cpu: rate(before.and_then(|b| b.cpu_seconds), vm.cpu_seconds, elapsed),
                watts: rate(before.and_then(|b| b.joules), vm.joules, elapsed),
                memory: vm.memory,
                configured_memory: vm.configured_memory,
            }
        })
        .collect();
    pods.sort_by(|a, b| {
        let cpu = |pod: &PodUsage| pod.cpu.unwrap_or(0.0);
        cpu(b)
            .total_cmp(&cpu(a))
            .then(b.memory.cmp(&a.memory))
            .then(a.name.cmp(&b.name))
    });
    pods
}

struct ClusterView {
    nodes: Vec<(String, bool)>,
    pods: Vec<PodState>,
    events: Vec<Event>,
}

pub struct Poller {
    layout: CriLayout,
    http: reqwest::Client,
    client: Option<kube::Client>,
    failures: u32,
    nodes: Vec<(String, bool)>,
    pods: Vec<PodState>,
    /// Occurrences déjà signalées, par UID d'événement ; `None` avant le premier relevé.
    events: Option<HashMap<String, i32>>,
    counters: HashMap<String, VmCounters>,
    counted_at: Option<Instant>,
}

impl Poller {
    pub fn new(paths: &OasysPaths) -> Result<Self> {
        Ok(Self {
            layout: CriLayout::new(paths),
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(REQUEST_TIMEOUT)
                .build()
                .context("client HTTP des métriques")?,
            client: None,
            failures: 0,
            nodes: Vec::new(),
            pods: Vec::new(),
            events: None,
            counters: HashMap::new(),
            counted_at: None,
        })
    }

    async fn processes(&self) -> Vec<(String, bool)> {
        let layout = self.layout.clone();
        tokio::task::spawn_blocking(move || {
            let daemons = DAEMONS
                .iter()
                .map(|daemon| (daemon.to_string(), daemon_pid(&layout, daemon).is_some()));
            let agents = Agent::ALL
                .into_iter()
                .filter(|agent| service::installed(*agent))
                .map(|agent| {
                    let running = matches!(
                        service::agent_state(agent),
                        Ok(Some(state)) if state.pid.is_some()
                    );
                    (agent.log_name().to_string(), running)
                });
            daemons.chain(agents).collect()
        })
        .await
        .unwrap_or_default()
    }

    /// Le client est gardé d'un relevé à l'autre et refait après un échec : `oasys cri down
    /// --purge` renouvelle la PKI et le kubeconfig.
    async fn client(&mut self) -> Result<kube::Client> {
        if let Some(client) = &self.client {
            return Ok(client.clone());
        }
        let client = kube(&self.layout).await?;
        self.client = Some(client.clone());
        Ok(client)
    }

    async fn cluster(&mut self) -> Result<ClusterView> {
        let client = self.client().await?;
        let everything = ListParams::default();
        let warnings = ListParams::default().fields("type=Warning");
        let nodes = Api::<Node>::all(client.clone());
        let pods = Api::<Pod>::all(client.clone());
        let events = Api::<Event>::all(client);
        let (nodes, pods, events) = tokio::time::timeout(REQUEST_TIMEOUT, async {
            tokio::try_join!(
                nodes.list(&everything),
                pods.list(&everything),
                events.list(&warnings)
            )
        })
        .await
        .with_context(|| format!("pas de réponse en {} s", REQUEST_TIMEOUT.as_secs()))??;
        Ok(ClusterView {
            nodes: nodes
                .items
                .iter()
                .map(|node| (node.name_any(), node_ready(node)))
                .collect(),
            pods: pods.items.iter().map(pod_state).collect(),
            events: events.items,
        })
    }

    async fn metrics(&self) -> Option<HashMap<String, VmCounters>> {
        let response = self.http.get(METRICS_URL).send().await.ok()?;
        let body = response.error_for_status().ok()?.text().await.ok()?;
        Some(parse_metrics(&body))
    }

    /// Événements nouveaux ou répétés depuis le relevé précédent ; ceux du premier relevé sont
    /// antérieurs au lancement.
    fn new_warnings(&mut self, events: &[Event]) -> Vec<(String, String)> {
        let occurrences = |event: &Event| {
            let series = event.series.as_ref().and_then(|series| series.count);
            series.or(event.count).unwrap_or(1)
        };
        let mut fresh = Vec::new();
        if let Some(seen) = &self.events {
            for event in events {
                let uid = event.metadata.uid.as_deref().unwrap_or_default();
                if seen.get(uid).is_some_and(|n| *n >= occurrences(event)) {
                    continue;
                }
                let object = &event.involved_object;
                fresh.push((
                    format!(
                        "{}/{}",
                        object.namespace.as_deref().unwrap_or("cluster"),
                        object.name.as_deref().unwrap_or_default()
                    ),
                    format!(
                        "{} : {}",
                        event.reason.as_deref().unwrap_or("Warning"),
                        event.message.as_deref().unwrap_or_default()
                    ),
                ));
            }
        }
        self.events = Some(
            events
                .iter()
                .filter_map(|event| Some((event.metadata.uid.clone()?, occurrences(event))))
                .collect(),
        );
        fresh
    }

    pub async fn poll(&mut self) -> Snapshot {
        let processes = self.processes().await;

        let mut warnings = Vec::new();
        let api = match self.cluster().await {
            Ok(view) => {
                self.failures = 0;
                self.nodes = view.nodes;
                self.pods = view.pods;
                warnings = self.new_warnings(&view.events);
                ApiState::Up
            }
            Err(error) => {
                self.client = None;
                self.failures += 1;
                if self.failures >= API_FAILURES {
                    ApiState::Down(format!("{error:#}"))
                } else {
                    ApiState::Unknown
                }
            }
        };

        let metrics = self.metrics().await;
        let now = Instant::now();
        let usage = metrics.map(|current| {
            let elapsed = self
                .counted_at
                .map_or(0.0, |at| now.duration_since(at).as_secs_f64());
            let pods = usage(&self.counters, &current, elapsed);
            self.counters = current;
            self.counted_at = Some(now);
            pods
        });
        Snapshot {
            processes,
            api,
            nodes: self.nodes.clone(),
            pods: self.pods.clone(),
            usage,
            warnings,
        }
    }

    /// Envoie un relevé par intervalle jusqu'à la fermeture du canal.
    pub async fn run(mut self, interval: Duration, sender: Sender<Snapshot>) {
        while sender.send(self.poll().await).await.is_ok() {
            tokio::time::sleep(interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(status: serde_json::Value) -> PodState {
        pod_state(
            &serde_json::from_value(serde_json::json!({
                "metadata": {"name": "dex", "namespace": "auth"},
                "spec": {"containers": [{"name": "dex"}]},
                "status": status,
            }))
            .unwrap(),
        )
    }

    #[test]
    fn pod_health_follows_containers_not_only_the_phase() {
        let crash = pod(
            serde_json::json!({"phase": "Running", "containerStatuses": [{
                "name": "dex", "image": "", "imageID": "", "ready": false, "restartCount": 63,
                "state": {"waiting": {"reason": "CrashLoopBackOff"}}
            }]}),
        );
        assert_eq!(crash.name, "auth/dex");
        assert_eq!(crash.health, PodHealth::Failing);
        assert_eq!(crash.reason, "CrashLoopBackOff");
        assert_eq!(crash.restarts, 63);

        let creating = pod(
            serde_json::json!({"phase": "Pending", "containerStatuses": [{
                "name": "dex", "image": "", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"waiting": {"reason": "ContainerCreating"}}
            }]}),
        );
        assert_eq!(creating.health, PodHealth::Pending);

        let exited = pod(
            serde_json::json!({"phase": "Running", "containerStatuses": [{
                "name": "dex", "image": "", "imageID": "", "ready": false, "restartCount": 1,
                "state": {"terminated": {"exitCode": 2, "reason": "Error"}}
            }]}),
        );
        assert_eq!(exited.reason, "Error (code 2)");

        let ready = pod(
            serde_json::json!({"phase": "Running", "containerStatuses": [{
                "name": "dex", "image": "", "imageID": "", "ready": true, "restartCount": 1,
                "state": {"running": {}}
            }]}),
        );
        assert_eq!(ready.health, PodHealth::Ready);
        assert_eq!(
            pod(serde_json::json!({"phase": "Succeeded"})).health,
            PodHealth::Ready
        );
    }

    #[test]
    fn usage_is_the_rate_between_two_readings() {
        let reading = |cpu: f64, joules: f64| {
            parse_metrics(&format!(
                "# TYPE oasys_pod_cpu_seconds_total counter\n\
                 oasys_cri_requests_total{{method=\"Version\"}} 7\n\
                 oasys_pod_cpu_seconds_total{{namespace=\"auth\",pod=\"dex\",sandbox=\"a\"}} {cpu}\n\
                 oasys_pod_energy_joules_total{{namespace=\"auth\",pod=\"dex\",sandbox=\"a\"}} {joules}\n\
                 oasys_pod_vm_memory_bytes{{namespace=\"auth\",pod=\"dex\",sandbox=\"a\"}} 0\n\
                 oasys_pod_vm_configured_memory_bytes{{namespace=\"auth\",pod=\"dex\",sandbox=\"a\"}} 1024\n"
            ))
        };
        let (before, after) = (reading(10.0, 4.0), reading(13.0, 10.0));
        assert_eq!(
            usage(&before, &after, 2.0),
            [PodUsage {
                name: "auth/dex".into(),
                cpu: Some(1.5),
                watts: Some(3.0),
                memory: None,
                configured_memory: 1024,
            }]
        );
        // Compteur remis à zéro (VM recréée) : pas de débit négatif.
        assert_eq!(usage(&after, &before, 2.0)[0].cpu, None);
    }
}
