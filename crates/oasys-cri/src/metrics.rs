use crate::runtime::Runtime;
use crate::state::SandboxState;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;

/// Compteurs d'appels CRI, par méthode gRPC.
#[derive(Default)]
pub struct Metrics {
    requests: Mutex<BTreeMap<String, u64>>,
}

impl Metrics {
    /// `path` : chemin gRPC (`/runtime.v1.RuntimeService/RunPodSandbox`).
    pub fn record(&self, path: &str) {
        let method = path.rsplit('/').next().unwrap_or(path).to_string();
        *self
            .requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(method)
            .or_default() += 1;
    }

    fn snapshot(&self) -> BTreeMap<String, u64> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Exposition Prometheus : énergie et mémoire par pod-vm, appels CRI.
pub async fn render(runtime: &Runtime, metrics: &Metrics) -> String {
    let mut out = String::new();
    out.push_str("# HELP oasys_cri_requests_total Appels CRI reçus, par méthode.\n# TYPE oasys_cri_requests_total counter\n");
    for (method, count) in metrics.snapshot() {
        let _ = writeln!(
            out,
            "oasys_cri_requests_total{{method=\"{}\"}} {count}",
            escape(&method)
        );
    }
    let sandboxes = runtime
        .state
        .sandboxes()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.state == SandboxState::Ready && s.booted);
    let mut energy = String::new();
    let mut footprint = String::new();
    let mut configured = String::new();
    let mut cpu = String::new();
    for sandbox in sandboxes {
        let labels = format!(
            "namespace=\"{}\",pod=\"{}\",sandbox=\"{}\"",
            escape(&sandbox.namespace),
            escape(&sandbox.name),
            &sandbox.id[..sandbox.id.len().min(12)]
        );
        let _ = writeln!(
            configured,
            "oasys_pod_vm_configured_memory_bytes{{{labels}}} {}",
            sandbox.memory_mib * 1024 * 1024
        );
        let Ok(stats) = runtime.vmd.vm_stats(&sandbox.id).await else {
            continue;
        };
        if let Some(mj) = stats.energy_mj {
            let _ = writeln!(
                energy,
                "oasys_pod_energy_joules_total{{{labels}}} {}",
                mj as f64 / 1000.0
            );
        }
        let _ = writeln!(
            footprint,
            "oasys_pod_vm_memory_bytes{{{labels}}} {}",
            stats.host_footprint_bytes
        );
        let _ = writeln!(
            cpu,
            "oasys_pod_cpu_seconds_total{{{labels}}} {}",
            stats.cpu_ns as f64 / 1e9
        );
    }
    out.push_str("# HELP oasys_pod_energy_joules_total Énergie consommée par la pod-vm (processus VirtualMachine).\n# TYPE oasys_pod_energy_joules_total counter\n");
    out.push_str(&energy);
    out.push_str("# HELP oasys_pod_vm_memory_bytes Empreinte mémoire physique de la pod-vm sur l'hôte.\n# TYPE oasys_pod_vm_memory_bytes gauge\n");
    out.push_str(&footprint);
    out.push_str("# HELP oasys_pod_vm_configured_memory_bytes Mémoire attribuée à la pod-vm (limits + surcoût).\n# TYPE oasys_pod_vm_configured_memory_bytes gauge\n");
    out.push_str(&configured);
    out.push_str("# HELP oasys_pod_cpu_seconds_total Temps CPU consommé dans la pod-vm.\n# TYPE oasys_pod_cpu_seconds_total counter\n");
    out.push_str(&cpu);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_counted_per_method() {
        let metrics = Metrics::default();
        metrics.record("/runtime.v1.RuntimeService/Version");
        metrics.record("/runtime.v1.RuntimeService/Version");
        metrics.record("/runtime.v1.ImageService/PullImage");
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot["Version"], 2);
        assert_eq!(snapshot["PullImage"], 1);
        assert_eq!(escape("a\"b"), "a\\\"b");
    }
}
