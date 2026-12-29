//! The Prometheus shared by every environment. It scrapes the applications that declare metrics,
//! and receives from the supervisor what each machine uses. Only the Mac reaches it: it holds the
//! figures of every project.
//!
//! The supervisor lists what to scrape in a file that Prometheus reads again by itself: neither it
//! nor the applications restart when another project comes.

use super::NativeEngine;
use super::observe::{Machine, machines};
use super::ports::{http_status_of, listen, relay_all};
use super::rollout::{application, machine_name};
use super::spec::{AppSpec, EnvironmentSpec, FILES, Readiness};
use super::store::{Layout, Phase, app_key};
use crate::config::{WorkloadConfig, WorkloadMetricsConfig, WorkloadReadinessConfig};
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{PROMETHEUS_PORT, PROMETHEUS_SERVICE};
use anyhow::{Context, Result, bail};
use oasys_vmd_client::VmdClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use tokio::time::MissedTickBehavior;

/// Name of the application.
pub const APP: &str = PROMETHEUS_SERVICE;
const IMAGE: &str = "docker.io/prom/prometheus:v3.16.0";
const CONFIG: &str = "prometheus.json";
/// Where Prometheus finds the applications to scrape.
pub const TARGETS: &str = "/etc/oasys-targets.json";
const MEMORY_MIB: u64 = 512;
const PERIOD: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Where an application serves its metrics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSpec {
    pub port: u16,
    pub path: String,
}

impl MetricsSpec {
    pub fn compile(app: &WorkloadConfig, metrics: &WorkloadMetricsConfig) -> Result<Self> {
        if !metrics.path.starts_with('/') {
            bail!("metrics.path doit commencer par / : {:?}", metrics.path);
        }
        Ok(Self {
            port: metrics.port.unwrap_or(app.port),
            path: metrics.path.clone(),
        })
    }
}

/// The server to run.
pub fn service() -> AppSpec {
    let config = json!({
        "global": {"scrape_interval": format!("{}s", PERIOD.as_secs())},
        "scrape_configs": [{
            "job_name": "applications",
            "file_sd_configs": [{"files": [TARGETS], "refresh_interval": "5s"}]
        }]
    });
    AppSpec {
        image: IMAGE.into(),
        command: vec![
            "/bin/prometheus".into(),
            format!("--config.file={FILES}/{CONFIG}"),
            "--storage.tsdb.path=/prometheus".into(),
            "--storage.tsdb.retention.time=15d".into(),
            "--storage.tsdb.retention.size=4GB".into(),
            "--web.enable-otlp-receiver".into(),
        ],
        env: BTreeMap::new(),
        secrets: BTreeMap::new(),
        env_from: Vec::new(),
        cpus: 1,
        memory_mib: MEMORY_MIB,
        readiness: Some(Readiness::Http(WorkloadReadinessConfig {
            path: "/-/ready".into(),
            port: Some(PROMETHEUS_PORT),
            period_seconds: 2,
            timeout_seconds: 5,
        })),
        workspace: false,
        caches: Vec::new(),
        data: Some("/prometheus".into()),
        files: BTreeMap::from([(CONFIG.to_string(), config.to_string())]),
        job: false,
        root: true,
        targets: true,
        service: None,
    }
}

/// A machine to scrape.
pub struct Target<'a> {
    pub namespace: &'a str,
    pub machine: String,
    pub address: SocketAddrV4,
    path: &'a str,
}

/// Every replica to scrape, `address` giving the one of a machine.
pub fn targets<'a>(
    environments: &'a BTreeMap<String, EnvironmentSpec>,
    address: impl Fn(&str, &str) -> Option<Ipv4Addr>,
) -> Vec<Target<'a>> {
    let mut targets = Vec::new();
    for (namespace, environment) in environments {
        for (app, metrics) in &environment.metrics {
            for slot in environment.scale(app).replicas() {
                let machine = machine_name(app, slot);
                if let Some(address) = address(namespace, &machine) {
                    targets.push(Target {
                        namespace,
                        machine,
                        address: SocketAddrV4::new(address, metrics.port),
                        path: &metrics.path,
                    });
                }
            }
        }
    }
    targets
}

/// The list as Prometheus reads it.
pub fn target_list(targets: &[Target]) -> String {
    let list = targets
        .iter()
        .map(|target| {
            json!({
                "targets": [target.address.to_string()],
                "labels": {
                    "__metrics_path__": target.path,
                    "namespace": target.namespace,
                    "app": application(&target.machine).0,
                    "instance": format!("{}/{}", target.namespace, target.machine)
                }
            })
        })
        .collect();
    Value::Array(list).to_string()
}

/// Consumption of the machines, as an OTLP request.
fn consumption(machines: &[Machine]) -> Value {
    let series = |name: &str, counter: bool, value: &dyn Fn(&Machine) -> Option<f64>| {
        let points = machines
            .iter()
            .filter_map(|machine| {
                let value = value(machine)?;
                let (namespace, name) = machine.key.split_once('.')?;
                let instance = format!("{namespace}/{name}");
                Some(json!({
                    "attributes": [
                        {"key": "namespace", "value": {"stringValue": namespace}},
                        {"key": "app", "value": {"stringValue": application(name).0}},
                        {"key": "instance", "value": {"stringValue": instance}}
                    ],
                    "timeUnixNano": machine.stats.timestamp_ns.to_string(),
                    "asDouble": value
                }))
            })
            .collect::<Vec<_>>();
        // Prometheus warns about a series without any value.
        if points.is_empty() {
            None
        } else if counter {
            Some(json!({"name": name, "sum": {
                "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": points
            }}))
        } else {
            Some(json!({"name": name, "gauge": {"dataPoints": points}}))
        }
    };
    let metrics = [
        series("oasys_vm_cpu_seconds_total", true, &|machine| {
            Some(machine.stats.cpu_ns as f64 / 1e9)
        }),
        series("oasys_vm_energy_joules_total", true, &|machine| {
            Some(machine.stats.energy_mj? as f64 / 1e3)
        }),
        series("oasys_vm_memory_bytes", false, &|machine| {
            machine.footprint().map(|bytes| bytes as f64)
        }),
        series("oasys_vm_configured_memory_bytes", false, &|machine| {
            (machine.configured_memory > 0).then_some(machine.configured_memory as f64)
        }),
    ];
    json!({"resourceMetrics": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "oasys"}}
        ]},
        "scopeMetrics": [{
            "scope": {"name": "oasys"},
            "metrics": metrics.into_iter().flatten().collect::<Vec<_>>()
        }]
    }]})
}

async fn send(layout: &Layout) -> Result<()> {
    let vmd = VmdClient::connect(layout.vmd_socket()).await?;
    let body = consumption(&machines(layout, &vmd).await?).to_string();
    let request = format!(
        "POST /api/v1/otlp/v1/metrics HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let key = app_key(PLATFORM_NAMESPACE, APP);
    match http_status_of(&vmd, &key, PROMETHEUS_PORT, request).await? {
        200..=299 => Ok(()),
        status => bail!("Prometheus répond {status}"),
    }
}

/// Sends the consumption of the machines as long as `is_ready` finds Prometheus there.
pub async fn report(layout: Layout, is_ready: impl Fn() -> bool) {
    let mut tick = tokio::time::interval(PERIOD);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut problem = None;
    loop {
        tick.tick().await;
        if !is_ready() {
            continue;
        }
        let result = tokio::time::timeout(TIMEOUT, send(&layout))
            .await
            .context("pas de réponse de Prometheus")
            .flatten();
        let next = result.err().map(|error| format!("{error:#}"));
        if next != problem {
            match &next {
                Some(problem) => eprintln!("consommation des VM : {problem}"),
                None => eprintln!("consommation des VM : de nouveau envoyée"),
            }
            problem = next;
        }
    }
}

#[derive(Deserialize)]
struct TargetsAnswer {
    data: ActiveTargets,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActiveTargets {
    active_targets: Vec<ActiveTarget>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActiveTarget {
    labels: BTreeMap<String, String>,
    health: String,
    last_error: String,
}

impl ActiveTarget {
    fn describe(&self) -> String {
        let name = self.labels.get("instance").map_or("?", String::as_str);
        match self.health.as_str() {
            "up" => format!("{name} : relevée"),
            "down" => format!("{name} : en échec ({})", self.last_error),
            _ => format!("{name} : pas encore relevée"),
        }
    }
}

/// Graphs worth a link, by title.
const GRAPHS: [(&str, &str); 3] = [
    (
        "processeur (cœurs)",
        "sum by (namespace, app) (rate(oasys_vm_cpu_seconds_total[1m]))",
    ),
    ("mémoire", "oasys_vm_memory_bytes"),
    (
        "énergie (watts)",
        "sum by (namespace, app) (rate(oasys_vm_energy_joules_total[1m]))",
    ),
];

fn graph_url(base: &str, expression: &str) -> Result<String> {
    let parameters = [
        ("g0.expr", expression),
        ("g0.tab", "graph"),
        ("g0.range_input", "1h"),
    ];
    Ok(reqwest::Url::parse_with_params(&format!("{base}/query"), parameters)?.to_string())
}

impl NativeEngine<'_> {
    /// `oasys native metrics`: opens Prometheus on the Mac until Ctrl-C.
    pub fn metrics(&self, port: u16) -> Result<()> {
        let machine = app_key(PLATFORM_NAMESPACE, APP);
        let server = self
            .layout
            .status()?
            .context("superviseur arrêté (oasys native up)")?
            .apps
            .remove(&machine)
            .context("aucune métrique : ajoute un bloc metrics à une app, puis oasys apply")?;
        if server.phase != Phase::Ready {
            bail!("{APP} : {}", super::describe(&server));
        }
        let _relay = relay_all(
            &self.layout,
            vec![(listen(port)?, machine, PROMETHEUS_PORT)],
        )?;
        let base = format!("http://127.0.0.1:{port}");
        let runtime = tokio::runtime::Runtime::new().context("runtime Tokio")?;
        let answer = runtime.block_on(async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(TIMEOUT)
                .build()?;
            let request = client.get(format!("{base}/api/v1/targets?state=active"));
            let response = request.send().await?.error_for_status()?;
            anyhow::Ok(response.bytes().await?)
        })?;
        let answer: TargetsAnswer =
            serde_json::from_slice(&answer).context("réponse illisible de Prometheus")?;
        for target in &answer.data.active_targets {
            println!("{}", target.describe());
        }
        println!("\nPrometheus : {base}");
        for (title, expression) in GRAPHS {
            println!("  {title} : {}", graph_url(&base, expression)?);
        }
        println!("ouvert sur ce Mac uniquement ; Ctrl-C ferme l'accès");
        runtime.block_on(tokio::signal::ctrl_c())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oasys_vmd_client::proto::VmStats;

    #[test]
    fn machines_without_a_measure_are_left_out() {
        let machine = |key: &str, energy_mj, host_footprint_bytes| Machine {
            key: key.into(),
            configured_memory: 1 << 30,
            stats: VmStats {
                cpu_ns: 1_500_000_000,
                energy_mj,
                host_footprint_bytes,
                timestamp_ns: 7,
                ..Default::default()
            },
        };
        let machines = [
            machine("shop-dev.api", Some(2_500), 4096),
            machine("shop-dev.web", None, 0),
        ];
        let request = consumption(&machines);
        let metrics = &request["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
        let points = |index: usize, kind: &str| metrics[index][kind]["dataPoints"].clone();
        assert_eq!(points(0, "sum")[1]["asDouble"], 1.5);
        assert_eq!(points(0, "sum")[1]["timeUnixNano"], "7");
        assert_eq!(points(1, "sum").as_array().unwrap().len(), 1);
        assert_eq!(points(1, "sum")[0]["asDouble"], 2.5);
        assert_eq!(points(2, "gauge").as_array().unwrap().len(), 1);
        assert_eq!(points(3, "gauge").as_array().unwrap().len(), 2);
        let app = &points(2, "gauge")[0]["attributes"][1]["value"]["stringValue"];
        assert_eq!(app, "api");
        let unmeasured = consumption(&machines[1..]);
        let metrics = &unmeasured["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
        assert_eq!(metrics.as_array().unwrap().len(), 2);
    }

    #[test]
    fn graph_links_keep_their_expression() {
        let url = graph_url("http://127.0.0.1:9090", "rate(a{b=\"c\"}[1m]) + 1").unwrap();
        let url = reqwest::Url::parse(&url).unwrap();
        assert_eq!(
            url.query_pairs().next().unwrap().1,
            "rate(a{b=\"c\"}[1m]) + 1"
        );
    }
}
