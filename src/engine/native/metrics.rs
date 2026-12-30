//! The Prometheus shared by every environment, a process of the Mac. It scrapes the applications
//! that declare metrics, through the supervisor (`scrape.rs`), and receives from it what each
//! machine uses. Only the Mac reaches it: it holds the figures of every project.
//!
//! The supervisor lists what to scrape in a file that Prometheus reads again by itself: neither it
//! nor the applications restart when another project comes.

use super::observe::{Machine, machines};
use super::process::{Launch, Place, Service, write_private};
use super::rollout::{application, machine_name};
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::{Layout, Phase, app_key, create_dir};
use super::{NativeEngine, perses};
use crate::config::{WorkloadConfig, WorkloadMetricsConfig};
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::PROMETHEUS_SERVICE;
use anyhow::{Context, Result, bail};
use oasys_vmd_client::VmdClient;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::time::MissedTickBehavior;

/// Name of the application.
pub const APP: &str = PROMETHEUS_SERVICE;
pub const PROBE: &[&str] = &[
    "/bin/sh",
    "-c",
    r#"curl --disable --silent --show-error --fail --max-time 5 --output /dev/null \
"http://127.0.0.1:$OASYS_PORT/-/ready""#,
];
const TARGETS: &str = "targets.json";
/// Beyond it, Prometheus frees its memory more often.
const MEMORY: &str = "256MiB";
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
    AppSpec::on_mac(Service::Prometheus)
}

/// Writes the configuration. The supervisor writes the list of applications.
pub fn prepare(place: &Place, port: u16) -> Result<Launch> {
    create_dir(&place.data)?;
    let config = json!({
        "global": {"scrape_interval": format!("{}s", PERIOD.as_secs())},
        "scrape_configs": [{
            "job_name": "applications",
            "file_sd_configs": [{"files": [place.run.join(TARGETS)], "refresh_interval": "5s"}]
        }]
    });
    let path = place.run.join("prometheus.json");
    write_private(&path, &config.to_string())?;
    let argument = |name: &str, value: &Path| {
        let mut argument = OsString::from(name);
        argument.push(value);
        argument
    };
    let mut args = vec![
        argument("--config.file=", &path),
        argument("--storage.tsdb.path=", &place.data),
    ];
    args.extend(
        [
            &format!("--web.listen-address=127.0.0.1:{port}"),
            "--storage.tsdb.retention.time=15d",
            "--storage.tsdb.retention.size=4GB",
            "--web.enable-otlp-receiver",
            // No web page may read the figures: an origin is an address, or `null`.
            "--web.cors.origin=none",
            "--no-auto-gomemlimit",
        ]
        .map(OsString::from),
    );
    Ok(Launch {
        program: place.program.join("bin/prometheus"),
        args,
        env: vec![("GOMEMLIMIT", MEMORY.into())],
    })
}

/// A machine to scrape.
pub struct Target<'a> {
    pub namespace: &'a str,
    pub machine: String,
    pub port: u16,
    pub path: &'a str,
}

impl Target<'_> {
    /// Path under which the supervisor serves it.
    pub fn source(&self) -> String {
        format!("/{}/{}", self.namespace, self.machine)
    }
}

/// Every replica to scrape.
pub fn targets(environments: &BTreeMap<String, EnvironmentSpec>) -> Vec<Target<'_>> {
    let mut targets = Vec::new();
    for (namespace, environment) in environments {
        for (app, metrics) in &environment.metrics {
            let replicas = environment.scale(app).replicas();
            targets.extend(replicas.map(|slot| Target {
                namespace,
                machine: machine_name(app, slot),
                port: metrics.port,
                path: &metrics.path,
            }));
        }
    }
    targets
}

/// Tells Prometheus what to scrape, all of it at this port of the loopback.
pub fn write_targets(layout: &Layout, targets: &[Target], port: u16) -> Result<()> {
    let path = Place::new(layout, Service::Prometheus).run.join(TARGETS);
    let list = target_list(targets, port);
    if fs::read_to_string(&path).is_ok_and(|current| current == list) {
        return Ok(());
    }
    write_private(&path, &list)
}

/// The list as Prometheus reads it.
fn target_list(targets: &[Target], port: u16) -> String {
    let list = targets
        .iter()
        .map(|target| {
            json!({
                "targets": [format!("127.0.0.1:{port}")],
                "labels": {
                    "__metrics_path__": target.source(),
                    "namespace": target.namespace,
                    "app": application(&target.machine).0,
                    "instance": &target.source()[1..]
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

pub fn client() -> reqwest::Result<Client> {
    Client::builder().no_proxy().timeout(TIMEOUT).build()
}

fn address(layout: &Layout, service: Service) -> Result<String> {
    let port = Place::new(layout, service).port()?;
    Ok(format!("http://127.0.0.1:{port}"))
}

async fn send(layout: &Layout, client: &Client) -> Result<()> {
    let vmd = VmdClient::connect(layout.vmd_socket()).await?;
    let consumption = consumption(&machines(layout, &vmd).await?).to_string();
    let base = address(layout, Service::Prometheus)?;
    client
        .post(format!("{base}/api/v1/otlp/v1/metrics"))
        .header("content-type", "application/json")
        .body(consumption)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Sends the consumption of the machines as long as `is_ready` finds Prometheus there.
pub async fn report(layout: Layout, client: Client, is_ready: impl Fn() -> bool) {
    let mut tick = tokio::time::interval(PERIOD);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut problem = None;
    loop {
        tick.tick().await;
        if !is_ready() {
            continue;
        }
        let result = tokio::time::timeout(TIMEOUT, send(&layout, &client))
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

impl NativeEngine<'_> {
    /// `oasys native metrics`: which applications answer, and where to look at the figures.
    pub fn metrics(&self) -> Result<()> {
        let status = self
            .layout
            .status()?
            .context("superviseur arrêté (oasys native up)")?;
        for app in [APP, perses::APP] {
            let server = status
                .apps
                .get(&app_key(PLATFORM_NAMESPACE, app))
                .context("aucune métrique : ajoute un bloc metrics à une app, puis oasys apply")?;
            if server.phase != Phase::Ready {
                bail!("{app} : {}", super::describe(server));
            }
        }
        let base = address(&self.layout, Service::Prometheus)?;
        let runtime = tokio::runtime::Runtime::new().context("runtime Tokio")?;
        let answer = runtime.block_on(async {
            let request = client()?.get(format!("{base}/api/v1/targets?state=active"));
            let response = request.send().await?.error_for_status()?;
            anyhow::Ok(response.bytes().await?)
        })?;
        let answer: TargetsAnswer =
            serde_json::from_slice(&answer).context("réponse illisible de Prometheus")?;
        for target in &answer.data.active_targets {
            println!("{}", target.describe());
        }
        let dashboards = address(&self.layout, Service::Perses)?;
        println!("\ntableau de bord : {dashboards}{}", perses::DASHBOARD);
        println!("Prometheus : {base}");
        println!("ouverts sur ce Mac uniquement");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;
    use crate::engine::native::spec::compile;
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
    fn prometheus_only_knows_the_declared_metrics() {
        let manifest = Manifest::from_hcl(
            "project \"demo\" {\n environment = \"dev\"\n domain = \"demo.test\"\n}\n\
             app \"api\" {\n image = \"x\"\n port = 80\n metrics { port = 9100 }\n}\n\
             app \"web\" {\n image = \"x\"\n port = 80\n}\n",
        )
        .unwrap();
        let demo = compile(&manifest, Vec::new(), Vec::new()).unwrap();
        let environments = BTreeMap::from([("demo-dev".to_string(), demo)]);
        let targets = targets(&environments);
        assert_eq!(targets.len(), 1);
        assert_eq!((targets[0].port, targets[0].path), (9100, "/metrics"));
        let list = target_list(&targets, 4000);
        assert!(list.contains("\"127.0.0.1:4000\"") && list.contains("\"/demo-dev/api\""));
    }
}
