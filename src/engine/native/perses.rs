//! Perses, which draws the figures of Prometheus: a process of the Mac, without a machine. Only the
//! Mac reaches it. Its own dashboard is written again at every start; those people create are kept
//! next to the data.

use super::process::{Launch, Place, Service, write_private};
use super::spec::AppSpec;
use super::store::{create_dir, remove};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;

/// Name of the application.
pub const APP: &str = "oasys-perses";
pub const PROBE: &[&str] = &[
    "/bin/sh",
    "-c",
    r#"curl --disable --silent --show-error --fail --max-time 5 --output /dev/null \
"http://127.0.0.1:$OASYS_PORT/api/v1/health""#,
];
/// Page of the dashboard of the machines.
pub const DASHBOARD: &str = "/projects/oasys/dashboards/machines";
const KEY_FILE: &str = "encryption-key";

/// The server to run.
pub fn service() -> AppSpec {
    AppSpec::on_mac(Service::Perses)
}

/// A curve per application, among those chosen at the top of the page.
fn panel(title: &str, query: &str, unit: &str) -> Value {
    json!({"kind": "Panel", "spec": {
        "display": {"name": title},
        "plugin": {"kind": "TimeSeriesChart", "spec": {
            "legend": {"position": "bottom", "mode": "table", "values": ["last", "max"]},
            "yAxis": {"min": 0, "format": {"unit": unit, "shortValues": true}}
        }},
        "queries": [{"kind": "TimeSeriesQuery", "spec": {"plugin": {
            "kind": "PrometheusTimeSeriesQuery",
            "spec": {
                "query": query.replace("CHOSEN", r#"namespace=~"$namespace",app=~"$app""#),
                "seriesNameFormat": "{{namespace}}/{{app}}"
            }
        }}}]
    }})
}

/// A choice between the values of a label.
fn choice(label: &str, title: &str, matcher: &str) -> Value {
    json!({"kind": "ListVariable", "spec": {
        "name": label,
        "display": {"name": title},
        "allowMultiple": true,
        "allowAllValue": true,
        "defaultValue": "$__all",
        "plugin": {"kind": "PrometheusLabelValuesVariable", "spec": {
            "labelName": label,
            "matchers": [matcher]
        }}
    }})
}

/// What Perses knows from the start: where Prometheus is, and a dashboard of the machines.
fn provisioned(prometheus: u16) -> Value {
    let panels = [
        (
            "cpu",
            panel(
                "Processeur (cœurs)",
                "sum by (namespace, app) (rate(oasys_vm_cpu_seconds_total{CHOSEN}[1m]))",
                "decimal",
            ),
        ),
        (
            "memory",
            panel(
                "Mémoire",
                "sum by (namespace, app) (oasys_vm_memory_bytes{CHOSEN})",
                "bytes",
            ),
        ),
        (
            "energy",
            panel(
                "Puissance (watts)",
                "sum by (namespace, app) (rate(oasys_vm_energy_joules_total{CHOSEN}[1m]))",
                "decimal",
            ),
        ),
        (
            "scrapes",
            panel(
                "Instances dont les métriques répondent",
                "sum by (namespace, app) (up{CHOSEN})",
                "decimal",
            ),
        ),
    ];
    let items = panels
        .iter()
        .enumerate()
        .map(|(index, (name, _))| {
            json!({
                "x": index % 2 * 12, "y": index / 2 * 10, "width": 12, "height": 10,
                "content": {"$ref": format!("#/spec/panels/{name}")}
            })
        })
        .collect::<Vec<_>>();
    json!([
        {"kind": "GlobalDatasource", "metadata": {"name": "prometheus"}, "spec": {
            "default": true,
            "plugin": {"kind": "PrometheusDatasource", "spec": {"proxy": {
                "kind": "HTTPProxy",
                "spec": {"url": format!("http://127.0.0.1:{prometheus}")}
            }}}
        }},
        {"kind": "Project", "metadata": {"name": "oasys"}, "spec": {
            "display": {"name": "Oasys"}
        }},
        {"kind": "Dashboard", "metadata": {"name": "machines", "project": "oasys"}, "spec": {
            "display": {"name": "VM et applications"},
            "duration": "1h",
            "refreshInterval": "30s",
            "variables": [
                choice("namespace", "Environnement", "oasys_vm_memory_bytes"),
                choice("app", "Application", r#"oasys_vm_memory_bytes{namespace=~"$namespace"}"#)
            ],
            "panels": BTreeMap::from(panels.clone()),
            "layouts": [{"kind": "Grid", "spec": {"items": items}}]
        }}
    ])
}

/// Writes the configuration, with where Prometheus is now.
pub fn prepare(place: &Place, port: u16) -> Result<Launch> {
    create_dir(&place.data)?;
    let key = place.data.join(KEY_FILE);
    if !key.exists() {
        // Protects the passwords that a dashboard may need.
        write_private(&key, &hex::encode(rand::random::<[u8; 16]>()))?;
    }
    // Unpacked again at every start: another version brings its own.
    let plugins = place.run.join("plugins");
    remove(fs::remove_dir_all(&plugins))?;
    let provisioning = place.run.join("provisioning");
    create_dir(&provisioning)?;
    let prometheus = place.upstream_port()?.context("Perses sans Prometheus")?;
    write_private(
        &provisioning.join("oasys.json"),
        &provisioned(prometheus).to_string(),
    )?;
    let config = json!({
        "security": {"encryption_key_file": key},
        "database": {"file": {"folder": place.data.join("database"), "extension": "json"}},
        "plugin": {"path": plugins, "archive_paths": [place.program.join("plugins")]},
        "provisioning": {"folders": [provisioning]},
        // Its sandbox leaves it Prometheus alone there.
        "datasource": {"proxy": {
            "allowed_hosts": ["127.0.0.1"], "allowed_networks": ["127.0.0.1"]
        }},
        "frontend": {
            "important_dashboards": [{
                "dashboards": [{"project": "oasys", "dashboard": "machines"}]
            }]
        }
    });
    let path = place.run.join("perses.json");
    write_private(&path, &config.to_string())?;
    let mut argument = OsString::from("--config=");
    argument.push(path);
    Ok(Launch {
        program: place.program.join("bin/perses"),
        args: vec![
            argument,
            format!("--web.listen-address=127.0.0.1:{port}").into(),
        ],
        env: Vec::new(),
    })
}
