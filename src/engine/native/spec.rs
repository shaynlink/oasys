//! What an environment must run, compiled from its manifest: the only thing the supervisor reads.

use crate::config::{
    DevCacheConfig, EgressPolicy, Manifest, NetworkMode, WorkloadConfig, WorkloadReadinessConfig,
    validate_identifier,
};
use crate::engine::{Action, ProjectPlan};
use crate::render::dev_entrypoint;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Ceiling of an application that declares none. It is not reserved: an idle VM gives its unused
/// memory back to macOS.
const DEFAULT_MEMORY_MIB: u64 = 1024;
const DEFAULT_CPUS: u32 = 2;
const MIB: f64 = 1024.0 * 1024.0;

/// Contains secret values: stored with mode 0600, and deliberately not `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSpec {
    pub project: String,
    pub environment: String,
    pub egress: EgressPolicy,
    pub apps: BTreeMap<String, AppSpec>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSpec {
    pub image: String,
    /// Replaces the image's entrypoint and command, unless empty.
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Values by secret then key. `env` wins over them, and the last secret over the previous ones.
    pub secrets: BTreeMap<String, BTreeMap<String, String>>,
    /// Order in which `secrets` apply.
    pub env_from: Vec<String>,
    pub cpus: u32,
    /// What the application can use; the VM gets the overhead of its kernel on top.
    pub memory_mib: u64,
    /// `port` is always set.
    pub readiness: Option<WorkloadReadinessConfig>,
    /// Mounts the synced sources, read-only, on `/workspace`.
    pub workspace: bool,
    pub caches: Vec<DevCacheConfig>,
}

impl AppSpec {
    /// Changes whenever the application has to restart to follow its specification.
    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_vec(self).expect("a specification always serializes to JSON");
        hex::encode(Sha256::digest(json))
    }

    /// Variables added to those of the image, by increasing priority.
    pub fn variables(&self) -> impl Iterator<Item = (String, String)> {
        self.env_from
            .iter()
            .filter_map(|name| self.secrets.get(name))
            .chain([&self.env])
            .flatten()
            .map(|(key, value)| (key.clone(), value.clone()))
    }
}

/// What the manifest declares and this engine cannot run yet.
fn unsupported(manifest: &Manifest) -> Vec<String> {
    let mut found = Vec::new();
    let services = &manifest.services;
    let mut service = |name: &str, enabled: Option<bool>| {
        if enabled == Some(true) {
            found.push(format!("service {name}"));
        }
    };
    service("postgres", services.postgres.as_ref().map(|s| s.enabled));
    service("valkey", services.redis.as_ref().map(|s| s.enabled));
    service("nats", services.nats.as_ref().map(|s| s.enabled));
    service("kafka", services.kafka.as_ref().map(|s| s.enabled));
    service("dapr", services.dapr.as_ref().map(|s| s.enabled));
    service(
        "openfeature",
        services.openfeature.as_ref().map(|s| s.enabled),
    );
    for app in &manifest.workloads {
        if app.replicas != 1 {
            found.push(format!("app {} : replicas = {}", app.name, app.replicas));
        }
        if !app.routes.is_empty() {
            found.push(format!("app {} : routes HTTPS", app.name));
        }
        if app.metrics.is_some() {
            found.push(format!("app {} : metrics", app.name));
        }
        if app
            .strategy
            .as_ref()
            .is_some_and(|strategy| strategy.max_unavailable == Some(0))
        {
            found.push(format!("app {} : strategy.max_unavailable = 0", app.name));
        }
    }
    found.extend(
        manifest
            .routers
            .iter()
            .map(|r| format!("router {}", r.name)),
    );
    found.extend(
        manifest
            .tunnels
            .iter()
            .map(|t| format!("tunnel {}", t.name)),
    );
    found.extend(
        manifest
            .ci
            .runners
            .iter()
            .map(|r| format!("runner {}", r.name)),
    );
    if !manifest.network.inter_namespaces.is_empty() {
        found.push("network.inter_namespaces".into());
    }
    found
}

/// Compiles the manifest with the values of its secrets, by name.
pub fn compile(
    manifest: &Manifest,
    secrets: Vec<(String, BTreeMap<String, String>)>,
) -> Result<EnvironmentSpec> {
    let unsupported = unsupported(manifest);
    if !unsupported.is_empty() {
        bail!(
            "le moteur natif ne prend pas encore en charge : {}. Retire ces éléments, ou garde le \
             moteur Kubernetes (engine = \"kubernetes\")",
            unsupported.join(", ")
        );
    }
    let secrets = secrets.into_iter().collect::<BTreeMap<_, _>>();
    Ok(EnvironmentSpec {
        project: manifest.project.clone(),
        environment: manifest.environment.clone(),
        // Same meaning as on Kubernetes, where the strict mode never opens the Internet.
        egress: match (manifest.network.egress, manifest.network.mode) {
            (EgressPolicy::AllowAll, NetworkMode::Strict) => EgressPolicy::DnsOnly,
            (egress, _) => egress,
        },
        apps: manifest
            .workloads
            .iter()
            .map(|app| {
                let spec =
                    compile_app(app, &secrets).with_context(|| format!("app {}", app.name))?;
                Ok((app.name.clone(), spec))
            })
            .collect::<Result<_>>()?,
    })
}

fn compile_app(
    app: &WorkloadConfig,
    secrets: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<AppSpec> {
    // The name becomes a host name, a directory and a VM identifier.
    validate_identifier("app", &app.name, 40)?;
    let env_from = app
        .env_from
        .iter()
        .map(|reference| {
            reference
                .strip_prefix("secret.")
                .unwrap_or(reference)
                .to_string()
        })
        .collect::<Vec<_>>();
    let (cpus, memory_mib) = size(app)?;
    Ok(AppSpec {
        image: app.image.clone(),
        command: app.dev.as_ref().map_or_else(Vec::new, |dev| {
            vec!["/bin/sh".into(), "-c".into(), dev_entrypoint(dev)]
        }),
        env: app.env.clone(),
        secrets: env_from
            .iter()
            .map(|name| {
                let values = secrets
                    .get(name)
                    .with_context(|| format!("secret inconnu : {name}"))?;
                Ok((name.clone(), values.clone()))
            })
            .collect::<Result<_>>()?,
        env_from,
        cpus,
        memory_mib,
        readiness: app.readiness.clone().map(|readiness| {
            let port = readiness.port.unwrap_or(app.port);
            WorkloadReadinessConfig {
                port: Some(port),
                ..readiness
            }
        }),
        workspace: app.dev.is_some(),
        caches: app
            .dev
            .as_ref()
            .map_or_else(Vec::new, |dev| dev.caches.clone()),
    })
}

/// Virtual CPUs and memory: the limit if there is one, else what the application requests.
fn size(app: &WorkloadConfig) -> Result<(u32, u64)> {
    let mut cpu = None;
    let mut memory = None;
    if let Some(resources) = &app.resources {
        for section in [&resources.limits, &resources.requests] {
            let (section_cpu, section_memory) = match section {
                Some(values) => (&values.cpu, &values.memory),
                None => (&resources.cpu, &resources.memory),
            };
            cpu = cpu.or(section_cpu.as_deref());
            memory = memory.or(section_memory.as_deref());
        }
    }
    let host = std::thread::available_parallelism().map_or(DEFAULT_CPUS, |n| n.get() as u32);
    let cpus = match cpu {
        Some(cpu) => quantity(cpu)?.ceil() as u32,
        None => DEFAULT_CPUS,
    };
    let memory_mib = match memory {
        Some(memory) => (quantity(memory)? / MIB).ceil() as u64,
        None => DEFAULT_MEMORY_MIB,
    };
    Ok((cpus.clamp(1, host), memory_mib))
}

/// Kubernetes quantity (`500m`, `1.5`, `512Mi`), as the manifest writes them for both engines.
fn quantity(raw: &str) -> Result<f64> {
    let split = raw
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(raw.len());
    let (number, suffix) = raw.split_at(split);
    let factor = match suffix {
        "" => 1.0,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "Ki" => 1024.0,
        "Mi" => MIB,
        "Gi" => 1024.0 * MIB,
        _ => bail!("quantité invalide : {raw:?}"),
    };
    let number: f64 = number
        .parse()
        .with_context(|| format!("quantité invalide : {raw:?}"))?;
    if number <= 0.0 {
        bail!("quantité nulle : {raw:?}");
    }
    Ok(number * factor)
}

/// Compares the wanted environment with the one last applied.
pub fn diff(current: Option<&EnvironmentSpec>, wanted: &EnvironmentSpec) -> ProjectPlan {
    let mut plan = ProjectPlan {
        project: wanted.project.clone(),
        environment: wanted.environment.clone(),
        namespace: format!("{}-{}", wanted.project, wanted.environment),
        changes: Vec::new(),
        unchanged: 0,
    };
    let none = BTreeMap::new();
    let running = current.map_or(&none, |current| &current.apps);
    match current {
        None => plan.pending(Action::Create, "network".into(), Vec::new()),
        Some(current) if current.egress != wanted.egress => {
            plan.pending(Action::Update, "network".into(), vec!["egress".into()]);
        }
        Some(_) => plan.unchanged += 1,
    }
    for (name, app) in &wanted.apps {
        let resource = format!("app/{name}");
        match running.get(name) {
            None => plan.pending(Action::Create, resource, Vec::new()),
            Some(before) if before == app => plan.unchanged += 1,
            Some(before) => plan.pending(Action::Update, resource, changed_fields(before, app)),
        }
    }
    for name in running
        .keys()
        .filter(|name| !wanted.apps.contains_key(*name))
    {
        plan.pending(Action::Delete, format!("app/{name}"), Vec::new());
    }
    plan
}

/// Paths of the fields that differ, down to the names of variables but never their values.
fn changed_fields(before: &AppSpec, after: &AppSpec) -> Vec<String> {
    fn walk(path: &str, before: &Value, after: &Value, found: &mut Vec<String>) {
        if before == after {
            return;
        }
        let (Value::Object(before), Value::Object(after)) = (before, after) else {
            found.push(path.to_string());
            return;
        };
        for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            let value = |object: &serde_json::Map<String, Value>| {
                object.get(key).cloned().unwrap_or(Value::Null)
            };
            walk(&path, &value(before), &value(after), found);
        }
    }
    let json = |app| serde_json::to_value(app).expect("a specification always serializes to JSON");
    let mut found = Vec::new();
    walk("", &json(before), &json(after), &mut found);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "project \"demo\" {\n environment = \"dev\"\n domain = \"demo.test\"\n engine = \"native\"\n}\n";

    fn manifest(body: &str) -> Manifest {
        let manifest = Manifest::from_hcl(&format!("{HEADER}{body}")).unwrap();
        manifest.validate().unwrap();
        manifest
    }

    fn compiled(body: &str) -> EnvironmentSpec {
        let secrets = BTreeMap::from([("KEY".to_string(), "hidden".to_string())]);
        compile(&manifest(body), vec![("app".into(), secrets)]).unwrap()
    }

    #[test]
    fn everything_it_cannot_run_is_refused_at_once() {
        let manifest = manifest(
            r#"
postgres "main" { enabled = true }
nats "main" { enabled = false }
app "web" {
  image = "example/web"
  port = 80
  replicas = 2
  routes = ["web.demo.test"]
}
"#,
        );
        let Err(error) = compile(&manifest, Vec::new()) else {
            panic!("manifeste accepté");
        };
        let error = error.to_string();
        for part in ["service postgres", "app web : replicas = 2", "routes HTTPS"] {
            assert!(error.contains(part), "{part} absent de {error}");
        }
        assert!(!error.contains("nats"), "{error}");
    }

    #[test]
    fn variables_override_secrets() {
        let environment = compiled(
            r#"
secret "app" { generate = ["KEY"] }
app "api" {
  image = "example/api"
  port = 80
  env_from = ["secret.app"]
  env = { KEY = "public", MODE = "dev" }
}
"#,
        );
        let variables: Vec<_> = environment.apps["api"].variables().collect();
        let last = variables.iter().rfind(|(key, _)| key == "KEY").unwrap();
        assert_eq!(last.1, "public");
        assert_eq!(variables.len(), 3);
    }

    #[test]
    fn limits_size_the_machine_and_the_shorthand_replaces_them() {
        let size = |resources: &str| {
            let environment = compiled(&format!(
                "app \"api\" {{\n image = \"x\"\n port = 80\n {resources}\n}}\n"
            ));
            let app = &environment.apps["api"];
            (app.cpus, app.memory_mib)
        };
        assert_eq!(size(""), (DEFAULT_CPUS, DEFAULT_MEMORY_MIB));
        assert_eq!(size("resources { memory = \"512Mi\" }").1, 512);
        assert_eq!(
            size(
                "resources {\n cpu = \"100m\"\n memory = \"1Gi\"\n limits { memory = \"2Gi\" }\n}"
            ),
            (1, 2048)
        );
    }

    #[test]
    fn invalid_quantities_and_names_are_refused() {
        for quantity in ["", "Mi", "12Zi", "0", "-1"] {
            assert!(super::quantity(quantity).is_err(), "{quantity:?}");
        }
        let manifest = manifest("app \"../api\" {\n image = \"x\"\n port = 80\n}\n");
        assert!(compile(&manifest, Vec::new()).is_err());
    }

    #[test]
    fn strict_mode_never_opens_the_internet() {
        let egress = |mode| {
            compiled(&format!(
                "network {{\n mode = \"{mode}\"\n egress = \"allow-all\"\n}}\n"
            ))
            .egress
        };
        assert_eq!(egress("strict"), EgressPolicy::DnsOnly);
        assert_eq!(egress("local"), EgressPolicy::AllowAll);
    }

    #[test]
    fn plans_name_what_changes_without_its_value() {
        let app = |env: &str| {
            compiled(&format!(
                "secret \"app\" {{ generate = [\"KEY\"] }}\napp \"api\" {{\n image = \"x\"\n port = 80\n env_from = [\"app\"]\n env = {{ {env} }}\n}}\n"
            ))
        };
        let before = app("A = \"1\", B = \"2\"");
        assert_eq!(diff(None, &before).changes.len(), 2);
        assert!(diff(Some(&before), &before).changes.is_empty());

        let mut after = app("A = \"1\", C = \"3\"");
        let secret = after.apps.get_mut("api").unwrap().secrets.get_mut("app");
        secret.unwrap().insert("KEY".into(), "rotated".into());
        let plan = diff(Some(&before), &after);
        assert_eq!(
            plan.changes[0].details,
            ["env.B", "env.C", "secrets.app.KEY"]
        );
        assert!(!plan.to_string().contains("rotated"));

        after.apps.clear();
        assert_eq!(
            diff(Some(&before), &after).changes[0].action,
            Action::Delete
        );
    }
}
