//! What an environment must run, compiled from its manifest: the only thing the supervisor reads.

use super::mac::{self, MacSpec, Surroundings};
use super::metrics::MetricsSpec;
use super::process::Service;
use super::rollout::ScaleSpec;
use super::runners::{self, RunnerSpec};
use super::{postgres, valkey};
use crate::config::{
    DevCacheConfig, EgressPolicy, Manifest, NetworkMode, Runtime, WorkloadConfig,
    WorkloadReadinessConfig, validate_identifier,
};
use crate::engine::{Action, ProjectPlan};
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{POSTGRES_PORT, VALKEY_PORT};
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
    /// Shared services its applications may reach: port by name in the platform environment.
    pub services: BTreeMap<String, u16>,
    /// What `oasys gateway serve` sends to the applications, by host name.
    pub routes: BTreeMap<String, RouteSpec>,
    pub apps: BTreeMap<String, AppSpec>,
    #[serde(default)]
    pub runners: BTreeMap<String, RunnerSpec>,
    /// By application. Kept out of `AppSpec`: scraping an application does not restart it.
    #[serde(default)]
    pub metrics: BTreeMap<String, MetricsSpec>,
    /// By application, for those that differ from the default. Kept out of `AppSpec` too: more
    /// replicas do not restart the others.
    #[serde(default)]
    pub scales: BTreeMap<String, ScaleSpec>,
}

impl EnvironmentSpec {
    pub fn scale(&self, app: &str) -> ScaleSpec {
        self.scales.get(app).copied().unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub app: String,
    pub port: u16,
    /// Only lets signed-in people through.
    #[serde(default)]
    pub sso: bool,
    /// The application serves this host with a certificate of its own, inside its environment too.
    #[serde(default)]
    pub tls: bool,
    /// Receives the identity of the device certificate, if the browser presents one.
    #[serde(default)]
    pub device_identity: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSpec {
    pub image: String,
    /// Replaces the image's entrypoint and arguments, unless empty.
    pub command: Vec<String>,
    /// Replaces the image's arguments, unless empty. Left out of the fingerprint of the
    /// applications without any, which this field must not restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Values by secret then key. `env` wins over them, and the last secret over the previous ones.
    pub secrets: BTreeMap<String, BTreeMap<String, String>>,
    /// Order in which `secrets` apply.
    pub env_from: Vec<String>,
    pub cpus: u32,
    /// What the application can use; the VM gets the overhead of its kernel on top.
    pub memory_mib: u64,
    pub readiness: Option<Readiness>,
    /// Mounts the synced sources, read-only, on `/workspace`.
    pub workspace: bool,
    pub caches: Vec<DevCacheConfig>,
    /// Where to mount a disk that outlives the application itself.
    pub data: Option<String>,
    /// Contents by name, readable in `FILES`. Only a shared service has some.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// A CI job: runs once, with every right on its machine. Left out of the fingerprint of the
    /// others, which this field must not restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub job: bool,
    /// Runs as root instead of the user of the image, which could not write to a new data disk.
    /// Only for a shared service.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub root: bool,
    /// Runs on the Mac, without a machine: neither `image` nor its size mean anything then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<Service>,
    /// An application of a project that runs on the Mac too, from its sources. Same remark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<MacSpec>,
}

/// Directory of the machine holding the files of its specification.
pub const FILES: &str = "/etc/oasys";

/// How to know that an application can be used.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Readiness {
    /// `port` is always set.
    Http(WorkloadReadinessConfig),
    /// A command that succeeds, run in the machine.
    Command { args: Vec<String>, env: Vec<String> },
}

impl AppSpec {
    /// A service of the Mac, without its secrets and files.
    pub fn on_mac(service: Service) -> Self {
        Self {
            image: String::new(),
            command: Vec::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            secrets: BTreeMap::new(),
            env_from: Vec::new(),
            cpus: 0,
            memory_mib: 0,
            readiness: None,
            workspace: false,
            caches: Vec::new(),
            data: None,
            files: BTreeMap::new(),
            job: false,
            root: false,
            service: Some(service),
            mac: None,
        }
    }

    pub fn has_machine(&self) -> bool {
        self.service.is_none() && self.mac.is_none()
    }

    /// Changes whenever the application has to restart to follow its specification.
    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_vec(self).expect("a specification always serializes to JSON");
        hex::encode(Sha256::digest(json))
    }

    /// A variable that a service of the Mac cannot do without.
    pub fn variable(&self, name: &str) -> anyhow::Result<String> {
        self.variables()
            .find_map(|(key, value)| (key == name).then_some(value))
            .with_context(|| format!("variable {name} absente"))
    }

    /// Variables added to those of the image, by increasing priority.
    pub fn variables(&self) -> impl Iterator<Item = (String, String)> {
        self.secret_variables()
            .chain(&self.env)
            .map(|(key, value)| (key.clone(), value.clone()))
    }

    /// Those that come from its secrets, by increasing priority.
    pub fn secret_variables(&self) -> impl Iterator<Item = (&String, &String)> {
        self.env_from
            .iter()
            .filter_map(|name| self.secrets.get(name))
            .flatten()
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
    service("nats", services.nats.as_ref().map(|s| s.enabled));
    service("kafka", services.kafka.as_ref().map(|s| s.enabled));
    service("dapr", services.dapr.as_ref().map(|s| s.enabled));
    service(
        "openfeature",
        services.openfeature.as_ref().map(|s| s.enabled),
    );
    for app in &manifest.workloads {
        if app.metrics.as_ref().is_some_and(|metrics| metrics.profiles) {
            found.push(format!("app {} : metrics.profiles", app.name));
        }
    }
    found.extend(manifest.ci.runners.iter().filter_map(runners::unsupported));
    if !manifest.network.inter_namespaces.is_empty() {
        found.push("network.inter_namespaces".into());
    }
    found
}

/// Hosts of the applications, then those of the routers. As on Kubernetes, the gateway tells them
/// apart by host name alone.
fn routes(manifest: &Manifest) -> BTreeMap<String, RouteSpec> {
    let apps = manifest.workloads.iter().flat_map(|app| {
        app.routes
            .iter()
            .map(move |host| (host, app.name.as_str(), app.port, app.sso))
    });
    let routers = manifest.routers.iter().filter_map(|router| {
        let app = manifest
            .workloads
            .iter()
            .find(|app| app.name == router.service)?;
        Some((&router.host, app.name.as_str(), app.port, router.sso))
    });
    apps.chain(routers)
        .map(|(host, app, port, sso)| {
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            (
                host,
                RouteSpec {
                    app: app.into(),
                    port,
                    sso,
                    tls: false,
                    device_identity: false,
                },
            )
        })
        .collect()
}

/// Name of the secret holding the variables of the shared services. A manifest cannot declare it.
const SERVICE_CREDENTIALS: &str = "oasys service credentials";

/// Compiles the manifest with the values of its secrets, by name, and the variables of the services
/// it enables.
pub fn compile(
    manifest: &Manifest,
    secrets: Vec<(String, BTreeMap<String, String>)>,
    service_variables: Vec<(&'static str, String)>,
) -> Result<EnvironmentSpec> {
    if manifest.namespace() == PLATFORM_NAMESPACE {
        bail!("{PLATFORM_NAMESPACE} est réservé aux services partagés d'Oasys");
    }
    let unsupported = unsupported(manifest);
    if !unsupported.is_empty() {
        bail!(
            "le moteur natif ne prend pas encore en charge : {}. Retire ces éléments, ou garde le \
             moteur Kubernetes (engine = \"kubernetes\")",
            unsupported.join(", ")
        );
    }
    let mut secrets = secrets.into_iter().collect::<BTreeMap<_, _>>();
    if !service_variables.is_empty() {
        let variables = service_variables
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect();
        secrets.insert(SERVICE_CREDENTIALS.into(), variables);
    }
    let runners = manifest
        .ci
        .runners
        .iter()
        .map(|runner| {
            if manifest.workloads.iter().any(|app| app.name == runner.name) {
                bail!("runner {} : une app porte déjà ce nom", runner.name);
            }
            let spec = RunnerSpec::compile(runner, &secrets)
                .with_context(|| format!("runner {}", runner.name))?;
            Ok((runner.name.clone(), spec))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    // Same meaning as on Kubernetes, where the strict mode never opens the Internet.
    let egress = match (manifest.network.egress, manifest.network.mode) {
        (EgressPolicy::AllowAll, NetworkMode::Strict) => EgressPolicy::DnsOnly,
        (egress, _) => egress,
    };
    if !runners.is_empty() && egress != EgressPolicy::AllowAll {
        bail!(
            "un runner doit joindre GitHub : ajoute mode = \"local\" et egress = \"allow-all\" au \
             bloc network"
        );
    }
    let services = &manifest.services;
    let postgres = services.postgres.as_ref().is_some_and(|s| s.enabled);
    let valkey = services.redis.as_ref().is_some_and(|s| s.enabled);
    let services = [
        (postgres, postgres::APP, POSTGRES_PORT),
        (valkey, valkey::APP, VALKEY_PORT),
    ]
    .into_iter()
    .filter(|(enabled, ..)| *enabled)
    .map(|(_, app, port)| (app.to_string(), port))
    .collect();
    let around = Surroundings {
        namespace: manifest.namespace(),
        apps: &manifest.workloads,
        services: &services,
        egress,
    };
    let apps = manifest
        .workloads
        .iter()
        .map(|app| {
            let compiled = compile_app(app, &secrets).and_then(|spec| match app.runtime {
                Runtime::Linux => Ok(spec),
                Runtime::Mac => mac::compile(spec, app, &around),
            });
            Ok((
                app.name.clone(),
                compiled.with_context(|| format!("app {}", app.name))?,
            ))
        })
        .collect::<Result<_>>()?;
    mac::refuse_shared_caches(&apps)?;
    Ok(EnvironmentSpec {
        project: manifest.project.clone(),
        environment: manifest.environment.clone(),
        egress,
        runners,
        services,
        apps,
        routes: routes(manifest),
        metrics: manifest
            .workloads
            .iter()
            .filter_map(|app| Some((app, app.metrics.as_ref()?)))
            .map(|(app, metrics)| {
                let spec = MetricsSpec::compile(app, metrics)
                    .with_context(|| format!("app {}", app.name))?;
                Ok((app.name.clone(), spec))
            })
            .collect::<Result<_>>()?,
        scales: manifest
            .workloads
            .iter()
            .map(|app| {
                let scale = ScaleSpec::compile(app).with_context(|| format!("app {}", app.name))?;
                Ok((app.name.clone(), scale))
            })
            .filter(|scale| !matches!(scale, Ok((_, scale)) if *scale == ScaleSpec::default()))
            .collect::<Result<_>>()?,
    })
}

fn compile_app(
    app: &WorkloadConfig,
    secrets: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<AppSpec> {
    // The name becomes a host name, a directory and a VM identifier.
    validate_identifier("app", &app.name, 40)?;
    // First, so that the project's own secrets win, as on Kubernetes.
    let env_from = secrets
        .contains_key(SERVICE_CREDENTIALS)
        .then_some(SERVICE_CREDENTIALS)
        .into_iter()
        .chain(
            app.env_from
                .iter()
                .map(|reference| reference.strip_prefix("secret.").unwrap_or(reference)),
        )
        .map(String::from)
        .collect::<Vec<_>>();
    let (cpus, memory_mib) = size(app)?;
    Ok(AppSpec {
        image: app.image.clone(),
        command: app.dev.as_ref().map_or_else(
            || app.command.clone(),
            |dev| {
                vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    dev_entrypoint(dev, app.runtime),
                ]
            },
        ),
        args: app.args.clone(),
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
            Readiness::Http(WorkloadReadinessConfig {
                port: Some(port),
                ..readiness
            })
        }),
        workspace: app.dev.is_some(),
        caches: app
            .dev
            .as_ref()
            .map_or_else(Vec::new, |dev| dev.caches.clone()),
        data: app.data.clone(),
        files: BTreeMap::new(),
        job: false,
        root: false,
        service: None,
        mac: None,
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
    let cpus = cpu.map_or(Ok(DEFAULT_CPUS), whole_cpus)?;
    let memory_mib = memory.map_or(Ok(DEFAULT_MEMORY_MIB), mebibytes)?;
    Ok((cpus.clamp(1, host), memory_mib))
}

pub fn whole_cpus(raw: &str) -> Result<u32> {
    Ok(quantity(raw)?.ceil() as u32)
}

pub fn mebibytes(raw: &str) -> Result<u64> {
    Ok((quantity(raw)? / MIB).ceil() as u64)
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
    let no_runner = BTreeMap::new();
    let runners = current.map_or(&no_runner, |current| &current.runners);
    let no_route = BTreeMap::new();
    let routes = current.map_or(&no_route, |current| &current.routes);
    let running = current.map_or(&none, |current| &current.apps);
    match current {
        None => plan.pending(Action::Create, "network".into(), Vec::new()),
        Some(current) => {
            let changes = [
                ("egress", current.egress != wanted.egress),
                ("services", current.services != wanted.services),
            ];
            let changed = changes.into_iter().filter(|(_, changed)| *changed);
            let details = changed
                .map(|(name, _)| name.to_string())
                .collect::<Vec<_>>();
            if details.is_empty() {
                plan.unchanged += 1;
            } else {
                plan.pending(Action::Update, "network".into(), details);
            }
        }
    }
    for (name, app) in &wanted.apps {
        let resource = format!("app/{name}");
        match running.get(name) {
            None => plan.pending(Action::Create, resource, Vec::new()),
            Some(before) => {
                let mut changed = changed_fields(before, app);
                let scale = current.map_or_else(ScaleSpec::default, |current| current.scale(name));
                changed.extend(changed_fields(&scale, &wanted.scale(name)));
                if changed.is_empty() {
                    plan.unchanged += 1;
                } else {
                    plan.pending(Action::Update, resource, changed);
                }
            }
        }
    }
    for name in running
        .keys()
        .filter(|name| !wanted.apps.contains_key(*name))
    {
        plan.pending(Action::Delete, format!("app/{name}"), Vec::new());
    }
    for (name, runner) in &wanted.runners {
        let resource = format!("runner/{name}");
        match runners.get(name) {
            None => plan.pending(Action::Create, resource, Vec::new()),
            Some(before) if before == runner => plan.unchanged += 1,
            Some(before) => plan.pending(Action::Update, resource, changed_fields(before, runner)),
        }
    }
    for name in runners
        .keys()
        .filter(|name| !wanted.runners.contains_key(*name))
    {
        plan.pending(Action::Delete, format!("runner/{name}"), Vec::new());
    }
    for (host, route) in &wanted.routes {
        let resource = format!("route/{host}");
        let target = |route: &RouteSpec| {
            let access = if route.sso { " (sso)" } else { "" };
            format!("{}:{}{access}", route.app, route.port)
        };
        match routes.get(host) {
            None => plan.pending(Action::Create, resource, Vec::new()),
            Some(before) if before == route => plan.unchanged += 1,
            Some(before) => {
                let change = format!("{} → {}", target(before), target(route));
                plan.pending(Action::Update, resource, vec![change]);
            }
        }
    }
    for host in routes
        .keys()
        .filter(|host| !wanted.routes.contains_key(*host))
    {
        plan.pending(Action::Delete, format!("route/{host}"), Vec::new());
    }
    let no_metrics = BTreeMap::new();
    let metrics = current.map_or(&no_metrics, |current| &current.metrics);
    for (name, spec) in &wanted.metrics {
        let resource = format!("metrics/{name}");
        match metrics.get(name) {
            None => plan.pending(Action::Create, resource, Vec::new()),
            Some(before) if before == spec => plan.unchanged += 1,
            Some(before) => plan.pending(Action::Update, resource, changed_fields(before, spec)),
        }
    }
    for name in metrics
        .keys()
        .filter(|name| !wanted.metrics.contains_key(*name))
    {
        plan.pending(Action::Delete, format!("metrics/{name}"), Vec::new());
    }
    plan
}

/// Paths of the fields that differ, down to the names of variables but never their values.
fn changed_fields<T: Serialize>(before: &T, after: &T) -> Vec<String> {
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
    let json =
        |spec| serde_json::to_value(spec).expect("a specification always serializes to JSON");
    let mut found = Vec::new();
    walk("", &json(before), &json(after), &mut found);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EngineKind, default_hcl_template, default_manifest_template};

    const HEADER: &str = "project \"demo\" {\n environment = \"dev\"\n domain = \"demo.test\"\n engine = \"native\"\n}\n";

    fn manifest(body: &str) -> Manifest {
        let manifest = Manifest::from_hcl(&format!("{HEADER}{body}")).unwrap();
        manifest.validate().unwrap();
        manifest
    }

    fn compiled(body: &str) -> EnvironmentSpec {
        let secrets = BTreeMap::from([("KEY".to_string(), "hidden".to_string())]);
        compile(&manifest(body), vec![("app".into(), secrets)], Vec::new()).unwrap()
    }

    #[test]
    fn everything_it_cannot_run_is_refused_at_once() {
        let manifest = manifest(
            r#"
kafka "main" { enabled = true }
nats "main" { enabled = false }
app "web" {
  image = "example/web"
  port = 80
  metrics { profiles = true }
}
"#,
        );
        let Err(error) = compile(&manifest, Vec::new(), Vec::new()) else {
            panic!("manifeste accepté");
        };
        let error = error.to_string();
        for part in ["service kafka", "metrics.profiles"] {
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
    fn an_application_chooses_its_arguments_and_keeps_its_data() {
        let environment = compiled(
            r#"
app "cache" {
  image = "redis:7"
  args  = ["redis-server", "--appendonly", "yes"]
  data  = "/data"
}
app "worker" { image = "example/worker" }
"#,
        );
        let cache = &environment.apps["cache"];
        assert!(cache.command.is_empty());
        assert_eq!(cache.args.len(), 3);
        assert_eq!(cache.data.as_deref(), Some("/data"));
        // An upgrade of Oasys restarts none of those that use nothing new.
        let worker = serde_json::to_value(&environment.apps["worker"]).unwrap();
        assert!(worker.get("args").is_none());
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
    fn postgres_gives_its_url_to_every_application() {
        let manifest = manifest(
            r#"
postgres "main" { enabled = true }
secret "app" { generate = ["DATABASE_URL"] }
app "api" {
  image = "x"
  port = 80
}
app "own" {
  image = "x"
  port = 80
  env_from = ["app"]
}
"#,
        );
        let own = BTreeMap::from([("DATABASE_URL".to_string(), "own".to_string())]);
        let environment = compile(
            &manifest,
            vec![("app".into(), own)],
            vec![("DATABASE_URL", "shared".into())],
        )
        .unwrap();
        assert_eq!(environment.services[postgres::APP], POSTGRES_PORT);
        let url = |app: &str| environment.apps[app].variables().last().unwrap().1;
        assert_eq!(url("api"), "shared");
        assert_eq!(url("own"), "own");
    }

    #[test]
    fn hosts_lead_to_the_port_of_their_application() {
        let environment = compiled(
            r#"
app "web" {
  image = "x"
  port = 5173
  route = "Demo.test"
}
app "api" {
  image = "x"
  port = 8080
  ports = [8081]
}
router "hooks" {
  kind = "webhook"
  host = "hooks.demo.test"
  service = "api"
}
"#,
        );
        let route = |host: &str| {
            let route = &environment.routes[host];
            (route.app.as_str(), route.port)
        };
        assert_eq!(environment.routes.len(), 2);
        assert_eq!(route("demo.test"), ("web", 5173));
        assert_eq!(route("hooks.demo.test"), ("api", 8080));

        let mut before = environment.clone();
        before.routes.remove("demo.test");
        before.routes.get_mut("hooks.demo.test").unwrap().port = 1;
        let plan = diff(Some(&before), &environment);
        assert_eq!(plan.changes.len(), 2);
        assert_eq!(plan.changes[1].details, ["api:1 → api:8080"]);
        assert_eq!(
            diff(Some(&environment), &before)
                .changes
                .last()
                .unwrap()
                .action,
            Action::Delete
        );
    }

    #[test]
    fn new_projects_use_this_engine() {
        let hcl = Manifest::from_hcl(&default_hcl_template("shop", "oasys")).unwrap();
        let yaml: Manifest =
            serde_yaml_ng::from_str(&default_manifest_template("shop", "oasys")).unwrap();
        for manifest in [hcl, yaml] {
            manifest.validate().unwrap();
            assert_eq!(manifest.engine, Some(EngineKind::Native));
            compile(&manifest, Vec::new(), Vec::new()).unwrap();
        }
    }

    #[test]
    fn replicas_do_not_restart_their_application() {
        let app = |scale: &str| {
            let body = format!("app \"api\" {{\n image = \"x\"\n port = 80\n {scale}\n}}\n");
            compile(&manifest(&body), Vec::new(), Vec::new())
        };
        let compiled = |scale: &str| app(scale).ok().unwrap();
        let (one, three) = (compiled(""), compiled("replicas = 3"));
        assert!(one.scales.is_empty() && one.apps == three.apps);
        let plan = diff(Some(&one), &three);
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(plan.changes[0].details, ["replicas"]);
        assert!(diff(Some(&three), &three).changes.is_empty());

        let scale = |strategy: &str| compiled(&format!("strategy {{ {strategy} }}")).scale("api");
        assert_eq!(scale("max_unavailable = 0").surge, 1);
        assert_eq!(scale("max_surge = 1").unavailable, 0);
        assert_eq!(scale("max_surge = 0"), ScaleSpec::default());
        for refused in [
            "replicas = 0",
            "strategy {\n max_surge = 0\n max_unavailable = 0\n}",
        ] {
            assert!(app(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn metrics_do_not_restart_their_application() {
        let app = |metrics: &str| {
            compiled(&format!(
                "app \"api\" {{\n image = \"x\"\n port = 8080\n {metrics}\n}}\n"
            ))
        };
        let (before, after) = (app(""), app("metrics {}"));
        assert_eq!(after.metrics["api"].port, 8080);
        assert_eq!(after.metrics["api"].path, "/metrics");
        assert!(before.apps == after.apps);
        let plan = diff(Some(&before), &after);
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(plan.changes[0].resource, "metrics/api");
        assert_eq!(
            diff(Some(&after), &before).changes[0].action,
            Action::Delete
        );
        let elsewhere = app("metrics {\n port = 9100\n path = \"/stats\"\n}");
        assert_eq!(
            diff(Some(&after), &elsewhere).changes[0].details,
            ["path", "port"]
        );
    }

    #[test]
    fn runners_need_the_internet_and_a_secret() {
        let compile = |network: &str, runner: &str| {
            let body = format!(
                "{network}\nsecret \"github\" {{\n from_env_file = \".env\"\n keys = [\"github_token\"]\n}}\n\
                 runner \"ci\" {{\n github_url = \"https://github.com/acme/app\"\n {runner}\n}}\n"
            );
            let token = BTreeMap::from([("github_token".to_string(), "hidden".to_string())]);
            compile(&manifest(&body), vec![("github".into(), token)], Vec::new())
                .map_err(|error| format!("{error:#}"))
        };
        let open = "network {\n mode = \"local\"\n egress = \"allow-all\"\n}";
        let linux = "secret = \"github\"\n mode = \"linux-dind\"";
        let environment = compile(open, linux).ok().unwrap();
        assert_eq!(environment.runners["ci"].max, 2);
        let mut before = environment.clone();
        before.runners.get_mut("ci").unwrap().max = 1;
        let plan = diff(Some(&before), &environment);
        assert_eq!(plan.changes[0].details, ["max"]);
        assert!(!plan.to_string().contains("hidden"));

        let error = |network, runner| compile(network, runner).err().unwrap();
        let sized = format!("{linux}\n cpu = \"2\"\n memory = \"3Gi\"");
        let runner = &compile(open, &sized).ok().unwrap().runners["ci"];
        assert_eq!((runner.cpus, runner.memory_mib), (2, 3072));
        let tiny = format!("{linux}\n memory = \"256Mi\"");
        assert!(error(open, &tiny).contains("1Gi"));

        assert!(error("", linux).contains("allow-all"));
        assert!(error(open, "secret = \"other\"\n mode = \"linux-dind\"").contains("other"));
        assert!(error(open, "secret = \"github\"\n mode = \"darwin\"").contains("mode darwin"));
    }

    #[test]
    fn the_platform_environment_is_reserved() {
        let manifest = Manifest::from_hcl(
            &HEADER
                .replace("demo\"", "oasys\"")
                .replace("\"dev\"", "\"platform\""),
        )
        .unwrap();
        assert!(compile(&manifest, Vec::new(), Vec::new()).is_err());
    }

    #[test]
    fn invalid_quantities_and_names_are_refused() {
        for quantity in ["", "Mi", "12Zi", "0", "-1"] {
            assert!(super::quantity(quantity).is_err(), "{quantity:?}");
        }
        let manifest = manifest("app \"../api\" {\n image = \"x\"\n port = 80\n}\n");
        assert!(compile(&manifest, Vec::new(), Vec::new()).is_err());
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
