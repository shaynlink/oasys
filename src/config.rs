use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Validation and parsing errors for Oasys project manifests.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Version de manifeste non supportée '{0}' (attendu: 'v1')")]
    UnsupportedVersion(String),

    #[error(
        "Identifiant invalide pour {field} ('{value}'): doit respecter [a-z][a-z0-9-]{{1,{max_len}}}"
    )]
    InvalidIdentifier {
        field: &'static str,
        value: String,
        max_len: usize,
    },

    #[error(
        "Le TLD '.local' est interdit sur macOS (conflit mDNS/Bonjour) — utilise un TLD dédié comme 'oasys' ou 'test'"
    )]
    ForbiddenLocalTld,

    #[error(
        "Le domaine '{0}' utilise '.local' qui est interdit sur macOS — utilise '.oasys' ou '.test'"
    )]
    ForbiddenLocalDomain(String),

    #[error("Nom DNS invalide: '{0}'")]
    InvalidDnsName(String),

    #[error(
        "Port hôte invalide ({0}) pour '{1}': apple/container interdit les ports < 1024 sans privilèges root"
    )]
    PrivilegedHostPort(u16, String),

    #[error("Port hôte dupliqué dans network.local.expose_ports: {0}")]
    DuplicateHostPort(u16),

    #[error("Port invalide (0) dans la règle inter-namespaces '{0}'")]
    InvalidPort(String),

    #[error("Nom de workload dupliqué: '{0}'")]
    DuplicateWorkload(String),

    #[error("Le workload '{0}' doit avoir un nom et une image non vides")]
    InvalidWorkload(String),

    #[error("Préfixe invalide pour {field} ('{value}'): autorisé [a-z0-9][a-z0-9._-]{{0,99}}")]
    InvalidPrefix { field: &'static str, value: String },

    #[error("Runner CI '{name}' invalide: {reason}")]
    InvalidRunner { name: String, reason: String },

    #[error("Nom de runner CI dupliqué: '{0}'")]
    DuplicateRunner(String),

    #[error("Configuration HCL invalide: {0}")]
    InvalidHcl(String),

    #[error("oasys.hcl et oasys.yaml sont tous les deux présents : garde un seul format")]
    MixedManifestFormats,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub project: String,
    pub environment: String,
    /// What runs the environment. Unless said otherwise, the native engine, but for the projects
    /// already on a cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineKind>,
    pub domain: DomainConfig,
    pub network: NetworkConfig,
    #[serde(default)]
    pub services: ServicesConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub workloads: Vec<WorkloadConfig>,
    /// Explicit public routes whose delivery semantics differ from an app's web UI.
    #[serde(default)]
    pub routers: Vec<RouterConfig>,
    /// Explicit public tunnels. They are opt-in and never expose a web route.
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,
    #[serde(default)]
    pub secrets: Vec<SecretConfig>,
    #[serde(default)]
    pub ci: CiConfig,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    /// The Kubernetes cluster of the current context.
    Kubernetes,
    /// One micro-VM per application, supervised by Oasys itself.
    Native,
}

/// Where an application runs.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Runtime {
    /// The image, in a Linux container or machine.
    #[default]
    Linux,
    /// The sources, as processes of macOS with the programs installed there.
    Mac,
}

/// Intégration continue : runners GitHub Actions auto-scalés par ARC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CiConfig {
    #[serde(default)]
    pub runners: Vec<RunnerConfig>,
}

/// Où s'exécutent les jobs d'un runner.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerMode {
    /// Pod-VM Linux, Docker-in-Docker (conteneur dind privilégié dans la VM).
    LinuxDind,
    /// Pod-VM Linux, jobs conteneurisés lancés en pods (volume de travail oasys-apfs).
    LinuxKubernetes,
    /// VM macOS (image OCI au format Tart), deux au plus par Mac.
    Macos,
    /// VM Windows ARM (QEMU + Hypervisor.framework).
    Windows,
    /// Processus confinés sur l'hôte macOS, sans VM (`oasys cri up --enable-darwin-runtime`).
    Darwin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerConfig {
    /// Nom de la scale set, utilisé tel quel dans `runs-on:`.
    pub name: String,
    /// Organisation, dépôt ou entreprise (`https://github.com/<org>[/<repo>]`).
    pub github_url: String,
    /// Secret Kubernetes existant du namespace du projet (GitHub App ou PAT), jamais créé par Oasys.
    pub secret: String,
    pub mode: RunnerMode,
    /// Image du runner : image de VM obligatoire pour macOS et Windows ; pour Darwin, défaut
    /// `127.0.0.1:5050/oasys/darwin-runner:<version>` (`oasys vm image build darwin-runner`).
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub min: u32,
    #[serde(default = "default_runner_max")]
    pub max: u32,
    /// Taille du volume de travail en mode `linux-kubernetes`.
    #[serde(default = "default_work_volume")]
    pub work_volume: String,
    /// Plafonds de chaque job, en quantités Kubernetes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
}

fn default_runner_max() -> u32 {
    2
}

fn default_work_volume() -> String {
    "10Gi".into()
}

impl RunnerConfig {
    fn validate(&self) -> std::result::Result<(), ConfigError> {
        validate_identifier("ci.runners.name", &self.name, 40)?;
        let invalid = |reason: &str| ConfigError::InvalidRunner {
            name: self.name.clone(),
            reason: reason.into(),
        };
        let path = self
            .github_url
            .strip_prefix("https://github.com/")
            .ok_or_else(|| invalid("github_url doit commencer par https://github.com/"))?;
        if path.trim_matches('/').is_empty() || path.split('/').count() > 3 {
            return Err(invalid(
                "github_url doit viser une organisation, un dépôt ou une entreprise",
            ));
        }
        validate_identifier("ci.runners.secret", &self.secret, 62)?;
        if self.max == 0 || self.min > self.max {
            return Err(invalid("0 <= min <= max et max > 0"));
        }
        let vm = matches!(self.mode, RunnerMode::Macos | RunnerMode::Windows);
        if vm && self.image.as_deref().is_none_or(|i| i.trim().is_empty()) {
            return Err(invalid("image de VM obligatoire pour macOS et Windows"));
        }
        if self.mode == RunnerMode::Macos && self.max > 2 {
            return Err(invalid(
                "licence macOS : deux VM macOS au plus par Mac (max <= 2)",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainConfig {
    pub host: String,
    pub tld: String,
    #[serde(default = "default_true")]
    pub tls: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    Strict,
    InterNamespaces,
    Local,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicy {
    Deny,
    #[default]
    DnsOnly,
    AllowAll,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficDirection {
    #[default]
    Egress,
    Ingress,
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterNamespaceRule {
    pub namespace: String,
    #[serde(default)]
    pub direction: TrafficDirection,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExposedPort {
    pub service: String,
    pub host_port: u16,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LocalNetworkConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub vmnet_internal: bool,
    #[serde(default)]
    pub expose_ports: Vec<ExposedPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    #[serde(default)]
    pub egress: EgressPolicy,
    #[serde(default)]
    pub inter_namespaces: Vec<InterNamespaceRule>,
    #[serde(default)]
    pub local: Option<LocalNetworkConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ServicesConfig {
    #[serde(default)]
    pub postgres: Option<PostgresServiceConfig>,
    #[serde(default)]
    pub redis: Option<RedisServiceConfig>,
    #[serde(default)]
    pub nats: Option<NatsServiceConfig>,
    #[serde(default)]
    pub kafka: Option<KafkaServiceConfig>,
    #[serde(default)]
    pub dapr: Option<ToggleServiceConfig>,
    #[serde(default)]
    pub openfeature: Option<ToggleServiceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresServiceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pg_conn_limit")]
    pub connection_limit: u32,
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Environment of the same project whose database is copied when this one is created. Never
    /// that of another project: a manifest reaches its own data only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RedisServiceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub allow_keys_command: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NatsServiceConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Préfixe de sujets NATS (défaut: `<project>.<environment>`).
    #[serde(default)]
    pub subject_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KafkaServiceConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Préfixe de topics Kafka (défaut: `<project>.<environment>`).
    #[serde(default)]
    pub topic_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ToggleServiceConfig {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Node,
    Python,
    Go,
    Rust,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheConfig {
    #[serde(default = "default_true")]
    pub oci_registry: bool,
    #[serde(default)]
    pub ecosystems: Vec<Ecosystem>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            oci_registry: true,
            ecosystems: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadConfig {
    pub name: String,
    pub image: String,
    /// 0, when left out, for an application that nobody connects to. Native engine only.
    #[serde(default)]
    pub port: u16,
    /// Additional container and Service ports. They are never public routes;
    /// use `network.local.expose_ports` to bind one on loopback explicitly.
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "default_one")]
    pub replicas: u32,
    #[serde(default)]
    pub routes: Vec<String>,
    /// Requires a sign-in on every route of the application. Native engine only.
    #[serde(default)]
    pub sso: bool,
    /// Where the application runs. Native engine only for the Mac.
    #[serde(default)]
    pub runtime: Runtime,
    /// Replaces the entrypoint of the image, and its arguments with `args`. Native engine only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Replaces the arguments that the image gives to its entrypoint. Native engine only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Directory kept on a disk that outlives the application. Native engine only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Named Oasys application Secrets injected into this workload.
    #[serde(default)]
    pub env_from: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// CPU and memory allocated to the workload container.
    #[serde(default)]
    pub resources: Option<WorkloadResources>,
    /// Rolling-update settings. `max_surge = 0` prevents duplicate webhook consumers.
    #[serde(default)]
    pub strategy: Option<WorkloadStrategy>,
    /// HTTP readiness check evaluated by Kubernetes before routing traffic.
    #[serde(default)]
    pub readiness: Option<WorkloadReadinessConfig>,
    /// Development loop configuration, interpreted by `oasys dev`.
    #[serde(default)]
    pub dev: Option<DevConfig>,
    /// Metrics are opt-in: a workload is not scraped unless it exposes a
    /// Prometheus-compatible endpoint.
    #[serde(default)]
    pub metrics: Option<WorkloadMetricsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadResources {
    /// Shorthand applied to both requests and limits when the explicit sections
    /// below are omitted.
    #[serde(default)]
    pub cpu: Option<String>,
    #[serde(default)]
    pub memory: Option<String>,
    #[serde(default)]
    pub requests: Option<WorkloadResourceQuantities>,
    #[serde(default)]
    pub limits: Option<WorkloadResourceQuantities>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WorkloadResourceQuantities {
    #[serde(default)]
    pub cpu: Option<String>,
    #[serde(default)]
    pub memory: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadStrategy {
    #[serde(default)]
    pub max_surge: Option<u32>,
    #[serde(default)]
    pub max_unavailable: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadReadinessConfig {
    pub path: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_probe_period_seconds")]
    pub period_seconds: u32,
    #[serde(default = "default_probe_timeout_seconds")]
    pub timeout_seconds: u32,
}

/// Purpose of a public route. Webhooks and interactions remain unauthenticated
/// and are rendered as their own Ingress objects, never mixed with a web UI.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RouterKind {
    Web,
    Webhook,
    Interaction,
}

impl RouterKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Webhook => "webhook",
            Self::Interaction => "interaction",
        }
    }

    pub(crate) const fn preserves_raw_body(self) -> bool {
        matches!(self, Self::Webhook | Self::Interaction)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterConfig {
    pub name: String,
    pub kind: RouterKind,
    pub host: String,
    pub service: String,
    #[serde(default = "default_router_path")]
    pub path: String,
    /// Requires a sign-in, on a web router only. Native engine only.
    #[serde(default)]
    pub sso: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelProvider {
    Cloudflare,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelConfig {
    pub name: String,
    pub provider: TunnelProvider,
    /// Named typed routes exposed by this tunnel. Web routes are refused.
    pub routers: Vec<String>,
}

/// Commands and paths Oasys needs to run a workload's development loop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevConfig {
    /// Source directory relative to the project manifest.
    pub sync: String,
    #[serde(default)]
    pub watch: Vec<String>,
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub install: Vec<String>,
    #[serde(default)]
    pub build: Vec<String>,
    #[serde(default)]
    pub migrate: Vec<String>,
    /// Per-pod writable caches. Source workspaces stay read-only.
    #[serde(default)]
    pub caches: Vec<DevCacheConfig>,
    /// Long-running command started after a successful build and migration.
    pub run: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevCacheConfig {
    pub name: String,
    pub mount_path: String,
}

/// Project secret material imported from a local env file or generated once by Oasys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretConfig {
    pub name: String,
    #[serde(default)]
    pub from_env_file: Option<String>,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub generate: Vec<String>,
    #[serde(skip)]
    source_dir: Option<PathBuf>,
}

impl SecretConfig {
    pub(crate) fn env_file_path(&self) -> Option<PathBuf> {
        self.from_env_file.as_ref().map(|file| {
            self.source_dir
                .as_ref()
                .map_or_else(|| PathBuf::from(file), |dir| dir.join(file))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadMetricsConfig {
    /// Defaults to the workload's service port.
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_metrics_path")]
    pub path: String,
    /// Enable Grafana Alloy's CPU and memory profiling discovery annotations.
    #[serde(default)]
    pub profiles: bool,
}

fn default_true() -> bool {
    true
}

fn default_one() -> u32 {
    1
}

fn default_metrics_path() -> String {
    "/metrics".into()
}

fn default_probe_period_seconds() -> u32 {
    5
}

fn default_probe_timeout_seconds() -> u32 {
    5
}

fn default_router_path() -> String {
    "/".into()
}

fn default_pg_conn_limit() -> u32 {
    20
}

impl Manifest {
    /// Parses and validates an `oasys.hcl` or `oasys.yaml` file from disk.
    ///
    /// When the conventional filename is requested, HCL is selected automatically
    /// if YAML is absent. Keeping both conventional files in one directory is an
    /// error: their precedence must never be implicit.
    pub fn load(path: &Path) -> Result<Self> {
        let path = resolve_manifest_path(path)?;
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("Lecture de {} impossible", path.display()))?;
        let mut manifest = match path.extension().and_then(|extension| extension.to_str()) {
            Some("hcl") => Self::from_hcl(&raw)
                .with_context(|| format!("HCL invalide dans {}", path.display()))?,
            _ => serde_yaml_ng::from_str(&raw)
                .with_context(|| format!("YAML invalide dans {}", path.display()))?,
        };
        let source_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        for secret in &mut manifest.secrets {
            secret.source_dir = Some(source_dir.clone());
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Compiles an HCL document. Unknown blocks and attributes, missing or repeated labels are
    /// errors: a typo must never silently drop part of an environment.
    pub(crate) fn from_hcl(raw: &str) -> Result<Self> {
        let document: Value = hcl::from_str(raw)?;
        let root = document
            .as_object()
            .ok_or_else(|| ConfigError::InvalidHcl("la racine doit être un objet".into()))?;
        if let Some(unknown) = root.keys().find(|key| !HCL_BLOCKS.contains(&key.as_str())) {
            return Err(ConfigError::InvalidHcl(format!(
                "bloc ou attribut inconnu: {unknown:?} (blocs acceptés: {})",
                HCL_BLOCKS.join(", ")
            ))
            .into());
        }
        if root.contains_key("valkey") && root.contains_key("redis") {
            return Err(ConfigError::InvalidHcl(
                "valkey et redis désignent le même service : garde un seul bloc".into(),
            )
            .into());
        }

        let (
            project,
            HclProject {
                environment,
                engine,
                domain,
                tls,
            },
        ) = single_labeled_block(root, "project")?
            .ok_or_else(|| ConfigError::InvalidHcl("bloc \"project\" manquant".into()))?;
        let (host, tld) = split_domain(&domain)?;

        let workloads = labeled_blocks::<HclApp>(root, "app")?
            .into_iter()
            .map(|(name, app)| WorkloadConfig {
                name,
                image: app.image,
                port: app.port,
                ports: app.ports,
                replicas: app.replicas,
                routes: app.routes.into_iter().chain(app.route).collect(),
                sso: app.sso,
                runtime: app.runtime,
                command: app.command,
                args: app.args,
                data: app.data,
                env_from: app.env_from,
                env: app.env,
                resources: app.resources,
                strategy: app.strategy,
                readiness: app.readiness,
                dev: app.dev,
                metrics: app.metrics,
            })
            .collect();
        let secrets = labeled_blocks::<HclSecret>(root, "secret")?
            .into_iter()
            .map(|(name, secret)| SecretConfig {
                name,
                from_env_file: secret.from_env_file,
                keys: secret.keys,
                generate: secret.generate,
                source_dir: None,
            })
            .collect();
        let routers = labeled_blocks::<HclRouter>(root, "router")?
            .into_iter()
            .map(|(name, router)| RouterConfig {
                name,
                kind: router.kind,
                host: router.host,
                service: router.service,
                path: router.path,
                sso: router.sso,
            })
            .collect();
        let tunnels = labeled_blocks::<HclTunnel>(root, "tunnel")?
            .into_iter()
            .map(|(name, tunnel)| TunnelConfig {
                name,
                provider: tunnel.provider,
                routers: tunnel.routers,
            })
            .collect();
        let runners = labeled_blocks::<HclRunner>(root, "runner")?
            .into_iter()
            .map(|(name, runner)| RunnerConfig {
                name,
                github_url: runner.github_url,
                secret: runner.secret,
                mode: runner.mode,
                image: runner.image,
                min: runner.min,
                max: runner.max,
                work_volume: runner.work_volume,
                cpu: runner.cpu,
                memory: runner.memory,
            })
            .collect();

        Ok(Self {
            version: "v1".into(),
            project,
            environment,
            engine,
            domain: DomainConfig { host, tld, tls },
            network: unlabeled_block(root, "network")?.unwrap_or(NetworkConfig {
                mode: NetworkMode::Strict,
                egress: EgressPolicy::DnsOnly,
                inter_namespaces: Vec::new(),
                local: None,
            }),
            services: ServicesConfig {
                postgres: service_block(root, "postgres")?,
                redis: match service_block(root, "valkey")? {
                    Some(valkey) => Some(valkey),
                    None => service_block(root, "redis")?,
                },
                nats: service_block(root, "nats")?,
                kafka: service_block(root, "kafka")?,
                dapr: service_block(root, "dapr")?,
                openfeature: service_block(root, "openfeature")?,
            },
            cache: unlabeled_block(root, "cache")?.unwrap_or_default(),
            workloads,
            routers,
            tunnels,
            secrets,
            ci: CiConfig { runners },
        })
    }

    /// Kubernetes would leave the protected routes open and the database empty: refused rather than
    /// ignored.
    pub fn refuse_native_only(&self) -> Result<(), ConfigError> {
        if self.workloads.iter().any(|w| w.runtime == Runtime::Mac) {
            return Err(ConfigError::InvalidHcl(
                "runtime = \"mac\" demande le moteur natif (engine = \"native\")".into(),
            ));
        }
        for (used, attribute) in [
            (
                self.workloads.iter().any(|w| w.port == 0),
                "une app sans port",
            ),
            (
                self.workloads
                    .iter()
                    .any(|w| !w.command.is_empty() || !w.args.is_empty()),
                "command ou args",
            ),
            (self.workloads.iter().any(|w| w.data.is_some()), "data"),
        ] {
            if used {
                return Err(ConfigError::InvalidHcl(format!(
                    "{attribute} demande le moteur natif (engine = \"native\")"
                )));
            }
        }
        if self.workloads.iter().any(|w| w.sso) || self.routers.iter().any(|r| r.sso) {
            return Err(ConfigError::InvalidHcl(
                "sso = true demande le moteur natif (engine = \"native\")".into(),
            ));
        }
        if self.cloned_namespace().is_some() {
            return Err(ConfigError::InvalidHcl(
                "postgres.clone_from demande le moteur natif (engine = \"native\")".into(),
            ));
        }
        Ok(())
    }

    /// Returns the deterministic Kubernetes namespace for this project environment.
    pub fn namespace(&self) -> String {
        format!("{}-{}", self.project, self.environment)
    }

    /// Namespace of the environment whose database this one starts from.
    pub fn cloned_namespace(&self) -> Option<String> {
        let postgres = self.services.postgres.as_ref().filter(|p| p.enabled)?;
        let environment = postgres.clone_from.as_ref()?;
        Some(format!("{}-{environment}", self.project))
    }

    /// Returns the primary FQDN (`<host>.<tld>`).
    pub fn fqdn(&self) -> String {
        let host = self.domain.host.trim_end_matches('.');
        let tld = self.domain.tld.trim_start_matches('.');
        format!("{host}.{tld}")
    }

    /// Collects all unique FQDNs (primary + workload routes).
    pub fn all_routes(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let primary = self.fqdn();
        if seen.insert(primary.clone()) {
            out.push(primary);
        }
        for workload in &self.workloads {
            for route in &workload.routes {
                let normalized = route.trim_end_matches('.').to_ascii_lowercase();
                if seen.insert(normalized.clone()) {
                    out.push(normalized);
                }
            }
        }

        for router in &self.routers {
            let host = router
                .host
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if seen.insert(host.clone()) {
                out.push(host);
            }
        }

        out
    }

    /// Validates domain, network isolation rules, ports, and workload definitions.
    pub fn validate(&self) -> std::result::Result<(), ConfigError> {
        if self.version != "v1" {
            return Err(ConfigError::UnsupportedVersion(self.version.clone()));
        }

        validate_identifier("project", &self.project, 30)?;
        validate_identifier("environment", &self.environment, 20)?;

        let normalized_tld = normalize_tld(&self.domain.tld);
        if normalized_tld == "local" {
            return Err(ConfigError::ForbiddenLocalTld);
        }
        validate_identifier("domain.tld", &normalized_tld, 15)?;

        let fqdn = self.fqdn();
        validate_dns_name(&fqdn)?;

        if let Some(local) = &self.network.local {
            let mut host_ports = HashSet::new();
            for exposed in &local.expose_ports {
                if exposed.host_port < 1024 {
                    return Err(ConfigError::PrivilegedHostPort(
                        exposed.host_port,
                        exposed.service.clone(),
                    ));
                }
                if exposed.target_port == 0 {
                    return Err(ConfigError::InvalidPort(exposed.service.clone()));
                }
                if !host_ports.insert(exposed.host_port) {
                    return Err(ConfigError::DuplicateHostPort(exposed.host_port));
                }
            }
        }

        for rule in &self.network.inter_namespaces {
            if rule.namespace.trim().is_empty() {
                return Err(ConfigError::InvalidIdentifier {
                    field: "network.inter_namespaces.namespace",
                    value: rule.namespace.clone(),
                    max_len: 63,
                });
            }
            if rule.ports.is_empty() || rule.ports.contains(&0) {
                return Err(ConfigError::InvalidPort(rule.namespace.clone()));
            }
        }

        for extension in self.services.postgres.iter().flat_map(|p| &p.extensions) {
            validate_prefix("services.postgres.extensions", extension)?;
        }
        if let Some(source) = self
            .services
            .postgres
            .as_ref()
            .and_then(|postgres| postgres.clone_from.as_ref())
        {
            validate_identifier("services.postgres.clone_from", source, 20)?;
            if *source == self.environment {
                return Err(ConfigError::InvalidHcl(
                    "postgres.clone_from désigne l'environnement lui-même".into(),
                ));
            }
        }

        if let Some(prefix) = self
            .services
            .nats
            .as_ref()
            .and_then(|n| n.subject_prefix.as_deref())
        {
            validate_prefix("services.nats.subject_prefix", prefix)?;
        }
        if let Some(prefix) = self
            .services
            .kafka
            .as_ref()
            .and_then(|k| k.topic_prefix.as_deref())
        {
            validate_prefix("services.kafka.topic_prefix", prefix)?;
        }

        let mut workload_names = HashSet::new();
        for w in &self.workloads {
            if w.name.trim().is_empty() || w.image.trim().is_empty() {
                return Err(ConfigError::InvalidWorkload(w.name.clone()));
            }
            if !workload_names.insert(w.name.as_str()) {
                return Err(ConfigError::DuplicateWorkload(w.name.clone()));
            }
            w.validate_process()?;
            let mut declared_ports = HashSet::from([w.port]);
            for port in &w.ports {
                if *port == 0 || !declared_ports.insert(*port) {
                    return Err(ConfigError::InvalidHcl(format!(
                        "workload {:?}: port supplémentaire invalide ou dupliqué: {port}",
                        w.name
                    )));
                }
            }
            for route in &w.routes {
                validate_dns_name(route)?;
            }
            if w.sso && w.routes.is_empty() {
                return Err(ConfigError::InvalidHcl(format!(
                    "workload {:?}: sso protège des routes, et il n'en déclare aucune",
                    w.name
                )));
            }
            if let Some(dev) = &w.dev {
                if dev.sync.trim().is_empty() {
                    return Err(ConfigError::InvalidHcl(format!(
                        "workload {:?}: dev.sync est requis",
                        w.name
                    )));
                }
                if dev
                    .run
                    .first()
                    .is_none_or(|command| command.trim().is_empty())
                {
                    return Err(ConfigError::InvalidHcl(format!(
                        "workload {:?}: dev.run est requis",
                        w.name
                    )));
                }
                for (field, command) in [
                    ("install", &dev.install),
                    ("build", &dev.build),
                    ("migrate", &dev.migrate),
                    ("run", &dev.run),
                ] {
                    if command.iter().any(|argument| argument.contains('\0')) {
                        return Err(ConfigError::InvalidHcl(format!(
                            "workload {:?}: dev.{field} contient un NUL",
                            w.name
                        )));
                    }
                }
                let mut cache_names = HashSet::new();
                let mut cache_mounts = HashSet::new();
                for cache in &dev.caches {
                    validate_identifier("workloads.dev.caches.name", &cache.name, 50)?;
                    if !cache_names.insert(cache.name.as_str()) {
                        return Err(ConfigError::InvalidHcl(format!(
                            "workload {:?}: cache {:?} est dupliqué",
                            w.name, cache.name
                        )));
                    }
                    if !cache.mount_path.starts_with('/')
                        || matches!(
                            cache.mount_path.as_str(),
                            "/workspace" | "/oasys-dev" | "/etc/oasys/ca"
                        )
                        || !cache_mounts.insert(cache.mount_path.as_str())
                    {
                        return Err(ConfigError::InvalidHcl(format!(
                            "workload {:?}: cache.mount_path invalide ou dupliqué: {:?}",
                            w.name, cache.mount_path
                        )));
                    }
                }
            }
            if let Some(readiness) = &w.readiness
                && (readiness.path.trim().is_empty()
                    || readiness.port == Some(0)
                    || readiness.period_seconds == 0
                    || readiness.timeout_seconds == 0)
            {
                return Err(ConfigError::InvalidHcl(format!(
                    "workload {:?}: readiness invalide",
                    w.name
                )));
            }
        }

        if let Some(local) = &self.network.local {
            for exposed in &local.expose_ports {
                let Some(workload) = self
                    .workloads
                    .iter()
                    .find(|workload| workload.name == exposed.service)
                else {
                    return Err(ConfigError::InvalidHcl(format!(
                        "network.local.expose_ports: service inconnu: {:?}",
                        exposed.service
                    )));
                };
                if exposed.target_port != workload.port
                    && !workload.ports.contains(&exposed.target_port)
                {
                    return Err(ConfigError::InvalidHcl(format!(
                        "network.local.expose_ports: le service {:?} n'expose pas le port {}",
                        exposed.service, exposed.target_port
                    )));
                }
            }
        }

        if self.engine == Some(EngineKind::Kubernetes) {
            self.refuse_native_only()?;
        }

        let mut public_hosts = self
            .workloads
            .iter()
            .flat_map(|workload| workload.routes.iter())
            .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect::<HashSet<_>>();
        let mut router_names = HashSet::new();
        for router in &self.routers {
            validate_identifier("routers.name", &router.name, 50)?;
            if !router_names.insert(router.name.as_str()) {
                return Err(ConfigError::InvalidHcl(format!(
                    "nom de router dupliqué: {:?}",
                    router.name
                )));
            }
            validate_dns_name(&router.host)?;
            let host = router
                .host
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !public_hosts.insert(host) {
                return Err(ConfigError::InvalidHcl(format!(
                    "le router {:?} doit utiliser un hôte distinct de l'interface web",
                    router.name
                )));
            }
            let Some(workload) = self.workloads.iter().find(|w| w.name == router.service) else {
                return Err(ConfigError::InvalidHcl(format!(
                    "router {:?}: service inconnu: {:?}",
                    router.name, router.service
                )));
            };
            if workload.port == 0 {
                return Err(ConfigError::InvalidHcl(format!(
                    "router {:?}: {:?} ne déclare aucun port",
                    router.name, router.service
                )));
            }
            if router.sso && router.kind != RouterKind::Web {
                return Err(ConfigError::InvalidHcl(format!(
                    "router {:?}: sso ne s'applique qu'à un router web",
                    router.name
                )));
            }
            if !router.path.starts_with('/') || router.path.contains('\n') {
                return Err(ConfigError::InvalidHcl(format!(
                    "router {:?}: path doit commencer par '/': {:?}",
                    router.name, router.path
                )));
            }
        }

        let routers_by_name = self
            .routers
            .iter()
            .map(|router| (router.name.as_str(), router))
            .collect::<BTreeMap<_, _>>();
        let mut tunnel_names = HashSet::new();
        for tunnel in &self.tunnels {
            validate_identifier("tunnels.name", &tunnel.name, 50)?;
            if !tunnel_names.insert(tunnel.name.as_str()) || tunnel.routers.is_empty() {
                return Err(ConfigError::InvalidHcl(format!(
                    "tunnel {:?}: nom dupliqué ou aucun router déclaré",
                    tunnel.name
                )));
            }
            let mut services = HashSet::new();
            let mut selected_routers = HashSet::new();
            for router_name in &tunnel.routers {
                let Some(router) = routers_by_name.get(router_name.as_str()) else {
                    return Err(ConfigError::InvalidHcl(format!(
                        "tunnel {:?}: router inconnu: {:?}",
                        tunnel.name, router_name
                    )));
                };
                if router.kind == RouterKind::Web {
                    return Err(ConfigError::InvalidHcl(format!(
                        "tunnel {:?}: un router web ne peut pas être exposé",
                        tunnel.name
                    )));
                }
                if !selected_routers.insert(router.name.as_str()) {
                    return Err(ConfigError::InvalidHcl(format!(
                        "tunnel {:?}: router dupliqué: {:?}",
                        tunnel.name, router.name
                    )));
                }
                services.insert(router.service.as_str());
            }
            if services.len() != 1 {
                return Err(ConfigError::InvalidHcl(format!(
                    "tunnel {:?}: les routers doivent cibler un seul service",
                    tunnel.name
                )));
            }
        }

        let mut secret_names = HashSet::new();
        for secret in &self.secrets {
            validate_identifier("secrets.name", &secret.name, 62)?;
            if !secret_names.insert(secret.name.as_str()) {
                return Err(ConfigError::InvalidHcl(format!(
                    "nom de secret dupliqué: {:?}",
                    secret.name
                )));
            }
            if secret.keys.is_empty() && secret.generate.is_empty() {
                return Err(ConfigError::InvalidHcl(format!(
                    "secret {:?}: keys ou generate est requis",
                    secret.name
                )));
            }
            if !secret.keys.is_empty() && secret.from_env_file.is_none() {
                return Err(ConfigError::InvalidHcl(format!(
                    "secret {:?}: from_env_file est requis avec keys",
                    secret.name
                )));
            }
        }
        for workload in &self.workloads {
            for secret in &workload.env_from {
                let name = secret.strip_prefix("secret.").unwrap_or(secret);
                if !secret_names.contains(name) {
                    return Err(ConfigError::InvalidHcl(format!(
                        "workload {:?}: secret {:?} inconnu",
                        workload.name, secret
                    )));
                }
            }
        }

        let mut runner_names = HashSet::new();
        for runner in &self.ci.runners {
            runner.validate()?;
            if !runner_names.insert(runner.name.as_str()) {
                return Err(ConfigError::DuplicateRunner(runner.name.clone()));
            }
        }

        Ok(())
    }
}

impl WorkloadConfig {
    /// Checks what the application runs, where it listens and what it keeps.
    fn validate_process(&self) -> std::result::Result<(), ConfigError> {
        let invalid =
            |reason: &str| ConfigError::InvalidHcl(format!("workload {:?}: {reason}", self.name));
        let needs_port = [
            (!self.routes.is_empty(), "une route"),
            (!self.ports.is_empty(), "ports"),
            (
                self.readiness.as_ref().is_some_and(|r| r.port.is_none()),
                "readiness",
            ),
            (
                self.metrics.as_ref().is_some_and(|m| m.port.is_none()),
                "metrics",
            ),
        ];
        if self.port == 0
            && let Some((_, what)) = needs_port.iter().find(|(used, _)| *used)
        {
            return Err(invalid(&format!("{what} demande un port")));
        }
        if self.dev.is_some() && !(self.command.is_empty() && self.args.is_empty()) {
            return Err(invalid(
                "dev.run remplace command et args : garde l'un ou l'autre",
            ));
        }
        if self
            .command
            .iter()
            .chain(&self.args)
            .any(|a| a.contains('\0'))
        {
            return Err(invalid("command ou args contient un NUL"));
        }
        let Some(data) = &self.data else {
            return Ok(());
        };
        let path = Path::new(data);
        let reserved = ["/workspace", "/etc/oasys", "/oasys-dev"];
        if !path.is_absolute()
            || path.parent().is_none()
            || path.components().any(|c| matches!(c, Component::ParentDir))
            || reserved.iter().any(|reserved| path.starts_with(reserved))
        {
            return Err(invalid(&format!(
                "data doit être un dossier absolu : {data:?}"
            )));
        }
        if self.runtime == Runtime::Mac {
            return Err(invalid("data demande runtime = \"linux\""));
        }
        // Two machines writing to the same disk would destroy it.
        if self.replicas > 1
            || self
                .strategy
                .as_ref()
                .is_some_and(|s| s.max_surge != Some(0))
        {
            return Err(invalid(
                "data n'accepte qu'une machine à la fois : retire replicas et strategy",
            ));
        }
        Ok(())
    }
}

/// Every block accepted at the root of an `oasys.hcl` file.
const HCL_BLOCKS: [&str; 15] = [
    "project",
    "network",
    "postgres",
    "valkey",
    "redis",
    "nats",
    "kafka",
    "dapr",
    "openfeature",
    "cache",
    "app",
    "secret",
    "router",
    "tunnel",
    "runner",
];

#[derive(Debug, Deserialize)]
struct HclProject {
    environment: String,
    #[serde(default)]
    engine: Option<EngineKind>,
    domain: String,
    #[serde(default = "default_true")]
    tls: bool,
}

#[derive(Debug, Deserialize)]
struct HclRunner {
    github_url: String,
    secret: String,
    mode: RunnerMode,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    min: u32,
    #[serde(default = "default_runner_max")]
    max: u32,
    #[serde(default = "default_work_volume")]
    work_volume: String,
    #[serde(default)]
    cpu: Option<String>,
    #[serde(default)]
    memory: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HclApp {
    image: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default = "default_one")]
    replicas: u32,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    sso: bool,
    #[serde(default)]
    runtime: Runtime,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    env_from: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    resources: Option<WorkloadResources>,
    #[serde(default)]
    strategy: Option<WorkloadStrategy>,
    #[serde(default)]
    readiness: Option<WorkloadReadinessConfig>,
    #[serde(default)]
    dev: Option<DevConfig>,
    #[serde(default)]
    metrics: Option<WorkloadMetricsConfig>,
}

#[derive(Debug, Deserialize)]
struct HclSecret {
    #[serde(default)]
    from_env_file: Option<String>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    generate: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HclRouter {
    kind: RouterKind,
    host: String,
    service: String,
    #[serde(default = "default_router_path")]
    path: String,
    #[serde(default)]
    sso: bool,
}

#[derive(Debug, Deserialize)]
struct HclTunnel {
    provider: TunnelProvider,
    #[serde(default)]
    routers: Vec<String>,
}

fn resolve_manifest_path(path: &Path) -> Result<std::path::PathBuf> {
    let file_name = path.file_name().and_then(|name| name.to_str());
    if !matches!(file_name, Some("oasys.yaml") | Some("oasys.hcl")) {
        return Ok(path.to_path_buf());
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let yaml = parent.join("oasys.yaml");
    let hcl = parent.join("oasys.hcl");
    if yaml.exists() && hcl.exists() {
        return Err(ConfigError::MixedManifestFormats.into());
    }
    if path.exists() {
        Ok(path.to_path_buf())
    } else if file_name == Some("oasys.yaml") && hcl.exists() {
        Ok(hcl)
    } else if file_name == Some("oasys.hcl") && yaml.exists() {
        Ok(yaml)
    } else {
        Ok(path.to_path_buf())
    }
}

/// Decodes one block, refusing any attribute the target type does not read.
fn decode_block<T: DeserializeOwned>(location: &str, value: &Value) -> Result<T> {
    match value {
        Value::Object(_) => {}
        Value::Array(_) => {
            return Err(
                ConfigError::InvalidHcl(format!("{location}: déclaré plusieurs fois")).into(),
            );
        }
        _ => return Err(ConfigError::InvalidHcl(format!("{location}: bloc attendu")).into()),
    }
    let mut unknown = Vec::new();
    let block = serde_ignored::deserialize(value, |path| {
        // Optional sub-blocks show up as a "?" segment, meaningless to the reader.
        unknown.push(path.to_string().replace("?.", ""));
    })
    .map_err(|error| ConfigError::InvalidHcl(format!("{location}: {error}")))?;
    if !unknown.is_empty() {
        return Err(ConfigError::InvalidHcl(format!(
            "{location}: attribut inconnu: {}",
            unknown.join(", ")
        ))
        .into());
    }
    Ok(block)
}

/// Reads `kind { … }`.
fn unlabeled_block<T: DeserializeOwned>(
    root: &Map<String, Value>,
    kind: &str,
) -> Result<Option<T>> {
    root.get(kind)
        .map(|value| decode_block(kind, value))
        .transpose()
}

/// Reads every `kind "name" { … }`.
fn labeled_blocks<T: DeserializeOwned>(
    root: &Map<String, Value>,
    kind: &str,
) -> Result<Vec<(String, T)>> {
    let Some(value) = root.get(kind) else {
        return Ok(Vec::new());
    };
    let missing_label = || {
        ConfigError::InvalidHcl(format!(
            "bloc {kind:?}: étiquette requise, par exemple {kind} \"nom\" {{ … }}"
        ))
    };
    value
        .as_object()
        .filter(|blocks| !blocks.is_empty())
        .ok_or_else(missing_label)?
        .iter()
        .map(|(name, value)| {
            if !value.is_object() && !value.is_array() {
                return Err(missing_label().into());
            }
            Ok((
                name.clone(),
                decode_block(&format!("{kind} {name:?}"), value)?,
            ))
        })
        .collect()
}

/// Reads the only `kind "name" { … }` a project may declare.
fn single_labeled_block<T: DeserializeOwned>(
    root: &Map<String, Value>,
    kind: &str,
) -> Result<Option<(String, T)>> {
    let mut blocks = labeled_blocks(root, kind)?;
    if blocks.len() > 1 {
        return Err(ConfigError::InvalidHcl(format!("un seul bloc {kind:?} est accepté")).into());
    }
    Ok(blocks.pop())
}

fn service_block<T: DeserializeOwned>(root: &Map<String, Value>, kind: &str) -> Result<Option<T>> {
    Ok(single_labeled_block(root, kind)?.map(|(_, service)| service))
}

fn split_domain(domain: &str) -> Result<(String, String)> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (host, tld) = normalized.rsplit_once('.').ok_or_else(|| {
        ConfigError::InvalidHcl(format!(
            "project.domain doit contenir un hôte et un TLD: {domain:?}"
        ))
    })?;
    if host.is_empty() || tld.is_empty() || host.contains('.') {
        return Err(ConfigError::InvalidHcl(format!("project.domain invalide: {domain:?}")).into());
    }
    Ok((host.into(), tld.into()))
}

/// Normalizes a TLD by trimming dots and lowercasing.
pub fn normalize_tld(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Ensures a DNS name is syntactically valid and does not use `.local`.
pub fn validate_dns_name(name: &str) -> std::result::Result<(), ConfigError> {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ConfigError::InvalidDnsName(name.to_string()));
    }
    if trimmed == "local" || trimmed.ends_with(".local") {
        return Err(ConfigError::ForbiddenLocalDomain(trimmed));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ConfigError::InvalidDnsName(name.to_string()));
        }
        let valid_chars = label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !valid_chars || label.starts_with('-') || label.ends_with('-') {
            return Err(ConfigError::InvalidDnsName(name.to_string()));
        }
    }
    Ok(())
}

fn validate_prefix(field: &'static str, value: &str) -> std::result::Result<(), ConfigError> {
    let valid = !value.is_empty()
        && value.len() <= 100
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(ConfigError::InvalidPrefix {
            field,
            value: value.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> std::result::Result<(), ConfigError> {
    let len = value.len();
    let mut chars = value.chars();
    let valid_start = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let valid_rest = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if len < 2 || len > max_len || !valid_start || !valid_rest || value.ends_with('-') {
        return Err(ConfigError::InvalidIdentifier {
            field,
            value: value.to_string(),
            max_len,
        });
    }
    Ok(())
}

/// Returns a complete default `oasys.yaml` template for `oasys init`.
pub fn default_manifest_template(project: &str, tld: &str) -> String {
    format!(
        r#"version: v1
project: {project}
environment: dev
engine: native

domain:
  host: {project}
  tld: {tld}
  tls: true

network:
  mode: strict
  egress: dns-only
  local:
    enabled: true
    vmnet_internal: true
    expose_ports:
      - service: api
        host_port: 8443
        target_port: 8080

services:
  postgres:
    enabled: true
    connection_limit: 20
    extensions: [uuid-ossp, pgcrypto]
  redis:
    enabled: true
    read_only: false
    allow_keys_command: false
  nats:
    enabled: false
    # subject_prefix: {project}.{{env}}
  kafka:
    enabled: false
    # topic_prefix: {project}.{{env}}
  dapr:
    enabled: false
  openfeature:
    enabled: false

cache:
  oci_registry: true
  ecosystems: [node, rust, python, go]

workloads:
  - name: api
    image: 127.0.0.1:5050/{project}/api:dev
    port: 8080
    replicas: 1
    routes:
      - api.{project}.{tld}
"#
    )
}

/// Returns a complete default `oasys.hcl` template for `oasys init`.
pub fn default_hcl_template(project: &str, tld: &str) -> String {
    format!(
        r#"# Oasys project configuration. `oasys apply` runs what this file declares, and nothing else.
project "{project}" {{
  environment = "dev"
  engine      = "native"
  domain      = "{project}.{tld}"
}}

network {{
  mode   = "strict"
  egress = "dns-only"
}}

postgres "main" {{
  enabled          = true
  connection_limit = 20
  extensions       = ["uuid-ossp", "pgcrypto"]
}}

valkey "main" {{
  enabled = true
}}

app "api" {{
  image  = "127.0.0.1:5050/{project}/api:dev"
  port   = 8080
  route  = "api.{project}.{tld}"
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_manifest_declares_valid_ci_runners() {
        let manifest: Manifest =
            serde_yaml_ng::from_str(include_str!("../examples/oasys.yaml")).expect("exemple");
        manifest.validate().expect("valide");
        assert_eq!(manifest.ci.runners.len(), 2);
        assert_eq!(manifest.ci.runners[1].mode, RunnerMode::Macos);
    }

    #[test]
    fn ci_runners_are_checked() {
        let base: Manifest =
            serde_yaml_ng::from_str(include_str!("../examples/oasys.yaml")).expect("exemple");
        let broken = |edit: &dyn Fn(&mut RunnerConfig)| {
            let mut manifest = base.clone();
            edit(&mut manifest.ci.runners[1]);
            manifest.validate()
        };
        assert!(matches!(
            broken(&|r| r.max = 3),
            Err(ConfigError::InvalidRunner { .. })
        ));
        assert!(matches!(
            broken(&|r| r.image = None),
            Err(ConfigError::InvalidRunner { .. })
        ));
        assert!(matches!(
            broken(&|r| r.github_url = "https://gitlab.com/acme".into()),
            Err(ConfigError::InvalidRunner { .. })
        ));
        assert!(matches!(
            broken(&|r| r.name = "oasys-linux".into()),
            Err(ConfigError::DuplicateRunner(_))
        ));
        assert!(matches!(
            broken(&|r| r.secret = "Github_App".into()),
            Err(ConfigError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn what_an_application_runs_and_keeps_is_checked() {
        let checked = |engine: &str, app: &str| {
            let raw = format!(
                "project \"demo\" {{\n environment = \"dev\"\n domain = \"demo.test\"\n engine = \
                 \"{engine}\"\n}}\napp \"db\" {{\n image = \"x\"\n {app}\n}}\n"
            );
            Manifest::from_hcl(&raw).unwrap().validate()
        };
        for app in [
            "",
            "port = 80\n data = \"/data\"\n args = [\"serve\"]",
            "data = \"/data\"\n strategy { max_surge = 0 }",
            "command = [\"sleep\", \"1\"]\n readiness {\n path = \"/\"\n port = 1\n }",
        ] {
            checked("native", app).unwrap_or_else(|error| panic!("{app}: {error}"));
        }
        for app in [
            "route = \"db.demo.test\"",
            "ports = [81]",
            "readiness { path = \"/\" }",
            "metrics {}",
            "data = \"data\"",
            "data = \"/\"",
            "data = \"/a/../..\"",
            "data = \"/workspace/data\"",
            "data = \"/data\"\n replicas = 2",
            "data = \"/data\"\n strategy { max_unavailable = 0 }",
            "args = [\"a\"]\n dev {\n sync = \".\"\n run = [\"b\"]\n }",
        ] {
            assert!(checked("native", app).is_err(), "{app}");
        }
        for app in [
            "",
            "port = 80\n args = [\"a\"]",
            "port = 80\n data = \"/d\"",
        ] {
            assert!(checked("kubernetes", app).is_err(), "{app}");
        }
    }

    fn sample_yaml(tld: &str, route: &str) -> String {
        format!(
            r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: {tld}
  tls: true
network:
  mode: strict
  egress: dns-only
  local:
    enabled: true
    expose_ports:
      - service: api
        host_port: 8443
        target_port: 8080
workloads:
  - name: api
    image: 127.0.0.1:5050/disblock/api:dev
    port: 8080
    routes:
      - {route}
"#
        )
    }

    #[test]
    fn accepts_dedicated_tlds_like_oasys_and_test() {
        for tld in ["oasys", "test", "internal"] {
            let yaml = sample_yaml(tld, &format!("api.disblock.{tld}"));
            let m: Manifest = serde_yaml_ng::from_str(&yaml).unwrap();
            assert!(m.validate().is_ok(), "TLD {tld} should be valid");
            assert_eq!(m.namespace(), "disblock-dev");
            assert_eq!(m.fqdn(), format!("disblock.{tld}"));
        }
    }

    #[test]
    fn rejects_local_tld_and_local_routes() {
        let yaml_tld = sample_yaml("local", "api.disblock.oasys");
        let m: Manifest = serde_yaml_ng::from_str(&yaml_tld).unwrap();
        assert!(matches!(m.validate(), Err(ConfigError::ForbiddenLocalTld)));

        let yaml_route = sample_yaml("oasys", "api.disblock.local");
        let m2: Manifest = serde_yaml_ng::from_str(&yaml_route).unwrap();
        assert!(matches!(
            m2.validate(),
            Err(ConfigError::ForbiddenLocalDomain(_))
        ));
    }

    #[test]
    fn rejects_postgres_extensions_that_would_escape_the_provisioning_sql() {
        let mut m: Manifest =
            serde_yaml_ng::from_str(&sample_yaml("oasys", "api.disblock.oasys")).unwrap();
        let postgres = |extension: &str| PostgresServiceConfig {
            enabled: true,
            connection_limit: 20,
            extensions: vec![extension.into()],
            clone_from: None,
        };
        m.services.postgres = Some(postgres("uuid-ossp"));
        m.validate().unwrap();
        m.services.postgres = Some(postgres("x\"; DROP DATABASE oasys; --"));
        assert!(matches!(
            m.validate(),
            Err(ConfigError::InvalidPrefix { .. })
        ));
    }

    #[test]
    fn a_database_is_cloned_within_the_project_and_by_the_native_engine_only() {
        let manifest = |source: &str, engine: &str| {
            Manifest::from_hcl(&format!(
                r#"
project "shop" {{
  environment = "feat"
  domain      = "shop.test"
  engine      = "{engine}"
}}
postgres "main" {{
  enabled    = true
  clone_from = "{source}"
}}
app "api" {{
  image = "example/api"
  port  = 80
}}
"#
            ))
        };
        let native = manifest("dev", "native").unwrap();
        native.validate().unwrap();
        assert_eq!(native.cloned_namespace().as_deref(), Some("shop-dev"));
        for (source, engine) in [
            ("dev", "kubernetes"),
            ("feat", "native"),
            ("../x", "native"),
        ] {
            let refused = manifest(source, engine).unwrap().validate();
            assert!(refused.is_err(), "{source} {engine}");
        }
    }

    #[test]
    fn rejects_privileged_host_port_below_1024() {
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: local
  local:
    enabled: true
    expose_ports:
      - service: web
        host_port: 443
        target_port: 3000
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(matches!(
            m.validate(),
            Err(ConfigError::PrivilegedHostPort(443, _))
        ));
    }

    #[test]
    fn hcl_projects_compile_to_the_existing_manifest_model() {
        let hcl = r#"
project "disblock" {
  environment = "dev"
  domain      = "disblock.oasys"
}

network {
  mode   = "local"
  egress = "allow-all"
}

postgres "main" {
  enabled          = true
  connection_limit = 25
}

app "api" {
  image  = "docker.io/library/rust:1.98-slim-bookworm"
  port   = 8080
  route  = "hooks.disblock.oasys"
  routes = ["api.disblock.oasys"]

  resources {
    requests {
      cpu    = "500m"
      memory = "1Gi"
    }
    limits {
      cpu    = "6"
      memory = "6Gi"
    }
  }

  strategy {
    max_surge       = 0
    max_unavailable = 1
  }

  readiness {
    path = "/api/health"
  }

  dev {
    sync = "."
    caches = [{ name = "cargo", mount_path = "/cache" }]
    run  = ["/cache/disblock-server"]
  }
}

secret "app" {
  from_env_file = ".env"
  keys          = ["DISCORD_CLIENT_ID"]
  generate      = ["ENCRYPTION_KEY"]
}

router "discord-interactions" {
  kind    = "interaction"
  host    = "interactions.disblock.oasys"
  service = "api"
  path    = "/interactions"
}

tunnel "discord" {
  provider = "cloudflare"
  routers  = ["discord-interactions"]
}
"#;

        let manifest = Manifest::from_hcl(hcl).expect("HCL valide");
        manifest.validate().expect("manifest valide");
        assert_eq!(manifest.project, "disblock");
        assert_eq!(
            manifest
                .services
                .postgres
                .as_ref()
                .unwrap()
                .connection_limit,
            25
        );
        assert_eq!(
            manifest.workloads[0].routes,
            ["api.disblock.oasys", "hooks.disblock.oasys"]
        );
        assert_eq!(manifest.secrets[0].name, "app");
        assert_eq!(manifest.routers[0].kind, RouterKind::Interaction);
        assert_eq!(manifest.tunnels[0].provider, TunnelProvider::Cloudflare);
        assert!(
            manifest
                .all_routes()
                .contains(&"interactions.disblock.oasys".to_string())
        );
        assert_eq!(manifest.secrets[0].generate, ["ENCRYPTION_KEY"]);
        assert_eq!(
            manifest.workloads[0]
                .resources
                .as_ref()
                .unwrap()
                .limits
                .as_ref()
                .unwrap()
                .memory
                .as_deref(),
            Some("6Gi")
        );
        assert_eq!(
            manifest.workloads[0].readiness.as_ref().unwrap().path,
            "/api/health"
        );
        assert_eq!(
            manifest.workloads[0].dev.as_ref().unwrap().caches[0].mount_path,
            "/cache"
        );
        assert_eq!(
            manifest.workloads[0].dev.as_ref().unwrap().run[0],
            "/cache/disblock-server"
        );
    }

    #[test]
    fn the_hcl_example_equals_the_yaml_example() {
        let hcl = Manifest::from_hcl(include_str!("../examples/hcl/oasys.hcl")).expect("HCL");
        let yaml: Manifest =
            serde_yaml_ng::from_str(include_str!("../examples/oasys.yaml")).expect("YAML");
        hcl.validate().expect("valide");
        assert_eq!(hcl, yaml);
    }

    #[test]
    fn hcl_refuses_what_it_would_otherwise_ignore() {
        const PROJECT: &str =
            "project \"demo\" {\n  environment = \"dev\"\n  domain = \"demo.oasys\"\n}\n";
        const APP: &str = "image = \"demo\"\n  port = 8080\n";
        Manifest::from_hcl(PROJECT).expect("projet minimal");
        for (block, expected) in [
            ("postgress \"main\" {}".into(), "inconnu: \"postgress\""),
            ("version = \"v1\"".into(), "inconnu: \"version\""),
            (
                "nats \"main\" {\n  prefix = \"x\"\n}".into(),
                "nats \"main\": attribut inconnu: prefix",
            ),
            (
                format!("app \"api\" {{\n  {APP}  resources {{\n    limits {{\n      ram = \"1Gi\"\n    }}\n  }}\n}}"),
                "app \"api\": attribut inconnu: resources.limits.ram",
            ),
            (
                "network {\n  mode = \"local\"\n  local {\n    expose_ports = [{ service = \"api\", host_port = 8443, target_port = 80, tls = true }]\n  }\n}".into(),
                "network: attribut inconnu: local.expose_ports.0.tls",
            ),
            (
                "postgres {\n  enabled = true\n}".into(),
                "bloc \"postgres\": étiquette requise",
            ),
            (
                "postgres \"a\" {}\npostgres \"b\" {}".into(),
                "un seul bloc \"postgres\"",
            ),
            (
                format!("app \"api\" {{\n  {APP}}}\napp \"api\" {{\n  {APP}}}"),
                "app \"api\": déclaré plusieurs fois",
            ),
            (
                "valkey \"main\" {}\nredis \"main\" {}".into(),
                "garde un seul bloc",
            ),
            (
                "cache \"main\" {\n  oci_registry = true\n}".into(),
                "cache: attribut inconnu: main",
            ),
        ] as [(String, &str); 10] {
            let error = Manifest::from_hcl(&format!("{PROJECT}{block}\n"))
                .expect_err(&block)
                .to_string();
            assert!(error.contains(expected), "{block}\n→ {error}");
        }
        let error = Manifest::from_hcl(&PROJECT.replace("}", "  tls = \"false\"\n}"))
            .expect_err("tls textuel")
            .to_string();
        assert!(error.contains("project \"demo\""), "{error}");
    }

    #[test]
    fn conventional_hcl_and_yaml_cannot_coexist() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("oasys.yaml"), "version: v1").unwrap();
        fs::write(dir.path().join("oasys.hcl"), "project \"x\" {}").unwrap();
        let error = Manifest::load(&dir.path().join("oasys.yaml")).unwrap_err();
        assert!(
            error
                .downcast_ref::<ConfigError>()
                .is_some_and(|error| { matches!(error, ConfigError::MixedManifestFormats) })
        );
    }

    #[test]
    fn generated_hcl_template_is_valid() {
        let manifest =
            Manifest::from_hcl(&default_hcl_template("disblock", "oasys")).expect("HCL généré");
        manifest.validate().expect("manifest généré valide");
    }
}
