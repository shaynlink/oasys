use crate::config::{DevConfig, Manifest, RunnerConfig, Runtime, WorkloadConfig};
use crate::internal_db::{InternalDb, SPACE_ENVIRONMENTS};
use crate::network::render_network_manifests;
use crate::pki::{current_domain_cert, ensure_domain_cert};
use crate::platform::PlatformComponent;
use crate::services::{
    ProjectServiceCredentials, ensure_service_credentials, preview_service_credentials,
    render_k8s_credentials_secret, render_postgres_provisioning_sql, render_redis_acl,
};
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result};
use base64::Engine;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct EnvironmentStateRecord {
    project: String,
    environment: String,
    namespace: String,
    fqdn: String,
    tls: bool,
    network_mode: crate::config::NetworkMode,
}

pub struct RenderedBundle {
    pub output_dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub(crate) rendered: Vec<RenderedFile>,
    pub credentials: ProjectServiceCredentials,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GeneratedProjectSecret {
    values: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct AppSecretDocument<'a> {
    #[serde(rename = "apiVersion")]
    api_version: &'static str,
    kind: &'static str,
    metadata: AppSecretMetadata<'a>,
    #[serde(rename = "type")]
    secret_type: &'static str,
    /// Base64 values: unlike `stringData`, Server-Side Apply owns each key and can withdraw it.
    data: BTreeMap<&'a str, String>,
}

#[derive(Serialize)]
struct AppSecretMetadata<'a> {
    name: String,
    namespace: &'a str,
    labels: BTreeMap<&'static str, &'a str>,
}

fn app_secret_resource_name(name: &str) -> String {
    format!("oasys-app-{name}")
}

pub(crate) fn read_env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    let raw = fs::read_to_string(path).with_context(|| {
        format!(
            "Lecture du fichier de secrets impossible: {}",
            path.display()
        )
    })?;
    let mut values = BTreeMap::new();
    for (line_number, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (key, value) = line.split_once('=').ok_or_else(|| {
            anyhow::anyhow!(
                "{}:{}: entrée .env invalide",
                path.display(),
                line_number + 1
            )
        })?;
        let key = key.trim();
        if key.is_empty() {
            anyhow::bail!(
                "{}:{}: nom de variable vide",
                path.display(),
                line_number + 1
            );
        }
        let value = value.trim();
        let value = if value.len() >= 2
            && ((value.starts_with('\"') && value.ends_with('\"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        values.insert(key.to_string(), value.to_string());
    }
    Ok(values)
}

/// Stands for a value `oasys apply` will generate.
pub(crate) const PENDING_VALUE: &str = "a-generer-par-oasys-apply";

/// Whether resolving a project may generate and record what it lacks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    Generate,
    Placeholder,
}

/// Local material a project's manifests embed: credentials, application secrets, certificates.
pub(crate) struct ProjectInputs {
    pub credentials: ProjectServiceCredentials,
    secrets: Vec<(String, BTreeMap<String, String>)>,
    tls: Option<TlsMaterial>,
}

struct TlsMaterial {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

/// One generated file; `secret` ones are written with mode 0600.
pub(crate) struct RenderedFile {
    pub name: String,
    pub contents: String,
    secret: bool,
}

impl ProjectInputs {
    /// Generates and records whatever the project still lacks.
    pub(crate) fn ensure(paths: &OasysPaths, manifest: &Manifest) -> Result<Self> {
        let credentials = ensure_service_credentials(paths, manifest)?;
        let tls = if manifest.domain.tls {
            let (primary, extra) = certificate_names(manifest);
            let (cert_pem, key_pem) = ensure_domain_cert(paths, &primary, &extra)?;
            Some(TlsMaterial {
                ca_pem: fs::read_to_string(paths.root_ca_cert())?,
                cert_pem,
                key_pem,
            })
        } else {
            None
        };
        Ok(Self {
            credentials,
            secrets: project_secrets(paths, manifest, Missing::Generate)?,
            tls,
        })
    }

    /// Reads the same material without creating anything: a missing value stays `PENDING_VALUE`.
    pub(crate) fn preview(
        paths: &OasysPaths,
        manifest: &Manifest,
        state: Option<&InternalDb>,
    ) -> Result<Self> {
        let pending = || PENDING_VALUE.to_string();
        let tls = if manifest.domain.tls {
            let (primary, extra) = certificate_names(manifest);
            let ca = paths.root_ca_cert();
            let (cert_pem, key_pem) = current_domain_cert(paths, &primary, &extra)?
                .unwrap_or_else(|| (pending(), pending()));
            Some(TlsMaterial {
                ca_pem: if ca.exists() {
                    fs::read_to_string(ca)?
                } else {
                    pending()
                },
                cert_pem,
                key_pem,
            })
        } else {
            None
        };
        Ok(Self {
            credentials: preview_service_credentials(state, manifest, PENDING_VALUE)?,
            secrets: project_secrets(paths, manifest, Missing::Placeholder)?,
            tls,
        })
    }
}

fn certificate_names(manifest: &Manifest) -> (String, Vec<String>) {
    let primary = manifest.fqdn();
    let extra = manifest
        .all_routes()
        .into_iter()
        .filter(|route| route != &primary)
        .collect();
    (primary, extra)
}

/// 256 random bits in standard base64: the form encryption libraries expect of a key, also usable as
/// an opaque token.
fn random_key() -> String {
    base64::engine::general_purpose::STANDARD.encode(rand::rng().random::<[u8; 32]>())
}

/// Values of every application secret, never emitted to output. Generated keys live in the local
/// control-plane state so re-rendering never rotates application encryption material.
/// Gives `target` the generated secrets of `source` it has no value for yet: data copied from one
/// to the other may be encrypted with them. Returns those `target` keeps with another value.
pub(crate) fn copy_generated_secrets(
    paths: &OasysPaths,
    source: &Manifest,
    target: &Manifest,
) -> Result<Vec<String>> {
    let mut kept = Vec::new();
    for secret in &target.secrets {
        let file =
            |manifest: &Manifest| paths.generated_secret_file(&manifest.namespace(), &secret.name);
        let known = read_generated(&file(source))?.values;
        let mut own = read_generated(&file(target))?;
        let before = own.values.len();
        for key in &secret.generate {
            let Some(value) = known.get(key) else {
                continue;
            };
            if own
                .values
                .entry(key.clone())
                .or_insert_with(|| value.clone())
                != value
            {
                kept.push(format!("{}.{key}", secret.name));
            }
        }
        if own.values.len() > before {
            write_secret_file(&file(target), &serde_json::to_string(&own)?)?;
        }
    }
    Ok(kept)
}

fn read_generated(path: &Path) -> Result<GeneratedProjectSecret> {
    if !path.exists() {
        return Ok(GeneratedProjectSecret::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Lecture du secret généré impossible: {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("Secret généré invalide: {}", path.display()))
}

pub(crate) fn project_secrets(
    paths: &OasysPaths,
    manifest: &Manifest,
    missing: Missing,
) -> Result<Vec<(String, BTreeMap<String, String>)>> {
    let namespace = manifest.namespace();
    let mut resolved = Vec::new();
    for secret in &manifest.secrets {
        let imported = match secret.env_file_path() {
            Some(path) if !secret.keys.is_empty() => read_env_file(&path)?,
            _ => BTreeMap::new(),
        };
        let state_path = paths.generated_secret_file(&namespace, &secret.name);
        let mut generated = read_generated(&state_path)?;
        let mut values = BTreeMap::new();

        for key in &secret.keys {
            let value = imported.get(key).ok_or_else(|| {
                anyhow::anyhow!(
                    "secret {}: clé requise {} absente de {}",
                    secret.name,
                    key,
                    secret.from_env_file.as_deref().unwrap_or(".env")
                )
            })?;
            values.insert(key.clone(), value.clone());
        }
        let known = generated.values.len();
        for key in &secret.generate {
            let value = match missing {
                Missing::Generate => generated
                    .values
                    .entry(key.clone())
                    .or_insert_with(random_key)
                    .clone(),
                Missing::Placeholder => generated
                    .values
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| PENDING_VALUE.to_string()),
            };
            values.insert(key.clone(), value);
        }
        if generated.values.len() > known {
            write_secret_file(&state_path, &serde_json::to_string(&generated)?)?;
        }
        resolved.push((secret.name.clone(), values));
    }
    Ok(resolved)
}

/// Renders the Kubernetes Secret of each application secret, generating missing values.
pub(crate) fn render_project_secrets(
    paths: &OasysPaths,
    manifest: &Manifest,
) -> Result<Vec<(String, String)>> {
    project_secrets(paths, manifest, Missing::Generate)?
        .iter()
        .map(|(name, values)| Ok((name.clone(), render_app_secret(manifest, name, values)?)))
        .collect()
}

fn render_app_secret(
    manifest: &Manifest,
    name: &str,
    values: &BTreeMap<String, String>,
) -> Result<String> {
    let labels = BTreeMap::from([
        ("oasys.dev/project", manifest.project.as_str()),
        ("oasys.dev/environment", manifest.environment.as_str()),
        ("oasys.dev/secret", name),
    ]);
    Ok(serde_yaml_ng::to_string(&AppSecretDocument {
        api_version: "v1",
        kind: "Secret",
        metadata: AppSecretMetadata {
            name: app_secret_resource_name(name),
            namespace: &manifest.namespace(),
            labels,
        },
        secret_type: "Opaque",
        data: values
            .iter()
            .map(|(key, value)| {
                let encoded = base64::engine::general_purpose::STANDARD.encode(value);
                (key.as_str(), encoded)
            })
            .collect(),
    })?)
}

/// Compiles a manifest and its local material into the files of the environment, in the order
/// Kubernetes needs them. Writes nothing.
pub(crate) fn render_files(
    manifest: &Manifest,
    inputs: &ProjectInputs,
) -> Result<Vec<RenderedFile>> {
    manifest.refuse_native_only()?;
    let ns = manifest.namespace();
    let creds = &inputs.credentials;
    let mut files = Vec::new();
    let mut add = |name: &str, contents: String, secret: bool| {
        files.push(RenderedFile {
            name: name.to_string(),
            contents,
            secret,
        });
    };

    // Namespace + NetworkPolicy + CiliumNetworkPolicy
    add("01-network.yaml", render_network_manifests(manifest), false);
    if let Some(tls) = &inputs.tls {
        add(
            "02-ca-bundle.yaml",
            render_ca_configmap(&ns, &tls.ca_pem),
            false,
        );
        add(
            "03-tls-secret.yaml",
            render_tls_secret(&ns, "oasys-tls", &tls.cert_pem, &tls.key_pem),
            true,
        );
    }
    if let Some(yaml) = render_k8s_credentials_secret(creds) {
        add("04-service-credentials.yaml", yaml, true);
    }
    for (name, values) in &inputs.secrets {
        add(
            &format!("04-app-secret-{}.yaml", app_secret_resource_name(name)),
            render_app_secret(manifest, name, values)?,
            true,
        );
    }
    if let Some(pg) = &creds.postgres {
        add(
            "provision-postgres.sql",
            render_postgres_provisioning_sql(pg),
            true,
        );
    }
    if let Some(redis) = &creds.redis {
        add("provision-redis.acl", render_redis_acl(redis), true);
    }
    // Project-scoped Dapr components and OpenFeature source
    if creds.dapr.is_some() {
        add(
            "06-dapr-components.yaml",
            render_project_dapr_components(manifest),
            false,
        );
    }
    if creds.openfeature.is_some() {
        add(
            "06-openfeature-source.yaml",
            render_project_openfeature_source(manifest),
            false,
        );
    }
    if !manifest.workloads.is_empty() {
        add(
            "05-workloads.yaml",
            render_workloads_yaml(manifest, creds),
            false,
        );
    }
    // Scale sets ARC (valeurs Helm)
    for runner in &manifest.ci.runners {
        add(
            &runner_values_file(runner),
            serde_json::to_string_pretty(&crate::ci_runners::scale_set_values(runner))?,
            false,
        );
    }
    add(
        "coredns-rewrite.conf",
        render_coredns_snippet(manifest),
        false,
    );
    add(LOAD_TEST_FILE, render_project_k6_job(manifest), false);
    Ok(files)
}

/// Load test launched on demand, never by `oasys apply`.
pub(crate) const LOAD_TEST_FILE: &str = "k6-loadtest.yaml";

pub(crate) fn runner_values_file(runner: &RunnerConfig) -> String {
    format!("ci-runner-{}.values.json", runner.name)
}

/// Writes the files of an environment, generating the credentials, secrets and certificates it
/// lacks, and records it in the internal database.
pub fn render_environment(
    paths: &OasysPaths,
    manifest: &Manifest,
    out_override: Option<&Path>,
) -> Result<RenderedBundle> {
    paths.ensure_layout()?;
    let ns = manifest.namespace();
    let output_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir(&ns));
    let inputs = ProjectInputs::ensure(paths, manifest)?;
    let rendered = render_files(manifest, &inputs)?;
    let mut files = Vec::new();
    for file in &rendered {
        let path = output_dir.join(&file.name);
        if file.secret {
            write_secret_file(&path, &file.contents)?;
        } else {
            write_file_ensuring_parent(&path, &file.contents)?;
        }
        files.push(path);
    }

    let record = EnvironmentStateRecord {
        project: manifest.project.clone(),
        environment: manifest.environment.clone(),
        namespace: ns.clone(),
        fqdn: manifest.fqdn(),
        tls: manifest.domain.tls,
        network_mode: manifest.network.mode,
    };
    let db = InternalDb::open(paths)?;
    if db.get_json(SPACE_ENVIRONMENTS, &ns)?.as_ref() != Some(&record) {
        db.put_json(SPACE_ENVIRONMENTS, &ns, &record)?;
        db.record_audit("env_render", &ns)?;
    }

    Ok(RenderedBundle {
        output_dir,
        files,
        rendered,
        credentials: inputs.credentials,
    })
}

/// Shared platform modules a project relies on (each installed once, reused by every project).
pub fn required_platform_components(manifest: &Manifest) -> Vec<PlatformComponent> {
    let services = &manifest.services;
    let mut components = Vec::new();
    if services.postgres.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::Postgres);
    }
    if services.redis.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::Valkey);
    }
    if services.nats.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::Nats);
    }
    if services.kafka.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::Strimzi);
    }
    if services.dapr.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::Dapr);
    }
    if services.openfeature.as_ref().is_some_and(|s| s.enabled) {
        components.push(PlatformComponent::OpenFeature);
    }
    if !manifest.ci.runners.is_empty() {
        components.push(PlatformComponent::ActionsRunnerController);
    }
    components
}

pub(crate) fn indent_block(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn render_ca_configmap(ns: &str, ca_pem: &str) -> String {
    format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: oasys-ca-bundle\n  namespace: {ns}\ndata:\n  oasys-root-ca.crt: |\n{}\n",
        indent_block(ca_pem.trim_end(), 4)
    )
}

pub(crate) fn render_tls_secret(ns: &str, name: &str, cert_pem: &str, key_pem: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\n  namespace: {ns}\ntype: kubernetes.io/tls\nstringData:\n  tls.crt: |\n{}\n  tls.key: |\n{}\n",
        indent_block(cert_pem.trim_end(), 4),
        indent_block(key_pem.trim_end(), 4)
    )
}

fn render_workloads_yaml(
    manifest: &Manifest,
    creds: &crate::services::ProjectServiceCredentials,
) -> String {
    let ns = manifest.namespace();
    let has_creds = creds.postgres.is_some()
        || creds.redis.is_some()
        || creds.nats.is_some()
        || creds.kafka.is_some()
        || creds.dapr.is_some()
        || creds.openfeature.is_some();
    let dapr_enabled = manifest.services.dapr.as_ref().is_some_and(|d| d.enabled);
    let openfeature_enabled = manifest
        .services
        .openfeature
        .as_ref()
        .is_some_and(|f| f.enabled);
    let mut docs = Vec::new();
    let mut ingress_rules = Vec::new();
    let mut all_tls_hosts = Vec::new();

    for w in &manifest.workloads {
        if let Some(dev) = &w.dev {
            docs.push(render_dev_supervisor_configmap(&ns, w, dev));
        }
        let mut secret_refs = Vec::new();
        if has_creds {
            secret_refs.push("oasys-service-credentials".to_string());
        }
        secret_refs.extend(
            w.env_from
                .iter()
                .map(|reference| reference.strip_prefix("secret.").unwrap_or(reference))
                .map(app_secret_resource_name),
        );
        let env_from = if secret_refs.is_empty() {
            String::new()
        } else {
            format!(
                "          envFrom:\n{}",
                secret_refs
                    .iter()
                    .map(|name| format!("            - secretRef:\n                name: {name}"))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            )
        };

        let mut env_entries = vec![
            format!("            - name: OTEL_SERVICE_NAME\n              value: \"{}-{}\"", manifest.project, w.name),
            format!("            - name: OTEL_RESOURCE_ATTRIBUTES\n              value: \"deployment.environment={},oasys.project={},service.namespace={ns}\"", manifest.environment, manifest.project),
            "            - name: OTEL_EXPORTER_OTLP_ENDPOINT\n              value: http://oasys-otel.oasys-observability.svc.cluster.local:4317".to_string(),
            "            - name: OTEL_EXPORTER_OTLP_HTTP_ENDPOINT\n              value: http://oasys-alloy.oasys-observability.svc.cluster.local:4318".to_string(),
            "            - name: OTEL_EXPORTER_OTLP_PROTOCOL\n              value: grpc".to_string(),
            "            - name: PYROSCOPE_SERVER_ADDRESS\n              value: http://oasys-pyroscope.oasys-observability.svc.cluster.local:4040".to_string(),
            format!("            - name: FARO_COLLECTOR_URL\n              value: https://faro-collect.{}/collect", manifest.domain.tld.trim_start_matches('.')),
            format!("            - name: FARO_SDK_URL\n              value: https://faro.{}/", manifest.domain.tld.trim_start_matches('.')),
            "            - name: LOKI_URL\n              value: http://oasys-loki.oasys-observability.svc.cluster.local:3100".to_string(),
            "            - name: TEMPO_URL\n              value: http://oasys-tempo.oasys-observability.svc.cluster.local:3200".to_string(),
            "            - name: MIMIR_URL\n              value: http://oasys-mimir.oasys-observability.svc.cluster.local:8080/prometheus".to_string(),
            "            - name: PROMETHEUS_REMOTE_WRITE_URL\n              value: http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/api/v1/write".to_string(),
        ];
        for (name, value) in &w.env {
            let value = value.replace('\\', "\\\\").replace('\"', "\\\"");
            env_entries.push(format!(
                "            - name: {name}\n              value: \"{value}\""
            ));
        }

        let mut mounts = Vec::new();
        let mut volumes = Vec::new();
        if manifest.domain.tls {
            for name in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"] {
                if !w.env.contains_key(name) {
                    env_entries.push(format!(
                        "            - name: {name}\n              value: /etc/oasys/ca/oasys-root-ca.crt"
                    ));
                }
            }
            mounts.push("            - name: oasys-ca\n              mountPath: /etc/oasys/ca\n              readOnly: true".to_string());
            volumes.push(
                "        - name: oasys-ca\n          configMap:\n            name: oasys-ca-bundle"
                    .to_string(),
            );
        }
        if let Some(dev) = &w.dev {
            mounts.push("            - name: oasys-workspace\n              mountPath: /workspace\n              readOnly: true".to_string());
            mounts.push("            - name: oasys-dev\n              mountPath: /oasys-dev\n              readOnly: true".to_string());
            volumes.push(format!(
                "        - name: oasys-workspace\n          hostPath:\n            path: /var/lib/oasys/hostpaths/{ns}\n            type: Directory"
            ));
            volumes.push(format!(
                "        - name: oasys-dev\n          configMap:\n            name: oasys-dev-{}\n            defaultMode: 365",
                w.name
            ));
            for cache in &dev.caches {
                mounts.push(format!(
                    "            - name: oasys-cache-{}\n              mountPath: {}",
                    cache.name, cache.mount_path
                ));
                volumes.push(format!(
                    "        - name: oasys-cache-{}\n          emptyDir: {{}}",
                    cache.name
                ));
            }
        }
        let mounts_block = if mounts.is_empty() {
            String::new()
        } else {
            format!("          volumeMounts:\n{}\n", mounts.join("\n"))
        };
        let volumes_block = if volumes.is_empty() {
            String::new()
        } else {
            format!("      volumes:\n{}\n", volumes.join("\n"))
        };
        let ca_mount = mounts_block;
        let ca_vol = volumes_block;
        let dev_command = if w.dev.is_some() {
            "          command: [\"/bin/sh\", \"/oasys-dev/entrypoint.sh\"]\n"
        } else {
            ""
        };
        let resources_block = w.resources.as_ref().map_or_else(String::new, |resources| {
            let defaults =
                render_resource_quantities(resources.cpu.as_deref(), resources.memory.as_deref());
            let requests = resources.requests.as_ref().map_or_else(
                || defaults.clone(),
                |values| {
                    render_resource_quantities(values.cpu.as_deref(), values.memory.as_deref())
                },
            );
            let limits = resources.limits.as_ref().map_or_else(
                || defaults.clone(),
                |values| {
                    render_resource_quantities(values.cpu.as_deref(), values.memory.as_deref())
                },
            );
            if requests.is_empty() && limits.is_empty() {
                String::new()
            } else {
                format!(
                    "          resources:\n            requests:\n{requests}\n            limits:\n{limits}\n"
                )
            }
        });
        let strategy_block = w.strategy.as_ref().map_or_else(String::new, |strategy| {
            let mut rolling = String::new();
            if let Some(max_surge) = strategy.max_surge {
                rolling.push_str(&format!("      maxSurge: {max_surge}\n"));
            }
            if let Some(max_unavailable) = strategy.max_unavailable {
                rolling.push_str(&format!("      maxUnavailable: {max_unavailable}\n"));
            }
            if rolling.is_empty() {
                String::new()
            } else {
                format!("  strategy:\n    type: RollingUpdate\n    rollingUpdate:\n{rolling}")
            }
        });
        let readiness_block = w.readiness.as_ref().map_or_else(String::new, |readiness| {
            format!(
                "          readinessProbe:\n            httpGet:\n              path: {}\n              port: {}\n            periodSeconds: {}\n            timeoutSeconds: {}\n",
                yaml_string(&readiness.path),
                readiness.port.unwrap_or(w.port),
                readiness.period_seconds,
                readiness.timeout_seconds,
            )
        });
        let service_ports = std::iter::once(w.port)
            .chain(w.ports.iter().copied())
            .enumerate()
            .map(|(index, port)| {
                let name = if index == 0 {
                    "http".to_string()
                } else {
                    format!("port-{port}")
                };
                (name, port)
            })
            .collect::<Vec<_>>();
        let container_ports_block = service_ports
            .iter()
            .map(|(name, port)| {
                format!("            - name: {name}\n              containerPort: {port}")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let service_ports_block = service_ports
            .iter()
            .map(|(name, port)| {
                format!("    - name: {name}\n      port: {port}\n      targetPort: {port}")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let env_block = format!("          env:\n{}\n", env_entries.join("\n"));

        let mut annotations = String::new();
        if let Some(metrics) = &w.metrics {
            let metrics_port = metrics.port.unwrap_or(w.port);
            annotations.push_str(&format!(
                "        prometheus.io/scrape: \"true\"\n        prometheus.io/port: \"{metrics_port}\"\n        prometheus.io/path: \"{}\"\n",
                metrics.path
            ));
            if metrics.profiles {
                annotations.push_str(&format!(
                    "        profiles.grafana.com/memory.scrape: \"true\"\n        profiles.grafana.com/cpu.scrape: \"true\"\n        profiles.grafana.com/port: \"{metrics_port}\"\n"
                ));
            }
        }
        if dapr_enabled {
            annotations.push_str(&format!(
                "        dapr.io/enabled: \"true\"\n        dapr.io/app-id: \"{}-{}\"\n        dapr.io/app-port: \"{}\"\n        dapr.io/log-level: \"info\"\n",
                manifest.project, w.name, w.port
            ));
        }
        if openfeature_enabled {
            annotations.push_str(
                "        openfeature.dev/enabled: \"true\"\n        openfeature.dev/featureflagsource: \"oasys-flags\"\n",
            );
        }
        let annotations_block = if annotations.is_empty() {
            String::new()
        } else {
            format!("      annotations:\n{annotations}")
        };

        docs.push(format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n  namespace: {ns}\nspec:\n  replicas: {replicas}\n{strategy_block}  selector:\n    matchLabels:\n      app: {name}\n  template:\n    metadata:\n      labels:\n        app: {name}\n        oasys.dev/project: {project}\n        oasys.dev/environment: {env_name}\n{annotations_block}    spec:\n      containers:\n        - name: {name}\n          image: {image}\n{dev_command}{resources_block}          ports:\n{container_ports_block}\n{readiness_block}{env_block}{env_from}{ca_mount}{ca_vol}---\napiVersion: v1\nkind: Service\nmetadata:\n  name: {name}\n  namespace: {ns}\nspec:\n  selector:\n    app: {name}\n  ports:\n{service_ports_block}",
            name = w.name,
            project = manifest.project,
            env_name = manifest.environment,
            replicas = w.replicas,
            image = w.image,
            annotations_block = annotations_block,
            resources_block = resources_block,
            strategy_block = strategy_block,
            readiness_block = readiness_block,
            container_ports_block = container_ports_block,
            service_ports_block = service_ports_block,
        ));

        for host in &w.routes {
            all_tls_hosts.push(format!("        - {host}"));
            ingress_rules.push(format!(
                "    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: {}\n                port:\n                  number: {}",
                w.name, w.port
            ));
        }
    }

    for router in &manifest.routers {
        let raw_body = if router.kind.preserves_raw_body() {
            "\n    oasys.dev/preserve-raw-body: \"true\""
        } else {
            ""
        };
        let tls_section = if manifest.domain.tls {
            format!(
                "  tls:\n    - hosts:\n        - {}\n      secretName: oasys-tls\n",
                router.host
            )
        } else {
            String::new()
        };
        docs.push(format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: oasys-router-{name}\n  namespace: {ns}\n  annotations:\n    oasys.dev/route-kind: \"{kind}\"{raw_body}\nspec:\n{tls_section}  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: {path}\n            pathType: Prefix\n            backend:\n              service:\n                name: {service}\n                port:\n                  number: {port}",
            name = router.name,
            kind = router.kind.as_str(),
            host = router.host,
            path = yaml_string(&router.path),
            service = router.service,
            port = manifest
                .workloads
                .iter()
                .find(|workload| workload.name == router.service)
                .expect("validated router service")
                .port,
        ));
    }

    if !ingress_rules.is_empty() {
        let tls_section = if manifest.domain.tls {
            format!(
                "  tls:\n    - hosts:\n{}\n      secretName: oasys-tls\n",
                all_tls_hosts.join("\n")
            )
        } else {
            String::new()
        };
        docs.push(format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: oasys-ingress\n  namespace: {ns}\nspec:\n{tls_section}  rules:\n{}",
            ingress_rules.join("\n")
        ));
    }

    docs.join("\n---\n")
}

pub(crate) fn shell_quote(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', r"'\''"))
}

fn yaml_string(value: &str) -> String {
    serde_json::to_string(value).expect("a string always serializes to JSON")
}

fn render_resource_quantities(cpu: Option<&str>, memory: Option<&str>) -> String {
    [("cpu", cpu), ("memory", memory)]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, yaml_string(value))))
        .map(|(name, value)| format!("              {name}: {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn shell_command(command: &[String]) -> String {
    command
        .iter()
        .map(|argument| shell_quote(argument))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Pause before building unchanged sources again after a failure.
const BUILD_RETRY_SECONDS: u32 = 30;

/// Script that installs, builds, migrates and runs an application from `/workspace`, again each
/// time its sources change.
pub(crate) fn dev_entrypoint(dev: &DevConfig, runtime: Runtime) -> String {
    // `stat` rather than `find -printf`, which BusyBox (Alpine) does not have. macOS has its own
    // options, whichever `stat` comes first in the path.
    let (stat, hash) = match runtime {
        Runtime::Linux => ("stat -c '%n %s %y'", "sha256sum"),
        Runtime::Mac => ("/usr/bin/stat -f '%N %z %Fm'", "/usr/bin/shasum -a 256"),
    };
    let watch_paths = if dev.watch.is_empty() {
        vec![".".to_string()]
    } else {
        dev.watch.clone()
    };
    let find_paths = watch_paths
        .iter()
        .map(|path| shell_quote(path))
        .collect::<Vec<_>>()
        .join(" ");
    let mut lines = vec![
        "#!/bin/sh".to_string(),
        "set -eu".to_string(),
        format!("cd /workspace/{}", dev.sync.trim_start_matches("./")),
    ];
    if !dev.install.is_empty() {
        lines.push(shell_command(&dev.install));
    }
    let build = if dev.build.is_empty() {
        "true".to_string()
    } else {
        shell_command(&dev.build)
    };
    let migrate = if dev.migrate.is_empty() {
        "true".to_string()
    } else {
        shell_command(&dev.migrate)
    };
    lines.extend([
        format!("fingerprint() {{ find {find_paths} -type f -exec {stat} {{}} + 2>/dev/null | sort | {hash}; }}"),
        "child=".to_string(),
        "stop_child() { if [ -n \"$child\" ]; then kill -TERM \"$child\" 2>/dev/null || true; wait \"$child\" 2>/dev/null || true; child=; fi; }".to_string(),
        "trap 'stop_child; exit 0' TERM INT".to_string(),
        "built=".to_string(),
        "failed=".to_string(),
        "pause=0".to_string(),
        "while true; do".to_string(),
        "  current=\"$(fingerprint)\"".to_string(),
        // The same sources fail the same way, unless the cause was the network.
        "  if [ \"$current\" = \"$failed\" ] && [ $pause -gt 0 ]; then pause=$((pause - 1))".to_string(),
        "  elif [ \"$current\" != \"$built\" ]; then".to_string(),
        "    failed=$current".to_string(),
        format!("    pause={BUILD_RETRY_SECONDS}"),
        format!("    if {build}; then"),
        format!("      if {migrate}; then"),
        "        stop_child".to_string(),
        format!("        {} &", shell_command(&dev.run)),
        "        child=$!".to_string(),
        "        built=$current".to_string(),
        "        failed=".to_string(),
        format!("      else echo '[oasys dev] migration failed; next try on a change or in {BUILD_RETRY_SECONDS} s' >&2; fi"),
        format!("    else echo '[oasys dev] build failed; next try on a change or in {BUILD_RETRY_SECONDS} s' >&2; fi"),
        "  fi".to_string(),
        "  if [ -n \"$child\" ] && ! kill -0 \"$child\" 2>/dev/null; then wait \"$child\" || true; child=; built=; fi".to_string(),
        "  sleep 1".to_string(),
        "done".to_string(),
    ]);
    lines.join("\n")
}

fn render_dev_supervisor_configmap(ns: &str, workload: &WorkloadConfig, dev: &DevConfig) -> String {
    format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: oasys-dev-{}\n  namespace: {ns}\ndata:\n  entrypoint.sh: |\n{}\n",
        workload.name,
        indent_block(&dev_entrypoint(dev, Runtime::Linux), 4)
    )
}

fn render_project_dapr_components(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let prefix = format!("{}.{}", manifest.project, manifest.environment);
    format!(
        r#"apiVersion: dapr.io/v1alpha1
kind: Component
metadata:
  name: oasys-jetstream
  namespace: {ns}
  labels:
    oasys.dev/managed: "true"
spec:
  type: pubsub.jetstream
  version: v1
  metadata:
    - name: natsURL
      value: "nats://oasys-nats.oasys-platform.svc.cluster.local:4222"
    - name: name
      value: "{prefix}"
    - name: streamName
      value: "OASYS_EVENTS"
    - name: durableName
      value: "{prefix}"
    - name: queueGroupName
      value: "{prefix}"
    - name: ackWait
      value: "30s"
    - name: maxDeliver
      value: "10"
---
apiVersion: dapr.io/v1alpha1
kind: Component
metadata:
  name: oasys-jetstream-kv
  namespace: {ns}
  labels:
    oasys.dev/managed: "true"
spec:
  type: state.jetstream
  version: v1
  metadata:
    - name: natsURL
      value: "nats://oasys-nats.oasys-platform.svc.cluster.local:4222"
    - name: bucket
      value: "oasys-{ns}-kv"
"#
    )
}

fn render_project_openfeature_source(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    format!(
        r#"apiVersion: core.openfeature.dev/v1beta1
kind: FeatureFlagSource
metadata:
  name: oasys-flags
  namespace: {ns}
  labels:
    oasys.dev/managed: "true"
spec:
  sources:
    - source: oasys-platform/oasys-flags
      provider: kubernetes
  port: 8013
"#
    )
}

fn render_coredns_snippet(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let mut lines = vec![format!(
        "# CoreDNS rules for {ns} (.{} / custom TLD)",
        manifest.domain.tld
    )];
    for w in &manifest.workloads {
        for route in &w.routes {
            lines.push(format!(
                "rewrite name exact {route} {}.{ns}.svc.cluster.local",
                w.name
            ));
        }
    }
    lines.join("\n") + "\n"
}

fn render_project_k6_job(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let target_url = manifest
        .workloads
        .first()
        .map(|w| format!("http://{}.{ns}.svc.cluster.local:{}", w.name, w.port))
        .unwrap_or_else(|| {
            "http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/-/ready".to_string()
        });

    format!(
        r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-k6-{ns}-script
  namespace: {ns}
data:
  loadtest.js: |
    import http from 'k6/http';
    import {{ check, sleep }} from 'k6';

    export const options = {{
      vus: 5,
      duration: '30s',
    }};

    export default function () {{
      const res = http.get('{target_url}');
      check(res, {{ 'status < 500': (r) => r.status < 500 }});
      sleep(0.5);
    }}
---
apiVersion: batch/v1
kind: Job
metadata:
  name: oasys-k6-{ns}
  namespace: {ns}
spec:
  template:
    spec:
      restartPolicy: OnFailure
      securityContext:
        runAsNonRoot: true
        runAsUser: 12345
      containers:
        - name: k6
          image: oasys/k6:v2.4.0
          imagePullPolicy: IfNotPresent
          args: ["run", "--out", "experimental-prometheus-rw", "/scripts/loadtest.js"]
          env:
            - name: K6_PROMETHEUS_RW_SERVER_URL
              value: http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/api/v1/write
            - name: K6_PROMETHEUS_RW_TREND_STATS
              value: "p(95),p(99),avg,min,max"
          volumeMounts:
            - name: script
              mountPath: /scripts
              readOnly: true
      volumes:
        - name: script
          configMap:
            name: oasys-k6-{ns}-script
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn a_copy_of_generated_secrets_never_replaces_a_value() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().to_path_buf(),
        };
        let manifest = |environment: &str| {
            Manifest::from_hcl(&format!(
                r#"
project "shop" {{
  environment = "{environment}"
  domain      = "shop.test"
}}
secret "app" {{ generate = ["KEY", "OTHER"] }}
app "api" {{
  image    = "example/api"
  port     = 80
  env_from = ["secret.app"]
}}
"#
            ))
            .unwrap()
        };
        let (source, target) = (manifest("dev"), manifest("feat"));
        let write = |manifest: &Manifest, body: &str| {
            let file = paths.generated_secret_file(&manifest.namespace(), "app");
            write_secret_file(&file, body).unwrap();
        };
        let copy = || copy_generated_secrets(&paths, &source, &target).unwrap();
        assert!(copy().is_empty(), "rien à copier");

        write(&source, r#"{"values":{"KEY":"a","OTHER":"b"}}"#);
        write(&target, r#"{"values":{"KEY":"own"}}"#);
        assert_eq!(copy(), ["app.KEY"]);
        let values = project_secrets(&paths, &target, Missing::Placeholder).unwrap();
        assert_eq!(values[0].1["KEY"], "own");
        assert_eq!(values[0].1["OTHER"], "b");
    }

    #[test]
    fn a_failed_build_waits_for_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let command = |script: &str| vec!["sh".to_string(), "-c".into(), script.into()];
        let dev = DevConfig {
            sync: ".".into(),
            watch: vec!["source".into()],
            ignore: Vec::new(),
            install: Vec::new(),
            build: command("echo built >> builds; exit 1"),
            migrate: Vec::new(),
            caches: Vec::new(),
            run: command("sleep 60"),
        };
        let script = dev_entrypoint(&dev, Runtime::Mac)
            .replace("cd /workspace/", &format!("cd {}/", dir.path().display()))
            .replace("sleep 1\n", "sleep 0.05\n");
        let builds = || {
            std::fs::read_to_string(dir.path().join("builds"))
                .unwrap_or_default()
                .lines()
                .count()
        };
        std::fs::write(dir.path().join("source"), "one").unwrap();
        let mut shell = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        let unchanged = builds();
        std::fs::write(dir.path().join("source"), "two").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let changed = builds();
        shell.kill().unwrap();
        shell.wait().unwrap();
        assert_eq!((unchanged, changed), (1, 2));
    }

    #[test]
    fn renders_complete_environment_bundle() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-render-{nanos}")),
        };
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: test
  tls: true
network:
  mode: strict
  egress: dns-only
services:
  postgres:
    enabled: true
  redis:
    enabled: true
workloads:
  - name: api
    image: 127.0.0.1:5050/disblock/api:dev
    port: 8080
    routes:
      - api.disblock.test
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let bundle = render_environment(&paths, &m, None).unwrap();

        assert!(bundle.output_dir.join("01-network.yaml").exists());
        assert!(bundle.output_dir.join("02-ca-bundle.yaml").exists());
        assert!(bundle.output_dir.join("03-tls-secret.yaml").exists());
        assert!(
            bundle
                .output_dir
                .join("04-service-credentials.yaml")
                .exists()
        );
        assert!(bundle.output_dir.join("05-workloads.yaml").exists());
        assert!(bundle.output_dir.join("provision-postgres.sql").exists());
        assert!(bundle.output_dir.join("provision-redis.acl").exists());
        assert!(bundle.output_dir.join("coredns-rewrite.conf").exists());
        assert!(bundle.output_dir.join("k6-loadtest.yaml").exists());

        let wl_yaml = fs::read_to_string(bundle.output_dir.join("05-workloads.yaml")).unwrap();
        assert!(!wl_yaml.contains("prometheus.io/scrape"));
        assert!(!wl_yaml.contains("profiles.grafana.com/cpu.scrape"));
        assert!(wl_yaml.contains("OTEL_EXPORTER_OTLP_ENDPOINT"));
        assert!(wl_yaml.contains("PYROSCOPE_SERVER_ADDRESS"));
        assert!(wl_yaml.contains("FARO_COLLECTOR_URL"));
        assert!(wl_yaml.contains("MIMIR_URL"));
        assert!(wl_yaml.contains("LOKI_URL"));
        assert!(wl_yaml.contains("TEMPO_URL"));

        let coredns = fs::read_to_string(bundle.output_dir.join("coredns-rewrite.conf")).unwrap();
        assert!(coredns.contains("api.disblock.test api.disblock-dev.svc.cluster.local"));

        // Verify every generated .yaml file parses cleanly across multi-doc YAML streams
        use serde::Deserialize;
        for file in &bundle.files {
            if file.extension().is_some_and(|e| e == "yaml") {
                let raw = fs::read_to_string(file).unwrap();
                for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
                    let val = serde_yaml_ng::Value::deserialize(doc)
                        .unwrap_or_else(|e| panic!("Invalid YAML in {}: {e}", file.display()));
                    assert!(
                        val.is_mapping(),
                        "Expected K8s mapping in {}",
                        file.display()
                    );
                }
            }
        }

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn generated_project_secrets_are_stable_and_workloads_reference_them() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-secrets-{nanos}")),
        };
        let manifest = Manifest::from_hcl(
            r#"
project "disblock" {
  environment = "dev"
  domain = "disblock.test"
}

secret "app" {
  generate = ["ENCRYPTION_KEY"]
}

app "api" {
  image = "example/api"
  port = 8080
  ports = [8081]
  env_from = ["secret.app"]
  resources {
    requests {
      cpu = "500m"
      memory = "512Mi"
    }
    limits {
      cpu = "4"
      memory = "3Gi"
    }
  }
  strategy {
    max_surge = 0
    max_unavailable = 1
  }
  readiness {
    path = "/health"
  }
  dev {
    sync = "."
    caches = [{ name = "build", mount_path = "/cache" }]
    run = ["/cache/api"]
  }
}

router "discord-interactions" {
  kind = "interaction"
  host = "interactions.disblock.test"
  service = "api"
  path = "/interactions"
}
"#,
        )
        .unwrap();
        let first = render_project_secrets(&paths, &manifest).unwrap();
        let second = render_project_secrets(&paths, &manifest).unwrap();
        assert_eq!(first, second, "generated secret must not rotate on render");
        assert_eq!(
            first[0].0, "app",
            "nom déclaré, attendu par `watch secrets`"
        );
        assert!(first[0].1.contains("name: oasys-app-app"));
        let stored = paths.generated_secret_file(&manifest.namespace(), "app");
        let generated: GeneratedProjectSecret =
            serde_json::from_str(&fs::read_to_string(&stored).unwrap()).unwrap();
        let key = base64::engine::general_purpose::STANDARD
            .decode(&generated.values["ENCRYPTION_KEY"])
            .expect("base64");
        assert_eq!(key.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(stored).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let workload = render_workloads_yaml(
            &manifest,
            &crate::services::ProjectServiceCredentials {
                namespace: manifest.namespace(),
                platform_postgres_admin_password: String::new(),
                postgres: None,
                redis: None,
                nats: None,
                kafka: None,
                dapr: None,
                openfeature: None,
            },
        );
        assert!(workload.contains("name: oasys-app-app"));
        assert!(
            workload.contains("resources:\n            requests:\n              cpu: \"500m\"")
        );
        assert!(
            workload.contains("limits:\n              cpu: \"4\"\n              memory: \"3Gi\"")
        );
        assert!(workload.contains("maxSurge: 0"));
        assert!(
            workload
                .contains("readinessProbe:\n            httpGet:\n              path: \"/health\"")
        );
        assert!(workload.contains("name: oasys-cache-build\n              mountPath: /cache"));
        assert!(workload.contains("name: port-8081\n              containerPort: 8081"));
        assert!(workload.contains("name: port-8081\n      port: 8081\n      targetPort: 8081"));
        assert!(workload.contains("name: oasys-router-discord-interactions"));
        assert!(workload.contains("oasys.dev/route-kind: \"interaction\""));
        assert!(workload.contains("oasys.dev/preserve-raw-body: \"true\""));
        assert!(workload.contains("name: oasys-workspace"));
        assert!(workload.contains("path: /var/lib/oasys/hostpaths/disblock-dev"));
        assert!(workload.contains("kind: ConfigMap\nmetadata:\n  name: oasys-dev-api"));
        assert!(workload.contains("command: [\"/bin/sh\", \"/oasys-dev/entrypoint.sh\"]"));
    }

    #[test]
    fn renders_opt_in_metrics_and_profiles_for_workloads() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-render-metrics-{nanos}")),
        };
        let yaml = r#"
version: v1
project: metrics
environment: dev
domain:
  host: metrics
  tld: test
  tls: false
network:
  mode: strict
  egress: dns-only
workloads:
  - name: api
    image: registry.test/api:dev
    port: 8080
    metrics:
      port: 9090
      path: /internal/metrics
      profiles: true
"#;
        let manifest: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let bundle = render_environment(&paths, &manifest, None).unwrap();
        let workloads = fs::read_to_string(bundle.output_dir.join("05-workloads.yaml")).unwrap();

        assert!(workloads.contains("prometheus.io/scrape: \"true\""));
        assert!(workloads.contains("prometheus.io/port: \"9090\""));
        assert!(workloads.contains("prometheus.io/path: \"/internal/metrics\""));
        assert!(workloads.contains("profiles.grafana.com/cpu.scrape: \"true\""));
        assert!(workloads.contains("profiles.grafana.com/port: \"9090\""));

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn renders_dapr_openfeature_and_messaging_wiring_for_workloads() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-render-messaging-{nanos}")),
        };
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: test
  tls: false
network:
  mode: strict
  egress: dns-only
services:
  nats:
    enabled: true
    subject_prefix: disblock.dev
  kafka:
    enabled: true
  dapr:
    enabled: true
  openfeature:
    enabled: true
workloads:
  - name: api
    image: 127.0.0.1:5050/disblock/api:dev
    port: 8080
    routes:
      - api.disblock.test
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let bundle = render_environment(&paths, &m, None).unwrap();

        assert!(bundle.output_dir.join("06-dapr-components.yaml").exists());
        assert!(
            bundle
                .output_dir
                .join("06-openfeature-source.yaml")
                .exists()
        );

        let workloads = fs::read_to_string(bundle.output_dir.join("05-workloads.yaml")).unwrap();
        assert!(workloads.contains("dapr.io/enabled: \"true\""));
        assert!(workloads.contains("dapr.io/app-id: \"disblock-api\""));
        assert!(workloads.contains("openfeature.dev/enabled: \"true\""));
        assert!(workloads.contains("openfeature.dev/featureflagsource: \"oasys-flags\""));

        let dapr = fs::read_to_string(bundle.output_dir.join("06-dapr-components.yaml")).unwrap();
        assert!(dapr.contains("type: pubsub.jetstream"));
        assert!(dapr.contains("type: state.jetstream"));
        assert!(dapr.contains("value: \"oasys-disblock-dev-kv\""));

        let flags =
            fs::read_to_string(bundle.output_dir.join("06-openfeature-source.yaml")).unwrap();
        assert!(flags.contains("kind: FeatureFlagSource"));
        assert!(flags.contains("source: oasys-platform/oasys-flags"));

        let creds =
            fs::read_to_string(bundle.output_dir.join("04-service-credentials.yaml")).unwrap();
        assert!(creds.contains("NATS_URL"));
        assert!(creds.contains("KAFKA_BOOTSTRAP_SERVERS"));
        assert!(creds.contains("DAPR_HTTP_ENDPOINT"));
        assert!(creds.contains("FLAGD_PORT"));

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn a_shell_receives_the_declared_arguments() {
        let arguments = [
            "%s\\n",
            r#"pnpm@$(node -p 'require("./package.json").version')"#,
            r"it's \ $HOME",
        ]
        .map(str::to_string);
        let command = [vec!["printf".to_string()], arguments.to_vec()].concat();
        let output = std::process::Command::new("sh")
            .args(["-c", &shell_command(&command)])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{}\n{}\n", arguments[1], arguments[2])
        );
    }
}
