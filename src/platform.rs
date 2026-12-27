//! Modular platform engine: resolves a deduplicated dependency graph over the catalogue, renders
//! Helm values + Oasys-native manifests wired to the shared backends, checks the VM memory budget
//! and installs through Helm (charts) and kube-rs Server-Side Apply (manifests).

use crate::internal_db::{InternalDb, SPACE_ENVIRONMENTS};
use crate::kube_client::OasysKubeClient;
use crate::platform_catalog::{ALL_PLATFORM_COMPONENTS, PlatformProfile, platform_spec};
use crate::platform_shared::{
    AUTH_NAMESPACE, DEX_HOST, DEX_SERVICE, OBSERVABILITY_NAMESPACE, PlatformSecrets, SharedBackend,
    ensure_coredns_rewrite, ensure_platform_secrets, oidc_issuer, postgres_consumer,
    render_ui_ingress, valkey_consumer,
};
use crate::platform_values::{ApplyPhase, ManifestDoc, component_manifests, helm_values};
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Shared namespace hosting stateful platform services consumed by project environments.
pub const PLATFORM_NAMESPACE: &str = "oasys-platform";

/// Memory kept free on top of the estimated footprint before installing anything.
pub const MEMORY_HEADROOM_MIB: u64 = 768;

/// Every module of the Oasys platform catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, ValueEnum)]
pub enum PlatformComponent {
    #[value(name = "storage", alias = "local-path")]
    Storage,
    #[value(name = "cert-manager", alias = "certmanager")]
    CertManager,
    #[value(name = "postgres", alias = "cloudnative-pg", alias = "cnpg")]
    Postgres,
    #[value(name = "valkey", alias = "redis")]
    Valkey,
    #[value(name = "nats")]
    Nats,
    #[value(name = "strimzi", alias = "kafka")]
    Strimzi,
    #[value(name = "dapr")]
    Dapr,
    #[value(name = "openfeature", alias = "open-feature", alias = "flagd")]
    OpenFeature,
    #[value(name = "zot", alias = "registry")]
    Zot,
    #[value(name = "envoy-gateway", alias = "gateway-api")]
    EnvoyGateway,
    #[value(name = "keda")]
    Keda,
    #[value(name = "external-secrets", alias = "eso")]
    ExternalSecrets,
    #[value(name = "kyverno")]
    Kyverno,
    #[value(name = "falco")]
    Falco,
    #[value(name = "spire", alias = "spiffe")]
    Spire,
    #[value(name = "inspektor-gadget", alias = "gadget")]
    InspektorGadget,
    #[value(name = "pocket-id", alias = "passkeys")]
    PocketId,
    #[value(name = "dex")]
    Dex,
    #[value(name = "oauth2-proxy")]
    OAuth2Proxy,
    #[value(name = "openfga")]
    OpenFga,
    #[value(name = "headlamp")]
    Headlamp,
    #[value(name = "perses")]
    Perses,
    #[value(name = "kepler")]
    Kepler,
    #[value(name = "opencost")]
    OpenCost,
    #[value(name = "argo-cd", alias = "argocd")]
    ArgoCd,
    #[value(name = "flux")]
    Flux,
    #[value(name = "shipwright")]
    Shipwright,
    #[value(name = "microcks")]
    Microcks,
    #[value(name = "spinkube", alias = "spin")]
    SpinKube,
    #[value(name = "arc", alias = "actions-runner-controller")]
    ActionsRunnerController,
}

#[derive(Debug, Clone, Copy)]
pub struct PlatformPort {
    pub name: &'static str,
    pub port: u16,
    pub protocol: &'static str,
}

/// Helm chart coordinates. Values are never static: they are rendered per install by
/// `platform_values::helm_values` so shared-backend credentials stay out of the catalogue.
#[derive(Debug, Clone, Copy)]
pub struct HelmChartSpec {
    pub repo_name: &'static str,
    pub repo_url: &'static str,
    pub chart: &'static str,
    pub release: &'static str,
    pub namespace: &'static str,
    pub version: &'static str,
}

/// UI exposed through the Oasys host gateway as `https://<host>.<tld>`.
#[derive(Debug, Clone, Copy)]
pub struct UiRoute {
    pub host: &'static str,
    pub service: &'static str,
    pub port: u16,
    /// Annotations lues par le gateway (`oasys.dev/auth`, `oasys.dev/backend-protocol`…).
    pub annotations: &'static [(&'static str, &'static str)],
}

/// Object (in the module's instance namespace) whose presence proves the module is installed,
/// on top of its Helm release when it has one (e.g. the shared CNPG `Cluster`).
#[derive(Debug, Clone, Copy)]
pub struct InstallProbe {
    pub api_version: &'static str,
    pub kind: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct PlatformComponentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub profile: PlatformProfile,
    pub description: &'static str,
    pub default_version: &'static str,
    pub instance_namespace: &'static str,
    pub docs_url: &'static str,
    pub ports: &'static [PlatformPort],
    pub helm: Option<HelmChartSpec>,
    /// Upstream release manifests applied through kube-rs Server-Side Apply.
    pub manifest_urls: &'static [&'static str],
    /// Hard dependencies that are not shared backends (StorageClass, cert-manager webhooks...).
    pub depends_on: &'static [PlatformComponent],
    /// Shared backends consumed by the module; their providers become dependencies.
    pub backends: &'static [SharedBackend],
    /// Estimated idle working set with Oasys values (single replica), used by the budget check.
    pub memory_mib: u32,
    pub ui: Option<UiRoute>,
    pub probe: Option<InstallProbe>,
}

/// StorageClass installée par le module `storage` (local-path-provisioner).
pub const LOCAL_PATH_STORAGE_CLASS: &str = "oasys-local-path";
/// Provisioner CSI du cluster oasys cri (`oasys-apfs`) : avec lui, `storage` est superflu.
pub const OASYS_CSI_PROVISIONER: &str = "oasys.dev";

/// Installation options shared by render, install and bootstrap flows.
#[derive(Debug, Clone)]
pub struct PlatformInstallOptions {
    /// Optional kubeconfig context (`container k8s` cluster name).
    pub cluster: Option<String>,
    /// TLD exposing module UIs through the host gateway.
    pub tld: String,
    /// Skip the memory budget check.
    pub ignore_budget: bool,
    /// Re-run Helm/SSA for explicitly requested modules even when already installed.
    pub upgrade_requested: bool,
    /// StorageClass des volumes des modules : `oasys-local-path`, ou celle que fournit le
    /// cluster (`oasys-apfs` sur oasys cri), détectée par `install_platform`.
    pub storage_class: String,
}

impl Default for PlatformInstallOptions {
    fn default() -> Self {
        Self {
            cluster: None,
            tld: "oasys".to_string(),
            ignore_budget: false,
            upgrade_requested: true,
            storage_class: LOCAL_PATH_STORAGE_CLASS.to_string(),
        }
    }
}

/// Rendering context handed to the values/manifests generators.
pub struct PlatformContext<'a> {
    pub paths: &'a OasysPaths,
    pub tld: &'a str,
    pub secrets: &'a PlatformSecrets,
    pub storage_class: &'a str,
}

#[derive(Debug, Clone)]
pub struct PlatformRender {
    pub out_dir: PathBuf,
    pub values: Option<PathBuf>,
    pub before_chart: Vec<PathBuf>,
    pub after_chart: Vec<PathBuf>,
    pub script: PathBuf,
}

impl PlatformRender {
    pub fn files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = self.values.iter().cloned().collect();
        files.extend(self.before_chart.iter().cloned());
        files.extend(self.after_chart.iter().cloned());
        files.push(self.script.clone());
        files
    }
}

#[derive(Debug, Clone, Serialize)]
struct PlatformEnvRecord {
    component: String,
    namespace: String,
    version: String,
    kind: String,
    backends: Vec<String>,
}

/// Direct dependencies of a module: explicit ones plus the providers of its shared backends.
pub fn component_dependencies(component: PlatformComponent) -> Vec<PlatformComponent> {
    let spec = platform_spec(component);
    let mut deps: Vec<PlatformComponent> = spec.depends_on.to_vec();
    for backend in spec.backends {
        if let Some(provider) = backend.provider()
            && provider != component
            && !deps.contains(&provider)
        {
            deps.push(provider);
        }
    }
    deps
}

/// Resolves the install plan: dependencies first, each module exactly once (a backend shared by
/// several requested modules is planned a single time).
pub fn resolve_install_plan(requested: &[PlatformComponent]) -> Result<Vec<PlatformComponent>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }

    fn visit(
        component: PlatformComponent,
        marks: &mut HashMap<PlatformComponent, Mark>,
        order: &mut Vec<PlatformComponent>,
        stack: &mut Vec<PlatformComponent>,
    ) -> Result<()> {
        match marks.get(&component) {
            Some(Mark::Done) => return Ok(()),
            Some(Mark::Visiting) => {
                let cycle = stack
                    .iter()
                    .chain(std::iter::once(&component))
                    .map(|c| platform_spec(*c).id)
                    .collect::<Vec<_>>()
                    .join(" -> ");
                bail!("Cycle de dépendances dans le catalogue plateforme: {cycle}");
            }
            None => {}
        }
        marks.insert(component, Mark::Visiting);
        stack.push(component);
        let mut deps = component_dependencies(component);
        deps.sort_by_key(|d| catalogue_index(*d));
        for dep in deps {
            visit(dep, marks, order, stack)?;
        }
        stack.pop();
        marks.insert(component, Mark::Done);
        order.push(component);
        Ok(())
    }

    let mut sorted = requested.to_vec();
    sorted.sort_by_key(|c| catalogue_index(*c));
    sorted.dedup();
    let mut marks = HashMap::new();
    let mut order = Vec::new();
    let mut stack = Vec::new();
    for component in sorted {
        visit(component, &mut marks, &mut order, &mut stack)?;
    }
    Ok(order)
}

fn catalogue_index(component: PlatformComponent) -> usize {
    ALL_PLATFORM_COMPONENTS
        .iter()
        .position(|c| *c == component)
        .unwrap_or(usize::MAX)
}

/// Sum of the estimated working sets of a set of modules.
pub fn estimate_memory_mib(components: &[PlatformComponent]) -> u64 {
    components
        .iter()
        .map(|c| u64::from(platform_spec(*c).memory_mib))
        .sum()
}

/// Shared backends required by the plan but provided by the observability stack.
pub fn stack_backends(components: &[PlatformComponent]) -> Vec<SharedBackend> {
    let mut out: Vec<SharedBackend> = Vec::new();
    for component in components {
        for backend in platform_spec(*component).backends {
            if backend.provider().is_none() && !out.contains(backend) {
                out.push(*backend);
            }
        }
    }
    out
}

fn render_namespace(name: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: {name}
  labels:
    kubernetes.io/metadata.name: {name}
    oasys.dev/managed: "true"
"#
    )
}

/// Namespaces referenced by manifests that Helm does not create itself. Helm creates its own
/// namespace only when the chart installs: manifests applied before the chart need it earlier.
fn manifest_namespaces(docs: &[ManifestDoc], helm_namespace: Option<&str>) -> BTreeSet<String> {
    let mut namespaces = BTreeSet::new();
    let mut declared = BTreeSet::new();
    for doc in docs {
        for value in serde_yaml_ng::Deserializer::from_str(&doc.yaml) {
            let Ok(value) = <serde_yaml_ng::Value as serde::Deserialize>::deserialize(value) else {
                continue;
            };
            if value.get("kind").and_then(|k| k.as_str()) == Some("Namespace") {
                if let Some(name) = value
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(|n| n.as_str())
                {
                    declared.insert(name.to_string());
                }
                continue;
            }
            if let Some(ns) = value
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(|n| n.as_str())
                && ns != "kube-system"
                && (Some(ns) != helm_namespace || doc.phase == ApplyPhase::BeforeChart)
            {
                namespaces.insert(ns.to_string());
            }
        }
    }
    namespaces.retain(|ns| !declared.contains(ns));
    namespaces
}

/// Returns the ordered Helm commands installing a chart with the rendered values file.
///
/// OCI charts (`oci://...`) skip `helm repo add/update`; classic repositories keep
/// the explicit add/update so a stale local index never pins an old chart.
pub fn helm_commands(
    helm: &HelmChartSpec,
    values_file: Option<&Path>,
    cluster: Option<&str>,
) -> Vec<(String, Vec<String>)> {
    let is_oci = helm.repo_url.starts_with("oci://");
    let chart_ref = if is_oci {
        format!("{}/{}", helm.repo_url.trim_end_matches('/'), helm.chart)
    } else {
        format!("{}/{}", helm.repo_name, helm.chart)
    };

    let mut install = vec![
        "upgrade".to_string(),
        "--install".to_string(),
        helm.release.to_string(),
        chart_ref,
        "--namespace".to_string(),
        helm.namespace.to_string(),
        "--create-namespace".to_string(),
        "--version".to_string(),
        helm.version.to_string(),
        "--wait".to_string(),
        "--timeout".to_string(),
        "10m".to_string(),
    ];
    if let Some(values) = values_file {
        install.push("--values".to_string());
        install.push(values.display().to_string());
    }
    if let Some(context) = cluster {
        install.push("--kube-context".to_string());
        install.push(context.to_string());
    }

    let mut commands = Vec::new();
    if !is_oci {
        commands.push((
            "helm".to_string(),
            vec![
                "repo".to_string(),
                "add".to_string(),
                helm.repo_name.to_string(),
                helm.repo_url.to_string(),
                "--force-update".to_string(),
            ],
        ));
        commands.push((
            "helm".to_string(),
            vec![
                "repo".to_string(),
                "update".to_string(),
                helm.repo_name.to_string(),
            ],
        ));
    }
    commands.push(("helm".to_string(), install));
    commands
}

fn shell_quote(arg: &str) -> String {
    let safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | '@' | '+' | ',')
    });
    if safe && !arg.is_empty() {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn shell_line(bin: &str, args: &[String]) -> String {
    let rendered = args
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{bin} {rendered}\n")
}

fn kubectl_apply_args(target: &str, cluster: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "apply".to_string(),
        "--server-side".to_string(),
        "--field-manager=oasys".to_string(),
        "--force-conflicts".to_string(),
        "-f".to_string(),
        target.to_string(),
    ];
    if let Some(context) = cluster {
        args.push("--context".to_string());
        args.push(context.to_string());
    }
    args
}

fn render_install_script(
    component: PlatformComponent,
    render: &PlatformRender,
    cluster: Option<&str>,
) -> String {
    let spec = platform_spec(component);
    let mut script = String::from("#!/usr/bin/env bash\nset -euo pipefail\n\n");
    let deps = component_dependencies(component);
    if !deps.is_empty() {
        let ids = deps
            .iter()
            .map(|d| platform_spec(*d).id)
            .collect::<Vec<_>>()
            .join(" ");
        script.push_str(&format!(
            "# Prérequis (installés une seule fois par `oasys platform install`): {ids}\n\n"
        ));
    }
    for file in &render.before_chart {
        script.push_str(&shell_line(
            "kubectl",
            &kubectl_apply_args(&file.display().to_string(), cluster),
        ));
    }
    if let Some(helm) = &spec.helm {
        for (bin, args) in helm_commands(helm, render.values.as_deref(), cluster) {
            script.push_str(&shell_line(&bin, &args));
        }
    }
    for url in spec.manifest_urls {
        script.push_str(&shell_line("kubectl", &kubectl_apply_args(url, cluster)));
    }
    for file in &render.after_chart {
        script.push_str(&shell_line(
            "kubectl",
            &kubectl_apply_args(&file.display().to_string(), cluster),
        ));
    }
    script
}

fn make_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms).with_context(|| {
            format!("Application des droits 0700 impossible: {}", path.display())
        })?;
    }
    Ok(())
}

fn write_doc(path: &Path, doc: &ManifestDoc) -> Result<()> {
    if doc.sensitive {
        write_secret_file(path, &doc.yaml)
    } else {
        write_file_ensuring_parent(path, &doc.yaml)
    }
}

/// Renders Helm values, Oasys-native manifests and an idempotent install script for one module.
pub fn render_platform_component(
    paths: &OasysPaths,
    component: PlatformComponent,
    options: &PlatformInstallOptions,
    out_override: Option<&Path>,
) -> Result<PlatformRender> {
    paths.ensure_layout()?;
    let spec = platform_spec(component);
    let secrets = ensure_platform_secrets(paths)?;
    let ctx = PlatformContext {
        paths,
        tld: &options.tld,
        secrets: &secrets,
        storage_class: &options.storage_class,
    };
    let out_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir(PLATFORM_NAMESPACE).join(spec.id));
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)
            .with_context(|| format!("Nettoyage impossible: {}", out_dir.display()))?;
    }
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("Création du dossier impossible: {}", out_dir.display()))?;

    let values = match helm_values(component, &ctx)? {
        Some(values) => {
            let path = out_dir.join("values.yaml");
            let raw = serde_yaml_ng::to_string(&values)
                .with_context(|| format!("Sérialisation des values Helm {} impossible", spec.id))?;
            write_secret_file(&path, &raw)?;
            Some(path)
        }
        None => None,
    };

    let mut docs = component_manifests(component, &ctx)?;
    if let Some(ui) = spec.ui {
        docs.push(ManifestDoc {
            file: "90-ui-ingress.yaml",
            yaml: render_ui_ingress(
                spec.instance_namespace,
                &format!("oasys-{}", spec.id),
                &ui,
                &options.tld,
            ),
            sensitive: false,
            phase: ApplyPhase::AfterChart,
        });
    }
    let helm_namespace = spec.helm.map(|h| h.namespace);
    let namespaces = manifest_namespaces(&docs, helm_namespace);
    if !namespaces.is_empty() {
        let yaml = namespaces
            .iter()
            .map(|ns| render_namespace(ns))
            .collect::<Vec<_>>()
            .join("---\n");
        docs.insert(
            0,
            ManifestDoc {
                file: "00-namespaces.yaml",
                yaml,
                sensitive: false,
                phase: ApplyPhase::BeforeChart,
            },
        );
    }

    let mut before_chart = Vec::new();
    let mut after_chart = Vec::new();
    for doc in &docs {
        let path = out_dir.join(doc.file);
        write_doc(&path, doc)?;
        match doc.phase {
            ApplyPhase::BeforeChart => before_chart.push(path),
            ApplyPhase::AfterChart => after_chart.push(path),
        }
    }

    let script = out_dir.join("install.sh");
    let render = PlatformRender {
        out_dir,
        values,
        before_chart,
        after_chart,
        script,
    };
    write_file_ensuring_parent(
        &render.script,
        &render_install_script(component, &render, options.cluster.as_deref()),
    )?;
    make_executable(&render.script)?;

    let db = InternalDb::open(paths)?;
    db.put_json(
        SPACE_ENVIRONMENTS,
        &format!("{}/{}", spec.instance_namespace, spec.id),
        &PlatformEnvRecord {
            component: spec.id.into(),
            namespace: spec.instance_namespace.into(),
            version: spec.default_version.into(),
            kind: if spec.helm.is_some() {
                "helm".into()
            } else {
                "native".into()
            },
            backends: spec
                .backends
                .iter()
                .map(|b| b.label().to_string())
                .collect(),
        },
    )?;
    db.record_audit("platform_render", spec.id)?;
    Ok(render)
}

fn helm_supports_force_conflicts() -> bool {
    static SUPPORTS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTS.get_or_init(|| {
        Command::new("helm")
            .args(["upgrade", "--help"])
            .output()
            .map(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout).contains("--force-conflicts")
            })
            .unwrap_or(false)
    })
}

pub(crate) fn run_helm(args: &[String], dry_run: bool) -> Result<()> {
    let mut effective_args = args.to_vec();
    if !dry_run {
        if effective_args.first().map(String::as_str) == Some("upgrade")
            && !effective_args.iter().any(|a| a == "--force-conflicts")
            && helm_supports_force_conflicts()
        {
            effective_args.push("--force-conflicts".to_string());
        }
        if !effective_args.iter().any(|a| a == "--ca-file")
            && let Ok(ca_file) = std::env::var("SSL_CERT_FILE")
            && !ca_file.is_empty()
            && Path::new(&ca_file).is_file()
            && matches!(
                (
                    effective_args.first().map(String::as_str),
                    effective_args.get(1).map(String::as_str)
                ),
                (Some("upgrade"), _) | (Some("repo"), Some("add"))
            )
        {
            effective_args.push("--ca-file".to_string());
            effective_args.push(ca_file);
        }
    }

    let printable = shell_line("helm", &effective_args).trim_end().to_string();
    if dry_run {
        println!("  {printable}");
        return Ok(());
    }
    println!(">>> {printable}");
    let status = Command::new("helm")
        .args(&effective_args)
        .status()
        .with_context(|| format!("Exécution impossible: {printable}"))?;
    if !status.success() {
        bail!("La commande `{printable}` a échoué");
    }
    Ok(())
}

/// Server-Side Applies a file, retrying while freshly installed CRDs/webhooks become ready.
fn apply_file_with_retry(client: &OasysKubeClient, path: &Path) -> Result<()> {
    let mut last_error = None;
    for attempt in 1..=10 {
        match client.apply_yaml_file(path) {
            Ok(applied) => {
                for label in applied {
                    println!("    applied {label}");
                }
                return Ok(());
            }
            Err(err) => {
                if attempt < 10 {
                    println!(
                        "    {} pas encore applicable (tentative {attempt}/10), nouvel essai dans 6s",
                        path.display()
                    );
                    std::thread::sleep(Duration::from_secs(6));
                }
                last_error = Some(err);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Application impossible")))
        .with_context(|| format!("Application de {} impossible", path.display()))
}

/// Shared modules (dependencies included) an install of `requested` would add to the cluster.
/// Only reads it.
pub fn missing_components(
    client: &OasysKubeClient,
    requested: &[PlatformComponent],
) -> Result<Vec<&'static str>> {
    let mut plan = resolve_install_plan(requested)?;
    if !plan.is_empty() && client.storage_class_for(OASYS_CSI_PROVISIONER)?.is_some() {
        plan.retain(|component| *component != PlatformComponent::Storage);
    }
    let mut missing = Vec::new();
    for component in plan {
        if !is_installed(client, component)? {
            missing.push(platform_spec(component).id);
        }
    }
    Ok(missing)
}

fn is_installed(client: &OasysKubeClient, component: PlatformComponent) -> Result<bool> {
    let spec = platform_spec(component);
    if let Some(helm) = spec.helm
        && !client.helm_release_deployed(helm.namespace, helm.release)?
    {
        return Ok(false);
    }
    match spec.probe {
        Some(probe) => client.resource_exists(
            probe.api_version,
            probe.kind,
            probe.name,
            Some(spec.instance_namespace),
        ),
        None => Ok(spec.helm.is_some()),
    }
}

fn check_memory_budget(client: &OasysKubeClient, to_install: &[PlatformComponent]) -> Result<()> {
    let required = estimate_memory_mib(to_install);
    if required == 0 {
        return Ok(());
    }
    let available = client.nodes_available_memory_mib()?;
    println!(
        "Budget mémoire: ~{required} MiB estimés pour {} module(s), {available} MiB disponibles (marge {MEMORY_HEADROOM_MIB} MiB)",
        to_install.len()
    );
    if required + MEMORY_HEADROOM_MIB > available {
        let detail = to_install
            .iter()
            .map(|c| {
                let spec = platform_spec(*c);
                format!("  - {:<18} ~{} MiB", spec.id, spec.memory_mib)
            })
            .collect::<Vec<_>>()
            .join("\n");
        bail!(
            "Mémoire insuffisante sur la VM: ~{required} MiB requis + {MEMORY_HEADROOM_MIB} MiB de marge > {available} MiB disponibles.\n{detail}\nRéduis la sélection (profil plus ciblé) ou relance avec --ignore-budget."
        );
    }
    Ok(())
}

fn print_plan(plan: &[PlatformComponent], requested: &[PlatformComponent]) {
    for component in plan {
        let spec = platform_spec(*component);
        let deps = component_dependencies(*component)
            .iter()
            .map(|d| platform_spec(*d).id)
            .collect::<Vec<_>>()
            .join(", ");
        let marker = if requested.contains(component) {
            "*"
        } else {
            "+"
        };
        println!(
            "  {marker} {:<18} ~{:>4} MiB  dépend de [{}]",
            spec.id, spec.memory_mib, deps
        );
    }
}

/// Prints the resolved plan (dependencies, shared backends, memory) without touching the cluster
/// unless a context is given, in which case the live budget is reported too.
pub fn platform_plan(requested: &[PlatformComponent], cluster: Option<&str>) -> Result<()> {
    let plan = resolve_install_plan(requested)?;
    println!("Plan d'installation (* demandé, + dépendance):");
    print_plan(&plan, requested);
    println!(
        "Empreinte estimée: ~{} MiB pour {} module(s)",
        estimate_memory_mib(&plan),
        plan.len()
    );
    let mut backends: Vec<SharedBackend> = Vec::new();
    for component in &plan {
        for backend in platform_spec(*component).backends {
            if !backends.contains(backend) {
                backends.push(*backend);
            }
        }
    }
    if !backends.is_empty() {
        println!("Backends partagés (une instance chacun):");
        for backend in backends {
            let provider = backend
                .provider()
                .map(|p| platform_spec(p).id)
                .unwrap_or("stack observabilité");
            println!(
                "  - {:<11} {} (fourni par {provider})",
                backend.label(),
                backend.endpoint()
            );
        }
    }
    if let Some(context) = cluster {
        let client = OasysKubeClient::connect(Some(context))?;
        let mut remaining = Vec::new();
        for component in &plan {
            if !is_installed(&client, *component)? {
                remaining.push(*component);
            }
        }
        println!(
            "Déjà installés: {} / à installer: {} (~{} MiB), disponible: {} MiB",
            plan.len() - remaining.len(),
            remaining.len(),
            estimate_memory_mib(&remaining),
            client.nodes_available_memory_mib()?
        );
    }
    Ok(())
}

/// Installs the requested modules and their dependencies, each exactly once.
///
/// Dependencies already present in the cluster are left untouched; explicitly requested modules
/// are upgraded when `upgrade_requested` is set (Helm upgrade + SSA are idempotent).
pub fn install_platform(
    paths: &OasysPaths,
    requested: &[PlatformComponent],
    options: &PlatformInstallOptions,
    dry_run: bool,
) -> Result<()> {
    let mut plan = resolve_install_plan(requested)?;
    // Le cluster est lu même à blanc : la classe de stockage change le plan et les manifestes.
    let client = match OasysKubeClient::connect(options.cluster.as_deref()) {
        Ok(client) => Some(client),
        Err(error) if dry_run => {
            println!("cluster injoignable ({error:#}) : plan pour local-path");
            None
        }
        Err(error) => return Err(error),
    };
    let provided = match &client {
        Some(client) => client.storage_class_for(OASYS_CSI_PROVISIONER)?,
        None => None,
    };
    let options = &PlatformInstallOptions {
        storage_class: provided
            .clone()
            .unwrap_or_else(|| options.storage_class.clone()),
        ..options.clone()
    };
    if let Some(class) = &provided {
        plan.retain(|component| *component != PlatformComponent::Storage);
        println!("Stockage fourni par le cluster (StorageClass {class}) : module storage inutile");
    }
    println!("Plan plateforme Oasys (* demandé, + dépendance):");
    print_plan(&plan, requested);
    let client = if dry_run { None } else { client };

    let mut to_install = Vec::new();
    match &client {
        Some(client) => {
            let mut fresh = Vec::new();
            for component in &plan {
                if !is_installed(client, *component)? {
                    fresh.push(*component);
                }
            }
            // Un nouveau consommateur fait réappliquer le backend partagé qui déclare son rôle
            // Postgres ou son utilisateur Valkey.
            let refreshed: Vec<PlatformComponent> = fresh
                .iter()
                .flat_map(|c| {
                    let postgres = postgres_consumer(*c).map(|_| PlatformComponent::Postgres);
                    let valkey = valkey_consumer(*c).map(|_| PlatformComponent::Valkey);
                    postgres.into_iter().chain(valkey)
                })
                .collect();
            for component in &plan {
                let installed = !fresh.contains(component);
                let explicit = requested.contains(component) && options.upgrade_requested;
                if explicit || !installed || refreshed.contains(component) {
                    to_install.push(*component);
                } else {
                    println!(
                        "  = {} déjà installé, conservé",
                        platform_spec(*component).id
                    );
                }
            }
            if !options.ignore_budget {
                check_memory_budget(client, &fresh)?;
            }
        }
        None => to_install = plan.clone(),
    }

    for component in &to_install {
        install_component(paths, client.as_ref(), *component, options, dry_run)?;
    }

    let stack = stack_backends(&plan);
    if !stack.is_empty()
        && let Some(client) = &client
        && !client.namespace_exists(OBSERVABILITY_NAMESPACE)?
    {
        let labels = stack
            .iter()
            .map(|b| b.label())
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "Attention: {labels} sont fournis par la stack observabilité, absente du cluster (lance `oasys cluster bootstrap-internal`)."
        );
    }
    Ok(())
}

fn install_component(
    paths: &OasysPaths,
    client: Option<&OasysKubeClient>,
    component: PlatformComponent,
    options: &PlatformInstallOptions,
    dry_run: bool,
) -> Result<()> {
    let spec = platform_spec(component);
    println!("\n== {} ({}) ==", spec.display_name, spec.default_version);
    let render = render_platform_component(paths, component, options, None)?;
    let cluster = options.cluster.as_deref();

    let apply = |path: &Path| -> Result<()> {
        match client {
            Some(client) => apply_file_with_retry(client, path),
            None => {
                println!(
                    "  {}",
                    shell_line(
                        "kubectl",
                        &kubectl_apply_args(&path.display().to_string(), cluster)
                    )
                    .trim_end()
                );
                Ok(())
            }
        }
    };

    for file in &render.before_chart {
        apply(file)?;
    }
    if let Some(helm) = &spec.helm {
        for (_, args) in helm_commands(helm, render.values.as_deref(), cluster) {
            run_helm(&args, dry_run)?;
        }
    }
    for url in spec.manifest_urls {
        match client {
            Some(client) => {
                for label in client.apply_yaml_url(url)? {
                    println!("    applied {label}");
                }
            }
            None => println!(
                "  {}",
                shell_line("kubectl", &kubectl_apply_args(url, cluster)).trim_end()
            ),
        }
    }
    for file in &render.after_chart {
        apply(file)?;
    }

    // Issuers servis en TLS par le module : même URL depuis le Mac (gateway) et les pods.
    let issuer_service = match component {
        PlatformComponent::Dex => Some((DEX_HOST, DEX_SERVICE)),
        PlatformComponent::PocketId => Some((
            crate::pocket_id::POCKET_ID_HOST,
            crate::pocket_id::POCKET_ID_SERVICE,
        )),
        _ => None,
    };
    if let Some((host, service)) = issuer_service {
        let public = format!("{host}.{}", options.tld);
        let internal = format!("{service}.{AUTH_NAMESPACE}.svc.cluster.local");
        match client {
            Some(client) => {
                if ensure_coredns_rewrite(client, &public, &internal)? {
                    println!("    CoreDNS: {public} -> {internal}");
                }
            }
            None => println!("  coredns rewrite name exact {public} {internal} answer auto"),
        }
    }
    if component == PlatformComponent::Dex
        && !dry_run
        && crate::login::configure_apiserver(paths, &options.tld)?
    {
        println!(
            "    apiserver : jetons de la CLI acceptés (issuer {}, rechargé sous une minute)",
            oidc_issuer(&options.tld)
        );
    }
    if component == PlatformComponent::PocketId {
        match client {
            Some(client) if !dry_run => {
                let secrets = ensure_platform_secrets(paths)?;
                let service = format!(
                    "https:{}:{}",
                    crate::pocket_id::POCKET_ID_SERVICE,
                    crate::pocket_id::POCKET_ID_HTTPS_PORT
                );
                crate::pocket_id::ensure_dex_client(
                    |request| client.service_proxy(AUTH_NAMESPACE, &service, request),
                    &secrets,
                    &oidc_issuer(&options.tld),
                )?;
                println!(
                    "    Pocket ID : ouvre {} pour créer ton compte puis enregistrer ta passkey",
                    crate::pocket_id::issuer(&options.tld)
                );
            }
            _ => println!(
                "  # Pocket ID : client OIDC « {} » à inscrire (API /api/admin/clients)",
                crate::pocket_id::DEX_CLIENT_ID
            ),
        }
    }

    if !dry_run {
        let db = InternalDb::open(paths)?;
        db.record_audit("platform_install", spec.id)?;
    }
    Ok(())
}

/// Prints the catalogue state, Helm releases, live pods (via kube-rs) and the memory budget.
/// Modules déjà installés dans le cluster (release Helm déployée et sonde présente).
pub fn installed_components(cluster: Option<&str>) -> Result<Vec<PlatformComponent>> {
    let client = OasysKubeClient::connect(cluster)?;
    let mut installed = Vec::new();
    for &component in ALL_PLATFORM_COMPONENTS {
        if is_installed(&client, component)? {
            installed.push(component);
        }
    }
    Ok(installed)
}

pub fn platform_status(cluster: Option<&str>) -> Result<()> {
    let client = OasysKubeClient::connect(cluster)?;
    println!("Modules plateforme Oasys:");
    let mut namespaces = BTreeSet::new();
    let mut installed_mib = 0u64;
    for &component in ALL_PLATFORM_COMPONENTS {
        let spec = platform_spec(component);
        let installed = is_installed(&client, component)?;
        if installed {
            installed_mib += u64::from(spec.memory_mib);
            namespaces.insert(spec.instance_namespace);
            if let Some(helm) = spec.helm {
                namespaces.insert(helm.namespace);
            }
        }
        let ports = spec
            .ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.protocol))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "  [{}] {:<18} {:<14} {:<14} ns={:<20} {ports}",
            if installed { "x" } else { " " },
            spec.id,
            spec.default_version,
            spec.profile.id(),
            spec.instance_namespace
        );
    }
    println!(
        "Empreinte estimée des modules installés: ~{installed_mib} MiB, mémoire disponible: {} MiB",
        client.nodes_available_memory_mib()?
    );

    for namespace in namespaces {
        if !client.namespace_exists(namespace)? {
            continue;
        }
        println!("=== {namespace} ===");
        for pod in client.list_pods(namespace)? {
            println!(
                "  pod {:<52} {}/{} {:<10} restarts={}",
                pod.name, pod.ready_containers, pod.total_containers, pod.phase, pod.restarts
            );
        }
        for svc in client.list_services(namespace)? {
            println!(
                "  svc {:<52} {:<10} {:<15} {}",
                svc.name,
                svc.service_type,
                svc.cluster_ip,
                svc.ports.join(",")
            );
        }
    }

    println!("=== ressources partagées ({PLATFORM_NAMESPACE}) ===");
    for (api_version, kind) in [
        ("postgresql.cnpg.io/v1", "Cluster"),
        ("postgresql.cnpg.io/v1", "Database"),
        ("kafka.strimzi.io/v1", "Kafka"),
        ("core.openfeature.dev/v1beta1", "Flagd"),
    ] {
        if let Ok(names) = client.list_dynamic_names(api_version, kind, PLATFORM_NAMESPACE)
            && !names.is_empty()
        {
            println!("  {kind}: {}", names.join(", "));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chart_namespace_is_created_for_manifests_applied_before_the_chart() {
        let doc = |phase| ManifestDoc {
            file: "05-provisioning.yaml",
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: obs\n"
                .into(),
            sensitive: false,
            phase,
        };
        assert_eq!(
            manifest_namespaces(&[doc(ApplyPhase::BeforeChart)], Some("obs")),
            BTreeSet::from(["obs".to_string()])
        );
        assert!(manifest_namespaces(&[doc(ApplyPhase::AfterChart)], Some("obs")).is_empty());
    }
    use crate::platform_shared::{POSTGRES_CONSUMERS, VALKEY_CONSUMERS};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_paths(prefix: &str) -> OasysPaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-{prefix}-{nanos}")),
        }
    }

    #[test]
    fn full_catalogue_resolves_without_cycles_and_dependencies_come_first() {
        let plan = resolve_install_plan(ALL_PLATFORM_COMPONENTS).unwrap();
        assert_eq!(plan.len(), ALL_PLATFORM_COMPONENTS.len());
        for (idx, component) in plan.iter().enumerate() {
            for dep in component_dependencies(*component) {
                let dep_idx = plan.iter().position(|c| *c == dep).unwrap();
                assert!(dep_idx < idx, "{:?} doit précéder {:?}", dep, component);
            }
        }
    }

    #[test]
    fn shared_backends_are_planned_once_for_several_consumers() {
        let plan = resolve_install_plan(&[
            PlatformComponent::ArgoCd,
            PlatformComponent::OAuth2Proxy,
            PlatformComponent::OpenFga,
            PlatformComponent::Spire,
        ])
        .unwrap();
        let count = |c: PlatformComponent| plan.iter().filter(|p| **p == c).count();
        assert_eq!(count(PlatformComponent::Valkey), 1);
        assert_eq!(count(PlatformComponent::Postgres), 1);
        assert_eq!(count(PlatformComponent::Dex), 1);
        assert_eq!(count(PlatformComponent::Storage), 1);
        let pos = |c: PlatformComponent| plan.iter().position(|p| *p == c).unwrap();
        assert!(pos(PlatformComponent::Postgres) < pos(PlatformComponent::Dex));
        assert!(pos(PlatformComponent::Dex) < pos(PlatformComponent::OAuth2Proxy));
        assert!(pos(PlatformComponent::Valkey) < pos(PlatformComponent::ArgoCd));
    }

    #[test]
    fn every_backend_consumer_declares_the_backend() {
        for consumer in POSTGRES_CONSUMERS {
            assert!(
                platform_spec(consumer.component)
                    .backends
                    .contains(&SharedBackend::Postgres)
            );
        }
        for consumer in VALKEY_CONSUMERS {
            assert!(
                platform_spec(consumer.component)
                    .backends
                    .contains(&SharedBackend::Valkey)
            );
        }
    }

    #[test]
    fn helm_commands_use_rendered_values_and_skip_repo_for_oci() {
        let spec = platform_spec(PlatformComponent::Storage);
        let helm = spec.helm.unwrap();
        let commands = helm_commands(
            &helm,
            Some(Path::new("/tmp/values.yaml")),
            Some("oasys-dev"),
        );
        assert_eq!(commands.len(), 1, "an OCI chart must not add/update a repo");
        let (_, args) = &commands[0];
        assert!(
            args.contains(
                &"oci://ghcr.io/rancher/local-path-provisioner/charts/local-path-provisioner"
                    .to_string()
            )
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--values" && w[1] == "/tmp/values.yaml")
        );
        assert!(args.contains(&"--kube-context".to_string()));

        let classic = platform_spec(PlatformComponent::Dex).helm.unwrap();
        let commands = helm_commands(&classic, None, None);
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0].1[0], "repo");
    }

    #[test]
    fn renders_component_with_values_namespaces_ingress_and_script() {
        let paths = temp_paths("platform-render-openfga");
        let options = PlatformInstallOptions {
            cluster: Some("oasys-dev".into()),
            ..Default::default()
        };
        let render =
            render_platform_component(&paths, PlatformComponent::OpenFga, &options, None).unwrap();
        let values = fs::read_to_string(render.values.as_ref().unwrap()).unwrap();
        assert!(values.contains("engine: postgres"));
        assert!(values.contains("oasys-postgres.oasys-platform.svc.cluster.local"));
        let before = render
            .before_chart
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect::<String>();
        assert!(before.contains("kind: Database"));
        let script = fs::read_to_string(&render.script).unwrap();
        assert!(script.contains("--values"));
        assert!(script.contains("--kube-context oasys-dev"));
        assert!(script.contains("--server-side"));
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn ui_modules_get_an_ingress_on_the_tld() {
        let paths = temp_paths("platform-render-headlamp");
        let options = PlatformInstallOptions {
            tld: "dev".into(),
            ..Default::default()
        };
        let render =
            render_platform_component(&paths, PlatformComponent::Headlamp, &options, None).unwrap();
        let ingress = render
            .after_chart
            .iter()
            .find(|p| p.ends_with("90-ui-ingress.yaml"))
            .unwrap();
        let raw = fs::read_to_string(ingress).unwrap();
        assert!(raw.contains("host: headlamp.dev"));
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn memory_estimate_sums_the_plan() {
        let plan = resolve_install_plan(&[PlatformComponent::Valkey]).unwrap();
        assert_eq!(
            plan,
            vec![PlatformComponent::Storage, PlatformComponent::Valkey]
        );
        assert_eq!(
            estimate_memory_mib(&plan),
            u64::from(platform_spec(PlatformComponent::Storage).memory_mib)
                + u64::from(platform_spec(PlatformComponent::Valkey).memory_mib)
        );
    }
}
