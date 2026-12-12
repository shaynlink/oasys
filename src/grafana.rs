use crate::cache::{CachedBuildRequest, CachedBuildState, run_cached_build_pipeline};
use crate::config::{ConfigError, normalize_tld, validate_dns_name};
use crate::dns::DnsStore;
use crate::internal_db::{InternalDb, SPACE_ENVIRONMENTS, SPACE_PLATFORM_META};
use crate::pki::{init_root_ca, issue_domain_cert};
use crate::render::{render_ca_configmap, render_tls_secret};
use crate::services::random_secret;
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const GRAFANA_NAMESPACE: &str = "oasys-observability";
/// Mémoire du conteneur Grafana (requests = limits) ; sous oasys cri elle dimensionne la pod-VM.
pub const GRAFANA_MEMORY: &str = "512Mi";
const GRAFANA_UPSTREAM_REPO: &str = "https://github.com/grafana/grafana.git";
const EMBEDDED_CONTAINERFILE: &str = include_str!("../images/grafana/Containerfile");

#[derive(Debug, Clone)]
pub struct GrafanaBuildSpec {
    pub version: String,
    pub image_tag: String,
    pub cpus: u32,
    pub memory: String,
    pub source_dir: Option<PathBuf>,
    pub upstream_dockerfile: bool,
    pub load_cluster: Option<String>,
    pub force: bool,
    pub refresh: bool,
    pub no_cache_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct GrafanaDeploySpec {
    pub host: String,
    pub tld: String,
    pub image: String,
    pub tls: bool,
    pub with_postgres_datasource: bool,
    pub local_port: Option<u16>,
    pub require_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaAdminSecret {
    pub username: String,
    pub password: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaBuildRecord {
    pub version: String,
    pub image_tag: String,
    pub source_dir: String,
    pub upstream_dockerfile: bool,
    #[serde(default)]
    pub git_head_sha: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub loaded_clusters: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
struct GrafanaEnvRecord {
    namespace: String,
    fqdn: String,
    image: String,
    tls: bool,
}

impl GrafanaDeploySpec {
    pub fn fqdn(&self) -> Result<String> {
        let clean_tld = normalize_tld(&self.tld);
        if clean_tld == "local" {
            return Err(ConfigError::ForbiddenLocalTld.into());
        }
        let fqdn = format!(
            "{}.{clean_tld}",
            self.host.trim().trim_end_matches('.').to_ascii_lowercase()
        );
        validate_dns_name(&fqdn)?;
        if let Some(p) = self.local_port
            && p < 1024
        {
            return Err(ConfigError::PrivilegedHostPort(p, "grafana".into()).into());
        }
        Ok(fqdn)
    }
}

/// Computes the exact ordered commands to fetch official Grafana sources and build via `apple/container`.
pub fn build_commands(
    paths: &OasysPaths,
    spec: &GrafanaBuildSpec,
) -> (PathBuf, PathBuf, Vec<(String, Vec<String>)>) {
    let source_dir = spec
        .source_dir
        .clone()
        .unwrap_or_else(|| paths.cache_dir().join("sources").join("grafana"));
    let containerfile_path = if spec.upstream_dockerfile {
        source_dir.join("Dockerfile")
    } else {
        paths
            .cache_dir()
            .join("sources")
            .join("Containerfile.grafana")
    };

    let mut cmds = Vec::new();
    if source_dir.join(".git").exists() {
        cmds.push((
            "git".into(),
            vec![
                "-C".into(),
                source_dir.display().to_string(),
                "fetch".into(),
                "--depth".into(),
                "1".into(),
                "origin".into(),
                "tag".into(),
                spec.version.clone(),
            ],
        ));
        cmds.push((
            "git".into(),
            vec![
                "-C".into(),
                source_dir.display().to_string(),
                "checkout".into(),
                "-f".into(),
                "FETCH_HEAD".into(),
            ],
        ));
    } else {
        cmds.push((
            "git".into(),
            vec![
                "clone".into(),
                "--depth".into(),
                "1".into(),
                "--branch".into(),
                spec.version.clone(),
                GRAFANA_UPSTREAM_REPO.into(),
                source_dir.display().to_string(),
            ],
        ));
    }

    let mut build_args = vec![
        "build".into(),
        "--platform".into(),
        "linux/arm64".into(),
        "-c".into(),
        spec.cpus.to_string(),
        "-m".into(),
        spec.memory.clone(),
        "-t".into(),
        spec.image_tag.clone(),
        "-f".into(),
        containerfile_path.display().to_string(),
    ];
    if spec.upstream_dockerfile {
        build_args.extend([
            "--build-arg".into(),
            "JS_PLATFORM=linux/arm64".into(),
            "--target".into(),
            "final-alpine".into(),
        ]);
    } else {
        build_args.extend(["--target".into(), "final".into()]);
    }
    build_args.push(source_dir.display().to_string());
    cmds.push(("container".into(), build_args));

    if let Some(cluster) = &spec.load_cluster {
        cmds.push((
            "container".into(),
            vec![
                "k8s".into(),
                "load-image".into(),
                "--name".into(),
                cluster.clone(),
                spec.image_tag.clone(),
            ],
        ));
    }

    (source_dir, containerfile_path, cmds)
}

/// Builds a custom Grafana OSS image from official `grafana/grafana` sources via `apple/container build`.
pub fn build_grafana(paths: &OasysPaths, spec: &GrafanaBuildSpec, dry_run: bool) -> Result<()> {
    paths.ensure_layout()?;
    let (source_dir, containerfile_path, cmds) = build_commands(paths, spec);

    if dry_run {
        if !spec.upstream_dockerfile {
            write_file_ensuring_parent(&containerfile_path, EMBEDDED_CONTAINERFILE)?;
        }
        println!(
            "Plan de build Grafana OSS {} ({} -> {}):",
            spec.version,
            source_dir.display(),
            spec.image_tag
        );
        for (idx, (bin, args)) in cmds.iter().enumerate() {
            println!("  {}. {} {}", idx + 1, bin, args.join(" "));
        }
        return Ok(());
    }

    let db = InternalDb::open(paths)?;
    let existing = db
        .get_json::<GrafanaBuildRecord>(SPACE_PLATFORM_META, "grafana_build")?
        .map(|r| CachedBuildState {
            fingerprint: r.fingerprint,
            git_head_sha: r.git_head_sha,
            loaded_clusters: r.loaded_clusters,
        });

    let outcome = run_cached_build_pipeline(
        paths,
        CachedBuildRequest {
            component_id: "grafana",
            display_name: "Grafana OSS",
            version: &spec.version,
            image_tag: &spec.image_tag,
            source_dir: &source_dir,
            custom_containerfile: (!spec.upstream_dockerfile)
                .then_some((&containerfile_path, EMBEDDED_CONTAINERFILE)),
            upstream_dockerfile: spec.upstream_dockerfile,
            needs_git_history: false,
            force: spec.force,
            refresh: spec.refresh,
            no_cache_proxy: spec.no_cache_proxy,
            load_cluster: spec.load_cluster.as_deref(),
            commands: cmds,
        },
        existing,
    )?;

    db.put_json(
        SPACE_PLATFORM_META,
        "grafana_build",
        &GrafanaBuildRecord {
            version: spec.version.clone(),
            image_tag: spec.image_tag.clone(),
            source_dir: source_dir.display().to_string(),
            upstream_dockerfile: spec.upstream_dockerfile,
            git_head_sha: outcome.git_head_sha,
            fingerprint: Some(outcome.fingerprint),
            loaded_clusters: outcome.loaded_clusters,
        },
    )?;
    db.record_audit("grafana_build", &spec.image_tag)?;
    Ok(())
}

/// Ensures Grafana admin credentials exist in internal LiliaDB (`oasys.lilia`).
pub fn ensure_grafana_admin(paths: &OasysPaths) -> Result<GrafanaAdminSecret> {
    let db = InternalDb::open(paths)?;
    if let Some(existing) =
        db.get_json::<GrafanaAdminSecret>(SPACE_PLATFORM_META, "grafana_admin")?
    {
        return Ok(existing);
    }

    let secret = GrafanaAdminSecret {
        username: "admin".to_string(),
        password: random_secret(24),
        secret_key: random_secret(48),
    };
    db.put_json(SPACE_PLATFORM_META, "grafana_admin", &secret)?;
    db.record_audit("grafana_admin_init", GRAFANA_NAMESPACE)?;
    Ok(secret)
}

/// Renders Oasys-authored, hardened Kubernetes manifests for the self-built Grafana image.
pub fn render_grafana_manifests(
    paths: &OasysPaths,
    spec: &GrafanaDeploySpec,
    out_override: Option<&Path>,
) -> Result<(PathBuf, Vec<PathBuf>)> {
    let fqdn = spec.fqdn()?;
    paths.ensure_layout()?;
    let out_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir(GRAFANA_NAMESPACE));

    let admin = ensure_grafana_admin(paths)?;
    let mut files = Vec::new();

    // 0. Namespace + strict NetworkPolicy + CiliumNetworkPolicy
    let net_path = out_dir.join("00-namespace-network.yaml");
    write_file_ensuring_parent(&net_path, &render_observability_network(spec))?;
    files.push(net_path);

    // 1. CA bundle + TLS certificate issued by Oasys Root CA
    if spec.tls {
        if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
            init_root_ca(paths, false)?;
        }
        let issued = issue_domain_cert(paths, &fqdn, &[])?;
        let ca_pem = fs::read_to_string(paths.root_ca_cert())?;
        let cert_pem = fs::read_to_string(&issued.fullchain_pem)?;
        let key_pem = fs::read_to_string(&issued.key_pem)?;

        let tls_path = out_dir.join("01-tls-ca.yaml");
        let combined = format!(
            "{}\n---\n{}",
            render_ca_configmap(GRAFANA_NAMESPACE, &ca_pem).trim_end(),
            render_tls_secret(GRAFANA_NAMESPACE, "oasys-grafana-tls", &cert_pem, &key_pem)
                .trim_end()
        );
        write_secret_file(&tls_path, &(combined + "\n"))?;
        files.push(tls_path);
    }

    // 2. Hardened Grafana config + admin secret + Oasys datasources
    let cfg_path = out_dir.join("02-config.yaml");
    let config = render_grafana_config_yaml(spec, &fqdn, &admin);
    write_secret_file(&cfg_path, &config)?;
    // grafana.ini est monté en subPath, jamais rafraîchi : l'empreinte relance le pod.
    let config_checksum = hex::encode(Sha256::digest(config.as_bytes()));
    files.push(cfg_path);

    // 3. Deployment (non-root UID 472, local image) + Service + Ingress
    let dep_path = out_dir.join("03-grafana.yaml");
    write_file_ensuring_parent(
        &dep_path,
        &render_grafana_workload_yaml(spec, &fqdn, &config_checksum),
    )?;
    files.push(dep_path);

    // 4. CoreDNS rewrite rule
    let coredns_path = out_dir.join("coredns-rewrite.conf");
    write_file_ensuring_parent(
        &coredns_path,
        &format!("rewrite name exact {fqdn} oasys-grafana.{GRAFANA_NAMESPACE}.svc.cluster.local\n"),
    )?;
    files.push(coredns_path);

    let db = InternalDb::open(paths)?;
    db.put_json(
        SPACE_ENVIRONMENTS,
        GRAFANA_NAMESPACE,
        &GrafanaEnvRecord {
            namespace: GRAFANA_NAMESPACE.into(),
            fqdn,
            image: spec.image.clone(),
            tls: spec.tls,
        },
    )?;
    db.record_audit("grafana_render", GRAFANA_NAMESPACE)?;

    Ok((out_dir, files))
}

/// Applies the Oasys Grafana bundle to Kubernetes and registers `grafana.<tld>` in LiliaDB DNS.
pub fn apply_grafana(paths: &OasysPaths, spec: &GrafanaDeploySpec, dry_run: bool) -> Result<()> {
    let fqdn = spec.fqdn()?;
    let (out_dir, files) = render_grafana_manifests(paths, spec, None)?;
    let k8s_files: Vec<&PathBuf> = files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();

    if dry_run {
        println!("Bundle Grafana Oasys généré dans {}", out_dir.display());
        for f in &k8s_files {
            println!("  kubectl apply -f {}", f.display());
        }
        println!("  dns register {fqdn} -> 127.0.0.1");
        return Ok(());
    }

    DnsStore::upsert_to_db(paths, &fqdn, "127.0.0.1")?;
    for f in k8s_files {
        crate::network::kubectl_apply_file(f)?;
    }
    Ok(())
}

fn render_observability_network(spec: &GrafanaDeploySpec) -> String {
    let pg_k8s_egress = if spec.with_postgres_datasource {
        "\n    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: oasys-platform\n      ports:\n        - protocol: TCP\n          port: 5432"
    } else {
        ""
    };
    let pg_cilium_egress = if spec.with_postgres_datasource {
        "\n    - toEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: oasys-platform\n      toPorts:\n        - ports:\n            - port: \"5432\"\n              protocol: TCP"
    } else {
        ""
    };

    let local_bridge_comment = spec
        .local_port
        .map(|p| {
            format!(
                "\n# Pont local macOS: kubectl -n {GRAFANA_NAMESPACE} port-forward --address 127.0.0.1 svc/oasys-grafana {p}:3000"
            )
        })
        .unwrap_or_default();

    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: {GRAFANA_NAMESPACE}
  labels:
    kubernetes.io/metadata.name: {GRAFANA_NAMESPACE}
    oasys.dev/managed: "true"
    oasys.dev/network-mode: strict
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: oasys-observability-isolation
  namespace: {GRAFANA_NAMESPACE}
spec:
  podSelector: {{}}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: {GRAFANA_NAMESPACE}
    - ports:
        - protocol: TCP
          port: 3000
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: {GRAFANA_NAMESPACE}
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
        - protocol: TCP
          port: 4244
        - protocol: TCP
          port: 4245
        - protocol: TCP
          port: 9965{pg_k8s_egress}
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: oasys-observability-cilium
  namespace: {GRAFANA_NAMESPACE}
spec:
  endpointSelector: {{}}
  ingress:
    - fromEndpoints:
        - matchLabels:
            io.kubernetes.pod.namespace: {GRAFANA_NAMESPACE}
    - fromEntities:
        - host
        - remote-node
      toPorts:
        - ports:
            - port: "3000"
              protocol: TCP
  egress:
    - toEndpoints:
        - matchLabels:
            io.kubernetes.pod.namespace: {GRAFANA_NAMESPACE}
    - toEndpoints:
        - matchLabels:
            io.kubernetes.pod.namespace: kube-system
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: ANY
    - toEndpoints:
        - matchLabels:
            io.kubernetes.pod.namespace: kube-system
      toPorts:
        - ports:
            - port: "4244"
              protocol: TCP
            - port: "4245"
              protocol: TCP
            - port: "9965"
              protocol: TCP{pg_cilium_egress}{local_bridge_comment}"#
    )
}

const OASYS_K8S_DASHBOARD_JSON: &str = r#"    {
      "id": null,
      "uid": "oasys-k8s-overview",
      "title": "Oasys — Kubernetes Objects & Full Observability Stack",
      "tags": ["oasys", "kubernetes", "lgtm", "cilium"],
      "timezone": "browser",
      "schemaVersion": 39,
      "refresh": "15s",
      "panels": [
        {
          "id": 1,
          "type": "stat",
          "title": "Nodes Ready",
          "datasource": { "type": "prometheus", "uid": "oasys-prometheus" },
          "gridPos": { "h": 4, "w": 6, "x": 0, "y": 0 },
          "targets": [{ "expr": "sum(kube_node_status_condition{condition=\"Ready\",status=\"true\"})", "refId": "A" }]
        },
        {
          "id": 2,
          "type": "stat",
          "title": "Pods Running",
          "datasource": { "type": "prometheus", "uid": "oasys-prometheus" },
          "gridPos": { "h": 4, "w": 6, "x": 6, "y": 0 },
          "targets": [{ "expr": "sum(kube_pod_status_phase{phase=\"Running\"})", "refId": "A" }]
        },
        {
          "id": 3,
          "type": "stat",
          "title": "Deployments Available",
          "datasource": { "type": "prometheus", "uid": "oasys-prometheus" },
          "gridPos": { "h": 4, "w": 6, "x": 12, "y": 0 },
          "targets": [{ "expr": "sum(kube_deployment_status_replicas_available)", "refId": "A" }]
        },
        {
          "id": 4,
          "type": "stat",
          "title": "Namespaces Active",
          "datasource": { "type": "prometheus", "uid": "oasys-prometheus" },
          "gridPos": { "h": 4, "w": 6, "x": 18, "y": 0 },
          "targets": [{ "expr": "count(kube_namespace_status_phase{phase=\"Active\"})", "refId": "A" }]
        },
        {
          "id": 5,
          "type": "timeseries",
          "title": "Container CPU by Namespace",
          "datasource": { "type": "prometheus", "uid": "oasys-mimir" },
          "gridPos": { "h": 8, "w": 12, "x": 0, "y": 4 },
          "targets": [{ "expr": "sum by (namespace) (rate(container_cpu_usage_seconds_total{container!=\"\"}[2m]))", "refId": "A" }]
        },
        {
          "id": 6,
          "type": "timeseries",
          "title": "Container Memory Working Set by Namespace",
          "datasource": { "type": "prometheus", "uid": "oasys-mimir" },
          "gridPos": { "h": 8, "w": 12, "x": 12, "y": 4 },
          "targets": [{ "expr": "sum by (namespace) (container_memory_working_set_bytes{container!=\"\"})", "refId": "A" }]
        },
        {
          "id": 7,
          "type": "logs",
          "title": "Kubernetes Cluster Events & Pod Logs (Loki)",
          "datasource": { "type": "loki", "uid": "oasys-loki" },
          "gridPos": { "h": 8, "w": 24, "x": 0, "y": 12 },
          "targets": [{ "expr": "{job=~\".+\"}", "refId": "A" }]
        }
      ]
    }"#;

fn render_grafana_config_yaml(
    spec: &GrafanaDeploySpec,
    fqdn: &str,
    admin: &GrafanaAdminSecret,
) -> String {
    let scheme = if spec.tls { "https" } else { "http" };
    let cookie_secure = if spec.tls { "true" } else { "false" };
    let auth_secret_block = if spec.require_auth {
        format!(
            "  GF_SECURITY_ADMIN_USER: \"{}\"\n  GF_SECURITY_ADMIN_PASSWORD: \"{}\"\n  GF_SECURITY_SECRET_KEY: \"{}\"",
            admin.username, admin.password, admin.secret_key
        )
    } else {
        format!(
            "  GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION: \"true\"\n  GF_SECURITY_SECRET_KEY: \"{}\"",
            admin.secret_key
        )
    };
    let auth_ini_block = if spec.require_auth {
        "[auth]\ndisable_login_form = false\ndisable_login = false\n\n[auth.anonymous]\nenabled = false"
            .to_string()
    } else {
        sso_auth_ini()
    };

    format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: oasys-grafana-admin
  namespace: {GRAFANA_NAMESPACE}
type: Opaque
stringData:
{auth_secret_block}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-grafana-config
  namespace: {GRAFANA_NAMESPACE}
data:
  grafana.ini: |
    [server]
    domain = {fqdn}
    root_url = {scheme}://{fqdn}
    enforce_domain = false
    enable_gzip = true

    [security]
    cookie_secure = {cookie_secure}
    cookie_samesite = lax
    disable_gravatar = true
    allow_embedding = false

    [users]
    allow_sign_up = false
    allow_org_create = false

    {auth_ini}

    [dashboards]
    default_home_dashboard_path = /etc/grafana/provisioning/dashboards/oasys-k8s-overview.json

    [plugins]
    preinstall_disabled = true
    public_key_retrieval_disabled = true

    [live]
    allowed_origins = *

    [analytics]
    reporting_enabled = false
    check_for_updates = false
    check_for_plugin_updates = false
  datasources.yaml: |
    apiVersion: 1
    datasources:
      - name: Oasys-Prometheus
        uid: oasys-prometheus
        type: prometheus
        access: proxy
        url: http://oasys-prometheus.oasys-observability.svc.cluster.local:9090
        isDefault: true
        editable: false
      - name: Oasys-Mimir
        uid: oasys-mimir
        type: prometheus
        access: proxy
        url: http://oasys-mimir.oasys-observability.svc.cluster.local:8080/prometheus
        isDefault: false
        editable: false
      - name: Oasys-Loki
        uid: oasys-loki
        type: loki
        access: proxy
        url: http://oasys-loki.oasys-observability.svc.cluster.local:3100
        isDefault: false
        editable: false
      - name: Oasys-Tempo
        uid: oasys-tempo
        type: tempo
        access: proxy
        url: http://oasys-tempo.oasys-observability.svc.cluster.local:3200
        isDefault: false
        editable: false
        jsonData:
          tracesToLogsV2:
            datasourceUid: oasys-loki
          tracesToMetrics:
            datasourceUid: oasys-prometheus
          nodeGraph:
            enabled: true
      - name: Oasys-Pyroscope
        uid: oasys-pyroscope
        type: grafana-pyroscope-datasource
        access: proxy
        url: http://oasys-pyroscope.oasys-observability.svc.cluster.local:4040
        isDefault: false
        editable: false
      - name: Oasys-Cilium-Hubble
        uid: oasys-hubble
        type: prometheus
        access: proxy
        url: http://hubble-metrics.kube-system.svc.cluster.local:9965/metrics
        isDefault: false
        editable: false
  dashboards.yaml: |
    apiVersion: 1
    providers:
      - name: oasys-default
        orgId: 1
        folder: Oasys
        type: file
        disableDeletion: false
        options:
          path: /etc/grafana/provisioning/dashboards
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-grafana-dashboards
  namespace: {GRAFANA_NAMESPACE}
data:
  oasys-k8s-overview.json: |
{dashboard}
"#,
        auth_secret_block = auth_secret_block,
        auth_ini = auth_ini_block.replace('\n', "\n    "),
        dashboard = OASYS_K8S_DASHBOARD_JSON
    )
}

/// Connexion par le SSO Oasys : le gateway soumet chaque requête à oauth2-proxy (Dex : passkey,
/// certificat d'appareil) et transmet l'identité ; Grafana ne croit ces en-têtes que venant du
/// gateway (port-forward : passerelle du réseau des pods, ou boucle locale sous kind).
fn sso_auth_ini() -> String {
    let mut trusted = vec!["127.0.0.1".to_string(), "::1".to_string()];
    if let Ok(gateway) = crate::cri_cluster::pod_network_gateway() {
        trusted.push(gateway.to_string());
    }
    format!(
        "[auth]\ndisable_login_form = true\ndisable_signout_menu = true\n\n[auth.anonymous]\nenabled = false\n\n\
         [auth.proxy]\nenabled = true\nheader_name = X-Forwarded-Email\nheader_property = email\n\
         auto_sign_up = true\nwhitelist = {}\nheaders = Name:X-Forwarded-Preferred-Username Groups:X-Forwarded-Groups\n\n\
         [users]\nallow_sign_up = false\nauto_assign_org = true\nauto_assign_org_role = Admin",
        trusted.join(", ")
    )
}

fn render_grafana_workload_yaml(
    spec: &GrafanaDeploySpec,
    fqdn: &str,
    config_checksum: &str,
) -> String {
    let (ca_env, ca_mount, ca_vol, ingress_tls) = if spec.tls {
        (
            "            - name: SSL_CERT_FILE\n              value: /etc/oasys/ca/oasys-root-ca.crt\n",
            "            - name: oasys-ca\n              mountPath: /etc/oasys/ca\n              readOnly: true\n",
            "        - name: oasys-ca\n          configMap:\n            name: oasys-ca-bundle\n",
            format!(
                "  tls:\n    - hosts:\n        - {fqdn}\n      secretName: oasys-grafana-tls\n"
            ),
        )
    } else {
        ("", "", "", String::new())
    };
    let ingress_annotations = if spec.require_auth {
        String::new()
    } else {
        format!(
            "  annotations:\n    {}: \"sso\"\n",
            crate::gateway::AUTH_ANNOTATION
        )
    };

    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-grafana
  namespace: {GRAFANA_NAMESPACE}
  labels:
    app: oasys-grafana
    oasys.dev/managed: "true"
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-grafana
  template:
    metadata:
      labels:
        app: oasys-grafana
      annotations:
        checksum/config: "{config_checksum}"
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 472
        runAsGroup: 0
        fsGroup: 0
      containers:
        - name: grafana
          image: {image}
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: 3000
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          envFrom:
            - secretRef:
                name: oasys-grafana-admin
          env:
            - name: GF_PATHS_CONFIG
              value: /etc/grafana/grafana.ini
{ca_env}          # Sous oasys cri, la limite dimensionne la pod-VM (128 Mio par défaut : trop peu).
          resources:
            requests:
              memory: {GRAFANA_MEMORY}
            limits:
              memory: {GRAFANA_MEMORY}
          # Le premier démarrage migre la base SQLite (plusieurs minutes sur une machine chargée) :
          # la liveness n'agit qu'après la startupProbe, sinon elle tue Grafana en pleine migration.
          startupProbe:
            httpGet:
              path: /api/health
              port: 3000
            periodSeconds: 10
            failureThreshold: 60
          readinessProbe:
            httpGet:
              path: /api/health
              port: 3000
            periodSeconds: 10
          livenessProbe:
            httpGet:
              path: /api/health
              port: 3000
            periodSeconds: 20
            timeoutSeconds: 5
          volumeMounts:
            - name: grafana-config
              mountPath: /etc/grafana/grafana.ini
              subPath: grafana.ini
              readOnly: true
            - name: grafana-config
              mountPath: /etc/grafana/provisioning/datasources/datasources.yaml
              subPath: datasources.yaml
              readOnly: true
            - name: grafana-config
              mountPath: /etc/grafana/provisioning/dashboards/dashboards.yaml
              subPath: dashboards.yaml
              readOnly: true
            - name: grafana-dashboards
              mountPath: /etc/grafana/provisioning/dashboards/oasys-k8s-overview.json
              subPath: oasys-k8s-overview.json
              readOnly: true
            - name: grafana-data
              mountPath: /var/lib/grafana
            - name: grafana-logs
              mountPath: /var/log/grafana
{ca_mount}      volumes:
        - name: grafana-config
          configMap:
            name: oasys-grafana-config
        - name: grafana-dashboards
          configMap:
            name: oasys-grafana-dashboards
        - name: grafana-data
          emptyDir: {{}}
        - name: grafana-logs
          emptyDir: {{}}
{ca_vol}---
apiVersion: v1
kind: Service
metadata:
  name: oasys-grafana
  namespace: {GRAFANA_NAMESPACE}
spec:
  selector:
    app: oasys-grafana
  ports:
    - name: http
      port: 3000
      targetPort: 3000
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: oasys-grafana
  namespace: {GRAFANA_NAMESPACE}
{ingress_annotations}spec:
{ingress_tls}  rules:
    - host: {fqdn}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: oasys-grafana
                port:
                  number: 3000
"#,
        image = spec.image
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_paths(tag: &str) -> OasysPaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-grafana-{tag}-{nanos}")),
        }
    }

    #[test]
    fn builds_source_commands_for_apple_container_arm64() {
        let paths = temp_paths("build");
        let spec = GrafanaBuildSpec {
            version: "v13.3.2".into(),
            image_tag: "oasys/grafana:v13.3.2".into(),
            cpus: 8,
            memory: "12G".into(),
            source_dir: None,
            upstream_dockerfile: false,
            load_cluster: Some("oasys-dev".into()),
            force: false,
            refresh: false,
            no_cache_proxy: false,
        };

        let (_, _, cmds) = build_commands(&paths, &spec);
        assert_eq!(cmds[0].0, "git");
        assert!(cmds[0].1.contains(&GRAFANA_UPSTREAM_REPO.to_string()));
        assert_eq!(cmds[1].0, "container");
        assert!(cmds[1].1.contains(&"linux/arm64".to_string()));
        assert!(cmds[1].1.contains(&"oasys/grafana:v13.3.2".to_string()));
        assert_eq!(cmds[2].0, "container");
        assert!(cmds[2].1.contains(&"load-image".to_string()));
    }

    #[test]
    fn renders_valid_grafana_bundle_and_rejects_local_tld() {
        let paths = temp_paths("render");

        let bad_spec = GrafanaDeploySpec {
            host: "grafana".into(),
            tld: "local".into(),
            image: "oasys/grafana:v13.3.2".into(),
            tls: true,
            with_postgres_datasource: false,
            local_port: Some(3300),
            require_auth: false,
        };
        assert!(render_grafana_manifests(&paths, &bad_spec, None).is_err());

        let spec = GrafanaDeploySpec {
            host: "grafana".into(),
            tld: "oasys".into(),
            image: "oasys/grafana:v13.3.2".into(),
            tls: true,
            with_postgres_datasource: true,
            local_port: Some(3300),
            require_auth: false,
        };
        let (out_dir, files) = render_grafana_manifests(&paths, &spec, None).unwrap();
        assert_eq!(files.len(), 5);

        for file in &files {
            if file.extension().is_some_and(|e| e == "yaml") {
                let raw = fs::read_to_string(file).unwrap();
                for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
                    let val = serde_yaml_ng::Value::deserialize(doc)
                        .unwrap_or_else(|e| panic!("Invalid YAML in {}: {e}", file.display()));
                    assert!(val.is_mapping());
                }
            }
        }

        let net_yaml = fs::read_to_string(out_dir.join("00-namespace-network.yaml")).unwrap();
        assert!(net_yaml.contains("oasys-observability"));
        assert!(net_yaml.contains("port: 5432"));
        assert!(net_yaml.contains("CiliumNetworkPolicy"));

        let dep_yaml = fs::read_to_string(out_dir.join("03-grafana.yaml")).unwrap();
        assert!(dep_yaml.contains("imagePullPolicy: IfNotPresent"));
        assert!(dep_yaml.contains("runAsUser: 472"));
        assert!(dep_yaml.contains("startupProbe:") && dep_yaml.contains("failureThreshold: 60"));
        assert!(dep_yaml.contains(&format!("limits:\n              memory: {GRAFANA_MEMORY}")));
        assert!(dep_yaml.contains("grafana.oasys"));

        let cfg_yaml = fs::read_to_string(out_dir.join("02-config.yaml")).unwrap();
        assert!(cfg_yaml.contains("disable_login_form = true"));
        assert!(cfg_yaml.contains("disable_signout_menu = true"));
        // SSO Oasys : plus d'accès anonyme, identité transmise par le gateway seul.
        assert!(cfg_yaml.contains("[auth.anonymous]\n    enabled = false"));
        assert!(cfg_yaml.contains("[auth.proxy]\n    enabled = true"));
        assert!(cfg_yaml.contains("whitelist = 127.0.0.1, ::1, 10.244.0.1"));
        assert!(cfg_yaml.contains("auto_assign_org_role = Admin"));
        assert!(dep_yaml.contains("oasys.dev/auth: \"sso\""));
        assert!(cfg_yaml.contains("oasys-k8s-overview.json"));

        let admin1 = ensure_grafana_admin(&paths).unwrap();
        let admin2 = ensure_grafana_admin(&paths).unwrap();
        assert_eq!(admin1.password, admin2.password);

        let _ = fs::remove_dir_all(&paths.root);
    }
}
