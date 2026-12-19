use crate::cache::{CachedBuildRequest, CachedBuildState, run_cached_build_pipeline};
use crate::config::{ConfigError, normalize_tld, validate_dns_name};
use crate::dns::DnsStore;
use crate::grafana::{
    GRAFANA_MEMORY, GRAFANA_NAMESPACE, GrafanaBuildSpec, GrafanaDeploySpec, apply_grafana,
    build_commands as grafana_build_commands, build_grafana, render_grafana_manifests,
};
use crate::internal_db::{InternalDb, SPACE_ENVIRONMENTS, SPACE_PLATFORM_META};
use crate::pki::{init_root_ca, issue_domain_cert};
use crate::render::{render_ca_configmap, render_tls_secret};
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Supported self-built observability & load-testing components under Oasys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum StackComponent {
    Grafana,
    #[value(alias = "ksm")]
    KubeStateMetrics,
    Mimir,
    Loki,
    Tempo,
    #[value(alias = "pyroscrope")]
    Pyroscope,
    K6,
    Alloy,
    Beyla,
    Faro,
    #[value(alias = "otel", alias = "otelcol")]
    Opentelemetry,
    Prometheus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadKind {
    Deployment,
    DaemonSet,
    Job,
}

#[derive(Debug, Clone, Copy)]
pub struct ComponentPort {
    pub name: &'static str,
    pub port: u16,
    pub protocol: &'static str,
}

#[derive(Debug, Clone)]
pub struct ComponentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub upstream_repo: &'static str,
    pub default_version: &'static str,
    pub default_image_repo: &'static str,
    pub git_submodules: bool,
    pub upstream_dockerfile_only: bool,
    pub containerfile: Option<&'static str>,
    pub uid: u32,
    pub gid: u32,
    pub workload_kind: WorkloadKind,
    pub service_name: &'static str,
    pub default_host: &'static str,
    pub ingress_port: Option<u16>,
    pub ports: &'static [ComponentPort],
    pub health_path: Option<&'static str>,
    pub health_port: Option<u16>,
    pub needs_cluster_rbac: bool,
    pub needs_non_resource_metrics: bool,
    pub args: &'static [&'static str],
}

#[derive(Debug, Clone)]
pub struct StackBuildOptions {
    pub version: Option<String>,
    pub tag: Option<String>,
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
pub struct StackDeployOptions {
    pub tld: String,
    pub image: Option<String>,
    /// Registre d'où le cluster tire les images construites (`oasys stack push`), requis par
    /// `oasys cri` ; sans registre, l'image locale chargée dans le cluster kind.
    pub registry: Option<String>,
    pub tls: bool,
    pub with_postgres: bool,
}

impl StackDeployOptions {
    fn image_for(&self, spec: &ComponentSpec) -> String {
        self.image.clone().unwrap_or_else(|| {
            let local = format!("{}:{}", spec.default_image_repo, spec.default_version);
            match &self.registry {
                Some(registry) => format!("{registry}/{local}"),
                None => local,
            }
        })
    }
}

/// Publie les images construites (`oasys stack build`) sur `registry`, d'où `oasys cri` les
/// tire. Une image absente est signalée et ignorée.
pub fn push_images(registry: &str) -> Result<()> {
    let insecure = matches!(
        registry.rsplit_once(':').map_or(registry, |(host, _)| host),
        "127.0.0.1" | "localhost"
    );
    for &component in ALL_STACK_COMPONENTS {
        let spec = component_spec(component);
        let local = format!("{}:{}", spec.default_image_repo, spec.default_version);
        let remote = format!("{registry}/{local}");
        let tagged = Command::new("container")
            .args(["image", "tag", &local, &remote])
            .output()
            .context("container image tag")?;
        if !tagged.status.success() {
            println!("  - {:<18} non construite ({local}), ignorée", spec.id);
            continue;
        }
        let mut push = Command::new("container");
        push.args(["image", "push"]);
        if insecure {
            push.args(["--scheme", "http"]);
        }
        let status = push.arg(&remote).status().context("container image push")?;
        if !status.success() {
            bail!("échec de la publication de {remote}");
        }
        println!("  ✔ {remote}");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackBuildRecord {
    pub component: String,
    pub version: String,
    pub image_tag: String,
    pub source_dir: String,
    #[serde(default)]
    pub git_head_sha: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub loaded_clusters: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
struct StackEnvRecord {
    component: String,
    namespace: String,
    fqdn: Option<String>,
    image: String,
}

pub const ALL_STACK_COMPONENTS: &[StackComponent] = &[
    StackComponent::KubeStateMetrics,
    StackComponent::Mimir,
    StackComponent::Loki,
    StackComponent::Tempo,
    StackComponent::Pyroscope,
    StackComponent::Prometheus,
    StackComponent::Alloy,
    StackComponent::Opentelemetry,
    StackComponent::Beyla,
    StackComponent::Faro,
    StackComponent::Grafana,
    StackComponent::K6,
];

const KSM_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "http-metrics",
        port: 8080,
        protocol: "TCP",
    },
    ComponentPort {
        name: "telemetry",
        port: 8081,
        protocol: "TCP",
    },
];

const MIMIR_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "http",
        port: 8080,
        protocol: "TCP",
    },
    ComponentPort {
        name: "grpc",
        port: 9095,
        protocol: "TCP",
    },
];
const LOKI_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "http",
        port: 3100,
        protocol: "TCP",
    },
    ComponentPort {
        name: "grpc",
        port: 9095,
        protocol: "TCP",
    },
];
const TEMPO_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "http",
        port: 3200,
        protocol: "TCP",
    },
    ComponentPort {
        name: "otlp-grpc",
        port: 4317,
        protocol: "TCP",
    },
    ComponentPort {
        name: "otlp-http",
        port: 4318,
        protocol: "TCP",
    },
    ComponentPort {
        name: "grpc",
        port: 9095,
        protocol: "TCP",
    },
];
const PYROSCOPE_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "http",
    port: 4040,
    protocol: "TCP",
}];
const K6_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "dashboard",
    port: 5665,
    protocol: "TCP",
}];
const ALLOY_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "http",
        port: 12345,
        protocol: "TCP",
    },
    ComponentPort {
        name: "otlp-grpc",
        port: 4317,
        protocol: "TCP",
    },
    ComponentPort {
        name: "otlp-http",
        port: 4318,
        protocol: "TCP",
    },
    ComponentPort {
        name: "faro",
        port: 12347,
        protocol: "TCP",
    },
];
const BEYLA_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "metrics",
    port: 9090,
    protocol: "TCP",
}];
const FARO_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "http",
    port: 8080,
    protocol: "TCP",
}];
const OTEL_PORTS: &[ComponentPort] = &[
    ComponentPort {
        name: "otlp-grpc",
        port: 4317,
        protocol: "TCP",
    },
    ComponentPort {
        name: "otlp-http",
        port: 4318,
        protocol: "TCP",
    },
    ComponentPort {
        name: "metrics",
        port: 8888,
        protocol: "TCP",
    },
    ComponentPort {
        name: "prom-export",
        port: 8889,
        protocol: "TCP",
    },
    ComponentPort {
        name: "health",
        port: 13133,
        protocol: "TCP",
    },
];
const PROMETHEUS_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "http",
    port: 9090,
    protocol: "TCP",
}];
const GRAFANA_PORTS: &[ComponentPort] = &[ComponentPort {
    name: "http",
    port: 3000,
    protocol: "TCP",
}];

/// Returns the static descriptor for any supported Oasys observability stack component.
pub fn component_spec(component: StackComponent) -> ComponentSpec {
    match component {
        StackComponent::Grafana => ComponentSpec {
            id: "grafana",
            display_name: "Grafana OSS",
            upstream_repo: "https://github.com/grafana/grafana.git",
            default_version: "v13.3.2",
            default_image_repo: "oasys/grafana",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/grafana/Containerfile")),
            uid: 472,
            gid: 0,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-grafana",
            default_host: "grafana",
            ingress_port: Some(3000),
            ports: GRAFANA_PORTS,
            health_path: Some("/api/health"),
            health_port: Some(3000),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &[],
        },
        StackComponent::KubeStateMetrics => ComponentSpec {
            id: "kube-state-metrics",
            display_name: "kube-state-metrics",
            upstream_repo: "https://github.com/kubernetes/kube-state-metrics.git",
            default_version: "v2.20.0",
            default_image_repo: "oasys/kube-state-metrics",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/kube-state-metrics/Containerfile")),
            uid: 65534,
            gid: 65534,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-kube-state-metrics",
            default_host: "kube-state-metrics",
            ingress_port: None,
            ports: KSM_PORTS,
            health_path: Some("/healthz"),
            health_port: Some(8080),
            needs_cluster_rbac: true,
            needs_non_resource_metrics: false,
            args: &["--port=8080", "--telemetry-port=8081"],
        },
        StackComponent::Mimir => ComponentSpec {
            id: "mimir",
            display_name: "Grafana Mimir",
            upstream_repo: "https://github.com/grafana/mimir.git",
            default_version: "mimir-3.2.7",
            default_image_repo: "oasys/mimir",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/mimir/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-mimir",
            default_host: "mimir",
            ingress_port: Some(8080),
            ports: MIMIR_PORTS,
            health_path: Some("/ready"),
            health_port: Some(8080),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &["-target=all", "-config.file=/etc/mimir/mimir.yaml"],
        },
        StackComponent::Loki => ComponentSpec {
            id: "loki",
            display_name: "Grafana Loki",
            upstream_repo: "https://github.com/grafana/loki.git",
            default_version: "v3.7.11",
            default_image_repo: "oasys/loki",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/loki/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-loki",
            default_host: "loki",
            ingress_port: Some(3100),
            ports: LOKI_PORTS,
            health_path: Some("/ready"),
            health_port: Some(3100),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &["-config.file=/etc/loki/local-config.yaml"],
        },
        StackComponent::Tempo => ComponentSpec {
            id: "tempo",
            display_name: "Grafana Tempo",
            upstream_repo: "https://github.com/grafana/tempo.git",
            default_version: "v3.1.1",
            default_image_repo: "oasys/tempo",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/tempo/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-tempo",
            default_host: "tempo",
            ingress_port: Some(3200),
            ports: TEMPO_PORTS,
            health_path: Some("/ready"),
            health_port: Some(3200),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &["-config.file=/etc/tempo/tempo.yaml"],
        },
        StackComponent::Pyroscope => ComponentSpec {
            id: "pyroscope",
            display_name: "Grafana Pyroscope",
            upstream_repo: "https://github.com/grafana/pyroscope.git",
            default_version: "v2.5.1",
            default_image_repo: "oasys/pyroscope",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/pyroscope/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-pyroscope",
            default_host: "pyroscope",
            ingress_port: Some(4040),
            ports: PYROSCOPE_PORTS,
            health_path: Some("/ready"),
            health_port: Some(4040),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &["-config.file=/etc/pyroscope/config.yaml"],
        },
        StackComponent::K6 => ComponentSpec {
            id: "k6",
            display_name: "Grafana k6",
            upstream_repo: "https://github.com/grafana/k6.git",
            default_version: "v2.4.0",
            default_image_repo: "oasys/k6",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/k6/Containerfile")),
            uid: 12345,
            gid: 12345,
            workload_kind: WorkloadKind::Job,
            service_name: "oasys-k6",
            default_host: "k6",
            ingress_port: None,
            ports: K6_PORTS,
            health_path: None,
            health_port: None,
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &[
                "run",
                "--out",
                "experimental-prometheus-rw",
                "/scripts/smoke.js",
            ],
        },
        StackComponent::Alloy => ComponentSpec {
            id: "alloy",
            display_name: "Grafana Alloy",
            upstream_repo: "https://github.com/grafana/alloy.git",
            default_version: "v1.22.0",
            default_image_repo: "oasys/alloy",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/alloy/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-alloy",
            default_host: "alloy",
            ingress_port: Some(12345),
            ports: ALLOY_PORTS,
            health_path: Some("/-/ready"),
            health_port: Some(12345),
            needs_cluster_rbac: true,
            needs_non_resource_metrics: true,
            args: &[
                "run",
                "/etc/alloy/config.alloy",
                "--server.http.listen-addr=0.0.0.0:12345",
                "--storage.path=/var/lib/alloy/data",
            ],
        },
        StackComponent::Beyla => ComponentSpec {
            id: "beyla",
            display_name: "Grafana Beyla (eBPF)",
            upstream_repo: "https://github.com/grafana/beyla.git",
            default_version: "v3.46.0",
            default_image_repo: "oasys/beyla",
            git_submodules: true,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/beyla/Containerfile")),
            uid: 0,
            gid: 0,
            workload_kind: WorkloadKind::DaemonSet,
            service_name: "oasys-beyla",
            default_host: "beyla",
            ingress_port: None,
            ports: BEYLA_PORTS,
            health_path: None,
            health_port: None,
            needs_cluster_rbac: true,
            needs_non_resource_metrics: false,
            args: &["--config=/etc/beyla/config.yaml"],
        },
        StackComponent::Faro => ComponentSpec {
            id: "faro",
            display_name: "Grafana Faro Web SDK + Alloy Receiver",
            upstream_repo: "https://github.com/grafana/faro-web-sdk.git",
            default_version: "v2.16.0",
            default_image_repo: "oasys/faro",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/faro/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-faro",
            default_host: "faro",
            ingress_port: Some(8080),
            ports: FARO_PORTS,
            health_path: Some("/healthz"),
            health_port: Some(8080),
            needs_cluster_rbac: false,
            needs_non_resource_metrics: false,
            args: &[],
        },
        StackComponent::Opentelemetry => ComponentSpec {
            id: "opentelemetry",
            display_name: "OpenTelemetry Collector Contrib",
            upstream_repo: "https://github.com/open-telemetry/opentelemetry-collector-releases.git",
            default_version: "v0.166.0",
            default_image_repo: "oasys/otelcol-contrib",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/opentelemetry/Containerfile")),
            uid: 10001,
            gid: 10001,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-otel",
            default_host: "otel",
            ingress_port: Some(4318),
            ports: OTEL_PORTS,
            health_path: Some("/"),
            health_port: Some(13133),
            needs_cluster_rbac: true,
            needs_non_resource_metrics: true,
            args: &["--config=/etc/otel/config.yaml"],
        },
        StackComponent::Prometheus => ComponentSpec {
            id: "prometheus",
            display_name: "Prometheus",
            upstream_repo: "https://github.com/prometheus/prometheus.git",
            default_version: "v3.16.0",
            default_image_repo: "oasys/prometheus",
            git_submodules: false,
            upstream_dockerfile_only: false,
            containerfile: Some(include_str!("../images/prometheus/Containerfile")),
            uid: 65534,
            gid: 65534,
            workload_kind: WorkloadKind::Deployment,
            service_name: "oasys-prometheus",
            default_host: "prometheus",
            ingress_port: Some(9090),
            ports: PROMETHEUS_PORTS,
            health_path: Some("/-/ready"),
            health_port: Some(9090),
            needs_cluster_rbac: true,
            needs_non_resource_metrics: true,
            args: &[
                "--config.file=/etc/prometheus/prometheus.yml",
                "--storage.tsdb.path=/prometheus",
                "--web.enable-remote-write-receiver",
            ],
        },
    }
}

#[derive(Debug, Clone)]
pub struct BuildPlan {
    pub image_tag: String,
    pub source_dir: PathBuf,
    pub custom_containerfile: Option<PathBuf>,
    pub commands: Vec<(String, Vec<String>)>,
}

/// Computes the exact source-build commands for any stack component using `apple/container build`.
pub fn build_commands_for(
    paths: &OasysPaths,
    component: StackComponent,
    opts: &StackBuildOptions,
) -> BuildPlan {
    let spec = component_spec(component);
    let version = opts
        .version
        .clone()
        .unwrap_or_else(|| spec.default_version.to_string());
    let image_tag = opts
        .tag
        .clone()
        .unwrap_or_else(|| format!("{}:{version}", spec.default_image_repo));

    if component == StackComponent::Grafana {
        let gspec = GrafanaBuildSpec {
            version: version.clone(),
            image_tag: image_tag.clone(),
            cpus: opts.cpus,
            memory: opts.memory.clone(),
            source_dir: opts.source_dir.clone(),
            upstream_dockerfile: opts.upstream_dockerfile,
            load_cluster: opts.load_cluster.clone(),
            force: opts.force,
            refresh: opts.refresh,
            no_cache_proxy: opts.no_cache_proxy,
        };
        let (src, cf, cmds) = grafana_build_commands(paths, &gspec);
        return BuildPlan {
            image_tag,
            source_dir: src,
            custom_containerfile: Some(cf),
            commands: cmds,
        };
    }

    let source_dir = opts
        .source_dir
        .clone()
        .unwrap_or_else(|| paths.cache_dir().join("sources").join(spec.id));
    let use_upstream = spec.upstream_dockerfile_only || opts.upstream_dockerfile;
    let dockerfile_path = if use_upstream {
        source_dir.join("Dockerfile")
    } else {
        paths
            .cache_dir()
            .join("sources")
            .join(format!("Containerfile.{}", spec.id))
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
                version.clone(),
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
        if spec.git_submodules {
            cmds.push((
                "git".into(),
                vec![
                    "-C".into(),
                    source_dir.display().to_string(),
                    "submodule".into(),
                    "update".into(),
                    "--init".into(),
                    "--recursive".into(),
                    "--depth".into(),
                    "1".into(),
                ],
            ));
        }
    } else {
        let mut clone_args = vec!["clone".into(), "--depth".into(), "1".into()];
        if spec.git_submodules {
            clone_args.push("--recurse-submodules".into());
        }
        clone_args.extend([
            "--branch".into(),
            version.clone(),
            spec.upstream_repo.into(),
            source_dir.display().to_string(),
        ]);
        cmds.push(("git".into(), clone_args));
    }

    let mut build_args = vec![
        "build".into(),
        "--platform".into(),
        "linux/arm64".into(),
        "-c".into(),
        opts.cpus.to_string(),
        "-m".into(),
        opts.memory.clone(),
        "-t".into(),
        image_tag.clone(),
        "-f".into(),
        dockerfile_path.display().to_string(),
    ];

    if component == StackComponent::Opentelemetry && !use_upstream {
        build_args.extend(["--build-arg".into(), format!("OTEL_VERSION={version}")]);
    }
    if !use_upstream {
        build_args.extend(["--target".into(), "final".into()]);
    }
    build_args.push(source_dir.display().to_string());
    cmds.push(("container".into(), build_args));

    if let Some(cluster) = &opts.load_cluster {
        cmds.push((
            "container".into(),
            vec![
                "k8s".into(),
                "load-image".into(),
                "--name".into(),
                cluster.clone(),
                image_tag.clone(),
            ],
        ));
    }

    BuildPlan {
        image_tag,
        source_dir,
        custom_containerfile: if use_upstream {
            None
        } else {
            Some(dockerfile_path)
        },
        commands: cmds,
    }
}

/// Builds a stack component from official source via `apple/container build`.
pub fn build_component(
    paths: &OasysPaths,
    component: StackComponent,
    opts: &StackBuildOptions,
    dry_run: bool,
) -> Result<()> {
    let spec = component_spec(component);
    let version = opts
        .version
        .clone()
        .unwrap_or_else(|| spec.default_version.to_string());

    if component == StackComponent::Grafana {
        let image_tag = opts
            .tag
            .clone()
            .unwrap_or_else(|| format!("{}:{version}", spec.default_image_repo));
        return build_grafana(
            paths,
            &GrafanaBuildSpec {
                version,
                image_tag,
                cpus: opts.cpus,
                memory: opts.memory.clone(),
                source_dir: opts.source_dir.clone(),
                upstream_dockerfile: opts.upstream_dockerfile,
                load_cluster: opts.load_cluster.clone(),
                force: opts.force,
                refresh: opts.refresh,
                no_cache_proxy: opts.no_cache_proxy,
            },
            dry_run,
        );
    }

    paths.ensure_layout()?;
    let plan = build_commands_for(paths, component, opts);
    let image_tag = plan.image_tag;
    let source_dir = plan.source_dir;

    if dry_run {
        if let (Some(cf_path), Some(cf_body)) = (plan.custom_containerfile, spec.containerfile) {
            write_file_ensuring_parent(&cf_path, cf_body)?;
        }
        println!(
            "Plan de build {} {} ({} -> {image_tag}):",
            spec.display_name,
            version,
            source_dir.display()
        );
        for (idx, (bin, args)) in plan.commands.iter().enumerate() {
            println!("  {}. {bin} {}", idx + 1, args.join(" "));
        }
        return Ok(());
    }

    let db = InternalDb::open(paths)?;
    let db_key = format!("stack_build_{}", spec.id);
    let existing = db
        .get_json::<StackBuildRecord>(SPACE_PLATFORM_META, &db_key)?
        .map(|r| CachedBuildState {
            fingerprint: r.fingerprint,
            git_head_sha: r.git_head_sha,
            loaded_clusters: r.loaded_clusters,
        });

    let custom_cf = plan.custom_containerfile.as_deref().zip(spec.containerfile);
    let needs_git_history = matches!(component, StackComponent::Alloy | StackComponent::Beyla);
    let use_upstream = spec.upstream_dockerfile_only || opts.upstream_dockerfile;

    let outcome = run_cached_build_pipeline(
        paths,
        CachedBuildRequest {
            component_id: spec.id,
            display_name: spec.display_name,
            version: &version,
            image_tag: &image_tag,
            source_dir: &source_dir,
            custom_containerfile: custom_cf,
            upstream_dockerfile: use_upstream,
            needs_git_history,
            force: opts.force,
            refresh: opts.refresh,
            no_cache_proxy: opts.no_cache_proxy,
            load_cluster: opts.load_cluster.as_deref(),
            commands: plan.commands,
        },
        existing,
    )?;

    db.put_json(
        SPACE_PLATFORM_META,
        &db_key,
        &StackBuildRecord {
            component: spec.id.into(),
            version,
            image_tag: image_tag.clone(),
            source_dir: source_dir.display().to_string(),
            git_head_sha: outcome.git_head_sha,
            fingerprint: Some(outcome.fingerprint),
            loaded_clusters: outcome.loaded_clusters,
        },
    )?;
    db.record_audit("stack_build", &image_tag)?;
    Ok(())
}

/// Renders Oasys-authored Kubernetes manifests for any stack component into `oasys-observability`.
pub fn render_component(
    paths: &OasysPaths,
    component: StackComponent,
    opts: &StackDeployOptions,
    out_override: Option<&Path>,
) -> Result<(PathBuf, Vec<PathBuf>, Option<String>)> {
    let spec = component_spec(component);
    let clean_tld = normalize_tld(&opts.tld);
    if clean_tld == "local" {
        return Err(ConfigError::ForbiddenLocalTld.into());
    }
    let image = opts.image_for(&spec);

    if component == StackComponent::Grafana {
        let gspec = GrafanaDeploySpec {
            host: spec.default_host.into(),
            tld: clean_tld.clone(),
            image,
            tls: opts.tls,
            with_postgres_datasource: opts.with_postgres,
            local_port: Some(3300),
            require_auth: false,
        };
        let fqdn = gspec.fqdn()?;
        let (out_dir, files) = render_grafana_manifests(paths, &gspec, out_override)?;
        return Ok((out_dir, files, Some(fqdn)));
    }

    paths.ensure_layout()?;
    let out_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir(GRAFANA_NAMESPACE).join(spec.id));

    let fqdn = if spec.ingress_port.is_some() {
        let host = format!("{}.{clean_tld}", spec.default_host);
        validate_dns_name(&host)?;
        Some(host)
    } else {
        None
    };

    let mut files = Vec::new();

    // 0. Namespace + shared strict observability NetworkPolicy & CiliumNetworkPolicy
    let net_path = out_dir.join("00-namespace-network.yaml");
    write_file_ensuring_parent(&net_path, &render_observability_baseline_network())?;
    files.push(net_path);

    // 1. CA bundle + optional TLS certificate for ingress-exposed components
    let tls_secret_name = format!("oasys-{}-tls", spec.id);
    if opts.tls
        && let Some(ref host_fqdn) = fqdn
    {
        if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
            init_root_ca(paths, false)?;
        }
        let extra: Vec<String> = if component == StackComponent::Alloy {
            vec![format!("faro-collect.{clean_tld}")]
        } else {
            Vec::new()
        };
        let issued = issue_domain_cert(paths, host_fqdn, &extra)?;
        let ca_pem = fs::read_to_string(paths.root_ca_cert())?;
        let cert_pem = fs::read_to_string(&issued.fullchain_pem)?;
        let key_pem = fs::read_to_string(&issued.key_pem)?;

        let tls_path = out_dir.join("01-tls-ca.yaml");
        let combined = format!(
            "{}\n---\n{}",
            render_ca_configmap(GRAFANA_NAMESPACE, &ca_pem).trim_end(),
            render_tls_secret(GRAFANA_NAMESPACE, &tls_secret_name, &cert_pem, &key_pem).trim_end()
        );
        write_secret_file(&tls_path, &(combined + "\n"))?;
        files.push(tls_path);
    }

    // 2. Component config ConfigMap (if applicable)
    let cm_name = format!("oasys-{}-config", spec.id);
    let config_entries = component_config_entries(component, &clean_tld);
    if !config_entries.is_empty() {
        let cfg_path = out_dir.join("02-config.yaml");
        write_file_ensuring_parent(&cfg_path, &render_configmap_yaml(&cm_name, &config_entries))?;
        files.push(cfg_path);
    }

    // 3. Workload (Deployment / DaemonSet / Job) + Service + optional Ingress
    let wl_path = out_dir.join("03-workload.yaml");
    let wl_yaml = render_component_workload(
        &spec,
        &image,
        &cm_name,
        &config_entries,
        fqdn.as_deref(),
        &clean_tld,
        opts.tls,
        &tls_secret_name,
    );
    write_file_ensuring_parent(&wl_path, &wl_yaml)?;
    files.push(wl_path);

    // 4. CoreDNS rewrite snippet
    if let Some(ref host_fqdn) = fqdn {
        let coredns_path = out_dir.join("coredns-rewrite.conf");
        let mut lines = vec![format!(
            "rewrite name exact {host_fqdn} {}.{GRAFANA_NAMESPACE}.svc.cluster.local",
            spec.service_name
        )];
        if component == StackComponent::Alloy {
            lines.push(format!(
                "rewrite name exact faro-collect.{clean_tld} {}.{GRAFANA_NAMESPACE}.svc.cluster.local",
                spec.service_name
            ));
        }
        write_file_ensuring_parent(&coredns_path, &(lines.join("\n") + "\n"))?;
        files.push(coredns_path);
    }

    let db = InternalDb::open(paths)?;
    db.put_json(
        SPACE_ENVIRONMENTS,
        &format!("{GRAFANA_NAMESPACE}/{}", spec.id),
        &StackEnvRecord {
            component: spec.id.into(),
            namespace: GRAFANA_NAMESPACE.into(),
            fqdn: fqdn.clone(),
            image,
        },
    )?;
    db.record_audit("stack_render", spec.id)?;

    Ok((out_dir, files, fqdn))
}

/// Applies Oasys-authored Kubernetes manifests for a stack component and updates LiliaDB DNS.
/// Les nœuds du cluster courant tournent sous `oasys cri` : chaque pod est une VM.
fn cluster_runs_pod_vms() -> Result<bool> {
    let output = Command::new("kubectl")
        .args([
            "get",
            "nodes",
            "-o",
            "jsonpath={.items[*].status.nodeInfo.containerRuntimeVersion}",
        ])
        .output()
        .context("`kubectl get nodes` impossible")?;
    if !output.status.success() {
        bail!(
            "`kubectl get nodes` a échoué : {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .any(|runtime| runtime.starts_with("oasys://")))
}

pub fn apply_component(
    paths: &OasysPaths,
    component: StackComponent,
    opts: &StackDeployOptions,
    dry_run: bool,
) -> Result<()> {
    // Beyla instrumente en eBPF les processus de l'hôte (hostPID) : sous `oasys cri`, chaque pod
    // est une VM et l'hôte du pod Beyla ne contient que lui.
    if component == StackComponent::Beyla && !dry_run && cluster_runs_pod_vms()? {
        println!("Beyla ignoré : pods en VM (oasys cri), pas de processus hôte à instrumenter");
        return Ok(());
    }
    if component == StackComponent::Grafana {
        let spec = component_spec(component);
        let image = opts.image_for(&spec);
        return apply_grafana(
            paths,
            &GrafanaDeploySpec {
                host: spec.default_host.into(),
                tld: opts.tld.clone(),
                image,
                tls: opts.tls,
                with_postgres_datasource: opts.with_postgres,
                local_port: Some(3300),
                require_auth: false,
            },
            dry_run,
        );
    }

    let (out_dir, files, fqdn) = render_component(paths, component, opts, None)?;
    let k8s_files: Vec<&PathBuf> = files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();

    let mut dns_hosts = Vec::new();
    if let Some(host) = fqdn {
        dns_hosts.push(host);
    }
    if component == StackComponent::Alloy {
        dns_hosts.push(format!("faro-collect.{}", normalize_tld(&opts.tld)));
    }

    if dry_run {
        println!(
            "Bundle {} généré dans {}",
            component_spec(component).display_name,
            out_dir.display()
        );
        for f in &k8s_files {
            println!("  kubectl apply -f {}", f.display());
        }
        for host in &dns_hosts {
            println!("  dns register {host} -> 127.0.0.1");
        }
        return Ok(());
    }

    for host in &dns_hosts {
        DnsStore::upsert_to_db(paths, host, "127.0.0.1")?;
    }
    for f in k8s_files {
        crate::network::kubectl_apply_file(f)?;
    }
    Ok(())
}

fn render_observability_baseline_network() -> String {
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
  name: oasys-observability-stack-isolation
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
        - namespaceSelector:
            matchLabels:
              oasys.dev/managed: "true"
    - ports:
        - protocol: TCP
          port: 3000
        - protocol: TCP
          port: 3100
        - protocol: TCP
          port: 3200
        - protocol: TCP
          port: 4040
        - protocol: TCP
          port: 4317
        - protocol: TCP
          port: 4318
        - protocol: TCP
          port: 8080
        - protocol: TCP
          port: 9090
        - protocol: TCP
          port: 12345
        - protocol: TCP
          port: 12347
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: {GRAFANA_NAMESPACE}
        - namespaceSelector:
            matchLabels:
              oasys.dev/managed: "true"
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
          port: 9965
    - ports:
        - protocol: TCP
          port: 443
        - protocol: TCP
          port: 6443
        - protocol: TCP
          port: 10250
        - protocol: TCP
          port: 10255
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: oasys-observability-stack-cilium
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
        - cluster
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
              protocol: TCP
    - toEntities:
        - kube-apiserver
        - host
        - remote-node
        - cluster"#
    )
}

struct ConfigEntry {
    key: &'static str,
    mount_path: &'static str,
    body: String,
}

fn component_config_entries(component: StackComponent, tld: &str) -> Vec<ConfigEntry> {
    match component {
        StackComponent::Mimir => vec![ConfigEntry {
            key: "mimir.yaml",
            mount_path: "/etc/mimir/mimir.yaml",
            body: r#"multitenancy_enabled: false
server:
  http_listen_port: 8080
  grpc_listen_port: 9095
# Monolithique sur un seul volume : chaque stockage a son dossier, sans chevauchement (Mimir
# refuse un stockage de blocs qui contient la TSDB), et aucun chemin relatif au répertoire
# courant (racine en lecture seule).
blocks_storage:
  backend: filesystem
  filesystem:
    dir: /data/blocks
  tsdb:
    dir: /data/tsdb
  bucket_store:
    sync_dir: /data/tsdb-sync
ruler_storage:
  backend: filesystem
  filesystem:
    dir: /data/rules
alertmanager_storage:
  backend: filesystem
  filesystem:
    dir: /data/alertmanager-state
compactor:
  data_dir: /data/compactor
ruler:
  rule_path: /data/ruler
alertmanager:
  data_dir: /data/alertmanager
activity_tracker:
  filepath: /data/metrics-activity.log
ingester:
  ring:
    replication_factor: 1
store_gateway:
  sharding_ring:
    replication_factor: 1
"#
            .into(),
        }],
        StackComponent::Loki => vec![ConfigEntry {
            key: "local-config.yaml",
            mount_path: "/etc/loki/local-config.yaml",
            body: r#"auth_enabled: false
server:
  http_listen_port: 3100
  grpc_listen_port: 9095
common:
  instance_addr: 127.0.0.1
  path_prefix: /loki
  storage:
    filesystem:
      chunks_directory: /loki/chunks
      rules_directory: /loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: "2024-01-01"
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
"#
            .into(),
        }],
        StackComponent::Tempo => vec![ConfigEntry {
            key: "tempo.yaml",
            mount_path: "/etc/tempo/tempo.yaml",
            body: r#"server:
  http_listen_port: 3200
  grpc_listen_port: 9095
distributor:
  receivers:
    otlp:
      protocols:
        grpc:
          endpoint: "0.0.0.0:4317"
        http:
          endpoint: "0.0.0.0:4318"
storage:
  trace:
    backend: local
    local:
      path: /var/tempo/blocks
    wal:
      path: /var/tempo/wal
metrics_generator:
  storage:
    path: /var/tempo/generator/wal
    remote_write:
      - url: http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/api/v1/write
        send_exemplars: true
"#
            .into(),
        }],
        StackComponent::Pyroscope => vec![ConfigEntry {
            key: "config.yaml",
            mount_path: "/etc/pyroscope/config.yaml",
            body: r#"server:
  http_listen_port: 4040
storage:
  backend: filesystem
  filesystem:
    dir: /data
# Défaut relatif (./data-compactor) : hors du volume de données, non inscriptible.
compactor:
  data_dir: /data/compactor
"#
            .into(),
        }],
        StackComponent::Prometheus => vec![ConfigEntry {
            key: "prometheus.yml",
            mount_path: "/etc/prometheus/prometheus.yml",
            body: r#"global:
  scrape_interval: 15s
  evaluation_interval: 15s
remote_write:
  - url: http://oasys-mimir.oasys-observability.svc.cluster.local:8080/api/v1/push
scrape_configs:
  - job_name: prometheus
    static_configs:
      - targets: ["localhost:9090"]
  - job_name: kube-state-metrics
    static_configs:
      - targets:
          - oasys-kube-state-metrics.oasys-observability.svc.cluster.local:8080
          - oasys-kube-state-metrics.oasys-observability.svc.cluster.local:8081
  - job_name: oasys-observability-stack
    static_configs:
      - targets:
          - oasys-mimir.oasys-observability.svc.cluster.local:8080
          - oasys-loki.oasys-observability.svc.cluster.local:3100
          - oasys-tempo.oasys-observability.svc.cluster.local:3200
          - oasys-pyroscope.oasys-observability.svc.cluster.local:4040
          - oasys-alloy.oasys-observability.svc.cluster.local:12345
          - oasys-otel.oasys-observability.svc.cluster.local:8889
          - oasys-beyla.oasys-observability.svc.cluster.local:9090
          - hubble-metrics.kube-system.svc.cluster.local:9965
  - job_name: kubernetes-apiservers
    kubernetes_sd_configs:
      - role: endpoints
    scheme: https
    tls_config:
      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
      insecure_skip_verify: true
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    relabel_configs:
      - source_labels: [__meta_kubernetes_namespace, __meta_kubernetes_service_name, __meta_kubernetes_endpoint_port_name]
        action: keep
        regex: default;kubernetes;https
  - job_name: kubernetes-nodes-cadvisor
    scheme: https
    tls_config:
      ca_file: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
      insecure_skip_verify: true
    bearer_token_file: /var/run/secrets/kubernetes.io/serviceaccount/token
    kubernetes_sd_configs:
      - role: node
    metrics_path: /metrics/cadvisor
    relabel_configs:
      - action: labelmap
        regex: __meta_kubernetes_node_label_(.+)
  - job_name: kubernetes-pods
    kubernetes_sd_configs:
      - role: pod
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_scrape]
        action: keep
        regex: "true"
      - source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_path]
        action: replace
        target_label: __metrics_path__
        regex: (.+)
      - source_labels: [__address__, __meta_kubernetes_pod_annotation_prometheus_io_port]
        action: replace
        regex: ([^:]+)(?::\d+)?;(\d+)
        replacement: $1:$2
        target_label: __address__
      - action: labelmap
        regex: __meta_kubernetes_pod_label_(.+)
      - source_labels: [__meta_kubernetes_namespace]
        action: replace
        target_label: kubernetes_namespace
      - source_labels: [__meta_kubernetes_pod_name]
        action: replace
        target_label: kubernetes_pod_name
"#
            .into(),
        }],
        StackComponent::Alloy => vec![ConfigEntry {
            key: "config.alloy",
            mount_path: "/etc/alloy/config.alloy",
            body: format!(
                r#"discovery.kubernetes "pods" {{
  role = "pod"
}}

discovery.kubernetes "nodes" {{
  role = "node"
}}

loki.source.kubernetes "pods" {{
  targets    = discovery.kubernetes.pods.targets
  forward_to = [loki.write.default.receiver]
}}

loki.source.kubernetes_events "cluster_events" {{
  job_name   = "integrations/kubernetes/eventhandler"
  log_format = "logfmt"
  forward_to = [loki.write.default.receiver]
}}

// Métriques : scrapées par Prometheus (kube-state-metrics, pods `prometheus.io/scrape`), qui les
// envoie à Mimir. Alloy ne les scrape pas une seconde fois (séries en double dans Mimir).

// Profils des seuls pods annotés `profiles.grafana.com/cpu.scrape`, sur le port annoncé.
discovery.relabel "profile_pods" {{
  targets = discovery.kubernetes.pods.targets
  rule {{
    source_labels = ["__meta_kubernetes_pod_annotation_profiles_grafana_com_cpu_scrape"]
    regex         = "true"
    action        = "keep"
  }}
  rule {{
    source_labels = ["__meta_kubernetes_pod_container_port_number"]
    target_label  = "__meta_kubernetes_pod_annotation_profiles_grafana_com_cpu_port"
    action        = "keepequal"
  }}
  rule {{
    source_labels = ["__meta_kubernetes_namespace"]
    target_label  = "namespace"
  }}
  rule {{
    source_labels = ["__meta_kubernetes_pod_name"]
    target_label  = "pod"
  }}
  rule {{
    source_labels = ["__meta_kubernetes_pod_label_app"]
    target_label  = "service_name"
  }}
}}

pyroscope.scrape "k8s_pods" {{
  targets    = discovery.relabel.profile_pods.output
  forward_to = [pyroscope.write.default.receiver]
}}

pyroscope.write "default" {{
  endpoint {{ url = "http://oasys-pyroscope.oasys-observability.svc.cluster.local:4040" }}
}}

otelcol.receiver.otlp "default" {{
  grpc {{ endpoint = "0.0.0.0:4317" }}
  http {{ endpoint = "0.0.0.0:4318" }}
  output {{
    metrics = [otelcol.processor.batch.default.input]
    logs    = [otelcol.processor.batch.default.input]
    traces  = [otelcol.processor.batch.default.input]
  }}
}}

otelcol.processor.batch "default" {{
  output {{
    metrics = [otelcol.exporter.prometheus.default.input]
    logs    = [otelcol.exporter.loki.default.input]
    traces  = [otelcol.exporter.otlp.tempo.input]
  }}
}}

otelcol.exporter.otlp "tempo" {{
  client {{
    endpoint = "oasys-tempo.oasys-observability.svc.cluster.local:4317"
    tls {{ insecure = true }}
  }}
}}

otelcol.exporter.loki "default" {{
  forward_to = [loki.write.default.receiver]
}}

loki.write "default" {{
  endpoint {{ url = "http://oasys-loki.oasys-observability.svc.cluster.local:3100/loki/api/v1/push" }}
}}

otelcol.exporter.prometheus "default" {{
  forward_to = [prometheus.remote_write.mimir.receiver]
}}

prometheus.remote_write "mimir" {{
  endpoint {{ url = "http://oasys-mimir.oasys-observability.svc.cluster.local:8080/api/v1/push" }}
}}

faro.receiver "default" {{
  server {{
    listen_address = "0.0.0.0"
    listen_port = 12347
    cors_allowed_origins = ["https://*.{tld}", "http://*.{tld}"]
  }}
  output {{
    logs   = [loki.write.default.receiver]
    traces = [otelcol.exporter.otlp.tempo.input]
  }}
}}
"#
            ),
        }],
        StackComponent::Opentelemetry => vec![ConfigEntry {
            key: "config.yaml",
            mount_path: "/etc/otel/config.yaml",
            body: r#"receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
  k8s_cluster:
    collection_interval: 15s
  k8sobjects:
    objects:
      - name: events
        mode: watch
      - name: pods
        mode: pull
        interval: 30s
      - name: deployments
        mode: pull
        interval: 30s
processors:
  k8sattributes:
    extract:
      metadata:
        - k8s.namespace.name
        - k8s.pod.name
        - k8s.deployment.name
        - k8s.node.name
  batch: {}
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
exporters:
  otlp/tempo:
    endpoint: oasys-tempo.oasys-observability.svc.cluster.local:4317
    tls:
      insecure: true
  otlphttp/loki:
    endpoint: http://oasys-loki.oasys-observability.svc.cluster.local:3100/otlp
  prometheus:
    endpoint: 0.0.0.0:8889
  prometheusremotewrite:
    endpoint: http://oasys-mimir.oasys-observability.svc.cluster.local:8080/api/v1/push
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [k8sattributes, batch]
      exporters: [otlp/tempo]
    logs:
      receivers: [otlp, k8sobjects]
      processors: [k8sattributes, batch]
      exporters: [otlphttp/loki]
    metrics:
      receivers: [otlp, k8s_cluster]
      processors: [k8sattributes, batch]
      exporters: [prometheus, prometheusremotewrite]
"#
            .into(),
        }],
        StackComponent::Beyla => vec![ConfigEntry {
            key: "config.yaml",
            mount_path: "/etc/beyla/config.yaml",
            body: r#"open_port: "1-65535"
discovery:
  services:
    - k8s_namespace: "."
otel_traces_export:
  endpoint: http://oasys-alloy.oasys-observability.svc.cluster.local:4318
otel_metrics_export:
  endpoint: http://oasys-alloy.oasys-observability.svc.cluster.local:4318
prometheus_export:
  port: 9090
  path: /metrics
"#
            .into(),
        }],
        StackComponent::K6 => vec![ConfigEntry {
            key: "smoke.js",
            mount_path: "/scripts/smoke.js",
            body: r#"import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 2,
  duration: '15s',
};

export default function () {
  const res = http.get('http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/-/ready');
  check(res, { 'status is 200': (r) => r.status === 200 });
  sleep(1);
}
"#
            .into(),
        }],
        StackComponent::Faro | StackComponent::Grafana | StackComponent::KubeStateMetrics => Vec::new(),
    }
}

fn render_configmap_yaml(name: &str, entries: &[ConfigEntry]) -> String {
    let mut data_blocks = Vec::new();
    for e in entries {
        let indented = e
            .body
            .trim_end()
            .lines()
            .map(|l| format!("    {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        data_blocks.push(format!("  {}: |\n{indented}", e.key));
    }
    format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}\n  namespace: {GRAFANA_NAMESPACE}\ndata:\n{}\n",
        data_blocks.join("\n")
    )
}

/// Port pprof des composants Go profilés par Alloy (`pyroscope.scrape`), annoncé par
/// annotations de pod : Alloy ne profile que ces pods, sur ce port, au lieu de demander
/// `/debug/pprof` en HTTP à tous les ports de tous les pods (webhooks HTTPS, Postgres, Perses…).
/// Pyroscope n'en est pas : il se profile lui-même, et un second profil CPU échoue
/// (« cpu profiling already in use »).
fn profile_port(id: &str) -> Option<u16> {
    match id {
        "mimir" => Some(8080),
        "loki" => Some(3100),
        "tempo" => Some(3200),
        "alloy" => Some(12345),
        "prometheus" => Some(9090),
        _ => None,
    }
}

/// Mémoire du conteneur d'un composant (requests = limits). Sous oasys cri elle dimensionne la
/// pod-VM : sans elle, le conteneur reçoit la valeur par défaut (128 Mio), trop peu pour ces
/// serveurs Go ; le noyau invité évince alors en boucle les pages de l'exécutable.
fn component_memory(id: &str) -> &'static str {
    match id {
        "grafana" => GRAFANA_MEMORY,
        "mimir" => "768Mi",
        "prometheus" | "loki" | "pyroscope" => "512Mi",
        "tempo" | "alloy" => "384Mi",
        "opentelemetry" | "k6" | "beyla" => "256Mi",
        _ => "128Mi",
    }
}

#[allow(clippy::too_many_arguments)]
fn render_component_workload(
    spec: &ComponentSpec,
    image: &str,
    cm_name: &str,
    config_entries: &[ConfigEntry],
    fqdn: Option<&str>,
    tld: &str,
    tls: bool,
    tls_secret_name: &str,
) -> String {
    let args_yaml = if spec.args.is_empty() {
        String::new()
    } else {
        let items = spec
            .args
            .iter()
            .map(|a| format!("            - \"{a}\""))
            .collect::<Vec<_>>()
            .join("\n");
        format!("          args:\n{items}\n")
    };

    let ports_yaml = spec
        .ports
        .iter()
        .map(|p| {
            format!(
                "            - name: {}\n              containerPort: {}\n              protocol: {}",
                p.name, p.port, p.protocol
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let env_yaml = if spec.id == "k6" {
        "          env:\n            - name: K6_PROMETHEUS_RW_SERVER_URL\n              value: http://oasys-prometheus.oasys-observability.svc.cluster.local:9090/api/v1/write\n            - name: K6_WEB_DASHBOARD\n              value: \"true\"\n"
    } else {
        ""
    };

    let mut annotations = Vec::new();
    if !config_entries.is_empty() {
        // Configuration montée en subPath : jamais rafraîchie dans un pod vivant. Son empreinte
        // dans le gabarit fait redémarrer le pod à chaque changement (`stack apply`).
        let mut hasher = Sha256::new();
        for e in config_entries {
            hasher.update(e.key.as_bytes());
            hasher.update([0]);
            hasher.update(e.body.as_bytes());
            hasher.update([0]);
        }
        annotations.push(format!(
            "        checksum/config: \"{}\"",
            hex::encode(hasher.finalize())
        ));
    }
    if let Some(port) = profile_port(spec.id) {
        annotations.push("        profiles.grafana.com/cpu.scrape: \"true\"".into());
        annotations.push(format!("        profiles.grafana.com/cpu.port: \"{port}\""));
    }
    let annotations_yaml = if annotations.is_empty() {
        String::new()
    } else {
        format!("      annotations:\n{}\n", annotations.join("\n"))
    };

    let memory = component_memory(spec.id);
    let resources_yaml = format!(
        "          resources:\n            requests:\n              memory: {memory}\n            limits:\n              memory: {memory}\n"
    );

    let probes_yaml = match (spec.health_path, spec.health_port) {
        (Some(path), Some(port)) => format!(
            "          readinessProbe:\n            httpGet:\n              path: {path}\n              port: {port}\n            initialDelaySeconds: 5\n            periodSeconds: 10\n"
        ),
        _ => String::new(),
    };

    let mut volume_mounts = Vec::new();
    let mut volumes = Vec::new();
    if !config_entries.is_empty() {
        for e in config_entries {
            volume_mounts.push(format!(
                "            - name: config\n              mountPath: {}\n              subPath: {}\n              readOnly: true",
                e.mount_path, e.key
            ));
        }
        volumes.push(format!(
            "        - name: config\n          configMap:\n            name: {cm_name}"
        ));
    }

    // Writable data scratch volume for stateful single-node dev components
    let data_mount = match spec.id {
        "mimir" | "pyroscope" => Some("/data"),
        "loki" => Some("/loki"),
        "tempo" => Some("/var/tempo"),
        "prometheus" => Some("/prometheus"),
        "alloy" => Some("/var/lib/alloy/data"),
        _ => None,
    };
    if let Some(dir) = data_mount {
        volume_mounts.push(format!(
            "            - name: data\n              mountPath: {dir}"
        ));
        volumes.push("        - name: data\n          emptyDir: {}".to_string());
    }
    if spec.id == "beyla" {
        volume_mounts.push(
            "            - name: sys-kernel-debug\n              mountPath: /sys/kernel/debug"
                .into(),
        );
        volumes.push(
            "        - name: sys-kernel-debug\n          hostPath:\n            path: /sys/kernel/debug"
                .into(),
        );
    }

    let vm_block = if volume_mounts.is_empty() {
        String::new()
    } else {
        format!("          volumeMounts:\n{}\n", volume_mounts.join("\n"))
    };
    let vol_block = if volumes.is_empty() {
        String::new()
    } else {
        format!("      volumes:\n{}\n", volumes.join("\n"))
    };

    let sa_block = if spec.needs_cluster_rbac {
        format!("      serviceAccountName: {}\n", spec.service_name)
    } else {
        String::new()
    };

    let pod_security = if spec.id == "beyla" {
        format!("      hostPID: true\n{sa_block}      containers:\n")
    } else {
        format!(
            "{sa_block}      securityContext:\n        runAsNonRoot: true\n        runAsUser: {}\n        runAsGroup: {}\n        fsGroup: {}\n      containers:\n",
            spec.uid, spec.gid, spec.gid
        )
    };

    let container_security = if spec.id == "beyla" {
        "          securityContext:\n            capabilities:\n              add: [\"BPF\", \"PERFMON\", \"SYS_RESOURCE\", \"NET_RAW\", \"SYS_PTRACE\", \"SYS_ADMIN\"]\n"
    } else {
        "          securityContext:\n            allowPrivilegeEscalation: false\n            capabilities:\n              drop: [\"ALL\"]\n"
    };

    let pod_spec = format!(
        "    spec:\n{pod_security}        - name: {id}\n          image: {image}\n          imagePullPolicy: IfNotPresent\n{args_yaml}{container_security}          ports:\n{ports_yaml}\n{env_yaml}{resources_yaml}{probes_yaml}{vm_block}{vol_block}",
        id = spec.id
    );

    let mut docs = Vec::new();
    if spec.needs_cluster_rbac {
        docs.push(render_cluster_rbac_yaml(spec));
    }
    match spec.workload_kind {
        WorkloadKind::Deployment => docs.push(format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {svc}\n  namespace: {GRAFANA_NAMESPACE}\n  labels:\n    app: {svc}\n    oasys.dev/managed: \"true\"\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: {svc}\n  template:\n    metadata:\n      labels:\n        app: {svc}\n{annotations_yaml}{pod_spec}",
            svc = spec.service_name
        )),
        WorkloadKind::DaemonSet => docs.push(format!(
            "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: {svc}\n  namespace: {GRAFANA_NAMESPACE}\n  labels:\n    app: {svc}\n    oasys.dev/managed: \"true\"\nspec:\n  selector:\n    matchLabels:\n      app: {svc}\n  template:\n    metadata:\n      labels:\n        app: {svc}\n{annotations_yaml}{pod_spec}",
            svc = spec.service_name
        )),
        WorkloadKind::Job => docs.push(format!(
            "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: {svc}-smoke\n  namespace: {GRAFANA_NAMESPACE}\n  labels:\n    app: {svc}\n    oasys.dev/managed: \"true\"\nspec:\n  template:\n    metadata:\n      labels:\n        app: {svc}\n    spec:\n      restartPolicy: OnFailure\n{}",
            pod_spec.replacen("    spec:\n", "", 1),
            svc = spec.service_name
        )),
    }

    let svc_ports = spec
        .ports
        .iter()
        .map(|p| {
            format!(
                "    - name: {}\n      port: {}\n      targetPort: {}\n      protocol: {}",
                p.name, p.port, p.port, p.protocol
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    docs.push(format!(
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: {svc}\n  namespace: {GRAFANA_NAMESPACE}\nspec:\n  selector:\n    app: {svc}\n  ports:\n{svc_ports}",
        svc = spec.service_name
    ));

    if let (Some(host_fqdn), Some(ingress_port)) = (fqdn, spec.ingress_port) {
        let annotations = if requires_sso(spec.id) {
            format!(
                "  annotations:\n    {}: \"sso\"\n",
                crate::gateway::AUTH_ANNOTATION
            )
        } else {
            String::new()
        };
        docs.push(render_ingress(
            spec.service_name,
            host_fqdn,
            spec.service_name,
            ingress_port,
            &annotations,
            tls.then_some(tls_secret_name),
        ));
        // Collecteur Faro : les navigateurs y envoient leur télémétrie, il reste ouvert.
        if spec.id == "alloy" {
            docs.push(render_ingress(
                &format!("{}-faro-collect", spec.service_name),
                &format!("faro-collect.{tld}"),
                spec.service_name,
                12347,
                "",
                tls.then_some(tls_secret_name),
            ));
        }
    }

    docs.join("\n---\n") + "\n"
}

/// Composants dont l'Ingress reçoit des données de clients non connectés (OTLP des
/// applications, télémétrie des navigateurs) : jamais derrière le SSO.
const OPEN_INGEST: &[&str] = &["opentelemetry", "faro"];

fn requires_sso(id: &str) -> bool {
    !OPEN_INGEST.contains(&id)
}

/// Hôtes de la stack servis derrière oauth2-proxy (`oasys.dev/auth: sso`).
pub fn sso_hosts() -> Vec<&'static str> {
    ALL_STACK_COMPONENTS
        .iter()
        .map(|c| component_spec(*c))
        .filter(|spec| spec.ingress_port.is_some() && requires_sso(spec.id))
        .map(|spec| spec.default_host)
        .collect()
}

fn render_ingress(
    name: &str,
    host: &str,
    service: &str,
    port: u16,
    annotations: &str,
    tls_secret: Option<&str>,
) -> String {
    let tls_block = tls_secret
        .map(|secret| {
            format!("  tls:\n    - hosts:\n        - {host}\n      secretName: {secret}\n")
        })
        .unwrap_or_default();
    format!(
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: {GRAFANA_NAMESPACE}\n{annotations}spec:\n{tls_block}  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: {service}\n                port:\n                  number: {port}"
    )
}

fn render_cluster_rbac_yaml(spec: &ComponentSpec) -> String {
    let name = spec.service_name;
    let kube_state_metrics_rules = if spec.id == "kube-state-metrics" {
        r#"
  - apiGroups: ["certificates.k8s.io"]
    resources:
      - certificatesigningrequests
    verbs: ["get", "list", "watch"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources:
      - mutatingadmissionpolicies
      - mutatingadmissionpolicybindings
      - validatingadmissionpolicies
      - validatingadmissionpolicybindings
      - mutatingwebhookconfigurations
      - validatingwebhookconfigurations
    verbs: ["get", "list", "watch"]"#
    } else {
        ""
    };
    let non_resource_block = if spec.needs_non_resource_metrics {
        "\n  - nonResourceURLs:\n      - \"/metrics\"\n      - \"/metrics/cadvisor\"\n    verbs: [\"get\"]"
    } else {
        ""
    };

    format!(
        r#"apiVersion: v1
kind: ServiceAccount
metadata:
  name: {name}
  namespace: {GRAFANA_NAMESPACE}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {name}
rules:
  - apiGroups: [""]
    resources:
      - nodes
      - nodes/proxy
      - nodes/metrics
      - nodes/stats
      - services
      - endpoints
      - pods
      - pods/log
      - namespaces
      - events
      - configmaps
      - secrets
      - persistentvolumes
      - persistentvolumeclaims
      - resourcequotas
      - limitranges
      - replicationcontrollers
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources:
      - deployments
      - daemonsets
      - statefulsets
      - replicasets
    verbs: ["get", "list", "watch"]
  - apiGroups: ["batch"]
    resources:
      - jobs
      - cronjobs
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources:
      - ingresses
      - networkpolicies
    verbs: ["get", "list", "watch"]
  - apiGroups: ["autoscaling"]
    resources:
      - horizontalpodautoscalers
    verbs: ["get", "list", "watch"]
  - apiGroups: ["storage.k8s.io"]
    resources:
      - storageclasses
      - volumeattachments
    verbs: ["get", "list", "watch"]
  - apiGroups: ["coordination.k8s.io", "discovery.k8s.io", "policy", "cilium.io"]
    resources:
      - leases
      - endpointslices
      - poddisruptionbudgets
      - ciliumnetworkpolicies
    verbs: ["get", "list", "watch"]{kube_state_metrics_rules}{non_resource_block}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: {name}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: {name}
subjects:
  - kind: ServiceAccount
    name: {name}
    namespace: {GRAFANA_NAMESPACE}"#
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
            root: std::env::temp_dir().join(format!("oasys-stack-{tag}-{nanos}")),
        }
    }

    #[test]
    fn generates_build_plans_and_valid_k8s_manifests_for_all_11_components() {
        let paths = temp_paths("all");
        let build_opts = StackBuildOptions {
            version: None,
            tag: None,
            cpus: 8,
            memory: "12G".into(),
            source_dir: None,
            upstream_dockerfile: false,
            load_cluster: Some("oasys-dev".into()),
            force: false,
            refresh: false,
            no_cache_proxy: false,
        };
        let deploy_opts = StackDeployOptions {
            tld: "oasys".into(),
            image: None,
            registry: None,
            tls: true,
            with_postgres: true,
        };

        for &component in ALL_STACK_COMPONENTS {
            let plan = build_commands_for(&paths, component, &build_opts);
            let tag = plan.image_tag;
            let cmds = plan.commands;
            assert!(tag.starts_with("oasys/"));
            assert_eq!(cmds[0].0, "git");
            if component == StackComponent::Beyla {
                assert!(cmds[0].1.contains(&"--recurse-submodules".to_string()));
            }
            assert!(
                cmds.iter()
                    .any(|(bin, args)| bin == "container" && args[0] == "build")
            );

            let (_, files, _) = render_component(&paths, component, &deploy_opts, None).unwrap();
            for file in &files {
                if file.extension().is_some_and(|e| e == "yaml") {
                    let raw = fs::read_to_string(file).unwrap();
                    for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
                        let val = serde_yaml_ng::Value::deserialize(doc).unwrap_or_else(|e| {
                            panic!(
                                "Invalid YAML in {} ({}): {e}",
                                file.display(),
                                component_spec(component).id
                            )
                        });
                        assert!(val.is_mapping());
                    }
                    let id = component_spec(component).id;
                    if let Some(port) = profile_port(id)
                        && raw.contains("kind: Deployment")
                    {
                        assert!(
                            raw.contains(&format!("profiles.grafana.com/cpu.port: \"{port}\""))
                        );
                    }
                    if raw.contains("kind: Deployment") && raw.contains("subPath:") {
                        assert!(raw.contains("checksum/config: \""), "{id}");
                    }
                    if raw.contains("config.alloy: |") {
                        assert!(raw.contains("targets    = discovery.relabel.profile_pods.output"));
                        assert!(!raw.contains("prometheus.scrape"), "Prometheus scrape déjà");
                    }
                    if raw.contains("kind: Deployment") || raw.contains("kind: DaemonSet") {
                        let memory = component_memory(component_spec(component).id);
                        assert!(raw.contains(&format!("limits:\n              memory: {memory}")));
                    }
                }
            }
        }

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn rejects_local_tld_across_stack_components() {
        let paths = temp_paths("reject-local");
        let bad_opts = StackDeployOptions {
            tld: "local".into(),
            image: None,
            registry: None,
            tls: true,
            with_postgres: false,
        };
        for &component in ALL_STACK_COMPONENTS {
            assert!(render_component(&paths, component, &bad_opts, None).is_err());
        }
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn deploy_image_uses_the_registry_unless_explicit() {
        let spec = component_spec(StackComponent::Grafana);
        let mut opts = StackDeployOptions {
            tld: "oasys".into(),
            image: None,
            registry: Some("127.0.0.1:5050".into()),
            tls: true,
            with_postgres: false,
        };
        assert_eq!(
            opts.image_for(&spec),
            format!("127.0.0.1:5050/oasys/grafana:{}", spec.default_version)
        );
        opts.registry = None;
        assert_eq!(
            opts.image_for(&spec),
            format!("oasys/grafana:{}", spec.default_version)
        );
        opts.image = Some("ghcr.io/acme/grafana:1".into());
        assert_eq!(opts.image_for(&spec), "ghcr.io/acme/grafana:1");
    }

    #[test]
    fn kube_state_metrics_rbac_covers_default_collectors() {
        let yaml = render_cluster_rbac_yaml(&component_spec(StackComponent::KubeStateMetrics));
        for resource in [
            "certificatesigningrequests",
            "mutatingadmissionpolicies",
            "mutatingadmissionpolicybindings",
            "validatingadmissionpolicies",
            "validatingadmissionpolicybindings",
            "mutatingwebhookconfigurations",
            "validatingwebhookconfigurations",
        ] {
            assert!(yaml.contains(resource), "missing RBAC for {resource}");
        }

        let other = render_cluster_rbac_yaml(&component_spec(StackComponent::Alloy));
        assert!(!other.contains("certificatesigningrequests"));
    }
}
