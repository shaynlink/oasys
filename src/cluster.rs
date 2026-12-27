use crate::cache::init_cache_manifests;
use crate::internal_db::InternalDb;
use crate::kube_client::OasysKubeClient;
use crate::kube_target;
use crate::platform::{PlatformComponent, PlatformInstallOptions, install_platform};
use crate::platform_catalog::{PlatformProfile, profile_components};
use crate::stack::{ALL_STACK_COMPONENTS, StackDeployOptions, apply_component};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ClusterSpec {
    pub name: String,
    pub cpus: u32,
    pub memory: String,
    pub workers: u32,
}

/// Returns the ordered list of shell commands to bootstrap `apple/container`, `container k8s`, and Cilium.
pub fn bootstrap_commands(spec: &ClusterSpec) -> Vec<(String, Vec<String>)> {
    vec![
        ("container".into(), vec!["system".into(), "start".into()]),
        (
            "container".into(),
            vec![
                "k8s".into(),
                "create".into(),
                "--name".into(),
                spec.name.clone(),
                "--cpus".into(),
                spec.cpus.to_string(),
                "--memory".into(),
                spec.memory.clone(),
                "--workers".into(),
                spec.workers.to_string(),
                "--cni".into(),
                "NONE".into(),
            ],
        ),
        (
            "container".into(),
            vec![
                "k8s".into(),
                "write-config".into(),
                "--name".into(),
                spec.name.clone(),
            ],
        ),
        (
            "helm".into(),
            vec![
                "repo".into(),
                "add".into(),
                "cilium".into(),
                "https://helm.cilium.io/".into(),
            ],
        ),
        ("helm".into(), vec!["repo".into(), "update".into()]),
        (
            "helm".into(),
            vec![
                "upgrade".into(),
                "--install".into(),
                "cilium".into(),
                "cilium/cilium".into(),
                "--namespace".into(),
                "kube-system".into(),
                "--kube-context".into(),
                spec.name.clone(),
                "--set".into(),
                "ipam.mode=kubernetes".into(),
                "--set".into(),
                "operator.replicas=1".into(),
                "--set".into(),
                "hubble.enabled=true".into(),
                "--set".into(),
                "hubble.relay.enabled=true".into(),
            ],
        ),
    ]
}

/// Prints the cluster creation plan cleanly.
pub fn print_plan(spec: &ClusterSpec) {
    println!(
        "Plan de bootstrap Oasys (cluster '{}', {} vCPU, {} RAM, {} worker(s)):",
        spec.name, spec.cpus, spec.memory, spec.workers
    );
    for (idx, (bin, args)) in bootstrap_commands(spec).iter().enumerate() {
        println!("  {}. {} {}", idx + 1, bin, args.join(" "));
    }
}

/// Executes (or dry-runs) cluster creation, Cilium CNI, and optional internal stack bootstrap.
pub fn cluster_up(
    paths: &OasysPaths,
    spec: &ClusterSpec,
    tld: &str,
    with_internal_stack: bool,
    with_platform: bool,
    dry_run: bool,
) -> Result<()> {
    let cmds = bootstrap_commands(spec);
    if dry_run {
        print_plan(spec);
        if with_internal_stack {
            println!(
                "\nBootstrap interne automatique (oasys-platform + oasys-cache + oasys-observability):"
            );
            bootstrap_internal_stack(paths, tld, true, with_platform, Some(&spec.name), true)?;
        }
        return Ok(());
    }

    for (bin, args) in cmds {
        println!(">>> {} {}", bin, args.join(" "));
        let status = Command::new(&bin)
            .args(&args)
            .status()
            .with_context(|| format!("Exécution impossible: {bin} {}", args.join(" ")))?;
        if !status.success() {
            bail!("La commande `{bin} {}` a échoué", args.join(" "));
        }
    }
    kube_target::trust(paths, &spec.name)?;

    if with_internal_stack {
        bootstrap_internal_stack(paths, tld, true, with_platform, Some(&spec.name), false)?;
    }
    Ok(())
}

/// Deploys Oasys's internal infrastructure on top of the shared platform backends:
/// the single PostgreSQL, Valkey and zot registry first (consumed by the observability stack,
/// the package caches and projects), then the package caches, the self-built observability stack
/// (`kube-state-metrics` + Grafana + Mimir + Loki + Tempo + Pyroscope + Alloy + OpenTelemetry +
/// Beyla + Faro + Prometheus + k6) and finally the `core` platform profile.
pub fn bootstrap_internal_stack(
    paths: &OasysPaths,
    tld: &str,
    with_postgres: bool,
    with_platform: bool,
    cluster: Option<&str>,
    dry_run: bool,
) -> Result<()> {
    paths.ensure_layout()?;
    let options = PlatformInstallOptions {
        cluster: cluster.map(str::to_string),
        tld: tld.to_string(),
        ignore_budget: false,
        upgrade_requested: false,
        storage_class: crate::platform::LOCAL_PATH_STORAGE_CLASS.to_string(),
    };

    println!("Backends partagés Oasys (Postgres CNPG, Valkey, registre zot):");
    install_platform(
        paths,
        &[
            PlatformComponent::Postgres,
            PlatformComponent::Valkey,
            PlatformComponent::Zot,
        ],
        &options,
        dry_run,
    )?;

    let cache_dir = init_cache_manifests(paths, None)?;
    let cache_file = cache_dir.join("oasys-cache.yaml");
    if dry_run {
        let suffix = cluster
            .map(|context| format!(" --context {context}"))
            .unwrap_or_default();
        println!(
            "  kubectl apply --server-side -f {}{suffix}",
            cache_file.display()
        );
    } else {
        let client = OasysKubeClient::connect(cluster)?;
        for label in client.apply_yaml_file(&cache_file)? {
            println!("    applied {label}");
        }
    }

    let deploy_opts = StackDeployOptions {
        tld: tld.to_string(),
        image: None,
        registry: None,
        tls: true,
        with_postgres,
    };
    for &component in ALL_STACK_COMPONENTS {
        apply_component(paths, component, &deploy_opts, dry_run)?;
    }

    if with_platform {
        println!(
            "\nProfil plateforme `core` (storage, cert-manager, Postgres, Valkey, NATS, Dapr, OpenFeature):"
        );
        install_platform(
            paths,
            &profile_components(PlatformProfile::Core),
            &options,
            dry_run,
        )?;
    }

    let db = InternalDb::open(paths)?;
    db.record_audit("cluster_bootstrap_internal", tld)?;
    Ok(())
}

/// Deletes an Oasys Kubernetes cluster via `container k8s delete`.
pub fn cluster_down(paths: &OasysPaths, name: &str, dry_run: bool) -> Result<()> {
    let args = ["k8s", "delete", "--name", name];
    if dry_run {
        println!("container {}", args.join(" "));
        return Ok(());
    }
    let status = Command::new("container")
        .args(args)
        .status()
        .context("Exécution de `container k8s delete` impossible")?;
    if !status.success() {
        bail!("Suppression du cluster '{name}' échouée");
    }
    kube_target::forget(paths, name)
}

/// Shows `container system status` and `container k8s list` output.
pub fn cluster_status() -> Result<()> {
    for (bin, args) in [
        ("container", vec!["system", "status"]),
        ("container", vec!["k8s", "list"]),
    ] {
        println!("=== {} {} ===", bin, args.join(" "));
        match Command::new(bin).args(&args).output() {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stdout.trim().is_empty() {
                    print!("{stdout}");
                }
                if !stderr.trim().is_empty() {
                    eprint!("{stderr}");
                }
            }
            Err(e) => eprintln!("Erreur: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_plan_uses_apple_container_and_cilium_kubernetes_ipam() {
        let spec = ClusterSpec {
            name: "oasys-dev".into(),
            cpus: 6,
            memory: "12G".into(),
            workers: 0,
        };
        let cmds = bootstrap_commands(&spec);
        assert_eq!(cmds[0].0, "container");
        assert!(cmds[1].1.contains(&"--cni".into()));
        assert!(cmds[1].1.contains(&"NONE".into()));
        let cilium_cmd = &cmds.last().unwrap().1;
        assert!(cilium_cmd.contains(&"ipam.mode=kubernetes".into()));
    }
}
