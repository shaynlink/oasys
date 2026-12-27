use crate::config::Manifest;
use crate::engine::{Engine, ObserveRequest, Observers};
use crate::watch_logs::LogFilter;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

/// Where pods see the synced sources.
const WORKSPACE: &str = "/workspace";

/// Lines of each application shown when `oasys dev` starts.
const LOG_HISTORY: usize = 10;

const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".claude",
    ".env",
    ".DS_Store",
    "node_modules",
    "dist",
    "target",
];

#[derive(Debug, Clone, Copy)]
pub struct DevOptions {
    pub once: bool,
    pub sync_only: bool,
    pub poll_interval: Duration,
}

#[derive(Debug, Clone)]
struct SyncTarget {
    workload: String,
    source: PathBuf,
    destination: PathBuf,
    excludes: Vec<String>,
    /// Cache directories mounted inside the synced sources, relative to `destination`. Pods see the
    /// sources read-only and cannot create them.
    mount_points: Vec<PathBuf>,
}

pub fn run(
    engine: &dyn Engine,
    manifest: &Manifest,
    project_dir: &Path,
    options: DevOptions,
) -> Result<()> {
    let targets = sync_targets(&engine.workspace(manifest), manifest, project_dir)?;
    if targets.is_empty() {
        bail!("aucun workload ne déclare un bloc dev");
    }
    sync_all(&targets)?;
    if !options.sync_only {
        engine.apply(manifest, false)?;
    }
    if options.once {
        return Ok(());
    }

    let _running = if options.sync_only {
        None
    } else {
        Some((
            engine.forward_ports(manifest)?,
            show_logs(engine, manifest)?,
        ))
    };

    let mut previous_fingerprints = fingerprints(&targets)?;
    println!("[dev] synchronisation active; Ctrl-C arrête la copie, pas les pods");
    loop {
        thread::sleep(options.poll_interval);
        let next = fingerprints(&targets)?;
        if next != previous_fingerprints {
            sync_all(&targets)?;
            previous_fingerprints = next;
        }
    }
}

/// Prints what the applications write, until the returned runtime is dropped: a failed build is
/// visible nowhere else.
fn show_logs(engine: &dyn Engine, manifest: &Manifest) -> Result<Runtime> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("runtime Tokio")?;
    let namespace = manifest.namespace();
    let (log_sender, mut logs) = mpsc::channel(4096);
    // Only the logs matter: the first snapshot closes that channel.
    let (snapshot_sender, _) = mpsc::channel(1);
    let request = ObserveRequest {
        filter: LogFilter {
            namespaces: vec![namespace.clone()],
            sources: Vec::new(),
        },
        history: LOG_HISTORY,
        interval: Duration::from_secs(60),
    };
    let observers = Observers {
        logs: log_sender,
        snapshots: snapshot_sender,
    };
    let context = runtime.enter();
    // Showing the logs is a convenience: the synchronisation goes on without them.
    if let Err(error) = engine.observe(request, observers) {
        eprintln!("[dev] journaux indisponibles : {error:#}");
    }
    drop(context);
    let prefix = format!("{namespace}/");
    runtime.spawn(async move {
        while let Some(line) = logs.recv().await {
            let source = line.source.strip_prefix(&prefix).unwrap_or(&line.source);
            println!("{source} | {}", line.message);
        }
    });
    Ok(runtime)
}

fn sync_targets(
    workspace: &Path,
    manifest: &Manifest,
    project_dir: &Path,
) -> Result<Vec<SyncTarget>> {
    // Workloads may share a destination: each sync has to spare the mount points of all of them.
    let caches = manifest
        .workloads
        .iter()
        .filter_map(|workload| workload.dev.as_ref())
        .flat_map(|dev| &dev.caches)
        .filter_map(|cache| Path::new(&cache.mount_path).strip_prefix(WORKSPACE).ok())
        .collect::<Vec<_>>();
    let mut targets = Vec::new();
    for workload in &manifest.workloads {
        let Some(dev) = &workload.dev else { continue };
        let relative = safe_relative_path(&dev.sync)?;
        // An empty project directory stands for the current one, which `join(".")` spells out.
        let source = project_dir.join(".").join(&relative);
        if !source.is_dir() {
            bail!(
                "workload {}: dev.sync est introuvable: {}",
                workload.name,
                source.display()
            );
        }
        targets.push(SyncTarget {
            workload: workload.name.clone(),
            source,
            mount_points: caches
                .iter()
                .filter_map(|cache| cache.strip_prefix(&relative).ok())
                .filter(|cache| !cache.as_os_str().is_empty())
                .map(safe_mount_point)
                .collect::<Result<_>>()?,
            destination: workspace.join(relative),
            excludes: DEFAULT_EXCLUDES
                .iter()
                .map(|value| (*value).to_string())
                .chain(dev.ignore.iter().cloned())
                .collect(),
        });
    }
    Ok(targets)
}

fn safe_relative_path(raw: &str) -> Result<PathBuf> {
    let path = Path::new(raw);
    if path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("dev.sync doit être un chemin relatif sans '..': {raw:?}");
    }
    // `mkdir` refuses a path ending in `.` whose parent does not exist yet.
    Ok(path
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect())
}

fn safe_mount_point(path: &Path) -> Result<PathBuf> {
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("dev.caches: point de montage invalide: {}", path.display());
    }
    Ok(path.to_path_buf())
}

fn sync_all(targets: &[SyncTarget]) -> Result<()> {
    for target in targets {
        fs::create_dir_all(&target.destination).with_context(|| {
            format!(
                "Création du workspace impossible: {}",
                target.destination.display()
            )
        })?;
        let mut command = Command::new("rsync");
        command.arg("-a").arg("--delete");
        for exclude in &target.excludes {
            command.arg(format!("--exclude={exclude}"));
        }
        for mount_point in &target.mount_points {
            command.arg(format!("--exclude=/{}", mount_point.display()));
        }
        command.arg(format!("{}/", target.source.display()));
        command.arg(format!("{}/", target.destination.display()));
        let status = command
            .status()
            .with_context(|| "rsync est requis par oasys dev")?;
        if !status.success() {
            bail!("synchronisation échouée pour {}", target.workload);
        }
        for mount_point in &target.mount_points {
            let directory = target.destination.join(mount_point);
            fs::create_dir_all(&directory)
                .with_context(|| format!("Création de {} impossible", directory.display()))?;
        }
        println!("[dev] sources synchronisées: {}", target.workload);
    }
    Ok(())
}

fn fingerprints(targets: &[SyncTarget]) -> Result<BTreeMap<PathBuf, u64>> {
    let mut output = BTreeMap::new();
    for target in targets {
        fingerprint_dir(
            &target.source,
            &target.source,
            &target.excludes,
            &mut output,
        )?;
    }
    Ok(output)
}

fn fingerprint_dir(
    root: &Path,
    directory: &Path,
    excludes: &[String],
    output: &mut BTreeMap<PathBuf, u64>,
) -> Result<()> {
    for entry in fs::read_dir(directory)
        .with_context(|| format!("Lecture de {} impossible", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap_or(&path);
        if relative.components().any(|component| {
            matches!(component, Component::Normal(name) if excludes.iter().any(|exclude| name == std::ffi::OsStr::new(exclude)))
        }) {
            continue;
        }
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            fingerprint_dir(root, &path, excludes, output)?;
        } else if metadata.is_file() {
            let modified = metadata
                .modified()
                .unwrap_or(SystemTime::UNIX_EPOCH)
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            output.insert(path, metadata.len() ^ modified);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{ObserveRequest, Observers, PortForwards, ProjectPlan};
    use std::cell::Cell;
    use std::collections::BTreeSet;

    #[test]
    fn sync_paths_cannot_escape_the_project() {
        assert!(safe_relative_path(".").is_ok());
        assert!(safe_relative_path("web").is_ok());
        assert!(safe_relative_path("../outside").is_err());
        assert!(safe_relative_path("/tmp/outside").is_err());
    }

    #[test]
    fn the_first_sync_creates_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("project");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("Cargo.toml"), "").unwrap();
        let workspace = dir.path().join("hostpaths").join("demo-dev");
        let relative = safe_relative_path(".").unwrap();
        sync_all(&[SyncTarget {
            workload: "api".into(),
            source: source.join(&relative),
            destination: workspace.join(&relative),
            excludes: Vec::new(),
            mount_points: vec!["web/node_modules".into()],
        }])
        .unwrap();
        assert!(workspace.join("Cargo.toml").is_file());
        assert!(workspace.join("web/node_modules").is_dir());
    }

    /// An engine without any cluster: it records what `oasys dev` asks for.
    struct FakeEngine {
        workspace: PathBuf,
        /// Whether the sources were there when the environment was applied.
        applied_after_sync: Cell<Option<bool>>,
    }

    impl Engine for FakeEngine {
        fn plan(&self, _: &Manifest) -> Result<ProjectPlan> {
            bail!("plan inattendu")
        }

        fn apply(&self, _: &Manifest, prune: bool) -> Result<()> {
            assert!(!prune, "dev ne supprime rien");
            let synced = self.workspace.join("Cargo.toml").is_file();
            self.applied_after_sync.set(Some(synced));
            Ok(())
        }

        fn workspace(&self, _: &Manifest) -> PathBuf {
            self.workspace.clone()
        }

        fn forward_ports(&self, _: &Manifest) -> Result<PortForwards> {
            bail!("ports inattendus")
        }

        fn reload_secrets(&self, _: &Manifest, _: &BTreeSet<&str>) -> Result<()> {
            bail!("secrets inattendus")
        }

        fn observe(&self, _: ObserveRequest, _: Observers) -> Result<()> {
            bail!("observation inattendue")
        }
    }

    #[test]
    fn dev_runs_on_any_engine_and_syncs_before_applying() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("project");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("Cargo.toml"), "").unwrap();
        let manifest = Manifest::from_hcl(
            r#"
project "demo" {
  environment = "dev"
  domain      = "demo.test"
}
app "api" {
  image = "example/api"
  port  = 8080
  dev {
    sync = "."
    run  = ["true"]
  }
}
"#,
        )
        .unwrap();
        for (sync_only, applied) in [(true, None), (false, Some(true))] {
            let engine = FakeEngine {
                workspace: dir.path().join(format!("workspace-{sync_only}")),
                applied_after_sync: Cell::new(None),
            };
            let options = DevOptions {
                once: true,
                sync_only,
                poll_interval: Duration::ZERO,
            };
            run(&engine, &manifest, &source, options).unwrap();
            assert!(engine.workspace.join("Cargo.toml").is_file());
            assert_eq!(engine.applied_after_sync.get(), applied);
        }
    }

    #[test]
    fn a_manifest_in_the_current_directory_syncs_that_directory() {
        let manifest: Manifest = serde_yaml_ng::from_str(
            r#"
version: v1
project: demo
environment: dev
domain: { host: demo, tld: test }
network: { mode: local }
workloads:
  - name: api
    image: example/api
    port: 8080
    dev:
      sync: "."
      run: ["true"]
      caches:
        - { name: build, mount_path: /cache }
        - { name: packages, mount_path: /workspace/web/node_modules }
"#,
        )
        .unwrap();
        let workspace = Path::new("/oasys/demo-dev");
        let targets = sync_targets(workspace, &manifest, Path::new("")).unwrap();
        assert!(targets[0].source.is_dir());
        assert_eq!(targets[0].destination, workspace);
        assert_eq!(targets[0].mount_points, [Path::new("web/node_modules")]);
    }

    #[test]
    fn local_only_bindings_are_derived_from_the_manifest() {
        let manifest: Manifest = serde_yaml_ng::from_str(
            r#"
version: v1
project: demo
environment: dev
domain: { host: demo, tld: test }
network:
  mode: local
  local:
    enabled: true
    expose_ports:
      - { service: api, host_port: 18081, target_port: 8081 }
workloads:
  - { name: api, image: example/api, port: 8080, ports: [8081] }
"#,
        )
        .unwrap();
        manifest.validate().unwrap();
        assert_eq!(
            manifest.network.local.unwrap().expose_ports[0].host_port,
            18081
        );
    }
}
