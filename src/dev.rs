use crate::config::Manifest;
use crate::reconcile;
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, SystemTime};

/// Where pods see the synced sources.
const WORKSPACE: &str = "/workspace";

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

/// Foreground `kubectl port-forward` children kept alive while `oasys dev`
/// runs. Local bindings are explicit in the manifest and never become ingress
/// routes or tunnel candidates by themselves.
struct LocalPortForwards(Vec<Child>);

impl Drop for LocalPortForwards {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn run(
    paths: &OasysPaths,
    manifest: &Manifest,
    project_dir: &Path,
    options: DevOptions,
) -> Result<()> {
    let targets = sync_targets(paths, manifest, project_dir)?;
    if targets.is_empty() {
        bail!("aucun workload ne déclare un bloc dev");
    }
    sync_all(&targets)?;
    if !options.sync_only {
        reconcile::apply(paths, manifest, false)?;
    }
    if options.once {
        return Ok(());
    }

    let _port_forwards = if options.sync_only {
        None
    } else {
        Some(start_local_port_forwards(paths, manifest)?)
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

fn start_local_port_forwards(paths: &OasysPaths, manifest: &Manifest) -> Result<LocalPortForwards> {
    let Some(local) = &manifest.network.local else {
        return Ok(LocalPortForwards(Vec::new()));
    };
    if !local.enabled {
        return Ok(LocalPortForwards(Vec::new()));
    }
    let kubeconfig = paths.root.join("cri").join("kubeconfig");
    let mut children = Vec::new();
    for port in &local.expose_ports {
        let mapping = format!("{}:{}", port.host_port, port.target_port);
        let child = Command::new("kubectl")
            .env("KUBECONFIG", &kubeconfig)
            .args([
                "-n",
                &manifest.namespace(),
                "port-forward",
                "--address",
                "127.0.0.1",
                &format!("svc/{}", port.service),
                &mapping,
            ])
            .spawn()
            .with_context(|| {
                format!(
                    "impossible d'ouvrir le port local 127.0.0.1:{} vers {}/{}",
                    port.host_port, port.service, port.target_port
                )
            })?;
        println!(
            "[dev] local uniquement: http://127.0.0.1:{} -> {}/{}",
            port.host_port, port.service, port.target_port
        );
        children.push(child);
    }
    Ok(LocalPortForwards(children))
}

fn sync_targets(
    paths: &OasysPaths,
    manifest: &Manifest,
    project_dir: &Path,
) -> Result<Vec<SyncTarget>> {
    let workspace = paths
        .root
        .join("cri")
        .join("hostpaths")
        .join(manifest.namespace());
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
                "Création du workspace CRI impossible: {}",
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
        let paths = OasysPaths {
            root: PathBuf::from("/oasys"),
        };
        let targets = sync_targets(&paths, &manifest, Path::new("")).unwrap();
        assert!(targets[0].source.is_dir());
        assert_eq!(
            targets[0].destination,
            Path::new("/oasys/cri/hostpaths/demo-dev")
        );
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
