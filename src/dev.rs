use crate::config::Manifest;
use crate::render::apply_environment;
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};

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
        apply_environment(paths, manifest, false)?;
    }
    if options.once {
        return Ok(());
    }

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
    let mut targets = Vec::new();
    for workload in &manifest.workloads {
        let Some(dev) = &workload.dev else { continue };
        let relative = safe_relative_path(&dev.sync)?;
        let source = project_dir.join(&relative);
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
        command.arg(format!("{}/", target.source.display()));
        command.arg(format!("{}/", target.destination.display()));
        let status = command
            .status()
            .with_context(|| "rsync est requis par oasys dev")?;
        if !status.success() {
            bail!("synchronisation échouée pour {}", target.workload);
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
}
