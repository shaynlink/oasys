//! Watches project resources without broad, cross-namespace side effects.

use crate::config::Manifest;
use crate::kube_client::OasysKubeClient;
use crate::render::render_project_secrets;
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Watches the project's pods and prints only state changes.
pub fn watch_workloads(
    paths: &OasysPaths,
    manifest: &Manifest,
    poll_interval: Duration,
) -> Result<()> {
    let client =
        OasysKubeClient::connect_kubeconfig(&paths.root.join("cri/kubeconfig"), "oasys-cri")?;
    let mut previous = workload_snapshot(&client, manifest)?;
    print_workloads(&previous);
    println!("[watch] surveillance active; Ctrl-C arrête la surveillance");
    loop {
        thread::sleep(poll_interval);
        let next = workload_snapshot(&client, manifest)?;
        if next != previous {
            print_workloads(&next);
            previous = next;
        }
    }
}

fn workload_snapshot(
    client: &OasysKubeClient,
    manifest: &Manifest,
) -> Result<BTreeMap<String, String>> {
    client
        .list_pods(&manifest.namespace())?
        .into_iter()
        .map(|pod| {
            Ok((
                pod.name,
                format!(
                    "{} {}/{} restarts={}",
                    pod.phase, pod.ready_containers, pod.total_containers, pod.restarts
                ),
            ))
        })
        .collect()
}

fn print_workloads(snapshot: &BTreeMap<String, String>) {
    if snapshot.is_empty() {
        println!("[watch] aucun pod dans le namespace");
    }
    for (name, status) in snapshot {
        println!("[watch] {name}: {status}");
    }
}

pub fn watch_secrets(
    paths: &OasysPaths,
    manifest: &Manifest,
    poll_interval: Duration,
) -> Result<()> {
    let mut fingerprints = secret_fingerprints(manifest)?;
    println!("[watch secrets] surveillance active; Ctrl-C arrête la surveillance");
    loop {
        thread::sleep(poll_interval);
        let next = secret_fingerprints(manifest)?;
        let changed = changed_secrets(&fingerprints, &next);
        if !changed.is_empty() {
            sync_changed_secrets(paths, manifest, &changed)?;
            println!("[watch secrets] mis à jour: {}", changed.join(", "));
            fingerprints = next;
        }
    }
}

fn secret_fingerprints(manifest: &Manifest) -> Result<BTreeMap<String, String>> {
    manifest
        .secrets
        .iter()
        .filter_map(|secret| {
            secret
                .env_file_path()
                .map(|path| (secret.name.clone(), path))
        })
        .map(|(name, path)| {
            let bytes = fs::read(&path).with_context(|| {
                format!("Lecture du secret {} impossible: {}", name, path.display())
            })?;
            Ok((name, format!("{:x}", Sha256::digest(bytes))))
        })
        .collect()
}

fn changed_secrets(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<String> {
    after
        .iter()
        .filter(|(name, fingerprint)| before.get(*name) != Some(*fingerprint))
        .map(|(name, _)| name.clone())
        .collect()
}

fn sync_changed_secrets(paths: &OasysPaths, manifest: &Manifest, changed: &[String]) -> Result<()> {
    let changed = changed.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let client =
        OasysKubeClient::connect_kubeconfig(&paths.root.join("cri/kubeconfig"), "oasys-cri")?;
    for (name, yaml) in render_project_secrets(paths, manifest)? {
        if changed.contains(name.as_str()) {
            client.apply_yaml_str(&yaml)?;
        }
    }
    let marker = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string();
    for workload in &manifest.workloads {
        if workload.env_from.iter().any(|reference| {
            changed.contains(reference.strip_prefix("secret.").unwrap_or(reference))
        }) {
            client.restart_deployment(&manifest.namespace(), &workload.name, &marker)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_only_secrets_with_changed_source_material() {
        let before = BTreeMap::from([("app".into(), "one".into()), ("mail".into(), "two".into())]);
        let after = BTreeMap::from([("app".into(), "new".into()), ("mail".into(), "two".into())]);
        assert_eq!(changed_secrets(&before, &after), ["app"]);
    }
}
