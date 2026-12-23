//! Reloads the secrets a project imports from env files, without cross-namespace side effects.

use crate::config::Manifest;
use crate::engine::Engine;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::Duration;

pub fn watch_secrets(
    engine: &dyn Engine,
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
            engine.reload_secrets(manifest, &changed.iter().map(String::as_str).collect())?;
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
