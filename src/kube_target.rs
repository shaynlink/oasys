//! Which cluster project environments may touch.
//!
//! A kubeconfig often lists clusters that have nothing to do with Oasys, production included.
//! Before anything is sent, the current context must lead to the cluster of `oasys cri`, or to one
//! recorded by `oasys cluster up` or `oasys cluster trust`. A cluster is recognised by its address
//! and certificate authority: a context name proves nothing.

use crate::cri_infra::CriLayout;
use crate::internal_db::{InternalDb, SPACE_PLATFORM_META};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use base64::Engine;
use kube::config::Kubeconfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ClusterIdentity {
    server: String,
    /// SHA-256 of the certificate authority; absent when the system's own are used.
    authority: Option<String>,
}

/// Current kubeconfig context, once known to lead to an Oasys cluster. Writes nothing.
pub fn project_context(paths: &OasysPaths) -> Result<String> {
    let kubeconfig = Kubeconfig::read().context("lecture du kubeconfig impossible")?;
    let own = own_kubeconfig(paths)?;
    let trusted = match InternalDb::snapshot(paths)? {
        Some(db) => trusted_clusters(&db)?,
        None => Vec::new(),
    };
    checked_context(paths, &kubeconfig, own.as_ref(), &trusted)
}

fn checked_context(
    paths: &OasysPaths,
    kubeconfig: &Kubeconfig,
    own: Option<&Kubeconfig>,
    trusted: &[ClusterIdentity],
) -> Result<String> {
    let export = format!(
        "export KUBECONFIG={}",
        CriLayout::new(paths).kubeconfig().display()
    );
    let Some(context) = kubeconfig
        .current_context
        .clone()
        .filter(|context| !context.is_empty())
    else {
        bail!("aucun contexte Kubernetes courant — pour le cluster `oasys cri` : {export}");
    };
    let current = identity(kubeconfig, &context)?;
    let own = match own {
        Some(own) => Some(identity(
            own,
            own.current_context.as_deref().unwrap_or_default(),
        )?),
        None => None,
    };
    if own.as_ref() == Some(&current) || trusted.contains(&current) {
        return Ok(context);
    }
    bail!(
        "le contexte Kubernetes courant « {context} » ({}) n'est pas un cluster Oasys connu : \
         rien ne lui a été envoyé.\n  \
         Pour viser le cluster `oasys cri` : {export}\n  \
         Si tu as créé celui-ci pour Oasys : oasys cluster trust {context}",
        current.server
    )
}

/// Records the cluster behind a context as one environments may be applied to.
pub fn trust(paths: &OasysPaths, context: &str) -> Result<String> {
    let kubeconfig = Kubeconfig::read().context("lecture du kubeconfig impossible")?;
    let identity = identity(&kubeconfig, context)?;
    let db = InternalDb::open(paths)?;
    db.put_json(SPACE_PLATFORM_META, &trust_key(context), &identity)?;
    db.record_audit("cluster_trust", context)?;
    Ok(identity.server)
}

/// Forgets a cluster recorded by [`trust`]; unknown names are not an error.
pub fn forget(paths: &OasysPaths, context: &str) -> Result<()> {
    InternalDb::open(paths)?.delete_json(SPACE_PLATFORM_META, &trust_key(context))?;
    Ok(())
}

const TRUST_PREFIX: &str = "trusted_cluster/";

fn trust_key(context: &str) -> String {
    format!("{TRUST_PREFIX}{context}")
}

fn trusted_clusters(db: &InternalDb) -> Result<Vec<ClusterIdentity>> {
    db.scan_raw(SPACE_PLATFORM_META)?
        .into_iter()
        .filter(|(key, _)| key.starts_with(TRUST_PREFIX))
        .map(|(key, value)| {
            serde_json::from_value(value).with_context(|| format!("{key} illisible dans LiliaDB"))
        })
        .collect()
}

fn own_kubeconfig(paths: &OasysPaths) -> Result<Option<Kubeconfig>> {
    let path = CriLayout::new(paths).kubeconfig();
    path.exists()
        .then(|| {
            Kubeconfig::read_from(&path)
                .with_context(|| format!("lecture de {} impossible", path.display()))
        })
        .transpose()
}

fn identity(kubeconfig: &Kubeconfig, context: &str) -> Result<ClusterIdentity> {
    let cluster = kubeconfig
        .contexts
        .iter()
        .find(|named| named.name == context)
        .and_then(|named| named.context.as_ref())
        .and_then(|found| {
            kubeconfig
                .clusters
                .iter()
                .find(|named| named.name == found.cluster)
        })
        .and_then(|named| named.cluster.as_ref())
        .with_context(|| format!("contexte « {context} » absent du kubeconfig"))?;
    let server = cluster
        .server
        .as_deref()
        .with_context(|| format!("contexte « {context} » sans adresse de serveur"))?
        .trim_end_matches('/')
        .to_string();
    let authority = match (
        &cluster.certificate_authority_data,
        &cluster.certificate_authority,
    ) {
        (Some(data), _) => Some(
            base64::engine::general_purpose::STANDARD
                .decode(data.trim())
                .with_context(|| format!("autorité de certification de « {context} » invalide"))?,
        ),
        (None, Some(path)) => {
            Some(fs::read(path).with_context(|| format!("lecture de {path} impossible"))?)
        }
        (None, None) => None,
    };
    Ok(ClusterIdentity {
        server,
        authority: authority.map(|pem| format!("{:x}", Sha256::digest(pem.trim_ascii()))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn kubeconfig(context: &str, server: &str, authority: &str) -> Kubeconfig {
        let authority = base64::engine::general_purpose::STANDARD.encode(authority);
        serde_json::from_value(serde_json::json!({
            "current-context": context,
            "clusters": [{ "name": "c", "cluster": {
                "server": server, "certificate-authority-data": authority,
            }}],
            "contexts": [{ "name": context, "context": { "cluster": "c", "user": "u" } }],
        }))
        .unwrap()
    }

    fn check(current: &Kubeconfig, trusted: &[ClusterIdentity]) -> Result<String> {
        let paths = OasysPaths {
            root: PathBuf::from("/oasys"),
        };
        let own = kubeconfig("oasys-cri", "https://10.0.0.1:6443", "oasys-ca");
        checked_context(&paths, current, Some(&own), trusted)
    }

    #[test]
    fn a_cluster_is_recognised_by_address_and_authority_not_by_name() {
        // The SSO kubeconfig names the same cluster differently.
        let sso = kubeconfig("oasys-sso", "https://10.0.0.1:6443/", "oasys-ca\n");
        assert_eq!(check(&sso, &[]).unwrap(), "oasys-sso");

        for (server, authority) in [
            ("https://prod.example.com", "prod-ca"),
            ("https://10.0.0.1:6443", "prod-ca"),
            ("https://prod.example.com", "oasys-ca"),
        ] {
            let error = check(&kubeconfig("oasys-cri", server, authority), &[])
                .unwrap_err()
                .to_string();
            assert!(error.contains(server), "{error}");
            assert!(
                error.contains("export KUBECONFIG=/oasys/cri/kubeconfig"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_trusted_cluster_is_accepted_until_it_is_replaced() {
        let dev = kubeconfig("oasys-dev", "https://127.0.0.1:6445", "dev-ca");
        let trusted = [identity(&dev, "oasys-dev").unwrap()];
        assert_eq!(check(&dev, &trusted).unwrap(), "oasys-dev");
        let other = kubeconfig("oasys-dev", "https://127.0.0.1:6445", "other-ca");
        assert!(check(&other, &trusted).is_err());
    }

    #[test]
    fn a_missing_context_is_an_error() {
        assert!(check(&Kubeconfig::default(), &[]).is_err());
        let mut dangling = kubeconfig("dev", "https://127.0.0.1:6445", "ca");
        dangling.current_context = Some("gone".into());
        assert!(check(&dangling, &[]).is_err());
    }
}
