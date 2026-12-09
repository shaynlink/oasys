use crate::error::{ImageError, Result, io};
use crate::reference::ImageReference;
use crate::store::{ImageRecord, ImageStore, LayerRecord, RuntimeConfig};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::manifest::ImageIndexEntry;
use oci_client::secrets::RegistryAuth;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Préfère linux/arm64 (natif Apple Silicon), sinon linux/amd64 (exécuté via Rosetta).
pub fn arm64_then_amd64(manifests: &[ImageIndexEntry]) -> Option<String> {
    let find = |arch: &str| {
        manifests.iter().find(|entry| {
            entry
                .platform
                .as_ref()
                .is_some_and(|p| p.os.to_string() == "linux" && p.architecture.to_string() == arch)
        })
    };
    find("arm64")
        .or_else(|| find("amd64"))
        .map(|entry| entry.digest.clone())
}

#[derive(Deserialize)]
struct OciConfig {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    config: Option<OciRuntime>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct OciRuntime {
    #[serde(default)]
    entrypoint: Option<Vec<String>>,
    #[serde(default)]
    cmd: Option<Vec<String>>,
    #[serde(default)]
    env: Option<Vec<String>>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    stop_signal: Option<String>,
}

/// (architecture, OS, configuration d'exécution) de la config OCI.
pub(crate) fn parse_config(raw: &str) -> Result<(String, String, RuntimeConfig)> {
    let parsed: OciConfig = serde_json::from_str(raw)?;
    let runtime = parsed.config.unwrap_or_default();
    Ok((
        parsed.architecture,
        if parsed.os.is_empty() {
            "linux".into()
        } else {
            parsed.os
        },
        RuntimeConfig {
            entrypoint: runtime.entrypoint.unwrap_or_default(),
            cmd: runtime.cmd.unwrap_or_default(),
            env: runtime.env.unwrap_or_default(),
            working_dir: runtime.working_dir.unwrap_or_default(),
            user: runtime.user.unwrap_or_default(),
            exposed_ports: runtime
                .exposed_ports
                .unwrap_or_default()
                .into_keys()
                .collect(),
            labels: runtime.labels.unwrap_or_default(),
            stop_signal: runtime.stop_signal.unwrap_or_default(),
        },
    ))
}

/// Télécharge des images dans le store, via le miroir zot local s'il est configuré.
pub struct Puller {
    store: ImageStore,
    upstream: oci_client::Client,
    mirror: Option<(String, oci_client::Client)>,
}

fn client(protocol: ClientProtocol) -> oci_client::Client {
    oci_client::Client::new(ClientConfig {
        protocol,
        platform_resolver: Some(Box::new(arm64_then_amd64)),
        ..Default::default()
    })
}

impl Puller {
    /// `mirror` : `hôte:port` du cache zot servi en HTTP (ex. `127.0.0.1:5050`). Les images
    /// poussées directement sur ce registre (VM invitées d'`oasys cri`) sont aussi lues en HTTP.
    pub fn new(store: ImageStore, mirror: Option<String>) -> Self {
        let insecure: Vec<String> = mirror.iter().cloned().collect();
        let mirror = mirror.map(|m| (m.clone(), client(ClientProtocol::HttpsExcept(vec![m]))));
        Self {
            store,
            upstream: client(ClientProtocol::HttpsExcept(insecure)),
            mirror,
        }
    }

    pub fn store(&self) -> &ImageStore {
        &self.store
    }

    /// Télécharge l'image (manifest, config, couches manquantes) et l'enregistre.
    pub async fn pull(
        &self,
        reference: &ImageReference,
        auth: &RegistryAuth,
    ) -> Result<ImageRecord> {
        if let Some((host, mirror)) = &self.mirror
            && let Some(mirrored) = reference.via_mirror(host)
            && let Ok(record) = self
                .pull_from(mirror, &mirrored, reference, &RegistryAuth::Anonymous)
                .await
        {
            return Ok(record);
        }
        self.pull_from(&self.upstream, reference, reference, auth)
            .await
    }

    async fn pull_from(
        &self,
        client: &oci_client::Client,
        source: &ImageReference,
        named: &ImageReference,
        auth: &RegistryAuth,
    ) -> Result<ImageRecord> {
        let oci_ref = source.to_oci();
        let (manifest, manifest_digest, config_raw, _list_digest) = client
            .pull_manifest_and_config_and_list_digest(&oci_ref, auth)
            .await?;
        let (architecture, os, config) = parse_config(&config_raw)?;
        let media_types: Vec<&str> = manifest
            .layers
            .iter()
            .map(|l| l.media_type.as_str())
            .collect();
        let vm_image = crate::vm_image::is_vm_image(&media_types);
        let supported = match os.as_str() {
            "linux" => architecture == "arm64" || architecture == "amd64",
            // Images de VM (Tart) et images de conteneur Darwin (runtime sans VM, ADR-012).
            "darwin" | "windows" => architecture == "arm64",
            _ => false,
        };
        if !supported || (os == "windows" && !vm_image) {
            return Err(ImageError::UnsupportedPlatform(named.canonical()));
        }
        let config_digest = manifest.config.digest.clone();
        if !self.store.has_blob(&config_digest)? {
            self.store
                .write_blob(&config_digest, config_raw.as_bytes())
                .await?;
        }
        let mut layers = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            if !self.store.has_blob(&layer.digest)? {
                let hex = crate::store::digest_hex(&layer.digest)?;
                let temp = self.store.temp_path(hex);
                let file = tokio::fs::File::create(&temp).await.map_err(io(&temp))?;
                client.pull_blob(&oci_ref, layer, file).await?;
                self.store.commit_blob(&temp, &layer.digest).await?;
            }
            layers.push(LayerRecord {
                digest: layer.digest.clone(),
                media_type: layer.media_type.clone(),
                size: u64::try_from(layer.size).unwrap_or(0),
                annotations: layer.annotations.clone().unwrap_or_default(),
            });
        }
        let vm = if vm_image {
            let config_layer = self.store.blob_path(&layers[0].digest)?;
            let raw = std::fs::read(&config_layer).map_err(io(&config_layer))?;
            Some(crate::vm_image::describe(&layers, &raw)?)
        } else {
            None
        };
        let previous = self.store.resolve(&config_digest)?;
        let mut repo_tags = previous
            .as_ref()
            .map(|p| p.repo_tags.clone())
            .unwrap_or_default();
        let mut repo_digests = previous
            .as_ref()
            .map(|p| p.repo_digests.clone())
            .unwrap_or_default();
        if let Some(tag) = named.repo_tag()
            && !repo_tags.contains(&tag)
        {
            repo_tags.push(tag);
        }
        let digest = named.repo_digest(&manifest_digest);
        if !repo_digests.contains(&digest) {
            repo_digests.push(digest);
        }
        let record = ImageRecord {
            id: config_digest,
            repo_tags,
            repo_digests,
            manifest_digest,
            size_bytes: layers.iter().map(|l| l.size).sum(),
            layers,
            config,
            architecture,
            os,
            vm,
            pulled_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        };
        self.store.retag(&record)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_config_is_extracted_from_oci_config() {
        let raw = r#"{"architecture":"arm64","os":"linux","config":{"Entrypoint":["/docker-entrypoint.sh"],
            "Cmd":["nginx","-g","daemon off;"],"Env":["PATH=/usr/bin"],"WorkingDir":"/srv","User":"101",
            "ExposedPorts":{"80/tcp":{}},"Labels":{"maintainer":"x"},"StopSignal":"SIGQUIT"}}"#;
        let (arch, os, config) = parse_config(raw).expect("config");
        assert_eq!(os, "linux");
        assert_eq!(arch, "arm64");
        assert_eq!(config.entrypoint, ["/docker-entrypoint.sh"]);
        assert_eq!(config.cmd, ["nginx", "-g", "daemon off;"]);
        assert_eq!(config.working_dir, "/srv");
        assert_eq!(config.user, "101");
        assert_eq!(config.exposed_ports, ["80/tcp"]);
        assert_eq!(config.stop_signal, "SIGQUIT");
        let (_, _, empty) = parse_config(r#"{"architecture":"amd64"}"#).expect("minimal");
        assert!(empty.cmd.is_empty());
    }

    #[test]
    fn index_resolution_prefers_arm64() {
        let entry = |arch: &str, digest: &str| -> ImageIndexEntry {
            serde_json::from_value(serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest,
                "size": 1,
                "platform": {"architecture": arch, "os": "linux"}
            }))
            .expect("entry")
        };
        let both = [entry("amd64", "sha256:amd"), entry("arm64", "sha256:arm")];
        assert_eq!(arm64_then_amd64(&both).as_deref(), Some("sha256:arm"));
        let amd_only = [entry("amd64", "sha256:amd"), entry("s390x", "sha256:z")];
        assert_eq!(arm64_then_amd64(&amd_only).as_deref(), Some("sha256:amd"));
        assert_eq!(arm64_then_amd64(&[entry("ppc64le", "sha256:p")]), None);
    }
}
