use crate::error::{CriError, Result};
use crate::runtime::{Runtime, now_ns};
use base64::Engine;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_image::{ImageRecord, ImageReference, RegistryAuth};
use std::collections::HashMap;

/// Identifiants transmis par le kubelet (`AuthConfig`).
pub fn registry_auth(auth: Option<&cri::AuthConfig>) -> RegistryAuth {
    let Some(auth) = auth else {
        return RegistryAuth::Anonymous;
    };
    if !auth.username.is_empty() {
        return RegistryAuth::Basic(auth.username.clone(), auth.password.clone());
    }
    if !auth.auth.is_empty()
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&auth.auth)
        && let Ok(text) = String::from_utf8(decoded)
        && let Some((user, password)) = text.split_once(':')
    {
        return RegistryAuth::Basic(user.into(), password.into());
    }
    if !auth.registry_token.is_empty() {
        return RegistryAuth::Bearer(auth.registry_token.clone());
    }
    RegistryAuth::Anonymous
}

pub(crate) fn to_cri_image(record: &ImageRecord) -> cri::Image {
    let user = record.config.user.split(':').next().unwrap_or_default();
    let (uid, username) = match user.parse::<i64>() {
        Ok(uid) => (Some(cri::Int64Value { value: uid }), String::new()),
        Err(_) => (None, user.to_string()),
    };
    cri::Image {
        id: record.id.clone(),
        repo_tags: record.repo_tags.clone(),
        repo_digests: record.repo_digests.clone(),
        size: record.size_bytes,
        uid,
        username,
        spec: Some(cri::ImageSpec {
            image: record.id.clone(),
            ..Default::default()
        }),
        pinned: false,
    }
}

impl Runtime {
    pub fn list_images(&self, filter: Option<cri::ImageFilter>) -> Result<Vec<cri::Image>> {
        let wanted = filter
            .and_then(|f| f.image)
            .map(|i| i.image)
            .filter(|i| !i.is_empty());
        let records = match wanted {
            Some(image) => self.images.resolve(&image)?.into_iter().collect(),
            None => self.images.list()?,
        };
        Ok(records.iter().map(to_cri_image).collect())
    }

    pub fn image_status(
        &self,
        spec: Option<cri::ImageSpec>,
        verbose: bool,
    ) -> Result<cri::ImageStatusResponse> {
        let image = spec.map(|s| s.image).unwrap_or_default();
        let Some(record) = self.images.resolve(&image)? else {
            return Ok(cri::ImageStatusResponse::default());
        };
        let mut info = HashMap::new();
        if verbose {
            let detail = serde_json::json!({
                "architecture": record.architecture,
                "rosetta": record.needs_rosetta(),
                "manifestDigest": record.manifest_digest,
                "layers": record.layers.iter().map(|l| &l.digest).collect::<Vec<_>>(),
                "config": record.config,
            });
            info.insert("info".to_string(), detail.to_string());
        }
        Ok(cri::ImageStatusResponse {
            image: Some(to_cri_image(&record)),
            info,
        })
    }

    pub async fn pull_image(
        &self,
        spec: Option<cri::ImageSpec>,
        auth: Option<cri::AuthConfig>,
    ) -> Result<String> {
        let image = spec.map(|s| s.image).unwrap_or_default();
        let reference = ImageReference::parse(&image)?;
        let record = self
            .puller
            .pull(&reference, &registry_auth(auth.as_ref()))
            .await?;
        tracing::info!(image = %reference, id = %record.id, arch = %record.architecture, "image téléchargée");
        Ok(record.id)
    }

    pub fn remove_image(&self, spec: Option<cri::ImageSpec>) -> Result<()> {
        let image = spec.map(|s| s.image).unwrap_or_default();
        let Some(record) = self.images.resolve(&image)? else {
            return Ok(());
        };
        let in_use = self
            .state
            .containers()?
            .into_iter()
            .any(|c| c.image_id == record.id);
        if in_use {
            return Err(CriError::FailedPrecondition(format!(
                "image {image} utilisée par un conteneur"
            )));
        }
        self.images.remove(&record.id)?;
        Ok(())
    }

    pub fn image_fs_info(&self) -> Result<cri::ImageFsInfoResponse> {
        let (bytes, inodes) = self.images.usage()?;
        let usage = cri::FilesystemUsage {
            timestamp: now_ns(),
            // Le kubelet mesure ce point de montage dans la node-vm (son disque ext4, image fs
            // non dédié) : la capacité vue par son GC d'images n'est pas celle du store APFS.
            fs_id: Some(cri::FilesystemIdentifier {
                mountpoint: crate::config::GUEST_KUBELET_ROOT.into(),
            }),
            used_bytes: Some(cri::UInt64Value { value: bytes }),
            inodes_used: Some(cri::UInt64Value { value: inodes }),
        };
        Ok(cri::ImageFsInfoResponse {
            image_filesystems: vec![usage.clone()],
            container_filesystems: vec![usage],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubelet_auth_variants() {
        assert!(matches!(registry_auth(None), RegistryAuth::Anonymous));
        let basic = cri::AuthConfig {
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        assert!(
            matches!(registry_auth(Some(&basic)), RegistryAuth::Basic(u, p) if u == "u" && p == "p")
        );
        let encoded = cri::AuthConfig {
            auth: base64::engine::general_purpose::STANDARD.encode("x:y"),
            ..Default::default()
        };
        assert!(
            matches!(registry_auth(Some(&encoded)), RegistryAuth::Basic(u, p) if u == "x" && p == "y")
        );
        let token = cri::AuthConfig {
            registry_token: "t".into(),
            ..Default::default()
        };
        assert!(matches!(registry_auth(Some(&token)), RegistryAuth::Bearer(t) if t == "t"));
    }
}
