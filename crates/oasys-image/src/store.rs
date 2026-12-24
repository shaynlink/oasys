use crate::error::{ImageError, Result, io};
use crate::reference::ImageReference;
use oasys_cri_state::{CriStore, SPACE_IMAGES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

/// Couche d'image (blob compressé dans le store).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerRecord {
    pub digest: String,
    pub media_type: String,
    pub size: u64,
    /// Annotations OCI de la couche (tailles décompressées des disques de VM Tart).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Configuration d'exécution issue de la config OCI de l'image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
    pub user: String,
    pub exposed_ports: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub stop_signal: String,
}

/// Utilisateur déclaré par une image. `name` : nom à résoudre dans `/etc/passwd` du rootfs, vide
/// si l'image donne un identifiant numérique.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageUser {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
}

impl RuntimeConfig {
    /// Ligne de commande : `command` remplace l'ENTRYPOINT (et ignore le CMD de l'image), `args`
    /// remplace le CMD.
    pub fn command(&self, command: &[String], args: &[String]) -> Vec<String> {
        let mut out = if command.is_empty() {
            self.entrypoint.clone()
        } else {
            command.to_vec()
        };
        if !args.is_empty() {
            out.extend(args.iter().cloned());
        } else if command.is_empty() {
            out.extend(self.cmd.iter().cloned());
        }
        out
    }

    /// Environnement `CLÉ=valeur` de l'image, surchargé clé par clé ; `PATH` est toujours défini.
    pub fn environment(
        &self,
        overrides: impl IntoIterator<Item = (String, String)>,
    ) -> Vec<String> {
        let mut out: Vec<(String, String)> = self
            .env
            .iter()
            .map(|kv| match kv.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (kv.clone(), String::new()),
            })
            .collect();
        for (key, value) in overrides {
            match out.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 = value,
                None => out.push((key, value)),
            }
        }
        if !out.iter().any(|(k, _)| k == "PATH") {
            out.push((
                "PATH".into(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            ));
        }
        out.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
    }

    /// `USER` de l'image : `uid[:gid]`, ou un nom.
    pub fn user(&self) -> ImageUser {
        let (user, group) = match self.user.split_once(':') {
            Some((user, group)) => (user, group),
            None => (self.user.as_str(), ""),
        };
        let uid = user.parse();
        ImageUser {
            gid: group.parse().unwrap_or(0),
            name: match uid {
                Err(_) if !user.is_empty() => self.user.clone(),
                _ => String::new(),
            },
            uid: uid.unwrap_or(0),
        }
    }

    /// Numéro du `STOPSIGNAL` de l'image, SIGTERM par défaut.
    pub fn stop_signal(&self) -> i32 {
        let name = self.stop_signal.trim_start_matches("SIG");
        if let Ok(number) = name.parse::<i32>() {
            return number;
        }
        match name {
            "HUP" => 1,
            "INT" => 2,
            "QUIT" => 3,
            "KILL" => 9,
            "USR1" => 10,
            "USR2" => 12,
            "WINCH" => 28,
            "PWR" => 30,
            _ => 15,
        }
    }
}

/// Image connue du store. `id` = digest de la config (identifiant CRI de l'image).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub repo_digests: Vec<String>,
    pub manifest_digest: String,
    pub layers: Vec<LayerRecord>,
    pub config: RuntimeConfig,
    pub architecture: String,
    /// OS de la config OCI : `linux` (conteneur), `darwin` ou `windows` (image de VM).
    #[serde(default = "linux")]
    pub os: String,
    /// Image de VM au format Tart (ADR-010), `None` pour une image de conteneur.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<crate::vm_image::VmImageInfo>,
    pub size_bytes: u64,
    pub pulled_at_ms: u64,
}

fn linux() -> String {
    "linux".into()
}

impl ImageRecord {
    /// Image amd64 exécutée via Rosetta dans la VM.
    pub fn needs_rosetta(&self) -> bool {
        self.architecture == "amd64"
    }
}

/// Store d'images sur APFS : `blobs/sha256/<hex>`, `rootfs/<hex>.ext4`, `containers/…`.
#[derive(Clone)]
pub struct ImageStore {
    root: PathBuf,
    state: Arc<CriStore>,
}

pub(crate) fn digest_hex(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| ImageError::UnsupportedDigest(digest.into()))
}

impl ImageStore {
    pub fn new(root: impl Into<PathBuf>, state: Arc<CriStore>) -> Result<Self> {
        let root = root.into();
        for dir in ["blobs/sha256", "rootfs", "containers", "tmp"] {
            let path = root.join(dir);
            std::fs::create_dir_all(&path).map_err(io(&path))?;
        }
        Ok(Self { root, state })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        Ok(self.root.join("blobs/sha256").join(digest_hex(digest)?))
    }

    pub fn has_blob(&self, digest: &str) -> Result<bool> {
        Ok(self.blob_path(digest)?.is_file())
    }

    pub(crate) fn temp_path(&self, name: &str) -> PathBuf {
        self.root
            .join("tmp")
            .join(format!("{name}.{}.partial", std::process::id()))
    }

    /// Vérifie le SHA-256 du fichier temporaire puis l'installe atomiquement comme blob.
    pub(crate) async fn commit_blob(&self, temp: &Path, digest: &str) -> Result<PathBuf> {
        let expected = digest_hex(digest)?;
        let actual = sha256_file(temp).await?;
        if actual != expected {
            let _ = tokio::fs::remove_file(temp).await;
            return Err(ImageError::DigestMismatch {
                expected: digest.into(),
                actual: format!("sha256:{actual}"),
            });
        }
        let target = self.blob_path(digest)?;
        tokio::fs::rename(temp, &target)
            .await
            .map_err(io(&target))?;
        Ok(target)
    }

    /// Écrit des octets en mémoire comme blob (config d'image).
    pub async fn write_blob(&self, digest: &str, data: &[u8]) -> Result<PathBuf> {
        let temp = self.temp_path(digest_hex(digest)?);
        let mut file = tokio::fs::File::create(&temp).await.map_err(io(&temp))?;
        file.write_all(data).await.map_err(io(&temp))?;
        file.sync_all().await.map_err(io(&temp))?;
        self.commit_blob(&temp, digest).await
    }

    pub fn put(&self, record: &ImageRecord) -> Result<()> {
        Ok(self.state.put(SPACE_IMAGES, &record.id, record)?)
    }

    pub fn list(&self) -> Result<Vec<ImageRecord>> {
        Ok(self
            .state
            .scan::<ImageRecord>(SPACE_IMAGES)?
            .into_iter()
            .map(|(_, record)| record)
            .collect())
    }

    /// Résout une référence, un ID complet, un ID sans préfixe ou un préfixe d'ID (≥ 12 caractères).
    pub fn resolve(&self, image: &str) -> Result<Option<ImageRecord>> {
        if let Some(record) = self.state.get::<ImageRecord>(SPACE_IMAGES, image)? {
            return Ok(Some(record));
        }
        let images = self.list()?;
        let id_prefix = image.strip_prefix("sha256:").unwrap_or(image);
        if id_prefix.len() >= 12 && id_prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut matches = images
                .iter()
                .filter(|r| r.id["sha256:".len()..].starts_with(id_prefix));
            if let (Some(first), None) = (matches.next(), matches.next()) {
                return Ok(Some(first.clone()));
            }
        }
        let Ok(reference) = ImageReference::parse(image) else {
            return Ok(None);
        };
        let wanted_tag = reference.repo_tag();
        let wanted_digest = reference.digest.as_ref().map(|d| reference.repo_digest(d));
        Ok(images.into_iter().find(|record| {
            wanted_digest
                .as_ref()
                .is_some_and(|d| record.repo_digests.contains(d))
                || (wanted_digest.is_none()
                    && wanted_tag
                        .as_ref()
                        .is_some_and(|t| record.repo_tags.contains(t)))
        }))
    }

    /// Supprime l'image, son rootfs et les blobs qu'aucune autre image ne référence.
    pub fn remove(&self, id: &str) -> Result<bool> {
        let Some(record) = self.state.get::<ImageRecord>(SPACE_IMAGES, id)? else {
            return Ok(false);
        };
        self.state.delete(SPACE_IMAGES, id)?;
        let still_used: std::collections::HashSet<String> = self
            .list()?
            .into_iter()
            .flat_map(|other| other.layers.into_iter().map(|l| l.digest).chain([other.id]))
            .collect();
        for digest in record.layers.iter().map(|l| &l.digest).chain([&record.id]) {
            if !still_used.contains(digest) {
                let path = self.blob_path(digest)?;
                if path.exists() {
                    std::fs::remove_file(&path).map_err(io(&path))?;
                }
            }
        }
        let rootfs = self.rootfs_path(id)?;
        if rootfs.exists() {
            std::fs::remove_file(&rootfs).map_err(io(&rootfs))?;
        }
        Ok(true)
    }

    /// Retire `tag` des autres images (un tag ne désigne qu'une image), puis enregistre `record`.
    pub fn retag(&self, record: &ImageRecord) -> Result<()> {
        for mut other in self.list()? {
            if other.id == record.id {
                continue;
            }
            let before = other.repo_tags.len();
            other.repo_tags.retain(|t| !record.repo_tags.contains(t));
            if other.repo_tags.len() != before {
                self.put(&other)?;
            }
        }
        self.put(record)
    }

    /// Octets et inodes occupés par le store (pour `ImageFsInfo`).
    pub fn usage(&self) -> Result<(u64, u64)> {
        fn walk(path: &Path, bytes: &mut u64, inodes: &mut u64) -> std::io::Result<()> {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                let meta = entry.metadata()?;
                *inodes += 1;
                if meta.is_dir() {
                    walk(&entry.path(), bytes, inodes)?;
                } else {
                    *bytes += std::os::unix::fs::MetadataExt::blocks(&meta) * 512;
                }
            }
            Ok(())
        }
        let (mut bytes, mut inodes) = (0, 0);
        walk(&self.root, &mut bytes, &mut inodes).map_err(io(&self.root))?;
        Ok((bytes, inodes))
    }

    pub fn rootfs_path(&self, image_id: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join("rootfs")
            .join(format!("{}.ext4", digest_hex(image_id)?)))
    }
}

pub(crate) async fn sha256_file(path: &Path) -> Result<String> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await.map_err(io(path))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer).await.map_err(io(path))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn command_replaces_the_entrypoint_and_args_the_cmd() {
        let img = RuntimeConfig {
            entrypoint: strings(&["/entry.sh"]),
            cmd: strings(&["serve", "--port=80"]),
            ..Default::default()
        };
        assert_eq!(
            img.command(&[], &[]),
            strings(&["/entry.sh", "serve", "--port=80"])
        );
        assert_eq!(
            img.command(&[], &strings(&["debug"])),
            strings(&["/entry.sh", "debug"])
        );
        assert_eq!(img.command(&strings(&["sh"]), &[]), strings(&["sh"]));
        assert_eq!(
            img.command(&strings(&["sh", "-c"]), &strings(&["true"])),
            strings(&["sh", "-c", "true"])
        );
    }
}
