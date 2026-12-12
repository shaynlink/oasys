//! Volumes et snapshots : dossiers APFS sous `<root>`, métadonnées JSON sous `<root>/csi`.
//!
//! ```text
//! <root>/volumes/<id>/            contenu du volume (vu en /var/lib/oasys/volumes/<id>)
//! <root>/snapshots/<id>/          copie figée (clonefile)
//! <root>/csi/volumes/<id>.json    nom, capacité, source
//! <root>/csi/snapshots/<id>.json  volume source, taille, date
//! ```

use crate::{CsiError, error::Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeSource {
    Snapshot(String),
    Volume(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub id: String,
    pub capacity_bytes: u64,
    pub source: Option<VolumeSource>,
    pub created_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub source_volume: String,
    pub size_bytes: u64,
    pub created_ms: u64,
}

/// Octets utilisés par un dossier (fichiers réguliers, liens non suivis).
pub fn used_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => used_bytes(&entry.path()),
            Ok(meta) if meta.is_file() => meta.len(),
            _ => 0,
        })
        .sum()
}

/// Identifiant sûr pour un chemin : `[a-z0-9.-]`, 1 à 128 caractères, sans `.` initial.
pub fn validate_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.');
    if valid {
        Ok(())
    } else {
        Err(CsiError::InvalidArgument(format!(
            "identifiant invalide : {id:?}"
        )))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Copie sur écriture d'une arborescence (clonefile APFS ; copie récursive ailleurs).
pub fn clone_tree(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let src = std::ffi::CString::new(source.as_os_str().as_bytes()).map_err(|_| {
            CsiError::InvalidArgument(format!("chemin invalide {}", source.display()))
        })?;
        let dst = std::ffi::CString::new(destination.as_os_str().as_bytes()).map_err(|_| {
            CsiError::InvalidArgument(format!("chemin invalide {}", destination.display()))
        })?;
        // SAFETY: deux chaînes C valides terminées par NUL ; clonefile ne conserve aucun pointeur.
        if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        Err(CsiError::io(destination)(std::io::Error::last_os_error()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        fs::create_dir_all(destination).map_err(CsiError::io(destination))?;
        for entry in fs::read_dir(source).map_err(CsiError::io(source))? {
            let entry = entry.map_err(CsiError::io(source))?;
            let target = destination.join(entry.file_name());
            if entry
                .file_type()
                .map_err(CsiError::io(entry.path()))?
                .is_dir()
            {
                clone_tree(&entry.path(), &target)?;
            } else {
                fs::copy(entry.path(), &target).map_err(CsiError::io(&target))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct VolumeStore {
    root: PathBuf,
}

impl VolumeStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let store = Self { root: root.into() };
        for dir in [
            store.volumes_dir(),
            store.snapshots_dir(),
            store.meta_dir("volumes"),
            store.meta_dir("snapshots"),
        ] {
            fs::create_dir_all(&dir).map_err(CsiError::io(&dir))?;
        }
        Ok(store)
    }

    fn volumes_dir(&self) -> PathBuf {
        self.root.join("volumes")
    }
    fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }
    fn meta_dir(&self, kind: &str) -> PathBuf {
        self.root.join("csi").join(kind)
    }
    pub fn volume_path(&self, id: &str) -> PathBuf {
        self.volumes_dir().join(id)
    }
    fn snapshot_path(&self, id: &str) -> PathBuf {
        self.snapshots_dir().join(id)
    }

    fn read_meta<T: for<'de> Deserialize<'de>>(&self, kind: &str, id: &str) -> Result<Option<T>> {
        let path = self.meta_dir(kind).join(format!("{id}.json"));
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes)
                    .map_err(|source| CsiError::Metadata { path, source })?,
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CsiError::io(path)(error)),
        }
    }

    fn write_meta<T: Serialize>(&self, kind: &str, id: &str, value: &T) -> Result<()> {
        let path = self.meta_dir(kind).join(format!("{id}.json"));
        let temp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(value).map_err(|source| CsiError::Metadata {
            path: path.clone(),
            source,
        })?;
        fs::write(&temp, bytes).map_err(CsiError::io(&temp))?;
        fs::rename(&temp, &path).map_err(CsiError::io(&path))
    }

    fn list_meta<T: for<'de> Deserialize<'de>>(&self, kind: &str) -> Result<Vec<T>> {
        let dir = self.meta_dir(kind);
        let mut items = Vec::new();
        for entry in fs::read_dir(&dir).map_err(CsiError::io(&dir))? {
            let path = entry.map_err(CsiError::io(&dir))?.path();
            if path.extension().is_some_and(|ext| ext == "json")
                && let Some(id) = path.file_stem().and_then(|s| s.to_str())
                && let Some(item) = self.read_meta(kind, id)?
            {
                items.push(item);
            }
        }
        Ok(items)
    }

    pub fn volume(&self, id: &str) -> Result<Option<Volume>> {
        validate_id(id)?;
        self.read_meta("volumes", id)
    }

    pub fn volumes(&self) -> Result<Vec<Volume>> {
        self.list_meta("volumes")
    }

    /// Crée le volume `id` (idempotent si la capacité et la source sont identiques).
    pub fn create_volume(
        &self,
        id: &str,
        capacity_bytes: u64,
        source: Option<VolumeSource>,
    ) -> Result<Volume> {
        validate_id(id)?;
        if let Some(existing) = self.volume(id)? {
            if existing.capacity_bytes == capacity_bytes && existing.source == source {
                return Ok(existing);
            }
            return Err(CsiError::AlreadyExists(format!(
                "le volume {id} existe avec d'autres paramètres"
            )));
        }
        let path = self.volume_path(id);
        if path.exists() {
            fs::remove_dir_all(&path).map_err(CsiError::io(&path))?;
        }
        match &source {
            None => fs::create_dir(&path).map_err(CsiError::io(&path))?,
            Some(VolumeSource::Snapshot(snapshot)) => {
                let snap = self.snapshot(snapshot)?.ok_or_else(|| CsiError::NotFound {
                    kind: "snapshot",
                    id: snapshot.clone(),
                })?;
                if snap.size_bytes > capacity_bytes {
                    return Err(CsiError::InvalidArgument(format!(
                        "capacité inférieure au snapshot {snapshot}"
                    )));
                }
                clone_tree(&self.snapshot_path(snapshot), &path)?;
            }
            Some(VolumeSource::Volume(volume)) => {
                let origin = self.volume(volume)?.ok_or_else(|| CsiError::NotFound {
                    kind: "volume",
                    id: volume.clone(),
                })?;
                if origin.capacity_bytes > capacity_bytes {
                    return Err(CsiError::InvalidArgument(format!(
                        "capacité inférieure au volume source {volume}"
                    )));
                }
                clone_tree(&self.volume_path(volume), &path)?;
            }
        }
        // Les conteneurs tournent sous des UID arbitraires et fsGroup n'est pas appliqué (ADR-007).
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777))
            .map_err(CsiError::io(&path))?;
        let volume = Volume {
            id: id.to_string(),
            capacity_bytes,
            source,
            created_ms: now_ms(),
        };
        self.write_meta("volumes", id, &volume)?;
        Ok(volume)
    }

    /// Supprime le volume (idempotent). Ses snapshots et clones, copies indépendantes, subsistent.
    pub fn delete_volume(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let path = self.volume_path(id);
        if path.exists() {
            fs::remove_dir_all(&path).map_err(CsiError::io(&path))?;
        }
        let meta = self.meta_dir("volumes").join(format!("{id}.json"));
        match fs::remove_file(&meta) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(CsiError::io(meta)(error))
            }
            _ => Ok(()),
        }
    }

    /// Agrandit le volume (capacité déclarative : APFS n'impose pas de quota par dossier).
    pub fn expand_volume(&self, id: &str, capacity_bytes: u64) -> Result<Volume> {
        let mut volume = self.volume(id)?.ok_or_else(|| CsiError::NotFound {
            kind: "volume",
            id: id.to_string(),
        })?;
        if capacity_bytes > volume.capacity_bytes {
            volume.capacity_bytes = capacity_bytes;
            self.write_meta("volumes", id, &volume)?;
        }
        Ok(volume)
    }

    pub fn snapshot(&self, id: &str) -> Result<Option<Snapshot>> {
        validate_id(id)?;
        self.read_meta("snapshots", id)
    }

    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        self.list_meta("snapshots")
    }

    /// Fige le volume `source` sous l'identifiant `id` (idempotent pour la même source).
    pub fn create_snapshot(&self, id: &str, source: &str) -> Result<Snapshot> {
        validate_id(id)?;
        if let Some(existing) = self.snapshot(id)? {
            if existing.source_volume == source {
                return Ok(existing);
            }
            return Err(CsiError::AlreadyExists(format!(
                "le snapshot {id} existe pour un autre volume"
            )));
        }
        let volume = self.volume(source)?.ok_or_else(|| CsiError::NotFound {
            kind: "volume",
            id: source.to_string(),
        })?;
        let path = self.snapshot_path(id);
        if path.exists() {
            fs::remove_dir_all(&path).map_err(CsiError::io(&path))?;
        }
        clone_tree(&self.volume_path(&volume.id), &path)?;
        let snapshot = Snapshot {
            id: id.to_string(),
            source_volume: volume.id,
            size_bytes: volume.capacity_bytes,
            created_ms: now_ms(),
        };
        self.write_meta("snapshots", id, &snapshot)?;
        Ok(snapshot)
    }

    pub fn delete_snapshot(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let path = self.snapshot_path(id);
        if path.exists() {
            fs::remove_dir_all(&path).map_err(CsiError::io(&path))?;
        }
        let meta = self.meta_dir("snapshots").join(format!("{id}.json"));
        match fs::remove_file(&meta) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(CsiError::io(meta)(error))
            }
            _ => Ok(()),
        }
    }

    /// Octets disponibles sur le volume APFS hôte.
    pub fn available_bytes(&self) -> Result<u64> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(self.root.as_os_str().as_bytes())
            .map_err(|_| CsiError::InvalidArgument("racine invalide".into()))?;
        // SAFETY: statvfs remplit la structure fournie, initialisée à zéro.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: chemin C valide et pointeur vers une structure statvfs locale.
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return Err(CsiError::io(&self.root)(std::io::Error::last_os_error()));
        }
        Ok(u64::from(stat.f_bavail) * stat.f_frsize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volumes_snapshots_and_restores_are_independent_copies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = VolumeStore::new(dir.path()).expect("store");
        let volume = store.create_volume("pvc-a", 1 << 30, None).expect("volume");
        assert_eq!(
            store
                .create_volume("pvc-a", 1 << 30, None)
                .expect("idempotent"),
            volume
        );
        assert!(matches!(
            store.create_volume("pvc-a", 2 << 30, None),
            Err(CsiError::AlreadyExists(_))
        ));

        fs::write(store.volume_path("pvc-a").join("data.txt"), "v1").expect("write");
        store
            .create_snapshot("snapshot-1", "pvc-a")
            .expect("snapshot");
        fs::write(store.volume_path("pvc-a").join("data.txt"), "v2").expect("rewrite");

        store
            .create_volume(
                "pvc-b",
                1 << 30,
                Some(VolumeSource::Snapshot("snapshot-1".into())),
            )
            .expect("restore");
        assert_eq!(
            fs::read_to_string(store.volume_path("pvc-b").join("data.txt")).expect("read"),
            "v1"
        );
        store
            .create_volume("pvc-c", 2 << 30, Some(VolumeSource::Volume("pvc-a".into())))
            .expect("clone");
        assert_eq!(
            fs::read_to_string(store.volume_path("pvc-c").join("data.txt")).expect("read"),
            "v2"
        );
        assert!(
            store
                .create_volume(
                    "pvc-d",
                    1 << 20,
                    Some(VolumeSource::Snapshot("snapshot-1".into()))
                )
                .is_err()
        );

        assert_eq!(
            store
                .expand_volume("pvc-a", 4 << 30)
                .expect("expand")
                .capacity_bytes,
            4 << 30
        );
        assert_eq!(store.volumes().expect("list").len(), 3);
        assert_eq!(used_bytes(&store.volume_path("pvc-a")), 2);

        store.delete_volume("pvc-a").expect("delete");
        store.delete_volume("pvc-a").expect("idempotent delete");
        store
            .delete_snapshot("snapshot-1")
            .expect("delete snapshot");
        assert_eq!(
            fs::read_to_string(store.volume_path("pvc-b").join("data.txt")).expect("survives"),
            "v1"
        );
        assert!(store.snapshots().expect("snapshots").is_empty());
        assert!(store.available_bytes().expect("statvfs") > 0);
    }

    #[test]
    fn ids_cannot_escape_the_root() {
        for id in ["", "../etc", ".hidden", "a/b", "UPPER"] {
            assert!(validate_id(id).is_err(), "{id}");
        }
        validate_id("pvc-0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0").expect("pvc uid");
    }
}
