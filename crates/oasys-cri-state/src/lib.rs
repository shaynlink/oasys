//! Store d'état des démons oasys-cri, distinct de celui du CLI (`~/.oasys/state/oasys.lilia`) :
//! un fichier LiliaDB par processus écrivain évite tout conflit entre le CLI et les démons.
//! Fichier par défaut : `~/.oasys/cri/state.lilia`.

use lilia_core::BatchOperation;
use lilia_storage_sqlite::{Database, DatabaseOptions};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Images OCI connues du store (`oasys-image`).
pub const SPACE_IMAGES: &str = "cri_images";
/// Sandboxes et conteneurs CRI (`oasys-cri`, invariant I5).
pub const SPACE_STATE: &str = "cri_state";
/// Allocations d'adresses du pod CIDR (`oasys-net`).
pub const SPACE_IPAM: &str = "cri_ipam";

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("ouverture du store {path} impossible: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: Box<lilia_core::LiliaError>,
    },
    #[error("opération LiliaDB {operation} sur {space}/{id} impossible: {source}")]
    Lilia {
        operation: &'static str,
        space: String,
        id: String,
        #[source]
        source: Box<lilia_core::LiliaError>,
    },
    #[error("document {space}/{id} illisible: {source}")]
    Json {
        space: String,
        id: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("création du dossier {path} impossible: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, StateError>;

/// Accès typé (JSON) aux espaces LiliaDB des démons. Thread-safe.
pub struct CriStore {
    db: Mutex<Database>,
}

impl CriStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| StateError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let db =
            Database::open(DatabaseOptions::durable(path)).map_err(|source| StateError::Open {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn put<T: Serialize>(&self, space: &str, id: &str, value: &T) -> Result<()> {
        let value = serde_json::to_value(value).map_err(|source| StateError::Json {
            space: space.into(),
            id: id.into(),
            source,
        })?;
        self.db()
            .batch(&[BatchOperation::JsonPut {
                space: space.into(),
                id: id.into(),
                value,
                if_version: None,
            }])
            .map_err(|source| StateError::Lilia {
                operation: "put",
                space: space.into(),
                id: id.into(),
                source: Box::new(source),
            })?;
        Ok(())
    }

    pub fn get<T: DeserializeOwned>(&self, space: &str, id: &str) -> Result<Option<T>> {
        let entry = self
            .db()
            .json_get(space, id)
            .map_err(|source| StateError::Lilia {
                operation: "get",
                space: space.into(),
                id: id.into(),
                source: Box::new(source),
            })?;
        entry
            .map(|entry| {
                serde_json::from_value(entry.to_json_value()).map_err(|source| StateError::Json {
                    space: space.into(),
                    id: id.into(),
                    source,
                })
            })
            .transpose()
    }

    /// Supprime un document ; renvoie `true` s'il existait.
    pub fn delete(&self, space: &str, id: &str) -> Result<bool> {
        let results = self
            .db()
            .batch(&[BatchOperation::JsonDelete {
                space: space.into(),
                id: id.into(),
                if_version: None,
            }])
            .map_err(|source| StateError::Lilia {
                operation: "delete",
                space: space.into(),
                id: id.into(),
                source: Box::new(source),
            })?;
        Ok(results.first().is_some_and(|r| r.deleted))
    }

    /// Tous les documents d'un espace, triés par identifiant.
    pub fn scan<T: DeserializeOwned>(&self, space: &str) -> Result<Vec<(String, T)>> {
        const PAGE: u32 = 500;
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .db()
                .json_scan(space, cursor.as_deref(), PAGE)
                .map_err(|source| StateError::Lilia {
                    operation: "scan",
                    space: space.into(),
                    id: cursor.clone().unwrap_or_default(),
                    source: Box::new(source),
                })?;
            let count = page.len();
            for entry in page {
                let id = entry.id.clone();
                let value = serde_json::from_value(entry.to_json_value()).map_err(|source| {
                    StateError::Json {
                        space: space.into(),
                        id: id.clone(),
                        source,
                    }
                })?;
                cursor = Some(id.clone());
                out.push((id, value));
            }
            if count < PAGE as usize {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Doc {
        value: u32,
    }

    #[test]
    fn put_get_scan_delete_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CriStore::open(&dir.path().join("nested/state.lilia")).expect("open");
        store
            .put(SPACE_IPAM, "b", &Doc { value: 2 })
            .expect("put b");
        store
            .put(SPACE_IPAM, "a", &Doc { value: 1 })
            .expect("put a");
        assert_eq!(
            store.get::<Doc>(SPACE_IPAM, "a").expect("get"),
            Some(Doc { value: 1 })
        );
        assert_eq!(
            store.get::<Doc>(SPACE_STATE, "a").expect("other space"),
            None
        );
        let ids: Vec<String> = store
            .scan::<Doc>(SPACE_IPAM)
            .expect("scan")
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, ["a", "b"]);
        assert!(store.delete(SPACE_IPAM, "a").expect("delete"));
        assert!(!store.delete(SPACE_IPAM, "a").expect("delete again"));
    }

    #[test]
    fn store_is_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CriStore>();
    }
}
