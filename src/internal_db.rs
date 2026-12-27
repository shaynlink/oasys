use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use lilia_core::BatchOperation;
use lilia_storage_sqlite::{Database, DatabaseOptions};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

pub const SPACE_DNS_RECORDS: &str = "dns_records";
pub const SPACE_SERVICE_BINDINGS: &str = "service_bindings";
pub const SPACE_PLATFORM_META: &str = "platform_meta";
pub const SPACE_ENVIRONMENTS: &str = "environments";
pub const SPACE_AUDIT_LOG: &str = "audit_log";

const SNAPSHOT_ATTEMPTS: usize = 5;
const SNAPSHOT_RETRY: Duration = Duration::from_millis(50);

/// Embedded LiliaDB control-plane store (`~/.oasys/state/oasys.lilia`).
///
/// Strictly internal to Oasys for self-management (DNS registry, service bindings,
/// environment state, and audit trail) with zero external daemon dependencies.
pub struct InternalDb {
    db: Database,
    /// Private copy behind a snapshot, removed once the database is closed.
    _snapshot: Option<TempDir>,
}

/// Size and modification time of a file, `None` when it does not exist.
fn file_stamp(path: &Path) -> Result<Option<(u64, SystemTime)>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.len(), metadata.modified()?))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("Lecture de {} impossible", path.display()))
        }
    }
}

/// Copies the journal, or removes the previous copy when there is none any more: the process that
/// writes may delete it at any time, on closing the database.
fn copy_journal(journal: &Path, copy: &Path) -> Result<()> {
    match fs::copy(journal, copy) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Copie de {} impossible", journal.display()));
        }
    }
    match fs::remove_file(copy) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("Suppression de {} impossible", copy.display()))
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub action: String,
    pub target: String,
    pub timestamp_ms: u64,
}

impl InternalDb {
    /// Opens (or initializes) the embedded LiliaDB database with durable WAL + Merkle ledger settings.
    pub fn open(paths: &OasysPaths) -> Result<Self> {
        paths.ensure_layout()?;
        let db_path = paths.lilia_db_file();
        let options = DatabaseOptions::durable(&db_path);
        let db = Database::open(options)
            .with_context(|| format!("Ouverture LiliaDB impossible: {}", db_path.display()))?;
        Ok(Self {
            db,
            _snapshot: None,
        })
    }

    /// Opens a private copy of the database, so that reading the state leaves `~/.oasys` untouched:
    /// opening the database itself replays its journal and appends to its ledger. `None` when Oasys
    /// has no state yet.
    pub fn snapshot(paths: &OasysPaths) -> Result<Option<Self>> {
        let source = paths.lilia_db_file();
        if !source.exists() {
            return Ok(None);
        }
        let journal = source.with_extension("lilia-wal");
        let dir = tempfile::tempdir().context("Création d'un dossier temporaire impossible")?;
        let copy = dir.path().join("oasys.lilia");
        for _ in 0..SNAPSHOT_ATTEMPTS {
            let before = (file_stamp(&source)?, file_stamp(&journal)?);
            fs::copy(&source, &copy)
                .with_context(|| format!("Copie de {} impossible", source.display()))?;
            copy_journal(&journal, &copy.with_extension("lilia-wal"))?;
            // Another process wrote in between: the two files may not match.
            if before == (file_stamp(&source)?, file_stamp(&journal)?) {
                let db = Database::open(DatabaseOptions::durable(&copy))
                    .context("Ouverture de la copie de LiliaDB impossible")?;
                return Ok(Some(Self {
                    db,
                    _snapshot: Some(dir),
                }));
            }
            std::thread::sleep(SNAPSHOT_RETRY);
        }
        bail!(
            "{} change en permanence : aucune copie cohérente obtenue",
            source.display()
        )
    }

    /// Runs LiliaDB SQLite + ledger integrity check.
    pub fn integrity_check(&self) -> Result<bool> {
        self.db
            .integrity_check()
            .context("Vérification d'intégrité LiliaDB échouée")
    }

    /// Creates an atomic online backup snapshot of `oasys.lilia`.
    pub fn backup(&self, destination: &Path) -> Result<()> {
        self.db
            .backup(destination)
            .with_context(|| format!("Backup LiliaDB impossible vers {}", destination.display()))
    }

    /// Upserts a typed JSON document into a LiliaDB JSON space.
    pub fn put_json<T: Serialize>(&self, space: &str, id: &str, value: &T) -> Result<()> {
        let json_val = serde_json::to_value(value)?;
        self.db
            .batch(&[BatchOperation::JsonPut {
                space: space.to_string(),
                id: id.to_string(),
                value: json_val,
                if_version: None,
            }])
            .with_context(|| format!("Écriture LiliaDB impossible ({space}/{id})"))?;
        Ok(())
    }

    /// Reads a typed JSON document by space and ID.
    pub fn get_json<T: DeserializeOwned>(&self, space: &str, id: &str) -> Result<Option<T>> {
        let entry = self
            .db
            .json_get(space, id)
            .with_context(|| format!("Lecture LiliaDB impossible ({space}/{id})"))?;
        match entry {
            Some(e) => {
                let parsed: T = serde_json::from_value(e.to_json_value())
                    .with_context(|| format!("Décodage JSON LiliaDB invalide ({space}/{id})"))?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    /// Deletes a JSON document from a space. Returns `true` if a record was deleted.
    pub fn delete_json(&self, space: &str, id: &str) -> Result<bool> {
        let res = self
            .db
            .batch(&[BatchOperation::JsonDelete {
                space: space.to_string(),
                id: id.to_string(),
                if_version: None,
            }])
            .with_context(|| format!("Suppression LiliaDB impossible ({space}/{id})"))?;
        Ok(res.first().is_some_and(|r| r.deleted))
    }

    /// Scans all documents in a LiliaDB JSON space using cursor pagination.
    pub fn scan_json<T: DeserializeOwned>(&self, space: &str) -> Result<Vec<(String, T)>> {
        const PAGE_SIZE: u32 = 500;
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let page = self
                .db
                .json_scan(space, cursor.as_deref(), PAGE_SIZE)
                .with_context(|| format!("Scan LiliaDB impossible ({space})"))?;
            let count = page.len();
            if count == 0 {
                break;
            }
            for entry in page {
                let id = entry.id.clone();
                let parsed: T = serde_json::from_value(entry.to_json_value())
                    .with_context(|| format!("Décodage JSON LiliaDB invalide ({space}/{id})"))?;
                cursor = Some(id.clone());
                out.push((id, parsed));
            }
            if count < PAGE_SIZE as usize {
                break;
            }
        }
        Ok(out)
    }

    /// Appends an internal audit event into `audit_log`.
    pub fn record_audit(&self, action: &str, target: &str) -> Result<()> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let ms = (nanos / 1_000_000) as u64;
        let id = format!("{nanos:020}-{action}");
        let entry = AuditEntry {
            action: action.to_string(),
            target: target.to_string(),
            timestamp_ms: ms,
        };
        self.put_json(SPACE_AUDIT_LOG, &id, &entry)
    }

    /// Returns raw `Value` list from a space (useful for state inspection).
    pub fn scan_raw(&self, space: &str) -> Result<Vec<(String, Value)>> {
        self.scan_json(space)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct TestRec {
        ip: String,
    }

    #[test]
    fn stores_reads_scans_and_deletes_in_embedded_liliadb() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-lilia-db-{nanos}")),
        };
        let db = InternalDb::open(&paths).unwrap();
        assert!(db.integrity_check().unwrap());

        db.put_json(
            SPACE_DNS_RECORDS,
            "api.disblock.oasys",
            &TestRec {
                ip: "127.0.0.1".into(),
            },
        )
        .unwrap();

        let got: Option<TestRec> = db
            .get_json(SPACE_DNS_RECORDS, "api.disblock.oasys")
            .unwrap();
        assert_eq!(
            got,
            Some(TestRec {
                ip: "127.0.0.1".into()
            })
        );

        let all: Vec<(String, TestRec)> = db.scan_json(SPACE_DNS_RECORDS).unwrap();
        assert_eq!(all.len(), 1);
        assert!(
            db.delete_json(SPACE_DNS_RECORDS, "api.disblock.oasys")
                .unwrap()
        );
        assert!(
            db.get_json::<TestRec>(SPACE_DNS_RECORDS, "api.disblock.oasys")
                .unwrap()
                .is_none()
        );

        drop(db);
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn a_journal_deleted_meanwhile_leaves_no_old_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (journal, copy) = (dir.path().join("journal"), dir.path().join("copy"));
        copy_journal(&journal, &copy).unwrap();
        fs::write(&journal, "entries").unwrap();
        copy_journal(&journal, &copy).unwrap();
        assert!(copy.exists());
        fs::remove_file(&journal).unwrap();
        copy_journal(&journal, &copy).unwrap();
        assert!(!copy.exists());
    }

    #[test]
    fn a_snapshot_reads_the_journal_and_never_touches_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: dir.path().to_path_buf(),
        };
        assert!(InternalDb::snapshot(&paths).unwrap().is_none());
        assert!(!paths.state_dir().exists());

        let db = InternalDb::open(&paths).unwrap();
        db.put_json(SPACE_DNS_RECORDS, "a.oasys", &TestRec { ip: "::1".into() })
            .unwrap();
        let stamps = || {
            let file = paths.lilia_db_file();
            (
                file_stamp(&file).unwrap(),
                file_stamp(&file.with_extension("lilia-wal")).unwrap(),
            )
        };
        let before = stamps();
        let snapshot = InternalDb::snapshot(&paths).unwrap().unwrap();
        let read: Option<TestRec> = snapshot.get_json(SPACE_DNS_RECORDS, "a.oasys").unwrap();
        assert_eq!(read, Some(TestRec { ip: "::1".into() }));
        snapshot
            .put_json(SPACE_DNS_RECORDS, "b.oasys", &TestRec { ip: "::2".into() })
            .unwrap();
        assert_eq!(before, stamps());
        let leaked: Option<TestRec> = db.get_json(SPACE_DNS_RECORDS, "b.oasys").unwrap();
        assert_eq!(leaked, None);
    }
}
