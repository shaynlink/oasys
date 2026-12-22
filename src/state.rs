use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Manages the directory layout under `~/.oasys` (or `$OASYS_HOME` for isolated runs/tests).
#[derive(Debug, Clone)]
pub struct OasysPaths {
    pub root: PathBuf,
}

impl OasysPaths {
    /// Resolves the Oasys home directory from an explicit override, `$OASYS_HOME`, or `$HOME/.oasys`.
    pub fn resolve(override_root: Option<&Path>) -> Result<Self> {
        let root = if let Some(path) = override_root {
            path.to_path_buf()
        } else if let Ok(env_home) = std::env::var("OASYS_HOME") {
            PathBuf::from(env_home)
        } else {
            let home = std::env::var("HOME")
                .context("Impossible de déterminer $HOME pour localiser ~/.oasys")?;
            PathBuf::from(home).join(".oasys")
        };
        Ok(Self { root })
    }

    pub fn pki_dir(&self) -> PathBuf {
        self.root.join("pki")
    }

    pub fn root_ca_cert(&self) -> PathBuf {
        self.pki_dir().join("root-ca.crt")
    }

    pub fn root_ca_key(&self) -> PathBuf {
        self.pki_dir().join("root-ca.key")
    }

    /// CA « Appareils » : signe les certificats clients des appareils (`oasys device enroll`),
    /// distincte de la Root CA pour qu'un certificat de serveur ne vaille jamais identité.
    pub fn device_ca_cert(&self) -> PathBuf {
        self.pki_dir().join("device-ca.crt")
    }

    pub fn device_ca_key(&self) -> PathBuf {
        self.pki_dir().join("device-ca.key")
    }

    /// Liste de révocation des certificats d'appareil (vérifiée par le gateway).
    pub fn device_ca_crl(&self) -> PathBuf {
        self.pki_dir().join("device-ca.crl")
    }

    pub fn domain_cert_dir(&self, domain: &str) -> PathBuf {
        self.pki_dir().join("certs").join(domain)
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Oasys-generated project secrets. Each file is written with mode 0600.
    pub fn secrets_dir(&self) -> PathBuf {
        self.root.join("secrets")
    }

    pub fn generated_secret_file(&self, namespace: &str, name: &str) -> PathBuf {
        self.secrets_dir()
            .join(namespace)
            .join(format!("{name}.json"))
    }

    pub fn lilia_db_file(&self) -> PathBuf {
        self.state_dir().join("oasys.lilia")
    }

    pub fn manifests_dir(&self, namespace: &str) -> PathBuf {
        self.root.join("manifests").join(namespace)
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// Ensures the full directory skeleton exists.
    pub fn ensure_layout(&self) -> Result<()> {
        let dirs = [
            self.root.clone(),
            self.pki_dir(),
            self.pki_dir().join("certs"),
            self.state_dir(),
            self.secrets_dir(),
            self.root.join("manifests"),
            self.cache_dir(),
            self.cache_dir().join("oci"),
            self.cache_dir().join("node"),
            self.cache_dir().join("python"),
            self.cache_dir().join("go"),
            self.cache_dir().join("rust"),
            self.cache_dir().join("apfs-store"),
        ];
        for dir in &dirs {
            fs::create_dir_all(dir)
                .with_context(|| format!("Création du dossier impossible: {}", dir.display()))?;
        }
        Ok(())
    }
}

/// Writes a regular file after ensuring its parent directory exists.
pub fn write_file_ensuring_parent(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "Création du dossier parent impossible: {}",
                parent.display()
            )
        })?;
    }
    fs::write(path, contents).with_context(|| format!("Écriture impossible: {}", path.display()))
}

/// Writes sensitive material (private keys, credentials) with `0600` permissions on Unix.
pub fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    write_file_ensuring_parent(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).with_context(|| {
            format!("Application des droits 0600 impossible: {}", path.display())
        })?;
    }
    Ok(())
}
