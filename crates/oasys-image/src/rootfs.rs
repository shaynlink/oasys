use crate::error::{ImageError, Result, io};
use crate::store::{ImageRecord, ImageStore};
use std::future::Future;
use std::path::{Path, PathBuf};

/// Capacité (taille apparente, fichier creux) d'un rootfs ext4 de conteneur.
pub const DEFAULT_ROOTFS_CAPACITY: u64 = 8 * 1024 * 1024 * 1024;

/// Construit une image ext4 à partir de couches compressées. Implémenté par oasys-cri au-dessus
/// de `oasys-vmd` (`BuildRootfs`, formatter ext4 de Containerization).
pub trait Ext4Builder: Send + Sync {
    /// `layers` : (chemin du blob, type média), de la plus basse à la plus haute.
    fn build(
        &self,
        layers: Vec<(PathBuf, String)>,
        output: PathBuf,
        capacity_bytes: u64,
    ) -> impl Future<Output = std::result::Result<(), String>> + Send;
}

impl ImageStore {
    /// Rootfs ext4 de l'image, construit une seule fois puis réutilisé (ADR-003).
    pub async fn ensure_rootfs(
        &self,
        image: &ImageRecord,
        builder: &impl Ext4Builder,
    ) -> Result<PathBuf> {
        let output = self.rootfs_path(&image.id)?;
        if output.is_file() {
            return Ok(output);
        }
        let layers = image
            .layers
            .iter()
            .map(|layer| Ok((self.blob_path(&layer.digest)?, layer.media_type.clone())))
            .collect::<Result<Vec<_>>>()?;
        builder
            .build(layers, output.clone(), DEFAULT_ROOTFS_CAPACITY)
            .await
            .map_err(|message| ImageError::Rootfs {
                output: output.clone(),
                message,
            })?;
        Ok(output)
    }

    /// Dossier des disques des conteneurs d'un sandbox.
    pub fn sandbox_dir(&self, sandbox_id: &str) -> PathBuf {
        self.root().join("containers").join(sandbox_id)
    }

    /// Disque inscriptible d'un conteneur : clone APFS (copie à l'écriture) du rootfs de l'image.
    pub fn clone_rootfs(
        &self,
        image: &ImageRecord,
        sandbox_id: &str,
        name: &str,
    ) -> Result<PathBuf> {
        let source = self.rootfs_path(&image.id)?;
        let dir = self.sandbox_dir(sandbox_id);
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let target = dir.join(format!("{name}.ext4"));
        if target.exists() {
            return Ok(target);
        }
        clone_file(&source, &target)?;
        Ok(target)
    }

    /// Supprime les disques d'un sandbox.
    pub fn remove_sandbox(&self, sandbox_id: &str) -> Result<()> {
        let dir = self.sandbox_dir(sandbox_id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(io(&dir))?;
        }
        Ok(())
    }
}

/// `clonefile(2)` : clone APFS instantané, les blocs ne sont copiés qu'à l'écriture.
#[cfg(target_os = "macos")]
pub fn clone_file(source: &Path, target: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(source.as_os_str().as_bytes()).map_err(|_| ImageError::Io {
        path: source.into(),
        source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
    })?;
    let dst = CString::new(target.as_os_str().as_bytes()).map_err(|_| ImageError::Io {
        path: target.into(),
        source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
    })?;
    // SAFETY: les deux pointeurs viennent de CString valides et vivants pendant l'appel.
    let status = unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) };
    if status == 0 {
        Ok(())
    } else {
        Err(ImageError::Io {
            path: target.into(),
            source: std::io::Error::last_os_error(),
        })
    }
}

/// Hors macOS (vérification de compilation uniquement) : copie complète.
#[cfg(not(target_os = "macos"))]
pub fn clone_file(source: &Path, target: &Path) -> Result<()> {
    std::fs::copy(source, target)
        .map(|_| ())
        .map_err(io(target))
}
