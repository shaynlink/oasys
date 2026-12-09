//! Images de conteneur `darwin/arm64` pour le runtime Darwin sans VM (ADR-012) : les couches
//! tar sont appliquées une fois dans un dossier (whiteouts OCI compris), puis clonées (APFS)
//! comme racine de chaque conteneur.

use crate::error::{ImageError, Result, io};
use crate::rootfs::clone_file;
use crate::store::{ImageRecord, ImageStore};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

fn decoder(media_type: &str, file: std::fs::File) -> Result<Box<dyn Read>> {
    Ok(match media_type {
        t if t.ends_with("tar+gzip") || t.ends_with("tar.gzip") => {
            Box::new(flate2::read::GzDecoder::new(file))
        }
        t if t.ends_with("tar+zstd") => Box::new(zstd::stream::read::Decoder::new(file).map_err(
            |e| ImageError::Rootfs {
                output: PathBuf::new(),
                message: format!("zstd : {e}"),
            },
        )?),
        t if t.ends_with(".tar")
            || t.ends_with("layer.v1.tar")
            || t.ends_with("rootfs.diff.tar") =>
        {
            Box::new(file)
        }
        other => {
            return Err(ImageError::Rootfs {
                output: PathBuf::new(),
                message: format!("type de couche {other} non pris en charge"),
            });
        }
    })
}

/// Chemin relatif sûr d'une entrée d'archive (ni absolu, ni `..`).
fn relative(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Applique une couche tar sur `root` : whiteouts (`.wh.<nom>`, `.wh..wh..opq`) puis entrées.
pub fn apply_layer(root: &Path, reader: impl Read) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_overwrite(true);
    archive.set_unpack_xattrs(false);
    for entry in archive.entries().map_err(io(root))? {
        let mut entry = entry.map_err(io(root))?;
        let path = entry.path().map_err(io(root))?.into_owned();
        let Some(path) = relative(&path) else {
            continue;
        };
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if name == OPAQUE_WHITEOUT {
            let dir = root.join(&parent);
            if let Ok(children) = std::fs::read_dir(&dir) {
                for child in children.flatten() {
                    remove(&child.path()).map_err(io(child.path()))?;
                }
            }
            continue;
        }
        if let Some(hidden) = name.strip_prefix(WHITEOUT_PREFIX) {
            let target = root.join(&parent).join(hidden);
            remove(&target).map_err(io(&target))?;
            continue;
        }
        let target = root.join(&path);
        if entry.header().entry_type().is_dir() {
            if std::fs::symlink_metadata(&target).is_ok_and(|m| !m.is_dir()) {
                remove(&target).map_err(io(&target))?;
            }
        } else {
            remove(&target).map_err(io(&target))?;
        }
        entry.unpack_in(root).map_err(io(&target))?;
    }
    Ok(())
}

impl ImageStore {
    fn darwin_root(&self, image_id: &str) -> PathBuf {
        let hex = image_id.strip_prefix("sha256:").unwrap_or(image_id);
        self.root().join("darwin").join(hex)
    }

    /// Racine de l'image Darwin, extraite une seule fois.
    pub fn ensure_darwin_root(&self, image: &ImageRecord) -> Result<PathBuf> {
        if image.os != "darwin" || image.vm.is_some() {
            return Err(ImageError::Rootfs {
                output: PathBuf::new(),
                message: format!("{} n'est pas une image de conteneur darwin", image.id),
            });
        }
        let root = self.darwin_root(&image.id);
        if root.is_dir() {
            return Ok(root);
        }
        let partial = root.with_extension("partial");
        if partial.exists() {
            std::fs::remove_dir_all(&partial).map_err(io(&partial))?;
        }
        std::fs::create_dir_all(&partial).map_err(io(&partial))?;
        for layer in &image.layers {
            let blob = self.blob_path(&layer.digest)?;
            let file = std::fs::File::open(&blob).map_err(io(&blob))?;
            apply_layer(&partial, decoder(&layer.media_type, file)?)?;
        }
        std::fs::rename(&partial, &root).map_err(io(&root))?;
        Ok(root)
    }

    /// Racine inscriptible du conteneur `name` du sandbox (clone APFS du dossier de l'image).
    pub fn clone_darwin_root(
        &self,
        image: &ImageRecord,
        sandbox_id: &str,
        name: &str,
    ) -> Result<PathBuf> {
        let source = self.ensure_darwin_root(image)?;
        let dir = self.sandbox_dir(sandbox_id);
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let target = dir.join(format!("{name}.root"));
        if !target.exists() {
            clone_file(&source, &target)?;
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, content) in entries {
            let mut header = tar::Header::new_gnu();
            match content {
                Some(data) => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(data.len() as u64);
                    header.set_mode(0o755);
                    header.set_cksum();
                    builder.append_data(&mut header, path, *data).expect("file");
                }
                None => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, path, &[][..])
                        .expect("dir");
                }
            }
        }
        builder.into_inner().expect("tar")
    }

    #[test]
    fn layers_apply_with_whiteouts() {
        let root = tempfile::tempdir().expect("tmp");
        let base = layer(&[
            ("bin", None),
            ("bin/runner", Some(b"v1")),
            ("etc", None),
            ("etc/old.conf", Some(b"x")),
            ("cache", None),
            ("cache/a", Some(b"a")),
        ]);
        apply_layer(root.path(), base.as_slice()).expect("base");
        let top = layer(&[
            ("bin/runner", Some(b"v2")),
            ("etc/.wh.old.conf", Some(b"")),
            ("cache/.wh..wh..opq", Some(b"")),
            ("cache/b", Some(b"b")),
        ]);
        apply_layer(root.path(), top.as_slice()).expect("top");
        assert_eq!(
            std::fs::read(root.path().join("bin/runner")).expect("runner"),
            b"v2"
        );
        assert!(!root.path().join("etc/old.conf").exists());
        assert!(!root.path().join("cache/a").exists() && root.path().join("cache/b").exists());
        assert!(relative(Path::new("../etc/passwd")).is_none());
        assert!(relative(Path::new("/etc/passwd")).is_none());
    }
}
