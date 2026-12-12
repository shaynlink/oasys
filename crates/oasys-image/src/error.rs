use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("référence d'image invalide '{reference}': {reason}")]
    InvalidReference {
        reference: String,
        reason: &'static str,
    },
    #[error("image {0} introuvable dans le store")]
    NotFound(String),
    #[error("registre: {0}")]
    Registry(#[from] oci_client::errors::OciDistributionError),
    #[error(
        "aucune variante prise en charge (linux/arm64, linux/amd64, darwin/arm64, VM Tart arm64) pour {0}"
    )]
    UnsupportedPlatform(String),
    #[error("configuration d'image illisible: {0}")]
    Config(#[from] serde_json::Error),
    #[error("empreinte du blob {expected} invalide (obtenu {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("digest non supporté: {0}")]
    UnsupportedDigest(String),
    #[error("E/S sur {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("store d'état: {0}")]
    State(#[from] oasys_cri_state::StateError),
    #[error("image de VM invalide : {0}")]
    VmImage(String),
    #[error("construction du rootfs {output}: {message}")]
    Rootfs { output: PathBuf, message: String },
}

pub type Result<T> = std::result::Result<T, ImageError>;

pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> ImageError {
    let path = path.into();
    move |source| ImageError::Io { path, source }
}
