use oasys_vmd_client::VmdError;

/// Erreurs du runtime, converties en statuts gRPC pour le kubelet.
#[derive(Debug, thiserror::Error)]
pub enum CriError {
    #[error("{method} n'est pas pris en charge par oasys-cri: {reason}")]
    Unimplemented {
        method: &'static str,
        reason: &'static str,
    },
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{kind} {id} introuvable")]
    NotFound { kind: &'static str, id: String },
    #[error("{0}")]
    FailedPrecondition(String),
    #[error("oasys-vmd: {0}")]
    Vmd(#[from] VmdError),
    #[error("images: {0}")]
    Image(#[from] oasys_image::ImageError),
    #[error("état: {0}")]
    State(#[from] oasys_cri_state::StateError),
    #[error("IPAM: {0}")]
    Ipam(#[from] oasys_net::IpamError),
    #[error("API Kubernetes: {0}")]
    Kube(#[from] kube::Error),
    #[error("E/S {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

impl From<CriError> for tonic::Status {
    fn from(error: CriError) -> Self {
        let message = error.to_string();
        match &error {
            CriError::Unimplemented { .. } => tonic::Status::unimplemented(message),
            CriError::InvalidArgument(_) => tonic::Status::invalid_argument(message),
            CriError::NotFound { .. } => tonic::Status::not_found(message),
            CriError::FailedPrecondition(_) => tonic::Status::failed_precondition(message),
            CriError::Vmd(inner) => tonic::Status::new(inner.code(), message),
            CriError::Image(oasys_image::ImageError::NotFound(_)) => {
                tonic::Status::not_found(message)
            }
            CriError::Image(oasys_image::ImageError::InvalidReference { .. }) => {
                tonic::Status::invalid_argument(message)
            }
            CriError::Kube(_) => tonic::Status::unavailable(message),
            _ => tonic::Status::internal(message),
        }
    }
}

pub type Result<T> = std::result::Result<T, CriError>;

pub(crate) fn io(path: impl std::fmt::Display) -> impl FnOnce(std::io::Error) -> CriError {
    let path = path.to_string();
    move |source| CriError::Io { path, source }
}
