use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CsiError {
    #[error("argument invalide : {0}")]
    InvalidArgument(String),
    #[error("{kind} introuvable : {id}")]
    NotFound { kind: &'static str, id: String },
    #[error("{0}")]
    AlreadyExists(String),
    #[error("{0}")]
    FailedPrecondition(String),
    #[error("E/S sur {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("métadonnées {path}: {source}")]
    Metadata {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("API Kubernetes : {0}")]
    Kube(#[from] Box<kube::Error>),
}

impl From<kube::Error> for CsiError {
    fn from(error: kube::Error) -> Self {
        Self::Kube(Box::new(error))
    }
}

impl CsiError {
    pub fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { path, source }
    }
}

impl From<CsiError> for tonic::Status {
    fn from(error: CsiError) -> Self {
        let message = error.to_string();
        match error {
            CsiError::InvalidArgument(_) => Self::invalid_argument(message),
            CsiError::NotFound { .. } => Self::not_found(message),
            CsiError::AlreadyExists(_) => Self::already_exists(message),
            CsiError::FailedPrecondition(_) => Self::failed_precondition(message),
            CsiError::Io { .. } | CsiError::Metadata { .. } | CsiError::Kube(_) => {
                Self::internal(message)
            }
        }
    }
}

pub type Result<T, E = CsiError> = std::result::Result<T, E>;
