/// Erreurs du client oasys-vmd.
#[derive(Debug, thiserror::Error)]
pub enum VmdError {
    #[error("connexion à oasys-vmd ({path}) impossible: {source}")]
    Connect {
        path: String,
        #[source]
        source: tonic::transport::Error,
    },
    #[error("oasys-vmd: {0}")]
    Rpc(#[from] tonic::Status),
    #[error("oasys-vmd a fermé le flux {stream} sans réponse finale")]
    StreamClosed { stream: &'static str },
    #[error("délai dépassé ({seconds} s) pour {operation}")]
    Timeout {
        operation: &'static str,
        seconds: u64,
    },
}

impl VmdError {
    /// Code gRPC sous-jacent (`Unknown` pour les erreurs locales).
    pub fn code(&self) -> tonic::Code {
        match self {
            Self::Rpc(status) => status.code(),
            Self::Timeout { .. } => tonic::Code::DeadlineExceeded,
            Self::Connect { .. } => tonic::Code::Unavailable,
            Self::StreamClosed { .. } => tonic::Code::Unknown,
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.code() == tonic::Code::NotFound
    }
}

pub type Result<T> = std::result::Result<T, VmdError>;
