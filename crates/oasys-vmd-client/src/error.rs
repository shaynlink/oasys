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
    Rpc(tonic::Status),
    #[error("oasys-vmd a fermé le flux {stream} sans réponse finale")]
    StreamClosed { stream: &'static str },
    #[error("délai dépassé ({seconds} s) pour {operation}")]
    Timeout {
        operation: &'static str,
        seconds: u64,
    },
}

/// Sans `#[from]`, qui ferait du statut une cause : son message, déjà dans le nôtre, serait affiché
/// deux fois.
impl From<tonic::Status> for VmdError {
    fn from(status: tonic::Status) -> Self {
        Self::Rpc(status)
    }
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

    /// Échec du transport (oasys-vmd redémarré, connexion coupée) et non réponse d'oasys-vmd :
    /// l'opération peut être retentée, l'état du processus distant est inchangé.
    pub fn is_transport(&self) -> bool {
        match self {
            Self::Connect { .. } | Self::StreamClosed { .. } => true,
            Self::Timeout { .. } => false,
            Self::Rpc(status) => {
                if status.code() == tonic::Code::Unavailable {
                    return true;
                }
                let mut cause = std::error::Error::source(status);
                while let Some(error) = cause {
                    if error.is::<std::io::Error>() || error.is::<tonic::transport::Error>() {
                        return true;
                    }
                    cause = error.source();
                }
                false
            }
        }
    }
}

pub type Result<T> = std::result::Result<T, VmdError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_failures_are_distinguished_from_vmd_answers() {
        let broken = tonic::Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "stream closed because of a broken pipe",
        )));
        assert!(VmdError::Rpc(broken).is_transport());
        assert!(VmdError::Rpc(tonic::Status::unavailable("down")).is_transport());
        assert!(VmdError::StreamClosed { stream: "Wait" }.is_transport());
        assert!(!VmdError::Rpc(tonic::Status::not_found("process")).is_transport());
        assert!(
            !VmdError::Timeout {
                operation: "wait",
                seconds: 1
            }
            .is_transport()
        );
    }
}
