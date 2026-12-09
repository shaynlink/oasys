#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("argument invalide : {0}")]
    InvalidArgument(String),
    #[error("processus introuvable : {0}")]
    NotFound(String),
    #[error("{0} non pris en charge sur cet invité")]
    Unsupported(&'static str),
    #[error("commande `{command}` en échec ({status}) : {stderr}")]
    Command {
        command: String,
        status: String,
        stderr: String,
    },
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
}

impl From<AgentError> for tonic::Status {
    fn from(error: AgentError) -> Self {
        let message = error.to_string();
        match error {
            AgentError::InvalidArgument(_) => Self::invalid_argument(message),
            AgentError::NotFound(_) => Self::not_found(message),
            AgentError::Unsupported(_) => Self::unimplemented(message),
            AgentError::Command { .. } | AgentError::Io(_) => Self::internal(message),
        }
    }
}

pub type Result<T, E = AgentError> = std::result::Result<T, E>;

/// Exécute une commande système et renvoie sa sortie standard (erreur typée sinon).
pub fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = std::process::Command::new(program).args(args).output()?;
    if !output.status.success() {
        return Err(AgentError::Command {
            command: format!("{program} {}", args.join(" ")),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
