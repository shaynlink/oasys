//! Agent des invités macOS (vsock) et Windows (TCP + mTLS) d'oasys-vmd, et du runtime Darwin
//! sans VM (socket Unix sur l'hôte, processus confinés).

use anyhow::{Context, Result};
use clap::Parser;
use oasys_cri_proto::guest::v1::guest_agent_server::GuestAgentServer;
use oasys_guest_agent::bootstrap;
use oasys_guest_agent::confine::Confinement;
use oasys_guest_agent::process::ProcessTable;
use oasys_guest_agent::service::AgentService;
use oasys_guest_agent::stats::Stats;
use std::path::PathBuf;
use tonic::transport::Server;

#[derive(Debug, Parser)]
#[command(
    name = "oasys-guest-agent",
    version,
    about = "Agent invité d'oasys-vmd"
)]
struct Args {
    /// Interface du pod : périphérique macOS (en0) ou nom d'interface Windows (Ethernet).
    #[arg(long, default_value = if cfg!(windows) { "Ethernet" } else { "en0" })]
    interface: String,
    /// Écoute TCP + mTLS (Windows) au lieu du vsock (macOS).
    #[arg(long)]
    tcp: Option<std::net::SocketAddr>,
    /// Dossier des certificats mTLS (agent.crt, agent.key, ca.crt) et de network.conf ; par
    /// défaut, le dossier `oasys` du média de configuration d'oasys-vmd.
    #[arg(long, requires = "tcp")]
    config_dir: Option<PathBuf>,
    #[arg(long, default_value_t = oasys_guest_agent::VSOCK_PORT)]
    vsock_port: u32,
    /// Runtime Darwin : écoute sur ce socket Unix de l'hôte (lancé par oasys-vmd).
    #[arg(long, conflicts_with = "tcp", requires = "root")]
    unix: Option<PathBuf>,
    /// Runtime Darwin : racine du conteneur (rootfs Darwin extrait de l'image).
    #[arg(long, requires = "unix")]
    root: Option<PathBuf>,
    /// Runtime Darwin : confine les processus avec `sandbox-exec` (écriture limitée à la racine).
    #[arg(long, requires = "unix")]
    sandbox: bool,
    /// Runtime Darwin : utilisateur dédié des processus (`sudo -n -u`), ex. `_oasysdarwin`.
    #[arg(long, requires = "unix")]
    run_as: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    if let (Some(socket), Some(root)) = (&args.unix, &args.root) {
        let processes = ProcessTable::confined(Confinement {
            root: root.clone(),
            sandbox: args.sandbox,
            run_as: args.run_as.clone(),
        });
        let service = GuestAgentServer::new(AgentService::host(
            processes.clone(),
            Stats::start_descendants(),
        ));
        let _ = std::fs::remove_file(socket);
        let listener = tokio::net::UnixListener::bind(socket).context("écoute du socket Unix")?;
        tracing::info!(socket = %socket.display(), root = %root.display(), sandbox = args.sandbox, "agent du runtime Darwin");
        return Ok(Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::UnixListenerStream::new(listener),
                terminate(processes),
            )
            .await?);
    }
    let service = GuestAgentServer::new(AgentService::new(&args.interface, Stats::start()));
    if let Some(address) = args.tcp {
        let config_dir = match args.config_dir {
            Some(dir) => dir,
            None => bootstrap::find_config_dir(bootstrap::candidate_roots())
                .context("média de configuration oasys (oasys/ca.crt) introuvable")?,
        };
        let network =
            bootstrap::apply_network(&config_dir, &args.interface).context("réseau du pod")?;
        let tls =
            oasys_guest_agent::transport::tls_config(&config_dir).context("certificats mTLS")?;
        tracing::info!(%address, ip = %network.address_cidr, "agent invité (TCP + mTLS)");
        return Ok(Server::builder()
            .tls_config(tls)?
            .add_service(service)
            .serve(address)
            .await?);
    }
    serve_vsock(service, args.vsock_port).await
}

#[cfg(target_os = "macos")]
async fn serve_vsock(service: GuestAgentServer<AgentService>, port: u32) -> Result<()> {
    let socket = oasys_guest_agent::transport::vsock::listen(port).context("écoute vsock")?;
    tracing::info!(port, "agent invité (vsock)");
    Ok(Server::builder()
        .add_service(service)
        .serve_with_incoming(oasys_guest_agent::transport::vsock::incoming(socket))
        .await?)
}

#[cfg(not(target_os = "macos"))]
async fn serve_vsock(_: GuestAgentServer<AgentService>, _: u32) -> Result<()> {
    anyhow::bail!("le vsock n'est servi que sur un invité macOS : utiliser --tcp et --tls-dir")
}

/// SIGTERM/SIGINT de vmd : SIGTERM aux processus confinés, SIGKILL après 10 s, puis arrêt.
#[cfg(unix)]
async fn terminate(processes: ProcessTable) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(term) => term,
        Err(error) => {
            tracing::error!(%error, "SIGTERM non intercepté");
            return std::future::pending().await;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    processes.signal_all(libc::SIGTERM);
    for _ in 0..100 {
        if processes.is_empty() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    processes.signal_all(libc::SIGKILL);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

#[cfg(not(unix))]
async fn terminate(_: ProcessTable) {
    let _ = tokio::signal::ctrl_c().await;
}
