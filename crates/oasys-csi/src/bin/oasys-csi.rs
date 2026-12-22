//! Démon oasys-csi : services CSI sur un socket Unix (relayé en vsock vers la node-vm),
//! provisioner intégré connecté à l'API du cluster `oasys cri`. L'enregistrement auprès du
//! kubelet est servi par `oasys-vmd plugin-registration` (h2 refuse l'autorité du kubelet).

use anyhow::{Context, Result};
use clap::Parser;
use oasys_cri_proto::csi::v1 as csi;
use oasys_csi::provisioner::Provisioner;
use oasys_csi::service::CsiService;
use oasys_csi::volumes::VolumeStore;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;

#[derive(Debug, Parser)]
#[command(
    name = "oasys-csi",
    version,
    about = "Pilote CSI d'Oasys (volumes APFS)"
)]
struct Args {
    /// Socket CSI (Identity, Controller, Node).
    #[arg(long)]
    socket: PathBuf,
    /// Racine d'état d'`oasys cri` (volumes/, snapshots/, kubelet/).
    #[arg(long)]
    root: PathBuf,
    /// Kubeconfig du cluster ; sans lui, le provisioner intégré est désactivé.
    #[arg(long)]
    kubeconfig: Option<PathBuf>,
    #[arg(long, default_value = "oasys-cri")]
    kube_context: String,
    /// Période de réconciliation du provisioner, en secondes.
    #[arg(long, default_value_t = 3)]
    interval_secs: u64,
}

fn bind(path: &Path) -> Result<UnixListenerStream> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("création de {}", parent.display()))?;
    }
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("suppression de {}", path.display()));
        }
        _ => {}
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("écoute sur {}", path.display()))?;
    Ok(UnixListenerStream::new(listener))
}

async fn kube_client(path: &Path, context: &str) -> Result<kube::Client> {
    let kubeconfig = kube::config::Kubeconfig::read_from(path)
        .with_context(|| format!("lecture de {}", path.display()))?;
    let options = kube::config::KubeConfigOptions {
        context: Some(context.to_string()),
        ..Default::default()
    };
    let config = kube::Config::from_custom_kubeconfig(kubeconfig, &options).await?;
    Ok(kube::Client::try_from(config)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    // oci-client (oasys-image) active rustls avec aws-lc-rs et kube avec ring : face à deux
    // fournisseurs, rustls n'en choisit aucun et panique. aws-lc-rs, qui prend en charge les
    // algorithmes post-quantiques, est installé explicitement ; l'erreur signale seulement un
    // fournisseur déjà installé.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let store = VolumeStore::new(&args.root)?;
    let service = CsiService::new(store.clone(), args.root.join("kubelet"));

    if let Some(kubeconfig) = &args.kubeconfig {
        let client = kube_client(kubeconfig, &args.kube_context).await?;
        tokio::spawn(Provisioner::new(client, store).run(Duration::from_secs(args.interval_secs)));
    }

    let csi = Server::builder()
        .add_service(csi::identity_server::IdentityServer::new(service.clone()))
        .add_service(csi::controller_server::ControllerServer::new(
            service.clone(),
        ))
        .add_service(csi::node_server::NodeServer::new(service))
        .serve_with_incoming_shutdown(bind(&args.socket)?, async {
            let _ = tokio::signal::ctrl_c().await;
        });
    tracing::info!(socket = %args.socket.display(), "oasys-csi prêt");
    csi.await.context("serveur CSI")
}
