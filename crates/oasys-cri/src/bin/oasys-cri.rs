use anyhow::Context;
use axum::routing::get;
use clap::Parser;
use oasys_cri::{CriConfig, CriService, Metrics, Runtime};
use oasys_cri_proto::runtime::v1::image_service_server::ImageServiceServer;
use oasys_cri_proto::runtime::v1::runtime_service_server::RuntimeServiceServer;
use oasys_vmd_client::{DEFAULT_SOCKET, VmdClient};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::codegen::http;

/// Démon CRI d'Oasys : un pod = une micro-VM Apple.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Socket CRI servi au kubelet (relayé dans la node-vm par vsock).
    #[arg(long, default_value = "/var/run/oasys/cri.sock")]
    socket: PathBuf,
    /// Socket de oasys-vmd.
    #[arg(long, default_value = DEFAULT_SOCKET)]
    vmd_socket: PathBuf,
    /// Racine d'état (défaut : ~/.oasys/cri).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Noyau invité (vmlinux).
    #[arg(long)]
    kernel: PathBuf,
    /// Système de fichiers initial invité (vminitd), ext4.
    #[arg(long)]
    initfs: PathBuf,
    /// Disque d'outils invités (nft, agents eBPF), ext4 en lecture seule.
    #[arg(long)]
    tools: Option<PathBuf>,
    #[arg(long, default_value = "10.244.0.0/16")]
    pod_subnet: ipnet::Ipv4Net,
    /// DNS du cluster injecté dans les pods sans `dnsConfig`.
    #[arg(long, default_value = "10.96.0.10")]
    cluster_dns: Vec<String>,
    /// Cache pull-through zot (`hôte:port`, HTTP).
    #[arg(long)]
    registry_mirror: Option<String>,
    /// Adresse du serveur de streaming (défaut : passerelle du pod CIDR, port 10010).
    #[arg(long)]
    streaming_addr: Option<SocketAddr>,
    #[arg(long, default_value = "127.0.0.1:9465")]
    metrics_addr: SocketAddr,
    /// Contexte kubeconfig du cluster oasys-cri (lecture des Pods, Services, NetworkPolicies).
    #[arg(long, default_value = "oasys-cri")]
    kube_context: String,
    /// Kubeconfig à utiliser (défaut : chargement standard, `$KUBECONFIG` puis `~/.kube/config`).
    #[arg(long)]
    kubeconfig: Option<PathBuf>,
    /// Fonctionne sans API Kubernetes (crictl seul).
    #[arg(long)]
    no_kube: bool,
    /// Active le handler `darwin` : processus confinés sur l'hôte, sans VM (ADR-012).
    #[arg(long)]
    enable_darwin_runtime: bool,
    /// Utilisateur dédié du runtime Darwin (ex. `_oasysdarwin`, règle sudoers du RUNBOOK).
    #[arg(long, requires = "enable_darwin_runtime")]
    darwin_run_as: Option<String>,
    /// Nœud Kubernetes servi (ressources étendues `oasys.dev/macos-vm`, `oasys.dev/windows-vm`).
    #[arg(long, default_value = "oasys-node")]
    node_name: String,
    /// VM Windows simultanées annoncées au scheduler.
    #[arg(long, default_value_t = 2)]
    windows_vms: u32,
}

async fn kube_client(context: &str, kubeconfig: Option<&PathBuf>) -> anyhow::Result<kube::Client> {
    let options = kube::config::KubeConfigOptions {
        context: Some(context.into()),
        ..Default::default()
    };
    let config = match kubeconfig {
        Some(path) => {
            kube::Config::from_custom_kubeconfig(
                kube::config::Kubeconfig::read_from(path)?,
                &options,
            )
            .await?
        }
        None => kube::Config::from_kubeconfig(&options).await?,
    };
    Ok(kube::Client::try_from(config)?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME non défini")?;
    let gateway = args
        .pod_subnet
        .hosts()
        .next()
        .context("pod CIDR sans adresse utilisable")?;
    let config = CriConfig {
        cri_socket: args.socket.clone(),
        vmd_socket: args.vmd_socket.clone(),
        state_dir: args.state_dir.unwrap_or_else(|| home.join(".oasys/cri")),
        guest_kernel: args.kernel,
        guest_initfs: args.initfs,
        guest_tools: args.tools,
        pod_subnet: args.pod_subnet,
        cluster_dns: args.cluster_dns,
        registry_mirror: args.registry_mirror,
        streaming_addr: args
            .streaming_addr
            .unwrap_or_else(|| SocketAddr::new(gateway.into(), 10010)),
        metrics_addr: args.metrics_addr,
        kubeconfig_context: (!args.no_kube).then_some(args.kube_context.clone()),
        darwin_runtime: args
            .enable_darwin_runtime
            .then(|| oasys_cri::guest::DarwinRuntime {
                run_as: args.darwin_run_as.clone(),
            }),
        node_name: args.node_name.clone(),
        windows_vms: args.windows_vms,
    };

    let vmd = VmdClient::connect(&config.vmd_socket)
        .await
        .with_context(|| format!("connexion à oasys-vmd ({})", config.vmd_socket.display()))?;
    let kube = match &config.kubeconfig_context {
        Some(context) => match kube_client(context, args.kubeconfig.as_ref()).await {
            Ok(client) => Some(client),
            Err(error) => {
                tracing::warn!(%error, %context, "API Kubernetes indisponible : plans de pod par annotation, sans réseau Services");
                None
            }
        },
        None => None,
    };
    let runtime = Runtime::new(config.clone(), vmd, kube.clone())?;
    if let Err(error) = runtime.recover().await {
        tracing::warn!(%error, "réconciliation initiale impossible");
    }

    {
        let runtime = runtime.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(10));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(error) = runtime.retire_lost_sandboxes().await {
                    tracing::debug!(%error, "état des VM de pods non vérifié");
                }
            }
        });
    }

    tokio::spawn(oasys_cri::streaming::serve(
        runtime.clone(),
        config.streaming_addr,
    ));

    let metrics = Arc::new(Metrics::default());
    let metrics_router = {
        let runtime = runtime.clone();
        let metrics = metrics.clone();
        axum::Router::new().route(
            "/metrics",
            get(move || {
                let runtime = runtime.clone();
                let metrics = metrics.clone();
                async move { oasys_cri::metrics::render(&runtime, &metrics).await }
            }),
        )
    };
    let metrics_listener = tokio::net::TcpListener::bind(config.metrics_addr)
        .await
        .with_context(|| format!("écoute des métriques sur {}", config.metrics_addr))?;
    tokio::spawn(async move { axum::serve(metrics_listener, metrics_router).await });

    if let Some(client) = &kube {
        if config.guest_tools.is_none() {
            tracing::warn!(
                "--tools absent : pas de nft dans les pod-vm Linux, Services et NetworkPolicy inactifs pour elles"
            );
        }
        let cluster_dns = config
            .cluster_dns
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        let gateway = runtime.ipam.gateway();
        tokio::spawn(oasys_net::watcher::run(
            client.clone(),
            gateway,
            vec![gateway, runtime.ipam.infra_addresses().node],
            cluster_dns,
            runtime.clone(),
        ));
        let client = client.clone();
        let node = config.node_name.clone();
        let windows_vms = config.windows_vms;
        tokio::spawn(async move {
            // Le kubelet efface les ressources étendues à son réenregistrement : republication.
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                ticker.tick().await;
                if let Err(error) =
                    oasys_cri::guest::publish_capacity(&client, &node, windows_vms).await
                {
                    tracing::debug!(%error, %node, "capacité macOS/Windows non publiée");
                }
            }
        });
    }

    if let Some(parent) = config.cri_socket.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("création de {}", parent.display()))?;
    }
    match std::fs::remove_file(&config.cri_socket) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("suppression de {}", config.cri_socket.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(&config.cri_socket)
        .with_context(|| format!("écoute sur {}", config.cri_socket.display()))?;
    tracing::info!(socket = %config.cri_socket.display(), "oasys-cri prêt");

    let service = CriService { runtime };
    let counter = metrics.clone();
    tonic::transport::Server::builder()
        .layer(tower::util::MapRequestLayer::new(
            move |request: http::Request<tonic::body::Body>| {
                counter.record(request.uri().path());
                request
            },
        ))
        .add_service(RuntimeServiceServer::new(service.clone()))
        .add_service(ImageServiceServer::new(service))
        .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    let _ = std::fs::remove_file(&config.cri_socket);
    Ok(())
}
