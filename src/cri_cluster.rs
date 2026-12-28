//! `oasys cri up/down/status` : cluster Kubernetes où chaque pod est une micro-VM Apple.
//! Ordre de démarrage : oasys-vmd → VM control plane → manifestes → oasys-cri + oasys-csi → VM nœud.

use crate::cri_infra::{
    CriLayout, DAEMONS, DataDisk, Infra, InfraProcess, InfraVm, daemon_pid, find_binary,
    host_resources, start_daemon, stop_daemon, terminate_orphaned_vm_helpers,
};
use crate::cri_pki::{ClusterIdentity, copy_pki_files, ensure_pki, kubeconfig};
use crate::kube_client::OasysKubeClient;
use crate::platform_shared::{coredns_exact_name_rewrites, ensure_coredns_rewrite};
use crate::service::{self, Agent};
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result, bail};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{Node, Pod};
use k8s_openapi::jiff::Timestamp;
use kube::Api;
use kube::api::ListParams;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::signal::unix::{SignalKind, signal};

pub const POD_SUBNET: &str = "10.244.0.0/16";
pub const KUBERNETES_SERVICE_IP: Ipv4Addr = Ipv4Addr::new(10, 96, 0, 1);
pub const CLUSTER_DNS: &str = "10.96.0.10";
pub const NODE_NAME: &str = "oasys-node";
pub const CONTROL_PLANE_VM: &str = "oasys-cp";
pub const NODE_VM: &str = "oasys-node";
const SNAPSHOT_CRDS: [&str; 3] = [
    "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.4.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshotclasses.yaml",
    "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.4.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshotcontents.yaml",
    "https://raw.githubusercontent.com/kubernetes-csi/external-snapshotter/v8.4.0/client/config/crd/snapshot.storage.k8s.io_volumesnapshots.yaml",
];
const KUBELET_CONFIG: &str = include_str!("../guest/node-vm/kubelet-config.yaml");
const RUNTIME_CLASS: &str = include_str!("../guest/cp-vm/manifests/runtimeclass.yaml");
const COREDNS: &str = include_str!("../guest/cp-vm/manifests/coredns.yaml");
const STORAGE: &str = include_str!("../guest/cp-vm/manifests/storage.yaml");
const NO_POD_RESIZE: &str = include_str!("../guest/cp-vm/manifests/no-pod-resize.yaml");
/// Ports vsock des relais de la node-vm (CRI, CSI, enregistrement du plugin CSI).
const RELAY_PORTS: [u32; 3] = [0x4f41, 0x4f42, 0x4f43];

#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Registre local où `guest/build-images.sh` a poussé les images invitées.
    pub registry: String,
    pub k8s_version: String,
    /// Base kine externe (ex. Postgres plateforme) ; SQLite sur le disque de la VM sinon.
    pub kine_endpoint: Option<String>,
    pub vmd_bin: Option<PathBuf>,
    pub cri_bin: Option<PathBuf>,
    pub csi_bin: Option<PathBuf>,
    /// Runtime Darwin activé, avec son utilisateur dédié éventuel (ADR-012).
    pub darwin_runtime: Option<Option<String>>,
}

/// Options de la récupération explicite du service macOS qui tient les réseaux vmnet.
#[derive(Debug, Clone, Copy)]
pub struct RecoverNetworkOptions {
    /// Conserve les diagnostics mais ne modifie pas le service macOS.
    pub dry_run: bool,
    /// Attente maximale du retour du nœud et de son bail après le redémarrage.
    pub timeout: Duration,
}

struct Network {
    subnet: ipnet::Ipv4Net,
    gateway: Ipv4Addr,
    control_plane: Ipv4Addr,
    node: Ipv4Addr,
}

/// Adresse de l'hôte sur le réseau des pods : source des port-forward d'oasys-vmd (et donc du
/// gateway), seule adresse à qui une application peut confier des en-têtes d'identité.
pub fn pod_network_gateway() -> Result<Ipv4Addr> {
    Ok(network()?.gateway)
}

/// Adresse de la VM du control plane (source des requêtes de l'apiserver vers Dex).
pub fn control_plane_address() -> Result<Ipv4Addr> {
    Ok(network()?.control_plane)
}

fn network() -> Result<Network> {
    let subnet: ipnet::Ipv4Net = POD_SUBNET.parse()?;
    let gateway = subnet.hosts().next().context("pod CIDR vide")?;
    let infra = oasys_net::infra_addresses(subnet);
    Ok(Network {
        subnet,
        gateway,
        control_plane: infra.control_plane,
        node: infra.node,
    })
}

/// Pilote CSI d'oasys-csi (CSIDriver, StorageClass `oasys-apfs`).
const CSI_DRIVER: &str = "oasys.dev";
/// Socket CSI vu par le kubelet : relais vsock vers le socket hôte d'oasys-csi.
const GUEST_CSI_ENDPOINT: &str = "/var/lib/kubelet/plugins/oasys.dev/csi.sock";
/// Taille (creuse) du disque de la base kine du control plane.
const KINE_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Racine du kubelet (état, plugins, sockets) : fichier creux, quelques Mo réellement écrits.
/// Sa taille est la capacité `ephemeral-storage` annoncée par le nœud.
const KUBELET_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("runtime Tokio")
}

/// Écrit PKI, kubeconfigs et configurations partagées avec les VM.
fn write_cluster_files(layout: &CriLayout, net: &Network) -> Result<()> {
    let pki = layout.dir("pki");
    ensure_pki(
        &pki,
        &ClusterIdentity {
            control_plane_ip: net.control_plane,
            node_ip: net.node,
            kubernetes_service_ip: KUBERNETES_SERVICE_IP,
            node_name: NODE_NAME.into(),
        },
    )?;
    let cp = layout.dir("cp");
    copy_pki_files(
        &pki,
        &cp.join("pki"),
        &[
            "ca.crt",
            "ca.key",
            "apiserver.crt",
            "apiserver.key",
            "apiserver-kubelet-client.crt",
            "apiserver-kubelet-client.key",
            "sa.key",
            "sa.pub",
        ],
    )?;
    write_file_ensuring_parent(
        &cp.join("advertise-address"),
        &net.control_plane.to_string(),
    )?;
    crate::login::ensure_apiserver_files(&cp, net.gateway, crate::gateway::GATEWAY_HTTPS_PORT)?;
    let local = "https://127.0.0.1:6443";
    write_secret_file(
        &cp.join("controller-manager.kubeconfig"),
        &kubeconfig(&pki, "controller-manager", local)?,
    )?;
    write_secret_file(
        &cp.join("scheduler.kubeconfig"),
        &kubeconfig(&pki, "scheduler", local)?,
    )?;

    let server = format!("https://{}:6443", net.control_plane);
    let node = layout.dir("node");
    copy_pki_files(
        &pki,
        &node.join("pki"),
        &["ca.crt", "kubelet-server.crt", "kubelet-server.key"],
    )?;
    write_secret_file(
        &node.join("kubelet.kubeconfig"),
        &kubeconfig(&pki, "kubelet", &server)?,
    )?;
    write_file_ensuring_parent(
        &node.join("kubelet-config.yaml"),
        &KUBELET_CONFIG.replace("{{CLUSTER_DNS}}", CLUSTER_DNS),
    )?;
    write_file_ensuring_parent(&node.join("node-ip"), &net.node.to_string())?;
    write_secret_file(&layout.kubeconfig(), &kubeconfig(&pki, "admin", &server)?)?;
    Ok(())
}

fn control_plane_vm(
    layout: &CriLayout,
    net: &Network,
    options: &UpOptions,
    tools: &Path,
) -> InfraVm {
    let mut env =
        vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()];
    if let Some(endpoint) = &options.kine_endpoint {
        env.push(format!("KINE_ENDPOINT={endpoint}"));
    }
    InfraVm {
        id: CONTROL_PLANE_VM.into(),
        image: format!("{}/oasys/cp-vm:{}", options.registry, options.k8s_version),
        cpus: 2,
        memory_mib: 1536,
        ip: net.control_plane,
        prefix_len: net.subnet.prefix_len(),
        gateway: net.gateway,
        shares: vec![(layout.dir("cp"), "/var/lib/oasys/cp".into(), true)],
        relays: vec![],
        // Base kine (SQLite) hors du clone de l'image : l'état du cluster survit aux mises à jour.
        data_disks: vec![DataDisk {
            id: "kine".into(),
            capacity_bytes: KINE_DISK_BYTES,
        }],
        tools: tools.into(),
        process: InfraProcess {
            args: vec!["/usr/local/bin/cp-start.sh".into()],
            env,
            mounts: vec![
                ("/var/lib/oasys/cp".into(), "/var/lib/oasys/cp".into(), true),
                (DataDisk::guest_path("kine"), "/var/lib/kine".into(), false),
            ],
            privileged: false,
            // cp-start.sh redirige dex.<tld>:443 vers le gateway de l'hôte (nftables).
            capabilities: vec!["NET_ADMIN".into()],
        },
    }
}

fn node_vm(
    layout: &CriLayout,
    net: &Network,
    options: &UpOptions,
    tools: &Path,
) -> Result<InfraVm> {
    let (cpus, memory_mib) = host_resources()?;
    let rw = |dir: &str, guest: &str| (layout.dir(dir), guest.to_string(), false);
    let bind = |source: &str, destination: &str, read_only: bool| {
        (source.to_string(), destination.to_string(), read_only)
    };
    Ok(InfraVm {
        id: NODE_VM.into(),
        image: format!("{}/oasys/node-vm:{}", options.registry, options.k8s_version),
        // Capacité annoncée au scheduler = celle du Mac : la mémoire d'une VM n'est engagée
        // qu'à l'usage, le kubelet n'en consomme qu'une fraction (ADR-004).
        cpus,
        memory_mib: memory_mib * 3 / 4,
        ip: net.node,
        prefix_len: net.subnet.prefix_len(),
        gateway: net.gateway,
        shares: vec![
            rw("kubelet", "/var/lib/kubelet"),
            rw("pod-logs", "/var/log/pods"),
            rw("volumes", "/var/lib/oasys/volumes"),
            rw("hostpaths", "/var/lib/oasys/hostpaths"),
            (layout.dir("node"), "/var/lib/oasys/node".into(), true),
        ],
        relays: vec![
            (
                RELAY_PORTS[0],
                layout.socket("cri"),
                "/run/oasys/cri.sock".into(),
            ),
            (
                RELAY_PORTS[1],
                layout.socket("csi"),
                "/run/oasys/csi/csi.sock".into(),
            ),
            (
                RELAY_PORTS[2],
                layout.socket("csi-registration"),
                "/run/oasys/plugins_registry/oasys.dev-reg.sock".into(),
            ),
        ],
        // Racine du kubelet sur un ext4 local : cAdvisor ne sait pas mesurer un partage virtiofs,
        // et sans `rootFs` le kubelet ne sert plus `stats/summary` (kubectl top, metrics-server,
        // évictions). Seul `pods/`, que l'hôte lit (volumes, CSI, etc-hosts), reste partagé.
        data_disks: vec![DataDisk {
            id: "kubelet".into(),
            capacity_bytes: KUBELET_DISK_BYTES,
        }],
        tools: tools.into(),
        process: InfraProcess {
            args: vec!["/usr/local/bin/start-kubelet.sh".into()],
            env: vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()],
            mounts: vec![
                (
                    DataDisk::guest_path("kubelet"),
                    "/var/lib/kubelet".into(),
                    false,
                ),
                bind("/var/lib/kubelet/pods", "/var/lib/kubelet/pods", false),
                bind("/var/log/pods", "/var/log/pods", false),
                bind("/var/lib/oasys/volumes", "/var/lib/oasys/volumes", false),
                bind(
                    "/var/lib/oasys/hostpaths",
                    "/var/lib/oasys/hostpaths",
                    false,
                ),
                bind("/var/lib/oasys/node", "/etc/kubernetes", true),
                bind("/run/oasys", "/run/oasys", false),
                bind(
                    "/run/oasys/plugins_registry",
                    "/var/lib/kubelet/plugins_registry",
                    false,
                ),
                bind(
                    "/run/oasys/csi",
                    "/var/lib/kubelet/plugins/oasys.dev",
                    false,
                ),
            ],
            // Le kubelet gère le nœud : sysctl (/proc/sys), cgroups, montages de volumes. La VM
            // du nœud est sa frontière d'isolation (ADR-008).
            privileged: true,
            capabilities: vec![],
        },
    })
}

pub async fn kube(layout: &CriLayout) -> Result<kube::Client> {
    let kubeconfig = kube::config::Kubeconfig::read_from(layout.kubeconfig())?;
    let options = kube::config::KubeConfigOptions {
        context: Some("oasys-cri".into()),
        ..Default::default()
    };
    let config = kube::Config::from_custom_kubeconfig(kubeconfig, &options).await?;
    Ok(kube::Client::try_from(config)?)
}

async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut check: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if check().await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    bail!("{what} non prêt après {} s", timeout.as_secs())
}

pub fn node_ready(node: &Node) -> bool {
    node.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|conditions| {
            conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True")
        })
}

/// Le bail du kubelet a été renouvelé depuis `since`.
fn lease_renewed_since(lease: &Lease, since: Timestamp) -> bool {
    lease
        .spec
        .as_ref()
        .and_then(|spec| spec.renew_time.as_ref())
        .is_some_and(|renewed| renewed.0 >= since)
}

/// Nœud `Ready` et kubelet vivant depuis `since`. L'état du cluster survit aux redémarrages (kine
/// sur disque) : un `Ready` stocké peut dater du cluster précédent, et sa date de dernier signal
/// ne bouge que toutes les 5 min ; le bail, lui, est renouvelé toutes les 10 s par un kubelet en
/// marche.
async fn node_alive(client: &kube::Client, since: Timestamp) -> bool {
    let ready = Api::<Node>::all(client.clone())
        .get_opt(NODE_NAME)
        .await
        .ok()
        .flatten()
        .is_some_and(|node| node_ready(&node));
    ready
        && Api::<Lease>::namespaced(client.clone(), "kube-node-lease")
            .get_opt(NODE_NAME)
            .await
            .ok()
            .flatten()
            .is_some_and(|lease| lease_renewed_since(&lease, since))
}

pub fn up(paths: &OasysPaths, options: &UpOptions) -> Result<()> {
    if !(cfg!(target_os = "macos") && cfg!(target_arch = "aarch64")) {
        bail!("oasys cri requiert macOS 26+ sur Apple Silicon");
    }
    let layout = CriLayout::new(paths);
    layout.ensure()?;
    for artifact in ["vmlinux", "initfs.ext4"] {
        if !layout.guest(artifact).is_file() {
            bail!(
                "{} absent — lancer guest/kernel/build.sh et guest/initfs/build.sh (docs/oasys-cri/RUNBOOK.md)",
                layout.guest(artifact).display()
            );
        }
    }
    let net = network()?;
    write_cluster_files(&layout, &net)?;
    let started = Instant::now();

    let vmd_bin = find_binary(paths, "oasys-vmd", options.vmd_bin.as_deref())?;
    let previous_vmd = daemon_pid(&layout, "oasys-vmd");
    let vmd = start_daemon(
        &layout,
        "oasys-vmd",
        &vmd_bin,
        &[
            "--socket".into(),
            layout.socket("vmd").display().to_string(),
            "--state-dir".into(),
            layout.dir("vmd").display().to_string(),
            "--pod-subnet".into(),
            POD_SUBNET.into(),
        ],
        &layout.socket("vmd"),
    )?;
    println!("✔ oasys-vmd");
    // Un nouvel oasys-vmd n'a plus aucune pod-vm : oasys-cri ne réaligne son état sur les VM
    // qu'à son démarrage (`recover`), il est donc relancé, sinon le kubelet recrée sans fin des
    // conteneurs dans des VM disparues au lieu de recréer les sandbox.
    if previous_vmd != Some(vmd) && stop_daemon(&layout, "oasys-cri") {
        println!("oasys-cri relancé : ses pod-vm ont disparu avec l'ancien oasys-vmd");
    }

    let rt = runtime()?;
    let tools = rt.block_on(async {
        let infra = Infra::open(&layout, &options.registry).await?;
        let tools = infra
            .image_disk(&format!("{}/oasys/tools:latest", options.registry))
            .await?;
        if infra
            .ensure_running(&control_plane_vm(&layout, &net, options, &tools))
            .await?
        {
            println!("✔ VM {CONTROL_PLANE_VM} démarrée ({})", net.control_plane);
        }
        let client = kube(&layout).await?;
        wait_for("kube-apiserver", Duration::from_secs(180), || {
            let client = client.clone();
            async move { client.apiserver_version().await.is_ok() }
        })
        .await?;
        println!("✔ kube-apiserver https://{}:6443", net.control_plane);
        anyhow::Ok(tools)
    })?;

    let kube_admin = OasysKubeClient::connect_kubeconfig(&layout.kubeconfig(), "oasys-cri")?;
    // Applying the bootstrap ConfigMap owns `data.Corefile` through SSA. Preserve Oasys'
    // existing public-to-Service rewrites before that apply, otherwise a `cri up` would make
    // in-cluster OIDC clients resolve `dex.<tld>` through the host resolver again.
    let coredns_rewrites = kube_admin
        .configmap_value("kube-system", "coredns", "Corefile")?
        .map(|corefile| coredns_exact_name_rewrites(&corefile))
        .unwrap_or_default();
    kube_admin.apply_yaml_str(RUNTIME_CLASS)?;
    kube_admin.apply_yaml_str(&COREDNS.replace("{{CLUSTER_DNS}}", CLUSTER_DNS))?;
    for (public, service) in coredns_rewrites {
        ensure_coredns_rewrite(&kube_admin, &public, &service)?;
    }
    for url in SNAPSHOT_CRDS {
        kube_admin
            .apply_yaml_url(url)
            .with_context(|| format!("CRD de snapshots {url}"))?;
    }
    kube_admin.apply_yaml_str(STORAGE)?;
    kube_admin.apply_yaml_str(NO_POD_RESIZE)?;
    println!(
        "✔ RuntimeClass oasys(-macos/-windows/-darwin), CoreDNS, StorageClass oasys-apfs, refus de pods/resize"
    );

    let cri_bin = find_binary(paths, "oasys-cri", options.cri_bin.as_deref())?;
    start_daemon(
        &layout,
        "oasys-cri",
        &cri_bin,
        &cri_args(&layout, &tools, options),
        &layout.socket("cri"),
    )?;
    let csi_bin = find_binary(paths, "oasys-csi", options.csi_bin.as_deref())?;
    start_daemon(
        &layout,
        "oasys-csi",
        &csi_bin,
        &[
            "--socket".into(),
            layout.socket("csi").display().to_string(),
            "--root".into(),
            layout.root.display().to_string(),
            "--kubeconfig".into(),
            layout.kubeconfig().display().to_string(),
        ],
        &layout.socket("csi"),
    )?;
    // Le kubelet (grpc-go) envoie le chemin du socket comme `:authority`, que h2 (tonic) refuse :
    // l'enregistrement du pilote passe par le serveur HTTP/2 de swift-nio.
    start_daemon(
        &layout,
        "oasys-csi-registration",
        &vmd_bin,
        &[
            "plugin-registration".into(),
            "--socket".into(),
            layout.socket("csi-registration").display().to_string(),
            "--type".into(),
            "CSIPlugin".into(),
            "--name".into(),
            CSI_DRIVER.into(),
            "--endpoint".into(),
            GUEST_CSI_ENDPOINT.into(),
        ],
        &layout.socket("csi-registration"),
    )?;
    println!("✔ oasys-cri, oasys-csi");

    rt.block_on(async {
        let infra = Infra::open(&layout, &options.registry).await?;
        if infra
            .ensure_running(&node_vm(&layout, &net, options, &tools)?)
            .await?
        {
            println!("✔ VM {NODE_VM} démarrée ({})", net.node);
        }
        let client = kube(&layout).await?;
        let since = Timestamp::now();
        wait_for("nœud oasys-node", Duration::from_secs(180), || {
            let client = client.clone();
            async move { node_alive(&client, since).await }
        })
        .await
    })?;
    println!(
        "✔ nœud {NODE_NAME} Ready en {} s",
        started.elapsed().as_secs()
    );
    println!(
        "\nexport KUBECONFIG={}\nkubectl run nginx --image=nginx:1.27 && kubectl get pod nginx -o wide",
        layout.kubeconfig().display()
    );
    Ok(())
}

/// Attend que le nœud soit Ready (après un redémarrage du cluster par `oasys upgrade`).
pub fn wait_ready(paths: &OasysPaths, timeout: Duration) -> Result<()> {
    let layout = CriLayout::new(paths);
    let layout = &layout;
    let since = Timestamp::now();
    runtime()?.block_on(wait_for("nœud oasys-node", timeout, move || async move {
        match kube(layout).await {
            Ok(client) => node_alive(&client, since).await,
            Err(_) => false,
        }
    }))
}

/// Récupère un réseau vmnet laissé en échec par `InternetSharing`.
///
/// `vmnet_network_create` délègue la création du réseau partagé à ce service système. Quand il
/// conserve une réservation après la mort d'oasys-vmd, ni les retries du superviseur ni un autre
/// CIDR ne peuvent la libérer. La commande est volontairement explicite : elle demande `sudo`,
/// ne touche ni aux disques ni aux données Kubernetes. Il redémarre ensuite l'agent de cluster :
/// les micro-VM ont perdu leur interface lors du redémarrage de `NetworkSharing` et doivent être
/// recréées, tandis que les volumes et l'état Kubernetes sont conservés.
pub fn recover_network(paths: &OasysPaths, options: RecoverNetworkOptions) -> Result<()> {
    let layout = CriLayout::new(paths);
    let diagnostic = write_vmnet_diagnostic(&layout)?;
    println!("diagnostic vmnet enregistré : {}", diagnostic.display());

    if options.dry_run {
        println!(
            "simulation : exécuterait `sudo killall InternetSharing`, \
             puis `oasys service restart cluster`"
        );
        return Ok(());
    }

    println!("redémarrage du service réseau macOS (mot de passe administrateur requis)…");
    stop_internet_sharing(false)?;

    println!("InternetSharing relancé par macOS ; recréation des micro-VM du cluster…");
    service::restart(Agent::Cluster)
        .context("redémarrage de l'agent dev.oasys.cluster impossible")?;
    println!("agent cluster relancé ; attente de l'API Kubernetes et du nœud…");
    wait_for_recovered_node(paths, options.timeout)?;
    println!("✔ réseau vmnet récupéré : l'API Kubernetes et oasys-node sont prêts");
    Ok(())
}

fn wait_for_recovered_node(paths: &OasysPaths, timeout: Duration) -> Result<()> {
    let layout = CriLayout::new(paths);
    let since = Timestamp::now();
    runtime()?.block_on(wait_for("nœud oasys-node", timeout, move || {
        let layout = layout.clone();
        async move {
            match kube(&layout).await {
                Ok(client) => node_alive(&client, since).await,
                Err(_) => false,
            }
        }
    }))
}

fn write_vmnet_diagnostic(layout: &CriLayout) -> Result<PathBuf> {
    use std::fmt::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("horloge système antérieure à Unix epoch")?
        .as_secs();
    let path = layout
        .dir("diagnostics")
        .join(format!("vmnet-{timestamp}.txt"));
    let mut report = format!(
        "Oasys vmnet recovery diagnostic\n\nVMD log: {}\n\n",
        layout.log_file("oasys-vmd").display()
    );
    for (program, args) in [
        ("/sbin/ifconfig", vec!["-a"]),
        ("/usr/sbin/netstat", vec!["-rn", "-f", "inet"]),
    ] {
        let _ = writeln!(report, "$ {program} {}", args.join(" "));
        match Command::new(program).args(&args).output() {
            Ok(output) => {
                report.push_str(&String::from_utf8_lossy(&output.stdout));
                if !output.stderr.is_empty() {
                    report.push_str(&String::from_utf8_lossy(&output.stderr));
                }
                let _ = writeln!(report, "[exit: {}]\n", output.status);
            }
            Err(error) => {
                let _ = writeln!(report, "[impossible d'exécuter : {error}]\n");
            }
        }
    }
    if let Ok(vmd_log) = std::fs::read_to_string(layout.log_file("oasys-vmd")) {
        let _ = writeln!(report, "\n--- dernières erreurs vmnet ---");
        let vmnet_errors: Vec<_> = vmd_log
            .lines()
            .rev()
            .filter(|line| line.contains("vmnet_"))
            .take(40)
            .collect();
        for line in vmnet_errors.into_iter().rev() {
            let _ = writeln!(report, "{line}");
        }
    }
    write_file_ensuring_parent(&path, &report)?;
    Ok(path)
}

/// Intervalle entre deux vérifications du mode supervisé.
const SUPERVISE_INTERVAL: Duration = Duration::from_secs(15);
/// Attente avant un nouvel essai quand le démarrage échoue (registre pas encore prêt…).
const RETRY_DELAY: Duration = Duration::from_secs(30);
/// Nombre de démarrages vmnet consécutifs avant une récupération réseau automatique.
const VMNET_RECOVERY_THRESHOLD: u32 = 3;
/// Évite de relancer InternetSharing en boucle si macOS ne peut pas réparer son état.
const VMNET_RECOVERY_COOLDOWN: Duration = Duration::from_secs(5 * 60);

/// État du cluster vu par la supervision.
enum Health {
    Healthy,
    /// Démon ou VM absent : `up` complète ce qui manque.
    Incomplete,
    /// Une VM d'infrastructure s'est arrêtée sous des démons vivants (hibernation du Mac, arrêt
    /// de l'invité) : les pod-vms sont tombées avec elle, tout le cluster redémarre.
    VmLost,
}

async fn health(layout: &CriLayout, registry: &str) -> Health {
    if DAEMONS
        .iter()
        .any(|daemon| daemon_pid(layout, daemon).is_none())
    {
        return Health::Incomplete;
    }
    let Ok(infra) = Infra::open(layout, registry).await else {
        return Health::Incomplete;
    };
    for vm in [CONTROL_PLANE_VM, NODE_VM] {
        match infra.stopped(vm).await {
            Ok(None) => return Health::Incomplete,
            Ok(Some(true)) => return Health::VmLost,
            Ok(Some(false)) => {}
            Err(_) => return Health::Incomplete,
        }
    }
    Health::Healthy
}

/// `oasys cri run` : mode supervisé, lancé par launchd (`oasys service install`). Démarre le
/// cluster, le relance quand un démon ou une VM d'infrastructure tombe, et l'arrête proprement
/// sur SIGTERM (`launchctl kickstart -k` d'`oasys upgrade`, fermeture de session, arrêt du Mac).
/// Après un arrêt brutal, les démons encore vivants sont repris par leur fichier de PID.
pub fn run(paths: &OasysPaths, options: &UpOptions) -> Result<()> {
    let layout = CriLayout::new(paths);
    let rt = runtime()?;
    let stop = Arc::new(AtomicBool::new(false));
    rt.block_on(async {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let stop = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            stop.store(true, Ordering::SeqCst);
        });
        anyhow::Ok(())
    })?;
    let mut next_check = Instant::now();
    let mut vmnet_failures: u32 = 0;
    let mut last_vmnet_recovery: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        if Instant::now() >= next_check {
            let health = rt.block_on(health(&layout, &options.registry));
            let delay = if let Health::Healthy = health {
                SUPERVISE_INTERVAL
            } else {
                if let Health::VmLost = health {
                    println!("VM d'infrastructure arrêtée : redémarrage complet du cluster");
                    if let Err(error) = down(paths, false) {
                        eprintln!("arrêt incomplet : {error:#}");
                    }
                } else {
                    println!("cluster incomplet : démarrage");
                }
                match up(paths, options) {
                    Ok(()) => {
                        vmnet_failures = 0;
                        SUPERVISE_INTERVAL
                    }
                    Err(error) => {
                        if has_storage_attachment_error(&error) {
                            eprintln!(
                                "attachement de disque Virtualization bloqué : arrêt des VM orphelines avant le nouvel essai"
                            );
                            if let Err(cleanup_error) = down(paths, false) {
                                eprintln!("nettoyage des VM incomplet : {cleanup_error:#}");
                            }
                        }
                        if latest_vmd_error_is_vmnet(&layout) {
                            vmnet_failures = vmnet_failures.saturating_add(1);
                            let cooldown_elapsed = last_vmnet_recovery.is_none_or(|previous| {
                                previous.elapsed() >= VMNET_RECOVERY_COOLDOWN
                            });
                            if vmnet_failures >= VMNET_RECOVERY_THRESHOLD && cooldown_elapsed {
                                let diagnostic = write_vmnet_diagnostic(&layout).ok();
                                if let Some(path) = diagnostic {
                                    eprintln!(
                                        "vmnet bloqué : diagnostic enregistré : {}",
                                        path.display()
                                    );
                                }
                                eprintln!(
                                    "{vmnet_failures} échecs vmnet consécutifs : récupération automatique d'InternetSharing"
                                );
                                last_vmnet_recovery = Some(Instant::now());
                                match stop_internet_sharing(true) {
                                    Ok(()) => {
                                        eprintln!(
                                            "InternetSharing relancé ; recréation propre des micro-VM au prochain essai"
                                        );
                                        if let Err(cleanup_error) = down(paths, false) {
                                            eprintln!(
                                                "arrêt des VM après vmnet incomplet : {cleanup_error:#}"
                                            );
                                        }
                                        vmnet_failures = 0;
                                    }
                                    Err(recovery_error) => eprintln!(
                                        "récupération vmnet automatique impossible : {recovery_error:#}. \\
                                         Lance `oasys cri recover-network` dans un terminal, ou autorise précisément \\
                                         `sudo -n /usr/bin/killall InternetSharing` (voir le runbook)."
                                    ),
                                }
                            }
                        } else {
                            vmnet_failures = 0;
                        }
                        eprintln!(
                            "démarrage échoué : {error:#} — nouvel essai dans {} s",
                            RETRY_DELAY.as_secs()
                        );
                        RETRY_DELAY
                    }
                }
            };
            next_check = Instant::now() + delay;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("arrêt demandé : arrêt du cluster");
    down(paths, false)
}

fn stop_internet_sharing(non_interactive: bool) -> Result<()> {
    let mut command = Command::new("sudo");
    if non_interactive {
        // Un agent launchd ne doit jamais ouvrir de demande de mot de passe sans terminal.
        command.arg("-n");
    }
    let output = command
        .args(["/usr/bin/killall", "InternetSharing"])
        .output()
        .context("exécution de `sudo killall InternetSharing` impossible")?;
    if output.status.success() {
        return Ok(());
    }
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    match output.status.code() {
        // Le démon peut être inactif entre deux demandes vmnet. launchd en créera une nouvelle
        // instance lorsque le prochain démarrage de VM demandera son réseau partagé. `sudo -n`
        // retourne aussi 1 quand il manque une autorisation : ne jamais confondre les deux.
        Some(1) if killall_reports_no_process(&diagnostic) => {
            println!("InternetSharing n'était pas actif ; poursuite de la récupération…");
            Ok(())
        }
        _ => bail!(
            "InternetSharing n'a pas pu être arrêté (statut {}) : {}",
            output.status,
            diagnostic.trim()
        ),
    }
}

fn killall_reports_no_process(output: &str) -> bool {
    output.contains("No matching processes were found")
}

fn has_storage_attachment_error(error: &anyhow::Error) -> bool {
    format!("{error:#}").contains("storage device attachment is invalid")
}

/// L'erreur la plus récente est utilisée, jamais une ancienne occurrence dans le journal : une
/// récupération réussie suivie d'une panne différente ne doit pas relancer InternetSharing.
fn latest_vmd_error_is_vmnet(layout: &CriLayout) -> bool {
    std::fs::read_to_string(layout.log_file("oasys-vmd"))
        .ok()
        .and_then(|log| {
            log.lines()
                .rev()
                .find(|line| line.contains("Error:"))
                .map(str::to_owned)
        })
        .is_some_and(|line| line.contains("vmnet_network_create"))
}

pub fn down(paths: &OasysPaths, purge: bool) -> Result<()> {
    let layout = CriLayout::new(paths);
    if daemon_pid(&layout, "oasys-vmd").is_some() {
        let removed = runtime()?.block_on(async {
            let infra = Infra::open(&layout, "127.0.0.1:5050").await?;
            infra.delete_all().await
        });
        // Les démons s'arrêtent quoi qu'il arrive : un oasys-cri survivant garderait un état qui
        // désigne des VM disparues avec oasys-vmd (qui emporte ses VM en s'arrêtant).
        match removed {
            Ok(removed) => println!("✔ {removed} VM supprimée(s)"),
            Err(error) => eprintln!("suppression des VM incomplète : {error:#}"),
        }
    }
    for daemon in DAEMONS {
        if stop_daemon(&layout, daemon) {
            println!("✔ {daemon} arrêté");
        }
    }
    match terminate_orphaned_vm_helpers(&layout) {
        Ok(pids) if !pids.is_empty() => {
            println!("✔ helpers Virtualization orphelins arrêtés : {pids:?}");
        }
        Ok(_) => {}
        Err(error) => eprintln!("nettoyage des helpers Virtualization incomplet : {error:#}"),
    }
    if purge && layout.root.is_dir() {
        for entry in std::fs::read_dir(&layout.root)? {
            let entry = entry?;
            if entry.file_name() == "guest" {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                std::fs::remove_dir_all(&path)?;
            } else {
                std::fs::remove_file(&path)?;
            }
        }
        println!(
            "✔ état supprimé (noyau et initfs conservés dans {})",
            layout.dir("guest").display()
        );
    }
    Ok(())
}

/// Un cluster `oasys cri` tourne sur ce Mac, ou launchd l'y garde.
pub fn in_use(paths: &OasysPaths) -> bool {
    service::installed(Agent::Cluster) || daemon_pid(&CriLayout::new(paths), "oasys-vmd").is_some()
}

pub fn status(paths: &OasysPaths) -> Result<()> {
    let layout = CriLayout::new(paths);
    for daemon in DAEMONS {
        match daemon_pid(&layout, daemon) {
            Some(pid) => println!("  {daemon:<10} actif (pid {pid})"),
            None => println!("  {daemon:<10} arrêté"),
        }
    }
    if daemon_pid(&layout, "oasys-vmd").is_none() {
        return Ok(());
    }
    runtime()?.block_on(async {
        let infra = Infra::open(&layout, "127.0.0.1:5050").await?;
        let version = infra.vmd.version().await?;
        println!(
            "\nVM (oasys-vmd {}, Containerization {}) :",
            version.vmd_version, version.containerization_version
        );
        for vm in infra.list().await? {
            let Some(spec) = vm.spec else { continue };
            let state = oasys_vmd_client::proto::VmState::try_from(vm.state)
                .map_or("?", |s| s.as_str_name());
            let pod = match (
                spec.labels.get("oasys.dev/namespace"),
                spec.labels.get("oasys.dev/pod"),
            ) {
                (Some(ns), Some(name)) => format!("{ns}/{name}"),
                _ => "infrastructure".into(),
            };
            let id = &spec.id[..spec.id.len().min(16)];
            println!(
                "  {id:<18} {state:<18} {:>2} vCPU {:>6} MiB  {pod}",
                spec.cpus, spec.memory_mib
            );
        }
        if layout.kubeconfig().is_file() {
            let client = kube(&layout).await?;
            let listing = tokio::time::timeout(Duration::from_secs(5), async {
                let nodes = Api::<Node>::all(client.clone())
                    .list(&ListParams::default())
                    .await?;
                let pods = Api::<Pod>::all(client).list(&ListParams::default()).await?;
                Ok::<_, kube::Error>((nodes, pods))
            })
            .await;
            match listing {
                Ok(Ok((nodes, pods))) => {
                    for node in nodes.items {
                        let name = node.metadata.name.clone().unwrap_or_default();
                        println!(
                            "\nnœud {name} : {}",
                            if node_ready(&node) {
                                "Ready"
                            } else {
                                "NotReady"
                            }
                        );
                    }
                    println!("pods : {}", pods.items.len());
                    for pod in pods.items {
                        let phase = pod
                            .status
                            .as_ref()
                            .and_then(|s| s.phase.clone())
                            .unwrap_or_default();
                        let ip = pod
                            .status
                            .as_ref()
                            .and_then(|s| s.pod_ip.clone())
                            .unwrap_or_default();
                        println!(
                            "  {}/{} {phase} {ip}",
                            pod.metadata.namespace.unwrap_or_default(),
                            pod.metadata.name.unwrap_or_default()
                        );
                    }
                }
                _ => println!("\nAPI Kubernetes injoignable"),
            }
        }
        Ok(())
    })
}

/// Arguments d'oasys-cri : sockets, invité Linux, réseau, et runtime Darwin optionnel.
fn cri_args(layout: &CriLayout, tools: &std::path::Path, options: &UpOptions) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--socket".into(),
        layout.socket("cri").display().to_string(),
        "--vmd-socket".into(),
        layout.socket("vmd").display().to_string(),
        "--state-dir".into(),
        layout.root.display().to_string(),
        "--kernel".into(),
        layout.guest("vmlinux").display().to_string(),
        "--initfs".into(),
        layout.guest("initfs.ext4").display().to_string(),
        "--tools".into(),
        tools.display().to_string(),
        "--pod-subnet".into(),
        POD_SUBNET.into(),
        "--cluster-dns".into(),
        CLUSTER_DNS.into(),
        "--registry-mirror".into(),
        options.registry.clone(),
        "--kubeconfig".into(),
        layout.kubeconfig().display().to_string(),
    ];
    if let Some(run_as) = &options.darwin_runtime {
        args.push("--enable-darwin-runtime".into());
        if let Some(user) = run_as {
            args.push("--darwin-run-as".into());
            args.push(user.clone());
        }
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lease_renewed_after_the_wait_started_counts() {
        use k8s_openapi::api::coordination::v1::LeaseSpec;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime;
        let since: Timestamp = "2026-12-11T01:00:00Z".parse().unwrap();
        let lease = |renewed: Option<&str>| Lease {
            spec: Some(LeaseSpec {
                renew_time: renewed.map(|t| MicroTime(t.parse().unwrap())),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(lease_renewed_since(
            &lease(Some("2026-12-11T01:00:05Z")),
            since
        ));
        assert!(!lease_renewed_since(
            &lease(Some("2026-12-11T00:59:50Z")),
            since
        ));
        assert!(!lease_renewed_since(&lease(None), since));
        assert!(!lease_renewed_since(&Lease::default(), since));
    }

    #[test]
    fn network_plan_reserves_infra_addresses() {
        let net = network().expect("network");
        assert_eq!(net.gateway, Ipv4Addr::new(10, 244, 0, 1));
        assert_eq!(net.control_plane, Ipv4Addr::new(10, 244, 255, 254));
        assert_eq!(net.node, Ipv4Addr::new(10, 244, 255, 253));
    }

    #[test]
    fn vmnet_recovery_diagnostic_keeps_recent_vmnet_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = CriLayout {
            root: dir.path().to_path_buf(),
        };
        layout.ensure().expect("layout");
        std::fs::write(
            layout.log_file("oasys-vmd"),
            "info\nError: vmnet_network_create: vmnet_return_t(rawValue: 1001)\n",
        )
        .expect("vmd log");

        let diagnostic = write_vmnet_diagnostic(&layout).expect("diagnostic");
        let contents = std::fs::read_to_string(diagnostic).expect("contents");
        assert!(contents.contains("vmnet_network_create"));
        assert!(contents.contains("/sbin/ifconfig -a"));
    }

    #[test]
    fn recognizes_recoverable_start_failures() {
        assert!(has_storage_attachment_error(&anyhow::anyhow!(
            "VZErrorDomain: The storage device attachment is invalid."
        )));
        assert!(!has_storage_attachment_error(&anyhow::anyhow!(
            "vmnet_network_create: vmnet_return_t(rawValue: 1001)"
        )));

        let dir = tempfile::tempdir().expect("tempdir");
        let layout = CriLayout {
            root: dir.path().to_path_buf(),
        };
        layout.ensure().expect("layout");
        std::fs::write(
            layout.log_file("oasys-vmd"),
            "Error: vmnet_network_create: vmnet_return_t(rawValue: 1001)\n",
        )
        .expect("vmd log");
        assert!(latest_vmd_error_is_vmnet(&layout));
        std::fs::write(
            layout.log_file("oasys-vmd"),
            "Error: vmnet_network_create: stale\nError: unrelated startup failure\n",
        )
        .expect("vmd log");
        assert!(!latest_vmd_error_is_vmnet(&layout));
    }

    #[test]
    fn distinguishes_an_inactive_service_from_a_missing_sudo_authorization() {
        assert!(killall_reports_no_process(
            "No matching processes were found"
        ));
        assert!(!killall_reports_no_process("sudo: a password is required"));
    }

    #[test]
    fn cluster_files_are_written_for_both_vms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = CriLayout {
            root: dir.path().to_path_buf(),
        };
        layout.ensure().expect("layout");
        write_cluster_files(&layout, &network().expect("network")).expect("files");
        let kubelet = std::fs::read_to_string(layout.dir("node").join("kubelet-config.yaml"))
            .expect("kubelet");
        assert!(kubelet.contains("- \"10.96.0.10\""));
        assert!(kubelet.contains("containerRuntimeEndpoint: unix:///run/oasys/cri.sock"));
        assert!(kubelet.contains("PodAndContainerStatsFromCRI: true"));
        assert!(layout.dir("cp").join("pki/sa.key").is_file());
        assert!(
            !layout.dir("node").join("pki/ca.key").exists(),
            "la clé de CA ne quitte pas le control plane"
        );
        let admin = std::fs::read_to_string(layout.kubeconfig()).expect("kubeconfig");
        assert!(admin.contains("https://10.244.255.254:6443"));
    }

    #[test]
    fn embedded_manifests_parse() {
        for raw in [
            RUNTIME_CLASS,
            STORAGE,
            &COREDNS.replace("{{CLUSTER_DNS}}", CLUSTER_DNS),
        ] {
            let docs = crate::kube_client::parse_yaml_documents(raw).expect("yaml");
            assert!(!docs.is_empty());
        }
    }
}
