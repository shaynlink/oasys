use crate::platform::PlatformComponent;
use crate::platform_catalog::PlatformProfile;
use crate::stack::StackComponent;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

/// Oasys: orchestrateur de développement local sans Docker pour Apple Silicon.
#[derive(Debug, Parser)]
#[command(name = "oasys", version, about)]
pub struct Cli {
    /// Répertoire d'état alternatif (défaut: ~/.oasys ou $OASYS_HOME)
    #[arg(long, global = true)]
    pub home: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Diagnostique le Mac M3 Max, apple/container, Cilium/K8s, DNS et PKI
    Doctor(DoctorArgs),
    /// Initialise ~/.oasys et génère un manifeste Oasys dans le dossier cible
    Init(InitArgs),
    /// Traduit un fichier Compose en oasys.hcl et dit ce qui ne se traduit pas ; ne lance rien
    Import(ImportArgs),
    /// Valide un manifeste oasys.hcl ou oasys.yaml
    Validate(ManifestFileArg),
    /// Compare un manifeste à ce qui tourne, sans rien modifier, pas même dans ~/.oasys
    Plan(PlanArgs),
    /// Applique les différences annoncées par `oasys plan` ; relancé, ne change plus rien
    Apply(ApplyArgs),
    /// Applique puis synchronise les sources déclarées dans les blocs dev
    Dev(DevArgs),
    /// Expose explicitement des routes webhook/interaction avec un tunnel temporaire
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommand,
    },
    /// Isole un worktree Git dans son propre environnement de développement
    Branch {
        #[command(subcommand)]
        action: BranchCommand,
    },
    /// Gestion de la Root CA locale et des certificats TLS SAN
    Ca {
        #[command(subcommand)]
        action: CaCommand,
    },
    /// Connexion SSO de la CLI et de kubectl (device code Dex : passkey ou « Cet appareil »)
    Login {
        /// TLD des services Oasys (issuer https://dex.<tld>/dex)
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// N'ouvre pas le navigateur (l'URL et le code restent affichés)
        #[arg(long)]
        no_browser: bool,
    },
    /// Session SSO : jeton kubectl, identité, déconnexion, droits Kubernetes
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Certificats d'appareil : connexion « Cet appareil » à Dex, sans mot de passe
    Device {
        #[command(subcommand)]
        action: DeviceCommand,
    },
    /// Gestion DNS interne (sans .local) et serveur UDP local
    Dns {
        #[command(subcommand)]
        action: DnsCommand,
    },
    /// Pilotage du cluster Kubernetes sur apple/container + Cilium
    Cluster {
        #[command(subcommand)]
        action: ClusterCommand,
    },
    /// Rendu, isolation réseau et provisioning des services d'un environnement
    Env {
        #[command(subcommand)]
        action: EnvCommand,
    },
    /// Gestion des réseaux vmnet isolés (apple/container)
    Network {
        #[command(subcommand)]
        action: NetworkCommand,
    },
    /// Cache OCI pull-through et unification APFS des dépendances
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
    /// Inspection et sauvegarde de la base interne LiliaDB (~/.oasys/state/oasys.lilia)
    State {
        #[command(subcommand)]
        action: StateCommand,
    },
    /// Build Grafana depuis les sources officielles et déploie avec des manifestes Oasys
    Grafana {
        #[command(subcommand)]
        action: GrafanaCommand,
    },
    /// Build & déploie toute la stack observabilité/load-testing depuis les sources officielles
    Stack {
        #[command(subcommand)]
        action: StackCommand,
    },
    /// Plateforme modulaire: profils, modules à la carte et backends partagés uniques (Postgres, Valkey, zot, Dex)
    Platform {
        #[command(subcommand)]
        action: PlatformCommand,
    },
    /// Gateway HTTPS/HTTP locale (SNI TLS + port-forward K8s + DNS intégré)
    Gateway {
        #[command(subcommand)]
        action: GatewayCommand,
    },
    /// Cluster Kubernetes où chaque pod est une micro-VM Apple (oasys-vmd + oasys-cri)
    Cri {
        #[command(subcommand)]
        action: CriCommand,
    },
    /// Suit en direct l'état, les métriques et les journaux du cluster, ou du moteur natif sur un
    /// Mac sans cluster ; notifie les erreurs
    Watch(WatchArgs),
    /// Moteur natif : une micro-VM par application, sans Kubernetes (`engine = "native"`)
    Native {
        #[command(subcommand)]
        action: NativeCommand,
    },
    /// Agents launchd qui gardent registre, cluster et gateway en marche (redémarrage inclus)
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },
    /// Compile et installe une version d'oasys depuis git (binaires, artefacts invités), recharge
    /// les agents et réapplique la plateforme
    Upgrade {
        /// Tag, branche ou commit à installer
        #[arg(long = "ref", default_value = "main")]
        reference: String,
        /// Dépôt oasys (URL ou chemin local)
        #[arg(long, default_value = crate::upgrade::DEFAULT_REPOSITORY)]
        repo: String,
        /// Ne reconstruit pas noyau, initfs et images invitées
        #[arg(long)]
        skip_guest: bool,
        /// Identité de signature du trousseau pour tous les binaires (mémorisée) : l'autorisation
        /// « Réseau local » de macOS survit alors aux mises à jour
        #[arg(long)]
        codesign_identity: Option<String>,
        /// Revient à la version précédente
        #[arg(long, conflicts_with_all = ["reference", "repo", "skip_guest", "codesign_identity"])]
        rollback: bool,
    },
    /// Images de VM des pods macOS/Windows (RuntimeClass oasys-macos, oasys-windows)
    Vm {
        #[command(subcommand)]
        action: VmCommand,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct WatchArgs {
    #[command(subcommand)]
    pub action: Option<WatchCommand>,
    /// Ne suit que le namespace du projet décrit par ce manifeste (oasys.hcl ou oasys.yaml)
    #[arg(short, long)]
    pub file: Option<PathBuf>,
    /// Ne suit que les pods de ce namespace (répétable) ; exclut les journaux d'infrastructure
    #[arg(short, long)]
    pub namespace: Vec<String>,
    /// Ne suit que les sources dont le nom contient ce texte, ex. dex ou oasys-cri (répétable)
    #[arg(short, long)]
    pub source: Vec<String>,
    /// Niveau minimal affiché ; « debug » ajoute les lignes d'information du kubelet et du
    /// control plane
    #[arg(short, long, value_enum, default_value = "info")]
    pub level: crate::watch_logs::Level,
    /// Dernières lignes de chaque source affichées au lancement
    #[arg(long, default_value_t = 3)]
    pub tail: usize,
    /// Secondes entre deux relevés d'état et de métriques
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,
    /// N'envoie pas de notification macOS
    #[arg(long)]
    pub no_notify: bool,
}

#[derive(Debug, Subcommand)]
pub enum VmCommand {
    /// Images de VM au format OCI de Tart
    Image {
        #[command(subcommand)]
        action: VmImageCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum VmImageCommand {
    /// Construit une image dorée sans écran et la publie
    Build {
        #[command(subcommand)]
        target: VmImageBuild,
    },
}

#[derive(Debug, Subcommand)]
pub enum VmImageBuild {
    /// macOS : variante « oasys-ready » d'une image Tart (agent en LaunchDaemon, sudo requis)
    Macos {
        /// Image Tart de départ
        #[arg(long, default_value = "ghcr.io/cirruslabs/macos-tahoe-base:latest")]
        from: String,
        /// oasys-guest-agent darwin/arm64 (défaut : target/release/oasys-guest-agent)
        #[arg(long)]
        agent: Option<PathBuf>,
        /// Référence OCI de l'image publiée
        #[arg(long, default_value = "127.0.0.1:5050/oasys/macos-tahoe:oasys")]
        tag: String,
    },
    /// Runner GitHub Actions pour le runtime Darwin : image darwin/arm64, runner pré-extrait
    DarwinRunner {
        /// Référence OCI de l'image publiée
        #[arg(long, default_value_t = format!("{}:{}", crate::ci_runners::DARWIN_RUNNER_IMAGE, crate::ci_runners::RUNNER_VERSION))]
        tag: String,
    },
    /// Windows 11 ARM : installation sans surveillance sous QEMU + Hypervisor.framework
    Windows {
        /// ISO Windows 11 ARM64 fournie par toi (licence Microsoft)
        #[arg(long)]
        iso: PathBuf,
        /// ISO des pilotes virtio-win (carte réseau virtio-net ARM64)
        #[arg(long)]
        drivers: PathBuf,
        /// oasys-guest-agent.exe compilé par `cargo xwin` (défaut : target/aarch64-pc-windows-msvc/release)
        #[arg(long)]
        agent: Option<PathBuf>,
        /// Référence OCI de l'image publiée
        #[arg(long, default_value = "127.0.0.1:5050/oasys/windows-11:arm64")]
        tag: String,
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        /// Mémoire de la VM d'installation et des pods (Mio)
        #[arg(long, default_value_t = 8192)]
        memory_mib: u64,
        /// Taille du disque (Gio, fichier creux)
        #[arg(long, default_value_t = 64)]
        disk_gib: u64,
        /// Édition installée (`/IMAGE/NAME` de install.wim)
        #[arg(long, default_value = "Windows 11 Pro")]
        edition: String,
        /// Clé de produit (sinon installation sans clé, à activer plus tard)
        #[arg(long)]
        product_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum CriCommand {
    /// Démarre oasys-vmd, le control plane, oasys-cri/oasys-csi et le nœud
    Up(CriUpArgs),
    /// Mode supervisé (agent launchd `dev.oasys.cluster`) : démarre le cluster, le relance s'il
    /// tombe, l'arrête sur SIGTERM
    Run(CriUpArgs),
    /// Supprime toutes les VM et arrête les démons
    Down {
        /// Efface aussi l'état (PKI, base kine, volumes, images) ; conserve noyau et initfs
        #[arg(long)]
        purge: bool,
    },
    /// Rétablit le réseau vmnet après une erreur `vmnet_network_create: 1001`
    RecoverNetwork {
        /// Ne fait pas le redémarrage privilégié ; écrit seulement le diagnostic et affiche l'action
        #[arg(long)]
        dry_run: bool,
        /// Secondes maximales à attendre que l'API et le nœud reviennent
        #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..=900))]
        timeout: u64,
    },
    /// Démons, VM, nœud et pods
    Status,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Installe le registre zot natif et les agents registry, gateway et native, plus celui d'un
    /// cluster Kubernetes avec --cluster
    Install {
        /// Garde aussi un cluster Kubernetes en marche (engine = "kubernetes"). Sans --cluster ni
        /// --no-cluster, le choix précédent est conservé
        #[arg(long, conflicts_with = "no_cluster")]
        cluster: bool,
        /// Arrête le cluster et retire son agent ; son état est conservé
        #[arg(long)]
        no_cluster: bool,
        /// Active le runtime Darwin sans VM du cluster (RuntimeClass oasys-darwin, ADR-012)
        #[arg(long, requires = "cluster")]
        enable_darwin_runtime: bool,
        /// Utilisateur dédié du runtime Darwin (ex. _oasysdarwin, règle sudoers du RUNBOOK)
        #[arg(long, requires = "enable_darwin_runtime")]
        darwin_run_as: Option<String>,
    },
    /// Réécrit et recharge les agents avec les options enregistrées
    Reload,
    /// Arrête et retire les agents (le cluster s'arrête, son état est conservé ; les applications
    /// natives continuent)
    Uninstall,
    /// État des agents
    Status,
    /// Redémarre un agent
    Restart { agent: crate::service::Agent },
}

#[derive(Debug, Args)]
pub struct CriUpArgs {
    /// Registre local contenant les images invitées (guest/build-images.sh)
    #[arg(long, default_value = "127.0.0.1:5050")]
    pub registry: String,
    /// Version Kubernetes des images cp-vm et node-vm
    #[arg(long, default_value = "v1.36.7")]
    pub k8s_version: String,
    /// Base kine externe (ex. postgres://… du Postgres plateforme) ; SQLite sinon
    #[arg(long)]
    pub kine_endpoint: Option<String>,
    #[arg(long)]
    pub vmd_bin: Option<PathBuf>,
    #[arg(long)]
    pub cri_bin: Option<PathBuf>,
    #[arg(long)]
    pub csi_bin: Option<PathBuf>,
    /// Active le runtime Darwin sans VM (RuntimeClass oasys-darwin, ADR-012)
    #[arg(long)]
    pub enable_darwin_runtime: bool,
    /// Utilisateur dédié du runtime Darwin (ex. _oasysdarwin, règle sudoers du RUNBOOK)
    #[arg(long, requires = "enable_darwin_runtime")]
    pub darwin_run_as: Option<String>,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Sortie structurée JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Nom du projet (défaut: nom du répertoire courant)
    #[arg(long)]
    pub project: Option<String>,
    /// TLD dédié à utiliser (défaut: oasys, .local interdit)
    #[arg(long, default_value = "oasys")]
    pub tld: String,
    /// Chemin du manifeste à créer
    #[arg(long, default_value = "oasys.yaml")]
    pub file: PathBuf,
    /// Écraser un fichier existant
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Fichier Compose (défaut : compose.yaml ou docker-compose.yml du dossier courant)
    pub file: Option<PathBuf>,
    /// Manifeste HCL à créer
    #[arg(short, long, default_value = "oasys.hcl")]
    pub output: PathBuf,
    /// Nom du projet (défaut : celui du fichier Compose, sinon le dossier du manifeste)
    #[arg(long)]
    pub project: Option<String>,
    /// TLD des adresses HTTPS du projet
    #[arg(long, default_value = "oasys")]
    pub tld: String,
    /// Reprend aussi les services de ce profil Compose (répétable ; '*' pour tous)
    #[arg(long)]
    pub profile: Vec<String>,
    /// Affiche le manifeste sans l'écrire
    #[arg(long)]
    pub dry_run: bool,
    /// Écrase un manifeste existant
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ManifestFileArg {
    /// Chemin vers oasys.hcl ou oasys.yaml
    #[arg(short, long, default_value = "oasys.yaml")]
    pub file: PathBuf,
}

#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Chemin vers oasys.hcl ou oasys.yaml
    #[arg(short, long, default_value = "oasys.yaml")]
    pub file: PathBuf,
    /// Sortie JSON, sans aucune valeur de secret
    #[arg(long)]
    pub json: bool,
    /// Termine avec le code 2 s'il reste des changements à appliquer
    #[arg(long)]
    pub check: bool,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Chemin vers oasys.hcl ou oasys.yaml
    #[arg(short, long, default_value = "oasys.yaml")]
    pub file: PathBuf,
    /// Supprime aussi les objets du projet absents du manifeste ; jamais une base ni ses données
    #[arg(long)]
    pub prune: bool,
}

#[derive(Debug, Args)]
pub struct DevArgs {
    /// Chemin vers oasys.hcl ou oasys.yaml
    #[arg(short, long, default_value = "oasys.yaml")]
    pub file: PathBuf,
    /// Synchronise et applique une seule fois, sans rester en surveillance
    #[arg(long)]
    pub once: bool,
    /// Synchronise seulement les sources, sans appliquer les ressources Kubernetes
    #[arg(long)]
    pub sync_only: bool,
    /// Intervalle de scrutation des sources, en millisecondes
    #[arg(long, default_value_t = 500)]
    pub poll_ms: u64,
}

#[derive(Debug, Subcommand)]
pub enum BranchCommand {
    /// Génère un manifeste local isolé pour la branche Git courante
    Split {
        /// Chemin vers le manifeste source oasys.hcl ou oasys.yaml
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
        /// Nom de branche à utiliser au lieu de détecter le worktree Git courant
        #[arg(long)]
        name: Option<String>,
        /// Manifeste local généré (non suivi par Git recommandé)
        #[arg(short, long, default_value = "oasys.branch.yaml")]
        output: PathBuf,
        /// Écrase le manifeste local isolé existant
        #[arg(long)]
        force: bool,
        /// Copie les clés de secrets déclarées depuis le .env du projet (celui du worktree, sinon
        /// du checkout principal) ; jamais l'adresse d'une base externe
        #[arg(long)]
        import_secrets: bool,
        /// Part d'une copie de la base PostgreSQL du projet au lieu d'une base vide (moteur natif) ;
        /// avec --import-secrets, copie aussi les secrets générés, qui peuvent la chiffrer
        #[arg(long)]
        clone_data: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum TunnelCommand {
    /// Crée un Quick Tunnel Cloudflare temporaire vers un seul service local exposé
    Quick {
        /// Nom du bloc `tunnel` dans le manifeste
        name: String,
        /// Chemin vers oasys.hcl ou oasys.yaml
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum WatchCommand {
    /// Recharge les secrets importés d'un fichier .env et ne redémarre que leurs workloads
    Secrets {
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// ExecCredential pour kubectl (plugin exec du kubeconfig écrit par `oasys login`)
    Token {
        #[arg(long, default_value = "oasys")]
        tld: String,
    },
    /// Identité de la session courante
    Whoami {
        #[arg(long, default_value = "oasys")]
        tld: String,
    },
    /// Supprime la session locale
    Logout {
        #[arg(long, default_value = "oasys")]
        tld: String,
    },
    /// Lie une identité SSO (e-mail) à un ClusterRole du cluster oasys-cri
    Grant {
        /// Adresse e-mail de l'identité (revendication `email` de Dex)
        email: String,
        /// ClusterRole accordé
        #[arg(long, default_value = "cluster-admin")]
        role: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Émet le certificat client de cet appareil (CA « Appareils ») et le prépare pour le Trousseau
    Enroll {
        /// Adresse e-mail de l'identité portée par le certificat
        #[arg(long)]
        email: String,
        /// Nom de l'appareil (défaut : nom local du Mac)
        #[arg(long)]
        name: Option<String>,
        /// TLD des services Oasys (pour la préférence d'identité de dex.<tld>)
        #[arg(long, default_value = "oasys")]
        tld: String,
    },
    /// Liste les appareils inscrits et l'état de leurs certificats
    List,
    /// Révoque les certificats d'un appareil (le gateway les refuse aussitôt)
    Revoke {
        /// Nom de l'appareil
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CaCommand {
    /// Génère la Root CA ECDSA P-256 locale dans ~/.oasys/pki
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Affiche l'état et les métadonnées de la Root CA
    Status,
    /// Ajoute la Root CA au Trousseau macOS (System.keychain)
    Trust {
        /// Affiche la commande sudo sans l'exécuter
        #[arg(long)]
        dry_run: bool,
    },
    /// Émet un certificat TLS SAN signé par la Root CA pour un domaine
    Issue {
        /// Domaine principal (ex: disblock.oasys)
        domain: String,
        /// SAN additionnels (ex: api.disblock.oasys)
        #[arg(long = "san")]
        sans: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Configure /etc/resolver/<tld> sur macOS (sans .local)
    Setup {
        /// TLD dédié (ex: oasys, test)
        tld: String,
        /// Port UDP local du resolver Oasys
        #[arg(long, default_value_t = 15353)]
        port: u16,
        /// Affiche l'opération sans modifier /etc/resolver
        #[arg(long)]
        dry_run: bool,
    },
    /// Enregistre ou met à jour un enregistrement A local
    Add {
        domain: String,
        #[arg(long, default_value = "127.0.0.1")]
        ip: String,
    },
    /// Supprime un enregistrement DNS local
    Remove { domain: String },
    /// Liste les enregistrements DNS locaux enregistrés
    List,
    /// Démarre le serveur DNS UDP RFC 1035 local + endpoint /metrics Prometheus
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = 15353)]
        port: u16,
        #[arg(long, default_value_t = 19090)]
        metrics_port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterCommand {
    /// Affiche le plan de création du cluster apple/container k8s + Cilium
    Plan {
        #[arg(long, default_value = "oasys-dev")]
        name: String,
        #[arg(long, default_value_t = 6)]
        cpus: u32,
        #[arg(long, default_value = "12G")]
        memory: String,
        #[arg(long, default_value_t = 0)]
        workers: u32,
    },
    /// Démarre container system et crée le cluster K8s + Cilium + stack interne Oasys
    Up {
        #[arg(long, default_value = "oasys-dev")]
        name: String,
        #[arg(long, default_value_t = 6)]
        cpus: u32,
        #[arg(long, default_value = "12G")]
        memory: String,
        #[arg(long, default_value_t = 0)]
        workers: u32,
        /// TLD dédié pour exposer la stack interne (défaut: oasys)
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Ne déploie pas automatiquement oasys-platform/cache/observability
        #[arg(long)]
        skip_internal_stack: bool,
        /// N'installe pas le profil plateforme `core` (storage, cert-manager, Postgres, Valkey, NATS, Dapr, OpenFeature)
        #[arg(long)]
        skip_platform: bool,
        /// Affiche les commandes sans les exécuter
        #[arg(long)]
        dry_run: bool,
    },
    /// Déploie en interne oasys-platform, oasys-cache et toute la stack observabilité (K8s stats + LGTM/OTel/Beyla/Faro/k6)
    BootstrapInternal {
        #[arg(long, default_value = "oasys")]
        tld: String,
        #[arg(long)]
        with_postgres: bool,
        /// N'installe pas le profil plateforme `core` (storage, cert-manager, Postgres, Valkey, NATS, Dapr, OpenFeature)
        #[arg(long)]
        skip_platform: bool,
        /// Contexte kubeconfig (défaut: contexte courant)
        #[arg(long)]
        cluster: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Supprime le cluster Kubernetes Oasys
    Down {
        #[arg(long, default_value = "oasys-dev")]
        name: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Autorise les environnements de projet sur un cluster que tu as créé pour Oasys
    /// (`cluster up` le fait déjà)
    Trust {
        /// Contexte du kubeconfig
        context: String,
    },
    /// Affiche l'état du runtime container et des clusters k8s
    Status,
}

#[derive(Debug, Subcommand)]
pub enum EnvCommand {
    /// Compile oasys.yaml en manifestes Kubernetes, NetworkPolicies, TLS et scripts SQL/ACL
    Render {
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
        /// Répertoire de sortie (défaut: ~/.oasys/manifests/<namespace>)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Équivalent d'`oasys apply`, ou d'`oasys plan` avec --dry-run
    Apply {
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// Génère et affiche les credentials + scripts d'isolation Postgres/Redis pour ce projet
    PlanServices {
        #[arg(short, long, default_value = "oasys.yaml")]
        file: PathBuf,
        /// Écrit un fichier .env.oasys local pour le développement natif sur macOS
        #[arg(long)]
        write_env: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// Planifie ou crée un réseau vmnet isolé via apple/container
    Create {
        name: String,
        #[arg(long)]
        subnet: Option<String>,
        /// Isole le réseau en host-only (--internal)
        #[arg(long)]
        internal: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Liste les réseaux apple/container
    List,
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Initialise les dossiers de cache partagé et génère les manifestes oasys-cache (OCI zot + proxies)
    Init {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Affiche les exports shell pour unifier les caches locaux sur le Mac M3 Max
    Env,
    /// Démarre le proxy HTTP APFS local (Go modules, npm/pnpm/yarn, Alpine APK, plugins Grafana)
    Serve {
        #[arg(long, default_value = "192.168.64.1")]
        bind: String,
        #[arg(long, default_value_t = 14080)]
        port: u16,
    },
    /// Affiche la taille des caches APFS et les fingerprints stockés dans LiliaDB
    Stats,
    /// Vide le cache HTTP APFS (et optionnellement les sources git clonées)
    Clean {
        #[arg(long)]
        include_sources: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NativeCommand {
    /// Relance les environnements déjà appliqués, par exemple après un redémarrage du Mac
    Up,
    /// État des applications
    Status,
    /// Journaux de toutes les applications, services partagés compris, dans l'ordre du temps
    Logs {
        /// <projet>-<environnement>, ou <projet>-<environnement>/<app> (défaut : tout)
        target: Option<String>,
        /// Seulement depuis cette durée : 90s, 10m, 2h, 3d
        #[arg(long, value_parser = parse_age)]
        since: Option<Duration>,
        /// Seulement les lignes contenant ce texte, sans tenir compte de la casse
        #[arg(long)]
        grep: Option<String>,
        /// Dernières lignes affichées
        #[arg(short = 'n', long, default_value_t = 200)]
        lines: usize,
        /// Continue avec les nouvelles lignes
        #[arg(short, long)]
        follow: bool,
    },
    /// Applications dont les métriques répondent, et adresse du tableau de bord
    Metrics,
    /// Arrête toutes les VM et les démons, sans oublier les environnements
    Down,
    /// Arrête un environnement et supprime ses caches, ses journaux et sa copie des sources
    Remove {
        /// <projet>-<environnement>
        namespace: String,
    },
    /// Serveur PostgreSQL partagé : bases, sauvegardes, accès depuis le Mac
    Postgres {
        #[command(subcommand)]
        action: NativePostgresCommand,
    },
    /// Superviseur lancé en arrière-plan par `oasys apply`
    #[command(hide = true)]
    Serve,
}

/// Durée écrite `90s`, `10m`, `2h` ou `3d`.
fn parse_age(raw: &str) -> Result<Duration, String> {
    let invalid = || format!("durée invalide : {raw:?} (exemples : 90s, 10m, 2h, 3d)");
    let unit = raw.chars().next_back().ok_or_else(invalid)?;
    let seconds = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return Err(invalid()),
    };
    raw.strip_suffix(unit)
        .and_then(|number| number.parse::<u64>().ok()?.checked_mul(seconds))
        .map(Duration::from_secs)
        .ok_or_else(invalid)
}

#[derive(Debug, Subcommand)]
pub enum NativePostgresCommand {
    /// Bases présentes et leur taille
    List,
    /// Sauvegarde la base d'un environnement, sans l'arrêter
    Backup {
        /// <projet>-<environnement>
        namespace: String,
        /// Fichier à créer (défaut : ~/.oasys/backups/native/<environnement>/<date>.dump)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Remplace la base d'un environnement par une sauvegarde, après avoir sauvegardé l'actuelle
    Restore {
        /// <projet>-<environnement>
        namespace: String,
        /// Fichier au format `pg_dump --format=custom`
        file: PathBuf,
    },
    /// Remplace la base d'un environnement par celle du cluster Kubernetes, qui n'est que lue
    Import {
        /// <projet>-<environnement>
        namespace: String,
    },
    /// Remplace la base d'un environnement par une copie de celle d'un autre, qui n'est que lue
    Clone {
        /// Environnement copié, <projet>-<environnement>
        source: String,
        /// Environnement dont la base est remplacée, après l'avoir sauvegardée
        target: String,
    },
    /// Supprime la base d'un environnement déjà retiré, après une dernière sauvegarde
    Drop {
        /// <projet>-<environnement>
        namespace: String,
    },
    /// Ouvre le serveur sur 127.0.0.1 et affiche l'URL de connexion
    Forward {
        /// <projet>-<environnement>
        namespace: String,
        #[arg(long, default_value_t = 5432)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum StateCommand {
    /// Vérifie l'intégrité LiliaDB et résume les collections internes (DNS, bindings, envs)
    Status,
    /// Affiche les derniers événements d'audit internes enregistrés dans LiliaDB
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Sauvegarde à chaud la base interne LiliaDB vers un fichier destination
    Backup { destination: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum GrafanaCommand {
    /// Clone les sources officielles Grafana et build l'image ARM64 via apple/container
    Build {
        /// Tag/version officielle github.com/grafana/grafana
        #[arg(long, default_value = "v13.3.2")]
        version: String,
        /// Tag OCI local résultant
        #[arg(long)]
        tag: Option<String>,
        /// Nombre de vCPU alloués au builder M3 Max
        #[arg(long, default_value_t = 8)]
        cpus: u32,
        /// Mémoire allouée au builder container
        #[arg(long, default_value = "12G")]
        memory: String,
        /// Répertoire source local existant (défaut: ~/.oasys/cache/sources/grafana)
        #[arg(long)]
        source_dir: Option<PathBuf>,
        /// Utilise directement le Dockerfile amont (--target final-alpine) au lieu de Containerfile Oasys
        #[arg(long)]
        upstream_dockerfile: bool,
        /// Charge automatiquement l'image buildée dans le cluster container k8s indiqué
        #[arg(long)]
        load_cluster: Option<String>,
        /// Force le rebuild et le rechargement même si le fingerprint LiliaDB correspond
        #[arg(long)]
        force: bool,
        /// Force le `git fetch` même si le tag demandé est déjà extrait localement
        #[arg(long)]
        refresh: bool,
        /// Désactive le proxy APFS local pendant le build
        #[arg(long)]
        no_cache_proxy: bool,
        /// Affiche les commandes sans exécuter le build
        #[arg(long)]
        dry_run: bool,
    },
    /// Génère les manifestes Kubernetes Oasys (Namespace, Cilium/NetworkPolicy, TLS, Deployment)
    Render {
        #[arg(long, default_value = "grafana")]
        host: String,
        #[arg(long, default_value = "oasys")]
        tld: String,
        #[arg(long, default_value = "oasys/grafana:v13.3.2")]
        image: String,
        #[arg(long)]
        no_tls: bool,
        /// Autorise l'egress vers oasys-platform Postgres (port 5432)
        #[arg(long)]
        with_postgres: bool,
        /// Port hôte suggéré pour le port-forward local macOS (>= 1024)
        #[arg(long, default_value_t = 3300)]
        local_port: u16,
        /// Active le formulaire de login Grafana (désactivé par défaut en local)
        #[arg(long)]
        require_auth: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Déploie les manifestes Oasys de Grafana et enregistre son DNS dans LiliaDB
    Apply {
        #[arg(long, default_value = "grafana")]
        host: String,
        #[arg(long, default_value = "oasys")]
        tld: String,
        #[arg(long, default_value = "oasys/grafana:v13.3.2")]
        image: String,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        with_postgres: bool,
        #[arg(long, default_value_t = 3300)]
        local_port: u16,
        /// Active le formulaire de login Grafana (désactivé par défaut en local)
        #[arg(long)]
        require_auth: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Affiche les identifiants admin Grafana stockés dans LiliaDB
    Credentials,
    /// Affiche l'état du build Grafana et des pods oasys-observability
    Status,
}

#[derive(Debug, Subcommand)]
pub enum StackCommand {
    /// Liste tous les composants disponibles (Grafana, Mimir, Loki, Tempo, Pyroscope, k6, Alloy, Beyla, Faro, OTel, Prometheus)
    List,
    /// Clone les sources officielles et build l'image ARM64 d'un composant via apple/container
    Build {
        component: StackComponent,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long, default_value_t = 8)]
        cpus: u32,
        #[arg(long, default_value = "12G")]
        memory: String,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        #[arg(long)]
        upstream_dockerfile: bool,
        #[arg(long)]
        load_cluster: Option<String>,
        /// Force le rebuild et le rechargement même si le fingerprint LiliaDB correspond
        #[arg(long)]
        force: bool,
        /// Force le `git fetch` même si le tag demandé est déjà extrait localement
        #[arg(long)]
        refresh: bool,
        /// Désactive le proxy APFS local pendant le build
        #[arg(long)]
        no_cache_proxy: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Build toute la stack depuis les sources officielles via apple/container
    BuildAll {
        #[arg(long, default_value_t = 8)]
        cpus: u32,
        #[arg(long, default_value = "12G")]
        memory: String,
        #[arg(long)]
        load_cluster: Option<String>,
        /// Force le rebuild et le rechargement de tous les composants
        #[arg(long)]
        force: bool,
        /// Force le `git fetch` de tous les dépôts même si déjà à jour
        #[arg(long)]
        refresh: bool,
        /// Désactive le proxy APFS local pendant les builds
        #[arg(long)]
        no_cache_proxy: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Génère les manifestes Kubernetes Oasys d'un composant
    Render {
        component: StackComponent,
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Registre d'où le cluster tire les images (`oasys stack push`), requis par `oasys cri`
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        with_postgres: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Génère les manifestes Kubernetes Oasys de toute la stack
    RenderAll {
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Registre d'où le cluster tire les images (`oasys stack push`), requis par `oasys cri`
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        with_postgres: bool,
    },
    /// Déploie un composant (manifestes Oasys + DNS LiliaDB)
    Apply {
        component: StackComponent,
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Registre d'où le cluster tire les images (`oasys stack push`), requis par `oasys cri`
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        with_postgres: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Déploie toute la stack (manifestes Oasys + DNS LiliaDB)
    ApplyAll {
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Registre d'où le cluster tire les images (`oasys stack push`), requis par `oasys cri`
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        with_postgres: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Publie les images construites sur un registre (celui d'`oasys cri` par défaut)
    Push {
        #[arg(long, default_value = "127.0.0.1:5050")]
        registry: String,
    },
    /// Affiche l'état des builds stockés dans LiliaDB et les workloads oasys-observability
    Status,
}

#[derive(Debug, Subcommand)]
pub enum PlatformCommand {
    /// Liste les modules par profil avec leurs backends partagés et leur empreinte mémoire estimée
    List,
    /// Affiche le plan résolu (dépendances dédupliquées, backends partagés, budget mémoire)
    Plan {
        /// Modules demandés
        components: Vec<PlatformComponent>,
        /// Profil(s) à ajouter à la sélection
        #[arg(long, value_enum)]
        profile: Vec<PlatformProfile>,
        /// Contexte kubeconfig pour comparer au budget mémoire réel du cluster
        #[arg(long)]
        cluster: Option<String>,
    },
    /// Génère values Helm, manifestes et script d'installation des modules sélectionnés
    Render {
        /// Modules à rendre
        components: Vec<PlatformComponent>,
        /// Profil(s) à ajouter à la sélection
        #[arg(long, value_enum)]
        profile: Vec<PlatformProfile>,
        /// Contexte kubeconfig à inscrire dans les scripts d'installation
        #[arg(long)]
        cluster: Option<String>,
        /// TLD des UI exposées via la gateway hôte (défaut: oasys)
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Répertoire de sortie (défaut: ~/.oasys/manifests/oasys-platform/<module>), un seul module
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Installe les modules sélectionnés et leurs dépendances (chacune une seule fois)
    Install {
        /// Modules à installer
        components: Vec<PlatformComponent>,
        /// Profil(s) à ajouter à la sélection (ex: --profile core --profile auth)
        #[arg(long, value_enum)]
        profile: Vec<PlatformProfile>,
        /// Contexte kubeconfig (nom du cluster `container k8s`)
        #[arg(long)]
        cluster: Option<String>,
        /// TLD des UI exposées via la gateway hôte (défaut: oasys)
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Installe même si l'empreinte estimée dépasse la mémoire disponible de la VM
        #[arg(long)]
        ignore_budget: bool,
        /// Affiche les commandes sans les exécuter
        #[arg(long)]
        dry_run: bool,
    },
    /// Réapplique les modules déjà installés avec les versions et valeurs de ce binaire
    /// (lancé par `oasys upgrade`)
    Upgrade {
        /// Contexte kubeconfig
        #[arg(long)]
        cluster: Option<String>,
        /// TLD des UI exposées via la gateway hôte (défaut: oasys)
        #[arg(long, default_value = "oasys")]
        tld: String,
        /// Affiche les commandes sans les exécuter
        #[arg(long)]
        dry_run: bool,
    },
    /// Affiche les modules installés, leurs pods (kube-rs) et le budget mémoire
    Status {
        /// Contexte kubeconfig (nom du cluster `container k8s`)
        #[arg(long)]
        cluster: Option<String>,
    },
    /// Vérifie les outils locaux compagnons (helm, ko, pack, devspace, sops, score-k8s, kcl, spin)
    Tools,
}

#[derive(Debug, Subcommand)]
pub enum GatewayCommand {
    /// Démarre le reverse-proxy HTTPS/HTTP local (+ serveur DNS UDP intégré) vers les Ingress du cluster
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = crate::gateway::GATEWAY_HTTPS_PORT)]
        https_port: u16,
        #[arg(long, default_value_t = 8080)]
        http_port: u16,
        #[arg(long, default_value_t = 15353)]
        dns_port: u16,
        #[arg(long, default_value_t = 19090)]
        metrics_port: u16,
        /// Désactive le serveur DNS UDP intégré (si `oasys dns serve` tourne déjà)
        #[arg(long)]
        no_dns: bool,
    },
    /// Liste les routes des environnements natifs et les Ingress du cluster
    Routes,
    /// Configure une redirection pfctl lo0 (443 -> 8443, 80 -> 8080) pour accéder sans port dans l'URL
    PfSetup {
        #[arg(long, default_value_t = 8443)]
        https_port: u16,
        #[arg(long, default_value_t = 8080)]
        http_port: u16,
        /// Recharge la redirection à chaque démarrage (ancre /etc/pf.anchors/dev.oasys et démon
        /// système dev.oasys.pf)
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_have_one_unit() {
        assert_eq!(parse_age("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_age("2h"), Ok(Duration::from_secs(7_200)));
        assert_eq!(parse_age("3d"), Ok(Duration::from_secs(259_200)));
        for invalid in ["", "m", "10", "1h30m", "-5m", "5é", "99999999999999999999d"] {
            assert!(parse_age(invalid).is_err(), "{invalid:?}");
        }
    }
}
