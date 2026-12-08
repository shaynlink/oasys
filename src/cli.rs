use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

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
    /// Initialise ~/.oasys et génère un fichier oasys.yaml dans le dossier cible
    Init(InitArgs),
    /// Valide un manifeste oasys.yaml
    Validate(ManifestFileArg),
    /// Gestion de la Root CA locale et des certificats TLS SAN
    Ca {
        #[command(subcommand)]
        action: CaCommand,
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
pub struct ManifestFileArg {
    /// Chemin vers oasys.yaml
    #[arg(short, long, default_value = "oasys.yaml")]
    pub file: PathBuf,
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
    /// Démarre le serveur DNS UDP RFC 1035 local
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = 15353)]
        port: u16,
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
    /// Démarre container system et crée le cluster K8s + Cilium + oasys-platform
    Up {
        #[arg(long, default_value = "oasys-dev")]
        name: String,
        #[arg(long, default_value_t = 6)]
        cpus: u32,
        #[arg(long, default_value = "12G")]
        memory: String,
        #[arg(long, default_value_t = 0)]
        workers: u32,
        /// Affiche les commandes sans les exécuter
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
    /// Applique l'environnement dans le cluster (ou --dry-run) et met à jour le DNS + TLS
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
