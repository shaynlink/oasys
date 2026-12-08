mod cache;
mod cli;
mod cluster;
mod config;
mod dns;
mod doctor;
mod internal_db;
mod network;
mod pki;
mod render;
mod services;
mod state;

use anyhow::{bail, Result};
use clap::Parser;
use cli::{
    CaCommand, CacheCommand, Cli, ClusterCommand, Command, DnsCommand, EnvCommand, NetworkCommand,
    StateCommand,
};
use cluster::ClusterSpec;
use config::{default_manifest_template, normalize_tld, ConfigError, Manifest};
use dns::DnsStore;
use internal_db::{
    AuditEntry, InternalDb, SPACE_AUDIT_LOG, SPACE_DNS_RECORDS, SPACE_ENVIRONMENTS,
    SPACE_SERVICE_BINDINGS,
};
use state::{write_file_ensuring_parent, write_secret_file, OasysPaths};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = OasysPaths::resolve(cli.home.as_deref())?;

    match cli.command {
        Command::Doctor(args) => {
            let report = doctor::run_doctor(&paths);
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                doctor::print_report(&report);
            }
        }
        Command::Init(args) => {
            paths.ensure_layout()?;
            let tld = normalize_tld(&args.tld);
            if tld == "local" {
                return Err(ConfigError::ForbiddenLocalTld.into());
            }
            let project = args.project.unwrap_or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
                    .unwrap_or_else(|| "my-app".into())
            });
            if args.file.exists() && !args.force {
                bail!(
                    "{} existe déjà (utilise --force pour écraser)",
                    args.file.display()
                );
            }
            let body = default_manifest_template(&project, &tld);
            write_file_ensuring_parent(&args.file, &body)?;
            println!(
                "Oasys initialisé (home: {}, manifeste: {})",
                paths.root.display(),
                args.file.display()
            );
        }
        Command::Validate(arg) => {
            let manifest = Manifest::load(&arg.file)?;
            println!(
                "Manifeste valide: projet={} env={} namespace={} fqdn={} mode={:?}",
                manifest.project,
                manifest.environment,
                manifest.namespace(),
                manifest.fqdn(),
                manifest.network.mode
            );
        }
        Command::Ca { action } => match action {
            CaCommand::Init { force } => {
                let cert = pki::init_root_ca(&paths, force)?;
                println!("Root CA générée: {}", cert.display());
            }
            CaCommand::Status => {
                let st = pki::ca_status(&paths)?;
                if !st.initialized {
                    println!("Root CA non initialisée ({})", st.cert_path.display());
                } else {
                    println!("Root CA active : {}", st.cert_path.display());
                    println!("  Subject      : {}", st.subject.unwrap_or_default());
                    println!("  Valide de    : {}", st.not_before.unwrap_or_default());
                    println!("  Valide jusqu': {}", st.not_after.unwrap_or_default());
                }
            }
            CaCommand::Trust { dry_run } => pki::trust_root_ca(&paths, dry_run)?,
            CaCommand::Issue { domain, sans } => {
                let issued = pki::issue_domain_cert(&paths, &domain, &sans)?;
                println!("Certificat émis pour {domain}:");
                println!("  cert     : {}", issued.cert_pem.display());
                println!("  key      : {}", issued.key_pem.display());
                println!("  fullchain: {}", issued.fullchain_pem.display());
            }
        },
        Command::Dns { action } => match action {
            DnsCommand::Setup { tld, port, dry_run } => {
                dns::setup_macos_resolver(&tld, port, dry_run)?;
            }
            DnsCommand::Add { domain, ip } => {
                let clean = DnsStore::upsert_to_db(&paths, &domain, &ip)?;
                println!("Enregistrement DNS ajouté dans LiliaDB: {clean} -> {ip}");
            }
            DnsCommand::Remove { domain } => {
                if DnsStore::remove_from_db(&paths, &domain)? {
                    println!("Enregistrement supprimé de LiliaDB: {domain}");
                } else {
                    println!("Aucun enregistrement trouvé pour {domain}");
                }
            }
            DnsCommand::List => {
                let store = DnsStore::load(&paths)?;
                if store.records.is_empty() {
                    println!("Aucun enregistrement DNS configuré.");
                } else {
                    for (domain, ip) in store.records {
                        println!("  {domain:<32} -> {ip}");
                    }
                }
            }
            DnsCommand::Serve { bind, port } => {
                dns::serve_dns(&paths, &bind, port)?;
            }
        },
        Command::Cluster { action } => match action {
            ClusterCommand::Plan {
                name,
                cpus,
                memory,
                workers,
            } => cluster::print_plan(&ClusterSpec {
                name,
                cpus,
                memory,
                workers,
            }),
            ClusterCommand::Up {
                name,
                cpus,
                memory,
                workers,
                dry_run,
            } => cluster::cluster_up(
                &ClusterSpec {
                    name,
                    cpus,
                    memory,
                    workers,
                },
                dry_run,
            )?,
            ClusterCommand::Down { name, dry_run } => cluster::cluster_down(&name, dry_run)?,
            ClusterCommand::Status => cluster::cluster_status()?,
        },
        Command::Env { action } => match action {
            EnvCommand::Render { file, out } => {
                let manifest = Manifest::load(&file)?;
                let bundle = render::render_environment(&paths, &manifest, out.as_deref())?;
                println!(
                    "Manifestes générés dans {} ({} fichiers):",
                    bundle.output_dir.display(),
                    bundle.files.len()
                );
                for f in bundle.files {
                    println!("  - {}", f.display());
                }
            }
            EnvCommand::Apply { file, dry_run } => {
                let manifest = Manifest::load(&file)?;
                render::apply_environment(&paths, &manifest, dry_run)?;
            }
            EnvCommand::PlanServices { file, write_env } => {
                let manifest = Manifest::load(&file)?;
                let creds = services::ensure_service_credentials(&paths, &manifest)?;
                if let Some(pg) = &creds.postgres {
                    println!("=== PostgreSQL SQL ({}) ===", pg.database);
                    println!("{}\n", services::render_postgres_provisioning_sql(pg));
                }
                if let Some(r) = &creds.redis {
                    println!("=== Valkey / Redis ACL ({}) ===", r.username);
                    println!("{}\n", services::render_redis_acl(r));
                }
                if let Some(env_path) = write_env {
                    let body = services::render_local_env_file(&paths, &creds);
                    write_secret_file(&env_path, &body)?;
                    println!("Fichier .env écrit (mode 0600): {}", env_path.display());
                }
            }
        },
        Command::Network { action } => match action {
            NetworkCommand::Create {
                name,
                subnet,
                internal,
                dry_run,
            } => network::create_vmnet_network(&name, subnet.as_deref(), internal, dry_run)?,
            NetworkCommand::List => network::list_vmnet_networks()?,
        },
        Command::Cache { action } => match action {
            CacheCommand::Init { out } => {
                let dir = cache::init_cache_manifests(&paths, out.as_deref())?;
                println!("Caches initialisés et manifestes générés dans {}", dir.display());
            }
            CacheCommand::Env => {
                print!("{}", cache::render_cache_shell_exports(&paths));
            }
        },
        Command::State { action } => match action {
            StateCommand::Status => {
                let db = InternalDb::open(&paths)?;
                let ok = db.integrity_check()?;
                let dns_count = db.scan_raw(SPACE_DNS_RECORDS)?.len();
                let env_count = db.scan_raw(SPACE_ENVIRONMENTS)?.len();
                let bind_count = db.scan_raw(SPACE_SERVICE_BINDINGS)?.len();
                let audit_count = db.scan_raw(SPACE_AUDIT_LOG)?.len();
                println!("LiliaDB interne : {}", paths.lilia_db_file().display());
                println!("  Intégrité     : {}", if ok { "OK" } else { "FAILED" });
                println!("  DNS records   : {dns_count}");
                println!("  Environnements: {env_count}");
                println!("  Bindings      : {bind_count}");
                println!("  Audit entries : {audit_count}");
            }
            StateCommand::Audit { limit } => {
                let db = InternalDb::open(&paths)?;
                let entries: Vec<(String, AuditEntry)> = db.scan_json(SPACE_AUDIT_LOG)?;
                for (_, entry) in entries.into_iter().rev().take(limit) {
                    println!("  [{}] {:<28} {}", entry.timestamp_ms, entry.action, entry.target);
                }
            }
            StateCommand::Backup { destination } => {
                let db = InternalDb::open(&paths)?;
                db.backup(&destination)?;
                println!("Backup LiliaDB créé: {}", destination.display());
            }
        },
    }

    Ok(())
}
