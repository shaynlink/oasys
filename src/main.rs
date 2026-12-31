mod branch;
mod cache;
mod ci_runners;
mod cli;
mod cluster;
mod config;
mod cri_cluster;
mod cri_infra;
mod cri_pki;
mod dev;
mod device;
mod dns;
mod doctor;
mod engine;
mod gateway;
mod gateway_http;
mod grafana;
mod import;
mod internal_db;
mod kube_client;
mod kube_target;
mod login;
mod network;
mod pki;
mod platform;
mod platform_catalog;
mod platform_shared;
mod platform_values;
mod pocket_id;
mod provision;
mod reconcile;
mod render;
mod service;
mod services;
mod stack;
mod state;
mod telemetry;
mod tunnel;
mod upgrade;
mod vm_images;
mod watch;
mod watch_alerts;
mod watch_logs;
mod watch_secrets;
mod watch_state;

use anyhow::{Result, bail};
use clap::{Parser, ValueEnum};
use cli::{
    AuthCommand, BranchCommand, CaCommand, CacheCommand, Cli, ClusterCommand, Command, CriCommand,
    DevArgs, DeviceCommand, DnsCommand, EnvCommand, GatewayCommand, GrafanaCommand, NativeCommand,
    NativePostgresCommand, NetworkCommand, PlatformCommand, ServiceCommand, StackCommand,
    StateCommand, TunnelCommand, VmCommand, VmImageBuild, VmImageCommand, WatchCommand,
};
use cluster::ClusterSpec;
use config::{
    ConfigError, EngineKind, Manifest, default_hcl_template, default_manifest_template,
    normalize_tld,
};
use dns::DnsStore;
use engine::{
    Engine,
    kubernetes::KubernetesEngine,
    native::{LogQuery, NativeEngine, NativeRoutes, Postgres},
};
use gateway::GatewayOptions;
use grafana::{GRAFANA_NAMESPACE, GrafanaBuildRecord, GrafanaBuildSpec, GrafanaDeploySpec};
use internal_db::{
    AuditEntry, InternalDb, SPACE_AUDIT_LOG, SPACE_DNS_RECORDS, SPACE_ENVIRONMENTS,
    SPACE_PLATFORM_META, SPACE_SERVICE_BINDINGS,
};
use platform::{
    PlatformComponent, PlatformInstallOptions, component_dependencies, install_platform,
    platform_plan, render_platform_component,
};
use platform_catalog::{
    ALL_PLATFORM_COMPONENTS, PLATFORM_LOCAL_TOOLS, PlatformProfile, platform_spec,
    profile_components,
};
use stack::{
    ALL_STACK_COMPONENTS, StackBuildOptions, StackBuildRecord, StackComponent, StackDeployOptions,
    apply_component, build_component, component_spec, render_component,
};
use state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use std::process::ExitCode;

fn main() -> Result<ExitCode> {
    // oci-client (oasys-image) active rustls avec aws-lc-rs et kube avec ring : face à deux
    // fournisseurs, rustls n'en choisit aucun et panique. aws-lc-rs, qui prend en charge les
    // algorithmes post-quantiques, est installé explicitement ; l'erreur signale seulement un
    // fournisseur déjà installé.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Traces des bibliothèques (hyper, h2, tonic, kube) sur stderr, filtrées par RUST_LOG : la
    // sortie normale de la CLI reste inchangée tant que RUST_LOG n'est pas positionné. La cible
    // `sqlite` (journal global de SQLite relayé par liliadb) signale chaque instruction en échec,
    // y compris les migrations idempotentes que liliadb ignore ; les vraies erreurs remontent par
    // les `Result` de liliadb. De même, `kube_client::client::builder` journalise chaque échec de
    // connexion, attendu pendant les attentes de démarrage et renvoyé à l'appelant de toute façon.
    // Sans couleurs quand stderr est un fichier (journaux launchd).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,sqlite=off,kube_client::client::builder=off".into()),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .init();
    let start = std::time::Instant::now();
    let cli = Cli::parse();
    let cmd_tag = command_name(&cli.command);
    let res = run_cli(cli);
    let pending = matches!(&res, Err(error) if error.is::<engine::PendingChanges>());
    let succeeded = res.is_ok() || pending;
    telemetry::emit_control_plane_span(cmd_tag, start.elapsed().as_millis(), succeeded);
    if pending {
        return Ok(ExitCode::from(2));
    }
    res.map(|()| ExitCode::SUCCESS)
}

/// `oasys branch split`: writes the manifest of an environment reserved to the current worktree.
fn split_branch(
    paths: &OasysPaths,
    file: &std::path::Path,
    name: Option<&str>,
    output: &std::path::Path,
    force: bool,
    import_secrets: bool,
    clone_data: bool,
) -> Result<()> {
    let manifest = Manifest::load(file)?;
    let project_dir = file.parent().unwrap_or_else(|| std::path::Path::new("."));
    let branch = branch::git_branch(project_dir, name)?;
    let siblings = branch::local_branches(project_dir);
    let mut plan = branch::split(&manifest, &branch, &siblings, &paths.secrets_dir())?;
    if clone_data {
        if engine::choose(paths, &plan.manifest)? != EngineKind::Native {
            bail!("--clone-data demande le moteur natif (engine = \"native\" dans le manifeste)");
        }
        plan.clone_data(&manifest)?;
    }
    if output.exists() && !force {
        bail!(
            "{} existe déjà (utilise --force pour le régénérer)",
            output.display()
        );
    }
    let body = branch::render(&plan, file, &branch)?;
    write_file_ensuring_parent(output, &body)?;
    println!(
        "Worktree isolé: branche={branch} environnement={} namespace={} domaine={}",
        plan.manifest.environment,
        plan.manifest.namespace(),
        plan.manifest.fqdn()
    );
    for port in &plan.ports {
        println!(
            "  127.0.0.1:{} -> {}/{}",
            port.host_port, port.service, port.target_port
        );
    }
    if !plan.removed.is_empty() {
        println!("Retiré de cet environnement:");
        for what in &plan.removed {
            println!("  - {what}");
        }
    }

    let workloads = manifest
        .workloads
        .iter()
        .map(|workload| workload.name.clone())
        .collect::<Vec<_>>();
    for secret in &plan.secrets {
        secret.prepare()?;
        if import_secrets {
            let source = Some(secret.source.clone())
                .filter(|path| path.exists())
                .or_else(|| branch::main_checkout_file(project_dir, &secret.source))
                .filter(|path| path.exists());
            let Some(source) = source else {
                bail!(
                    "secret {}: {} est absent de ce worktree et du checkout principal",
                    secret.name,
                    secret.source.display()
                );
            };
            for key in secret.import(&source, &workloads)? {
                println!(
                    "  secret {}: {key} désigne une base externe, non copiée",
                    secret.name
                );
            }
        }
        let missing = secret.missing()?;
        if !missing.is_empty() {
            println!(
                "Secret {} à compléter ({}) dans {}{}",
                secret.name,
                missing.join(", "),
                secret.file.display(),
                if import_secrets {
                    ""
                } else {
                    ", ou relance avec --force --import-secrets pour copier ceux du projet"
                }
            );
        }
    }
    if let Some(source) = plan.manifest.cloned_namespace() {
        println!("Base: copie de celle de {source}, au premier démarrage");
        if import_secrets {
            for key in render::copy_generated_secrets(paths, &manifest, &plan.manifest)? {
                println!("  secret {key} déjà généré pour la branche, conservé");
            }
        } else if plan.manifest.secrets.iter().any(|s| !s.generate.is_empty()) {
            println!(
                "  ses secrets générés diffèrent de ceux de {source}: ce que la base chiffre avec eux reste illisible, sauf avec --import-secrets"
            );
        }
    }
    if !branch::ignored_by_git(project_dir, output) {
        println!(
            "{} n'est pas ignoré par Git: ajoute-le au .gitignore",
            output.display()
        );
    }
    println!("Lance: oasys dev --file {}", output.display());
    Ok(())
}

fn command_name(cmd: &Command) -> &'static str {
    match cmd {
        Command::Doctor(_) => "doctor",
        Command::Init(_) => "init",
        Command::Import(_) => "import",
        Command::Validate(_) => "validate",
        Command::Plan(_) => "plan",
        Command::Apply(_) => "apply",
        Command::Dev(_) => "dev",
        Command::Tunnel { .. } => "tunnel",
        Command::Watch(_) => "watch",
        Command::Native { .. } => "native",
        Command::Branch { .. } => "branch",
        Command::Ca { .. } => "ca",
        Command::Device { .. } => "device",
        Command::Login { .. } => "login",
        Command::Auth { .. } => "auth",
        Command::Dns { .. } => "dns",
        Command::Cluster { .. } => "cluster",
        Command::Env { .. } => "env",
        Command::Network { .. } => "network",
        Command::Cache { .. } => "cache",
        Command::State { .. } => "state",
        Command::Grafana { .. } => "grafana",
        Command::Stack { .. } => "stack",
        Command::Platform { .. } => "platform",
        Command::Gateway { .. } => "gateway",
        Command::Cri { .. } => "cri",
        Command::Service { .. } => "service",
        Command::Upgrade { .. } => "upgrade",
        Command::Vm { .. } => "vm",
    }
}

/// The engine that runs the environment of a manifest.
fn engine_for<'a>(paths: &'a OasysPaths, manifest: &Manifest) -> Result<Box<dyn Engine + 'a>> {
    Ok(match engine::choose(paths, manifest)? {
        EngineKind::Kubernetes => Box::new(KubernetesEngine::new(paths)),
        EngineKind::Native => Box::new(NativeEngine::new(paths)),
    })
}

fn run_cli(cli: Cli) -> Result<()> {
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
                    .and_then(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    })
                    .unwrap_or_else(|| "my-app".into())
            });
            if args.file.exists() && !args.force {
                bail!(
                    "{} existe déjà (utilise --force pour écraser)",
                    args.file.display()
                );
            }
            let body = if args
                .file
                .extension()
                .is_some_and(|extension| extension == "hcl")
            {
                default_hcl_template(&project, &tld)
            } else {
                default_manifest_template(&project, &tld)
            };
            write_file_ensuring_parent(&args.file, &body)?;
            println!(
                "Oasys initialisé (home: {}, manifeste: {})",
                paths.root.display(),
                args.file.display()
            );
        }
        Command::Import(args) => import::run(&args)?,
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
        Command::Plan(args) => {
            let manifest = Manifest::load(&args.file)?;
            let plan = engine_for(&paths, &manifest)?.plan(&manifest)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("{plan}");
            }
            if args.check && !plan.changes.is_empty() {
                return Err(engine::PendingChanges.into());
            }
        }
        Command::Apply(args) => {
            let manifest = Manifest::load(&args.file)?;
            engine_for(&paths, &manifest)?.apply(&manifest, args.prune)?;
        }
        Command::Dev(DevArgs {
            file,
            once,
            sync_only,
            poll_ms,
        }) => {
            let manifest = Manifest::load(&file)?;
            let project_dir = file.parent().unwrap_or_else(|| std::path::Path::new("."));
            dev::run(
                engine_for(&paths, &manifest)?.as_ref(),
                &manifest,
                project_dir,
                dev::DevOptions {
                    once,
                    sync_only,
                    poll_interval: std::time::Duration::from_millis(poll_ms.max(100)),
                },
            )?;
        }
        Command::Tunnel { action } => match action {
            TunnelCommand::Quick { name, file } => {
                let manifest = Manifest::load(&file)?;
                tunnel::run_quick(&manifest, &name)?;
            }
        },
        Command::Branch { action } => match action {
            BranchCommand::Split {
                file,
                name,
                output,
                force,
                import_secrets,
                clone_data,
            } => split_branch(
                &paths,
                &file,
                name.as_deref(),
                &output,
                force,
                import_secrets,
                clone_data,
            )?,
        },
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
        Command::Login { tld, no_browser } => login::login(&paths, &tld, !no_browser)?,
        Command::Auth { action } => match action {
            AuthCommand::Token { tld } => println!("{}", login::exec_credential(&paths, &tld)?),
            AuthCommand::Whoami { tld } => login::whoami(&paths, &tld)?,
            AuthCommand::Logout { tld } => login::logout(&paths, &tld)?,
            AuthCommand::Grant { email, role } => login::grant(&paths, &email, &role)?,
        },
        Command::Device { action } => match action {
            DeviceCommand::Enroll { email, name, tld } => {
                let name = name.unwrap_or_else(device::default_device_name);
                let enrolled = device::enroll(&paths, &name, &email)?;
                println!(
                    "Appareil « {name} » inscrit (certificat valable 1 an, série {}).",
                    enrolled.record.serial
                );
                println!("\nÀ lancer pour l'ajouter au Trousseau (session) :");
                println!(
                    "  security import '{}' -k ~/Library/Keychains/login.keychain-db -f pkcs12 -P '{}'",
                    enrolled.p12.display(),
                    enrolled.p12_password
                );
                println!("  security set-identity-preference -c '{name}' -s 'https://dex.{tld}/'");
                println!(
                    "\nQuitte ensuite complètement le navigateur (⌘Q) et rouvre-le : il ne voit le \
                     certificat qu'après un redémarrage. Au premier usage, macOS demande l'accès à la clé : « Toujours autoriser ». \
                     Sur la page de connexion, choisis ensuite « Cet appareil »."
                );
            }
            DeviceCommand::List => {
                let records = device::load_registry(&paths)?;
                if records.is_empty() {
                    println!("Aucun appareil inscrit (oasys device enroll --email <e-mail>).");
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or_default();
                for r in records {
                    let state = match r.revoked_at {
                        Some(_) => "révoqué",
                        None if r.not_after < now => "expiré",
                        None => "actif",
                    };
                    println!(
                        "  {:<24} {:<32} {:<8} série {}",
                        r.name, r.email, state, r.serial
                    );
                }
            }
            DeviceCommand::Revoke { name } => {
                let count = device::revoke(&paths, &name)?;
                println!(
                    "{count} certificat(s) de « {name} » révoqué(s) ; le gateway les refuse dès la prochaine connexion."
                );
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
            DnsCommand::Serve {
                bind,
                port,
                metrics_port,
            } => {
                dns::serve_dns(&paths, &bind, port, metrics_port)?;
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
                tld,
                skip_internal_stack,
                skip_platform,
                dry_run,
            } => cluster::cluster_up(
                &paths,
                &ClusterSpec {
                    name,
                    cpus,
                    memory,
                    workers,
                },
                &tld,
                !skip_internal_stack,
                !skip_platform,
                dry_run,
            )?,
            ClusterCommand::BootstrapInternal {
                tld,
                with_postgres,
                skip_platform,
                cluster,
                dry_run,
            } => cluster::bootstrap_internal_stack(
                &paths,
                &tld,
                with_postgres,
                !skip_platform,
                cluster.as_deref(),
                dry_run,
            )?,
            ClusterCommand::Down { name, dry_run } => {
                cluster::cluster_down(&paths, &name, dry_run)?
            }
            ClusterCommand::Trust { context } => {
                let server = kube_target::trust(&paths, &context)?;
                println!("Cluster « {context} » ({server}) reconnu par Oasys.");
            }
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
                let engine = engine_for(&paths, &manifest)?;
                if dry_run {
                    println!("{}", engine.plan(&manifest)?);
                } else {
                    engine.apply(&manifest, false)?;
                }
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
                    let body = services::render_local_env_file(&paths, &manifest, &creds);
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
                println!(
                    "Caches initialisés et manifestes générés dans {}",
                    dir.display()
                );
            }
            CacheCommand::Env => {
                print!("{}", cache::render_cache_shell_exports(&paths));
            }
            CacheCommand::Serve { bind, port } => {
                cache::serve_cache_proxy(&paths, &bind, port)?;
            }
            CacheCommand::Stats => {
                cache::print_cache_stats(&paths)?;
            }
            CacheCommand::Clean { include_sources } => {
                cache::clean_cache(&paths, include_sources)?;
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
                    println!(
                        "  [{}] {:<28} {}",
                        entry.timestamp_ms, entry.action, entry.target
                    );
                }
            }
            StateCommand::Backup { destination } => {
                let db = InternalDb::open(&paths)?;
                db.backup(&destination)?;
                println!("Backup LiliaDB créé: {}", destination.display());
            }
        },
        Command::Grafana { action } => match action {
            GrafanaCommand::Build {
                version,
                tag,
                cpus,
                memory,
                source_dir,
                upstream_dockerfile,
                load_cluster,
                force,
                refresh,
                no_cache_proxy,
                dry_run,
            } => {
                let image_tag = tag.unwrap_or_else(|| format!("oasys/grafana:{version}"));
                grafana::build_grafana(
                    &paths,
                    &GrafanaBuildSpec {
                        version,
                        image_tag,
                        cpus,
                        memory,
                        source_dir,
                        upstream_dockerfile,
                        load_cluster,
                        force,
                        refresh,
                        no_cache_proxy,
                    },
                    dry_run,
                )?;
            }
            GrafanaCommand::Render {
                host,
                tld,
                image,
                no_tls,
                with_postgres,
                local_port,
                require_auth,
                out,
            } => {
                let (out_dir, files) = grafana::render_grafana_manifests(
                    &paths,
                    &GrafanaDeploySpec {
                        host,
                        tld,
                        image,
                        tls: !no_tls,
                        with_postgres_datasource: with_postgres,
                        local_port: Some(local_port),
                        require_auth,
                    },
                    out.as_deref(),
                )?;
                println!(
                    "Manifestes Grafana Oasys générés dans {} ({} fichiers):",
                    out_dir.display(),
                    files.len()
                );
                for f in files {
                    println!("  - {}", f.display());
                }
            }
            GrafanaCommand::Apply {
                host,
                tld,
                image,
                no_tls,
                with_postgres,
                local_port,
                require_auth,
                dry_run,
            } => {
                grafana::apply_grafana(
                    &paths,
                    &GrafanaDeploySpec {
                        host,
                        tld,
                        image,
                        tls: !no_tls,
                        with_postgres_datasource: with_postgres,
                        local_port: Some(local_port),
                        require_auth,
                    },
                    dry_run,
                )?;
            }
            GrafanaCommand::Credentials => {
                let creds = grafana::ensure_grafana_admin(&paths)?;
                println!("Grafana Admin (stocké dans LiliaDB):");
                println!("  user    : {}", creds.username);
                println!("  password: {}", creds.password);
            }
            GrafanaCommand::Status => {
                let db = InternalDb::open(&paths)?;
                if let Some(build) =
                    db.get_json::<GrafanaBuildRecord>(SPACE_PLATFORM_META, "grafana_build")?
                {
                    println!(
                        "Build Grafana : {} ({}, source: {})",
                        build.image_tag, build.version, build.source_dir
                    );
                } else {
                    println!(
                        "Build Grafana : aucun build enregistré (lance `oasys grafana build`)"
                    );
                }
                let status = std::process::Command::new("kubectl")
                    .args(["-n", GRAFANA_NAMESPACE, "get", "pods,svc,ingress"])
                    .status();
                if let Ok(s) = status
                    && !s.success()
                {
                    println!("Cluster K8s non joignable ou namespace {GRAFANA_NAMESPACE} absent.");
                }
            }
        },
        Command::Stack { action } => match action {
            StackCommand::List => {
                println!(
                    "Composants Observability & Load-Testing Oasys (buildés depuis sources officielles):"
                );
                for &component in ALL_STACK_COMPONENTS {
                    let s = component_spec(component);
                    let kind = match s.workload_kind {
                        stack::WorkloadKind::Deployment => "Deployment",
                        stack::WorkloadKind::DaemonSet => "DaemonSet",
                        stack::WorkloadKind::Job => "Job",
                    };
                    let ports = s
                        .ports
                        .iter()
                        .map(|p| format!("{}/{}", p.port, p.name))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "  - {:<14} {:<12} {:<10} [{}] ({})",
                        s.id, s.default_version, kind, ports, s.upstream_repo
                    );
                }
            }
            StackCommand::Build {
                component,
                version,
                tag,
                cpus,
                memory,
                source_dir,
                upstream_dockerfile,
                load_cluster,
                force,
                refresh,
                no_cache_proxy,
                dry_run,
            } => {
                build_component(
                    &paths,
                    component,
                    &StackBuildOptions {
                        version,
                        tag,
                        cpus,
                        memory,
                        source_dir,
                        upstream_dockerfile,
                        load_cluster,
                        force,
                        refresh,
                        no_cache_proxy,
                    },
                    dry_run,
                )?;
            }
            StackCommand::BuildAll {
                cpus,
                memory,
                load_cluster,
                force,
                refresh,
                no_cache_proxy,
                dry_run,
            } => {
                let _proxy_session = if dry_run {
                    None
                } else {
                    cache::CacheProxyGuard::start_or_reuse(&paths, !no_cache_proxy)
                };
                let opts = StackBuildOptions {
                    version: None,
                    tag: None,
                    cpus,
                    memory,
                    source_dir: None,
                    upstream_dockerfile: false,
                    load_cluster,
                    force,
                    refresh,
                    no_cache_proxy,
                };
                for &component in ALL_STACK_COMPONENTS {
                    build_component(&paths, component, &opts, dry_run)?;
                }
            }
            StackCommand::Render {
                component,
                tld,
                registry,
                image,
                no_tls,
                with_postgres,
                out,
            } => {
                let (out_dir, files, fqdn) = render_component(
                    &paths,
                    component,
                    &StackDeployOptions {
                        tld,
                        image,
                        registry,
                        tls: !no_tls,
                        with_postgres,
                    },
                    out.as_deref(),
                )?;
                println!(
                    "Manifestes {} générés dans {} ({} fichiers, route: {}):",
                    component_spec(component).display_name,
                    out_dir.display(),
                    files.len(),
                    fqdn.as_deref().unwrap_or("interne uniquement")
                );
                for f in files {
                    println!("  - {}", f.display());
                }
            }
            StackCommand::RenderAll {
                tld,
                registry,
                no_tls,
                with_postgres,
            } => {
                let opts = StackDeployOptions {
                    tld,
                    image: None,
                    registry,
                    tls: !no_tls,
                    with_postgres,
                };
                for &component in ALL_STACK_COMPONENTS {
                    let (out_dir, files, fqdn) = render_component(&paths, component, &opts, None)?;
                    println!(
                        "  - {:<14} -> {} ({} fichiers, route: {})",
                        component_spec(component).id,
                        out_dir.display(),
                        files.len(),
                        fqdn.as_deref().unwrap_or("interne")
                    );
                }
            }
            StackCommand::Apply {
                component,
                tld,
                registry,
                image,
                no_tls,
                with_postgres,
                dry_run,
            } => {
                apply_component(
                    &paths,
                    component,
                    &StackDeployOptions {
                        tld,
                        image,
                        registry,
                        tls: !no_tls,
                        with_postgres,
                    },
                    dry_run,
                )?;
            }
            StackCommand::ApplyAll {
                tld,
                registry,
                no_tls,
                with_postgres,
                dry_run,
            } => {
                let opts = StackDeployOptions {
                    tld,
                    image: None,
                    registry,
                    tls: !no_tls,
                    with_postgres,
                };
                for &component in ALL_STACK_COMPONENTS {
                    apply_component(&paths, component, &opts, dry_run)?;
                }
            }
            StackCommand::Push { registry } => stack::push_images(&registry)?,
            StackCommand::Status => {
                let db = InternalDb::open(&paths)?;
                println!("Builds enregistrés dans LiliaDB:");
                for &component in ALL_STACK_COMPONENTS {
                    let s = component_spec(component);
                    if component == StackComponent::Grafana {
                        if let Some(b) =
                            db.get_json::<GrafanaBuildRecord>(SPACE_PLATFORM_META, "grafana_build")?
                        {
                            println!("  - {:<14} {} ({})", s.id, b.image_tag, b.version);
                        } else {
                            println!("  - {:<14} non buildé", s.id);
                        }
                    } else if let Some(b) = db.get_json::<StackBuildRecord>(
                        SPACE_PLATFORM_META,
                        &format!("stack_build_{}", s.id),
                    )? {
                        println!("  - {:<14} {} ({})", s.id, b.image_tag, b.version);
                    } else {
                        println!("  - {:<14} non buildé", s.id);
                    }
                }
                let status = std::process::Command::new("kubectl")
                    .args(["-n", GRAFANA_NAMESPACE, "get", "pods,ds,jobs,svc,ingress"])
                    .status();
                if let Ok(s) = status
                    && !s.success()
                {
                    println!("Cluster K8s non joignable ou namespace {GRAFANA_NAMESPACE} absent.");
                }
            }
        },
        Command::Platform { action } => match action {
            PlatformCommand::List => print_platform_catalogue(),
            PlatformCommand::Plan {
                components,
                profile,
                cluster,
            } => {
                let selected = select_platform_components(&components, &profile)?;
                platform_plan(&selected, cluster.as_deref())?;
            }
            PlatformCommand::Render {
                components,
                profile,
                cluster,
                tld,
                out,
            } => {
                let selected = select_platform_components(&components, &profile)?;
                if out.is_some() && selected.len() > 1 {
                    bail!("`--out` n'est utilisable qu'avec un seul module");
                }
                let options = PlatformInstallOptions {
                    cluster,
                    tld: normalize_tld(&tld),
                    ..Default::default()
                };
                for component in selected {
                    let render =
                        render_platform_component(&paths, component, &options, out.as_deref())?;
                    println!(
                        "{} rendu dans {}:",
                        platform_spec(component).display_name,
                        render.out_dir.display()
                    );
                    for file in render.files() {
                        println!("  - {}", file.display());
                    }
                }
            }
            PlatformCommand::Install {
                components,
                profile,
                cluster,
                tld,
                ignore_budget,
                dry_run,
            } => {
                let selected = select_platform_components(&components, &profile)?;
                install_platform(
                    &paths,
                    &selected,
                    &PlatformInstallOptions {
                        cluster,
                        tld: normalize_tld(&tld),
                        ignore_budget,
                        upgrade_requested: true,
                        storage_class: crate::platform::LOCAL_PATH_STORAGE_CLASS.to_string(),
                    },
                    dry_run,
                )?;
            }
            PlatformCommand::Upgrade {
                cluster,
                tld,
                dry_run,
            } => {
                let installed = platform::installed_components(cluster.as_deref())?;
                if installed.is_empty() {
                    println!("aucun module plateforme installé");
                } else {
                    install_platform(
                        &paths,
                        &installed,
                        &PlatformInstallOptions {
                            cluster,
                            tld: normalize_tld(&tld),
                            ignore_budget: true,
                            upgrade_requested: true,
                            storage_class: crate::platform::LOCAL_PATH_STORAGE_CLASS.to_string(),
                        },
                        dry_run,
                    )?;
                }
            }
            PlatformCommand::Status { cluster } => platform::platform_status(cluster.as_deref())?,
            PlatformCommand::Tools => print_platform_tools(),
        },
        Command::Gateway { action } => match action {
            GatewayCommand::Serve {
                bind,
                https_port,
                http_port,
                dns_port,
                metrics_port,
                no_dns,
            } => gateway::serve_gateway(
                &paths,
                &GatewayOptions {
                    bind,
                    https_port,
                    http_port,
                    with_dns: !no_dns,
                    dns_port,
                    metrics_port,
                },
            )?,
            GatewayCommand::Routes => {
                let native = NativeRoutes::new(&paths).list()?;
                for route in &native {
                    println!(
                        "  {:<28} -> {}/{} :{} (natif)",
                        route.host, route.namespace, route.spec.app, route.spec.port
                    );
                }
                let routes = kube_client::OasysKubeClient::connect(None)
                    .and_then(|client| client.discover_ingress_routes_raw());
                let routes = match routes {
                    Err(error) if !native.is_empty() => {
                        println!("Cluster injoignable : {error:#}");
                        return Ok(());
                    }
                    routes => routes?,
                };
                if routes.is_empty() {
                    println!("Aucune route Ingress trouvée dans le cluster.");
                } else {
                    for (host, namespace, service, port) in routes {
                        println!("  {host:<28} -> {namespace}/{service} :{port}");
                    }
                }
            }
            GatewayCommand::PfSetup {
                https_port,
                http_port,
                persist,
                dry_run,
            } => gateway::setup_pf_redirect(https_port, http_port, persist, dry_run)?,
        },
        Command::Cri { action } => match action {
            CriCommand::Up(args) => cri_cluster::up(&paths, &cri_options(args))?,
            CriCommand::Run(args) => cri_cluster::run(&paths, &cri_options(args))?,
            CriCommand::Down { purge } => cri_cluster::down(&paths, purge)?,
            CriCommand::RecoverNetwork { dry_run, timeout } => cri_cluster::recover_network(
                &paths,
                cri_cluster::RecoverNetworkOptions {
                    dry_run,
                    timeout: std::time::Duration::from_secs(timeout),
                },
            )?,
            CriCommand::Status => cri_cluster::status(&paths)?,
        },
        Command::Watch(args) => match args.action {
            Some(WatchCommand::Secrets { file, poll_ms }) => {
                let manifest = Manifest::load(&file)?;
                watch_secrets::watch_secrets(
                    engine_for(&paths, &manifest)?.as_ref(),
                    &manifest,
                    std::time::Duration::from_millis(poll_ms.max(100)),
                )?;
            }
            None => {
                let mut namespaces = args.namespace;
                let engine: Box<dyn Engine> = match &args.file {
                    Some(file) => {
                        let manifest = Manifest::load(file)?;
                        namespaces.push(manifest.namespace());
                        engine_for(&paths, &manifest)?
                    }
                    None if cri_cluster::in_use(&paths) => Box::new(KubernetesEngine::new(&paths)),
                    None => Box::new(NativeEngine::new(&paths)),
                };
                watch::watch(
                    engine.as_ref(),
                    watch::WatchOptions {
                        filter: watch_logs::LogFilter {
                            namespaces,
                            sources: args.source,
                        },
                        level: args.level,
                        history: args.tail,
                        interval: std::time::Duration::from_secs(args.interval),
                        notify: !args.no_notify,
                    },
                )?;
            }
        },
        Command::Native { action } => match action {
            NativeCommand::Up => NativeEngine::new(&paths).up()?,
            NativeCommand::Status => NativeEngine::new(&paths).status()?,
            NativeCommand::Logs {
                target,
                since,
                grep,
                lines,
                follow,
            } => NativeEngine::new(&paths).logs(&LogQuery {
                target,
                since,
                grep,
                lines,
                follow,
            })?,
            NativeCommand::Metrics => NativeEngine::new(&paths).metrics()?,
            NativeCommand::Down => NativeEngine::new(&paths).down()?,
            NativeCommand::Remove { namespace } => NativeEngine::new(&paths).remove(&namespace)?,
            NativeCommand::Postgres { action } => {
                let engine = NativeEngine::new(&paths);
                let postgres = Postgres::new(&engine)?;
                match action {
                    NativePostgresCommand::List => postgres.list()?,
                    NativePostgresCommand::Backup { namespace, output } => {
                        postgres.backup(&namespace, output)?;
                    }
                    NativePostgresCommand::Restore { namespace, file } => {
                        postgres.restore(&namespace, &file)?;
                    }
                    NativePostgresCommand::Import { namespace } => postgres.import(&namespace)?,
                    NativePostgresCommand::Clone { source, target } => {
                        postgres.clone(&source, &target)?;
                    }
                    NativePostgresCommand::Drop { namespace } => {
                        postgres.drop_database(&namespace)?;
                    }
                    NativePostgresCommand::Forward { namespace, port } => {
                        postgres.forward(&namespace, port)?;
                    }
                }
            }
            NativeCommand::Serve => engine::native::serve(&paths)?,
        },
        Command::Service { action } => match action {
            ServiceCommand::Install {
                cluster,
                no_cluster,
                enable_darwin_runtime,
                darwin_run_as,
            } => service::install(
                &paths,
                &service::ServiceOptions {
                    cluster: service::cluster_choice(
                        &paths,
                        (cluster || no_cluster).then_some(cluster),
                    )?,
                    darwin_runtime: enable_darwin_runtime.then_some(darwin_run_as),
                },
            )?,
            ServiceCommand::Reload => service::reload(&paths)?,
            ServiceCommand::Uninstall => service::uninstall()?,
            ServiceCommand::Status => service::status(&paths)?,
            ServiceCommand::Restart { agent } => service::restart(agent)?,
        },
        Command::Upgrade { rollback: true, .. } => upgrade::rollback(&paths)?,
        Command::Upgrade {
            reference,
            repo,
            skip_guest,
            codesign_identity,
            rollback: false,
        } => upgrade::upgrade(
            &paths,
            &upgrade::UpgradeOptions {
                repository: repo,
                reference,
                skip_guest,
                codesign_identity,
            },
        )?,
        Command::Vm {
            action:
                VmCommand::Image {
                    action:
                        VmImageCommand::Build {
                            target: VmImageBuild::DarwinRunner { tag },
                        },
                },
        } => vm_images::build_darwin_runner(&tag)?,
        Command::Vm {
            action:
                VmCommand::Image {
                    action:
                        VmImageCommand::Build {
                            target: VmImageBuild::Macos { from, agent, tag },
                        },
                },
        } => vm_images::build_macos(&paths, &vm_images::MacosBuildOptions { from, agent, tag })?,
        Command::Vm {
            action:
                VmCommand::Image {
                    action:
                        VmImageCommand::Build {
                            target:
                                VmImageBuild::Windows {
                                    iso,
                                    drivers,
                                    agent,
                                    tag,
                                    cpus,
                                    memory_mib,
                                    disk_gib,
                                    edition,
                                    product_key,
                                },
                        },
                },
        } => vm_images::build_windows(
            &paths,
            &vm_images::WindowsBuildOptions {
                iso,
                drivers,
                agent,
                tag,
                cpus,
                memory_mib,
                disk_gib,
                edition,
                product_key,
            },
        )?,
    }

    Ok(())
}

fn select_platform_components(
    components: &[PlatformComponent],
    profiles: &[PlatformProfile],
) -> Result<Vec<PlatformComponent>> {
    let mut selected = components.to_vec();
    for profile in profiles {
        selected.extend(profile_components(*profile));
    }
    if selected.is_empty() {
        bail!("Spécifie au moins un module ou un `--profile` (ex: --profile core)");
    }
    selected.sort();
    selected.dedup();
    Ok(selected)
}

fn print_platform_catalogue() {
    for profile in PlatformProfile::value_variants() {
        if *profile == PlatformProfile::All {
            continue;
        }
        let components = profile_components(*profile);
        let total: u32 = components
            .iter()
            .map(|c| platform_spec(*c).memory_mib)
            .sum();
        println!("[{}] ~{total} MiB", profile.id());
        for component in components {
            let spec = platform_spec(component);
            let backends = spec
                .backends
                .iter()
                .map(|b| b.label())
                .collect::<Vec<_>>()
                .join(",");
            let deps = component_dependencies(component)
                .iter()
                .map(|d| platform_spec(*d).id)
                .collect::<Vec<_>>()
                .join(",");
            let ports = spec
                .ports
                .iter()
                .map(|p| format!("{}/{}:{}", p.port, p.name, p.protocol))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "  - {:<18} {:<14} ~{:>4} MiB  ports=[{ports}] backends=[{backends}] deps=[{deps}]\n      {} ({})",
                spec.id, spec.default_version, spec.memory_mib, spec.description, spec.docs_url
            );
        }
    }
    let total: u32 = ALL_PLATFORM_COMPONENTS
        .iter()
        .map(|c| platform_spec(*c).memory_mib)
        .sum();
    println!(
        "Catalogue complet: {} modules, ~{total} MiB",
        ALL_PLATFORM_COMPONENTS.len()
    );
}

fn print_platform_tools() {
    for tool in PLATFORM_LOCAL_TOOLS {
        let found = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).any(|dir| dir.join(tool.binary).is_file()))
            .unwrap_or(false);
        println!(
            "  [{}] {:<10} {:<9} {} ({})",
            if found { "x" } else { " " },
            tool.id,
            tool.category,
            tool.description,
            tool.docs_url
        );
        if !found {
            println!("        installer: {}", tool.install_hint);
        }
    }
}

fn cri_options(args: cli::CriUpArgs) -> cri_cluster::UpOptions {
    cri_cluster::UpOptions {
        registry: args.registry,
        k8s_version: args.k8s_version,
        kine_endpoint: args.kine_endpoint,
        vmd_bin: args.vmd_bin,
        cri_bin: args.cri_bin,
        csi_bin: args.csi_bin,
        darwin_runtime: args.enable_darwin_runtime.then_some(args.darwin_run_as),
    }
}
