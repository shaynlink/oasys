//! `oasys service` : agents launchd qui gardent l'infra locale en marche, relancée si elle tombe
//! et au retour de session après un redémarrage du Mac. Avec FileVault, rien ne tourne avant le
//! déverrouillage : un agent de session (`gui/<uid>`) suffit, sans démon système ni root.
//!
//! - `dev.oasys.registry` : registre OCI zot natif sur `127.0.0.1:5050` (images invitées,
//!   images de VM, cache pull-through de docker.io, ghcr.io, quay.io, registry.k8s.io) ;
//! - `dev.oasys.cluster` : `oasys cri run`, cluster supervisé, seulement avec `--cluster` : le
//!   moteur natif s'en passe ;
//! - `dev.oasys.gateway` : `oasys gateway serve`, HTTPS et DNS des UI de la plateforme ;
//! - `dev.oasys.native` : `oasys native up` à l'ouverture de session. Il lance le superviseur du
//!   moteur natif et se termine : ce superviseur appartient à `oasys native`, qui l'arrête et le
//!   remplace, et launchd ne doit pas le relancer après un `oasys native down`.
//!
//! Les agents lancent `~/.oasys/bin/oasys`, copie de la version courante d'`oasys upgrade`.

use crate::platform_shared::{REGISTRY_PORT, render_zot_config};
use crate::state::{OasysPaths, write_file_ensuring_parent};
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// zot natif, même version que l'image du catalogue (`platform_shared::ZOT_IMAGE`).
pub const ZOT_VERSION: &str = "v2.1.24";
/// SHA-256 de `zot-darwin-arm64` publié dans `checksums.sha256.txt` de la release.
const ZOT_SHA256: &str = "4c3f68ed783aee768bca52293db9e6bb8b7813cd7cb161a7977023037b34acef";
/// Délai laissé à `oasys cri run` pour supprimer les VM et arrêter les démons sur SIGTERM.
const CLUSTER_EXIT_TIMEOUT_SECS: u32 = 120;
/// launchd limite un agent à 256 fichiers ouverts, et ses démons en héritent. Le superviseur natif
/// et son oasys-vmd en ouvrent plusieurs par VM et par connexion.
const NATIVE_OPEN_FILES: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Agent {
    Registry,
    Cluster,
    Gateway,
    Native,
}

/// Ce que launchd fait d'un agent, qu'il démarre toujours à l'ouverture de session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// Relancé s'il s'arrête, 10 s au moins après son lancement précédent.
    Kept { exit_timeout_secs: Option<u32> },
    /// Fait son travail et se termine, en laissant des démons derrière lui.
    Once { open_files: u32 },
}

impl Agent {
    /// Ordre de démarrage : le cluster tire ses images du registre.
    pub const ALL: [Agent; 4] = [
        Agent::Registry,
        Agent::Cluster,
        Agent::Gateway,
        Agent::Native,
    ];

    pub fn lifetime(self) -> Lifetime {
        match self {
            Agent::Registry | Agent::Gateway => Lifetime::Kept {
                exit_timeout_secs: None,
            },
            Agent::Cluster => Lifetime::Kept {
                exit_timeout_secs: Some(CLUSTER_EXIT_TIMEOUT_SECS),
            },
            Agent::Native => Lifetime::Once {
                open_files: NATIVE_OPEN_FILES,
            },
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Agent::Registry => "dev.oasys.registry",
            Agent::Cluster => "dev.oasys.cluster",
            Agent::Gateway => "dev.oasys.gateway",
            Agent::Native => "dev.oasys.native",
        }
    }

    pub fn log_name(self) -> &'static str {
        match self {
            Agent::Registry => "registry",
            Agent::Cluster => "cluster",
            Agent::Gateway => "gateway",
            Agent::Native => "native",
        }
    }
}

/// Choix d'`oasys service install`, enregistrés pour `reload` et les installations suivantes.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceOptions {
    /// Garde un cluster Kubernetes en marche. Absent des fichiers antérieurs à ce choix, quand le
    /// cluster était toujours installé.
    #[serde(default = "cluster_before_the_choice")]
    pub cluster: bool,
    /// Option du cluster supervisé, reprise d'`oasys cri up`.
    pub darwin_runtime: Option<Option<String>>,
}

fn cluster_before_the_choice() -> bool {
    true
}

impl ServiceOptions {
    fn wants(&self, agent: Agent) -> bool {
        agent != Agent::Cluster || self.cluster
    }
}

/// Options enregistrées par `oasys service install`, `None` s'il n'a jamais été lancé.
fn recorded(paths: &OasysPaths) -> Result<Option<ServiceOptions>> {
    let path = options_path(paths);
    match std::fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .with_context(|| format!("lecture de {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("lecture de {}", path.display())),
    }
}

/// Le cluster demandé, sinon celui du choix précédent. Une première installation n'en a pas.
pub fn cluster_choice(paths: &OasysPaths, requested: Option<bool>) -> Result<bool> {
    match requested {
        Some(cluster) => Ok(cluster),
        None => Ok(recorded(paths)?.is_some_and(|options| options.cluster)),
    }
}

fn options_path(paths: &OasysPaths) -> PathBuf {
    paths.root.join("service.json")
}

fn launch_agents_dir() -> Result<PathBuf> {
    let home = std::env::var("HOME").context("$HOME introuvable")?;
    Ok(PathBuf::from(home).join("Library/LaunchAgents"))
}

fn plist_path(agent: Agent) -> Result<PathBuf> {
    Ok(launch_agents_dir()?.join(format!("{}.plist", agent.label())))
}

pub fn installed(agent: Agent) -> bool {
    plist_path(agent).is_ok_and(|path| path.is_file())
}

fn domain() -> String {
    // SAFETY: getuid ne peut pas échouer.
    format!("gui/{}", unsafe { libc::getuid() })
}

fn launchctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .output()
        .with_context(|| format!("launchctl {}", args.join(" ")))
}

fn zot_binary(paths: &OasysPaths) -> PathBuf {
    paths.root.join("tools").join(format!("zot-{ZOT_VERSION}"))
}

fn registry_dir(paths: &OasysPaths) -> PathBuf {
    paths.root.join("registry")
}

/// Configuration du zot hôte : celle du zot du catalogue (miroirs pull-through, métriques, UI),
/// stockée sous `~/.oasys/registry/data`, en écoute sur la boucle locale seulement.
pub fn host_zot_config(storage: &Path) -> Result<String> {
    let mut config: serde_json::Value = serde_json::from_str(&render_zot_config())?;
    config["storage"]["rootDirectory"] = storage.display().to_string().into();
    config["http"]["address"] = "127.0.0.1".into();
    config["http"]["port"] = REGISTRY_PORT.to_string().into();
    config["log"]["level"] = "warn".into();
    Ok(serde_json::to_string_pretty(&config)?)
}

/// Télécharge zot depuis sa release GitHub et vérifie son SHA-256 avant de l'installer.
fn ensure_zot(paths: &OasysPaths) -> Result<PathBuf> {
    let target = zot_binary(paths);
    if target.is_file() {
        return Ok(target);
    }
    let url = format!(
        "https://github.com/project-zot/zot/releases/download/{ZOT_VERSION}/zot-darwin-arm64"
    );
    println!("téléchargement de zot {ZOT_VERSION} ({url})");
    let partial = target.with_extension("partial");
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let digest = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut response = reqwest::get(&url).await?.error_for_status()?;
            let mut file = std::fs::File::create(&partial)?;
            let mut hasher = Sha256::new();
            while let Some(chunk) = response.chunk().await? {
                hasher.update(&chunk);
                file.write_all(&chunk)?;
            }
            file.sync_all()?;
            anyhow::Ok(hex::encode(hasher.finalize()))
        })?;
    if digest != ZOT_SHA256 {
        let _ = std::fs::remove_file(&partial);
        bail!("SHA-256 de zot inattendu : {digest} (attendu {ZOT_SHA256})");
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&partial, &target)?;
    Ok(target)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Agent launchd démarré à l'ouverture de session.
pub fn render_plist(
    label: &str,
    args: &[String],
    env: &[(String, String)],
    log: &Path,
    lifetime: Lifetime,
) -> String {
    let strings = |items: &[String]| {
        items
            .iter()
            .map(|item| format!("\t\t<string>{}</string>\n", xml_escape(item)))
            .collect::<String>()
    };
    let env = env
        .iter()
        .map(|(key, value)| {
            format!(
                "\t\t<key>{}</key>\n\t\t<string>{}</string>\n",
                xml_escape(key),
                xml_escape(value)
            )
        })
        .collect::<String>();
    let log = xml_escape(&log.display().to_string());
    let lifetime = match lifetime {
        Lifetime::Kept { exit_timeout_secs } => {
            let exit_timeout = exit_timeout_secs
                .map(|secs| format!("\t<key>ExitTimeOut</key>\n\t<integer>{secs}</integer>\n"))
                .unwrap_or_default();
            format!(
                "\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>10</integer>\n{exit_timeout}"
            )
        }
        Lifetime::Once { open_files } => format!(
            "\t<key>SoftResourceLimits</key>\n\t<dict>\n\t\t<key>NumberOfFiles</key>\n\t\t<integer>{open_files}</integer>\n\t</dict>\n"
        ),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
{args}	</array>
	<key>EnvironmentVariables</key>
	<dict>
{env}	</dict>
	<key>RunAtLoad</key>
	<true/>
{lifetime}	<key>StandardOutPath</key>
	<string>{log}</string>
	<key>StandardErrorPath</key>
	<string>{log}</string>
</dict>
</plist>
"#,
        label = xml_escape(label),
        args = strings(args),
    )
}

fn agent_args(paths: &OasysPaths, agent: Agent, options: &ServiceOptions) -> Vec<String> {
    let oasys = paths.root.join("bin/oasys").display().to_string();
    match agent {
        Agent::Registry => vec![
            zot_binary(paths).display().to_string(),
            "serve".into(),
            registry_dir(paths)
                .join("config.json")
                .display()
                .to_string(),
        ],
        Agent::Cluster => {
            let mut args = vec![oasys, "cri".into(), "run".into()];
            if let Some(run_as) = &options.darwin_runtime {
                args.push("--enable-darwin-runtime".into());
                if let Some(user) = run_as {
                    args.extend(["--darwin-run-as".into(), user.clone()]);
                }
            }
            args
        }
        Agent::Gateway => vec![oasys, "gateway".into(), "serve".into()],
        Agent::Native => vec![oasys, "native".into(), "up".into()],
    }
}

fn agent_env(paths: &OasysPaths) -> Vec<(String, String)> {
    let bin = paths.root.join("bin").display().to_string();
    vec![
        (
            "PATH".into(),
            format!("{bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
        ),
        (
            "KUBECONFIG".into(),
            paths.root.join("cri/kubeconfig").display().to_string(),
        ),
        ("OASYS_HOME".into(), paths.root.display().to_string()),
    ]
}

fn log_path(paths: &OasysPaths, agent: Agent) -> PathBuf {
    paths
        .root
        .join("logs")
        .join(format!("{}.log", agent.log_name()))
}

/// Écrit les agents et les (re)charge dans la session courante. Celui du cluster est retiré s'il
/// n'est plus voulu : le cluster s'arrête et garde son état.
pub fn install(paths: &OasysPaths, options: &ServiceOptions) -> Result<()> {
    let oasys = paths.root.join("bin/oasys");
    if !oasys.is_file() {
        bail!(
            "{} absent — installer d'abord une version avec `oasys upgrade`",
            oasys.display()
        );
    }
    ensure_zot(paths)?;
    let registry = registry_dir(paths);
    std::fs::create_dir_all(registry.join("data"))?;
    write_file_ensuring_parent(
        &registry.join("config.json"),
        &host_zot_config(&registry.join("data"))?,
    )?;
    std::fs::create_dir_all(paths.root.join("logs"))?;
    std::fs::create_dir_all(launch_agents_dir()?)?;
    write_file_ensuring_parent(
        &options_path(paths),
        &serde_json::to_string_pretty(options)?,
    )?;
    for agent in Agent::ALL {
        if !options.wants(agent) {
            remove(agent)?;
            continue;
        }
        let plist = plist_path(agent)?;
        std::fs::write(
            &plist,
            render_plist(
                agent.label(),
                &agent_args(paths, agent, options),
                &agent_env(paths),
                &log_path(paths, agent),
                agent.lifetime(),
            ),
        )
        .with_context(|| format!("écriture de {}", plist.display()))?;
        unload(agent)?;
        let loaded = launchctl(&["bootstrap", &domain(), &plist.display().to_string()])?;
        if !loaded.status.success() {
            bail!(
                "launchctl bootstrap {} : {}",
                agent.label(),
                String::from_utf8_lossy(&loaded.stderr).trim()
            );
        }
        println!("✔ {} ({})", agent.label(), log_path(paths, agent).display());
        if agent == Agent::Registry {
            wait_for_registry()?;
            crate::upgrade::build_pending_images(paths)?;
        }
    }
    Ok(())
}

/// zot n'écoute qu'après son passage de GC au démarrage, qui dure plusieurs dizaines de secondes
/// sur un stockage chargé (mesuré : ~40 s).
const REGISTRY_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

fn wait_for_registry() -> Result<()> {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], REGISTRY_PORT));
    let deadline = std::time::Instant::now() + REGISTRY_START_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(1)).is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    bail!(
        "le registre ne répond pas sur {address} après {} s — journal : ~/.oasys/logs/registry.log",
        REGISTRY_START_TIMEOUT.as_secs()
    )
}

/// Réécrit et recharge les agents avec les options enregistrées (après `oasys upgrade`).
pub fn reload(paths: &OasysPaths) -> Result<()> {
    let options =
        recorded(paths)?.context("agents non installés : lancer `oasys service install`")?;
    install(paths, &options)
}

/// Décharge l'agent et attend la fin de son arrêt : `bootout` rend la main avant, et un
/// `bootstrap` immédiat échoue alors (erreur 5).
fn unload(agent: Agent) -> Result<()> {
    let target = format!("{}/{}", domain(), agent.label());
    launchctl(&["bootout", &target])?;
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(u64::from(CLUSTER_EXIT_TIMEOUT_SECS) + 10);
    while launchctl(&["print", &target])?.status.success() {
        if std::time::Instant::now() > deadline {
            bail!("{} ne s'est pas arrêté", agent.label());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(())
}

/// Décharge un agent et supprime son fichier, s'il est installé.
fn remove(agent: Agent) -> Result<()> {
    let plist = plist_path(agent)?;
    if !plist.is_file() {
        return Ok(());
    }
    unload(agent)?;
    std::fs::remove_file(&plist).with_context(|| format!("suppression de {}", plist.display()))?;
    println!("✔ {} retiré", agent.label());
    Ok(())
}

/// Décharge les agents (le cluster s'arrête proprement) et supprime leurs fichiers. Les
/// applications natives continuent : `oasys native down` les arrête.
pub fn uninstall() -> Result<()> {
    for agent in Agent::ALL.into_iter().rev() {
        remove(agent)?;
    }
    Ok(())
}

/// Redémarre un agent installé (SIGTERM puis relance par launchd).
pub fn restart(agent: Agent) -> Result<()> {
    if !installed(agent) {
        let option = if agent == Agent::Cluster {
            " --cluster"
        } else {
            ""
        };
        bail!(
            "{} non installé : `oasys service install{option}` l'ajoute",
            agent.label()
        );
    }
    let target = format!("{}/{}", domain(), agent.label());
    let output = launchctl(&["kickstart", "-k", &target])?;
    if !output.status.success() {
        bail!(
            "launchctl kickstart {} : {}",
            agent.label(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// État d'un agent lu dans `launchctl print`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AgentState {
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub last_exit: Option<String>,
}

pub fn parse_print(output: &str) -> AgentState {
    let mut state = AgentState::default();
    for line in output.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("state = ") {
            state.state.get_or_insert_with(|| value.to_string());
        } else if let Some(value) = line.strip_prefix("pid = ") {
            state.pid = state.pid.or(value.parse().ok());
        } else if let Some(value) = line.strip_prefix("last exit code = ") {
            state.last_exit.get_or_insert_with(|| value.to_string());
        }
    }
    state
}

/// État d'un agent, `None` s'il n'est pas chargé par launchd.
pub fn agent_state(agent: Agent) -> Result<Option<AgentState>> {
    let output = launchctl(&["print", &format!("{}/{}", domain(), agent.label())])?;
    Ok(output
        .status
        .success()
        .then(|| parse_print(&String::from_utf8_lossy(&output.stdout))))
}

pub fn status(paths: &OasysPaths) -> Result<()> {
    for agent in Agent::ALL {
        if !installed(agent) {
            println!("  {:<20} non installé", agent.label());
            continue;
        }
        let Some(state) = agent_state(agent)? else {
            println!("  {:<20} installé, non chargé", agent.label());
            continue;
        };
        let pid = state
            .pid
            .map(|pid| format!(" pid {pid}"))
            .unwrap_or_default();
        let exit = state
            .last_exit
            .map(|code| format!(", dernière sortie : {code}"))
            .unwrap_or_default();
        let running = match (agent.lifetime(), state.pid) {
            (Lifetime::Once { .. }, None) => "attend la prochaine ouverture de session",
            _ => state.state.as_deref().unwrap_or("inconnu"),
        };
        println!(
            "  {:<20} {running}{pid}{exit} — {}",
            agent.label(),
            log_path(paths, agent).display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> OasysPaths {
        OasysPaths {
            root: PathBuf::from("/Users/me/.oasys"),
        }
    }

    #[test]
    fn plist_is_well_formed_and_escaped() {
        let plist = render_plist(
            "dev.oasys.cluster",
            &["/Users/me/.oasys/bin/oasys".into(), "a&b".into()],
            &[("PATH".into(), "/usr/bin".into())],
            Path::new("/tmp/cluster.log"),
            Agent::Cluster.lifetime(),
        );
        assert!(plist.contains("<string>a&amp;b</string>"));
        assert!(plist.contains("<key>KeepAlive</key>\n\t<true/>"));
        assert!(plist.contains("<key>ExitTimeOut</key>\n\t<integer>120</integer>"));
        assert_valid(&plist);
    }

    #[test]
    fn native_agent_runs_once_and_leaves_its_daemons() {
        let args = agent_args(&paths(), Agent::Native, &ServiceOptions::default());
        assert_eq!(args, ["/Users/me/.oasys/bin/oasys", "native", "up"]);
        let plist = render_plist(
            Agent::Native.label(),
            &args,
            &agent_env(&paths()),
            &log_path(&paths(), Agent::Native),
            Agent::Native.lifetime(),
        );
        // Relancé, il annulerait `oasys native down`.
        assert!(!plist.contains("KeepAlive"));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<key>NumberOfFiles</key>\n\t\t<integer>65536</integer>"));
        assert_valid(&plist);
    }

    fn assert_valid(plist: &str) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent.plist");
        std::fs::write(&file, plist).unwrap();
        let lint = Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&file)
            .output()
            .unwrap();
        assert!(lint.status.success(), "{plist}");
    }

    #[test]
    fn the_cluster_is_kept_where_it_was_and_absent_from_new_installs() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().into(),
        };
        assert!(!cluster_choice(&paths, None).unwrap());
        assert!(cluster_choice(&paths, Some(true)).unwrap());

        // Écrit par une version qui installait toujours le cluster.
        std::fs::write(options_path(&paths), r#"{ "darwin_runtime": null }"#).unwrap();
        assert!(cluster_choice(&paths, None).unwrap());
        assert!(!cluster_choice(&paths, Some(false)).unwrap());

        let options = ServiceOptions::default();
        std::fs::write(
            options_path(&paths),
            serde_json::to_string(&options).unwrap(),
        )
        .unwrap();
        assert_eq!(recorded(&paths).unwrap(), Some(options.clone()));
        assert!(!cluster_choice(&paths, None).unwrap());
        let wanted = Agent::ALL.map(|agent| options.wants(agent));
        assert_eq!(wanted, [true, false, true, true]);
    }

    #[test]
    fn cluster_agent_keeps_darwin_runtime_options() {
        let options = ServiceOptions {
            cluster: true,
            darwin_runtime: Some(Some("_oasysdarwin".into())),
        };
        assert_eq!(
            agent_args(&paths(), Agent::Cluster, &options),
            [
                "/Users/me/.oasys/bin/oasys",
                "cri",
                "run",
                "--enable-darwin-runtime",
                "--darwin-run-as",
                "_oasysdarwin"
            ]
        );
        assert_eq!(
            agent_args(&paths(), Agent::Registry, &ServiceOptions::default())[0],
            format!("/Users/me/.oasys/tools/zot-{ZOT_VERSION}")
        );
    }

    #[test]
    fn host_registry_listens_on_loopback_with_catalog_mirrors() {
        let config: serde_json::Value = serde_json::from_str(
            &host_zot_config(Path::new("/Users/me/.oasys/registry/data")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["http"]["address"], "127.0.0.1");
        assert_eq!(config["http"]["port"], "5050");
        assert_eq!(
            config["storage"]["rootDirectory"],
            "/Users/me/.oasys/registry/data"
        );
        assert_eq!(
            config["extensions"]["sync"]["registries"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn launchctl_print_is_parsed() {
        let output = "dev.oasys.cluster = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n\tlast exit code = (never exited)\n\tendpoints = {\n\t\tstate = active\n\t}\n}";
        assert_eq!(
            parse_print(output),
            AgentState {
                state: Some("running".into()),
                pid: Some(4242),
                last_exit: Some("(never exited)".into()),
            }
        );
    }
}
