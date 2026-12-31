//! An application of a project that runs from its sources on the Mac, without a machine.
//!
//! It is written for a machine of its own, where `/workspace` holds the sources, any port is free
//! and the other applications answer to their names. Here each of these becomes something else, in
//! its commands and its variables: a directory of the Mac, or a port of the loopback. A sandbox
//! keeps it to them. It shares the kernel of the Mac all the same: a machine isolates better.

use super::machine::App;
use super::network::names;
use super::ports::{Destination, accept};
use super::process::{Place, Recorded, Service, capture};
use super::rollout::ScaleSpec;
use super::spec::AppSpec;
use super::store::{Layout, app_key, create_dir};
use super::wording::Wording;
use crate::config::{EgressPolicy, WorkloadConfig};
use crate::platform::PLATFORM_NAMESPACE;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write;
use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};
use tokio::task::JoinSet;

const PROFILE: &str = include_str!("app.sb");
/// Where the manifest finds the sources.
const WORKSPACE: &str = "/workspace";
/// Programs installed by the person, under their home directory. The first ones win.
const PROGRAMS: [&str; 4] = [".cargo/bin", ".local/bin", ".bun/bin", ".deno/bin"];
/// Those of the Mac, after them.
const HOMEBREW: [&str; 3] = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"];
const SYSTEM: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
/// Authorities that most images trust, and where macOS keeps its own.
const CERTIFICATES: (&str, &str) = ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem");
/// Toolchains that `cargo` and `rustc` lead to.
const RUSTUP: &str = ".rustup";

/// A port of an application, by its `app_key`.
type Port = (String, u16);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacSpec {
    /// Those it declares, and may listen on.
    pub ports: BTreeSet<u16>,
    /// Those of the other applications that its commands and variables mention.
    pub reaches: BTreeSet<Port>,
    /// Followed from the next start on: a sandbox never changes.
    pub egress: EgressPolicy,
}

/// What surrounds an application in its environment.
pub struct Surroundings<'a> {
    pub namespace: String,
    pub apps: &'a [WorkloadConfig],
    /// Shared services, by name.
    pub services: &'a BTreeMap<String, u16>,
    pub egress: EgressPolicy,
}

fn declared_ports(app: &WorkloadConfig) -> BTreeSet<u16> {
    let readiness = app.readiness.as_ref().and_then(|readiness| readiness.port);
    let metrics = app.metrics.as_ref().and_then(|metrics| metrics.port);
    let others = app.ports.iter().copied().chain(readiness).chain(metrics);
    let own = Some(app.port).filter(|port| *port != 0);
    own.into_iter().chain(others).collect()
}

/// Every way to write the address of a port, each with what it becomes.
fn addresses((key, port): &Port, local: u16) -> impl Iterator<Item = (String, String)> {
    let (namespace, app) = key.split_once('.').unwrap_or_default();
    let names = names(namespace, app).into_iter();
    names.map(move |name| (format!("{name}:{port}"), format!("127.0.0.1:{local}")))
}

/// Completes the specification of an application that runs on the Mac.
pub fn compile(spec: AppSpec, app: &WorkloadConfig, around: &Surroundings) -> Result<AppSpec> {
    if app.dev.is_none() {
        bail!("runtime = \"mac\" lance l'app depuis ses sources : ajoute un bloc dev");
    }
    if ScaleSpec::compile(app)? != ScaleSpec::default() {
        bail!("runtime = \"mac\" lance un seul processus : retire replicas et max_surge");
    }
    let others = around.apps.iter().filter(|other| other.name != app.name);
    let peers = others.flat_map(|other| {
        let key = app_key(&around.namespace, &other.name);
        declared_ports(other)
            .into_iter()
            .map(move |port| (key.clone(), port))
    });
    let services = around
        .services
        .iter()
        .map(|(service, port)| (app_key(PLATFORM_NAMESPACE, service), *port));
    let texts = || {
        let secrets = spec.secrets.values().flat_map(BTreeMap::values);
        spec.command.iter().chain(spec.env.values()).chain(secrets)
    };
    let mentioned = |port: &Port| {
        let wording = Wording::new(addresses(port, 0), BTreeMap::new());
        texts().any(|text| wording.translate(text) != *text)
    };
    let mac = MacSpec {
        ports: declared_ports(app),
        reaches: peers.chain(services).filter(mentioned).collect(),
        egress: around.egress,
    };
    // The programs are those of the Mac, and nothing limits what they use.
    Ok(AppSpec {
        image: String::new(),
        cpus: 0,
        memory_mib: 0,
        mac: Some(mac),
        ..spec
    })
}

/// Two applications cannot install their packages in the same directory: in machines, each has a
/// disk of its own there.
pub fn refuse_shared_caches(apps: &BTreeMap<String, AppSpec>) -> Result<()> {
    let mut owners = BTreeMap::new();
    for (name, app) in apps.iter().filter(|(_, app)| app.mac.is_some()) {
        for cache in &app.caches {
            let path = Path::new(&cache.mount_path);
            if path.starts_with(WORKSPACE)
                && let Some(other) = owners.insert(path, name)
            {
                bail!(
                    "{other} et {name} tournent sur le Mac et partagent le cache {} : garde-en une \
                     en runtime = \"linux\"",
                    cache.mount_path
                );
            }
        }
    }
    Ok(())
}

/// Files and process of an application.
pub struct Home {
    own: PathBuf,
    workspace: PathBuf,
}

/// Keys and identifiers of the applications whose process runs.
pub fn running(layout: &Layout) -> Result<Vec<(String, libc::pid_t)>> {
    let mut running = Vec::new();
    for (namespace, app) in recorded(layout)? {
        if let Some(pid) = Home::new(layout, &namespace, &app).process().running() {
            running.push((app_key(&namespace, &app), pid));
        }
    }
    Ok(running)
}

/// Namespace and name of every application that has files here.
pub fn recorded(layout: &Layout) -> Result<Vec<(String, String)>> {
    let names = |directory: &Path| -> Result<Vec<String>> {
        if !directory.is_dir() {
            return Ok(Vec::new());
        }
        fs::read_dir(directory)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect()
    };
    let root = layout.mac_apps();
    let mut apps = Vec::new();
    for namespace in names(&root)? {
        for app in names(&root.join(&namespace))? {
            apps.push((namespace.clone(), app));
        }
    }
    Ok(apps)
}

/// Compiler and headers of the developer tools of macOS, if they are installed.
struct DeveloperTools {
    programs: PathBuf,
    sdk: PathBuf,
}

/// Asked once, outside the sandbox: the `cc` of `/usr/bin` looks for them each time it runs, and
/// takes seconds without the cache it shares with the whole session.
async fn developer_tools() -> Option<DeveloperTools> {
    let ask = async |question: &[&str]| {
        let answer = Command::new("/usr/bin/xcrun").args(question).output();
        let answer = answer.await.ok().filter(|answer| answer.status.success())?;
        let path = PathBuf::from(String::from_utf8(answer.stdout).ok()?.trim());
        path.is_absolute().then_some(path)
    };
    Some(DeveloperTools {
        programs: ask(&["--find", "clang"]).await?.parent()?.to_path_buf(),
        sdk: ask(&["--show-sdk-path"]).await?,
    })
}

/// Port of the loopback for each one it declares. Another program may still take one first: the
/// next start asks for others.
pub fn free_ports(mac: &MacSpec) -> Result<BTreeMap<u16, u16>> {
    // All of them held together, for each to be different.
    let held = mac
        .ports
        .iter()
        .map(|port| Ok((*port, TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)))
        .collect::<Result<Vec<_>>>()?;
    held.iter()
        .map(|(port, listener)| Ok((*port, listener.local_addr()?.port())))
        .collect()
}

/// Quoted nowhere: this path goes in the middle of commands, whatever surrounds it there.
fn plain(path: &Path) -> Result<String> {
    path.to_str()
        .filter(|path| {
            path.chars()
                .all(|c| c.is_alphanumeric() || "/._-+@".contains(c))
        })
        .map(String::from)
        .with_context(|| {
            format!(
                "{} contient une espace ou un caractère spécial : une app ne peut pas y tourner \
                 sur le Mac",
                path.display()
            )
        })
}

/// The ports it may use, and those it may reach.
fn network_rules(
    mac: &MacSpec,
    ports: &BTreeMap<u16, u16>,
    reaches: &BTreeMap<Port, u16>,
) -> String {
    let mut rules = String::new();
    match mac.egress {
        EgressPolicy::AllowAll => {
            rules.push_str(
                "(allow network-outbound (remote ip \"*:*\"))\n\
                 (deny network-outbound (remote ip \"localhost:*\"))\n\
                 (allow network-bind (local udp \"*:*\"))\n",
            );
        }
        EgressPolicy::DnsOnly | EgressPolicy::Deny => {}
    }
    if mac.egress != EgressPolicy::Deny {
        rules.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
    }
    // On every address, which macOS does not tell from the loopback: see `Shield`.
    for port in ports.values() {
        let _ = writeln!(
            rules,
            "(allow network-bind network-inbound (local tcp \"*:{port}\"))"
        );
    }
    for port in ports.values().chain(reaches.values()) {
        let _ = writeln!(
            rules,
            "(allow network-outbound (remote ip \"localhost:{port}\"))"
        );
    }
    rules
}

impl Home {
    pub fn new(layout: &Layout, namespace: &str, app: &str) -> Self {
        Self {
            own: layout.mac_app(namespace, app),
            workspace: layout.workspace(namespace),
        }
    }

    pub fn process(&self) -> Recorded {
        Recorded::new(self.own.join("pid"))
    }

    /// Asks every process of the application to end, and waits until they have.
    pub async fn stop(&self) -> Result<()> {
        self.process().stop_session(libc::SIGTERM).await
    }

    /// Directories of the manifest, by the path it knows them by.
    fn directories(&self, spec: &AppSpec) -> Result<BTreeMap<String, PathBuf>> {
        let mut directories = BTreeMap::new();
        for cache in &spec.caches {
            // In the sources, a cache stays where the tools look for it.
            let directory = match Path::new(&cache.mount_path).strip_prefix(WORKSPACE) {
                Ok(inside) => self.workspace.join(inside),
                Err(_) => self.own.join("caches").join(&cache.name),
            };
            create_dir(&directory)?;
            directories.insert(
                cache.mount_path.trim_end_matches('/').to_string(),
                directory.canonicalize()?,
            );
        }
        directories.insert(WORKSPACE.into(), self.workspace.canonicalize()?);
        Ok(directories)
    }

    /// Starts the application on `ports`. It reaches the others at those of `reaches`, and goes on
    /// when the process returned is dropped.
    pub async fn start(
        &self,
        app: &App,
        mac: &MacSpec,
        ports: &BTreeMap<u16, u16>,
        reaches: &BTreeMap<Port, u16>,
        log: &Path,
    ) -> Result<Child> {
        self.stop().await?;
        if !self.workspace.is_dir() {
            bail!("ses sources n'ont pas été copiées : lance-la avec oasys dev");
        }
        let person = PathBuf::from(std::env::var("HOME").context("$HOME introuvable")?);
        let home = self.own.join("home");
        let temporary = home.join("tmp");
        create_dir(&temporary)?;
        let directories = self.directories(&app.spec)?;
        let mut names = vec![(CERTIFICATES.0.to_string(), CERTIFICATES.1.to_string())];
        for (name, directory) in &directories {
            names.push((name.clone(), plain(directory)?));
        }
        for (port, local) in ports {
            names.extend(addresses(&(app.key(), *port), *local));
        }
        for (port, local) in reaches {
            names.extend(addresses(port, *local));
        }
        // A secret may hold an address, but whatever looks like a path or a port is a coincidence.
        let of_secrets = names.iter().filter(|(name, _)| !name.starts_with('/'));
        let of_secrets = Wording::new(of_secrets.cloned(), BTreeMap::new());
        let wording = Wording::new(names, ports.clone());

        let tools = developer_tools().await;
        let path = std::iter::once(home.join(".npm/bin"))
            .chain(PROGRAMS.iter().map(|programs| person.join(programs)))
            .chain(HOMEBREW.iter().map(PathBuf::from))
            .chain(tools.iter().map(|tools| tools.programs.clone()))
            .chain(SYSTEM.iter().map(PathBuf::from));
        let path = std::env::join_paths(path)?;
        let mut command = Command::new("/usr/bin/sandbox-exec");
        for (name, path) in [("OWN", &self.own), ("WORKSPACE", &self.workspace)] {
            let mut parameter = OsString::from(format!("{name}="));
            parameter.push(path.canonicalize()?);
            command.arg("-D").arg(parameter);
        }
        command
            .arg("-p")
            .arg(self.profile(&person, &directories, mac, ports, reaches)?)
            .args(app.spec.command.iter().map(|part| wording.translate(part)))
            .env_clear()
            .env("HOME", &home)
            .env("TMPDIR", &temporary)
            .env("PATH", &path)
            .env("LANG", "en_US.UTF-8")
            .env("SHELL", "/bin/sh")
            .env("RUSTUP_HOME", person.join(RUSTUP))
            .envs(tools.map(|tools| ("SDKROOT", tools.sdk)))
            // `npm install --global` would write next to Homebrew's node.
            .env("npm_config_prefix", home.join(".npm"))
            .envs(app.spec.secret_variables().map(|(key, value)| {
                let value = of_secrets.translate(value);
                (key, value)
            }))
            .envs(
                app.spec
                    .env
                    .iter()
                    .map(|(key, value)| (key, wording.translate(value))),
            )
            .current_dir(&self.workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: `setsid` may be called between the fork and the execution, and nothing else is.
        unsafe {
            command.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        let mut child = command.spawn().context("lancement")?;
        self.process().record(&child)?;
        capture(&mut child, log)?;
        Ok(child)
    }

    fn profile(
        &self,
        person: &Path,
        directories: &BTreeMap<String, PathBuf>,
        mac: &MacSpec,
        ports: &BTreeMap<u16, u16>,
        reaches: &BTreeMap<Port, u16>,
    ) -> Result<String> {
        let mut profile = PROFILE.to_string();
        let sources = self.workspace.canonicalize()?;
        for directory in directories.values().filter(|path| **path != sources) {
            let _ = writeln!(
                profile,
                "(allow file-write* (subpath \"{}\"))",
                plain(directory)?
            );
        }
        for programs in PROGRAMS.iter().chain([&RUSTUP]) {
            let _ = writeln!(
                profile,
                "(allow file-read-data (subpath \"{}\"))",
                plain(&person.join(programs))?
            );
        }
        profile += &network_rules(mac, ports, reaches);
        Ok(profile)
    }
}

/// Opens a port of the loopback for each application this one mentions. Those of `relays` lead to
/// another application of the project, wherever it runs, and close with them.
pub async fn open(
    layout: &Layout,
    mac: &MacSpec,
    relays: &mut JoinSet<()>,
) -> Result<BTreeMap<Port, u16>> {
    let mut reaches = BTreeMap::new();
    for (key, port) in &mac.reaches {
        let local = match service(key) {
            Some(service) => Place::new(layout, service).port()?,
            None => {
                let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let local = listener.local_addr()?.port();
                relays.spawn(accept(listener, Destination::new(layout, key, *port)));
                local
            }
        };
        reaches.insert((key.clone(), *port), local);
    }
    Ok(reaches)
}

/// A shared service, that its applications reach without a relay.
fn service(key: &str) -> Option<Service> {
    Service::ALL
        .into_iter()
        .find(|service| app_key(PLATFORM_NAMESPACE, service.app()) == key)
}

/// Whether a shared service is no longer where the application was told.
pub fn has_moved(layout: &Layout, reaches: &BTreeMap<Port, u16>) -> bool {
    reaches.iter().any(|((key, _), local)| {
        service(key)
            .and_then(|service| Place::new(layout, service).port().ok())
            .is_some_and(|port| port != *local)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;
    use crate::engine::native::spec;
    use crate::state::OasysPaths;
    use std::time::Duration;

    fn environment(apps: &str) -> Result<BTreeMap<String, AppSpec>> {
        let manifest = Manifest::from_hcl(&format!(
            r#"
project "demo" {{
  environment = "dev"
  domain = "demo.test"
  engine = "native"
}}
postgres "main" {{ enabled = true }}
valkey "main" {{ enabled = true }}
{apps}"#
        ))?;
        let variables = vec![(
            "DATABASE_URL",
            "postgres://demo:pw@oasys-postgres.oasys-platform.svc.cluster.local:5432/demo".into(),
        )];
        Ok(spec::compile(&manifest, Vec::new(), variables)?.apps)
    }

    fn on_mac(name: &str, body: &str) -> String {
        format!(
            r#"
app "{name}" {{
  runtime = "mac"
  image = "example"
  port = 8080
  {body}
}}
"#
        )
    }

    const SOURCES: &str = r#"dev {
    sync = "."
    run = ["true"]
  }"#;

    #[test]
    fn an_application_reaches_what_it_mentions() {
        let api = on_mac(
            "api",
            &format!("ports = [8081]\n env = {{ WEB = \"http://web:5173\" }}\n{SOURCES}"),
        );
        let web = "app \"web\" {\n image = \"example\"\n port = 5173\n ports = [5174]\n}\n";
        let apps = environment(&format!("{api}{web}")).unwrap();
        let mac = apps["api"].mac.as_ref().unwrap();
        assert_eq!(mac.ports, BTreeSet::from([8080, 8081]));
        // Valkey is enabled, but nothing here says so to the application.
        assert_eq!(
            mac.reaches,
            BTreeSet::from([
                ("demo-dev.web".to_string(), 5173),
                ("oasys-platform.oasys-postgres".to_string(), 5432),
            ])
        );
        assert!(!apps["api"].has_machine() && apps["web"].has_machine());
    }

    #[test]
    fn what_the_mac_cannot_run_is_refused() {
        let refusal = |apps: &str| format!("{:#}", environment(apps).err().unwrap());
        assert!(refusal(&on_mac("api", "")).contains("bloc dev"));
        let two = on_mac("api", &format!("replicas = 2\n{SOURCES}"));
        assert!(refusal(&two).contains("un seul processus"));
        let cached = |path: &str| {
            format!(
                "dev {{\n sync = \".\"\n run = [\"true\"]\n \
                 caches = [{{ name = \"packages\", mount_path = \"{path}\" }}]\n}}"
            )
        };
        let both = |path: &str| {
            let body = cached(path);
            format!("{}{}", on_mac("api", &body), on_mac("web", &body))
        };
        assert!(refusal(&both("/workspace/node_modules")).contains("partagent le cache"));
        environment(&both("/cache")).unwrap();
    }

    /// Runs a script as an application until it ends, and returns its exit code and its log.
    async fn run(root: &Path, script: &str) -> (Option<i32>, String) {
        let layout = Layout::new(&OasysPaths { root: root.into() });
        create_dir(&layout.workspace("demo-dev").join("modules")).unwrap();
        fs::write(layout.workspace("demo-dev").join("source"), "sources").unwrap();
        let body = r#"env = { PORT = "8080", CACHE = "/cache/x" }
  dev {
    sync = "."
    run = ["true"]
    caches = [
      { name = "build", mount_path = "/cache" },
      { name = "modules", mount_path = "/workspace/modules" },
    ]
  }"#;
        let mut spec = environment(&on_mac("api", body))
            .unwrap()
            .remove("api")
            .unwrap();
        spec.command = vec!["/bin/sh".into(), "-c".into(), script.into()];
        let app = App {
            namespace: "demo-dev".into(),
            name: "api".into(),
            fingerprint: spec.fingerprint(),
            address: Ipv4Addr::LOCALHOST,
            spec,
        };
        let mac = app.spec.mac.clone().unwrap();
        let reaches = BTreeMap::from([(("oasys-platform.oasys-postgres".into(), 5432), 50002)]);
        let home = Home::new(&layout, "demo-dev", "api");
        let log = root.join("0.log");
        let ports = free_ports(&mac).unwrap();
        let started = home.start(&app, &mac, &ports, &reaches, &log);
        let mut child = started.await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(20), child.wait());
        let code = ended.await.unwrap().unwrap().code();
        home.stop().await.unwrap();
        // The log is written on the side.
        let mut written = String::new();
        for _ in 0..100 {
            written = fs::read_to_string(&log).unwrap_or_default();
            if written.contains("end") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (code, written)
    }

    #[tokio::test]
    async fn stopping_an_application_ends_what_it_left_behind() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        // With job control, a child gets a group of its own. This one ignores being asked to end.
        let script = "set -m; (trap '' TERM; while :; do sleep 0.1; done) & echo \"$! end\"";
        let (code, log) = run(home.path(), script).await;
        assert_eq!(code, Some(0));
        let line = log.lines().find(|line| line.ends_with(" end")).unwrap();
        let pid = line.split(' ').rev().nth(1).unwrap().parse().unwrap();
        // SAFETY: signal 0 only asks whether the process is there.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[tokio::test]
    async fn an_application_finds_its_files_and_the_others() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        let script = r#"
set -e
cd /workspace
cat source > /cache/copy
cp source modules/installed
cat "$(dirname "$CACHE")/copy"
echo " port=$PORT"
echo "url=$DATABASE_URL"
[ "$HOME" != "$OLD" ] && touch "$HOME/own"
echo end
"#;
        let (code, log) = run(home.path(), script).await;
        assert_eq!(code, Some(0), "{log}");
        assert!(log.contains("sources port="), "{log}");
        assert!(!log.contains("port=8080"), "{log}");
        assert!(
            log.contains("url=postgres://demo:pw@127.0.0.1:50002/demo"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn an_application_is_kept_to_its_files_and_ports() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        let outside = home.path().join("outside");
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let person = std::env::var("HOME").unwrap();
        let script = format!(
            r#"
allowed() {{ echo "allowed: $1"; }}
echo x > {} && allowed write
echo x > /workspace/source && allowed sources
ls {person} > /dev/null && allowed list
/usr/bin/nc -z -w 2 127.0.0.1 {} && allowed connect
/usr/bin/nc -z -w 2 1.1.1.1 443 && allowed internet
echo end
"#,
            outside.display(),
            other.local_addr().unwrap().port()
        );
        let (code, log) = run(home.path(), &script).await;
        assert_eq!(code, Some(0), "{log}");
        assert!(log.contains("end"), "{log}");
        assert!(!log.contains("allowed:"), "{log}");
        assert!(!outside.exists());
    }

    #[tokio::test]
    async fn no_process_of_an_application_outlives_it() {
        let home = tempfile::tempdir_in("/private/tmp").unwrap();
        let script = "trap '' TERM; (trap - TERM; sleep 60) & echo $! > /cache/pid; echo end";
        let (code, log) = run(home.path(), script).await;
        assert_eq!(code, Some(0), "{log}");
        let pid = home.path().join("native/mac/demo-dev/api/caches/build/pid");
        let pid = fs::read_to_string(pid).unwrap();
        // SAFETY: signal 0 only tells whether the process exists.
        let there = unsafe { libc::kill(pid.trim().parse().unwrap(), 0) } == 0;
        assert!(!there);
    }
}
