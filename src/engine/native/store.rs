//! Files of the native engine, under `~/.oasys/native`, and the status its supervisor publishes.

use super::runners::Record;
use super::spec::EnvironmentSpec;
use crate::cri_infra::CriLayout;
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

pub const SUPERVISOR: &str = "oasys-native";
pub const VMD: &str = "oasys-vmd";
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Sockets, PIDs and logs of the daemons follow the layout of `oasys cri`, in a directory of their
/// own: neither engine can take the other's daemons for its own.
#[derive(Clone)]
pub struct Layout {
    pub daemons: CriLayout,
    /// Kernel and initial file system of the machines, shared with `oasys cri`.
    pub guest: PathBuf,
    /// Programs of the services that run on the Mac.
    pub services: PathBuf,
}

impl Layout {
    pub fn new(paths: &OasysPaths) -> Self {
        Self {
            daemons: CriLayout {
                root: paths.root.join("native"),
            },
            guest: paths.root.join("cri/guest"),
            services: paths.root.join("services"),
        }
    }

    pub fn ensure(&self) -> Result<()> {
        for name in ["run", "logs", "environments", "runners"] {
            create_dir(&self.daemons.dir(name))?;
        }
        Ok(())
    }

    /// Memory all runners share, as a quantity such as `10Gi`. Absent, Oasys chooses.
    pub fn runner_memory(&self) -> PathBuf {
        self.daemons.root.join("runner-memory")
    }

    pub fn status_socket(&self) -> PathBuf {
        self.daemons.socket(SUPERVISOR)
    }

    pub fn vmd_socket(&self) -> PathBuf {
        self.daemons.socket(VMD)
    }

    pub fn workspace(&self, namespace: &str) -> PathBuf {
        self.daemons.dir("workspaces").join(namespace)
    }

    /// Directory shared with every machine of the environment, holding its `hosts` file.
    pub fn network(&self, namespace: &str) -> PathBuf {
        self.daemons.dir("network").join(namespace)
    }

    fn subnet_file(&self) -> PathBuf {
        self.daemons.dir("run").join("subnet")
    }

    /// Subnet of the oasys-vmd that runs, or of the last one that did.
    pub fn subnet(&self) -> Result<Option<Ipv4Net>> {
        match fs::read_to_string(self.subnet_file()) {
            Ok(subnet) => Ok(Some(subnet.trim().parse()?)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn write_subnet(&self, subnet: Ipv4Net) -> Result<()> {
        Ok(fs::write(self.subnet_file(), subnet.to_string())?)
    }

    pub fn state(&self) -> PathBuf {
        self.daemons.dir("state.lilia")
    }

    pub fn pod_logs(&self) -> PathBuf {
        self.daemons.dir("pod-logs")
    }

    /// Named as the kubelet would, for `oasys watch` to follow both engines alike.
    pub fn app_logs(&self, namespace: &str, app: &str) -> PathBuf {
        self.pod_logs().join(format!("{namespace}_{app}_native"))
    }

    pub fn app_log(&self, namespace: &str, app: &str) -> PathBuf {
        self.app_logs(namespace, app).join(app).join("0.log")
    }

    pub fn app_caches(&self, namespace: &str, app: &str) -> PathBuf {
        self.daemons.dir("caches").join(namespace).join(app)
    }

    /// Files of the applications that run on the Mac.
    pub fn mac_apps(&self) -> PathBuf {
        self.daemons.dir("mac")
    }

    pub fn mac_app(&self, namespace: &str, app: &str) -> PathBuf {
        self.mac_apps().join(namespace).join(app)
    }

    /// Disk of an application that keeps data. Nothing in Oasys deletes it.
    pub fn app_data(&self, namespace: &str, app: &str) -> PathBuf {
        self.daemons
            .dir("data")
            .join(namespace)
            .join(format!("{app}.ext4"))
    }

    /// Files of a shared service, which its machine mounts.
    pub fn app_files(&self, namespace: &str, app: &str) -> PathBuf {
        self.daemons.dir("files").join(namespace).join(app)
    }

    /// People signed in through the gateway.
    pub fn sessions(&self) -> PathBuf {
        self.daemons.dir("sessions.json")
    }

    fn environment_file(&self, namespace: &str) -> PathBuf {
        self.daemons
            .dir("environments")
            .join(format!("{namespace}.json"))
    }

    pub fn environment(&self, namespace: &str) -> Result<Option<EnvironmentSpec>> {
        let path = self.environment_file(namespace);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("lecture de {}", path.display()));
            }
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .with_context(|| format!("environnement illisible : {}", path.display()))
    }

    /// Every environment to run, by namespace. None before the first `apply`.
    pub fn environments(&self) -> Result<BTreeMap<String, EnvironmentSpec>> {
        let directory = self.daemons.dir("environments");
        let mut environments = BTreeMap::new();
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(environments),
            Err(error) => {
                return Err(error).with_context(|| format!("lecture de {}", directory.display()));
            }
        };
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(namespace) = name.strip_suffix(".json")
                && let Some(environment) = self.environment(namespace)?
            {
                environments.insert(namespace.to_string(), environment);
            }
        }
        Ok(environments)
    }

    /// Replaces the file in one step: the supervisor never reads half of it. It holds secrets, and
    /// a temporary file is only readable by its owner.
    pub fn write_environment(&self, namespace: &str, environment: &EnvironmentSpec) -> Result<()> {
        let path = self.environment_file(namespace);
        let mut file = tempfile::NamedTempFile::new_in(self.daemons.dir("environments"))?;
        file.write_all(&serde_json::to_vec(environment)?)?;
        file.persist(&path)
            .with_context(|| format!("écriture de {}", path.display()))?;
        Ok(())
    }

    fn accounts_file(&self) -> PathBuf {
        self.daemons.dir("accounts.json")
    }

    /// Address given to each account of the sign-in, by its identifier. None before the first
    /// time they are assigned.
    pub fn account_addresses(&self) -> Result<Option<BTreeMap<String, String>>> {
        let path = self.accounts_file();
        match fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map(Some)
                .with_context(|| format!("adresses illisibles : {}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("lecture de {}", path.display())),
        }
    }

    pub fn write_account_addresses(&self, addresses: &BTreeMap<String, String>) -> Result<()> {
        let path = self.accounts_file();
        let mut file = tempfile::NamedTempFile::new_in(&self.daemons.root)?;
        file.write_all(&serde_json::to_vec(addresses)?)?;
        file.persist(&path)
            .with_context(|| format!("écriture de {}", path.display()))?;
        Ok(())
    }

    /// Forgets the environment; the supervisor then stops its machines.
    pub fn remove_environment(&self, namespace: &str) -> Result<bool> {
        remove(fs::remove_file(self.environment_file(namespace)))
    }

    fn runner_file(&self, namespace: &str, runner: &str) -> PathBuf {
        self.daemons
            .dir("runners")
            .join(format!("{}.json", app_key(namespace, runner)))
    }

    /// What the supervisor remembers of each runner, by namespace and name.
    pub fn runners(&self) -> Result<BTreeMap<(String, String), Record>> {
        let mut runners = BTreeMap::new();
        for entry in fs::read_dir(self.daemons.dir("runners"))? {
            let path = entry?.path();
            let Some((namespace, name)) = path
                .file_name()
                .and_then(|name| name.to_str()?.strip_suffix(".json")?.split_once('.'))
            else {
                continue;
            };
            let record = serde_json::from_slice(&fs::read(&path)?)
                .with_context(|| format!("runner illisible : {}", path.display()))?;
            runners.insert((namespace.to_string(), name.to_string()), record);
        }
        Ok(runners)
    }

    /// Holds secrets, and is replaced in one step, like an environment.
    pub fn write_runner(&self, namespace: &str, runner: &str, record: &Record) -> Result<()> {
        let path = self.runner_file(namespace, runner);
        let mut file = tempfile::NamedTempFile::new_in(self.daemons.dir("runners"))?;
        file.write_all(&serde_json::to_vec(record)?)?;
        file.persist(&path)
            .with_context(|| format!("écriture de {}", path.display()))?;
        Ok(())
    }

    pub fn remove_runner(&self, namespace: &str, runner: &str) -> Result<bool> {
        remove(fs::remove_file(self.runner_file(namespace, runner)))
    }

    /// Rewritten in place: the machines mount this very file.
    pub fn write_hosts(&self, namespace: &str, hosts: &str) -> Result<()> {
        let directory = self.network(namespace);
        let path = directory.join("hosts");
        if fs::read_to_string(&path).is_ok_and(|current| current == hosts) {
            return Ok(());
        }
        create_dir(&directory)?;
        fs::write(&path, hosts).with_context(|| format!("écriture de {}", path.display()))
    }

    /// The machines of a job mount this file even when their environment is gone.
    pub fn ensure_hosts(&self, namespace: &str) -> Result<()> {
        if self.network(namespace).join("hosts").is_file() {
            return Ok(());
        }
        self.write_hosts(namespace, "127.0.0.1 localhost\n::1 localhost\n")
    }

    /// What the supervisor reports, `None` when it does not run.
    pub fn status(&self) -> Result<Option<Status>> {
        let mut stream = match UnixStream::connect(self.status_socket()) {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error).context("connexion au superviseur natif"),
        };
        // macOS refuses the option once the other side has answered and closed: reading what it sent
        // cannot block then.
        if let Err(error) = stream.set_read_timeout(Some(STATUS_TIMEOUT))
            && error.kind() != ErrorKind::InvalidInput
        {
            return Err(error.into());
        }
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .context("réponse du superviseur natif")?;
        serde_json::from_slice(&raw)
            .map(Some)
            .context("état illisible du superviseur natif")
    }
}

pub fn create_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("création de {}", path.display()))
}

/// Whether there was something to remove.
pub fn remove(result: std::io::Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Key of an application across environments, or of one of its machines. A namespace contains no dot.
pub fn app_key(namespace: &str, app: &str) -> String {
    format!("{namespace}.{app}")
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Status {
    /// Build of the running supervisor, compared with `current_build`.
    pub build: String,
    /// Whether `apps` covers every environment. Not before the supervisor has gone through them once.
    pub synced: bool,
    /// Why nothing can start at the moment.
    pub problem: Option<String>,
    /// By `app_key`.
    pub apps: BTreeMap<String, AppStatus>,
    /// By `app_key`.
    #[serde(default)]
    pub runners: BTreeMap<String, RunnerStatus>,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerStatus {
    pub namespace: String,
    pub runner: String,
    /// Specification this status is about.
    pub fingerprint: String,
    /// Whether GitHub tells it about new jobs.
    pub connected: bool,
    /// Why it is not connected, or why its last machine failed.
    pub problem: Option<String>,
    /// Jobs waiting for a machine or running.
    pub assigned: u32,
    pub machines: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStatus {
    pub namespace: String,
    /// Name of the machine: that of its application, then its slot from the second one on.
    pub app: String,
    /// Specification this status is about.
    pub fingerprint: String,
    pub phase: Phase,
    pub detail: String,
    pub restarts: i32,
    pub address: String,
    /// On the Mac, port of the loopback for each port it declares. Empty for a machine.
    #[serde(default)]
    pub ports: BTreeMap<u16, u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Starting,
    /// Runs, but its readiness check does not pass yet.
    Running,
    Ready,
    /// Stopped by itself or could not start; retried after a delay.
    Failing,
    /// Finishes what it is doing, and gets no new connection.
    Stopping,
}

/// Identifies the program on disk: rebuilding or upgrading `oasys` replaces the supervisor.
pub fn current_build() -> Result<String> {
    let path = std::env::current_exe().context("chemin de l'exécutable oasys")?;
    let metadata = fs::metadata(&path)?;
    let modified = metadata.modified()?.duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(format!("{}:{}:{modified}", path.display(), metadata.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EgressPolicy;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn layout(root: &Path) -> Layout {
        let layout = Layout::new(&OasysPaths { root: root.into() });
        layout.ensure().unwrap();
        layout
    }

    #[test]
    fn environments_are_private_and_survive_a_round_trip() {
        let home = tempfile::tempdir().unwrap();
        let layout = layout(home.path());
        let environment = EnvironmentSpec {
            project: "demo".into(),
            environment: "dev".into(),
            egress: EgressPolicy::Deny,
            services: BTreeMap::new(),
            routes: BTreeMap::new(),
            apps: BTreeMap::new(),
            runners: BTreeMap::new(),
            metrics: BTreeMap::new(),
            scales: BTreeMap::new(),
        };
        assert!(layout.environment("demo-dev").unwrap().is_none());
        layout.write_environment("demo-dev", &environment).unwrap();
        let mode = fs::metadata(layout.environment_file("demo-dev"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(layout.environments().unwrap()["demo-dev"] == environment);
        assert!(layout.remove_environment("demo-dev").unwrap());
        assert!(!layout.remove_environment("demo-dev").unwrap());
    }

    #[test]
    fn hosts_keep_the_file_machines_have_mounted() {
        let home = tempfile::tempdir().unwrap();
        let layout = layout(home.path());
        layout.write_hosts("demo-dev", "a\n").unwrap();
        let path = layout.network("demo-dev").join("hosts");
        let inode = fs::metadata(&path).unwrap().ino();
        layout.write_hosts("demo-dev", "b\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "b\n");
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    }

    #[test]
    fn a_missing_supervisor_is_not_an_error() {
        let home = tempfile::tempdir().unwrap();
        assert!(layout(home.path()).status().unwrap().is_none());
    }
}
