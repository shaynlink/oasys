//! A shared service that runs as a process of the Mac instead of a machine.
//!
//! It listens on the loopback only. The supervisor opens its port on the machines' network, and lets
//! in the machines allowed to use it: what the firewall of its own machine would do. A sandbox keeps
//! it to its program and its files.

use super::exec::BUFFER;
use super::machine::{MAX_LOG_BYTES, RETRY, STOP_GRACE};
use super::spec::AppSpec;
use super::store::{Layout, create_dir, remove};
use super::{metrics, perses, pocket_id, postgres, valkey};
use crate::platform_shared::{POSTGRES_PORT, VALKEY_PORT};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

const PROFILE: &str = include_str!("sandbox.sb");
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for a server whose data was just created or copied to answer.
const START_LIMIT: Duration = Duration::from_secs(60);
const PROBE_POLL: Duration = Duration::from_millis(200);
const STOP_POLL: Duration = Duration::from_millis(50);
/// A longer line is cut in several entries.
const MAX_LINE: u64 = 16 * 1024;
/// Seconds before a silent connection is checked, then between checks, then how many may fail: a
/// machine that is stopped does not say goodbye.
const KEEPALIVE: [(libc::c_int, libc::c_int); 3] = [
    (libc::TCP_KEEPALIVE, 30),
    (libc::TCP_KEEPINTVL, 10),
    (libc::TCP_KEEPCNT, 3),
];

/// Services this engine knows how to run on the Mac.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Service {
    Perses,
    PocketId,
    Postgres,
    Prometheus,
    Valkey,
}

/// How to run a service once its files are ready.
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Never a secret: other programs can read it.
    pub env: Vec<(&'static str, OsString)>,
}

impl Service {
    /// Those that use another one first: they stop in this order.
    pub const ALL: [Self; 5] = [
        Self::Perses,
        Self::PocketId,
        Self::Postgres,
        Self::Prometheus,
        Self::Valkey,
    ];

    /// Name of its application in the platform environment.
    pub fn app(self) -> &'static str {
        match self {
            Self::Perses => perses::APP,
            Self::PocketId => pocket_id::APP,
            Self::Postgres => postgres::APP,
            Self::Prometheus => metrics::APP,
            Self::Valkey => valkey::APP,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Perses => "perses",
            Self::PocketId => "pocket-id",
            Self::Postgres => "postgres",
            Self::Prometheus => "prometheus",
            Self::Valkey => "valkey",
        }
    }

    /// Port on the machines' network, for those the machines use.
    pub fn port(self) -> Option<u16> {
        match self {
            Self::Perses | Self::PocketId | Self::Prometheus => None,
            Self::Postgres => Some(POSTGRES_PORT),
            Self::Valkey => Some(VALKEY_PORT),
        }
    }

    /// The service this one gets its data from.
    fn upstream(self) -> Option<Self> {
        match self {
            Self::Perses => Some(Self::Prometheus),
            Self::PocketId => Some(Self::Postgres),
            Self::Postgres | Self::Prometheus | Self::Valkey => None,
        }
    }

    /// Writes what the service needs, its first data included.
    fn prepare(self, place: &Place, spec: &AppSpec, port: u16) -> Result<Launch> {
        match self {
            Self::Perses => perses::prepare(place, port),
            Self::PocketId => pocket_id::prepare(place, spec, port),
            Self::Postgres => postgres::prepare(place, spec, port),
            Self::Prometheus => metrics::prepare(place, port),
            Self::Valkey => valkey::prepare(place, spec, port),
        }
    }

    /// A command that succeeds once the service can be used.
    fn probe(self) -> &'static [&'static str] {
        match self {
            Self::Perses => perses::PROBE,
            Self::PocketId => pocket_id::PROBE,
            Self::Postgres => postgres::PROBE,
            Self::Prometheus => metrics::PROBE,
            Self::Valkey => valkey::PROBE,
        }
    }

    /// What its clients find in their environment.
    fn client_environment(self, place: &Place, port: u16) -> Vec<(&'static str, OsString)> {
        match self {
            Self::Perses | Self::Prometheus => vec![
                ("PATH", "/usr/bin:/bin".into()),
                ("OASYS_PORT", port.to_string().into()),
            ],
            Self::PocketId => pocket_id::client_environment(place, port),
            Self::Postgres => postgres::client_environment(place, port),
            Self::Valkey => valkey::client_environment(place, port),
        }
    }

    fn stop_signal(self) -> libc::c_int {
        match self {
            Self::Postgres => libc::SIGINT,
            Self::Perses | Self::PocketId | Self::Prometheus | Self::Valkey => libc::SIGTERM,
        }
    }
}

/// Directories of a service.
#[derive(Clone)]
pub struct Place {
    pub service: Service,
    /// Installed by `oasys upgrade`.
    pub program: PathBuf,
    /// Nothing in Oasys deletes it.
    pub data: PathBuf,
    /// Its sockets and configuration, written again at every start.
    pub run: PathBuf,
}

/// Replaces a file that only its owner reads.
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    remove(fs::remove_file(path))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("écriture de {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

fn read_port(path: &Path) -> Result<u16> {
    fs::read_to_string(path)
        .with_context(|| format!("lecture de {}", path.display()))?
        .trim()
        .parse()
        .with_context(|| format!("port illisible dans {}", path.display()))
}

impl Place {
    pub fn new(layout: &Layout, service: Service) -> Self {
        Self::named(layout, service, service.name())
    }

    /// Where to prepare the data of a service before it takes its place.
    pub fn draft(layout: &Layout, service: Service) -> Self {
        Self::named(layout, service, &format!("{}.next", service.name()))
    }

    fn named(layout: &Layout, service: Service, name: &str) -> Self {
        Self {
            service,
            program: layout.services.join(service.name()),
            data: layout.daemons.dir("data").join(name),
            run: layout.daemons.dir("run").join(name),
        }
    }

    pub fn ensure_installed(&self) -> Result<()> {
        if !self.program.is_dir() {
            bail!(
                "{} est absent : `oasys upgrade` construit les services",
                self.program.display()
            );
        }
        Ok(())
    }

    fn port_file(&self) -> PathBuf {
        self.run.join("port")
    }

    /// Port where the supervisor hands the metrics of the applications to Prometheus.
    pub fn sources_file(&self) -> PathBuf {
        self.run.join("sources-port")
    }

    /// Port on the loopback, the same as long as nothing else takes it.
    pub fn port(&self) -> Result<u16> {
        read_port(&self.port_file())
    }

    fn beside(&self, service: Service) -> Self {
        let name = service.name();
        Self {
            service,
            program: self.program.with_file_name(name),
            data: self.data.with_file_name(name),
            run: self.run.with_file_name(name),
        }
    }

    /// The port this one may connect to, if any.
    pub fn upstream_port(&self) -> Result<Option<u16>> {
        if self.service == Service::Prometheus {
            return read_port(&self.sources_file()).map(Some);
        }
        self.service
            .upstream()
            .map(|service| self.beside(service).port())
            .transpose()
    }

    fn choose_port(&self) -> Result<u16> {
        if let Ok(port) = self.port()
            && TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        {
            return Ok(port);
        }
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        fs::write(self.port_file(), port.to_string())?;
        Ok(port)
    }

    fn process(&self) -> Recorded {
        Recorded::new(self.run.join("pid"))
    }

    /// The process of this service, if it runs.
    pub fn running(&self) -> Option<libc::pid_t> {
        self.process().running()
    }

    fn client(&self, args: &[String]) -> Result<Command> {
        let (program, args) = args.split_first().context("commande vide")?;
        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .envs(self.service.client_environment(self, self.port()?))
            .kill_on_drop(true);
        Ok(command)
    }

    /// Runs a client of the service until it ends, and returns its exit code and standard error.
    pub async fn exec(
        &self,
        args: &[String],
        mut stdin: impl AsyncRead + Unpin,
        stdout: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(i32, String)> {
        let mut child = self
            .client(args)?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("lancement de {}", args[0]))?;
        let (Some(mut input), Some(mut output), Some(mut errors)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            bail!("{} : entrées et sorties indisponibles", args[0]);
        };
        let mut stderr = Vec::new();
        let feed = async {
            let mut buffer = vec![0; BUFFER];
            loop {
                let read = stdin.read(&mut buffer).await?;
                // A command that ended without reading everything is not an error.
                if read == 0 || input.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
            drop(input);
            anyhow::Ok(())
        };
        let collect = async {
            tokio::io::copy(&mut output, stdout).await?;
            stdout.flush().await?;
            anyhow::Ok(())
        };
        let (_, _, _) = tokio::try_join!(feed, collect, async {
            Ok(errors.read_to_end(&mut stderr).await?)
        })?;
        let status = child.wait().await?;
        Ok((
            exit_code(status),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    }

    /// Checks that the service can be used.
    pub async fn probe(&self) -> Result<()> {
        let args = self.service.probe().iter().map(|arg| (*arg).to_string());
        let args = args.collect::<Vec<_>>();
        let mut output = tokio::io::sink();
        let run = self.exec(&args, tokio::io::empty(), &mut output);
        let (code, stderr) = tokio::time::timeout(PROBE_TIMEOUT, run)
            .await
            .with_context(|| format!("pas de réponse en {} s", PROBE_TIMEOUT.as_secs()))??;
        if code != 0 {
            bail!("pas encore prête (code {code}) {}", stderr.trim());
        }
        Ok(())
    }

    /// Waits until a service that was just started can be used.
    pub async fn wait_until_ready(&self) -> Result<()> {
        let started = Instant::now();
        while let Err(error) = self.probe().await {
            if self.running().is_none() {
                bail!("le nouveau serveur s'est arrêté, voir `oasys native logs oasys-platform`");
            }
            if started.elapsed() > START_LIMIT {
                return Err(error.context("le nouveau serveur ne répond pas"));
            }
            tokio::time::sleep(PROBE_POLL).await;
        }
        Ok(())
    }

    /// Starts the service, after the one a previous supervisor may have left.
    pub async fn start(&self, spec: &AppSpec, log: &Path) -> Result<Process> {
        self.ensure_installed()?;
        if self.running().is_some() {
            // Those that use this one want to tell it goodbye.
            for service in Service::ALL {
                if service.upstream() == Some(self.service) {
                    self.beside(service).stop().await?;
                }
            }
        }
        self.stop().await?;
        let upstream = self.upstream_port()?;
        let (place, spec) = (self.clone(), spec.clone());
        let launch = tokio::task::spawn_blocking(move || {
            for directory in [&place.data, &place.run] {
                if let Some(parent) = directory.parent() {
                    create_dir(parent)?;
                }
            }
            create_dir(&place.run)?;
            fs::set_permissions(&place.run, fs::Permissions::from_mode(0o700))?;
            let port = place.choose_port()?;
            place.service.prepare(&place, &spec, port)
        })
        .await??;
        let mut child = self
            .sandboxed(&launch, upstream)?
            .spawn()
            .context("lancement")?;
        self.process().record(&child)?;
        capture(&mut child, log)?;
        Ok(Process { child, upstream })
    }

    /// Left alone when the supervisor goes away, like the machines.
    fn sandboxed(&self, launch: &Launch, upstream: Option<u16>) -> Result<Command> {
        let mut command = Command::new("/usr/bin/sandbox-exec");
        for (name, path) in [
            ("PROGRAM", &self.program),
            ("DATA", &self.data),
            ("RUN", &self.run),
        ] {
            // The sandbox compares real paths.
            let path = path
                .canonicalize()
                .with_context(|| format!("dossier {}", path.display()))?;
            let mut parameter = OsString::from(format!("{name}="));
            parameter.push(path);
            command.arg("-D").arg(parameter);
        }
        let mut profile = PROFILE.to_string();
        if let Some(port) = upstream {
            profile += &format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n");
        }
        command
            .args(["-p", &profile])
            .arg(&launch.program)
            .args(&launch.args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .envs(launch.env.iter().map(|(name, value)| (name, value)))
            .current_dir(&self.data)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }

    /// Asks the service to end, and waits until it has.
    pub async fn stop(&self) -> Result<()> {
        self.process().stop(self.service.stop_signal()).await
    }

    /// Accepts connections for the service, from the addresses `allowed` says.
    pub async fn relay(
        &self,
        listener: tokio::net::TcpListener,
        allowed: impl Fn(Ipv4Addr) -> bool,
    ) -> std::convert::Infallible {
        relay(self.service.name(), listener, || self.port(), allowed).await
    }

    /// `relay` on the machines' network. That address only exists while a machine runs.
    pub async fn serve(
        &self,
        gateway: Ipv4Addr,
        allowed: impl Fn(Ipv4Addr) -> bool,
    ) -> std::convert::Infallible {
        let port = match self.service.port() {
            Some(port) => port,
            None => std::future::pending().await,
        };
        let address = SocketAddrV4::new(gateway, port);
        self.relay(listen(self.service.name(), address).await, allowed)
            .await
    }
}

/// Listens on the machines' network, once a machine runs.
pub async fn listen(name: &str, address: SocketAddrV4) -> tokio::net::TcpListener {
    let mut reported = None;
    loop {
        match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => return listener,
            Err(error) if error.kind() == ErrorKind::AddrNotAvailable => {}
            Err(error) => {
                let kind = Some(error.kind());
                if reported != kind {
                    eprintln!("{name} : ouverture de {address} : {error}");
                    reported = kind;
                }
            }
        }
        tokio::time::sleep(RETRY / 4).await;
    }
}

/// Accepts connections for a program of the Mac, from the addresses `allowed` says, and leads them
/// to the port of the loopback `port` gives.
pub async fn relay(
    name: &str,
    listener: tokio::net::TcpListener,
    port: impl Fn() -> Result<u16>,
    allowed: impl Fn(Ipv4Addr) -> bool,
) -> std::convert::Infallible {
    loop {
        let (stream, client) = match listener.accept().await {
            Ok((stream, SocketAddr::V4(client))) => (stream, *client.ip()),
            Ok(_) => continue,
            Err(error) => {
                eprintln!("{name} : connexion refusée : {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !allowed(client) {
            eprintln!("{name} : {client} n'y a pas accès");
            continue;
        }
        let (name, port) = (name.to_string(), port());
        tokio::spawn(async move {
            let connected = async { splice(stream, port?).await };
            if let Err(error) = connected.await {
                eprintln!("{name} : connexion de {client} : {error:#}");
            }
        });
    }
}

/// Copies both ways between a client and a port of the loopback.
pub async fn splice(mut client: TcpStream, port: u16) -> Result<()> {
    keep_alive(client.as_raw_fd())?;
    client.set_nodelay(true)?;
    let mut server = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    server.set_nodelay(true)?;
    match tokio::io::copy_bidirectional(&mut client, &mut server).await {
        Err(error) if !is_hang_up(&error) => Err(error.into()),
        _ => Ok(()),
    }
}

/// Leader of a group or of a session of processes, recorded in a file for the next supervisor to find it.
pub struct Recorded {
    file: PathBuf,
}

impl Recorded {
    pub fn new(file: PathBuf) -> Self {
        Self { file }
    }

    pub fn record(&self, child: &Child) -> Result<()> {
        let pid = child.id().context("processus déjà terminé")? as libc::pid_t;
        let started = start_time(pid).context("processus déjà terminé")?;
        Ok(fs::write(&self.file, format!("{pid} {started}"))?)
    }

    fn read(&self) -> Option<(libc::pid_t, String)> {
        let recorded = fs::read_to_string(&self.file).ok()?;
        let (pid, started) = recorded.trim().split_once(' ')?;
        Some((pid.parse().ok()?, started.to_string()))
    }

    pub fn running(&self) -> Option<libc::pid_t> {
        let (pid, started) = self.read()?;
        (start_time(pid)?.to_string() == started).then_some(pid)
    }

    /// What is left of its session, whether the leader is still there or not. macOS never gives the
    /// identifier of a session again before the last of its processes ended.
    fn session(&self) -> Vec<libc::pid_t> {
        self.read()
            .filter(|(pid, started)| {
                start_time(*pid).is_none_or(|time| time.to_string() == *started)
            })
            .map(|(pid, _)| session_of(pid))
            .unwrap_or_default()
    }

    /// Asks the process to end, and waits until it has.
    async fn stop(&self, signal: libc::c_int) -> Result<()> {
        self.end(signal, |recorded| recorded.running().into_iter().collect())
            .await
    }

    /// Same for its whole session.
    pub async fn stop_session(&self, signal: libc::c_int) -> Result<()> {
        self.end(signal, Self::session).await
    }

    /// `targets` are the processes to signal, until none is left.
    async fn end(
        &self,
        signal: libc::c_int,
        targets: impl Fn(&Self) -> Vec<libc::pid_t>,
    ) -> Result<()> {
        for signal in [signal, libc::SIGKILL] {
            let asked = Instant::now();
            let mut signalled = false;
            while asked.elapsed() < STOP_GRACE {
                let targets = targets(self);
                if targets.is_empty() {
                    remove(fs::remove_file(&self.file))?;
                    return Ok(());
                }
                // Asked once, but one may start another while it is being killed.
                if !signalled || signal == libc::SIGKILL {
                    for pid in targets {
                        // SAFETY: it was just checked to be one of those that were recorded.
                        unsafe { libc::kill(pid, signal) };
                    }
                    signalled = true;
                }
                tokio::time::sleep(STOP_POLL).await;
            }
        }
        bail!("le processus de {} ne s'arrête pas", self.file.display());
    }
}

/// Writes what a program prints to its log.
pub fn capture(child: &mut Child, log: &Path) -> Result<()> {
    let log = Arc::new(Log::open(log)?);
    if let Some(stdout) = child.stdout.take() {
        let stdout = tokio::io::BufReader::new(stdout);
        tokio::spawn(log.clone().follow("stdout", stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(log.follow("stderr", tokio::io::BufReader::new(stderr)));
    }
    Ok(())
}

fn is_hang_up(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::TimedOut
    )
}

fn keep_alive(socket: RawFd) -> Result<()> {
    let set = |level, name, value: libc::c_int| {
        // SAFETY: the socket is open, and the option is a `c_int` that outlives the call.
        let result = unsafe {
            libc::setsockopt(
                socket,
                level,
                name,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    for (name, value) in KEEPALIVE {
        set(libc::IPPROTO_TCP, name, value)?;
    }
    Ok(())
}

/// When a process started, in microseconds: a process identifier alone may have been given again.
fn start_time(pid: libc::pid_t) -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer has the size given, and is only read once the kernel says it filled it.
    let info = unsafe {
        let written = libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        );
        if written != size {
            return None;
        }
        info.assume_init()
    };
    Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

/// What a program has used so far, all its processes together.
pub struct Usage {
    pub cpu_ns: u64,
    pub footprint_bytes: u64,
}

unsafe extern "C" {
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

/// Ratio from the ticks of the processor to nanoseconds.
#[repr(C)]
#[derive(Default)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

fn resources(pid: libc::pid_t) -> Option<libc::rusage_info_v4> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: the buffer is of the type this flavor writes, for which any value is valid.
    unsafe {
        let result = libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, info.as_mut_ptr().cast());
        (result == 0).then(|| info.assume_init())
    }
}

/// `list` fills a buffer of the size given in bytes, and returns how many it wrote.
fn pids(list: impl Fn(*mut libc::c_void, libc::c_int) -> libc::c_int) -> Vec<libc::pid_t> {
    let mut pids = vec![0; 1024];
    loop {
        let size = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;
        let count = list(pids.as_mut_ptr().cast(), size).max(0) as usize;
        if count < pids.len() {
            pids.truncate(count);
            return pids;
        }
        // Some may be missing.
        pids.resize(pids.len() * 2, 0);
    }
}

fn children_of(parent: libc::pid_t) -> Vec<libc::pid_t> {
    // SAFETY: the buffer has the size given.
    pids(|buffer, size| unsafe { libc::proc_listchildpids(parent, buffer, size) })
}

fn group_of(leader: libc::pid_t) -> Vec<libc::pid_t> {
    // SAFETY: the buffer has the size given.
    pids(|buffer, size| unsafe { libc::proc_listpgrppids(leader, buffer, size) })
}

/// Unlike a group, a child only leaves a session on purpose: pnpm gives a group to what it runs.
fn session_of(leader: libc::pid_t) -> Vec<libc::pid_t> {
    // SAFETY: the buffer has the size given.
    let mut pids = pids(|buffer, size| unsafe { libc::proc_listallpids(buffer, size) });
    // SAFETY: takes no pointer, and fails for a process that is gone.
    pids.retain(|pid| unsafe { libc::getsid(*pid) } == leader);
    pids
}

/// `None` when the process is gone.
pub fn usage(pid: libc::pid_t) -> Option<Usage> {
    let mut timebase = MachTimebase::default();
    // SAFETY: the structure is the one the function fills.
    if unsafe { mach_timebase_info(&raw mut timebase) } != 0 {
        return None;
    }
    resources(pid)?;
    // PostgreSQL puts each of its processes in a group of its own.
    let mut processes = children_of(pid);
    processes.extend(group_of(pid));
    processes.extend(session_of(pid));
    processes.push(pid);
    processes.sort_unstable();
    processes.dedup();
    let mut ticks = 0;
    let mut footprint_bytes = 0;
    for process in processes.into_iter().filter_map(resources) {
        ticks += process.ri_user_time + process.ri_system_time;
        // Those of the children that ended, for the total never to go down.
        ticks += process.ri_child_user_time + process.ri_child_system_time;
        footprint_bytes += process.ri_phys_footprint;
    }
    let cpu_ns = u128::from(ticks) * u128::from(timebase.numer) / u128::from(timebase.denom);
    Some(Usage {
        cpu_ns: cpu_ns as u64,
        footprint_bytes,
    })
}

/// Like a shell: 128 and the signal, for a process that one ended.
pub fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default())
}

/// A service that was started. It goes on when this is dropped.
pub struct Process {
    child: Child,
    /// The port it may connect to, given once at the start.
    pub upstream: Option<u16>,
}

impl Process {
    pub async fn wait(&mut self) -> Result<i32> {
        Ok(exit_code(self.child.wait().await?))
    }
}

/// Log of a program, in the format of those of the machines.
struct Log {
    path: PathBuf,
    file: Mutex<fs::File>,
}

impl Log {
    fn open(path: &Path) -> Result<Self> {
        if let Some(directory) = path.parent() {
            create_dir(directory)?;
        }
        let file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?;
        Ok(Self {
            path: path.into(),
            file: Mutex::new(file),
        })
    }

    async fn follow(self: Arc<Self>, stream: &'static str, mut output: impl AsyncBufRead + Unpin) {
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = (&mut output)
                .take(MAX_LINE)
                .read_until(b'\n', &mut line)
                .await;
            if !matches!(read, Ok(read) if read > 0) {
                return;
            }
            let whole = line.pop_if(|last| *last == b'\n').is_some();
            // What a program writes last may have no end of line.
            let state = if !whole && matches!(read, Ok(read) if read as u64 == MAX_LINE) {
                "P"
            } else {
                "F"
            };
            let mut entry = format!("{} {stream} {state} ", timestamp()).into_bytes();
            entry.append(&mut line);
            entry.push(b'\n');
            if let Err(error) = self.write(&entry) {
                eprintln!("{} : {error}", self.path.display());
            }
        }
    }

    fn write(&self, entry: &[u8]) -> std::io::Result<()> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if file.metadata()?.len() > MAX_LOG_BYTES {
            fs::rename(&self.path, self.path.with_extension("log.previous"))?;
            *file = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.path)?;
        }
        file.write_all(entry)
    }
}

/// Always as long, to sort like the dates it stands for.
fn timestamp() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.nanosecond()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(root: &Path) -> Place {
        let layout = Layout::new(&crate::state::OasysPaths { root: root.into() });
        let place = Place::new(&layout, Service::Postgres);
        create_dir(&place.run).unwrap();
        place
    }

    #[test]
    fn a_process_identifier_given_again_is_not_the_service() {
        let home = tempfile::tempdir().unwrap();
        let place = place(home.path());
        assert_eq!(place.running(), None);
        let pid = std::process::id() as libc::pid_t;
        let started = start_time(pid).unwrap();
        let file = place.run.join("pid");
        fs::write(&file, format!("{pid} {started}")).unwrap();
        assert_eq!(place.running(), Some(pid));
        fs::write(&file, format!("{pid} {}", started - 1)).unwrap();
        assert_eq!(place.running(), None);
    }

    #[test]
    fn usage_is_measured_in_nanoseconds() {
        let pid = std::process::id() as libc::pid_t;
        let before = usage(pid).unwrap();
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(100) {
            std::hint::spin_loop();
        }
        let after = usage(pid).unwrap();
        assert!(after.footprint_bytes > 0);
        // At least a third of the time even on a busy Mac; ticks taken for nanoseconds would give 2 %.
        assert!(after.cpu_ns - before.cpu_ns > 30_000_000);
    }

    #[test]
    fn a_port_is_kept_until_another_program_takes_it() {
        let home = tempfile::tempdir().unwrap();
        let place = place(home.path());
        let port = place.choose_port().unwrap();
        assert_eq!(place.choose_port().unwrap(), port);
        let _taken = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        assert_ne!(place.choose_port().unwrap(), port);
    }

    #[tokio::test]
    async fn only_allowed_addresses_get_an_answer() {
        let home = tempfile::tempdir().unwrap();
        let place = place(home.path());
        let server = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = server.local_addr().unwrap().port();
        fs::write(place.port_file(), port.to_string()).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                stream.write_all(b"hello").await.unwrap();
            }
        });
        for allowed in [true, false] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let place = place.clone();
            let relay = tokio::spawn(async move { place.relay(listener, |_| allowed).await });
            let mut answer = Vec::new();
            let mut client = TcpStream::connect(address).await.unwrap();
            // Whether a refused connection ends or is reset does not matter.
            let _ = client.read_to_end(&mut answer).await;
            assert_eq!(answer, if allowed { &b"hello"[..] } else { b"" });
            relay.abort();
        }
    }

    #[tokio::test]
    async fn the_log_has_the_format_of_the_machines() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("app/0.log");
        let log = Arc::new(Log::open(&path).unwrap());
        log.follow("stderr", &b"one\ntwo"[..]).await;
        let written = fs::read_to_string(&path).unwrap();
        let lines = written
            .lines()
            .map(|line| crate::watch_logs::split_cri(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines, [("one", false), ("two", false)]);
    }
}
