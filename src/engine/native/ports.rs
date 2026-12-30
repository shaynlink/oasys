//! Connections from the Mac to an application. Those to a machine are relayed by oasys-vmd: it alone
//! needs the macOS permission to reach their network.

use super::exec::exec;
use super::process::splice;
use super::spec::Readiness;
use super::store::{AppStatus, Layout, Phase, Status, app_key};
use crate::config::{Manifest, WorkloadReadinessConfig};
use crate::engine::PortForwards;
use anyhow::{Context, Result, anyhow, bail};
use oasys_vmd_client::proto::{PortForwardChunk, port_forward_chunk::Kind};
use oasys_vmd_client::{PortForwardStream, VmdClient};
use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const BUFFER: usize = 64 * 1024;
/// Enough for the status line of an HTTP response.
const MAX_STATUS_LINE: usize = 1024;

/// Opens the ports of `network.local` on the loopback interface.
pub fn forward(layout: &Layout, manifest: &Manifest) -> Result<PortForwards> {
    let ports = manifest
        .network
        .local
        .iter()
        .filter(|local| local.enabled)
        .flat_map(|local| &local.expose_ports);
    let mut listeners = Vec::new();
    for port in ports {
        let listener = listen(port.host_port)?;
        println!(
            "[dev] local uniquement: http://127.0.0.1:{} -> {}/{}",
            port.host_port, port.service, port.target_port
        );
        let machine = app_key(&manifest.namespace(), &port.service);
        listeners.push((listener, machine, port.target_port));
    }
    relay_all(layout, listeners)
}

pub fn listen(port: u16) -> Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .with_context(|| format!("port local 127.0.0.1:{port}"))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Relays what each listener accepts to the port of an application, given by its `app_key`.
pub fn relay_all(
    layout: &Layout,
    listeners: Vec<(TcpListener, String, u16)>,
) -> Result<PortForwards> {
    if listeners.is_empty() {
        return Ok(PortForwards::default());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("runtime Tokio")?;
    for (listener, app, port) in listeners {
        let _context = runtime.enter();
        let listener = tokio::net::TcpListener::from_std(listener)?;
        runtime.spawn(accept(listener, Destination::new(layout, &app, port)));
    }
    Ok(PortForwards {
        processes: Vec::new(),
        relay: Some(runtime),
    })
}

/// What answers for an application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Key of a machine.
    Machine(String),
    /// Port of the loopback where a process of the Mac listens.
    Mac(u16),
}

/// A port of an application, wherever it runs.
pub struct Destination {
    layout: Layout,
    /// `app_key` of the application.
    app: String,
    port: u16,
    /// Those found last, for the moments when no supervisor answers.
    targets: Vec<Target>,
    turn: usize,
}

impl Destination {
    pub fn new(layout: &Layout, app: &str, port: u16) -> Self {
        Self {
            layout: layout.clone(),
            app: app.into(),
            port,
            targets: vec![Target::Machine(app.into())],
            turn: 0,
        }
    }

    /// Target of the next connection: each one in turn.
    pub async fn next(&mut self) -> Target {
        let layout = self.layout.clone();
        if let Ok(Ok(Some(status))) = tokio::task::spawn_blocking(move || layout.status()).await {
            let targets = serving(&status, &self.app, self.port);
            if !targets.is_empty() {
                self.targets = targets;
            }
        }
        self.turn = self.turn.wrapping_add(1);
        self.targets[self.turn % self.targets.len()].clone()
    }
}

/// What answers for an application among what is ready or, failing that, all of it.
fn serving(status: &Status, app: &str, port: u16) -> Vec<Target> {
    let all = || {
        status.apps.iter().filter(|(key, _)| {
            key.strip_prefix(app)
                .is_some_and(|slot| slot.is_empty() || slot.starts_with('.'))
        })
    };
    let target = |(key, status): (&String, &AppStatus)| {
        if status.ports.is_empty() {
            return Some(Target::Machine(key.clone()));
        }
        status.ports.get(&port).copied().map(Target::Mac)
    };
    let ready = all()
        .filter(|(_, status)| status.phase == Phase::Ready)
        .filter_map(target)
        .collect::<Vec<_>>();
    if ready.is_empty() {
        all().filter_map(target).collect()
    } else {
        ready
    }
}

pub async fn accept(listener: tokio::net::TcpListener, mut destination: Destination) {
    let port = destination.port;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("connexion locale refusée : {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let target = destination.next().await;
        let vmd = destination.layout.vmd_socket();
        let app = destination.app.clone();
        tokio::spawn(async move {
            let relayed = async {
                match target {
                    Target::Machine(machine) => {
                        let vmd = VmdClient::connect(vmd).await?;
                        relay(vmd.port_forward(&machine, port.into()).await?, stream).await
                    }
                    Target::Mac(local) => splice(stream, local).await,
                }
            };
            if let Err(error) = relayed.await {
                eprintln!("{app}:{port} : {error:#}");
            }
        });
    }
}

/// Copies both ways until the application closes the connection.
async fn relay(forward: PortForwardStream, stream: TcpStream) -> Result<()> {
    let PortForwardStream { input, mut output } = forward;
    let (mut reader, mut writer) = stream.into_split();
    let upload = async move {
        let mut buffer = vec![0; BUFFER];
        while let Ok(read) = reader.read(&mut buffer).await
            && read > 0
        {
            let chunk = PortForwardChunk {
                kind: Some(Kind::Data(buffer[..read].to_vec())),
            };
            if input.send(chunk).await.is_err() {
                break;
            }
        }
        // The client is done sending, but may still be reading the response.
        drop(input);
        std::future::pending::<()>().await;
    };
    let download = async move {
        while let Some(chunk) = output
            .message()
            .await
            .map_err(|status| anyhow!("{}", status.message()))?
        {
            if let Some(Kind::Data(data)) = chunk.kind {
                writer.write_all(&data).await?;
            }
        }
        writer.shutdown().await?;
        anyhow::Ok(())
    };
    tokio::select! {
        result = download => result,
        () = upload => Ok(()),
    }
}

/// Time a command has to tell whether the application is ready.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks that the application can be used.
pub async fn probe(vmd: &VmdClient, machine: &str, readiness: &Readiness) -> Result<()> {
    match readiness {
        Readiness::Http(request) => {
            probe_http(request, |port, request| {
                http_status_of(vmd, machine, port, request)
            })
            .await
        }
        Readiness::Command { args, env } => {
            let mut output = tokio::io::sink();
            let run = exec(vmd, machine, args, env, tokio::io::empty(), &mut output);
            let (code, stderr) = tokio::time::timeout(COMMAND_TIMEOUT, run)
                .await
                .with_context(|| format!("pas de réponse en {} s", COMMAND_TIMEOUT.as_secs()))??;
            if code != 0 {
                bail!("pas encore prête (code {code}) {}", stderr.trim());
            }
            Ok(())
        }
    }
}

/// The answer must be a success or a redirection. `send` gives the status that a port answers to a
/// request.
pub async fn probe_http<S: Future<Output = Result<u16>>>(
    readiness: &WorkloadReadinessConfig,
    send: impl FnOnce(u16, String) -> S,
) -> Result<()> {
    let port = readiness.port.context("sonde sans port")?;
    let check = async {
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: oasys\r\nConnection: close\r\n\r\n",
            readiness.path
        );
        match send(port, request).await? {
            200..=399 => Ok(()),
            status => bail!("{} répond {status}", readiness.path),
        }
    };
    tokio::time::timeout(Duration::from_secs(readiness.timeout_seconds.into()), check)
        .await
        .with_context(|| format!("pas de réponse en {} s", readiness.timeout_seconds))?
}

/// Sends a complete HTTP request to an application, and reads no further than the status.
async fn http_status_of(vmd: &VmdClient, machine: &str, port: u16, request: String) -> Result<u16> {
    let PortForwardStream { input, mut output } = vmd.port_forward(machine, port.into()).await?;
    for part in request.as_bytes().chunks(BUFFER) {
        let kind = Some(Kind::Data(part.to_vec()));
        input.send(PortForwardChunk { kind }).await?;
    }
    let mut response = Vec::new();
    while let Some(chunk) = output
        .message()
        .await
        .map_err(|status| anyhow!("{}", status.message()))?
    {
        if let Some(Kind::Data(data)) = chunk.kind {
            response.extend(data);
        }
        if response.contains(&b'\n') || response.len() > MAX_STATUS_LINE {
            break;
        }
    }
    http_status(&response).with_context(|| format!("le port {port} ne répond pas en HTTP"))
}

/// Same for an application that listens on the loopback.
pub async fn http_status_on_mac(port: u16, request: String) -> Result<u16> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    while !response.contains(&b'\n')
        && response.len() <= MAX_STATUS_LINE
        && stream.read_buf(&mut response).await? > 0
    {}
    http_status(&response).with_context(|| format!("le port {port} ne répond pas en HTTP"))
}

fn http_status(response: &[u8]) -> Option<u16> {
    let line = response.split(|byte| *byte == b'\n').next()?;
    let mut words = std::str::from_utf8(line).ok()?.split_whitespace();
    words.next()?.strip_prefix("HTTP/")?;
    words.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn readiness_reads_the_status_line() {
        assert_eq!(http_status(b"HTTP/1.1 204 No Content\r\nA: b"), Some(204));
        assert_eq!(http_status(b"HTTP/1.0 503\r\n"), Some(503));
        assert_eq!(http_status(b"SSH-2.0-OpenSSH\r\n"), None);
        assert_eq!(http_status(b""), None);
    }

    #[test]
    fn connections_go_to_the_machines_that_are_ready() {
        let status = |phases: &[(&str, Phase)]| Status {
            apps: phases
                .iter()
                .map(|(key, phase)| {
                    let (namespace, app) = key.split_once('.').unwrap();
                    let status = AppStatus {
                        namespace: namespace.into(),
                        app: app.into(),
                        fingerprint: String::new(),
                        phase: *phase,
                        detail: String::new(),
                        restarts: 0,
                        address: String::new(),
                        ports: BTreeMap::new(),
                    };
                    (key.to_string(), status)
                })
                .collect(),
            ..Default::default()
        };
        let machine = |key: &str| Target::Machine(key.into());
        let running = status(&[
            ("demo-dev.api", Phase::Stopping),
            ("demo-dev.api.2", Phase::Ready),
            ("demo-dev.api-admin", Phase::Ready),
        ]);
        assert_eq!(
            serving(&running, "demo-dev.api", 80),
            [machine("demo-dev.api.2")]
        );
        let mut starting = status(&[
            ("demo-dev.api", Phase::Running),
            ("demo-dev.api.2", Phase::Starting),
        ]);
        assert_eq!(serving(&starting, "demo-dev.api", 80).len(), 2);
        assert!(serving(&starting, "demo-dev.web", 80).is_empty());

        // On the Mac, each declared port has its own, and the others lead nowhere.
        starting.apps.remove("demo-dev.api.2");
        starting.apps.get_mut("demo-dev.api").unwrap().ports = BTreeMap::from([(80, 50080)]);
        assert_eq!(serving(&starting, "demo-dev.api", 80), [Target::Mac(50080)]);
        assert!(serving(&starting, "demo-dev.api", 81).is_empty());
    }

    #[test]
    fn a_taken_local_port_is_reported() {
        let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let manifest = Manifest::from_hcl(&format!(
            r#"
project "demo" {{
  environment = "dev"
  domain = "demo.test"
}}
network {{
  mode = "local"
  local {{
    enabled = true
    expose_ports = [{{ service = "api", host_port = {port}, target_port = 80 }}]
  }}
}}
app "api" {{
  image = "x"
  port = 80
}}
"#
        ))
        .unwrap();
        let home = tempfile::tempdir().unwrap();
        let layout = Layout::new(&crate::state::OasysPaths {
            root: home.path().into(),
        });
        let Err(error) = forward(&layout, &manifest) else {
            panic!("port déjà pris accepté");
        };
        assert!(error.to_string().contains(&port.to_string()));
    }
}
