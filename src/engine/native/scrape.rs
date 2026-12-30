//! What Prometheus scrapes. It runs in a sandbox, and only oasys-vmd may reach the machines: the
//! supervisor stands between them, and lets it read the declared metrics and nothing else.

use super::metrics::Target;
use super::ports::{self, Destination};
use super::process::{Place, Service};
use super::store::{Layout, app_key, create_dir};
use anyhow::{Context, Result, anyhow, bail};
use oasys_vmd_client::proto::{PortForwardChunk, port_forward_chunk::Kind};
use oasys_vmd_client::{PortForwardStream, VmdClient};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEAD: usize = 16 * 1024;
/// Longer than Prometheus waits.
const LIMIT: Duration = Duration::from_secs(30);

/// Where the metrics of a machine are.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Source {
    machine: String,
    port: u16,
    path: String,
}

/// The declared metrics, by path asked for.
#[derive(Clone)]
pub struct Sources {
    pub port: u16,
    known: Arc<Mutex<BTreeMap<String, Source>>>,
}

impl Sources {
    /// Starts to answer Prometheus. Must be called from within a Tokio runtime.
    pub async fn serve(layout: &Layout) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let sources = Self {
            port: listener.local_addr()?.port(),
            known: Arc::default(),
        };
        let place = Place::new(layout, Service::Prometheus);
        create_dir(&place.run)?;
        std::fs::write(place.sources_file(), sources.port.to_string())?;
        tokio::spawn(accept(listener, sources.clone(), layout.clone()));
        Ok(sources)
    }

    pub fn follow(&self, targets: &[Target]) {
        let known = targets.iter().map(|target| {
            let source = Source {
                machine: app_key(target.namespace, &target.machine),
                port: target.port,
                path: target.path.to_string(),
            };
            (target.source(), source)
        });
        *self.known.lock().unwrap_or_else(PoisonError::into_inner) = known.collect();
    }

    /// The source a request is about, and the request to send to its machine.
    fn translate(&self, head: &str) -> Result<(Source, String)> {
        let mut lines = head.split("\r\n");
        let mut request = lines.next().unwrap_or_default().split(' ');
        let (Some("GET"), Some(path)) = (request.next(), request.next()) else {
            bail!("seulement GET");
        };
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let source = known.get(path).context("source inconnue")?.clone();
        let mut translated = format!(
            "GET {} HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n",
            source.path, source.port
        );
        let own = format!("127.0.0.1:{}", self.port);
        let mut asked_here = false;
        for line in lines.take_while(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').context("en-tête illisible")?;
            match name.to_ascii_lowercase().as_str() {
                "host" => asked_here = value.trim() == own,
                "connection" => {}
                _ => translated.extend([line, "\r\n"]),
            }
        }
        // A web page could give any name to this address.
        if !asked_here {
            bail!("adresse inattendue");
        }
        translated.push_str("\r\n");
        Ok((source, translated))
    }
}

async fn accept(listener: TcpListener, sources: Sources, layout: Layout) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (sources, layout) = (sources.clone(), layout.clone());
        tokio::spawn(async move {
            let answered = tokio::time::timeout(LIMIT, answer(&mut stream, &sources, &layout));
            if let Ok(Err(error)) = answered.await {
                // Prometheus shows this reason, and `oasys native metrics` too.
                let reason = format!("{error:#}").replace(['\r', '\n'], " ");
                let refusal = format!(
                    "HTTP/1.1 502 {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(refusal.as_bytes()).await;
            }
        });
    }
}

/// Fails only while nothing has been answered.
async fn answer(stream: &mut TcpStream, sources: &Sources, layout: &Layout) -> Result<()> {
    let (source, request) = sources.translate(&head(stream).await?)?;
    let machine = match Destination::new(layout, &source.machine, source.port)
        .next()
        .await
    {
        ports::Target::Machine(machine) => machine,
        ports::Target::Mac(port) => {
            let mut server = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
            server.write_all(request.as_bytes()).await?;
            // Too late for a refusal: Prometheus sees that the answer is cut.
            let _ = tokio::io::copy(&mut server, stream).await;
            return Ok(());
        }
    };
    let vmd = VmdClient::connect(layout.vmd_socket()).await?;
    let forward = vmd.port_forward(&machine, source.port.into());
    let PortForwardStream { input, mut output } = forward.await?;
    let kind = Some(Kind::Data(request.into_bytes()));
    input.send(PortForwardChunk { kind }).await?;
    let mut answered = false;
    loop {
        match output.message().await {
            Ok(Some(chunk)) => {
                if let Some(Kind::Data(data)) = chunk.kind {
                    answered = true;
                    if stream.write_all(&data).await.is_err() {
                        return Ok(());
                    }
                }
            }
            _ if answered => return Ok(()),
            Ok(None) => bail!("aucune réponse sur le port {}", source.port),
            Err(status) => return Err(anyhow!("{}", status.message())),
        }
    }
}

async fn head(stream: &mut TcpStream) -> Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > MAX_HEAD || stream.read_buf(&mut head).await? == 0 {
            bail!("requête illisible");
        }
    }
    String::from_utf8(head).context("requête illisible")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_declared_metrics_are_read() {
        let sources = Sources {
            port: 4000,
            known: Arc::default(),
        };
        sources.follow(&[Target {
            namespace: "demo-dev",
            machine: "api.2".into(),
            port: 9100,
            path: "/stats",
        }]);
        let ask = |line: &str, host: &str| {
            sources.translate(&format!("{line}\r\nHost: {host}\r\nAccept: a\r\n\r\n"))
        };
        let (source, request) = ask("GET /demo-dev/api.2 HTTP/1.1", "127.0.0.1:4000").unwrap();
        assert_eq!(
            (source.machine.as_str(), source.port),
            ("demo-dev.api.2", 9100)
        );
        assert_eq!(
            request,
            "GET /stats HTTP/1.1\r\nHost: localhost:9100\r\nConnection: close\r\nAccept: a\r\n\r\n"
        );
        for (line, host) in [
            ("GET /demo-dev/api HTTP/1.1", "127.0.0.1:4000"),
            ("POST /demo-dev/api.2 HTTP/1.1", "127.0.0.1:4000"),
            ("GET /demo-dev/api.2 HTTP/1.1", "evil.test:4000"),
        ] {
            assert!(ask(line, host).is_err(), "{line} {host}");
        }
    }
}
