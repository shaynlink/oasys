use super::ExecRequest;
use super::spdy::{self, IncomingStream, SpdyWriter};
use crate::runtime::Runtime;
use futures::StreamExt;
use oasys_vmd_client::{ExecStream, PortForwardStream, proto};
use proto::exec_chunk::Kind as ExecKind;
use proto::port_forward_chunk::Kind as ForwardKind;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// Événement venant du client (indépendant du transport).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    Stdin(Vec<u8>),
    Resize { width: u32, height: u32 },
    CloseStdin,
}

/// Événement à transmettre au client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
    Failed(String),
}

/// Statut `metav1.Status` écrit sur le canal d'erreur (protocole v4).
pub fn exit_status(code: i32) -> String {
    if code == 0 {
        return serde_json::json!({"metadata": {}, "status": "Success"}).to_string();
    }
    serde_json::json!({
        "metadata": {},
        "status": "Failure",
        "message": format!("command terminated with non-zero exit code: exit status {code}"),
        "reason": "NonZeroExitCode",
        "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]}
    })
    .to_string()
}

pub fn failure_status(message: &str) -> String {
    serde_json::json!({"metadata": {}, "status": "Failure", "message": message, "reason": "InternalError"}).to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TerminalSize {
    width: u32,
    height: u32,
}

/// Décode une suite d'objets JSON `{"Width":…,"Height":…}` éventuellement découpée.
#[derive(Default)]
pub(crate) struct ResizeDecoder(Vec<u8>);

impl ResizeDecoder {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<ClientEvent> {
        self.0.extend_from_slice(bytes);
        let mut events = Vec::new();
        let mut stream = serde_json::Deserializer::from_slice(&self.0).into_iter::<TerminalSize>();
        let mut consumed = 0;
        while let Some(Ok(size)) = stream.next() {
            consumed = stream.byte_offset();
            events.push(ClientEvent::Resize {
                width: size.width,
                height: size.height,
            });
        }
        self.0.drain(..consumed);
        events
    }
}

/// Relie un exec vmd aux événements client/serveur, jusqu'à la sortie du processus.
pub(crate) async fn run_exec(
    runtime: Arc<Runtime>,
    spec: proto::ProcessSpec,
    stdin: bool,
    mut client: mpsc::UnboundedReceiver<ClientEvent>,
    server: mpsc::UnboundedSender<ServerEvent>,
) {
    let ExecStream { input, mut output } = match runtime.vmd.exec(spec, stdin).await {
        Ok(stream) => stream,
        Err(error) => {
            let _ = server.send(ServerEvent::Failed(error.to_string()));
            return;
        }
    };
    let forward = tokio::spawn(async move {
        while let Some(event) = client.recv().await {
            let kind = match event {
                ClientEvent::Stdin(data) => ExecKind::Stdin(data),
                ClientEvent::Resize { width, height } => {
                    ExecKind::Resize(proto::TerminalSize { width, height })
                }
                ClientEvent::CloseStdin => ExecKind::CloseStdin(true),
            };
            if input
                .send(proto::ExecChunk { kind: Some(kind) })
                .await
                .is_err()
            {
                break;
            }
        }
        // Le client a fermé son côté : garder `input` ouvert jusqu'à la sortie du processus,
        // sinon vmd verrait la fin du flux de requête et couperait l'exec.
        std::future::pending::<()>().await;
    });
    let mut exited = false;
    while let Some(chunk) = output.next().await {
        let event = match chunk {
            Ok(proto::ExecChunk {
                kind: Some(ExecKind::Stdout(data)),
            }) => ServerEvent::Stdout(data),
            Ok(proto::ExecChunk {
                kind: Some(ExecKind::Stderr(data)),
            }) => ServerEvent::Stderr(data),
            Ok(proto::ExecChunk {
                kind: Some(ExecKind::Exit(exit)),
            }) => {
                exited = true;
                ServerEvent::Exit(exit.exit_code)
            }
            Ok(_) => continue,
            Err(status) => {
                exited = true;
                ServerEvent::Failed(status.message().to_string())
            }
        };
        if server.send(event).is_err() || exited {
            break;
        }
    }
    if !exited {
        let _ = server.send(ServerEvent::Failed(
            "flux d'exec interrompu par oasys-vmd".into(),
        ));
    }
    forward.abort();
}

/// Relie une connexion TCP du pod à un canal d'octets client.
pub(crate) async fn run_forward(
    runtime: Arc<Runtime>,
    sandbox_id: String,
    port: u16,
    mut client: mpsc::UnboundedReceiver<Vec<u8>>,
    server: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<(), String> {
    let PortForwardStream { input, mut output } = runtime
        .vmd
        .port_forward(&sandbox_id, u32::from(port))
        .await
        .map_err(|e| e.to_string())?;
    let upstream = tokio::spawn(async move {
        while let Some(data) = client.recv().await {
            let chunk = proto::PortForwardChunk {
                kind: Some(ForwardKind::Data(data)),
            };
            if input.send(chunk).await.is_err() {
                break;
            }
        }
    });
    let mut result = Ok(());
    while let Some(chunk) = output.next().await {
        match chunk {
            Ok(proto::PortForwardChunk {
                kind: Some(ForwardKind::Data(data)),
            }) => {
                if server.send(data).is_err() {
                    break;
                }
            }
            Ok(_) => {}
            Err(status) => {
                result = Err(status.message().to_string());
                break;
            }
        }
    }
    upstream.abort();
    result
}

/// Attend les flux annoncés par le client (`streamType`), au plus 30 s.
async fn collect_streams(
    streams: &mut mpsc::UnboundedReceiver<IncomingStream>,
    expected: &[&str],
) -> Option<HashMap<String, IncomingStream>> {
    let mut found = HashMap::new();
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);
    while !expected.iter().all(|e| found.contains_key(*e)) {
        tokio::select! {
            stream = streams.recv() => {
                let stream = stream?;
                let kind = stream.header("streamtype").unwrap_or_default().to_string();
                found.insert(kind, stream);
            }
            _ = &mut deadline => return None,
        }
    }
    Some(found)
}

pub(crate) async fn spdy_exec<IO>(
    runtime: Arc<Runtime>,
    exec: ExecRequest,
    spec: proto::ProcessSpec,
    io: IO,
    protocol: String,
) where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut streams, writer) = spdy::serve(io);
    let v4 = protocol == "v4.channel.k8s.io";
    let mut expected = vec![];
    if protocol != "channel.k8s.io" {
        expected.push("error");
    }
    if exec.stdin {
        expected.push("stdin");
    }
    if exec.stdout {
        expected.push("stdout");
    }
    if exec.stderr && !exec.tty {
        expected.push("stderr");
    }
    let Some(mut found) = collect_streams(&mut streams, &expected).await else {
        writer.close();
        return;
    };
    let (client_tx, client_rx) = mpsc::unbounded_channel();
    let (server_tx, mut server_rx) = mpsc::unbounded_channel();
    if let Some(mut stdin) = found.remove("stdin") {
        let tx = client_tx.clone();
        tokio::spawn(async move {
            while let Some(data) = stdin.data.recv().await {
                let _ = tx.send(ClientEvent::Stdin(data));
            }
            let _ = tx.send(ClientEvent::CloseStdin);
        });
    }
    let watch_resize = |mut resize: IncomingStream, tx: mpsc::UnboundedSender<ClientEvent>| {
        tokio::spawn(async move {
            let mut decoder = ResizeDecoder::default();
            while let Some(data) = resize.data.recv().await {
                for event in decoder.push(&data) {
                    let _ = tx.send(event);
                }
            }
        });
    };
    if let Some(resize) = found.remove("resize") {
        watch_resize(resize, client_tx.clone());
    }
    let late_tx = client_tx.clone();
    tokio::spawn(async move {
        while let Some(stream) = streams.recv().await {
            if stream.header("streamtype") == Some("resize") {
                watch_resize(stream, late_tx.clone());
            }
        }
    });
    drop(client_tx);
    tokio::spawn(run_exec(runtime, spec, exec.stdin, client_rx, server_tx));
    let stdout = found.get("stdout").map(|s| s.id);
    let stderr = found.get("stderr").map(|s| s.id).or(stdout);
    let error = found.get("error").map(|s| s.id);
    let finish = |writer: &SpdyWriter, status: Option<String>| {
        if let (Some(id), Some(status)) = (error, status) {
            writer.data(id, status.as_bytes());
        }
        for id in [stdout, found.get("stderr").map(|s| s.id), error]
            .into_iter()
            .flatten()
        {
            writer.finish(id);
        }
        writer.close();
    };
    while let Some(event) = server_rx.recv().await {
        match event {
            ServerEvent::Stdout(data) => {
                if let Some(id) = stdout {
                    writer.data(id, &data);
                }
            }
            ServerEvent::Stderr(data) => {
                if let Some(id) = stderr {
                    writer.data(id, &data);
                }
            }
            ServerEvent::Exit(code) => {
                let status = if v4 {
                    Some(exit_status(code))
                } else {
                    (code != 0)
                        .then(|| format!("command terminated with non-zero exit code: {code}"))
                };
                finish(&writer, status);
                return;
            }
            ServerEvent::Failed(message) => {
                finish(
                    &writer,
                    Some(if v4 {
                        failure_status(&message)
                    } else {
                        message
                    }),
                );
                return;
            }
        }
    }
    finish(&writer, None);
}

/// Port-forward SPDY : chaque connexion = paire de flux (`error`, `data`) partageant `requestID`.
pub(crate) async fn spdy_port_forward<IO>(
    runtime: Arc<Runtime>,
    sandbox_id: String,
    allowed: Vec<u16>,
    io: IO,
) where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut streams, writer) = spdy::serve(io);
    let mut error_streams: HashMap<String, u32> = HashMap::new();
    while let Some(stream) = streams.recv().await {
        let request_id = stream.header("requestid").unwrap_or_default().to_string();
        match stream.header("streamtype") {
            Some("error") => {
                error_streams.insert(request_id, stream.id);
            }
            Some("data") => {
                let error_id = error_streams.remove(&request_id);
                let port: Option<u16> = stream.header("port").and_then(|p| p.parse().ok());
                let writer = writer.clone();
                let runtime = runtime.clone();
                let sandbox_id = sandbox_id.clone();
                let allowed = allowed.clone();
                tokio::spawn(async move {
                    let data_id = stream.id;
                    let outcome = match port {
                        Some(port) if allowed.is_empty() || allowed.contains(&port) => {
                            let (server_tx, mut server_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                            let relay_writer = writer.clone();
                            let relay = tokio::spawn(async move {
                                while let Some(data) = server_rx.recv().await {
                                    relay_writer.data(data_id, &data);
                                }
                            });
                            let result =
                                run_forward(runtime, sandbox_id, port, stream.data, server_tx)
                                    .await;
                            let _ = relay.await;
                            result
                        }
                        Some(port) => {
                            Err(format!("port {port} non demandé dans PortForwardRequest"))
                        }
                        None => Err("en-tête port manquant ou invalide".into()),
                    };
                    if let (Err(message), Some(id)) = (outcome, error_id) {
                        writer.data(id, message.as_bytes());
                    }
                    writer.finish(data_id);
                    if let Some(id) = error_id {
                        writer.finish(id);
                    }
                });
            }
            _ => {}
        }
    }
    writer.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_follow_metav1() {
        assert_eq!(exit_status(0), r#"{"metadata":{},"status":"Success"}"#);
        let failure: serde_json::Value = serde_json::from_str(&exit_status(2)).expect("json");
        assert_eq!(failure["reason"], "NonZeroExitCode");
        assert_eq!(failure["details"]["causes"][0]["message"], "2");
    }

    #[test]
    fn resize_events_survive_fragmentation() {
        let mut decoder = ResizeDecoder::default();
        assert!(decoder.push(br#"{"Width":80,"He"#).is_empty());
        assert_eq!(
            decoder.push(br#"ight":24}{"Width":120,"Height":40}"#),
            [
                ClientEvent::Resize {
                    width: 80,
                    height: 24
                },
                ClientEvent::Resize {
                    width: 120,
                    height: 40
                }
            ]
        );
    }
}
