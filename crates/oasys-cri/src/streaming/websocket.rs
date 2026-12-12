use super::ExecRequest;
use super::session::{
    ClientEvent, ResizeDecoder, ServerEvent, exit_status, failure_status, run_exec, run_forward,
};
use crate::runtime::Runtime;
use axum::extract::ws::{Message, WebSocket};
use futures::{SinkExt, StreamExt};
use oasys_vmd_client::proto;
use std::sync::Arc;
use tokio::sync::mpsc;

pub const EXEC_PROTOCOLS: [&str; 3] = ["v5.channel.k8s.io", "v4.channel.k8s.io", "channel.k8s.io"];
pub const PORT_FORWARD_PROTOCOLS: [&str; 2] = ["portforward.k8s.io", "v4.channel.k8s.io"];

const STDIN: u8 = 0;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const ERROR: u8 = 3;
const RESIZE: u8 = 4;
const CLOSE: u8 = 255;

fn framed(channel: u8, data: &[u8]) -> Message {
    let mut out = Vec::with_capacity(data.len() + 1);
    out.push(channel);
    out.extend_from_slice(data);
    Message::Binary(out.into())
}

/// Exec WebSocket (`channel.k8s.io` v1/v4/v5) : premier octet = canal.
pub async fn exec(
    runtime: Arc<Runtime>,
    request: ExecRequest,
    spec: proto::ProcessSpec,
    socket: WebSocket,
) {
    let protocol = socket
        .protocol()
        .and_then(|p| p.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let structured = protocol.starts_with("v4.") || protocol.starts_with("v5.");
    let (mut sink, mut source) = socket.split();
    let (client_tx, client_rx) = mpsc::unbounded_channel();
    let (server_tx, mut server_rx) = mpsc::unbounded_channel();
    tokio::spawn(run_exec(runtime, spec, request.stdin, client_rx, server_tx));
    let reader = tokio::spawn(async move {
        let mut resize = ResizeDecoder::default();
        while let Some(Ok(message)) = source.next().await {
            let data = match message {
                Message::Binary(data) => data.to_vec(),
                Message::Text(text) => text.as_bytes().to_vec(),
                Message::Close(_) => break,
                _ => continue,
            };
            let Some((&channel, payload)) = data.split_first() else {
                continue;
            };
            let events = match channel {
                STDIN => vec![ClientEvent::Stdin(payload.to_vec())],
                RESIZE => resize.push(payload),
                CLOSE if payload.first() == Some(&STDIN) => vec![ClientEvent::CloseStdin],
                _ => vec![],
            };
            for event in events {
                if client_tx.send(event).is_err() {
                    return;
                }
            }
        }
    });
    while let Some(event) = server_rx.recv().await {
        let (message, done) = match event {
            ServerEvent::Stdout(data) => (framed(STDOUT, &data), false),
            ServerEvent::Stderr(data) => (
                framed(if request.tty { STDOUT } else { STDERR }, &data),
                false,
            ),
            ServerEvent::Exit(code) if structured => {
                (framed(ERROR, exit_status(code).as_bytes()), true)
            }
            ServerEvent::Exit(0) => break,
            ServerEvent::Exit(code) => (
                framed(
                    ERROR,
                    format!("command terminated with non-zero exit code: {code}").as_bytes(),
                ),
                true,
            ),
            ServerEvent::Failed(message) if structured => {
                (framed(ERROR, failure_status(&message).as_bytes()), true)
            }
            ServerEvent::Failed(message) => (framed(ERROR, message.as_bytes()), true),
        };
        if sink.send(message).await.is_err() || done {
            break;
        }
    }
    let _ = sink.send(Message::Close(None)).await;
    reader.abort();
}

/// Port-forward WebSocket : pour le i-ème port, canal 2i = données, 2i+1 = erreurs ;
/// le premier message de chaque canal porte le numéro de port (u16 petit-boutiste).
pub async fn port_forward(
    runtime: Arc<Runtime>,
    sandbox_id: String,
    ports: Vec<u16>,
    socket: WebSocket,
) {
    let (mut sink, mut source) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let mut inputs = Vec::with_capacity(ports.len());
    for (index, port) in ports.iter().copied().enumerate() {
        let data_channel = (index * 2) as u8;
        let error_channel = data_channel + 1;
        let prefix = port.to_le_bytes();
        let _ = out_tx.send(framed(data_channel, &prefix));
        let _ = out_tx.send(framed(error_channel, &prefix));
        let (client_tx, client_rx) = mpsc::unbounded_channel();
        let (server_tx, mut server_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        inputs.push(client_tx);
        let out = out_tx.clone();
        tokio::spawn(async move {
            while let Some(data) = server_rx.recv().await {
                if out.send(framed(data_channel, &data)).is_err() {
                    break;
                }
            }
        });
        let out = out_tx.clone();
        let runtime = runtime.clone();
        let sandbox_id = sandbox_id.clone();
        tokio::spawn(async move {
            if let Err(message) = run_forward(runtime, sandbox_id, port, client_rx, server_tx).await
            {
                let _ = out.send(framed(error_channel, message.as_bytes()));
            }
        });
    }
    drop(out_tx);
    let writer = tokio::spawn(async move {
        while let Some(message) = out_rx.recv().await {
            if sink.send(message).await.is_err() {
                break;
            }
        }
        let _ = sink.send(Message::Close(None)).await;
    });
    while let Some(Ok(message)) = source.next().await {
        let Message::Binary(data) = message else {
            if matches!(message, Message::Close(_)) {
                break;
            }
            continue;
        };
        let Some((&channel, payload)) = data.split_first() else {
            continue;
        };
        if channel % 2 == 0
            && let Some(input) = inputs.get(usize::from(channel / 2))
        {
            let _ = input.send(payload.to_vec());
        }
    }
    drop(inputs);
    writer.abort();
}
