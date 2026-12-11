//! Serveur de streaming CRI (`Exec`, `PortForward`) : URL à usage unique (TTL 60 s), servie en
//! SPDY/3.1 (chemin kubelet → runtime utilisé par `kubectl`) et en WebSocket
//! (`v5.channel.k8s.io`, `v4.channel.k8s.io`, `portforward.k8s.io`).

mod session;
pub mod spdy;
mod websocket;

use crate::runtime::Runtime;
use axum::Router;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use session::{ClientEvent, ServerEvent, exit_status, failure_status};

const TOKEN_TTL: Duration = Duration::from_secs(60);
/// Protocoles `remotecommand` acceptés en SPDY, du plus récent au plus ancien.
const SPDY_EXEC_PROTOCOLS: [&str; 4] = [
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "channel.k8s.io",
];
const SPDY_PORT_FORWARD_PROTOCOL: &str = "portforward.k8s.io";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub container_id: String,
    pub cmd: Vec<String>,
    pub tty: bool,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRequest {
    Exec(ExecRequest),
    PortForward { sandbox_id: String, ports: Vec<u16> },
}

/// Jetons en attente, consommés à la première connexion.
pub struct Sessions {
    addr: SocketAddr,
    pending: Mutex<HashMap<String, (Instant, StreamRequest)>>,
}

impl Sessions {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(&self, request: StreamRequest) -> String {
        let token: String = rand::random::<[u8; 16]>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let kind = match request {
            StreamRequest::Exec(_) => "exec",
            StreamRequest::PortForward { .. } => "portforward",
        };
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.retain(|_, (issued, _)| issued.elapsed() < TOKEN_TTL);
        pending.insert(token.clone(), (Instant::now(), request));
        format!("http://{}/{kind}/{token}", self.addr)
    }

    pub fn take(&self, token: &str) -> Option<StreamRequest> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (issued, request) = pending.remove(token)?;
        (issued.elapsed() < TOKEN_TTL).then_some(request)
    }
}

fn upgrade_kind(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase())
}

/// Protocoles proposés par le client dans `X-Stream-Protocol-Version` (répétable, séparé par virgules).
fn offered_protocols(request: &Request) -> Vec<String> {
    request
        .headers()
        .get_all("x-stream-protocol-version")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// Bascule HTTP/1.1 → SPDY/3.1 et lance `run` sur la connexion promue.
fn spdy_upgrade<F, Fut>(mut request: Request, supported: &[&str], run: F) -> Response
where
    F: FnOnce(TokioIo<hyper::upgrade::Upgraded>, String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let offered = offered_protocols(&request);
    let chosen = if offered.is_empty() {
        supported.last().map(|p| p.to_string())
    } else {
        supported
            .iter()
            .find(|p| offered.iter().any(|o| o == *p))
            .map(|p| p.to_string())
    };
    let Some(chosen) = chosen else {
        return (
            StatusCode::FORBIDDEN,
            format!("protocoles proposés {offered:?}, acceptés {supported:?}"),
        )
            .into_response();
    };
    let upgrade = hyper::upgrade::on(&mut request);
    let protocol = chosen.clone();
    tokio::spawn(async move {
        match upgrade.await {
            Ok(upgraded) => run(TokioIo::new(upgraded), protocol).await,
            Err(error) => tracing::warn!(%error, "échec de la promotion SPDY"),
        }
    });
    let mut response = StatusCode::SWITCHING_PROTOCOLS.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("SPDY/3.1"));
    if let Ok(value) = HeaderValue::from_str(&chosen) {
        headers.insert("x-stream-protocol-version", value);
    }
    response
}

async fn exec_handler(
    State(runtime): State<Arc<Runtime>>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    tracing::debug!(method = %request.method(), upgrade = ?upgrade_kind(&request), "requête exec");
    let Some(StreamRequest::Exec(exec)) = runtime.sessions.take(&token) else {
        tracing::warn!(method = %request.method(), upgrade = ?upgrade_kind(&request), "exec : jeton inconnu ou expiré");
        return (StatusCode::NOT_FOUND, "jeton inconnu ou expiré").into_response();
    };
    let spec = match runtime.exec_spec(&exec.container_id, exec.cmd.clone(), exec.tty) {
        Ok(spec) => spec,
        Err(error) => return (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
    };
    match upgrade_kind(&request).as_deref() {
        Some("websocket") => {
            match axum::extract::ws::WebSocketUpgrade::from_request(request, &()).await {
                Ok(ws) => ws
                    .protocols(websocket::EXEC_PROTOCOLS)
                    .on_upgrade(move |socket| websocket::exec(runtime, exec, spec, socket)),
                Err(rejection) => rejection.into_response(),
            }
        }
        Some("spdy/3.1") => spdy_upgrade(request, &SPDY_EXEC_PROTOCOLS, move |io, protocol| {
            session::spdy_exec(runtime, exec, spec, io, protocol)
        }),
        _ => (
            StatusCode::BAD_REQUEST,
            "Upgrade: SPDY/3.1 ou websocket requis",
        )
            .into_response(),
    }
}

async fn port_forward_handler(
    State(runtime): State<Arc<Runtime>>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let Some(StreamRequest::PortForward { sandbox_id, ports }) = runtime.sessions.take(&token)
    else {
        return (StatusCode::NOT_FOUND, "jeton inconnu ou expiré").into_response();
    };
    match upgrade_kind(&request).as_deref() {
        Some("websocket") => {
            let query_ports: Vec<u16> = request
                .uri()
                .query()
                .unwrap_or_default()
                .split('&')
                .filter_map(|kv| kv.strip_prefix("port="))
                .filter_map(|p| p.parse().ok())
                .collect();
            let ports = if query_ports.is_empty() {
                ports
            } else {
                query_ports
            };
            match axum::extract::ws::WebSocketUpgrade::from_request(request, &()).await {
                Ok(ws) => {
                    ws.protocols(websocket::PORT_FORWARD_PROTOCOLS)
                        .on_upgrade(move |socket| {
                            websocket::port_forward(runtime, sandbox_id, ports, socket)
                        })
                }
                Err(rejection) => rejection.into_response(),
            }
        }
        Some("spdy/3.1") => spdy_upgrade(request, &[SPDY_PORT_FORWARD_PROTOCOL], move |io, _| {
            session::spdy_port_forward(runtime, sandbox_id, ports, io)
        }),
        _ => (
            StatusCode::BAD_REQUEST,
            "Upgrade: SPDY/3.1 ou websocket requis",
        )
            .into_response(),
    }
}

pub fn router(runtime: Arc<Runtime>) -> Router {
    Router::new()
        .route("/exec/{token}", get(exec_handler).post(exec_handler))
        .route(
            "/portforward/{token}",
            get(port_forward_handler).post(port_forward_handler),
        )
        .with_state(runtime)
}

/// Sert le streaming ; réessaie tant que l'adresse (passerelle vmnet) n'existe pas encore.
pub async fn serve(runtime: Arc<Runtime>, addr: SocketAddr) {
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!(%addr, "serveur de streaming à l'écoute");
                if let Err(error) = axum::serve(listener, router(runtime.clone())).await {
                    tracing::warn!(%error, "serveur de streaming arrêté");
                }
            }
            Err(error) => {
                tracing::debug!(%addr, %error, "adresse de streaming indisponible, nouvel essai")
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_single_use() {
        let sessions = Sessions::new("10.244.0.1:10010".parse().expect("addr"));
        let url = sessions.issue(StreamRequest::PortForward {
            sandbox_id: "s".into(),
            ports: vec![80],
        });
        assert!(url.starts_with("http://10.244.0.1:10010/portforward/"));
        let token = url.rsplit('/').next().expect("token");
        assert!(sessions.take(token).is_some());
        assert!(sessions.take(token).is_none());
        assert!(sessions.take("inconnu").is_none());
    }
}
