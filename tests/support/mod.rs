//! In-memory Kubernetes API server, just complete enough to drive the `oasys` binary: discovery,
//! Server-Side Apply (dry run included), label selectors, and `exec` into the shared PostgreSQL.

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;

const EXEC_PROTOCOL: &str = "v4.channel.k8s.io";

/// Group/version, kind, plural, namespaced.
const RESOURCES: &[(&str, &str, &str, bool)] = &[
    ("v1", "Namespace", "namespaces", false),
    ("v1", "ConfigMap", "configmaps", true),
    ("v1", "Secret", "secrets", true),
    ("v1", "Service", "services", true),
    ("v1", "Pod", "pods", true),
    ("apps/v1", "Deployment", "deployments", true),
    ("networking.k8s.io/v1", "Ingress", "ingresses", true),
    (
        "networking.k8s.io/v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
    ),
    ("storage.k8s.io/v1", "StorageClass", "storageclasses", false),
    ("postgresql.cnpg.io/v1", "Cluster", "clusters", true),
];

#[derive(Default)]
pub struct State {
    /// Stored objects by API path.
    pub objects: BTreeMap<String, Value>,
    /// Requests that changed the cluster, dry runs excluded.
    pub writes: Vec<String>,
    /// Databases created through `exec`.
    pub databases: BTreeSet<String>,
    revision: u64,
}

pub struct FakeCluster {
    state: Arc<Mutex<State>>,
    address: std::net::SocketAddr,
    _runtime: Runtime,
}

impl FakeCluster {
    /// A cluster where the shared platform is already installed.
    pub fn start() -> Self {
        let runtime = Runtime::new().expect("runtime");
        let state = Arc::new(Mutex::new(State::default()));
        for (path, object) in platform_objects() {
            state.lock().expect("state").objects.insert(path, object);
        }
        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let served = state.clone();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = served.clone();
                let service = service_fn(move |request| handle(state.clone(), request));
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades(),
                );
            }
        });
        Self {
            state,
            address,
            _runtime: runtime,
        }
    }

    pub fn write_kubeconfig(&self, path: &Path) {
        let config = json!({
            "apiVersion": "v1", "kind": "Config", "current-context": "fake",
            "clusters": [{ "name": "fake", "cluster": { "server": format!("http://{}", self.address) } }],
            "contexts": [{ "name": "fake", "context": { "cluster": "fake", "user": "fake" } }],
            "users": [{ "name": "fake", "user": {} }],
        });
        std::fs::write(path, config.to_string()).expect("kubeconfig");
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("state")
    }

    /// Forgets past writes and returns them.
    pub fn take_writes(&self) -> Vec<String> {
        std::mem::take(&mut self.state().writes)
    }

    /// Stored object of a namespace, by plural and name.
    pub fn object(&self, namespace: &str, plural: &str, name: &str) -> Option<Value> {
        let (version, ..) = RESOURCES
            .iter()
            .find(|(_, _, candidate, _)| *candidate == plural)
            .expect("ressource connue");
        let path = format!("{}/namespaces/{namespace}/{plural}/{name}", root(version));
        self.state().objects.get(&path).cloned()
    }
}

fn root(version: &str) -> String {
    if version.contains('/') {
        format!("/apis/{version}")
    } else {
        format!("/api/{version}")
    }
}

fn platform_objects() -> Vec<(String, Value)> {
    vec![
        (
            "/apis/storage.k8s.io/v1/storageclasses/oasys-apfs".into(),
            json!({ "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
                "metadata": { "name": "oasys-apfs" }, "provisioner": "oasys.dev" }),
        ),
        (
            "/api/v1/namespaces/cnpg-system/secrets/sh.helm.release.v1.cnpg.v1".into(),
            json!({ "apiVersion": "v1", "kind": "Secret", "metadata": {
                "name": "sh.helm.release.v1.cnpg.v1", "namespace": "cnpg-system",
                "labels": { "owner": "helm", "name": "cnpg", "status": "deployed" } } }),
        ),
        (
            "/apis/postgresql.cnpg.io/v1/namespaces/oasys-platform/clusters/oasys-postgres".into(),
            json!({ "apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                "metadata": { "name": "oasys-postgres", "namespace": "oasys-platform" } }),
        ),
        (
            "/api/v1/namespaces/oasys-platform/pods/oasys-postgres-1".into(),
            json!({ "apiVersion": "v1", "kind": "Pod",
                "metadata": { "name": "oasys-postgres-1", "namespace": "oasys-platform", "labels": {
                    "cnpg.io/cluster": "oasys-postgres", "cnpg.io/instanceRole": "primary" } },
                "status": { "conditions": [{ "type": "Ready", "status": "True" }] } }),
        ),
    ]
}

type Reply = Response<Full<Bytes>>;

async fn handle(
    state: Arc<Mutex<State>>,
    mut request: Request<Incoming>,
) -> Result<Reply, Infallible> {
    let path = request.uri().path().to_string();
    let query = request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.to_string(), decode(value)))
        .collect::<BTreeMap<_, _>>();
    if path.ends_with("/exec") {
        return Ok(upgrade_exec(state, &mut request));
    }
    let method = request.method().clone();
    let body = request
        .into_body()
        .collect()
        .await
        .map(|body| body.to_bytes())
        .unwrap_or_default();
    let mut state = state.lock().expect("state");
    Ok(match method {
        Method::GET => discovery(&path)
            .or_else(|| state.objects.get(&path).cloned())
            .or_else(|| state.list(&path, query.get("labelSelector").map(String::as_str)))
            .map_or_else(|| not_found(&path), |value| reply(StatusCode::OK, &value)),
        Method::PATCH => {
            let applied = serde_json::from_slice(&body).expect("document JSON");
            state.apply(&path, applied, query.contains_key("dryRun"))
        }
        Method::DELETE => match state.objects.remove(&path) {
            Some(object) => {
                state.writes.push(format!("DELETE {path}"));
                reply(StatusCode::OK, &object)
            }
            None => not_found(&path),
        },
        _ => reply(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "kind": "Status", "code": 405 }),
        ),
    })
}

impl State {
    fn apply(&mut self, path: &str, mut applied: Value, dry_run: bool) -> Reply {
        if let Some(rest) = path.split("/namespaces/").nth(1)
            && let Some((namespace, _)) = rest.split_once('/')
            && !self
                .objects
                .contains_key(&format!("/api/v1/namespaces/{namespace}"))
        {
            return not_found(namespace);
        }
        if let Some(field) = mistyped_mode(&applied) {
            return reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 500,
                    "message": format!("{field}: expected numeric (int or float), got string") }),
            );
        }
        // Defaults the real API server would add.
        if applied["kind"] == "Deployment" {
            applied["spec"]["progressDeadlineSeconds"] = json!(600);
        }
        let previous = self.objects.get(path).cloned();
        let mut next = previous.clone().unwrap_or_else(|| json!({}));
        merge(&mut next, applied);
        if previous.as_ref() != Some(&next) {
            self.revision += 1;
            next["metadata"]["resourceVersion"] = json!(self.revision.to_string());
        }
        if !dry_run {
            self.writes.push(format!("PATCH {path}"));
            self.objects.insert(path.to_string(), next.clone());
        }
        reply(StatusCode::OK, &next)
    }

    fn list(&self, path: &str, selector: Option<&str>) -> Option<Value> {
        let plural = path.rsplit('/').next()?;
        let (version, kind, ..) = RESOURCES.iter().find(|(version, _, candidate, _)| {
            *candidate == plural && path.starts_with(&root(version))
        })?;
        let selected = |object: &Value| {
            selector
                .unwrap_or_default()
                .split(',')
                .filter_map(|term| term.split_once('='))
                .all(|(key, value)| object["metadata"]["labels"][key] == value)
        };
        let items = self
            .objects
            .iter()
            .filter(|(candidate, object)| {
                candidate
                    .strip_prefix(path)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|name| !name.contains('/'))
                    && selected(object)
            })
            .map(|(_, object)| object)
            .collect::<Vec<_>>();
        Some(
            json!({ "apiVersion": version, "kind": format!("{kind}List"),
            "metadata": {}, "items": items }),
        )
    }

    /// Answers what `psql` would, from the databases created so far.
    fn psql(&mut self, script: &str) -> String {
        let quoted_after = |marker: &str| {
            script
                .split_once(marker)
                .and_then(|(_, rest)| rest.split('\'').next())
                .expect("nom de base")
                .to_string()
        };
        if script.contains("CREATE ROLE") {
            self.databases.insert(quoted_after("WHERE datname = '"));
            self.writes.push("EXEC psql".into());
            return String::new();
        }
        if self.databases.contains(&quoted_after("d.datname = '")) {
            "role:1\nextensions:0\n".into()
        } else {
            "role:0\n".into()
        }
    }
}

/// File mode sent as text: YAML 1.2 reads `0555` as a string, which the real API server refuses.
fn mistyped_mode(value: &Value) -> Option<&str> {
    match value {
        Value::Object(fields) => fields.iter().find_map(|(key, value)| {
            let mode = matches!(key.as_str(), "defaultMode" | "mode") && value.is_string();
            mode.then_some(key.as_str())
                .or_else(|| mistyped_mode(value))
        }),
        Value::Array(items) => items.iter().find_map(mistyped_mode),
        _ => None,
    }
}

/// Merges like Server-Side Apply with a single owner that never withdraws a field; lists are whole.
fn merge(target: &mut Value, applied: Value) {
    match (target, applied) {
        (Value::Object(target), Value::Object(applied)) => {
            for (key, value) in applied {
                merge(target.entry(key).or_insert(Value::Null), value);
            }
        }
        (target, applied) => *target = applied,
    }
}

fn upgrade_exec(state: Arc<Mutex<State>>, request: &mut Request<Incoming>) -> Reply {
    let accept = derive_accept_key(request.headers()[SEC_WEBSOCKET_KEY].as_bytes());
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let stream = TokioIo::new(upgrade.await.expect("websocket"));
        let mut socket = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
        let mut script = String::new();
        while !script.ends_with("\\q\n") {
            match socket.next().await {
                Some(Ok(Message::Binary(frame))) if frame.first() == Some(&0) => {
                    script.push_str(&String::from_utf8_lossy(&frame[1..]));
                }
                Some(Ok(_)) => {}
                _ => return,
            }
        }
        let stdout = state.lock().expect("state").psql(&script);
        for (channel, payload) in [(1, stdout), (3, r#"{"status":"Success"}"#.to_string())] {
            let mut frame = vec![channel];
            frame.extend(payload.into_bytes());
            if socket.send(Message::Binary(frame.into())).await.is_err() {
                return;
            }
        }
        if socket.close(None).await.is_ok() {
            while let Some(Ok(_)) = socket.next().await {}
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .header("Sec-WebSocket-Protocol", EXEC_PROTOCOL)
        .body(Full::default())
        .expect("réponse")
}

fn discovery(path: &str) -> Option<Value> {
    if path == "/api" {
        return Some(
            json!({ "kind": "APIVersions", "versions": ["v1"], "serverAddressByClientCIDRs": [] }),
        );
    }
    if path == "/apis" {
        let groups = RESOURCES
            .iter()
            .filter_map(|(version, ..)| version.split_once('/'))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|(name, version)| {
                let served =
                    json!({ "groupVersion": format!("{name}/{version}"), "version": version });
                json!({ "name": name, "versions": [served], "preferredVersion": served })
            })
            .collect::<Vec<_>>();
        return Some(json!({ "kind": "APIGroupList", "apiVersion": "v1", "groups": groups }));
    }
    let resources = RESOURCES
        .iter()
        .filter(|(version, ..)| root(version) == path)
        .map(|(_, kind, plural, namespaced)| {
            json!({ "name": plural, "singularName": kind.to_ascii_lowercase(), "kind": kind,
                "namespaced": namespaced, "verbs": ["get", "list", "patch", "delete"] })
        })
        .collect::<Vec<_>>();
    (!resources.is_empty()).then(|| {
        let version = path
            .trim_start_matches("/apis/")
            .trim_start_matches("/api/");
        json!({ "kind": "APIResourceList", "apiVersion": "v1", "groupVersion": version,
            "resources": resources })
    })
}

fn reply(status: StatusCode, value: &Value) -> Reply {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::from(value.to_string()))
        .expect("réponse")
}

fn not_found(what: &str) -> Reply {
    reply(
        StatusCode::NOT_FOUND,
        &json!({ "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound",
            "code": 404, "message": format!("{what} not found") }),
    )
}

/// Percent-decoding of the selectors sent by the client.
fn decode(value: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = value.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let escaped = (byte == b'%')
            .then(|| tail.get(..2))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        (bytes, rest) = match escaped {
            Some(decoded) => ([bytes, vec![decoded]].concat(), &tail[2..]),
            None => ([bytes, vec![byte]].concat(), tail),
        };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
