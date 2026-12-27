//! GitHub's runner scale sets: how a machine at home learns that jobs are waiting, without any port
//! open to the Internet. This is the protocol of ARC, documented by GitHub's own client
//! (<https://github.com/actions/scaleset>).

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::{Method, RequestBuilder, StatusCode};
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const API: &str = "https://api.github.com";
/// Replaces `API`, to try the engine against another server.
const API_VARIABLE: &str = "OASYS_GITHUB_API";
const SCALE_SETS: &str = "_apis/runtime/runnerscalesets";
const RUNNERS: &str = "_apis/distributedtask/pools/0/agents";
/// Group `default`, which every repository and organization has.
const RUNNER_GROUP: i64 = 1;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(30);
/// GitHub answers after 50 seconds when nothing happens.
const POLL_TIMEOUT: Duration = Duration::from_secs(120);
/// A token is replaced this long before its end.
const MARGIN: Duration = Duration::from_secs(60);
/// GitHub sometimes refuses a registration token it has just issued.
const REGISTRATION_ATTEMPTS: u32 = 3;

/// Same keys as the Secret of ARC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Credentials {
    Token(String),
    App {
        id: String,
        installation: String,
        private_key: String,
    },
}

impl Credentials {
    pub fn from_secret(values: &BTreeMap<String, String>) -> Result<Self> {
        let value = |key: &str| values.get(key).filter(|value| !value.is_empty()).cloned();
        if let Some(token) = value("github_token") {
            return Ok(Self::Token(token));
        }
        match (
            value("github_app_id"),
            value("github_app_installation_id"),
            value("github_app_private_key"),
        ) {
            (Some(id), Some(installation), Some(private_key)) => Ok(Self::App {
                id,
                installation,
                // An env file holds a single line per value.
                private_key: private_key.replace("\\n", "\n"),
            }),
            _ => bail!(
                "il faut la clé github_token, ou les clés github_app_id, \
                 github_app_installation_id et github_app_private_key"
            ),
        }
    }
}

/// An answer of GitHub other than a success. Anything else that fails is worth trying again.
#[derive(Debug, thiserror::Error)]
#[error("GitHub refuse {action} ({status}) : {message}")]
pub struct Refused {
    action: &'static str,
    status: StatusCode,
    message: String,
}

pub fn refusal(error: &anyhow::Error) -> Option<StatusCode> {
    Some(error.downcast_ref::<Refused>()?.status)
}

/// Where the scale sets of a repository or an organization are managed.
#[derive(Clone)]
struct Service {
    url: String,
    token: String,
    expires: SystemTime,
}

pub struct GitHub {
    http: reqwest::Client,
    api: String,
    /// Repository, organization or enterprise that uses the runners.
    url: String,
    credentials: Credentials,
    service: Option<Service>,
}

#[derive(Deserialize)]
struct List<T> {
    #[serde(default = "Vec::new")]
    value: Vec<T>,
}

#[derive(Deserialize)]
struct ScaleSet {
    id: i64,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statistics {
    /// Jobs given to the scale set and not over: waiting for a runner, or running.
    total_assigned_jobs: u32,
}

/// Right to listen to a scale set. GitHub gives it to a single listener at a time.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    session_id: String,
    message_queue_url: String,
    message_queue_access_token: String,
    #[serde(default)]
    statistics: Option<Statistics>,
}

impl Session {
    pub fn assigned(&self) -> u32 {
        self.statistics.unwrap_or_default().total_assigned_jobs
    }
}

#[derive(Default)]
pub struct Message {
    pub id: i64,
    /// Jobs given to the scale set and not over, if GitHub tells.
    pub assigned: Option<u32>,
    /// Requests that nobody has accepted yet.
    pub available: Vec<i64>,
    /// Names of the runners that have just taken a job.
    pub started: Vec<String>,
    /// Names of those whose job is over, and which are about to stop.
    pub completed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMessage {
    message_id: i64,
    #[serde(default)]
    body: String,
    #[serde(default)]
    statistics: Option<Statistics>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobEvent {
    message_type: String,
    #[serde(default)]
    runner_request_id: i64,
    #[serde(default)]
    runner_name: String,
}

/// A runner GitHub expects, and what its machine needs to pass for it. It takes a single job.
pub struct Registration {
    pub id: i64,
    pub jit_config: String,
}

fn parse<T: DeserializeOwned>(body: &str) -> Result<T> {
    serde_json::from_str(body.trim_start_matches('\u{feff}')).context("réponse illisible de GitHub")
}

fn parse_message(body: &str) -> Result<Message> {
    let raw: RawMessage = parse(body)?;
    let mut message = Message {
        id: raw.message_id,
        assigned: raw.statistics.map(|s| s.total_assigned_jobs),
        ..Default::default()
    };
    if raw.body.is_empty() {
        return Ok(message);
    }
    for event in parse::<Vec<JobEvent>>(&raw.body)? {
        match event.message_type.as_str() {
            "JobAvailable" => message.available.push(event.runner_request_id),
            "JobStarted" => message.started.push(event.runner_name),
            "JobCompleted" => message.completed.push(event.runner_name),
            _ => {}
        }
    }
    Ok(message)
}

async fn send(action: &'static str, request: RequestBuilder) -> Result<(StatusCode, String)> {
    let response = request
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("GitHub injoignable pour {action}"))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("GitHub injoignable pour {action}"))?;
    if status.is_success() {
        return Ok((status, body));
    }
    let message = parse::<Value>(&body)
        .ok()
        .and_then(|body| Some(body.get("message")?.as_str()?.to_string()))
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("sans détail").into());
    Err(Refused {
        action,
        status,
        message,
    }
    .into())
}

/// End of validity written in a token. Its signature is GitHub's own business.
fn expiry(token: &str) -> Result<SystemTime> {
    #[derive(Deserialize)]
    struct Claims {
        exp: u64,
    }
    let claims = token.split('.').nth(1).context("jeton sans contenu")?;
    let claims = URL_SAFE_NO_PAD.decode(claims.trim_end_matches('='))?;
    let claims: Claims = serde_json::from_slice(&claims)?;
    Ok(UNIX_EPOCH + Duration::from_secs(claims.exp))
}

/// Proves to be the GitHub App, for the few minutes it takes to get a real token.
fn app_token(id: &str, private_key: &str, now: SystemTime) -> Result<String> {
    let key = PrivateKeyDer::from_pem_slice(private_key.as_bytes())
        .ok()
        .context("github_app_private_key n'est pas une clé privée PEM")?;
    let signer = any_supported_type(&key)
        .ok()
        .and_then(|key| key.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256]))
        .context("github_app_private_key n'est pas une clé RSA")?;
    // The clocks of the Mac and of GitHub may differ a little.
    let issued = now.duration_since(UNIX_EPOCH)?.as_secs() - 60;
    let header = json!({"alg": "RS256", "typ": "JWT"});
    let claims = json!({"iat": issued, "exp": issued + 540, "iss": id});
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = signer.sign(signed.as_bytes())?;
    Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// Path of the runners in the REST API, for the target of `github_url`.
fn api_path(url: &str) -> Result<String> {
    let path = url
        .strip_prefix("https://github.com/")
        .with_context(|| format!("adresse GitHub invalide : {url}"))?;
    match path.trim_matches('/').split('/').collect::<Vec<_>>()[..] {
        [organization] if !organization.is_empty() => Ok(format!("orgs/{organization}")),
        ["enterprises", enterprise] => Ok(format!("enterprises/{enterprise}")),
        [owner, repository] => Ok(format!("repos/{owner}/{repository}")),
        _ => bail!("adresse GitHub invalide : {url}"),
    }
}

impl GitHub {
    pub fn new(url: &str, credentials: Credentials) -> Result<Self> {
        let api = std::env::var(API_VARIABLE).unwrap_or_else(|_| API.into());
        Self::at(api, url, credentials)
    }

    fn at(api: String, url: &str, credentials: Credentials) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("oasys/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .build()?;
        Ok(Self {
            http,
            api,
            url: url.trim_end_matches('/').into(),
            credentials,
            service: None,
        })
    }

    async fn rest(
        &self,
        action: &'static str,
        path: &str,
        authorization: String,
        body: Option<Value>,
    ) -> Result<String> {
        let mut request = self
            .http
            .post(format!("{}/{path}", self.api))
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", authorization);
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        Ok(send(action, request).await?.1)
    }

    async fn token(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Token {
            token: String,
        }
        match &self.credentials {
            Credentials::Token(token) => Ok(token.clone()),
            Credentials::App {
                id,
                installation,
                private_key,
            } => {
                let proof = app_token(id, private_key, SystemTime::now())?;
                let path = format!("app/installations/{installation}/access_tokens");
                let action = "la connexion de la GitHub App";
                let body = self
                    .rest(action, &path, format!("Bearer {proof}"), None)
                    .await?;
                Ok(parse::<Token>(&body)?.token)
            }
        }
    }

    async fn service(&mut self) -> Result<Service> {
        #[derive(Deserialize)]
        struct Token {
            token: String,
        }
        #[derive(Deserialize)]
        struct Connection {
            url: String,
            token: String,
        }
        if let Some(service) = &self.service
            && service.expires > SystemTime::now() + MARGIN
        {
            return Ok(service.clone());
        }
        let path = format!(
            "{}/actions/runners/registration-token",
            api_path(&self.url)?
        );
        let authorization = format!("Bearer {}", self.token().await?);
        let action = "l'enregistrement de runners";
        let registration: Token = parse(&self.rest(action, &path, authorization, None).await?)?;
        let mut attempt = 1;
        let connection: Connection = loop {
            let authorization = format!("RemoteAuth {}", registration.token);
            let body = json!({"url": self.url, "runner_event": "register"});
            let path = "actions/runner-registration";
            match self.rest(action, path, authorization, Some(body)).await {
                Ok(body) => break parse(&body)?,
                Err(error) if attempt == REGISTRATION_ATTEMPTS => return Err(error),
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
            attempt += 1;
        };
        let service = Service {
            expires: expiry(&connection.token).context("jeton de GitHub Actions")?,
            url: connection.url.trim_end_matches('/').into(),
            token: connection.token,
        };
        self.service = Some(service.clone());
        Ok(service)
    }

    /// Calls the Actions service, with the token of a session if there is one.
    async fn call(
        &mut self,
        action: &'static str,
        method: Method,
        path: &str,
        session: Option<&Session>,
        body: Option<Value>,
    ) -> Result<String> {
        let service = self.service().await?;
        let token = session.map_or(&service.token, |s| &s.message_queue_access_token);
        let mut request = self
            .http
            .request(method, format!("{}/{path}", service.url))
            .query(&[("api-version", "6.0-preview")])
            .header("Content-Type", "application/json")
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.body(body.to_string());
        }
        Ok(send(action, request).await?.1)
    }

    async fn find_scale_set(&mut self, name: &str) -> Result<Option<i64>> {
        // A valid name needs no escaping in a query.
        let path = format!("{SCALE_SETS}?runnerGroupId={RUNNER_GROUP}&name={name}");
        let action = "la recherche du runner";
        let found = self.call(action, Method::GET, &path, None, None).await?;
        let found: List<ScaleSet> = parse(&found)?;
        Ok(found.value.first().map(|set| set.id))
    }

    /// Identifier of the scale set answering to `runs-on: <name>`, created if needed.
    pub async fn scale_set(&mut self, name: &str) -> Result<i64> {
        if let Some(id) = self.find_scale_set(name).await? {
            return Ok(id);
        }
        let body = json!({
            "name": name,
            "runnerGroupId": RUNNER_GROUP,
            "labels": [{"name": name, "type": "System"}],
            // The image sets the version: a machine that lives for one job has no use for an update.
            "RunnerSetting": {"disableUpdate": true},
        });
        let action = "la création du runner";
        let created = self.call(action, Method::POST, SCALE_SETS, None, Some(body));
        Ok(parse::<ScaleSet>(&created.await?)?.id)
    }

    pub async fn delete_scale_set(&mut self, name: &str) -> Result<()> {
        if let Some(id) = self.find_scale_set(name).await? {
            let path = format!("{SCALE_SETS}/{id}");
            let action = "la suppression du runner";
            self.call(action, Method::DELETE, &path, None, None).await?;
        }
        Ok(())
    }

    pub async fn open_session(&mut self, scale_set: i64, owner: &str) -> Result<Session> {
        let path = format!("{SCALE_SETS}/{scale_set}/sessions");
        let body = json!({"ownerName": owner});
        let action = "l'écoute des jobs";
        let opened = self.call(action, Method::POST, &path, None, Some(body));
        parse(&opened.await?)
    }

    /// Gives the session a new token; the previous one does not last as long as the session.
    pub async fn refresh_session(&mut self, scale_set: i64, session: &mut Session) -> Result<()> {
        let path = format!("{SCALE_SETS}/{scale_set}/sessions/{}", session.session_id);
        let action = "l'écoute des jobs";
        let refreshed = self.call(action, Method::PATCH, &path, None, None).await?;
        *session = parse(&refreshed)?;
        Ok(())
    }

    pub async fn close_session(&mut self, scale_set: i64, session: &Session) -> Result<()> {
        let path = format!("{SCALE_SETS}/{scale_set}/sessions/{}", session.session_id);
        let action = "la fin de l'écoute des jobs";
        self.call(action, Method::DELETE, &path, None, None).await?;
        Ok(())
    }

    /// Waits for something to happen. Borrows nothing: runners can be created meanwhile.
    pub fn next_message(
        &self,
        session: &Session,
        last: i64,
        capacity: u32,
    ) -> impl Future<Output = Result<Option<Message>>> + use<> {
        let mut request = self
            .http
            .get(&session.message_queue_url)
            .timeout(POLL_TIMEOUT)
            .header("Accept", "application/json; api-version=6.0-preview")
            .header("X-ScaleSetMaxCapacity", capacity)
            .bearer_auth(&session.message_queue_access_token);
        if last > 0 {
            request = request.query(&[("lastMessageId", last)]);
        }
        async move {
            match send("l'écoute des jobs", request).await? {
                (StatusCode::ACCEPTED, _) => Ok(None),
                (_, body) => parse_message(&body).map(Some),
            }
        }
    }

    /// Tells GitHub that a message has been dealt with.
    pub async fn delete_message(&self, session: &Session, id: i64) -> Result<()> {
        let mut url = reqwest::Url::parse(&session.message_queue_url)?;
        url.set_path(&format!("{}/{id}", url.path()));
        let request = self
            .http
            .delete(url)
            .bearer_auth(&session.message_queue_access_token);
        send("l'écoute des jobs", request).await?;
        Ok(())
    }

    pub async fn acquire(
        &mut self,
        scale_set: i64,
        session: &Session,
        requests: &[i64],
    ) -> Result<()> {
        let path = format!("{SCALE_SETS}/{scale_set}/acquirejobs");
        let action = "l'attribution d'un job";
        let body = Some(json!(requests));
        self.call(action, Method::POST, &path, Some(session), body)
            .await?;
        Ok(())
    }

    pub async fn register(&mut self, scale_set: i64, name: &str) -> Result<Registration> {
        #[derive(Deserialize)]
        struct Registered {
            runner: Runner,
            #[serde(rename = "encodedJITConfig")]
            jit_config: String,
        }
        #[derive(Deserialize)]
        struct Runner {
            id: i64,
        }
        let path = format!("{SCALE_SETS}/{scale_set}/generatejitconfig");
        let body = json!({"name": name, "workFolder": "_work"});
        let action = "l'enregistrement de runners";
        let registered = self.call(action, Method::POST, &path, None, Some(body));
        let Registered { runner, jit_config } = parse(&registered.await?)?;
        // The machine passes it on in a variable: anything else than base64 has no place there.
        STANDARD.decode(&jit_config).context("runner illisible")?;
        Ok(Registration {
            id: runner.id,
            jit_config,
        })
    }

    /// Forgets a runner. GitHub refuses while a job runs on it.
    pub async fn remove_runner(&mut self, id: i64) -> Result<()> {
        let path = format!("{RUNNERS}/{id}");
        let action = "le retrait d'un runner";
        match self.call(action, Method::DELETE, &path, None, None).await {
            Err(error) if refusal(&error) == Some(StatusCode::NOT_FOUND) => Ok(()),
            result => result.map(|_| ()),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Tokens as GitHub issues them: only the end of validity matters here.
    fn token(expires: u64) -> String {
        let claims = URL_SAFE_NO_PAD.encode(json!({"exp": expires}).to_string());
        format!("e30.{claims}.x")
    }

    /// What the pretended GitHub knows, and is asked.
    #[derive(Default)]
    pub struct FakeGitHub {
        pub requests: Vec<String>,
        pub scale_set: bool,
        pub assigned: u32,
        /// Runners it expects, by identifier.
        pub runners: BTreeMap<i64, String>,
        /// Those that run a job.
        pub busy: Vec<i64>,
        pub messages: Vec<Value>,
        pub expired: bool,
    }

    impl FakeGitHub {
        fn answer(&mut self, base: &str, request: &str, body: &str) -> (u16, Value) {
            self.requests.push(request.to_string());
            let set = json!({"id": 7, "name": "ci"});
            let statistics = json!({"totalAssignedJobs": self.assigned});
            let session = json!({
                "sessionId": "s1",
                "messageQueueUrl": format!("{base}/queue?sessionId=s1"),
                "messageQueueAccessToken": "queue",
                "statistics": statistics,
            });
            let (method, path) = request.split_once(' ').unwrap();
            let path = path.split('?').next().unwrap();
            let last = path.rsplit('/').next().unwrap().parse::<i64>();
            match (method, path) {
                ("POST", "/repos/acme/app/actions/runners/registration-token") => {
                    (201, json!({"token": "registration"}))
                }
                ("POST", "/actions/runner-registration") => (
                    200,
                    json!({"url": format!("{base}/"), "token": token(1 << 40)}),
                ),
                ("GET", "/_apis/runtime/runnerscalesets") => {
                    let found = if self.scale_set { vec![set] } else { vec![] };
                    (200, json!({"count": found.len(), "value": found}))
                }
                ("POST", "/_apis/runtime/runnerscalesets") => {
                    self.scale_set = true;
                    (200, set)
                }
                ("DELETE", "/_apis/runtime/runnerscalesets/7") => {
                    self.scale_set = false;
                    (204, Value::Null)
                }
                ("POST", "/_apis/runtime/runnerscalesets/7/sessions") => (200, session),
                ("PATCH", "/_apis/runtime/runnerscalesets/7/sessions/s1") => {
                    self.expired = false;
                    (200, session)
                }
                ("DELETE", "/_apis/runtime/runnerscalesets/7/sessions/s1") => (204, Value::Null),
                ("POST", "/_apis/runtime/runnerscalesets/7/acquirejobs") => {
                    (200, json!({"value": parse::<Value>(body).unwrap()}))
                }
                ("POST", "/_apis/runtime/runnerscalesets/7/generatejitconfig") => {
                    let id = 100 + self.requests.len() as i64;
                    let name = parse::<Value>(body).unwrap()["name"].clone();
                    self.runners.insert(id, name.as_str().unwrap().into());
                    let jit = STANDARD.encode("{}");
                    (200, json!({"runner": {"id": id}, "encodedJITConfig": jit}))
                }
                ("DELETE", path) if path.starts_with("/_apis/distributedtask/") => {
                    let id = last.unwrap();
                    if self.busy.contains(&id) {
                        return (400, json!({"message": "job still running"}));
                    }
                    self.runners.remove(&id);
                    (204, Value::Null)
                }
                ("GET", "/queue") if self.expired => (401, Value::Null),
                ("GET", "/queue") if self.messages.is_empty() => (202, Value::Null),
                ("GET", "/queue") => (200, self.messages.remove(0)),
                ("DELETE", _) if path.starts_with("/queue/") => (204, Value::Null),
                _ => (404, json!({"message": "unknown"})),
            }
        }

        /// Serves until the end of the test.
        pub async fn start(self) -> (Arc<Mutex<Self>>, GitHub) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let state = Arc::new(Mutex::new(self));
            let github = GitHub::at(
                base.clone(),
                "https://github.com/acme/app",
                Credentials::Token("secret".into()),
            )
            .unwrap();
            let shared = state.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (state, base) = (shared.clone(), base.clone());
                    let service = service_fn(move |request: hyper::Request<_>| {
                        let (state, base) = (state.clone(), base.clone());
                        async move {
                            let line = format!("{} {}", request.method(), request.uri());
                            let body: hyper::body::Incoming = request.into_body();
                            let body = body.collect().await?.to_bytes();
                            let body = String::from_utf8_lossy(&body);
                            let (status, answer) =
                                state.lock().unwrap().answer(&base, &line, &body);
                            if status == 202 {
                                // The long poll of an idle queue.
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            let answer = match answer {
                                Value::Null => String::new(),
                                answer => answer.to_string(),
                            };
                            hyper::Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(answer)))
                                .map_err(anyhow::Error::from)
                        }
                    });
                    tokio::spawn(async move {
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await
                    });
                }
            });
            (state, github)
        }
    }

    #[test]
    fn the_target_decides_the_path() {
        let path = |url| api_path(url).unwrap();
        assert_eq!(path("https://github.com/acme"), "orgs/acme");
        assert_eq!(path("https://github.com/acme/app/"), "repos/acme/app");
        assert_eq!(
            path("https://github.com/enterprises/acme"),
            "enterprises/acme"
        );
        assert!(api_path("https://example.com/acme").is_err());
        assert!(api_path("https://github.com/").is_err());
    }

    #[test]
    fn a_secret_holds_a_token_or_a_whole_app() {
        let secret = |values: &[(&str, &str)]| {
            Credentials::from_secret(
                &values
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect(),
            )
        };
        assert!(matches!(
            secret(&[("github_token", "t")]),
            Ok(Credentials::Token(token)) if token == "t"
        ));
        let app = secret(&[
            ("github_app_id", "1"),
            ("github_app_installation_id", "2"),
            ("github_app_private_key", "a\\nb"),
        ]);
        assert!(matches!(app, Ok(Credentials::App { private_key, .. }) if private_key == "a\nb"));
        assert!(secret(&[("github_app_id", "1")]).is_err());
        assert!(secret(&[("github_token", "")]).is_err());
    }

    #[test]
    fn an_app_signs_its_request_with_its_key() {
        let output = std::process::Command::new("/usr/bin/openssl")
            .args(["genrsa", "2048"])
            .output()
            .unwrap();
        let key = String::from_utf8(output.stdout).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let token = app_token("42", &key, now).unwrap();
        assert_eq!(
            expiry(&token).unwrap(),
            UNIX_EPOCH + Duration::from_secs(1_000_480)
        );
        assert_eq!(token.split('.').count(), 3);
        assert!(app_token("42", "no key", now).is_err());
    }

    #[test]
    fn messages_list_what_happened_to_the_jobs() {
        let events = json!([
            {"messageType": "JobAvailable", "runnerRequestId": 5},
            {"messageType": "JobStarted", "runnerRequestId": 4, "runnerName": "ci-1"},
            {"messageType": "JobCompleted", "runnerName": "ci-0"},
        ]);
        let raw = json!({
            "messageId": 3,
            "messageType": "RunnerScaleSetJobMessages",
            "body": events.to_string(),
            "statistics": {"totalAssignedJobs": 2},
        });
        let message = parse_message(&format!("\u{feff}{raw}")).unwrap();
        assert_eq!((message.id, message.assigned), (3, Some(2)));
        assert_eq!(message.available, [5]);
        assert_eq!(message.started, ["ci-1"]);
        assert_eq!(message.completed, ["ci-0"]);
    }

    #[tokio::test]
    async fn refusals_say_what_was_refused_without_the_token() {
        let (_state, mut github) = FakeGitHub::default().start().await;
        github.url = "https://github.com/acme/other".into();
        let error = github.scale_set("ci").await.unwrap_err();
        assert_eq!(refusal(&error), Some(StatusCode::NOT_FOUND));
        let error = format!("{error:#}");
        assert!(error.contains("l'enregistrement de runners"), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }
}
