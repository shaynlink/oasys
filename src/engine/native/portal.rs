//! Sign-in of the protected sites, inside the gateway.
//!
//! No cookie can be shared between `*.oasys` hosts, so each site has a session of its own, and
//! `sso.oasys` one that opens them all. A site without a session sends the browser there; it comes
//! back with a code that can be used once, by the browser that left and on the site it left. People
//! prove who they are with their passkey, which Pocket ID checks, or with the certificate of their
//! device, which the gateway did.
//!
//! Sessions survive the gateway. Its file only holds fingerprints of the tokens in the cookies.

use super::sso::{PORTAL_HOST, PocketIdApi, pocket_id_url};
use super::store::Layout;
use crate::device::{self, DeviceIdentity};
use crate::pocket_id::GATEWAY_CLIENT;
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Paths the gateway keeps for itself on protected sites.
pub const RESERVED: &str = "/oauth2/";
const SESSION_COOKIE: &str = "__Host-oasys-session";
/// Ties a sign-in to the browser that started it.
const BROWSER_COOKIE: &str = "__Host-oasys-browser";
const SESSION_LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);
/// Time to sign in, creating a passkey included.
const START_LIFETIME: Duration = Duration::from_secs(15 * 60);
const CODE_LIFETIME: Duration = Duration::from_secs(60);
/// Anyone can start a sign-in: the oldest ones make room.
const MAX_STARTS: usize = 1000;

/// Someone who signed in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    /// Account in Pocket ID, or the address of the certificate if no account has it.
    pub id: String,
    pub username: String,
    pub email: String,
}

/// An account of Pocket ID.
pub struct Listed {
    pub person: Person,
    pub disabled: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Session {
    host: String,
    /// The same for every session that comes from one sign-in.
    sign_in: String,
    person: Person,
    /// Serial number of the certificate, for a device.
    device: Option<String>,
    expires: i64,
}

/// A sign-in on its way.
struct Start {
    at: Instant,
    host: String,
    /// With its port, when the browser did not use the usual one.
    authority: String,
    path: String,
    browser: String,
    passkey: Option<Passkey>,
    grant: Option<Grant>,
}

struct Passkey {
    browser: String,
    nonce: String,
    verifier: String,
}

struct Grant {
    at: Instant,
    code: String,
    session: Session,
}

#[derive(Default)]
struct State {
    /// By fingerprint of their token.
    sessions: HashMap<String, Session>,
    starts: HashMap<String, Start>,
    accounts: Vec<Listed>,
    api: Option<Arc<PocketIdApi>>,
}

pub struct Portal {
    paths: OasysPaths,
    file: PathBuf,
    state: Mutex<State>,
}

/// What becomes of a request to a protected site.
pub enum Access {
    Allowed(Person),
    Answered(Response<String>),
}

fn token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn fingerprint(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token))
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
}

/// The application never sees the cookies of the gateway: it could use them elsewhere.
pub fn hide_cookies(headers: &mut HeaderMap) {
    let kept = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|pair| {
            let name = pair.split(|byte| *byte == b'=').next().unwrap_or_default();
            !name.is_empty()
                && name != SESSION_COOKIE.as_bytes()
                && name != BROWSER_COOKIE.as_bytes()
        })
        .collect::<Vec<_>>()
        .join(&b"; "[..]);
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_bytes(&kept)
    {
        headers.insert(header::COOKIE, value);
    }
}

fn set_cookie(response: &mut Response<String>, name: &str, value: &str, lifetime: Duration) {
    let cookie = format!(
        "{name}={value}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax",
        lifetime.as_secs()
    );
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

fn answer(status: StatusCode, content_type: &'static str, body: String) -> Response<String> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    for (name, value) in [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

fn text(status: StatusCode, body: &str) -> Response<String> {
    answer(status, "text/plain; charset=utf-8", format!("{body}\n"))
}

fn redirect(location: &str) -> Response<String> {
    let mut response = text(StatusCode::FOUND, "");
    match HeaderValue::from_str(location) {
        Ok(location) => {
            response.headers_mut().insert(header::LOCATION, location);
            response
        }
        Err(_) => text(StatusCode::BAD_REQUEST, "Oasys : adresse invalide."),
    }
}

fn escape(text: &str) -> String {
    text.chars().fold(String::new(), |mut escaped, c| {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            c => escaped.push(c),
        }
        escaped
    })
}

/// A page with a sentence and links, by address and label.
fn page(
    status: StatusCode,
    title: &str,
    sentence: &str,
    links: &[(&str, &str)],
) -> Response<String> {
    let links = links
        .iter()
        .map(|(address, label)| format!("<a href=\"{}\">{}</a>", escape(address), escape(label)))
        .collect::<String>();
    let body = format!(
        r#"<!doctype html>
<html lang="fr">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>{title} · Oasys</title>
<style>
:root {{ color-scheme: light dark; font: 16px/1.5 system-ui; }}
body {{ min-height: 100vh; margin: 0; display: grid; place-items: center; }}
main {{ box-sizing: border-box; width: min(24rem, 100%); padding: 1.5rem; }}
h1 {{ margin: 0 0 .5rem; font-size: 1.5rem; }}
p {{ margin: 0 0 1.5rem; }}
a {{ display: block; margin-top: .75rem; padding: .75rem 1rem; border: 1px solid;
  border-radius: .5rem; color: inherit; text-align: center; text-decoration: none; }}
a:hover, a:focus-visible {{ background: CanvasText; color: Canvas; }}
</style>
<main>
<h1>{title}</h1>
<p>{sentence}</p>
{links}
</main>
</html>"#,
        title = escape(title),
        sentence = escape(sentence),
    );
    answer(status, "text/html; charset=utf-8", body)
}

fn expired(link: &str) -> Response<String> {
    page(
        StatusCode::BAD_REQUEST,
        "Connexion interrompue",
        "Elle a expiré, ou elle a commencé dans un autre navigateur.",
        &[(link, "Recommencer")],
    )
}

/// A browser that opens a page can be sent to the sign-in.
fn is_navigation<B>(request: &Request<B>) -> bool {
    matches!(*request.method(), Method::GET | Method::HEAD)
        && request
            .headers()
            .get(header::ACCEPT)
            .and_then(|accepted| accepted.to_str().ok())
            .is_some_and(|accepted| accepted.contains("text/html"))
}

fn path_and_query<B>(request: &Request<B>) -> &str {
    request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str())
}

fn parameters<B>(request: &Request<B>) -> HashMap<String, String> {
    Url::parse(&format!(
        "https://{PORTAL_HOST}/?{}",
        request.uri().query().unwrap_or_default()
    ))
    .map(|url| url.query_pairs().into_owned().collect())
    .unwrap_or_default()
}

fn address(path: &str, parameters: &[(&str, &str)]) -> String {
    let base = format!("https://{PORTAL_HOST}{path}");
    Url::parse_with_params(&base, parameters).map_or(base, Into::into)
}

impl Portal {
    pub fn new(paths: &OasysPaths) -> Self {
        let file = Layout::new(paths).sessions();
        let sessions = match fs::read(&file) {
            Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|error| {
                eprintln!("Sessions illisibles, à rouvrir : {error}");
                HashMap::new()
            }),
            Err(error) => {
                if error.kind() != ErrorKind::NotFound {
                    eprintln!("Lecture de {} : {error}", file.display());
                }
                HashMap::new()
            }
        };
        Self {
            paths: paths.clone(),
            file,
            state: Mutex::new(State {
                sessions,
                ..State::default()
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the sessions. Without the file, they only last as long as this gateway.
    fn save(&self, state: &mut State) {
        let now = now();
        state.sessions.retain(|_, session| session.expires > now);
        let written = || -> Result<()> {
            let directory = self.file.parent().context("dossier des sessions")?;
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            file.write_all(&serde_json::to_vec(&state.sessions)?)?;
            file.persist(&self.file)?;
            Ok(())
        };
        if let Err(error) = written() {
            eprintln!("Écriture de {} : {error:#}", self.file.display());
        }
    }

    /// How to reach Pocket ID, while it runs.
    pub(super) fn use_api(&self, api: Option<Arc<PocketIdApi>>) {
        self.state().api = api;
    }

    /// Closes the sessions of the accounts and of the devices that lost their access.
    pub(super) fn update(&self, accounts: Option<Vec<Listed>>) {
        let devices = device::active_serials(&self.paths);
        if let Err(error) = &devices {
            eprintln!("Appareils illisibles : {error:#}");
        }
        let mut state = self.state();
        let known = accounts.is_some();
        if let Some(accounts) = accounts {
            state.accounts = accounts;
        }
        let State {
            sessions, accounts, ..
        } = &mut *state;
        let before = sessions.clone();
        sessions.retain(|_, session| {
            if let (Some(serial), Ok(devices)) = (&session.device, &devices)
                && !devices.contains(serial)
            {
                return false;
            }
            if !known {
                return true;
            }
            let account = accounts
                .iter()
                .find(|account| account.person.id == session.person.id);
            match account {
                Some(account) => {
                    session.person.clone_from(&account.person);
                    !account.disabled
                }
                None => session.device.is_some(),
            }
        });
        if *sessions != before {
            self.save(&mut state);
        }
    }

    fn session(&self, headers: &HeaderMap, host: &str) -> Option<Session> {
        let token = fingerprint(cookie(headers, SESSION_COOKIE)?);
        let session = self.state().sessions.get(&token).cloned()?;
        (session.host == host && session.expires > now()).then_some(session)
    }

    /// A request to a protected site. `authority` is the host as the browser wrote it.
    pub fn admit<B>(&self, request: &Request<B>, host: &str, authority: &str) -> Access {
        let session = self.session(request.headers(), host);
        let path = request.uri().path();
        if let Some(reserved) = path.strip_prefix(RESERVED) {
            return Access::Answered(match (reserved, session) {
                ("callback", _) => self.finish(request, host, authority),
                ("start", _) => {
                    let path = parameters(request).remove("rd");
                    let path = path.filter(|path| path.starts_with('/'));
                    self.begin(request, host, authority, path.as_deref().unwrap_or("/"))
                }
                ("sign_out", session) => self.sign_out(session.as_ref()),
                ("auth", Some(_)) => text(StatusCode::ACCEPTED, "Connecté."),
                ("userinfo", Some(session)) => answer(
                    StatusCode::OK,
                    "application/json",
                    json!({
                        "user": session.person.id,
                        "email": session.person.email,
                        "preferredUsername": session.person.username,
                    })
                    .to_string(),
                ),
                ("auth" | "userinfo", None) => {
                    text(StatusCode::UNAUTHORIZED, "Oasys : connexion requise.")
                }
                _ => text(StatusCode::NOT_FOUND, "Oasys : page inconnue."),
            });
        }
        match session {
            Some(session) => Access::Allowed(session.person),
            None if is_navigation(request) => {
                Access::Answered(self.begin(request, host, authority, path_and_query(request)))
            }
            None => Access::Answered(text(
                StatusCode::UNAUTHORIZED,
                &format!(
                    "Oasys : connexion requise (ouvre https://{authority} dans un navigateur)."
                ),
            )),
        }
    }

    /// Sends the browser to the sign-in, for it to come back to `path`.
    fn begin<B>(
        &self,
        request: &Request<B>,
        host: &str,
        authority: &str,
        path: &str,
    ) -> Response<String> {
        // The same one for the pages opened together, such as the tabs of a restored window.
        let browser = cookie(request.headers(), BROWSER_COOKIE)
            .map_or_else(token, |browser| browser.to_string());
        let id = token();
        let start = Start {
            at: Instant::now(),
            host: host.into(),
            authority: authority.into(),
            path: path.into(),
            browser: fingerprint(&browser),
            passkey: None,
            grant: None,
        };
        let starts = &mut self.state().starts;
        starts.retain(|_, start| start.at.elapsed() < START_LIFETIME);
        if starts.len() >= MAX_STARTS {
            let oldest = starts.iter().min_by_key(|(_, start)| start.at);
            if let Some(oldest) = oldest.map(|(id, _)| id.clone()) {
                starts.remove(&oldest);
            }
        }
        starts.insert(id.clone(), start);
        let mut response = redirect(&address("/start", &[("state", &id)]));
        set_cookie(&mut response, BROWSER_COOKIE, &browser, START_LIFETIME);
        response
    }

    /// The browser is back on its site, with a code to exchange for a session.
    fn finish<B>(&self, request: &Request<B>, host: &str, authority: &str) -> Response<String> {
        let link = format!("https://{authority}/");
        let mut parameters = parameters(request);
        let (Some(id), Some(code), Some(browser)) = (
            parameters.remove("state"),
            parameters.remove("code"),
            cookie(request.headers(), BROWSER_COOKIE),
        ) else {
            return expired(&link);
        };
        let mut state = self.state();
        let valid = state.starts.get(&id).is_some_and(|start| {
            start.host == host
                && start.browser == fingerprint(browser)
                && start.grant.as_ref().is_some_and(|grant| {
                    grant.code == fingerprint(&code) && grant.at.elapsed() < CODE_LIFETIME
                })
        });
        let start = if valid {
            state.starts.remove(&id)
        } else {
            None
        };
        let Some((start, grant)) = start.and_then(|mut start| {
            let grant = start.grant.take()?;
            Some((start, grant))
        }) else {
            return expired(&link);
        };
        // Signed out in the meantime, or the account lost its access.
        let still_open = |session: &Session| session.sign_in == grant.session.sign_in;
        if !state.sessions.values().any(still_open) {
            return expired(&link);
        }
        let mut response = redirect(&format!("https://{}{}", start.authority, start.path));
        let session = Session {
            host: host.into(),
            ..grant.session
        };
        self.open(&mut state, session, &mut response);
        response
    }

    fn open(&self, state: &mut State, session: Session, response: &mut Response<String>) {
        let token = token();
        let left = Duration::from_secs((session.expires - now()).max(0) as u64);
        set_cookie(response, SESSION_COOKIE, &token, left);
        state.sessions.insert(fingerprint(&token), session);
        self.save(state);
    }

    /// Closes the sessions of the same sign-in, on every site.
    fn sign_out(&self, session: Option<&Session>) -> Response<String> {
        if let Some(session) = session {
            let mut state = self.state();
            state
                .sessions
                .retain(|_, other| other.sign_in != session.sign_in);
            self.save(&mut state);
        }
        let mut response = page(
            StatusCode::OK,
            "Déconnecté",
            "Les sites ouverts depuis ce navigateur sont fermés.",
            &[],
        );
        set_cookie(&mut response, SESSION_COOKIE, "", Duration::ZERO);
        response
    }

    /// A request to `sso.oasys`, from a connection that presented the certificate of `device`.
    pub async fn answer<B>(
        &self,
        request: &Request<B>,
        device: Option<&DeviceIdentity>,
    ) -> Response<String> {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            return text(StatusCode::METHOD_NOT_ALLOWED, "Oasys : méthode refusée.");
        }
        let session = self.session(request.headers(), PORTAL_HOST);
        let mut parameters = parameters(request);
        let id = parameters.remove("state").unwrap_or_default();
        match request.uri().path() {
            "/" => match session {
                Some(session) => page(
                    StatusCode::OK,
                    "Connecté",
                    &format!("Tu es {}.", session.person.username),
                    &[("/sign_out", "Se déconnecter")],
                ),
                None => page(
                    StatusCode::OK,
                    "Oasys",
                    "Ouvre le site voulu : il t'enverra ici si besoin.",
                    &[],
                ),
            },
            "/sign_out" => self.sign_out(session.as_ref()),
            "/start" => {
                if !self.state().starts.contains_key(&id) {
                    return expired("/");
                }
                match session {
                    Some(session) => self.grant(&id, session),
                    None if self.paths.device_ca_cert().exists() => page(
                        StatusCode::OK,
                        "Connexion",
                        "Choisis comment prouver qui tu es.",
                        &[
                            (&address("/passkey", &[("state", &id)]), "Passkey"),
                            (&address("/device", &[("state", &id)]), "Cet appareil"),
                        ],
                    ),
                    None => redirect(&address("/passkey", &[("state", &id)])),
                }
            }
            "/passkey" => self.ask_passkey(request.headers(), &id),
            "/callback" => {
                self.signed_with_passkey(request.headers(), &id, &parameters)
                    .await
            }
            "/device" => self.sign_with_device(&id, device),
            _ => text(StatusCode::NOT_FOUND, "Oasys : page inconnue."),
        }
    }

    /// Gives the site a code for this session.
    fn grant(&self, id: &str, session: Session) -> Response<String> {
        let code = token();
        let mut state = self.state();
        let Some(start) = state.starts.get_mut(id) else {
            return expired("/");
        };
        start.grant = Some(Grant {
            at: Instant::now(),
            code: fingerprint(&code),
            session,
        });
        let base = format!("https://{}{RESERVED}callback", start.authority);
        match Url::parse_with_params(&base, [("state", id), ("code", &code)]) {
            Ok(url) => redirect(url.as_str()),
            Err(_) => expired("/"),
        }
    }

    fn ask_passkey(&self, headers: &HeaderMap, id: &str) -> Response<String> {
        let browser =
            cookie(headers, BROWSER_COOKIE).map_or_else(token, |browser| browser.to_string());
        let (nonce, verifier) = (token(), token());
        let challenge = fingerprint(&verifier);
        let mut state = self.state();
        let Some(start) = state.starts.get_mut(id) else {
            return expired("/");
        };
        start.passkey = Some(Passkey {
            browser: fingerprint(&browser),
            nonce: nonce.clone(),
            verifier,
        });
        let asked = Url::parse_with_params(
            &format!("{}/authorize", pocket_id_url()),
            [
                ("response_type", "code"),
                ("client_id", GATEWAY_CLIENT.id),
                ("redirect_uri", &callback()),
                ("scope", "openid"),
                ("state", id),
                ("nonce", &nonce),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ],
        );
        let Ok(asked) = asked else {
            return expired("/");
        };
        let mut response = redirect(asked.as_str());
        set_cookie(&mut response, BROWSER_COOKIE, &browser, START_LIFETIME);
        response
    }

    async fn signed_with_passkey(
        &self,
        headers: &HeaderMap,
        id: &str,
        parameters: &HashMap<String, String>,
    ) -> Response<String> {
        let (passkey, api) = {
            let mut state = self.state();
            let browser = cookie(headers, BROWSER_COOKIE).map(fingerprint);
            let passkey = state.starts.get_mut(id).and_then(|start| {
                start
                    .passkey
                    .take_if(|passkey| Some(&passkey.browser) == browser.as_ref())
            });
            (passkey, state.api.clone())
        };
        let Some(passkey) = passkey else {
            return expired("/");
        };
        let retry = address("/start", &[("state", id)]);
        let Some(code) = parameters.get("code") else {
            return page(
                StatusCode::FORBIDDEN,
                "Connexion refusée",
                "Pocket ID n'a pas confirmé ton identité.",
                &[(&retry, "Recommencer")],
            );
        };
        let person = async {
            let api = api.context("Pocket ID est arrêté")?;
            let account = api.redeem(code, &passkey.verifier, &passkey.nonce).await?;
            // An account created a moment ago has not been listed yet.
            self.update(Some(api.verify().await?.0));
            self.account(|person| person.id == account)
                .context("compte inconnu ou désactivé")
        };
        match person.await {
            Ok(person) => self.sign_in(id, person, None),
            Err(error) => {
                eprintln!("Connexion par passkey : {error:#}");
                page(
                    StatusCode::BAD_GATEWAY,
                    "Connexion impossible",
                    &format!("{error}."),
                    &[(&retry, "Recommencer")],
                )
            }
        }
    }

    /// The first account that matches, unless it is disabled.
    fn account(&self, matches: impl Fn(&Person) -> bool) -> Option<Person> {
        let state = self.state();
        let account = state.accounts.iter().find(|a| matches(&a.person))?;
        (!account.disabled).then(|| account.person.clone())
    }

    fn sign_with_device(&self, id: &str, device: Option<&DeviceIdentity>) -> Response<String> {
        let Some(device) = device else {
            return text(
                StatusCode::FORBIDDEN,
                "Oasys : ce navigateur n'a présenté aucun certificat d'appareil.\n\n\
                 1. Appareil pas encore inscrit : `oasys device enroll --email <adresse>`, puis les \
                 commandes `security` affichées.\n\
                 2. Appareil déjà inscrit : quitte complètement le navigateur (⌘Q) et rouvre-le. Il \
                 garde en mémoire l'absence de certificat jusqu'à son redémarrage.\n\
                 3. Recommence la connexion depuis le début et choisis « Cet appareil ».",
            );
        };
        let same = |person: &Person| person.email.eq_ignore_ascii_case(&device.email);
        let has_account = self.state().accounts.iter().any(|a| same(&a.person));
        let person = match self.account(same) {
            Some(person) => person,
            None if has_account => {
                return text(StatusCode::FORBIDDEN, "Oasys : ce compte est désactivé.");
            }
            None => Person {
                id: device.email.clone(),
                username: device.name.clone(),
                email: device.email.clone(),
            },
        };
        self.sign_in(id, person, Some(device.serial.clone()))
    }

    fn sign_in(&self, id: &str, person: Person, device: Option<String>) -> Response<String> {
        let session = Session {
            host: PORTAL_HOST.into(),
            sign_in: token(),
            person,
            device,
            expires: now() + SESSION_LIFETIME.as_secs() as i64,
        };
        let mut response = self.grant(id, session.clone());
        if response.status() == StatusCode::FOUND {
            self.open(&mut self.state(), session, &mut response);
        }
        response
    }
}

/// Where Pocket ID sends people back.
pub fn callback() -> String {
    format!("https://{PORTAL_HOST}/callback")
}

/// Account an identity token is about. It comes straight from Pocket ID, over a connection that
/// checked its certificate: its signature would prove nothing more (OpenID Connect, 3.1.3.7).
pub fn account_of(identity: &str, nonce: &str) -> Result<String> {
    let claims = identity
        .split('.')
        .nth(1)
        .and_then(|claims| URL_SAFE_NO_PAD.decode(claims).ok())
        .context("identité illisible")?;
    let claims = serde_json::from_slice::<Value>(&claims)?;
    let audience = match &claims["aud"] {
        Value::Array(audience) => audience.iter().any(|client| client == GATEWAY_CLIENT.id),
        client => client == GATEWAY_CLIENT.id,
    };
    if claims["iss"] != pocket_id_url()
        || !audience
        || claims["nonce"] != nonce
        || claims["exp"]
            .as_i64()
            .is_none_or(|expires| expires <= now())
    {
        bail!("identité refusée");
    }
    claims["sub"]
        .as_str()
        .map(String::from)
        .context("identité sans compte")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "admin.demo.test";

    /// A browser, which keeps the cookies of each host.
    struct Browser<'a> {
        portal: &'a Portal,
        cookies: HashMap<(String, String), String>,
    }

    impl Browser<'_> {
        fn request(&self, url: &str) -> (Request<()>, String) {
            let url = Url::parse(url).unwrap();
            let host = url.host_str().unwrap().to_string();
            let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
            let mut request = Request::builder().uri(path).header("accept", "text/html");
            for ((_, name), value) in self.cookies.iter().filter(|((h, _), _)| *h == host) {
                request = request.header("cookie", format!("{name}={value}"));
            }
            (request.body(()).unwrap(), host)
        }

        fn keep(&mut self, host: &str, response: &Response<String>) {
            for cookie in response.headers().get_all("set-cookie") {
                let cookie = cookie.to_str().unwrap();
                assert!(cookie.ends_with("; Secure; HttpOnly; SameSite=Lax"));
                let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
                let key = (host.to_string(), name.to_string());
                self.cookies.insert(key, value.to_string());
            }
        }

        /// Who the site sees, or where the browser is sent.
        fn visit(&mut self, url: &str) -> Result<Person, Box<Response<String>>> {
            let (request, host) = self.request(url);
            match self.portal.admit(&request, &host, &host) {
                Access::Allowed(person) => Ok(person),
                Access::Answered(response) => {
                    self.keep(&host, &response);
                    Err(Box::new(response))
                }
            }
        }

        async fn sign_in_page(
            &mut self,
            url: &str,
            device: Option<&DeviceIdentity>,
        ) -> Response<String> {
            let (request, host) = self.request(url);
            assert_eq!(host, PORTAL_HOST);
            let response = self.portal.answer(&request, device).await;
            self.keep(&host, &response);
            response
        }
    }

    fn browser(portal: &Portal) -> Browser<'_> {
        Browser {
            portal,
            cookies: HashMap::new(),
        }
    }

    fn location(response: &Response<String>) -> String {
        assert_eq!(response.status(), StatusCode::FOUND, "{}", response.body());
        response.headers()["location"].to_str().unwrap().into()
    }

    fn portal(home: &tempfile::TempDir) -> (Portal, DeviceIdentity) {
        let paths = OasysPaths {
            root: home.path().into(),
        };
        fs::create_dir_all(Layout::new(&paths).sessions().parent().unwrap()).unwrap();
        let record = device::enroll(&paths, "mac", "ada@mail.oasys")
            .unwrap()
            .record;
        let identity = DeviceIdentity {
            email: record.email,
            name: record.name,
            serial: device::normal_serial(&record.serial),
        };
        (Portal::new(&paths), identity)
    }

    fn ada(disabled: bool) -> Option<Vec<Listed>> {
        Some(vec![Listed {
            person: Person {
                id: "1".into(),
                username: "ada".into(),
                email: "ada@mail.oasys".into(),
            },
            disabled,
        }])
    }

    /// Signs in with the certificate, and returns the address that opens the site.
    async fn come_back(browser: &mut Browser<'_>, device: &DeviceIdentity) -> String {
        let start = location(&browser.visit(&format!("https://{SITE}/a?b=c")).unwrap_err());
        let choice = browser.sign_in_page(&start, Some(device)).await;
        assert!(choice.body().contains("Cet appareil"));
        let device_page = start.replace("/start", "/device");
        location(&browser.sign_in_page(&device_page, Some(device)).await)
    }

    #[tokio::test]
    async fn one_sign_in_opens_every_site() {
        let home = tempfile::tempdir().unwrap();
        let (portal, device) = portal(&home);
        portal.update(ada(false));
        let mut browser = browser(&portal);
        let back = come_back(&mut browser, &device).await;
        let landed = browser.visit(&back).unwrap_err();
        assert_eq!(location(&landed), format!("https://{SITE}/a?b=c"));
        let person = browser.visit(&format!("https://{SITE}/")).unwrap();
        assert_eq!((person.id.as_str(), person.username.as_str()), ("1", "ada"));

        let start = location(&browser.visit("https://other.demo.test/").unwrap_err());
        let back = location(&browser.sign_in_page(&start, None).await);
        location(&browser.visit(&back).unwrap_err());
        assert!(browser.visit("https://other.demo.test/").is_ok());

        // Another gateway opens the same sessions, and signing out closes them all.
        let next = Portal::new(&portal.paths);
        browser.portal = &next;
        assert!(browser.visit(&format!("https://{SITE}/")).is_ok());
        let stolen = browser.cookies.clone();
        browser
            .visit(&format!("https://{SITE}{RESERVED}sign_out"))
            .unwrap_err();
        browser.cookies = stolen;
        assert!(browser.visit("https://other.demo.test/").is_err());
        assert!(browser.visit(&format!("https://{SITE}/")).is_err());
    }

    #[tokio::test]
    async fn a_code_only_serves_once_to_the_browser_that_left() {
        let home = tempfile::tempdir().unwrap();
        let (portal, device) = portal(&home);
        let mut victim = browser(&portal);
        let back = come_back(&mut victim, &device).await;
        let mut attacker = browser(&portal);
        attacker.visit(&format!("https://{SITE}/")).unwrap_err();
        let refused = attacker.visit(&back).unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        // Nor on another site.
        let elsewhere = back.replace(SITE, "other.demo.test");
        let cookie = victim.cookies[&(SITE.to_string(), BROWSER_COOKIE.to_string())].clone();
        let key = ("other.demo.test".to_string(), BROWSER_COOKIE.to_string());
        victim.cookies.insert(key, cookie);
        let refused = victim.visit(&elsewhere).unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

        location(&victim.visit(&back).unwrap_err());
        let again = victim.visit(&back).unwrap_err();
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_passkey_answer_only_serves_the_browser_that_asked() {
        let home = tempfile::tempdir().unwrap();
        let (portal, _) = portal(&home);
        let mut attacker = browser(&portal);
        let start = location(&attacker.visit(&format!("https://{SITE}/")).unwrap_err());
        let asked = location(
            &attacker
                .sign_in_page(&start.replace("/start", "/passkey"), None)
                .await,
        );
        assert!(asked.starts_with("https://passkey.oasys/authorize?response_type=code"));
        assert!(asked.contains("code_challenge_method=S256") && asked.contains("nonce="));
        let answer = start.replace("/start", "/callback") + "&code=x";
        let refused = browser(&portal).sign_in_page(&answer, None).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        // The right browser goes further: Pocket ID does not run here.
        let failed = attacker.sign_in_page(&answer, None).await;
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        let replayed = attacker.sign_in_page(&answer, None).await;
        assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_lost_access_closes_the_sessions() {
        let site = format!("https://{SITE}/");
        let home = tempfile::tempdir().unwrap();
        let (portal, device) = portal(&home);
        portal.update(ada(false));
        let mut browser = browser(&portal);
        let back = come_back(&mut browser, &device).await;
        browser.visit(&back).unwrap_err();
        // Pocket ID that does not answer closes nothing.
        portal.update(None);
        assert!(browser.visit(&site).is_ok());
        portal.update(ada(true));
        let start = location(&browser.visit(&site).unwrap_err());
        let page = start.replace("/start", "/device");
        let refused = browser.sign_in_page(&page, Some(&device)).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);

        portal.update(ada(false));
        let back = come_back(&mut browser, &device).await;
        browser.visit(&back).unwrap_err();
        assert!(browser.visit(&site).is_ok());
        device::revoke(&portal.paths, "mac").unwrap();
        portal.update(None);
        assert!(browser.visit(&site).is_err());
    }

    #[test]
    fn only_a_page_is_sent_to_the_sign_in() {
        let home = tempfile::tempdir().unwrap();
        let (portal, _) = portal(&home);
        let call = Request::builder().uri("/api").body(()).unwrap();
        let Access::Answered(refused) = portal.admit(&call, SITE, SITE) else {
            panic!("no session yet");
        };
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        assert!(portal.state().starts.is_empty());
    }

    #[test]
    fn the_application_does_not_see_the_cookies_of_the_gateway() {
        let mut headers = HeaderMap::new();
        headers.append("cookie", "a=1; __Host-oasys-session=x".parse().unwrap());
        headers.append("cookie", "__Host-oasys-browser=y;b=2".parse().unwrap());
        hide_cookies(&mut headers);
        let cookies = headers.get_all("cookie").iter().collect::<Vec<_>>();
        assert_eq!(cookies, ["a=1; b=2"]);
    }

    #[test]
    fn an_identity_is_for_this_gateway_and_this_sign_in() {
        let identity = |claims: Value| {
            let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
            account_of(&format!("e30.{claims}.x"), "n")
        };
        let valid = json!({
            "iss": "https://passkey.oasys", "aud": ["oasys"], "nonce": "n",
            "exp": now() + 60, "sub": "1"
        });
        assert_eq!(identity(valid.clone()).unwrap(), "1");
        for (claim, value) in [
            ("iss", json!("https://id.oasys")),
            ("aud", json!(["dex"])),
            ("nonce", json!("m")),
            ("exp", json!(now() - 1)),
        ] {
            let mut claims = valid.clone();
            claims[claim] = value;
            assert!(identity(claims).is_err(), "{claim}");
        }
    }
}
