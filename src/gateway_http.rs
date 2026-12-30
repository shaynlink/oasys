//! Couche HTTP du gateway : reverse proxy par hôte (HTTP/1.1, HTTP/2, websockets).
//!
//! - Les en-têtes d'identité envoyés par le client sont toujours retirés : seuls le gateway
//!   (certificat d'appareil) et oauth2-proxy (forward-auth) les posent.
//! - Route `oasys.dev/auth: sso` : chaque requête est soumise à `/oauth2/auth` d'oauth2-proxy ;
//!   un navigateur non connecté est renvoyé vers sa page de connexion.
//! - Route native `sso = true` : le gateway tient lui-même les sessions (`Portal`) et sert
//!   `sso.oasys`.
//! - Route `oasys.dev/device-identity: "true"` : le certificat d'appareil vérifié pendant la
//!   poignée de main TLS est transmis au connecteur `authproxy` de Dex, sous des noms d'en-têtes
//!   secrets (`device::DeviceHeaders`) qu'un pod joignant Dex directement ne connaît pas.
//! - Route `oasys.dev/backend-protocol: https` : l'application sert elle-même du TLS (Dex,
//!   Pocket ID, joints aussi en https dans le cluster) ; le gateway vérifie son certificat
//!   contre la Root CA Oasys.
//! - Le port HTTP ne fait que rediriger vers HTTPS.

use crate::device::{DeviceHeaders, DeviceIdentity};
use crate::engine::native::{Access, Person, Portal, hide_cookies};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub type Body = BoxBody<Bytes, hyper::Error>;

/// Contrôle d'accès d'une route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    /// L'application gère elle-même l'authentification (ou n'en a pas besoin).
    #[default]
    Open,
    /// Session oauth2-proxy exigée (forward-auth), jugée à cette adresse. Sans adresse, rien ne
    /// passe : une application protégée n'est jamais servie sans SSO.
    Sso(Option<SocketAddr>),
    /// Session exigée, tenue par le gateway lui-même.
    Portal,
    /// Site de connexion du gateway : rien n'est relayé.
    SignIn,
}

/// Une route active : adresse locale du port-forward et règles d'accès.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub addr: SocketAddr,
    pub auth: AuthMode,
    pub device_identity: bool,
    /// L'upstream parle TLS (certificat émis par la Root CA Oasys pour l'hôte public).
    pub tls_upstream: bool,
    /// Plusieurs machines répondent, une par connexion : aucune connexion n'est gardée.
    pub balanced: bool,
}

/// Ce que le gateway sait de la connexion d'où vient la requête.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub tls: bool,
    pub peer: SocketAddr,
    pub device: Option<DeviceIdentity>,
}

pub type RouteTable = Arc<RwLock<HashMap<String, Route>>>;

/// En-têtes d'identité : jamais acceptés du client.
const IDENTITY_HEADERS: &[&str] = &[
    "x-remote-user",
    "x-remote-user-id",
    "x-remote-user-name",
    "x-remote-user-email",
    "x-remote-group",
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-groups",
    "x-auth-request-preferred-username",
    "x-auth-request-access-token",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-forwarded-preferred-username",
    "x-forwarded-access-token",
];

/// En-têtes de saut (RFC 9110 §7.6.1), propres à chaque connexion.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// En-têtes d'oauth2-proxy (`set-xauthrequest`) relayés à l'application.
const SSO_IDENTITY: &[(&str, &str)] = &[
    ("x-auth-request-user", "x-forwarded-user"),
    ("x-auth-request-email", "x-forwarded-email"),
    ("x-auth-request-groups", "x-forwarded-groups"),
    (
        "x-auth-request-preferred-username",
        "x-forwarded-preferred-username",
    ),
];

#[derive(Clone)]
pub struct Proxy {
    routes: RouteTable,
    client: Client<HttpConnector, Body>,
    /// Ouvre une connexion par requête.
    one_shot: Client<HttpConnector, Body>,
    /// Client TLS des upstreams https : Root CA Oasys seule.
    upstream_tls: Option<TlsConnector>,
    /// Noms secrets des en-têtes d'identité d'appareil (connecteur `authproxy` de Dex).
    device_headers: Option<DeviceHeaders>,
    portal: Arc<Portal>,
    https_port: u16,
}

fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn text(status: StatusCode, body: String) -> Response<Body> {
    let mut resp = Response::new(full(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn sso_unavailable() -> Response<Body> {
    text(
        StatusCode::SERVICE_UNAVAILABLE,
        "Oasys Gateway : SSO indisponible (oauth2-proxy n'est pas déployé ou démarre).\n".into(),
    )
}

/// Retour de Dex pour « Cet appareil » : le seul chemin où le certificat client est indispensable.
fn needs_device_certificate(path: &str) -> bool {
    path == "/dex/callback/device"
}

/// Remplace l'erreur 500 de Dex quand le navigateur n'a présenté aucun certificat client.
fn device_certificate_missing() -> Response<Body> {
    text(
        StatusCode::FORBIDDEN,
        "Oasys : ce navigateur n'a présenté aucun certificat d'appareil.\n\n\
         1. Appareil pas encore inscrit : `oasys device enroll --email <adresse>`, puis les \
         commandes `security` affichées.\n\
         2. Appareil déjà inscrit : quitte complètement le navigateur (⌘Q) et rouvre-le. Il garde \
         en mémoire l'absence de certificat jusqu'à son redémarrage.\n\
         3. Recommence la connexion depuis le début et choisis « Cet appareil ».\n"
            .into(),
    )
}

fn redirect(status: StatusCode, location: &str) -> Response<Body> {
    let mut resp = Response::new(empty());
    *resp.status_mut() = status;
    if let Ok(value) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, value);
    }
    resp
}

/// Hôte (sans port, en minuscules) et port explicite de la requête.
pub fn request_authority<B>(req: &Request<B>) -> Option<(String, Option<u16>)> {
    let raw = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_string)
        })?;
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (h, p.parse().ok()),
        _ => (raw.as_str(), None),
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some((host, port))
}

fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", |pq| pq.as_str())
}

/// Port à garder dans les URL publiques : aucun derrière la redirection pf (443), sinon celui
/// par lequel le client est arrivé.
fn public_port_suffix(port: Option<u16>) -> String {
    match port {
        Some(443) | None => String::new(),
        Some(p) => format!(":{p}"),
    }
}

/// Retire les en-têtes de saut, y compris ceux que nomme `Connection`.
fn strip_hop_by_hop(headers: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in listed {
        if !(keep_upgrade && name == header::UPGRADE) {
            headers.remove(name);
        }
    }
    for name in HOP_BY_HOP {
        if keep_upgrade && (*name == "connection" || *name == "upgrade") {
            continue;
        }
        headers.remove(*name);
    }
}

fn strip_identity(headers: &mut HeaderMap) {
    for name in IDENTITY_HEADERS {
        headers.remove(*name);
    }
    let forged: Vec<HeaderName> = headers
        .keys()
        .filter(|name| DeviceHeaders::is_device_header(name.as_str()))
        .cloned()
        .collect();
    for name in forged {
        headers.remove(name);
    }
}

fn is_upgrade<B>(req: &Request<B>) -> bool {
    req.headers().contains_key(header::UPGRADE)
        && req
            .headers()
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
}

/// Navigation d'un navigateur : on peut la rediriger vers la page de connexion.
fn is_navigation<B>(req: &Request<B>) -> bool {
    (req.method() == Method::GET || req.method() == Method::HEAD)
        && req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/html"))
}

fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), v);
    }
}

/// En-têtes d'identité d'une personne connectée, les mêmes qu'avec oauth2-proxy.
fn name_person(headers: &mut HeaderMap, person: &Person) {
    for (names, value) in [
        (["x-auth-request-user", "x-forwarded-user"], &person.id),
        (["x-auth-request-email", "x-forwarded-email"], &person.email),
        (
            [
                "x-auth-request-preferred-username",
                "x-forwarded-preferred-username",
            ],
            &person.username,
        ),
    ] {
        for name in names {
            set(headers, name, value);
        }
    }
}

/// Résultat du forward-auth.
enum SsoDecision {
    /// Session valide : en-têtes d'identité pour l'application, cookies rafraîchis.
    Allow {
        identity: Vec<(&'static str, HeaderValue)>,
        set_cookies: Vec<HeaderValue>,
    },
    Deny(Response<Body>),
}

impl Proxy {
    /// `root_ca_pem` : Root CA Oasys, seule autorité acceptée des upstreams https.
    pub fn new(
        routes: RouteTable,
        https_port: u16,
        root_ca_pem: Option<&str>,
        device_headers: Option<DeviceHeaders>,
        portal: Arc<Portal>,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(std::time::Duration::from_secs(5)));
        let client = Client::builder(TokioExecutor::new()).build(connector.clone());
        let one_shot = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(connector);
        let upstream_tls = root_ca_pem.and_then(upstream_tls_connector);
        Self {
            routes,
            client,
            one_shot,
            upstream_tls,
            device_headers,
            portal,
            https_port,
        }
    }

    /// Envoie une requête à un upstream : HTTP clair (connexions gardées, sauf si plusieurs
    /// machines répondent) ou TLS (connexion dédiée, nom vérifié = hôte public).
    async fn send(
        &self,
        mut req: Request<Body>,
        route: &Route,
        host: &str,
    ) -> Result<Response<Incoming>, String> {
        if !route.tls_upstream {
            let client = if route.balanced {
                &self.one_shot
            } else {
                &self.client
            };
            return client.request(req).await.map_err(|e| e.to_string());
        }
        let connector = self
            .upstream_tls
            .as_ref()
            .ok_or("Root CA Oasys introuvable pour l'upstream https")?;
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(route.addr)
            .await
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(conn.with_upgrades());
        // Forme d'origine : la connexion est déjà ouverte vers l'upstream.
        let origin: Uri = path_and_query(req.uri())
            .parse()
            .map_err(|e: http::uri::InvalidUri| e.to_string())?;
        *req.uri_mut() = origin;
        sender.send_request(req).await.map_err(|e| e.to_string())
    }

    fn route(&self, host: &str) -> Option<Route> {
        self.routes.read().ok()?.get(host).cloned()
    }

    /// Hôte demandant un certificat d'appareil (SNI) : seules les routes qui le consomment, pour
    /// que les navigateurs ne proposent pas de certificat ailleurs.
    pub fn wants_device_identity(&self, host: &str) -> bool {
        self.route(host).is_some_and(|r| r.device_identity)
    }

    pub async fn handle(&self, req: Request<Incoming>, conn: ConnInfo) -> Response<Body> {
        let Some((host, port)) = request_authority(&req) else {
            return text(
                StatusCode::BAD_REQUEST,
                "Oasys Gateway : en-tête Host absent.\n".into(),
            );
        };
        if !conn.tls {
            let port = match port {
                Some(80) | None => None,
                Some(_) => Some(self.https_port),
            };
            let location = format!(
                "https://{host}{}{}",
                public_port_suffix(port),
                path_and_query(req.uri())
            );
            return redirect(StatusCode::PERMANENT_REDIRECT, &location);
        }
        let Some(route) = self.route(&host) else {
            let known = self
                .routes
                .read()
                .map(|m| {
                    let mut hosts: Vec<_> = m.keys().cloned().collect();
                    hosts.sort();
                    hosts.join(", ")
                })
                .unwrap_or_default();
            return text(
                StatusCode::BAD_GATEWAY,
                format!("Oasys Gateway : route inconnue ({host}).\nRoutes actives : {known}\n"),
            );
        };

        let mut req = req;
        strip_identity(req.headers_mut());

        match route.auth {
            AuthMode::SignIn => {
                let response = self.portal.answer(&req, conn.device.as_ref()).await;
                return response.map(full);
            }
            AuthMode::Portal => {
                let authority = format!("{host}{}", public_port_suffix(port));
                match self.portal.admit(&req, &host, &authority) {
                    Access::Allowed(person) => {
                        hide_cookies(req.headers_mut());
                        name_person(req.headers_mut(), &person);
                    }
                    Access::Answered(response) => return response.map(full),
                }
            }
            AuthMode::Open | AuthMode::Sso(_) => {}
        }

        // Session oauth2-proxy propre à chaque hôte : un cookie sur `.<tld>` est refusé par les
        // navigateurs (TLD non public), donc `/oauth2/*` est servi sur l'hôte protégé lui-même.
        let mut set_cookies = Vec::new();
        if let AuthMode::Sso(judge) = route.auth {
            let Some(judge) = judge else {
                return sso_unavailable();
            };
            let judge = Route {
                addr: judge,
                auth: AuthMode::Open,
                device_identity: false,
                tls_upstream: false,
                balanced: false,
            };
            if req.uri().path().starts_with("/oauth2/") {
                return self.forward(req, &host, &judge, conn.peer).await;
            }
            match self.forward_auth(&req, &judge, &host, port).await {
                SsoDecision::Allow {
                    identity,
                    set_cookies: cookies,
                } => {
                    for (name, value) in identity {
                        req.headers_mut()
                            .insert(HeaderName::from_static(name), value);
                    }
                    set_cookies = cookies;
                }
                SsoDecision::Deny(resp) => return resp,
            }
        }
        if route.device_identity
            && conn.device.is_none()
            && needs_device_certificate(req.uri().path())
        {
            return device_certificate_missing();
        }
        if route.device_identity
            && let (Some(device), Some(names)) = (&conn.device, &self.device_headers)
        {
            let headers = req.headers_mut();
            for (name, value) in [
                (&names.user_id, &device.email),
                (&names.user, &device.email),
                (&names.email, &device.email),
                (&names.name, &device.name),
            ] {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    headers.insert(name, value);
                }
            }
        }

        let mut resp = self.forward(req, &host, &route, conn.peer).await;
        for cookie in set_cookies {
            resp.headers_mut().append(header::SET_COOKIE, cookie);
        }
        resp
    }

    /// Soumet la requête à `/oauth2/auth` d'oauth2-proxy (cookie de session ou jeton porteur).
    async fn forward_auth(
        &self,
        req: &Request<Incoming>,
        judge: &Route,
        host: &str,
        port: Option<u16>,
    ) -> SsoDecision {
        // L'hôte d'origine : le cookie de session est propre à cet hôte.
        let mut check = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{}/oauth2/auth", judge.addr))
            .header(header::HOST, host)
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", host)
            .header("x-forwarded-uri", path_and_query(req.uri()));
        for name in [header::COOKIE, header::AUTHORIZATION] {
            for value in req.headers().get_all(&name) {
                check = check.header(&name, value);
            }
        }
        let Ok(check) = check.body(empty()) else {
            return SsoDecision::Deny(text(
                StatusCode::BAD_REQUEST,
                "Oasys Gateway : requête invalide.\n".into(),
            ));
        };
        let resp = match self.send(check, judge, host).await {
            Ok(resp) => resp,
            Err(_) => {
                return SsoDecision::Deny(text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Oasys Gateway : SSO injoignable (oauth2-proxy démarre).\n".into(),
                ));
            }
        };
        let set_cookies: Vec<HeaderValue> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        match resp.status() {
            s if s.is_success() => SsoDecision::Allow {
                identity: SSO_IDENTITY
                    .iter()
                    .flat_map(|(from, to)| {
                        resp.headers()
                            .get(*from)
                            .map(|v| [(*from, v.clone()), (*to, v.clone())])
                    })
                    .flatten()
                    .collect(),
                set_cookies,
            },
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN if is_navigation(req) => {
                let start = format!(
                    "https://{host}{}/oauth2/start?rd={}",
                    public_port_suffix(port),
                    url_encode(path_and_query(req.uri()))
                );
                let mut deny = redirect(StatusCode::FOUND, &start);
                for cookie in set_cookies {
                    deny.headers_mut().append(header::SET_COOKIE, cookie);
                }
                SsoDecision::Deny(deny)
            }
            s @ (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => SsoDecision::Deny(text(
                s,
                format!(
                    "Oasys Gateway : connexion requise (ouvre https://{host} dans un navigateur).\n"
                ),
            )),
            other => SsoDecision::Deny(text(
                StatusCode::BAD_GATEWAY,
                format!("Oasys Gateway : réponse inattendue du SSO ({other}).\n"),
            )),
        }
    }

    async fn forward(
        &self,
        mut req: Request<Incoming>,
        host: &str,
        route: &Route,
        peer: SocketAddr,
    ) -> Response<Body> {
        let upgrade = is_upgrade(&req);
        let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
        let (mut parts, body) = req.into_parts();
        strip_hop_by_hop(&mut parts.headers, upgrade);
        let Ok(uri) = format!("http://{}{}", route.addr, path_and_query(&parts.uri)).parse() else {
            return text(
                StatusCode::BAD_REQUEST,
                "Oasys Gateway : URI invalide.\n".into(),
            );
        };
        parts.uri = uri;
        // Le port-forward parle HTTP/1.1, quelle que soit la version côté navigateur.
        parts.version = http::Version::HTTP_11;
        set(&mut parts.headers, "host", host);
        set(&mut parts.headers, "x-forwarded-host", host);
        set(&mut parts.headers, "x-forwarded-proto", "https");
        set(
            &mut parts.headers,
            "x-forwarded-for",
            &peer.ip().to_string(),
        );
        let upstream_req = Request::from_parts(parts, body.boxed());

        let mut resp = match self.send(upstream_req, route, host).await {
            Ok(resp) => resp,
            Err(_) => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Oasys Gateway : upstream en cours de démarrage (port-forward non prêt).\n"
                        .into(),
                );
            }
        };
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(client_upgrade) = client_upgrade else {
                return text(
                    StatusCode::BAD_GATEWAY,
                    "Oasys Gateway : changement de protocole non demandé.\n".into(),
                );
            };
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            tokio::spawn(async move {
                if let (Ok(client), Ok(upstream)) = (client_upgrade.await, upstream_upgrade.await) {
                    let mut client = TokioIo::new(client);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
            let (parts, _) = resp.into_parts();
            return Response::from_parts(parts, empty());
        }
        let (mut parts, body) = resp.into_parts();
        strip_hop_by_hop(&mut parts.headers, false);
        Response::from_parts(parts, body.boxed())
    }
}

fn upstream_tls_connector(root_ca_pem: &str) -> Option<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    for block in pem::parse_many(root_ca_pem).ok()? {
        if block.tag() == "CERTIFICATE" {
            roots
                .add(rustls_pki_types::CertificateDer::from(
                    block.into_contents(),
                ))
                .ok()?;
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .ok()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Some(TlsConnector::from(Arc::new(config)))
}

/// Encodage d'URL (RFC 3986, caractères non réservés conservés).
pub fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_comes_from_uri_or_host_header() {
        let req = Request::builder()
            .uri("/x")
            .header(header::HOST, "Grafana.Oasys:8443")
            .body(())
            .unwrap();
        assert_eq!(
            request_authority(&req),
            Some(("grafana.oasys".into(), Some(8443)))
        );
        let h2 = Request::builder()
            .uri("https://headlamp.oasys/c/main")
            .body(())
            .unwrap();
        assert_eq!(
            request_authority(&h2),
            Some(("headlamp.oasys".into(), None))
        );
    }

    #[test]
    fn client_identity_headers_and_hop_by_hop_are_removed() {
        let mut headers = HeaderMap::new();
        headers.insert("x-remote-user", HeaderValue::from_static("mallory"));
        headers.insert(
            "x-oasys-device-guess-user",
            HeaderValue::from_static("mallory"),
        );
        headers.insert("x-forwarded-email", HeaderValue::from_static("m@x"));
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, x-private"),
        );
        headers.insert("x-private", HeaderValue::from_static("1"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        headers.insert("accept", HeaderValue::from_static("*/*"));
        strip_identity(&mut headers);
        strip_hop_by_hop(&mut headers, true);
        assert!(!headers.contains_key("x-remote-user"));
        assert!(!headers.contains_key("x-oasys-device-guess-user"));
        assert!(!headers.contains_key("x-forwarded-email"));
        assert!(!headers.contains_key("x-private"));
        assert!(headers.contains_key("upgrade"), "gardé pour un websocket");
        assert!(headers.contains_key("accept"));
        strip_hop_by_hop(&mut headers, false);
        assert!(!headers.contains_key("upgrade"));
        assert!(!headers.contains_key("connection"));
    }

    #[test]
    fn only_the_device_callback_requires_a_certificate() {
        assert!(needs_device_certificate("/dex/callback/device"));
        // Session Dex existante, passkey et device code : sans certificat.
        for path in [
            "/dex/auth/device",
            "/dex/callback",
            "/dex/device/callback",
            "/dex/device",
        ] {
            assert!(!needs_device_certificate(path), "{path}");
        }
        assert_eq!(device_certificate_missing().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn redirect_urls_keep_only_non_default_ports() {
        assert_eq!(public_port_suffix(None), "");
        assert_eq!(public_port_suffix(Some(443)), "");
        assert_eq!(public_port_suffix(Some(8443)), ":8443");
        assert_eq!(
            url_encode("https://grafana.oasys/d/x?a=1&b=2"),
            "https%3A%2F%2Fgrafana.oasys%2Fd%2Fx%3Fa%3D1%26b%3D2"
        );
    }

    #[test]
    fn upgrade_and_navigation_are_detected() {
        let ws = Request::builder()
            .header(header::CONNECTION, "keep-alive, Upgrade")
            .header(header::UPGRADE, "websocket")
            .body(())
            .unwrap();
        assert!(is_upgrade(&ws));
        let page = Request::builder()
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .body(())
            .unwrap();
        assert!(is_navigation(&page));
        let api = Request::builder()
            .method(Method::POST)
            .header(header::ACCEPT, "text/html")
            .body(())
            .unwrap();
        assert!(!is_navigation(&api));
    }
}
