use crate::config::validate_dns_name;
use crate::device::DeviceIdentity;
use crate::dns::{DnsStore, serve_dns};
use crate::engine::native::{
    AccountDirectory, Judge, NativeRoutes, NativeTable, PORTAL_HOST, Portal, verify_accounts,
};
use crate::gateway_http::{AuthMode, ConnInfo, Proxy, Route, RouteTable};
use crate::pki::{ensure_domain_cert, init_root_ca};
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs1KeyDer,
    PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::ffi::OsStr;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;

/// Port HTTPS du gateway (443 y est redirigé par pf sur la boucle locale).
pub const GATEWAY_HTTPS_PORT: u16 = 8443;
/// Nouvel essai d'écoute sur la passerelle du réseau des pods (réseau vmnet pas encore créé).
const POD_LISTENER_RETRY: Duration = Duration::from_secs(10);
/// Découverte des routes natives (de simples fichiers) et des Ingress (deux appels à `kubectl`).
const NATIVE_SYNC: Duration = Duration::from_secs(2);
const KUBERNETES_SYNC: Duration = Duration::from_secs(5);
/// Annotation d'Ingress : `sso` place l'application derrière oauth2-proxy (forward-auth).
pub const AUTH_ANNOTATION: &str = "oasys.dev/auth";
/// Annotation d'Ingress : l'application reçoit l'identité du certificat d'appareil (Dex).
pub const DEVICE_IDENTITY_ANNOTATION: &str = "oasys.dev/device-identity";
/// Annotation d'Ingress : cette route est oauth2-proxy, juge du forward-auth.
pub const AUTH_ENDPOINT_ANNOTATION: &str = "oasys.dev/auth-endpoint";
/// Annotation d'Ingress : `https` si l'application sert elle-même du TLS (Root CA Oasys).
pub const BACKEND_PROTOCOL_ANNOTATION: &str = "oasys.dev/backend-protocol";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRoute {
    pub host: String,
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub auth: AuthMode,
    pub device_identity: bool,
    pub auth_endpoint: bool,
    pub tls_upstream: bool,
}

#[derive(Debug, Clone)]
pub struct GatewayOptions {
    pub bind: String,
    pub https_port: u16,
    pub http_port: u16,
    pub with_dns: bool,
    pub dns_port: u16,
    pub metrics_port: u16,
}

struct ManagedForward {
    local_port: u16,
    child: Child,
}

/// Routes de chaque moteur. Une panne de l'un ne touche pas celles de l'autre.
#[derive(Default)]
struct Sources {
    kubernetes: HashMap<String, Route>,
    native: HashMap<String, Route>,
    /// Hôtes déjà inscrits au DNS : chaque inscription ouvre la base LiliaDB, trop coûteux pour
    /// être refait à chaque tour.
    registered: HashSet<String>,
}

struct Publisher {
    paths: OasysPaths,
    https_port: u16,
    routes: RouteTable,
    sources: Mutex<Sources>,
}

impl Publisher {
    /// Remplace les routes d'un moteur, puis publie l'ensemble. Un hôte déclaré des deux côtés
    /// mène au moteur natif : le projet vient d'y passer.
    fn publish(&self, replace: impl FnOnce(&mut Sources)) {
        let Ok(mut sources) = self.sources.lock() else {
            return;
        };
        replace(&mut sources);
        let mut merged = sources.kubernetes.clone();
        merged.extend(sources.native.clone());
        for host in merged.keys() {
            if !sources.registered.contains(host)
                && DnsStore::upsert_to_db(&self.paths, host, "127.0.0.1").is_ok()
            {
                println!("  -> https://{host}:{}", self.https_port);
                sources.registered.insert(host.clone());
            }
        }
        if let Ok(mut routes) = self.routes.write() {
            *routes = merged;
        }
    }

    fn sync_native(
        &self,
        native: &mut NativeRoutes,
        directory: &watch::Sender<Option<AccountDirectory>>,
    ) {
        match native.sync() {
            Ok(NativeTable {
                routes,
                judge,
                accounts,
            }) => {
                let routes = routes
                    .into_iter()
                    .map(|(addr, route)| {
                        let spec = route.spec;
                        let auth = match judge {
                            Some(Judge::Gateway) if spec.sso => AuthMode::Portal,
                            Some(Judge::Gateway) if route.host == PORTAL_HOST => AuthMode::SignIn,
                            Some(Judge::Proxy(judge)) if spec.sso => AuthMode::Sso(Some(judge)),
                            None if spec.sso => AuthMode::Sso(None),
                            _ => AuthMode::Open,
                        };
                        let target = Route {
                            addr,
                            auth,
                            device_identity: spec.device_identity,
                            tls_upstream: spec.tls,
                            balanced: route.balanced,
                        };
                        (route.host, target)
                    })
                    .collect();
                self.publish(|sources| sources.native = routes);
                directory.send_if_modified(|current| {
                    let changed = *current != accounts;
                    *current = accounts;
                    changed
                });
            }
            Err(error) => eprintln!("Routes du moteur natif : {error:#}"),
        }
    }
}

type ForwardMap = Arc<Mutex<HashMap<(String, String, u16), ManagedForward>>>;

#[derive(Debug)]
struct OasysCertResolver {
    paths: OasysPaths,
    cache: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl OasysCertResolver {
    fn new(paths: OasysPaths) -> Self {
        Self {
            paths,
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn load_or_issue(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if validate_dns_name(&clean).is_err() {
            return None;
        }

        if let Ok(guard) = self.cache.read()
            && let Some(found) = guard.get(&clean)
        {
            return Some(Arc::clone(found));
        }

        let certified = match self.certificate(&clean) {
            Ok(certified) => certified,
            Err(error) => {
                eprintln!("Certificat de {clean} : {error:#}");
                return None;
            }
        };
        let arc = Arc::new(certified);
        if let Ok(mut guard) = self.cache.write() {
            guard.insert(clean, Arc::clone(&arc));
        }
        Some(arc)
    }

    fn certificate(&self, host: &str) -> Result<CertifiedKey> {
        ensure_domain_cert(&self.paths, host, &[])?;
        let dir = self.paths.domain_cert_dir(host);
        load_certified_key(&dir.join("fullchain.pem"), &dir.join("key.pem"))
    }
}

impl ResolvesServerCert for OasysCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        self.load_or_issue(sni)
    }
}

fn load_certified_key(
    fullchain_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<CertifiedKey> {
    let cert_raw = fs::read_to_string(fullchain_path)?;
    let key_raw = fs::read_to_string(key_path)?;

    let certs: Vec<CertificateDer<'static>> = pem::parse_many(&cert_raw)?
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.into_contents()))
        .collect();

    let key_pem = pem::parse(&key_raw)?;
    let key_der = match key_pem.tag() {
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pem.into_contents())),
        "RSA PRIVATE KEY" => {
            PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key_pem.into_contents()))
        }
        "EC PRIVATE KEY" => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key_pem.into_contents())),
        other => anyhow::bail!("Format de clé privée non supporté: {other}"),
    };

    CertifiedKey::from_der(certs, key_der, &aws_lc_rs::default_provider())
        .map_err(|e| anyhow::anyhow!("Chargement CertifiedKey impossible: {e}"))
}

/// Configurations TLS du gateway. Le certificat d'appareil (CA « Appareils », facultatif) n'est
/// demandé qu'aux hôtes qui en consomment l'identité : ailleurs, le navigateur ne propose rien.
struct GatewayTls {
    plain: Arc<ServerConfig>,
    /// Configuration avec certificat d'appareil et dates de la CA et de la CRL qui l'ont produite.
    device: RwLock<Option<(SystemTime, SystemTime, Arc<ServerConfig>)>>,
    resolver: Arc<OasysCertResolver>,
    device_ca: PathBuf,
    device_crl: PathBuf,
}

type DeviceTrust = (RootCertStore, Vec<CertificateRevocationListDer<'static>>);

impl GatewayTls {
    fn new(paths: &OasysPaths) -> Result<Self> {
        let resolver = Arc::new(OasysCertResolver::new(paths.clone()));
        Ok(Self {
            plain: Arc::new(Self::config(&resolver, None)?),
            device: RwLock::new(None),
            resolver,
            device_ca: paths.device_ca_cert(),
            device_crl: paths.device_ca_crl(),
        })
    }

    fn config(
        resolver: &Arc<OasysCertResolver>,
        device_trust: Option<DeviceTrust>,
    ) -> Result<ServerConfig> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?;
        let mut config = match device_trust {
            // Révocation vérifiée pour le certificat de l'appareil (la CA n'a pas de CRL parente).
            Some((roots, crls)) => builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .with_crls(crls)
                    .only_check_end_entity_revocation()
                    .allow_unauthenticated()
                    .build()
                    .context("vérificateur des certificats d'appareil")?,
            ),
            None => builder.with_no_client_auth(),
        }
        .with_cert_resolver(Arc::clone(resolver) as Arc<dyn ResolvesServerCert>);
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }

    /// Configuration avec certificat d'appareil, construite dès que la CA et sa CRL existent
    /// (`oasys device enroll`) et reconstruite quand l'une change (`oasys device revoke`).
    fn device(&self) -> Option<Arc<ServerConfig>> {
        let modified = |path: &PathBuf| fs::metadata(path).and_then(|m| m.modified()).ok();
        let (ca_at, crl_at) = (modified(&self.device_ca)?, modified(&self.device_crl)?);
        if let Some((ca, crl, config)) = self.device.read().ok()?.as_ref()
            && *ca == ca_at
            && *crl == crl_at
        {
            return Some(Arc::clone(config));
        }
        let mut roots = RootCertStore::empty();
        for block in pem::parse_many(fs::read_to_string(&self.device_ca).ok()?).ok()? {
            if block.tag() == "CERTIFICATE" {
                roots
                    .add(CertificateDer::from(block.into_contents()))
                    .ok()?;
            }
        }
        let crls = pem::parse_many(fs::read_to_string(&self.device_crl).ok()?)
            .ok()?
            .into_iter()
            .filter(|block| block.tag() == "X509 CRL")
            .map(|block| CertificateRevocationListDer::from(block.into_contents()))
            .collect();
        let config = match Self::config(&self.resolver, Some((roots, crls))) {
            Ok(config) => Arc::new(config),
            Err(e) => {
                eprintln!("Gateway : certificats d'appareil désactivés ({e:#})");
                return None;
            }
        };
        if let Ok(mut slot) = self.device.write() {
            *slot = Some((ca_at, crl_at, Arc::clone(&config)));
        }
        Some(config)
    }
}

/// Identité d'un certificat d'appareil (déjà vérifié par rustls) : e-mail du SAN, sinon CN.
fn device_identity(der: &[u8]) -> Option<DeviceIdentity> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)?;
    let email = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|san| {
            san.value.general_names.iter().find_map(|n| match n {
                x509_parser::extensions::GeneralName::RFC822Name(email) => {
                    Some((*email).to_string())
                }
                _ => None,
            })
        })
        .unwrap_or_else(|| name.clone());
    let serial = crate::device::normal_serial(&hex::encode(cert.raw_serial()));
    Some(DeviceIdentity {
        email,
        name,
        serial,
    })
}

async fn serve_http_conn<I>(io: I, proxy: Proxy, conn: ConnInfo)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        let proxy = proxy.clone();
        let conn = conn.clone();
        async move { Ok::<_, Infallible>(proxy.handle(req, conn).await) }
    });
    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, service)
        .await;
}

async fn serve_tls_conn(tcp: TcpStream, peer: SocketAddr, tls: Arc<GatewayTls>, proxy: Proxy) {
    let Ok(start) = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await else {
        return;
    };
    let wants_device = start
        .client_hello()
        .server_name()
        .is_some_and(|sni| proxy.wants_device_identity(&sni.to_ascii_lowercase()));
    let config = wants_device
        .then(|| tls.device())
        .flatten()
        .unwrap_or_else(|| Arc::clone(&tls.plain));
    let Ok(stream) = start.into_stream(config).await else {
        return;
    };
    let device = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(|cert| device_identity(cert.as_ref()));
    let conn = ConnInfo {
        tls: true,
        peer,
        device,
    };
    serve_http_conn(TokioIo::new(stream), proxy, conn).await;
}

/// Discovers Ingress routes across all Kubernetes namespaces via `kubectl`.
pub fn discover_ingress_routes() -> Result<Vec<IngressRoute>> {
    let ing_out = Command::new("kubectl")
        .args(["get", "ingress", "-A", "-o", "json"])
        .output()
        .context("Exécution de `kubectl get ingress -A -o json` impossible")?;
    if !ing_out.status.success() {
        anyhow::bail!(
            "`kubectl get ingress` a échoué: {}",
            String::from_utf8_lossy(&ing_out.stderr).trim()
        );
    }

    let svc_out = Command::new("kubectl")
        .args(["get", "svc", "-A", "-o", "json"])
        .output()
        .ok();

    let svc_ports = svc_out
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .map(|v| parse_service_named_ports(&v))
        .unwrap_or_default();

    let ing_json: Value = serde_json::from_slice(&ing_out.stdout)?;
    Ok(parse_ingress_list(&ing_json, &svc_ports))
}

/// Parses Kubernetes `ServiceList` JSON into `(namespace, service, port_name) -> port_number`.
pub fn parse_service_named_ports(svc_list: &Value) -> HashMap<(String, String, String), u16> {
    let mut map = HashMap::new();
    let Some(items) = svc_list.get("items").and_then(Value::as_array) else {
        return map;
    };
    for svc in items {
        let Some(ns) = svc.pointer("/metadata/namespace").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = svc.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        let Some(ports) = svc.pointer("/spec/ports").and_then(Value::as_array) else {
            continue;
        };
        for p in ports {
            if let (Some(pname), Some(num)) = (
                p.get("name").and_then(Value::as_str),
                p.get("port").and_then(Value::as_u64),
            ) && let Ok(port_u16) = u16::try_from(num)
            {
                map.insert(
                    (ns.to_string(), name.to_string(), pname.to_string()),
                    port_u16,
                );
            }
        }
    }
    map
}

/// Parses Kubernetes `IngressList` JSON into sorted `IngressRoute` entries.
pub fn parse_ingress_list(
    ing_list: &Value,
    svc_named_ports: &HashMap<(String, String, String), u16>,
) -> Vec<IngressRoute> {
    let mut out = BTreeMap::new();
    let Some(items) = ing_list.get("items").and_then(Value::as_array) else {
        return Vec::new();
    };
    for ing in items {
        let Some(ns) = ing.pointer("/metadata/namespace").and_then(Value::as_str) else {
            continue;
        };
        let annotation = |key: &str| {
            ing.pointer("/metadata/annotations")
                .and_then(|a| a.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
        };
        let auth = match annotation(AUTH_ANNOTATION) {
            Some("sso") => AuthMode::Sso(None),
            _ => AuthMode::Open,
        };
        let device_identity = annotation(DEVICE_IDENTITY_ANNOTATION) == Some("true");
        let auth_endpoint = annotation(AUTH_ENDPOINT_ANNOTATION) == Some("true");
        let tls_upstream = annotation(BACKEND_PROTOCOL_ANNOTATION) == Some("https");
        let Some(rules) = ing.pointer("/spec/rules").and_then(Value::as_array) else {
            continue;
        };
        for rule in rules {
            let Some(host) = rule.get("host").and_then(Value::as_str) else {
                continue;
            };
            let Some(paths) = rule.pointer("/http/paths").and_then(Value::as_array) else {
                continue;
            };
            for path in paths {
                let Some(svc_name) = path
                    .pointer("/backend/service/name")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let port = if let Some(num) = path
                    .pointer("/backend/service/port/number")
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                {
                    num
                } else if let Some(pname) = path
                    .pointer("/backend/service/port/name")
                    .and_then(Value::as_str)
                    && let Some(&resolved) = svc_named_ports.get(&(
                        ns.to_string(),
                        svc_name.to_string(),
                        pname.to_string(),
                    ))
                {
                    resolved
                } else {
                    continue;
                };

                let clean_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if validate_dns_name(&clean_host).is_ok() {
                    out.entry(clean_host.clone()).or_insert(IngressRoute {
                        host: clean_host,
                        namespace: ns.to_string(),
                        service: svc_name.to_string(),
                        port,
                        auth,
                        device_identity,
                        auth_endpoint,
                        tls_upstream,
                    });
                }
            }
        }
    }
    out.into_values().collect()
}

/// Prints or applies the optional macOS `pfctl` port redirection (443 -> 8443, 80 -> 8080) on `lo0`.
/// Règles rechargées au démarrage par le démon `dev.oasys.pf` (`pf-setup --persist`).
const PF_ANCHOR_FILE: &str = "/etc/pf.anchors/dev.oasys";
const PF_DAEMON_LABEL: &str = "dev.oasys.pf";

/// Démon système lancé une fois au démarrage : charge l'ancre `com.apple/oasys` (déclarée par
/// `/etc/pf.conf`, chargé par `com.apple.pfctl`) et active pf.
pub fn pf_daemon_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{PF_DAEMON_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>/sbin/pfctl -a com.apple/oasys -f {PF_ANCHOR_FILE} &amp;&amp; /sbin/pfctl -E</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
"#
    )
}

fn sudo_write(path: &str, contents: &str, mode: &str) -> Result<()> {
    let mut child = Command::new("sudo")
        .args(["tee", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .with_context(|| format!("écriture de {path}"))?;
    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin.write_all(contents.as_bytes())?;
    }
    if !child.wait()?.success() {
        anyhow::bail!("échec de l'écriture de {path}");
    }
    let chmod = Command::new("sudo").args(["chmod", mode, path]).status()?;
    if !chmod.success() {
        anyhow::bail!("échec de chmod {mode} {path}");
    }
    Ok(())
}

/// Installe l'ancre et le démon `dev.oasys.pf` : la redirection survit au redémarrage.
fn persist_pf_redirect(rules: &str) -> Result<()> {
    let plist = format!("/Library/LaunchDaemons/{PF_DAEMON_LABEL}.plist");
    sudo_write(PF_ANCHOR_FILE, rules, "644")?;
    sudo_write(&plist, &pf_daemon_plist(), "644")?;
    let _ = Command::new("sudo")
        .args(["launchctl", "bootout", &format!("system/{PF_DAEMON_LABEL}")])
        .status();
    let loaded = Command::new("sudo")
        .args(["launchctl", "bootstrap", "system", &plist])
        .status()?;
    if !loaded.success() {
        anyhow::bail!("échec de launchctl bootstrap system {plist}");
    }
    println!("Redirection persistante : {PF_ANCHOR_FILE}, démon {PF_DAEMON_LABEL}");
    Ok(())
}

/// Écoute `https_port` sur la passerelle du réseau des pods dès qu'elle existe, pour la seule VM
/// du control plane ; reprend l'écoute si l'interface disparaît (redémarrage du réseau).
async fn serve_control_plane_listener(https_port: u16, tls: Arc<GatewayTls>, proxy: Proxy) {
    loop {
        let addrs = crate::cri_cluster::pod_network_gateway()
            .and_then(|gw| Ok((gw, crate::cri_cluster::control_plane_address()?)));
        let listener = match addrs {
            Ok((gateway, cp)) => TcpListener::bind((gateway, https_port))
                .await
                .ok()
                .map(|l| (l, cp)),
            Err(_) => None,
        };
        let Some((listener, control_plane)) = listener else {
            tokio::time::sleep(POD_LISTENER_RETRY).await;
            continue;
        };
        loop {
            let Ok((tcp, peer)) = listener.accept().await else {
                break;
            };
            if peer.ip() != std::net::IpAddr::V4(control_plane) {
                continue;
            }
            let _ = tcp.set_nodelay(true);
            tokio::spawn(serve_tls_conn(tcp, peer, Arc::clone(&tls), proxy.clone()));
        }
        tokio::time::sleep(POD_LISTENER_RETRY).await;
    }
}

pub fn setup_pf_redirect(
    https_port: u16,
    http_port: u16,
    persist: bool,
    dry_run: bool,
) -> Result<()> {
    let rules = format!(
        "# Oasys local gateway redirection\nrdr pass on lo0 inet proto tcp from any to 127.0.0.1 port 443 -> 127.0.0.1 port {https_port}\nrdr pass on lo0 inet proto tcp from any to 127.0.0.1 port 80 -> 127.0.0.1 port {http_port}\n"
    );
    if dry_run {
        println!("# Règles pfctl pour accéder aux URLs sans indiquer :{https_port} :");
        print!("{rules}");
        println!("# Application temporaire (jusqu'au reboot):");
        println!("sudo sh -c 'cat <<\"EOF\" | pfctl -a com.apple/oasys -f -\n{rules}EOF'");
        if persist {
            println!(
                "# --persist : {PF_ANCHOR_FILE} et /Library/LaunchDaemons/{PF_DAEMON_LABEL}.plist :"
            );
            print!("{}", pf_daemon_plist());
        }
        return Ok(());
    }
    if persist {
        persist_pf_redirect(&rules)?;
    }

    let mut child = Command::new("sudo")
        .args(["pfctl", "-a", "com.apple/oasys", "-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .context("Exécution de `sudo pfctl` impossible")?;
    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin.write_all(rules.as_bytes())?;
    }
    let status = child.wait()?;
    if !status.success() {
        anyhow::bail!("Échec de configuration pfctl");
    }
    let _ = Command::new("sudo").args(["pfctl", "-e"]).status();
    println!("Redirection pfctl lo0 active: 443 -> {https_port}, 80 -> {http_port}");
    Ok(())
}

/// Starts the Oasys local HTTPS/HTTP reverse-proxy + `kubectl port-forward` supervisor (+ optional embedded DNS).
pub fn serve_gateway(paths: &OasysPaths, opts: &GatewayOptions) -> Result<()> {
    paths.ensure_layout()?;
    if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
        init_root_ca(paths, false)?;
    }

    if opts.with_dns {
        let dns_paths = paths.clone();
        let bind = opts.bind.clone();
        let dns_port = opts.dns_port;
        let metrics_port = opts.metrics_port;
        std::thread::spawn(move || {
            if let Err(e) = serve_dns(&dns_paths, &bind, dns_port, metrics_port) {
                eprintln!("Erreur serveur DNS Oasys: {e}");
            }
        });
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let routes: RouteTable = Arc::new(RwLock::new(HashMap::new()));
        let forwards: ForwardMap = Arc::new(Mutex::new(HashMap::new()));

        let publisher = Arc::new(Publisher {
            paths: paths.clone(),
            https_port: opts.https_port,
            routes: Arc::clone(&routes),
            sources: Mutex::default(),
        });
        let native_publisher = Arc::clone(&publisher);
        let mut native = NativeRoutes::new(paths);
        let (directory, accounts) = watch::channel(None);
        let portal = Arc::new(Portal::new(paths));
        tokio::spawn(verify_accounts(
            paths.clone(),
            accounts,
            Arc::clone(&portal),
        ));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(NATIVE_SYNC);
            loop {
                ticker.tick().await;
                // Lit et écrit des fichiers : les connexions en cours ne doivent pas l'attendre.
                tokio::task::block_in_place(|| {
                    native_publisher.sync_native(&mut native, &directory);
                });
            }
        });
        // À part : `kubectl` peut attendre longtemps un cluster arrêté.
        let sync_forwards = Arc::clone(&forwards);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(KUBERNETES_SYNC);
            loop {
                ticker.tick().await;
                tokio::task::block_in_place(|| {
                    sync_ingress_routes(&publisher, &sync_forwards);
                });
            }
        });

        let tls = Arc::new(GatewayTls::new(paths)?);
        let root_ca = fs::read_to_string(paths.root_ca_cert()).ok();
        let device_headers = crate::device::header_token(paths)
            .map(|token| crate::device::DeviceHeaders::from_token(&token))
            .ok();
        let proxy = Proxy::new(
            Arc::clone(&routes),
            opts.https_port,
            root_ca.as_deref(),
            device_headers,
            portal,
        );

        let https_addr = format!("{}:{}", opts.bind, opts.https_port);
        let http_addr = format!("{}:{}", opts.bind, opts.http_port);
        let https_listener = TcpListener::bind(&https_addr)
            .await
            .with_context(|| format!("Bind HTTPS impossible sur {https_addr}"))?;
        let http_listener = TcpListener::bind(&http_addr)
            .await
            .with_context(|| format!("Bind HTTP impossible sur {http_addr}"))?;

        println!("Oasys Gateway prêt :");
        println!(
            "  HTTPS : https://<host>:{}/ (SNI TLS via Root CA Oasys)",
            opts.https_port
        );
        println!(
            "  HTTP  : http://<host>:{}/ (redirection HTTPS)",
            opts.http_port
        );

        // L'apiserver (VM du control plane) joint Dex par le gateway, sur la passerelle du réseau
        // des pods : seule la VM du control plane y est servie.
        let pod_task = tokio::spawn(serve_control_plane_listener(
            opts.https_port,
            Arc::clone(&tls),
            proxy.clone(),
        ));
        let https_proxy = proxy.clone();
        let https_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = https_listener.accept().await else {
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                tokio::spawn(serve_tls_conn(
                    tcp,
                    peer,
                    Arc::clone(&tls),
                    https_proxy.clone(),
                ));
            }
        });

        let http_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = http_listener.accept().await else {
                    continue;
                };
                let conn = ConnInfo {
                    tls: false,
                    peer,
                    device: None,
                };
                tokio::spawn(serve_http_conn(TokioIo::new(tcp), proxy.clone(), conn));
            }
        });

        tokio::signal::ctrl_c().await?;
        https_task.abort();
        http_task.abort();
        pod_task.abort();
        if let Ok(mut guard) = forwards.lock() {
            for (_, mut fwd) in guard.drain() {
                let _ = fwd.child.kill();
            }
        }
        Ok::<(), anyhow::Error>(())
    })
}

/// `$KUBECONFIG` ne nomme que des fichiers absents : ce Mac n'a pas de cluster. `kubectl`
/// interrogerait alors `localhost:8080`, où peut écouter une tout autre application.
fn without_cluster(kubeconfig: Option<&OsStr>) -> bool {
    kubeconfig.is_some_and(|value| {
        let mut files = std::env::split_paths(value)
            .filter(|path| !path.as_os_str().is_empty())
            .peekable();
        files.peek().is_some() && files.all(|path| !path.exists())
    })
}

fn sync_ingress_routes(publisher: &Publisher, forwards: &ForwardMap) {
    if without_cluster(std::env::var_os("KUBECONFIG").as_deref()) {
        return;
    }
    let Ok(discovered) = discover_ingress_routes() else {
        return;
    };

    let mut new_routes = HashMap::<String, Route>::new();
    let mut judge = None;
    let Ok(mut fwd_guard) = forwards.lock() else {
        return;
    };

    for route in discovered {
        let key = (route.namespace.clone(), route.service.clone(), route.port);

        // Restart port-forward if not yet started or if previous child exited
        let need_spawn = match fwd_guard.get_mut(&key) {
            Some(existing) => existing.child.try_wait().ok().flatten().is_some(),
            None => true,
        };

        if need_spawn
            && let Some(fwd) = spawn_port_forward(&route.namespace, &route.service, route.port)
        {
            fwd_guard.insert(key.clone(), fwd);
        }

        if let Some(fwd) = fwd_guard.get(&key)
            && let Ok(addr) = format!("127.0.0.1:{}", fwd.local_port).parse()
        {
            if route.auth_endpoint {
                judge.get_or_insert(addr);
            }
            new_routes.insert(
                route.host,
                Route {
                    addr,
                    auth: route.auth,
                    device_identity: route.device_identity,
                    tls_upstream: route.tls_upstream,
                    balanced: false,
                },
            );
        }
    }

    for route in new_routes.values_mut() {
        if let AuthMode::Sso(address) = &mut route.auth {
            *address = judge;
        }
    }
    publisher.publish(|sources| sources.kubernetes = new_routes);
}

fn spawn_port_forward(ns: &str, service: &str, target_port: u16) -> Option<ManagedForward> {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    let local_port = probe.local_addr().ok()?.port();
    drop(probe);

    let child = Command::new("kubectl")
        .args([
            "-n",
            ns,
            "port-forward",
            "--address",
            "127.0.0.1",
            &format!("svc/{service}"),
            &format!("{local_port}:{target_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    Some(ManagedForward { local_port, child })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ingress_routes_with_numeric_and_named_ports() {
        let svc_json = serde_json::json!({
            "items": [{
                "metadata": { "namespace": "oasys-observability", "name": "oasys-grafana" },
                "spec": { "ports": [{ "name": "http", "port": 3000 }] }
            }]
        });
        let ing_json = serde_json::json!({
            "items": [
                {
                    "metadata": { "namespace": "oasys-observability", "name": "oasys-grafana" },
                    "spec": {
                        "rules": [{
                            "host": "grafana.oasys",
                            "http": { "paths": [{ "backend": { "service": { "name": "oasys-grafana", "port": { "name": "http" } } } }] }
                        }]
                    }
                },
                {
                    "metadata": { "namespace": "disblock-dev", "name": "oasys-ingress" },
                    "spec": {
                        "rules": [{
                            "host": "api.disblock.oasys",
                            "http": { "paths": [{ "backend": { "service": { "name": "api", "port": { "number": 8080 } } } }] }
                        }]
                    }
                }
            ]
        });

        let named = parse_service_named_ports(&svc_json);
        let routes = parse_ingress_list(&ing_json, &named);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].host, "api.disblock.oasys");
        assert_eq!(routes[0].port, 8080);
        assert_eq!(routes[1].host, "grafana.oasys");
        assert_eq!(routes[1].port, 3000);
    }

    #[test]
    fn a_missing_kubeconfig_means_no_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let present = dir.path().join("kubeconfig");
        std::fs::write(&present, "").unwrap();
        let both = std::env::join_paths([&missing, &present]).unwrap();
        assert!(without_cluster(Some(missing.as_os_str())));
        assert!(!without_cluster(Some(&both)));
        // `kubectl` lit alors ~/.kube/config.
        assert!(!without_cluster(Some(OsStr::new(""))));
        assert!(!without_cluster(None));
    }

    #[test]
    fn native_routes_win_and_give_the_host_back() {
        let home = tempfile::tempdir().unwrap();
        let publisher = Publisher {
            paths: OasysPaths {
                root: home.path().into(),
            },
            https_port: GATEWAY_HTTPS_PORT,
            routes: RouteTable::default(),
            sources: Mutex::default(),
        };
        let to = |hosts: &[&str], port: u16| -> HashMap<String, Route> {
            let route = Route {
                addr: ([127, 0, 0, 1], port).into(),
                auth: AuthMode::Open,
                device_identity: false,
                tls_upstream: false,
                balanced: false,
            };
            let hosts = hosts.iter().map(|host| host.to_string());
            hosts.map(|host| (host, route.clone())).collect()
        };
        let port = |host: &str| publisher.routes.read().unwrap()[host].addr.port();
        publisher.publish(|sources| sources.kubernetes = to(&["a.oasys", "b.oasys"], 1));
        publisher.publish(|sources| sources.native = to(&["a.oasys"], 2));
        assert_eq!((port("a.oasys"), port("b.oasys")), (2, 1));
        publisher.publish(|sources| sources.native.clear());
        assert_eq!(port("a.oasys"), 1);
        let dns = DnsStore::load(&publisher.paths).unwrap();
        assert!(dns.records.contains_key("a.oasys"));
    }

    #[test]
    fn loads_generated_tls_cert() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-gw-cert-{nanos}")),
        };
        let resolver = OasysCertResolver::new(paths.clone());
        let cert = resolver.load_or_issue("grafana.oasys").unwrap();
        assert!(!cert.cert.is_empty());
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn pf_daemon_plist_is_valid_and_runs_once() {
        let plist = super::pf_daemon_plist();
        assert!(!plist.contains("KeepAlive"));
        assert!(plist.contains(
            "pfctl -a com.apple/oasys -f /etc/pf.anchors/dev.oasys &amp;&amp; /sbin/pfctl -E"
        ));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pf.plist");
        std::fs::write(&file, plist).unwrap();
        let lint = std::process::Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&file)
            .output()
            .unwrap();
        assert!(lint.status.success());
    }
}
