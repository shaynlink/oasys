use crate::config::validate_dns_name;
use crate::dns::{DnsStore, serve_dns};
use crate::pki::{init_root_ca, issue_domain_cert};
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRoute {
    pub host: String,
    pub namespace: String,
    pub service: String,
    pub port: u16,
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

type RouteMap = Arc<RwLock<HashMap<String, SocketAddr>>>;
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

        let cert_dir = self.paths.domain_cert_dir(&clean);
        let fullchain_path = cert_dir.join("fullchain.pem");
        let key_path = cert_dir.join("key.pem");

        if !fullchain_path.exists() || !key_path.exists() {
            if !self.paths.root_ca_cert().exists() || !self.paths.root_ca_key().exists() {
                let _ = init_root_ca(&self.paths, false);
            }
            if issue_domain_cert(&self.paths, &clean, &[]).is_err() {
                return None;
            }
        }

        let certified = load_certified_key(&fullchain_path, &key_path).ok()?;
        let arc = Arc::new(certified);
        if let Ok(mut guard) = self.cache.write() {
            guard.insert(clean, Arc::clone(&arc));
        }
        Some(arc)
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

    CertifiedKey::from_der(certs, key_der, &ring::default_provider())
        .map_err(|e| anyhow::anyhow!("Chargement CertifiedKey impossible: {e}"))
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
        let routes: RouteMap = Arc::new(RwLock::new(HashMap::new()));
        let forwards: ForwardMap = Arc::new(Mutex::new(HashMap::new()));

        // Hôtes déjà inscrits au DNS : chaque inscription ouvre la base LiliaDB, trop coûteux
        // pour être refait à chaque tour du réconciliateur.
        let mut registered = HashSet::new();
        sync_routes_once(paths, &routes, &forwards, &mut registered);

        // Background route + port-forward reconciler
        let sync_paths = paths.clone();
        let sync_routes = Arc::clone(&routes);
        let sync_forwards = Arc::clone(&forwards);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                sync_routes_once(&sync_paths, &sync_routes, &sync_forwards, &mut registered);
            }
        });

        let resolver = Arc::new(OasysCertResolver::new(paths.clone()));
        let tls_cfg = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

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
        println!("  HTTP  : http://<host>:{}/", opts.http_port);
        if let Ok(guard) = routes.read() {
            for host in guard.keys() {
                println!("  -> https://{host}:{}", opts.https_port);
            }
        }

        let https_routes = Arc::clone(&routes);
        let https_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = https_listener.accept().await else {
                    continue;
                };
                let acceptor = tls_acceptor.clone();
                let route_tbl = Arc::clone(&https_routes);
                tokio::spawn(async move {
                    if let Ok(mut tls_stream) = acceptor.accept(tcp).await {
                        let sni_host = tls_stream
                            .get_ref()
                            .1
                            .server_name()
                            .map(|s| s.to_ascii_lowercase());
                        let mut first_buf = [0u8; 4096];
                        let n = tls_stream.read(&mut first_buf).await.unwrap_or(0);
                        let host = sni_host.or_else(|| extract_http_host(&first_buf[..n]));
                        proxy_to_upstream(tls_stream, &first_buf[..n], host.as_deref(), &route_tbl)
                            .await;
                    }
                });
            }
        });

        let http_routes = Arc::clone(&routes);
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = http_listener.accept().await else {
                    continue;
                };
                let route_tbl = Arc::clone(&http_routes);
                tokio::spawn(async move {
                    let mut first_buf = [0u8; 4096];
                    let n = tcp.read(&mut first_buf).await.unwrap_or(0);
                    let host = extract_http_host(&first_buf[..n]);
                    proxy_to_upstream(tcp, &first_buf[..n], host.as_deref(), &route_tbl).await;
                });
            }
        });

        tokio::signal::ctrl_c().await?;
        https_task.abort();
        http_task.abort();
        if let Ok(mut guard) = forwards.lock() {
            for (_, mut fwd) in guard.drain() {
                let _ = fwd.child.kill();
            }
        }
        Ok::<(), anyhow::Error>(())
    })
}

fn sync_routes_once(
    paths: &OasysPaths,
    routes: &RouteMap,
    forwards: &ForwardMap,
    registered: &mut HashSet<String>,
) {
    let Ok(discovered) = discover_ingress_routes() else {
        return;
    };

    let mut new_routes = HashMap::new();
    let Ok(mut fwd_guard) = forwards.lock() else {
        return;
    };

    for route in discovered {
        if !registered.contains(&route.host)
            && DnsStore::upsert_to_db(paths, &route.host, "127.0.0.1").is_ok()
        {
            registered.insert(route.host.clone());
        }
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
            new_routes.insert(route.host, addr);
        }
    }

    if let Ok(mut route_guard) = routes.write() {
        *route_guard = new_routes;
    }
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

async fn proxy_to_upstream<S>(
    mut client: S,
    initial_bytes: &[u8],
    host: Option<&str>,
    route_tbl: &RouteMap,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let target_addr = host.and_then(|h| {
        let clean = h.split(':').next().unwrap_or(h).trim().to_ascii_lowercase();
        route_tbl.read().ok().and_then(|m| m.get(&clean).copied())
    });

    let Some(upstream_addr) = target_addr else {
        let known = route_tbl
            .read()
            .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let body = format!(
            "Oasys Gateway: route inconnue ({}).\nRoutes actives: {known}\n",
            host.unwrap_or("<sans Host>")
        );
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    };

    let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
        let body = "Oasys Gateway: upstream en cours de démarrage (port-forward non prêt).\n";
        let resp = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    };

    if !initial_bytes.is_empty() && upstream.write_all(initial_bytes).await.is_err() {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// Extracts the normalized hostname (without port) from an HTTP/1.x request buffer.
pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.lines() {
        if line.is_empty() || line == "\r" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let host = v.trim().split(':').next()?.trim().to_ascii_lowercase();
            return (!host.is_empty()).then_some(host);
        }
    }
    None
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
    fn extracts_host_header_and_loads_generated_tls_cert() {
        let req = b"GET /api/health HTTP/1.1\r\nHost: Grafana.Oasys:8443\r\n\r\n";
        assert_eq!(extract_http_host(req).as_deref(), Some("grafana.oasys"));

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
