use crate::internal_db::{InternalDb, SPACE_PLATFORM_META};
use crate::kube_client::OasysKubeClient;
use crate::platform_shared::{render_zot_config, render_zot_manifests};
use crate::state::{OasysPaths, write_file_ensuring_parent};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

pub const DEFAULT_CACHE_PROXY_BIND: &str = "192.168.64.1";
pub const DEFAULT_CACHE_PROXY_PORT: u16 = 14080;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CacheProxyStats {
    pub hits: u64,
    pub misses: u64,
    pub bytes_from_cache: u64,
    pub bytes_fetched: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedMeta {
    status: u16,
    content_type: String,
    cached_at_epoch_s: u64,
    ttl_seconds: Option<u64>,
}

struct SharedProxyState {
    store_root: PathBuf,
    http: reqwest::Client,
    hits: AtomicU64,
    misses: AtomicU64,
    bytes_from_cache: AtomicU64,
    bytes_fetched: AtomicU64,
    in_flight: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

fn build_upstream_client() -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .pool_max_idle_per_host(32)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(90));
    if let Ok(ca_path) = std::env::var("SSL_CERT_FILE")
        && let Ok(pem) = fs::read(ca_path)
        && let Ok(cert) = reqwest::Certificate::from_pem(&pem)
    {
        builder = builder.add_root_certificate(cert);
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

impl SharedProxyState {
    fn snapshot(&self) -> CacheProxyStats {
        CacheProxyStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            bytes_from_cache: self.bytes_from_cache.load(Ordering::Relaxed),
            bytes_fetched: self.bytes_fetched.load(Ordering::Relaxed),
        }
    }

    async fn lock_key(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.in_flight.lock().await;
        Arc::clone(
            guard
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }
}

/// Handle to an auto-started (or reused) APFS read-through build cache proxy reachable from BuildKit.
pub struct CacheProxyGuard {
    pub endpoint_host: String,
    pub port: u16,
    owned_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    state: Option<Arc<SharedProxyState>>,
}

impl CacheProxyGuard {
    /// Starts an in-process APFS cache proxy on `192.168.64.1:14080` or reuses an active `oasys cache serve`.
    pub fn start_or_reuse(paths: &OasysPaths, enabled: bool) -> Option<Self> {
        if !enabled {
            return None;
        }
        let host = DEFAULT_CACHE_PROXY_BIND;
        let port = DEFAULT_CACHE_PROXY_PORT;
        if probe_proxy_health(host, port) {
            println!(
                ">>> [CACHE PROXY] Réutilisation du proxy APFS actif sur http://{host}:{port}"
            );
            return Some(Self {
                endpoint_host: host.to_string(),
                port,
                owned_shutdown: None,
                state: None,
            });
        }

        let store_root = paths.cache_dir().join("apfs-store");
        if fs::create_dir_all(&store_root).is_err() {
            return None;
        }

        let state = Arc::new(SharedProxyState {
            store_root,
            http: build_upstream_client(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            bytes_from_cache: AtomicU64::new(0),
            bytes_fetched: AtomicU64::new(0),
            in_flight: Mutex::new(HashMap::new()),
        });

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let bind_host = host.to_string();
        let bg_state = Arc::clone(&state);

        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                let _ = ready_tx.send(false);
                return;
            };
            rt.block_on(async move {
                let addr = format!("{bind_host}:{port}");
                let Ok(listener) = TcpListener::bind(&addr).await else {
                    let _ = ready_tx.send(false);
                    return;
                };
                let _ = ready_tx.send(true);
                run_proxy_loop(listener, bg_state, Some(stop_rx)).await;
            });
        });

        if ready_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or(false)
        {
            println!(">>> [CACHE PROXY] Proxy APFS local démarré sur http://{host}:{port}");
            Some(Self {
                endpoint_host: host.to_string(),
                port,
                owned_shutdown: Some(stop_tx),
                state: Some(state),
            })
        } else {
            None
        }
    }

    /// Returns `container build --build-arg` pairs pointing Go, npm/yarn/pnpm, and Grafana plugins to this APFS proxy.
    pub fn build_args(&self) -> Vec<String> {
        let base = format!("http://{}:{}", self.endpoint_host, self.port);
        vec![
            "--build-arg".into(),
            format!("GOPROXY={base}/gomod,https://proxy.golang.org,direct"),
            "--build-arg".into(),
            format!("GOSUMDB=sum.golang.org {base}/sumdb/sum.golang.org"),
            "--build-arg".into(),
            format!("NPM_CONFIG_REGISTRY={base}/npm"),
            "--build-arg".into(),
            format!("YARN_UNSAFE_HTTP_WHITELIST={}", self.endpoint_host),
            "--build-arg".into(),
            format!("GRAFANA_CATALOG_API={base}/grafana-plugins"),
        ]
    }
}

impl Drop for CacheProxyGuard {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            let s = state.snapshot();
            if s.hits + s.misses > 0 {
                println!(
                    ">>> [CACHE PROXY] Session: {} hit(s) ({:.2} MiB depuis APFS), {} miss(es) ({:.2} MiB téléchargés)",
                    s.hits,
                    s.bytes_from_cache as f64 / (1024.0 * 1024.0),
                    s.misses,
                    s.bytes_fetched as f64 / (1024.0 * 1024.0)
                );
            }
        }
        if let Some(tx) = self.owned_shutdown.take() {
            let _ = tx.send(());
        }
    }
}

fn probe_proxy_health(host: &str, port: u16) -> bool {
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(
        &format!("{host}:{port}")
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:14080".parse().unwrap()),
        Duration::from_millis(250),
    ) else {
        return false;
    };
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: oasys-cache\r\nConnection: close\r\n\r\n");
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).contains("200 OK")
}

/// Runs the standalone local APFS read-through build cache proxy (`oasys cache serve`).
pub fn serve_cache_proxy(paths: &OasysPaths, bind: &str, port: u16) -> Result<()> {
    paths.ensure_layout()?;
    let store_root = paths.cache_dir().join("apfs-store");
    fs::create_dir_all(&store_root)?;

    let state = Arc::new(SharedProxyState {
        store_root: store_root.clone(),
        http: build_upstream_client(),
        hits: AtomicU64::new(0),
        misses: AtomicU64::new(0),
        bytes_from_cache: AtomicU64::new(0),
        bytes_fetched: AtomicU64::new(0),
        in_flight: Mutex::new(HashMap::new()),
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let addr = format!("{bind}:{port}");
        let listener = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("Bind cache proxy impossible sur {addr}"))?;
        println!("Oasys APFS Cache Proxy prêt sur http://{addr}/");
        println!("  - Go proxy        : http://{addr}/gomod");
        println!("  - Go sumdb        : http://{addr}/sumdb/sum.golang.org");
        println!("  - npm/pnpm/yarn   : http://{addr}/npm");
        println!("  - Alpine APK      : http://{addr}/apk");
        println!("  - Grafana plugins : http://{addr}/grafana-plugins");
        println!("  - Stockage APFS   : {}", store_root.display());
        run_proxy_loop(listener, state, None).await;
        Ok::<(), anyhow::Error>(())
    })
}

async fn run_proxy_loop(
    listener: TcpListener,
    state: Arc<SharedProxyState>,
    mut stop_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) {
    loop {
        tokio::select! {
            _ = async {
                if let Some(rx) = stop_rx.as_mut() {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            res = listener.accept() => {
                let Ok((socket, _)) = res else { continue; };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_client(socket, st).await;
                });
            }
        }
    }
}

async fn handle_client(mut stream: TcpStream, state: Arc<SharedProxyState>) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return;
            }
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };

        let req_head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        buf.drain(..header_end + 4);

        let mut lines = req_head.lines();
        let Some(req_line) = lines.next() else {
            return;
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let raw_target = parts.next().unwrap_or("/");
        let version = parts.next().unwrap_or("HTTP/1.1");
        if method != "GET" && method != "HEAD" {
            let _ = write_http_response(
                &mut stream,
                405,
                "text/plain",
                b"Method Not Allowed\n",
                false,
                false,
            )
            .await;
            return;
        }

        let mut host_header = format!("{DEFAULT_CACHE_PROXY_BIND}:{DEFAULT_CACHE_PROXY_PORT}");
        let mut extra_headers = Vec::new();
        let mut keep_alive = version != "HTTP/1.0";
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl == "host" && !val.is_empty() {
                    host_header = val.to_string();
                } else if kl == "connection" {
                    if val.eq_ignore_ascii_case("close") {
                        keep_alive = false;
                    } else if val.eq_ignore_ascii_case("keep-alive") {
                        keep_alive = true;
                    }
                } else if matches!(
                    kl.as_str(),
                    "accept" | "grafana-version" | "grafana-os" | "grafana-arch" | "user-agent"
                ) {
                    extra_headers.push((kl, val.to_string()));
                }
            }
        }

        let head_only = method == "HEAD";
        let ok = match raw_target {
            "/healthz" => write_http_response(
                &mut stream,
                200,
                "text/plain",
                b"ok\n",
                head_only,
                keep_alive,
            )
            .await
            .is_ok(),
            "/stats" => {
                let body =
                    serde_json::to_vec_pretty(&state.snapshot()).unwrap_or_else(|_| b"{}".to_vec());
                write_http_response(
                    &mut stream,
                    200,
                    "application/json",
                    &body,
                    head_only,
                    keep_alive,
                )
                .await
                .is_ok()
            }
            _ => {
                if let Some(route) = resolve_cache_route(raw_target, &extra_headers) {
                    serve_cached_upstream(
                        &mut stream,
                        &state,
                        &route,
                        &host_header,
                        &extra_headers,
                        head_only,
                        keep_alive,
                    )
                    .await
                } else {
                    write_http_response(
                        &mut stream,
                        404,
                        "text/plain",
                        b"Unknown cache route\n",
                        head_only,
                        keep_alive,
                    )
                    .await
                    .is_ok()
                }
            }
        };

        if !ok || !keep_alive {
            return;
        }
    }
}

struct CacheRoute {
    bucket: &'static str,
    cache_key: String,
    upstream_url: String,
    ttl_seconds: Option<u64>,
    rewrite_npm_tarballs: bool,
}

fn resolve_cache_route(target: &str, headers: &[(String, String)]) -> Option<CacheRoute> {
    if let Some(rest) = target.strip_prefix("/gomod/") {
        let ttl = if rest.ends_with("/@v/list") || rest.ends_with("/@latest") {
            Some(3600)
        } else {
            None
        };
        return Some(CacheRoute {
            bucket: "gomod",
            cache_key: format!("gomod:{rest}"),
            upstream_url: format!("https://proxy.golang.org/{rest}"),
            ttl_seconds: ttl,
            rewrite_npm_tarballs: false,
        });
    }

    if let Some(rest) = target.strip_prefix("/sumdb/") {
        let ttl = if rest.ends_with("/latest") {
            Some(60)
        } else {
            None
        };
        return Some(CacheRoute {
            bucket: "sumdb",
            cache_key: format!("sumdb:{rest}"),
            upstream_url: format!("https://{rest}"),
            ttl_seconds: ttl,
            rewrite_npm_tarballs: false,
        });
    }

    if let Some(rest) = target.strip_prefix("/npm/") {
        let is_tgz = rest.contains(".tgz");
        return Some(CacheRoute {
            bucket: "npm",
            cache_key: format!("npm:{rest}"),
            upstream_url: format!("https://registry.npmjs.org/{rest}"),
            ttl_seconds: if is_tgz { None } else { Some(3600) },
            rewrite_npm_tarballs: !is_tgz,
        });
    }

    if let Some(rest) = target.strip_prefix("/apk/") {
        let is_index = rest.contains("APKINDEX");
        return Some(CacheRoute {
            bucket: "apk",
            cache_key: format!("apk:{rest}"),
            upstream_url: format!("https://dl-cdn.alpinelinux.org/alpine/{rest}"),
            ttl_seconds: if is_index { Some(3600) } else { None },
            rewrite_npm_tarballs: false,
        });
    }

    if let Some(rest) = target.strip_prefix("/grafana-plugins/") {
        let gf_os = headers
            .iter()
            .find(|(k, _)| k == "grafana-os")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let gf_arch = headers
            .iter()
            .find(|(k, _)| k == "grafana-arch")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let is_download = rest.contains("/download");
        return Some(CacheRoute {
            bucket: "grafana-plugins",
            cache_key: format!("gf:{gf_os}:{gf_arch}:{rest}"),
            upstream_url: format!("https://grafana.com/api/plugins/{rest}"),
            ttl_seconds: if is_download { None } else { Some(3600) },
            rewrite_npm_tarballs: false,
        });
    }

    None
}

async fn serve_cached_upstream(
    stream: &mut TcpStream,
    state: &Arc<SharedProxyState>,
    route: &CacheRoute,
    host_header: &str,
    extra_headers: &[(String, String)],
    head_only: bool,
    keep_alive: bool,
) -> bool {
    let key_hash = sha256_hex(route.cache_key.as_bytes());
    let dir = state.store_root.join(route.bucket).join(&key_hash[..2]);
    let body_path = dir.join(format!("{key_hash}.body"));
    let meta_path = dir.join(format!("{key_hash}.meta.json"));

    if let Some((meta, body)) = try_read_cache(&meta_path, &body_path).await {
        state.hits.fetch_add(1, Ordering::Relaxed);
        state
            .bytes_from_cache
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        let out = maybe_rewrite_npm_body(route, &meta.content_type, host_header, body);
        return write_http_response(
            stream,
            meta.status,
            &meta.content_type,
            &out,
            head_only,
            keep_alive,
        )
        .await
        .is_ok();
    }

    let key_lock = state.lock_key(&key_hash).await;
    let _guard = key_lock.lock().await;

    // Double-check after acquiring per-key lock (single-flight)
    if let Some((meta, body)) = try_read_cache(&meta_path, &body_path).await {
        state.hits.fetch_add(1, Ordering::Relaxed);
        state
            .bytes_from_cache
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        let out = maybe_rewrite_npm_body(route, &meta.content_type, host_header, body);
        return write_http_response(
            stream,
            meta.status,
            &meta.content_type,
            &out,
            head_only,
            keep_alive,
        )
        .await
        .is_ok();
    }

    state.misses.fetch_add(1, Ordering::Relaxed);
    match fetch_upstream_via_http(&state.http, &route.upstream_url, extra_headers).await {
        Ok((status, content_type, body)) => {
            state
                .bytes_fetched
                .fetch_add(body.len() as u64, Ordering::Relaxed);
            let effective_ttl = if status == 200 {
                route.ttl_seconds
            } else if matches!(status, 404 | 410) {
                Some(300)
            } else {
                Some(0)
            };
            if effective_ttl != Some(0) {
                let meta = CachedMeta {
                    status,
                    content_type: content_type.clone(),
                    cached_at_epoch_s: now_epoch_s(),
                    ttl_seconds: effective_ttl,
                };
                let _ = write_cache_atomic(&dir, &meta_path, &body_path, &meta, &body).await;
            }
            let out = maybe_rewrite_npm_body(route, &content_type, host_header, body);
            write_http_response(stream, status, &content_type, &out, head_only, keep_alive)
                .await
                .is_ok()
        }
        Err(err) => {
            let msg = format!("Oasys cache upstream fetch failed: {err}\n");
            write_http_response(
                stream,
                502,
                "text/plain",
                msg.as_bytes(),
                head_only,
                keep_alive,
            )
            .await
            .is_ok()
        }
    }
}

fn maybe_rewrite_npm_body(
    route: &CacheRoute,
    content_type: &str,
    host_header: &str,
    body: Vec<u8>,
) -> Vec<u8> {
    if route.rewrite_npm_tarballs && content_type.contains("json") {
        rewrite_npm_tarball_urls(&body, host_header)
    } else {
        body
    }
}

/// Rewrites upstream `https://registry.npmjs.org/` tarball URLs in npm metadata to route via this proxy.
pub fn rewrite_npm_tarball_urls(body: &[u8], host_header: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    if !text.contains("https://registry.npmjs.org/") {
        return body.to_vec();
    }
    text.replace(
        "https://registry.npmjs.org/",
        &format!("http://{host_header}/npm/"),
    )
    .into_bytes()
}

async fn try_read_cache(meta_path: &Path, body_path: &Path) -> Option<(CachedMeta, Vec<u8>)> {
    let meta_bytes = tokio::fs::read(meta_path).await.ok()?;
    let meta: CachedMeta = serde_json::from_slice(&meta_bytes).ok()?;
    if let Some(ttl) = meta.ttl_seconds
        && now_epoch_s().saturating_sub(meta.cached_at_epoch_s) > ttl
    {
        return None;
    }
    let body = tokio::fs::read(body_path).await.ok()?;
    Some((meta, body))
}

async fn write_cache_atomic(
    dir: &Path,
    meta_path: &Path,
    body_path: &Path,
    meta: &CachedMeta,
    body: &[u8],
) -> Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let body_tmp = dir.join(format!(".tmp.{seq}.body"));
    let meta_tmp = dir.join(format!(".tmp.{seq}.meta"));
    tokio::fs::write(&body_tmp, body).await?;
    let meta_bytes = serde_json::to_vec(meta)?;
    tokio::fs::write(&meta_tmp, &meta_bytes).await?;
    tokio::fs::rename(&body_tmp, body_path).await?;
    tokio::fs::rename(&meta_tmp, meta_path).await?;
    Ok(())
}

async fn fetch_upstream_via_http(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
) -> Result<(u16, String, Vec<u8>)> {
    let mut req = client.get(url);
    for (k, v) in extra_headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {url} impossible"))?;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let body = resp
        .bytes()
        .await
        .with_context(|| format!("Lecture body {url} impossible"))?;
    Ok((status, content_type, body.to_vec()))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    keep_alive: bool,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        502 => "Bad Gateway",
        _ => "Response",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Computes lowercase hex SHA-256 over arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes a deterministic build fingerprint for a stack component (`linux/arm64`).
pub fn compute_build_fingerprint(
    component_id: &str,
    version: &str,
    git_head_sha: Option<&str>,
    containerfile_content: &str,
    upstream_dockerfile: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(component_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(version.as_bytes());
    hasher.update(b"\n");
    hasher.update(git_head_sha.unwrap_or("unknown").as_bytes());
    hasher.update(b"\n");
    hasher.update(if upstream_dockerfile {
        b"upstream".as_slice()
    } else {
        b"custom".as_slice()
    });
    hasher.update(b"\nlinux/arm64\n");
    hasher.update(containerfile_content.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns true when `<source_dir>` is a clean git checkout already pointing at tag `<version>`.
pub fn is_git_tag_checked_out(source_dir: &Path, version: &str) -> bool {
    if !source_dir.join(".git").exists() {
        return false;
    }
    let tag_ref = format!("refs/tags/{version}^{{commit}}");
    let tag_sha = Command::new("git")
        .args([
            "-C",
            &source_dir.display().to_string(),
            "rev-parse",
            "--verify",
            "-q",
            &tag_ref,
        ])
        .output();
    let head_sha = git_head_sha(source_dir);
    match (tag_sha, head_sha) {
        (Ok(out), Some(head)) if out.status.success() => {
            let tag = String::from_utf8_lossy(&out.stdout).trim().to_string();
            !tag.is_empty() && tag == head
        }
        _ => false,
    }
}

/// Reads the current git `HEAD` commit SHA in `<source_dir>`.
pub fn git_head_sha(source_dir: &Path) -> Option<String> {
    if !source_dir.join(".git").exists() {
        return None;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &source_dir.display().to_string(),
            "rev-parse",
            "--verify",
            "-q",
            "HEAD",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!sha.is_empty()).then_some(sha)
}

/// Ensures `.dockerignore` excludes `.git` / `.github` so BuildKit doesn't stream git history over vsock.
pub fn ensure_source_dockerignore(source_dir: &Path, needs_git_history: bool) -> Result<()> {
    if needs_git_history || !source_dir.exists() {
        return Ok(());
    }
    let path = source_dir.join(".dockerignore");
    if !path.exists() {
        fs::write(&path, ".git\n.github\n")?;
        return Ok(());
    }
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let has_git = existing
        .lines()
        .map(str::trim)
        .any(|l| l == ".git" || l == ".git/");
    if !has_git {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str("# Oasys build context cache\n.git\n.github\n");
        fs::write(&path, updated)?;
    }
    Ok(())
}

/// Checks whether `image_tag` exists in the local `apple/container` image store.
pub fn container_image_exists(image_tag: &str) -> bool {
    Command::new("container")
        .args(["image", "inspect", image_tag])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Returns the `kube-system` namespace UID for cluster `<cluster>` (invalidates cluster recreation).
pub fn k8s_cluster_uid(cluster: &str) -> Option<String> {
    OasysKubeClient::connect(Some(cluster))
        .and_then(|client| client.kube_system_uid())
        .ok()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachedBuildState {
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub git_head_sha: Option<String>,
    #[serde(default)]
    pub loaded_clusters: BTreeMap<String, String>,
}

pub struct CachedBuildRequest<'a> {
    pub component_id: &'a str,
    pub display_name: &'a str,
    pub version: &'a str,
    pub image_tag: &'a str,
    pub source_dir: &'a Path,
    pub custom_containerfile: Option<(&'a Path, &'a str)>,
    pub upstream_dockerfile: bool,
    pub needs_git_history: bool,
    pub force: bool,
    pub refresh: bool,
    pub no_cache_proxy: bool,
    pub load_cluster: Option<&'a str>,
    pub commands: Vec<(String, Vec<String>)>,
}

pub struct CachedBuildOutcome {
    pub fingerprint: String,
    pub git_head_sha: Option<String>,
    pub loaded_clusters: BTreeMap<String, String>,
}

fn run_shell_step(bin: &str, args: &[String]) -> Result<()> {
    println!(">>> {bin} {}", args.join(" "));
    let status = Command::new(bin)
        .args(args)
        .status()
        .with_context(|| format!("Exécution impossible: {bin} {}", args.join(" ")))?;
    if !status.success() {
        bail!("Échec de `{bin} {}`", args.join(" "));
    }
    Ok(())
}

/// Runs git sync, fingerprint cache check, APFS-proxied `container build`, and cluster load-image.
pub fn run_cached_build_pipeline(
    paths: &OasysPaths,
    req: CachedBuildRequest<'_>,
    existing: Option<CachedBuildState>,
) -> Result<CachedBuildOutcome> {
    if let Some((cf_path, cf_body)) = req.custom_containerfile {
        write_file_ensuring_parent(cf_path, cf_body)?;
    }
    if let Some(parent) = req.source_dir.parent() {
        fs::create_dir_all(parent)?;
    }

    let git_cmds: Vec<_> = req
        .commands
        .iter()
        .filter(|(bin, _)| bin == "git")
        .cloned()
        .collect();
    let skip_git = !req.refresh && is_git_tag_checked_out(req.source_dir, req.version);
    if skip_git {
        println!(
            ">>> [CACHE HIT] Sources {} ({}) déjà à jour sur {}",
            req.display_name,
            req.version,
            req.source_dir.display()
        );
    } else {
        for (bin, args) in &git_cmds {
            run_shell_step(bin, args)?;
        }
    }

    ensure_source_dockerignore(req.source_dir, req.needs_git_history)?;

    let git_head = git_head_sha(req.source_dir);
    let dockerfile_text = if let Some((_, body)) = req.custom_containerfile {
        body.to_string()
    } else {
        fs::read_to_string(req.source_dir.join("Dockerfile")).unwrap_or_default()
    };
    let fingerprint = compute_build_fingerprint(
        req.component_id,
        req.version,
        git_head.as_deref(),
        &dockerfile_text,
        req.upstream_dockerfile,
    );

    let prev = existing.unwrap_or_default();
    let build_hit = !req.force
        && prev.fingerprint.as_deref() == Some(fingerprint.as_str())
        && container_image_exists(req.image_tag);

    if build_hit {
        println!(
            ">>> [CACHE HIT] Image {} déjà buildée (fp: {}), skip container build",
            req.image_tag,
            &fingerprint[..12]
        );
    } else if let Some((_, build_args_raw)) = req
        .commands
        .iter()
        .find(|(b, a)| b == "container" && a.first().is_some_and(|x| x == "build"))
    {
        let proxy_guard = CacheProxyGuard::start_or_reuse(paths, !req.no_cache_proxy);
        let mut final_args = build_args_raw.clone();
        if !req.upstream_dockerfile
            && let Some(proxy) = &proxy_guard
            && let Some(ctx_dir) = final_args.pop()
        {
            final_args.extend(proxy.build_args());
            final_args.push(ctx_dir);
        }
        run_shell_step("container", &final_args)?;
    }

    let mut loaded_clusters = prev.loaded_clusters;
    if let Some(cluster) = req.load_cluster
        && let Some((_, load_args)) = req.commands.iter().find(|(b, a)| {
            b == "container" && a.len() >= 2 && a[0] == "k8s" && a[1] == "load-image"
        })
    {
        let cluster_uid = k8s_cluster_uid(cluster).unwrap_or_else(|| "unknown".into());
        let marker = format!("{fingerprint}@{cluster_uid}");
        if !req.force && loaded_clusters.get(cluster).map(String::as_str) == Some(marker.as_str()) {
            println!(
                ">>> [CACHE HIT] Image {} déjà chargée dans cluster {}",
                req.image_tag, cluster
            );
        } else {
            run_shell_step("container", load_args)?;
            loaded_clusters.insert(cluster.to_string(), marker);
        }
    }

    Ok(CachedBuildOutcome {
        fingerprint,
        git_head_sha: git_head,
        loaded_clusters,
    })
}

/// Prints APFS cache disk usage and cached build records stored in LiliaDB.
pub fn print_cache_stats(paths: &OasysPaths) -> Result<()> {
    let cache = paths.cache_dir();
    let subdirs = [
        "apfs-store",
        "go",
        "node",
        "oci",
        "python",
        "rust",
        "sources",
    ];
    println!("Caches APFS Oasys ({}):", cache.display());
    let mut total = 0u64;
    for name in subdirs {
        let bytes = dir_size(&cache.join(name));
        total += bytes;
        println!(
            "  - {:<12}: {:>8.2} MiB",
            name,
            bytes as f64 / (1024.0 * 1024.0)
        );
    }
    println!(
        "  Total APFS    : {:>8.2} MiB",
        total as f64 / (1024.0 * 1024.0)
    );

    if let Ok(db) = InternalDb::open(paths) {
        let entries: Vec<(String, serde_json::Value)> = db.scan_json(SPACE_PLATFORM_META)?;
        let builds: BTreeMap<String, serde_json::Value> = entries
            .into_iter()
            .filter(|(k, _)| k == "grafana_build" || k.starts_with("stack_build_"))
            .collect();
        println!("Fingerprints LiliaDB ({} image(s)):", builds.len());
        for (k, v) in builds {
            let tag = v.get("image_tag").and_then(|x| x.as_str()).unwrap_or("-");
            let fp = v
                .get("fingerprint")
                .and_then(|x| x.as_str())
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("legacy");
            println!("  - {:<24} {} (fp: {})", k, tag, fp);
        }
    }
    Ok(())
}

/// Clears APFS HTTP proxy cache entries (and optionally cloned git source trees).
pub fn clean_cache(paths: &OasysPaths, include_sources: bool) -> Result<()> {
    let apfs_store = paths.cache_dir().join("apfs-store");
    if apfs_store.exists() {
        fs::remove_dir_all(&apfs_store)?;
        fs::create_dir_all(&apfs_store)?;
        println!("Cache proxy APFS vidé: {}", apfs_store.display());
    }
    if include_sources {
        let sources = paths.cache_dir().join("sources");
        if sources.exists() {
            fs::remove_dir_all(&sources)?;
            fs::create_dir_all(&sources)?;
            println!("Sources git cachées supprimées: {}", sources.display());
        }
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() {
                sum += dir_size(&p);
            } else if meta.is_file() {
                sum += meta.len();
            }
        }
    }
    sum
}

/// Initializes `~/.oasys/cache` and writes unified OCI + polyglot cache manifests (`oasys-cache`).
pub fn init_cache_manifests(
    paths: &OasysPaths,
    out_override: Option<&Path>,
) -> Result<std::path::PathBuf> {
    paths.ensure_layout()?;
    let target_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir("oasys-cache"));

    let package_caches = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-npm-cache
  namespace: oasys-cache
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-npm-cache
  template:
    metadata:
      labels:
        app: oasys-npm-cache
    spec:
      containers:
        - name: verdaccio
          image: verdaccio/verdaccio:6
          ports:
            - containerPort: 4873
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-npm-cache
  namespace: oasys-cache
spec:
  selector:
    app: oasys-npm-cache
  ports:
    - port: 4873
      targetPort: 4873
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oasys-python-cache
  namespace: oasys-cache
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oasys-python-cache
  template:
    metadata:
      labels:
        app: oasys-python-cache
    spec:
      containers:
        - name: devpi
          image: scrapinghub/devpi:latest
          ports:
            - containerPort: 3141
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-python-cache
  namespace: oasys-cache
spec:
  selector:
    app: oasys-python-cache
  ports:
    - port: 3141
      targetPort: 3141
"#;

    write_file_ensuring_parent(&target_dir.join("zot-config.json"), &render_zot_config())?;
    write_file_ensuring_parent(
        &target_dir.join("oasys-cache.yaml"),
        &format!(
            "{}{package_caches}",
            render_zot_manifests(crate::platform::LOCAL_PATH_STORAGE_CLASS)
        ),
    )?;
    Ok(target_dir)
}

/// Prints shell environment exports that unify package caches on the macOS host using APFS.
pub fn render_cache_shell_exports(paths: &OasysPaths) -> String {
    let cache = paths.cache_dir();
    format!(
        r#"# Oasys unified polyglot cache (APFS)
export OASYS_CACHE_DIR="{0}"
export NPM_CONFIG_CACHE="{0}/node/npm"
export PNPM_HOME="{0}/node/pnpm"
export BUN_INSTALL_CACHE_DIR="{0}/node/bun"
export UV_CACHE_DIR="{0}/python/uv"
export PIP_CACHE_DIR="{0}/python/pip"
export GOMODCACHE="{0}/go/mod"
export GOCACHE="{0}/go/build"
export CARGO_HOME="{0}/rust/cargo"
"#,
        cache.display()
    )
}

/// Handles harmless `EADDRINUSE` vs `ErrorKind` silently when probing local cache ports.
#[allow(dead_code)]
fn _is_addr_in_use(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::AddrInUse
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[test]
    fn generates_valid_cache_manifests_with_zot_configmap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-cache-{nanos}")),
        };
        let out = init_cache_manifests(&paths, None).unwrap();
        let raw = fs::read_to_string(out.join("oasys-cache.yaml")).unwrap();
        assert!(raw.contains("name: oasys-zot-config"));
        for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
            let val = serde_yaml_ng::Value::deserialize(doc).unwrap();
            assert!(val.is_mapping());
        }
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn computes_stable_fingerprints_and_rewrites_npm_tarballs() {
        let f1 =
            compute_build_fingerprint("mimir", "v2.17.7", Some("abc123"), "FROM golang", false);
        let f2 =
            compute_build_fingerprint("mimir", "v2.17.7", Some("abc123"), "FROM golang", false);
        let f3 =
            compute_build_fingerprint("mimir", "v2.17.7", Some("def456"), "FROM golang", false);
        assert_eq!(f1, f2);
        assert_ne!(f1, f3);

        let npm_json =
            br#"{"dist":{"tarball":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}"#;
        let rewritten = rewrite_npm_tarball_urls(npm_json, "192.168.64.1:14080");
        assert_eq!(
            String::from_utf8(rewritten).unwrap(),
            r#"{"dist":{"tarball":"http://192.168.64.1:14080/npm/lodash/-/lodash-4.17.21.tgz"}}"#
        );
    }

    #[test]
    fn serves_prepopulated_apfs_cache_hit_over_http() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let store_root = std::env::temp_dir().join(format!("oasys-apfs-srv-{nanos}"));
        let key_hash = sha256_hex(b"gomod:github.com/example/pkg/@v/v1.0.0.info");
        let dir = store_root.join("gomod").join(&key_hash[..2]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("{key_hash}.body")),
            br#"{"Version":"v1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.join(format!("{key_hash}.meta.json")),
            serde_json::to_vec(&CachedMeta {
                status: 200,
                content_type: "application/json".into(),
                cached_at_epoch_s: now_epoch_s(),
                ttl_seconds: None,
            })
            .unwrap(),
        )
        .unwrap();

        let state = Arc::new(SharedProxyState {
            store_root: store_root.clone(),
            http: reqwest::Client::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            bytes_from_cache: AtomicU64::new(0),
            bytes_fetched: AtomicU64::new(0),
            in_flight: Mutex::new(HashMap::new()),
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let st = Arc::clone(&state);
            let srv = tokio::spawn(async move { run_proxy_loop(listener, st, None).await });

            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"GET /gomod/github.com/example/pkg/@v/v1.0.0.info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8(resp).unwrap();
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(text.contains(r#"{"Version":"v1.0.0"}"#));
            assert_eq!(state.hits.load(Ordering::Relaxed), 1);
            srv.abort();
        });

        let _ = fs::remove_dir_all(&store_root);
    }
}
