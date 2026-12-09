use crate::internal_db::{
    InternalDb, SPACE_DNS_RECORDS, SPACE_ENVIRONMENTS, SPACE_SERVICE_BINDINGS,
};
use crate::state::OasysPaths;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Atomic counters exposed by `oasys dns serve` in Prometheus text exposition format.
#[derive(Debug, Default)]
pub struct OasysMetrics {
    pub dns_queries_total: AtomicU64,
    pub dns_hits_total: AtomicU64,
    pub dns_nodata_total: AtomicU64,
    pub dns_nxdomain_total: AtomicU64,
}

impl OasysMetrics {
    pub fn render_prometheus(&self, paths: &OasysPaths) -> String {
        let (dns_records, envs, bindings) = InternalDb::open(paths)
            .map(|db| {
                (
                    db.scan_raw(SPACE_DNS_RECORDS).map(|v| v.len()).unwrap_or(0),
                    db.scan_raw(SPACE_ENVIRONMENTS)
                        .map(|v| v.len())
                        .unwrap_or(0),
                    db.scan_raw(SPACE_SERVICE_BINDINGS)
                        .map(|v| v.len())
                        .unwrap_or(0),
                )
            })
            .unwrap_or((0, 0, 0));

        format!(
            "# HELP oasys_dns_queries_total Total UDP DNS queries handled by Oasys\n\
             # TYPE oasys_dns_queries_total counter\n\
             oasys_dns_queries_total {}\n\
             # HELP oasys_dns_hits_total Total DNS queries resolved to an IPv4 record\n\
             # TYPE oasys_dns_hits_total counter\n\
             oasys_dns_hits_total {}\n\
             # HELP oasys_dns_nodata_total Total DNS NODATA responses (e.g., AAAA/HTTPS)\n\
             # TYPE oasys_dns_nodata_total counter\n\
             oasys_dns_nodata_total {}\n\
             # HELP oasys_dns_nxdomain_total Total DNS NXDOMAIN responses\n\
             # TYPE oasys_dns_nxdomain_total counter\n\
             oasys_dns_nxdomain_total {}\n\
             # HELP oasys_liliadb_dns_records Number of DNS records in internal LiliaDB\n\
             # TYPE oasys_liliadb_dns_records gauge\n\
             oasys_liliadb_dns_records {dns_records}\n\
             # HELP oasys_liliadb_environments Number of managed environments in internal LiliaDB\n\
             # TYPE oasys_liliadb_environments gauge\n\
             oasys_liliadb_environments {envs}\n\
             # HELP oasys_liliadb_service_bindings Number of provisioned service bindings in LiliaDB\n\
             # TYPE oasys_liliadb_service_bindings gauge\n\
             oasys_liliadb_service_bindings {bindings}\n",
            self.dns_queries_total.load(Ordering::Relaxed),
            self.dns_hits_total.load(Ordering::Relaxed),
            self.dns_nodata_total.load(Ordering::Relaxed),
            self.dns_nxdomain_total.load(Ordering::Relaxed),
        )
    }
}

/// Spawns a lightweight HTTP `/metrics` listener for Prometheus & Alloy scraping of Oasys itself.
pub fn spawn_metrics_server(paths: OasysPaths, metrics: Arc<OasysMetrics>, bind: &str, port: u16) {
    let addr = format!("{bind}:{port}");
    let Ok(listener) = TcpListener::bind(&addr) else {
        eprintln!("Attention: bind métriques impossible sur {addr}");
        return;
    };
    println!("Oasys Prometheus /metrics en écoute sur http://{addr}/metrics");

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            handle_metrics_conn(stream, &paths, &metrics);
        }
    });
}

fn handle_metrics_conn(mut stream: TcpStream, paths: &OasysPaths, metrics: &OasysMetrics) {
    let mut buf = [0u8; 512];
    let _ = stream.read(&mut buf);
    let body = metrics.render_prometheus(paths);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

/// Best-effort non-blocking OTLP HTTP/JSON trace emission for Oasys control-plane operations.
/// Silently no-ops if no local OTel/Alloy collector is listening on `127.0.0.1:4318`.
pub fn emit_control_plane_span(operation: &str, duration_ms: u128, ok: bool) {
    let target = std::env::var("OASYS_OTLP_HTTP_ADDR").unwrap_or_else(|_| "127.0.0.1:4318".into());
    let Ok(addr) = target.parse::<SocketAddr>() else {
        return;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(60)) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(120)));

    let end_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let start_ns = end_ns.saturating_sub(duration_ms.saturating_mul(1_000_000));
    let trace_id = format!("{end_ns:032x}");
    let span_id = format!("{:016x}", (end_ns & 0xFFFF_FFFF_FFFF_FFFF) as u64);

    let payload = serde_json::json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "oasys-control-plane" } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "oasys.cli" },
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": format!("oasys.{operation}"),
                    "kind": 1,
                    "startTimeUnixNano": start_ns.to_string(),
                    "endTimeUnixNano": end_ns.to_string(),
                    "status": { "code": if ok { 1 } else { 2 } }
                }]
            }]
        }]
    })
    .to_string();

    let req = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = stream.write_all(req.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn renders_prometheus_metrics_with_liliadb_gauges() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-telemetry-{nanos}")),
        };
        let _ = InternalDb::open(&paths).unwrap();
        let metrics = OasysMetrics::default();
        metrics.dns_queries_total.fetch_add(3, Ordering::Relaxed);
        metrics.dns_hits_total.fetch_add(2, Ordering::Relaxed);
        metrics.dns_nxdomain_total.fetch_add(1, Ordering::Relaxed);

        let text = metrics.render_prometheus(&paths);
        assert!(text.contains("oasys_dns_queries_total 3"));
        assert!(text.contains("oasys_dns_hits_total 2"));
        assert!(text.contains("oasys_dns_nxdomain_total 1"));
        assert!(text.contains("oasys_liliadb_dns_records 0"));

        let _ = fs::remove_dir_all(&paths.root);
    }
}
