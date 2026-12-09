use crate::config::{ConfigError, normalize_tld, validate_dns_name};
use crate::internal_db::{InternalDb, SPACE_DNS_RECORDS};
use crate::state::OasysPaths;
use crate::telemetry::{OasysMetrics, spawn_metrics_server};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordDoc {
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsStore {
    pub records: BTreeMap<String, String>,
}

impl DnsStore {
    pub fn load(paths: &OasysPaths) -> Result<Self> {
        let db = InternalDb::open(paths)?;
        Self::load_from_db(&db)
    }

    pub fn load_from_db(db: &InternalDb) -> Result<Self> {
        let entries = db.scan_json::<DnsRecordDoc>(SPACE_DNS_RECORDS)?;
        let records = entries.into_iter().map(|(k, v)| (k, v.ip)).collect();
        Ok(Self { records })
    }

    pub fn upsert_to_db(paths: &OasysPaths, domain: &str, ip: &str) -> Result<String> {
        let clean = normalize_domain_pattern(domain)?;
        let _: Ipv4Addr = ip
            .parse()
            .with_context(|| format!("Adresse IPv4 invalide: '{ip}'"))?;
        let db = InternalDb::open(paths)?;
        db.put_json(
            SPACE_DNS_RECORDS,
            &clean,
            &DnsRecordDoc { ip: ip.to_string() },
        )?;
        db.record_audit("dns_upsert", &format!("{clean}->{ip}"))?;
        Ok(clean)
    }

    pub fn remove_from_db(paths: &OasysPaths, domain: &str) -> Result<bool> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let db = InternalDb::open(paths)?;
        let deleted = db.delete_json(SPACE_DNS_RECORDS, &key)?;
        if deleted {
            db.record_audit("dns_delete", &key)?;
        }
        Ok(deleted)
    }

    #[cfg(test)]
    pub fn upsert(&mut self, domain: &str, ip: &str) -> Result<()> {
        let clean = normalize_domain_pattern(domain)?;
        let _: Ipv4Addr = ip
            .parse()
            .with_context(|| format!("Adresse IPv4 invalide: '{ip}'"))?;
        self.records.insert(clean, ip.to_string());
        Ok(())
    }

    /// Resolves an exact hostname or wildcard parent (`*.domain.tld`).
    #[cfg(test)]
    pub fn resolve_ipv4(&self, qname: &str) -> Option<Ipv4Addr> {
        resolve_with_lookup(qname, |candidate| {
            self.records.get(candidate).and_then(|ip| ip.parse().ok())
        })
    }
}

fn resolve_with_lookup<F>(qname: &str, mut lookup: F) -> Option<Ipv4Addr>
where
    F: FnMut(&str) -> Option<Ipv4Addr>,
{
    let clean = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(ip) = lookup(&clean) {
        return Some(ip);
    }
    let mut remainder = clean.as_str();
    while let Some((_, tail)) = remainder.split_once('.') {
        let wildcard = format!("*.{tail}");
        if let Some(ip) = lookup(&wildcard) {
            return Some(ip);
        }
        remainder = tail;
    }
    None
}

fn resolve_ipv4_in_db(db: &InternalDb, qname: &str) -> Option<Ipv4Addr> {
    resolve_with_lookup(qname, |candidate| {
        db.get_json::<DnsRecordDoc>(SPACE_DNS_RECORDS, candidate)
            .ok()
            .flatten()
            .and_then(|doc| doc.ip.parse().ok())
    })
}

fn normalize_domain_pattern(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix("*.") {
        validate_dns_name(rest)?;
        Ok(format!("*.{rest}"))
    } else {
        validate_dns_name(&trimmed)?;
        Ok(trimmed)
    }
}

/// Renders macOS `/etc/resolver/<tld>` configuration and applies it (or prints on `--dry-run`).
pub fn setup_macos_resolver(tld: &str, port: u16, dry_run: bool) -> Result<()> {
    let clean_tld = normalize_tld(tld);
    if clean_tld == "local" {
        return Err(ConfigError::ForbiddenLocalTld.into());
    }
    if clean_tld.is_empty() || clean_tld.contains('.') {
        bail!("TLD invalide '{tld}' (ex: 'oasys' ou 'test')");
    }

    let resolver_path = format!("/etc/resolver/{clean_tld}");
    let resolver_body = format!("# Managed by oasys\nnameserver 127.0.0.1\nport {port}\n");

    if dry_run {
        println!("# Fichier cible: {resolver_path}");
        println!("sudo mkdir -p /etc/resolver");
        println!("sudo tee {resolver_path} >/dev/null <<'EOF'\n{resolver_body}EOF");
        return Ok(());
    }

    let mkdir_status = Command::new("sudo")
        .args(["mkdir", "-p", "/etc/resolver"])
        .status()
        .context("Création de /etc/resolver impossible")?;
    if !mkdir_status.success() {
        bail!("Échec lors de `sudo mkdir -p /etc/resolver`");
    }

    let mut child = Command::new("sudo")
        .args(["tee", &resolver_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .with_context(|| format!("Écriture dans {resolver_path} impossible"))?;

    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(resolver_body.as_bytes())?;
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("Échec de l'écriture dans {resolver_path}");
    }

    println!("Resolver macOS configuré: {resolver_path} -> 127.0.0.1:{port}");
    Ok(())
}

/// Runs a lightweight, non-privileged RFC 1035 UDP DNS server backed by internal LiliaDB (`oasys.lilia`)
/// and exposes Oasys Prometheus metrics on `--metrics-port`.
pub fn serve_dns(paths: &OasysPaths, bind: &str, port: u16, metrics_port: u16) -> Result<()> {
    let db = InternalDb::open(paths)?;
    let metrics = Arc::new(OasysMetrics::default());
    spawn_metrics_server(paths.clone(), Arc::clone(&metrics), bind, metrics_port);

    let addr = format!("{bind}:{port}");
    let socket =
        UdpSocket::bind(&addr).with_context(|| format!("Bind UDP impossible sur {addr}"))?;
    println!(
        "Oasys DNS en écoute sur {addr} (backend interne LiliaDB: {})",
        paths.lilia_db_file().display()
    );

    let mut buf = [0u8; 512];
    loop {
        let (len, peer) = socket.recv_from(&mut buf)?;
        metrics.dns_queries_total.fetch_add(1, Ordering::Relaxed);
        if let Some(reply) = build_dns_response_with(&buf[..len], |q| resolve_ipv4_in_db(&db, q)) {
            let rcode = reply[3] & 0x0F;
            let ancount = u16::from_be_bytes([reply[6], reply[7]]);
            if rcode == 3 {
                metrics.dns_nxdomain_total.fetch_add(1, Ordering::Relaxed);
            } else if ancount > 0 {
                metrics.dns_hits_total.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics.dns_nodata_total.fetch_add(1, Ordering::Relaxed);
            }
            let _ = socket.send_to(&reply, peer);
        }
    }
}

/// Builds an RFC 1035 DNS wire response for an incoming query packet using an in-memory `DnsStore`.
#[cfg(test)]
pub fn build_dns_response(query: &[u8], store: &DnsStore) -> Option<Vec<u8>> {
    build_dns_response_with(query, |q| store.resolve_ipv4(q))
}

/// Builds an RFC 1035 DNS wire response using a custom IPv4 lookup function.
///
/// Returns `NOERROR` with `A` answer when matched, `NOERROR` with 0 answers (NODATA)
/// for non-`A` query types (such as `AAAA` or `HTTPS`) on known hosts to avoid macOS
/// resolver timeouts, and `NXDOMAIN` for unknown names.
pub fn build_dns_response_with<F>(query: &[u8], mut lookup: F) -> Option<Vec<u8>>
where
    F: FnMut(&str) -> Option<Ipv4Addr>,
{
    if query.len() < 12 {
        return None;
    }

    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, q_end) = parse_qname(query, 12)?;
    if q_end + 4 > query.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([query[q_end], query[q_end + 1]]);
    let qclass = u16::from_be_bytes([query[q_end + 2], query[q_end + 3]]);
    let question_slice = &query[12..q_end + 4];

    let rd = query[2] & 0x01;
    let resolved = lookup(&qname);

    let mut resp = Vec::with_capacity(query.len() + 32);
    // ID
    resp.extend_from_slice(&query[0..2]);
    // QR=1, Opcode=0, AA=1, TC=0, RD copied
    resp.push(0x84 | rd);

    match (resolved, qtype, qclass) {
        (Some(ip), 1, 1) => {
            // RCODE = 0 (NOERROR), ANCOUNT = 1
            resp.push(0x80);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(question_slice);

            // Name pointer to offset 12 (0xC00C)
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&30u32.to_be_bytes()); // TTL 30s
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&ip.octets());
        }
        (Some(_), _, _) => {
            // Host exists, return NODATA (NOERROR + 0 answers) for AAAA/HTTPS/etc.
            resp.push(0x80);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(question_slice);
        }
        (None, _, _) => {
            // RCODE = 3 (NXDOMAIN), ANCOUNT = 0
            resp.push(0x83);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(question_slice);
        }
    }

    Some(resp)
}

fn parse_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut idx = start;
    let mut labels = Vec::new();
    while idx < packet.len() {
        let len = packet[idx] as usize;
        idx += 1;
        if len == 0 {
            return Some((labels.join("."), idx));
        }
        if len & 0xC0 != 0 || idx + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[idx..idx + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        idx += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    }

    #[test]
    fn resolves_exact_and_wildcard_and_nodata_and_nxdomain() {
        let mut store = DnsStore::default();
        store.upsert("disblock.oasys", "127.0.0.1").unwrap();
        store.upsert("*.disblock.oasys", "127.0.0.1").unwrap();

        let exact_q = build_test_query("disblock.oasys", 1);
        let exact_r = build_dns_response(&exact_q, &store).unwrap();
        assert_eq!(exact_r[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([exact_r[6], exact_r[7]]), 1); // ANCOUNT=1
        assert_eq!(&exact_r[exact_r.len() - 4..], &[127, 0, 0, 1]);

        let wild_q = build_test_query("api.disblock.oasys", 1);
        let wild_r = build_dns_response(&wild_q, &store).unwrap();
        assert_eq!(u16::from_be_bytes([wild_r[6], wild_r[7]]), 1);

        // AAAA query on known host returns NOERROR + 0 answers (NODATA)
        let aaaa_q = build_test_query("api.disblock.oasys", 28);
        let aaaa_r = build_dns_response(&aaaa_q, &store).unwrap();
        assert_eq!(aaaa_r[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([aaaa_r[6], aaaa_r[7]]), 0);

        // Unknown host returns NXDOMAIN (rcode=3)
        let nx_q = build_test_query("unknown.oasys", 1);
        let nx_r = build_dns_response(&nx_q, &store).unwrap();
        assert_eq!(nx_r[3] & 0x0F, 3);
    }

    #[test]
    fn rejects_local_in_dns_store_and_resolver_setup() {
        let mut store = DnsStore::default();
        assert!(store.upsert("disblock.local", "127.0.0.1").is_err());
        assert!(setup_macos_resolver("local", 15353, true).is_err());
    }

    #[test]
    fn persists_and_resolves_dns_records_in_liliadb() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-dns-lilia-{nanos}")),
        };

        DnsStore::upsert_to_db(&paths, "*.disblock.oasys", "127.0.0.1").unwrap();
        let loaded = DnsStore::load(&paths).unwrap();
        assert_eq!(
            loaded.records.get("*.disblock.oasys").map(String::as_str),
            Some("127.0.0.1")
        );

        let db = InternalDb::open(&paths).unwrap();
        assert_eq!(
            resolve_ipv4_in_db(&db, "api.disblock.oasys"),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        drop(db);

        assert!(DnsStore::remove_from_db(&paths, "*.disblock.oasys").unwrap());
        let after = DnsStore::load(&paths).unwrap();
        assert!(after.records.is_empty());

        let _ = std::fs::remove_dir_all(&paths.root);
    }
}
