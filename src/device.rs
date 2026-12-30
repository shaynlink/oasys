//! Certificats d'appareil : une CA « Appareils » distincte de la Root CA signe un certificat
//! client par appareil (e-mail en SAN). Le gateway le vérifie pendant la poignée de main TLS de
//! Dex et transmet l'identité au connecteur `authproxy` (« Cet appareil »).
//!
//! Les en-têtes d'identité portent un jeton secret dans leur nom
//! (`X-Oasys-Device-<jeton>-User`…) : un pod qui joint Dex sans passer par le gateway ne
//! connaît pas ce nom et ne peut donc pas se faire passer pour un appareil.

use crate::services::random_secret;
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SanType, SerialNumber,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use time::{Duration, OffsetDateTime};

/// Durée de validité d'un certificat d'appareil.
const DEVICE_CERT_DAYS: i64 = 365;

/// Un appareil inscrit (registre `~/.oasys/pki/devices/registry.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub name: String,
    pub email: String,
    /// Numéro de série du certificat, en hexadécimal.
    pub serial: String,
    pub not_after: i64,
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

/// Identité portée par un certificat d'appareil vérifié.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub email: String,
    pub name: String,
    /// Numéro de série, comme l'écrit `normal_serial`.
    pub serial: String,
}

/// Fichiers produits par `oasys device enroll`.
#[derive(Debug)]
pub struct Enrollment {
    pub record: DeviceRecord,
    pub p12: PathBuf,
    pub p12_password: String,
}

fn devices_dir(paths: &OasysPaths) -> PathBuf {
    paths.pki_dir().join("devices")
}

fn registry_path(paths: &OasysPaths) -> PathBuf {
    devices_dir(paths).join("registry.json")
}

fn header_token_path(paths: &OasysPaths) -> PathBuf {
    paths.pki_dir().join("device-header-token")
}

/// Noms des en-têtes d'identité d'appareil, propres à cette installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHeaders {
    pub user_id: String,
    pub user: String,
    pub name: String,
    pub email: String,
}

impl DeviceHeaders {
    pub fn from_token(token: &str) -> Self {
        let prefix = format!("x-oasys-device-{token}");
        Self {
            user_id: format!("{prefix}-id"),
            user: format!("{prefix}-user"),
            name: format!("{prefix}-name"),
            email: format!("{prefix}-email"),
        }
    }

    /// Préfixe commun, pour retirer toute variante envoyée par un client.
    pub fn is_device_header(name: &str) -> bool {
        const PREFIX: &[u8] = b"x-oasys-device-";
        name.len() > PREFIX.len() && name.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
    }
}

/// Connecteur Dex « Cet appareil » : `authproxy` lisant l'identité que le gateway tire du
/// certificat d'appareil vérifié.
pub fn dex_connector(paths: &OasysPaths) -> Result<serde_json::Value> {
    let token = header_token(paths)?;
    let headers = DeviceHeaders::from_token(&token);
    Ok(serde_json::json!({
        "type": "authproxy",
        "id": "device",
        "name": "Cet appareil",
        "config": {
            "userIDHeader": headers.user_id,
            "userHeader": headers.user,
            "userNameHeader": headers.name,
            "emailHeader": headers.email,
            // Jamais posé par le gateway : aucun groupe ne vient du certificat.
            "groupHeader": format!("x-oasys-device-{token}-groups")
        }
    }))
}

/// Jeton secret des noms d'en-têtes (créé au premier usage, lisible par l'utilisateur seul).
pub fn header_token(paths: &OasysPaths) -> Result<String> {
    let path = header_token_path(paths);
    if let Ok(token) = fs::read_to_string(&path) {
        let token = token.trim();
        if token.len() >= 24 && token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(token.to_ascii_lowercase());
        }
    }
    let token = random_secret(32).to_ascii_lowercase();
    write_secret_file(&path, &token)?;
    Ok(token)
}

/// Charge (ou crée) la CA « Appareils ».
fn device_ca(paths: &OasysPaths) -> Result<(rcgen::Certificate, KeyPair, String)> {
    let (cert_path, key_path) = (paths.device_ca_cert(), paths.device_ca_key());
    if !cert_path.exists() || !key_path.exists() {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Oasys Device CA");
        dn.push(DnType::OrganizationName, "Oasys");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(3650);
        let key = KeyPair::generate().context("Génération de la clé de la CA Appareils")?;
        let cert = params
            .self_signed(&key)
            .context("Auto-signature de la CA Appareils")?;
        write_secret_file(&key_path, &key.serialize_pem())?;
        write_file_ensuring_parent(&cert_path, &cert.pem())?;
    }
    let cert_pem = fs::read_to_string(&cert_path)
        .with_context(|| format!("Lecture {} impossible", cert_path.display()))?;
    let key = KeyPair::from_pem(
        &fs::read_to_string(&key_path)
            .with_context(|| format!("Lecture {} impossible", key_path.display()))?,
    )
    .context("Clé de la CA Appareils illisible")?;
    let cert = CertificateParams::from_ca_cert_pem(&cert_pem)
        .context("Certificat de la CA Appareils illisible")?
        .self_signed(&key)
        .context("Reconstruction de la CA Appareils")?;
    Ok((cert, key, cert_pem))
}

pub fn load_registry(paths: &OasysPaths) -> Result<Vec<DeviceRecord>> {
    match fs::read_to_string(registry_path(paths)) {
        Ok(raw) => serde_json::from_str(&raw).context("Registre des appareils illisible"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context("Lecture du registre des appareils impossible"),
    }
}

fn save_registry(paths: &OasysPaths, records: &[DeviceRecord]) -> Result<()> {
    write_secret_file(
        &registry_path(paths),
        &serde_json::to_string_pretty(records)?,
    )
}

/// Réécrit la CRL de la CA Appareils (toujours présente, même vide : le gateway exige un
/// statut de révocation connu pour chaque certificat d'appareil).
fn write_crl(paths: &OasysPaths, records: &[DeviceRecord]) -> Result<()> {
    let (ca, key, _) = device_ca(paths)?;
    let now = OffsetDateTime::now_utc();
    let revoked_certs = records
        .iter()
        .filter_map(|r| {
            let at = r.revoked_at?;
            let serial = hex::decode(&r.serial).ok()?;
            Some(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&serial),
                revocation_time: OffsetDateTime::from_unix_timestamp(at).ok()?,
                reason_code: Some(RevocationReason::CessationOfOperation),
                invalidity_date: None,
            })
        })
        .collect();
    let crl = CertificateRevocationListParams {
        this_update: now - Duration::minutes(5),
        next_update: now + Duration::days(3650),
        crl_number: SerialNumber::from(now.unix_timestamp().unsigned_abs()),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &key)
    .context("Signature de la CRL des appareils")?;
    write_file_ensuring_parent(&paths.device_ca_crl(), &crl.pem()?)
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 63
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        bail!(
            "Nom d'appareil invalide « {name} » (lettres, chiffres, - _ . ; 63 caractères au plus)"
        );
    }
    Ok(())
}

fn validate_email(email: &str) -> Result<()> {
    let valid = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && domain.contains('.') && !email.contains(char::is_whitespace)
    });
    if !valid {
        bail!("Adresse e-mail invalide « {email} »");
    }
    Ok(())
}

/// Nom par défaut de l'appareil : le nom local du Mac.
pub fn default_device_name() -> String {
    Command::new("scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|n| validate_name(n).is_ok())
        .unwrap_or_else(|| "mac".to_string())
}

/// Émet le certificat client de l'appareil `name` pour `email` et l'emballe en PKCS#12, prêt à
/// importer dans le Trousseau. Un appareil réinscrit sous le même nom révoque l'ancien certificat.
pub fn enroll(paths: &OasysPaths, name: &str, email: &str) -> Result<Enrollment> {
    validate_name(name)?;
    validate_email(email)?;
    let (ca, ca_key, ca_pem) = device_ca(paths)?;

    let serial: [u8; 16] = rand::random();
    // Numéro de série positif (DER) : premier bit à zéro.
    let mut serial = serial.to_vec();
    serial[0] &= 0x7f;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationName, "Oasys Device");
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names = vec![SanType::Rfc822Name(email.try_into()?)];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(DEVICE_CERT_DAYS);
    let key = KeyPair::generate().context("Génération de la clé de l'appareil")?;
    let cert = params
        .signed_by(&key, &ca, &ca_key)
        .context("Signature du certificat de l'appareil")?;

    let dir = devices_dir(paths).join(name);
    let (cert_path, key_path, p12) = (
        dir.join("device.crt"),
        dir.join("device.key"),
        dir.join("device.p12"),
    );
    write_file_ensuring_parent(&cert_path, &format!("{}{ca_pem}", cert.pem()))?;
    write_secret_file(&key_path, &key.serialize_pem())?;
    let p12_password = random_secret(24);
    export_p12(&cert_path, &key_path, &p12, name, &p12_password)?;

    let record = DeviceRecord {
        name: name.to_string(),
        email: email.to_string(),
        serial: hex::encode(&serial),
        not_after: (now + Duration::days(DEVICE_CERT_DAYS)).unix_timestamp(),
        revoked_at: None,
    };
    let mut records = load_registry(paths)?;
    for previous in records.iter_mut().filter(|r| r.name == name) {
        previous.revoked_at.get_or_insert(now.unix_timestamp());
    }
    records.push(record.clone());
    save_registry(paths, &records)?;
    write_crl(paths, &records)?;
    Ok(Enrollment {
        record,
        p12,
        p12_password,
    })
}

/// PKCS#12 lisible par le Trousseau macOS (chiffrement 3DES/SHA-1, que `security import`
/// accepte sur toutes les versions).
fn export_p12(cert: &Path, key: &Path, out: &Path, name: &str, password: &str) -> Result<()> {
    let status = Command::new("/usr/bin/openssl")
        .args(["pkcs12", "-export", "-in"])
        .arg(cert)
        .arg("-inkey")
        .arg(key)
        .arg("-out")
        .arg(out)
        .args(["-name", name])
        .args([
            "-keypbe",
            "PBE-SHA1-3DES",
            "-certpbe",
            "PBE-SHA1-3DES",
            "-macalg",
            "sha1",
        ])
        .args(["-passout", "env:OASYS_P12_PASSWORD"])
        .env("OASYS_P12_PASSWORD", password)
        .status()
        .context("openssl introuvable pour créer le PKCS#12")?;
    if !status.success() {
        bail!("openssl pkcs12 a échoué ({status})");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Numéro de série en hexadécimal, sans les zéros de tête que le certificat ne garde pas.
pub fn normal_serial(serial: &str) -> String {
    serial.trim_start_matches('0').to_ascii_lowercase()
}

/// Numéros de série des certificats encore acceptés.
pub fn active_serials(paths: &OasysPaths) -> Result<HashSet<String>> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    Ok(load_registry(paths)?
        .into_iter()
        .filter(|record| record.revoked_at.is_none() && record.not_after > now)
        .map(|record| normal_serial(&record.serial))
        .collect())
}

/// Révoque les certificats actifs de l'appareil `name`.
pub fn revoke(paths: &OasysPaths, name: &str) -> Result<usize> {
    let mut records = load_registry(paths)?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut revoked = 0;
    for record in records
        .iter_mut()
        .filter(|r| r.name == name && r.revoked_at.is_none())
    {
        record.revoked_at = Some(now);
        revoked += 1;
    }
    if revoked == 0 {
        bail!("Aucun certificat actif pour l'appareil « {name} »");
    }
    save_registry(paths, &records)?;
    write_crl(paths, &records)?;
    Ok(revoked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use x509_parser::prelude::FromDer;

    fn temp_paths() -> OasysPaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-device-{nanos}")),
        }
    }

    #[test]
    fn header_token_is_stable_and_names_are_secret() {
        let paths = temp_paths();
        let token = header_token(&paths).unwrap();
        assert_eq!(header_token(&paths).unwrap(), token);
        let headers = DeviceHeaders::from_token(&token);
        assert_eq!(headers.user, format!("x-oasys-device-{token}-user"));
        assert!(DeviceHeaders::is_device_header("X-Oasys-Device-guess-User"));
        assert!(!DeviceHeaders::is_device_header("x-remote-user"));
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn enroll_then_revoke_updates_registry_and_crl() {
        let paths = temp_paths();
        let first = enroll(&paths, "test-mac", "dev@example.org").unwrap();
        assert!(first.p12.exists());
        let crl = fs::read_to_string(paths.device_ca_crl()).unwrap();
        let block = ::pem::parse(&crl).unwrap();
        let (_, parsed) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(block.contents())
                .unwrap();
        assert_eq!(parsed.iter_revoked_certificates().count(), 0);

        // Réinscription : l'ancien certificat est révoqué.
        enroll(&paths, "test-mac", "dev@example.org").unwrap();
        assert_eq!(revoke(&paths, "test-mac").unwrap(), 1);
        let records = load_registry(&paths).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.revoked_at.is_some()));
        let crl = fs::read_to_string(paths.device_ca_crl()).unwrap();
        let block = ::pem::parse(&crl).unwrap();
        let (_, parsed) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(block.contents())
                .unwrap();
        assert_eq!(parsed.iter_revoked_certificates().count(), 2);
        assert!(revoke(&paths, "test-mac").is_err());
        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn names_and_emails_are_validated() {
        assert!(validate_name("Mac-de-test").is_ok());
        assert!(validate_name("a b").is_err());
        assert!(validate_email("x@y.z").is_ok());
        assert!(validate_email("pas-un-email").is_err());
    }
}
