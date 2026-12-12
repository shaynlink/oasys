use crate::config::validate_dns_name;
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use time::{Duration, OffsetDateTime};

#[derive(Debug, Clone)]
pub struct IssuedCertPaths {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
    pub fullchain_pem: PathBuf,
}

#[derive(Debug, Clone)]
pub struct CaStatus {
    pub initialized: bool,
    pub cert_path: PathBuf,
    pub subject: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
}

/// Generates an ECDSA P-256 Root CA inside `~/.oasys/pki`.
pub fn init_root_ca(paths: &OasysPaths, force: bool) -> Result<PathBuf> {
    paths.ensure_layout()?;
    let cert_path = paths.root_ca_cert();
    let key_path = paths.root_ca_key();

    if (cert_path.exists() || key_path.exists()) && !force {
        bail!(
            "La Root CA existe déjà dans {} (utilise --force pour régénérer)",
            paths.pki_dir().display()
        );
    }

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Oasys Local Development Root CA");
    dn.push(DnType::OrganizationName, "Oasys");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(3650);

    let key_pair = KeyPair::generate().context("Génération de la paire de clés CA impossible")?;
    let ca_cert = params
        .self_signed(&key_pair)
        .context("Auto-signature de la Root CA impossible")?;

    write_file_ensuring_parent(&cert_path, &ca_cert.pem())?;
    write_secret_file(&key_path, &key_pair.serialize_pem())?;

    Ok(cert_path)
}

/// Issues a leaf TLS certificate with SANs (`domain`, `*.domain`, and extra SANs) signed by the local Root CA.
pub fn issue_domain_cert(
    paths: &OasysPaths,
    domain: &str,
    extra_sans: &[String],
) -> Result<IssuedCertPaths> {
    let primary = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_dns_name(&primary)?;

    let ca_cert_pem = fs::read_to_string(paths.root_ca_cert())
        .with_context(|| "Root CA absente — lance d'abord `oasys ca init`".to_string())?;
    let ca_key_pem = fs::read_to_string(paths.root_ca_key()).with_context(|| {
        "Clé privée Root CA absente — lance d'abord `oasys ca init`".to_string()
    })?;

    let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
        .context("Parsing du certificat Root CA impossible")?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).context("Parsing de la clé Root CA impossible")?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("Reconstruction de l'émetteur CA impossible")?;

    let mut dns_sans = BTreeSet::new();
    dns_sans.insert(primary.clone());
    dns_sans.insert(format!("*.{primary}"));
    for san in extra_sans {
        let clean = san.trim().trim_end_matches('.').to_ascii_lowercase();
        validate_dns_name(&clean)?;
        dns_sans.insert(clean);
    }

    let mut leaf_params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, primary.clone());
    dn.push(DnType::OrganizationName, "Oasys Local Environment");
    leaf_params.distinguished_name = dn;
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let now = OffsetDateTime::now_utc();
    leaf_params.not_before = now - Duration::hours(1);
    leaf_params.not_after = now + Duration::days(365);

    for san in &dns_sans {
        leaf_params
            .subject_alt_names
            .push(SanType::DnsName(san.clone().try_into()?));
    }

    let leaf_key = KeyPair::generate().context("Génération de la clé serveur impossible")?;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .context("Signature du certificat feuille impossible")?;

    let cert_dir = paths.domain_cert_dir(&primary);
    let cert_pem_path = cert_dir.join("cert.pem");
    let key_pem_path = cert_dir.join("key.pem");
    let fullchain_pem_path = cert_dir.join("fullchain.pem");

    let leaf_pem = leaf_cert.pem();
    let fullchain = format!("{leaf_pem}{ca_cert_pem}");

    write_file_ensuring_parent(&cert_pem_path, &leaf_pem)?;
    write_secret_file(&key_pem_path, &leaf_key.serialize_pem())?;
    write_file_ensuring_parent(&fullchain_pem_path, &fullchain)?;

    Ok(IssuedCertPaths {
        cert_pem: cert_pem_path,
        key_pem: key_pem_path,
        fullchain_pem: fullchain_pem_path,
    })
}

/// Certificat de `domain` émis par la Root CA : réutilisé tant qu'il couvre encore 30 jours,
/// réémis sinon. Renvoie `(fullchain, clé)` en PEM.
pub fn ensure_domain_cert(paths: &OasysPaths, domain: &str) -> Result<(String, String)> {
    if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
        init_root_ca(paths, false)?;
    }
    let primary = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let dir = paths.domain_cert_dir(&primary);
    let (fullchain, key) = (dir.join("fullchain.pem"), dir.join("key.pem"));
    let fresh = fs::read_to_string(&fullchain).ok().is_some_and(|pem| {
        ::pem::parse(pem).ok().is_some_and(|block| {
            x509_parser::parse_x509_certificate(block.contents())
                .ok()
                .is_some_and(|(_, cert)| {
                    let not_after = cert.validity().not_after.timestamp();
                    not_after - OffsetDateTime::now_utc().unix_timestamp() > 30 * 86_400
                })
        })
    });
    if !fresh || !key.exists() {
        issue_domain_cert(paths, &primary, &[])?;
    }
    Ok((
        fs::read_to_string(&fullchain)
            .with_context(|| format!("Lecture {} impossible", fullchain.display()))?,
        fs::read_to_string(&key)
            .with_context(|| format!("Lecture {} impossible", key.display()))?,
    ))
}

/// Returns parsed status details for the Root CA.
pub fn ca_status(paths: &OasysPaths) -> Result<CaStatus> {
    let cert_path = paths.root_ca_cert();
    if !cert_path.exists() || !paths.root_ca_key().exists() {
        return Ok(CaStatus {
            initialized: false,
            cert_path,
            subject: None,
            not_before: None,
            not_after: None,
        });
    }

    let raw = fs::read_to_string(&cert_path)?;
    let parsed_pem = pem::parse(&raw).context("PEM Root CA invalide")?;
    let (_, x509) = x509_parser::parse_x509_certificate(parsed_pem.contents())
        .map_err(|e| anyhow::anyhow!("Certificat X.509 invalide: {e}"))?;

    Ok(CaStatus {
        initialized: true,
        cert_path,
        subject: Some(x509.subject().to_string()),
        not_before: Some(x509.validity().not_before.to_string()),
        not_after: Some(x509.validity().not_after.to_string()),
    })
}

/// Trusts the Root CA inside macOS System.keychain (or prints the exact command with `--dry-run`).
pub fn trust_root_ca(paths: &OasysPaths, dry_run: bool) -> Result<()> {
    let cert_path = paths.root_ca_cert();
    if !cert_path.exists() {
        bail!("Root CA introuvable — lance d'abord `oasys ca init`");
    }

    let cert_str = cert_path.display().to_string();
    let args = [
        "security",
        "add-trusted-cert",
        "-d",
        "-r",
        "trustRoot",
        "-k",
        "/Library/Keychains/System.keychain",
        &cert_str,
    ];

    if dry_run {
        println!("sudo {}", args.join(" "));
        return Ok(());
    }

    let status = Command::new("sudo")
        .args(args)
        .status()
        .context("Exécution de `sudo security add-trusted-cert` impossible")?;
    if !status.success() {
        bail!("L'ajout de la Root CA au Trousseau macOS a échoué");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_paths(tag: &str) -> OasysPaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("oasys-pki-{tag}-{nanos}"));
        OasysPaths { root: dir }
    }

    #[test]
    fn generates_root_ca_and_issues_san_leaf_cert() {
        let paths = temp_paths("issue");
        init_root_ca(&paths, false).unwrap();

        let status = ca_status(&paths).unwrap();
        assert!(status.initialized);
        assert!(
            status
                .subject
                .unwrap()
                .contains("Oasys Local Development Root CA")
        );

        let issued =
            issue_domain_cert(&paths, "disblock.oasys", &["api.disblock.oasys".into()]).unwrap();
        let leaf_pem = fs::read_to_string(&issued.cert_pem).unwrap();
        let parsed = pem::parse(&leaf_pem).unwrap();
        let (_, x509) = x509_parser::parse_x509_certificate(parsed.contents()).unwrap();

        assert!(!x509.is_ca());
        let san_ext = x509.subject_alternative_name().unwrap().unwrap();
        let dns_names: Vec<String> = san_ext
            .value
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_string()),
                _ => None,
            })
            .collect();
        assert!(dns_names.contains(&"disblock.oasys".to_string()));
        assert!(dns_names.contains(&"*.disblock.oasys".to_string()));
        assert!(dns_names.contains(&"api.disblock.oasys".to_string()));

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn refuses_local_domain_certificates() {
        let paths = temp_paths("reject-local");
        init_root_ca(&paths, false).unwrap();
        let err = issue_domain_cert(&paths, "disblock.local", &[]).unwrap_err();
        assert!(err.to_string().contains(".local"));
        let _ = fs::remove_dir_all(&paths.root);
    }
}
