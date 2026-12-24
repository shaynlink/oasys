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

/// Suffix of the names applications have for one another, on both engines.
const CLUSTER_SUFFIX: &str = ".svc.cluster.local";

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
        // The Mac never resolves the internal names of the applications: Bonjour's `.local`, refused
        // for a domain, does not concern them.
        validate_dns_name(clean.strip_suffix(CLUSTER_SUFFIX).unwrap_or(&clean))?;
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

/// Certificat de `domain` (et de `extra_sans`) émis par la Root CA : réutilisé tant qu'il reste
/// valable, réémis sinon. Renvoie `(fullchain, clé)` en PEM.
pub fn ensure_domain_cert(
    paths: &OasysPaths,
    domain: &str,
    extra_sans: &[String],
) -> Result<(String, String)> {
    if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
        init_root_ca(paths, false)?;
    }
    if let Some(current) = current_domain_cert(paths, domain, extra_sans)? {
        return Ok(current);
    }
    // Deux émissions simultanées mélangeraient leurs fichiers : la clé de l'une, le certificat de
    // l'autre.
    let lock = fs::File::create(paths.root_ca_key().with_file_name("issue.lock"))
        .context("Verrou d'émission des certificats impossible")?;
    lock.lock()
        .context("Verrou d'émission des certificats impossible")?;
    if let Some(current) = current_domain_cert(paths, domain, extra_sans)? {
        return Ok(current);
    }
    issue_domain_cert(paths, domain, extra_sans)?;
    current_domain_cert(paths, domain, extra_sans)?
        .with_context(|| format!("Certificat de {domain} inutilisable après son émission"))
}

/// Certificat déjà émis pour `domain` s'il vient de la Root CA actuelle, couvre `extra_sans` et
/// reste valable 30 jours, et s'il correspond à sa clé. Ne modifie rien.
pub fn current_domain_cert(
    paths: &OasysPaths,
    domain: &str,
    extra_sans: &[String],
) -> Result<Option<(String, String)>> {
    let primary = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let dir = paths.domain_cert_dir(&primary);
    let files = [
        paths.root_ca_cert(),
        dir.join("fullchain.pem"),
        dir.join("key.pem"),
    ];
    if files.iter().any(|file| !file.exists()) {
        return Ok(None);
    }
    let [ca, fullchain, key] = files.map(|file| {
        fs::read_to_string(&file).with_context(|| format!("Lecture {} impossible", file.display()))
    });
    let (fullchain, key) = (fullchain?, key?);
    let usable =
        fullchain.ends_with(&ca?) && certificate_covers(&fullchain, &key, &primary, extra_sans);
    Ok(usable.then_some((fullchain, key)))
}

fn certificate_covers(pem: &str, key: &str, primary: &str, extra_sans: &[String]) -> bool {
    let Ok(block) = ::pem::parse(pem) else {
        return false;
    };
    let Ok((_, certificate)) = x509_parser::parse_x509_certificate(block.contents()) else {
        return false;
    };
    let Ok(key) = KeyPair::from_pem(key) else {
        return false;
    };
    if key.public_key_raw() != certificate.public_key().subject_public_key.data.as_ref() {
        return false;
    }
    let not_after = certificate.validity().not_after.timestamp();
    if not_after - OffsetDateTime::now_utc().unix_timestamp() <= 30 * 86_400 {
        return false;
    }
    let Ok(Some(names)) = certificate.subject_alternative_name() else {
        return false;
    };
    let names = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(name) => Some(*name),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    names.contains(primary)
        && extra_sans.iter().all(|name| {
            let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
            names.contains(name.as_str())
        })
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
    fn simultaneous_requests_share_one_certificate() {
        let paths = temp_paths("simultaneous");
        init_root_ca(&paths, false).unwrap();
        let issued = std::thread::scope(|scope| {
            let requests: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| ensure_domain_cert(&paths, "shop.oasys", &[]).unwrap()))
                .collect();
            requests
                .into_iter()
                .map(|request| request.join().unwrap())
                .collect::<BTreeSet<_>>()
        });
        assert_eq!(issued.len(), 1);
        fs::remove_dir_all(&paths.root).unwrap();
    }

    #[test]
    fn a_certificate_that_does_not_match_its_key_is_issued_again() {
        let paths = temp_paths("mismatch");
        init_root_ca(&paths, false).unwrap();
        ensure_domain_cert(&paths, "shop.oasys", &[]).unwrap();
        let other = KeyPair::generate().unwrap().serialize_pem();
        let key_file = paths.domain_cert_dir("shop.oasys").join("key.pem");
        fs::write(&key_file, &other).unwrap();

        assert!(
            current_domain_cert(&paths, "shop.oasys", &[])
                .unwrap()
                .is_none()
        );
        let (_, key) = ensure_domain_cert(&paths, "shop.oasys", &[]).unwrap();
        assert_ne!(key, other);
        fs::remove_dir_all(&paths.root).unwrap();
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
    fn a_certificate_is_reused_until_its_names_or_its_ca_change() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: dir.path().to_path_buf(),
        };
        let api = ["api.demo.oasys".to_string()];
        assert!(
            current_domain_cert(&paths, "demo.oasys", &api)
                .unwrap()
                .is_none()
        );
        let first = ensure_domain_cert(&paths, "demo.oasys", &api).unwrap();
        assert_eq!(
            ensure_domain_cert(&paths, "demo.oasys", &api).unwrap(),
            first
        );
        assert_eq!(
            ensure_domain_cert(&paths, "demo.oasys", &[]).unwrap(),
            first
        );

        let more = ["api.demo.oasys".to_string(), "hooks.demo.oasys".to_string()];
        let second = ensure_domain_cert(&paths, "demo.oasys", &more).unwrap();
        assert_ne!(second, first);

        init_root_ca(&paths, true).unwrap();
        assert!(
            current_domain_cert(&paths, "demo.oasys", &more)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn refuses_local_domain_certificates() {
        let paths = temp_paths("reject-local");
        init_root_ca(&paths, false).unwrap();
        let err = issue_domain_cert(&paths, "disblock.local", &[]).unwrap_err();
        assert!(err.to_string().contains(".local"));
        let issue = |san: &str| issue_domain_cert(&paths, "disblock.oasys", &[san.into()]);
        assert!(issue("disblock.local").is_err());
        assert!(issue("api.demo-dev.svc.cluster.local").is_ok());
        let _ = fs::remove_dir_all(&paths.root);
    }
}
