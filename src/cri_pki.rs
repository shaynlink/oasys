//! PKI du cluster `oasys cri` : CA Kubernetes dédiée (distincte de la Root CA TLS d'Oasys),
//! certificats serveur/client des composants et clés des comptes de service.

use crate::state::{write_file_ensuring_parent, write_secret_file};
use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

/// Adresses et noms à inscrire dans les certificats.
pub struct ClusterIdentity {
    pub control_plane_ip: Ipv4Addr,
    pub node_ip: Ipv4Addr,
    /// Première adresse du service CIDR (`kubernetes.default`).
    pub kubernetes_service_ip: Ipv4Addr,
    pub node_name: String,
}

struct Authority {
    cert: Certificate,
    key: KeyPair,
}

#[derive(Clone, Copy)]
enum Usage {
    Server,
    Client,
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(days);
}

fn load_or_create_ca(dir: &Path) -> Result<Authority> {
    let (cert_path, key_path) = (dir.join("ca.crt"), dir.join("ca.key"));
    if cert_path.exists() && key_path.exists() {
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?)
            .context("clé de la CA Kubernetes illisible")?;
        let params = CertificateParams::from_ca_cert_pem(&fs::read_to_string(&cert_path)?)
            .context("certificat de la CA Kubernetes illisible")?;
        let cert = params.self_signed(&key)?;
        return Ok(Authority { cert, key });
    }
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "oasys-cri-kubernetes-ca");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    validity(&mut params, 3650);
    let key = KeyPair::generate().context("génération de la clé CA")?;
    let cert = params.self_signed(&key)?;
    write_file_ensuring_parent(&cert_path, &cert.pem())?;
    write_secret_file(&key_path, &key.serialize_pem())?;
    Ok(Authority { cert, key })
}

/// Certificat feuille à émettre : `<file>.crt` / `<file>.key`.
struct Leaf<'a> {
    file: &'a str,
    common_name: &'a str,
    organization: Option<&'a str>,
    usage: Usage,
    dns: &'a [String],
    ips: &'a [IpAddr],
}

impl<'a> Leaf<'a> {
    fn client(file: &'a str, common_name: &'a str, organization: Option<&'a str>) -> Self {
        Self {
            file,
            common_name,
            organization,
            usage: Usage::Client,
            dns: &[],
            ips: &[],
        }
    }
}

fn issue(ca: &Authority, dir: &Path, leaf: Leaf<'_>) -> Result<()> {
    let name = leaf.file;
    let (cert_path, key_path) = (
        dir.join(format!("{name}.crt")),
        dir.join(format!("{name}.key")),
    );
    if cert_path.exists() && key_path.exists() {
        return Ok(());
    }
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, leaf.common_name);
    if let Some(org) = leaf.organization {
        dn.push(DnType::OrganizationName, org);
    }
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![match leaf.usage {
        Usage::Server => ExtendedKeyUsagePurpose::ServerAuth,
        Usage::Client => ExtendedKeyUsagePurpose::ClientAuth,
    }];
    for dns in leaf.dns {
        params
            .subject_alt_names
            .push(SanType::DnsName(dns.clone().try_into()?));
    }
    for ip in leaf.ips {
        params.subject_alt_names.push(SanType::IpAddress(*ip));
    }
    validity(&mut params, 825);
    let key = KeyPair::generate().with_context(|| format!("génération de la clé {name}"))?;
    let cert = params.signed_by(&key, &ca.cert, &ca.key)?;
    write_file_ensuring_parent(&cert_path, &cert.pem())?;
    write_secret_file(&key_path, &key.serialize_pem())?;
    Ok(())
}

/// Crée (ou complète) la PKI dans `dir`. Idempotent : les fichiers existants sont conservés.
pub fn ensure_pki(dir: &Path, identity: &ClusterIdentity) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("création de {}", dir.display()))?;
    let ca = load_or_create_ca(dir)?;
    let apiserver_dns: Vec<String> = [
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "localhost",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let apiserver_ips = [
        IpAddr::V4(identity.control_plane_ip),
        IpAddr::V4(identity.kubernetes_service_ip),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    issue(
        &ca,
        dir,
        Leaf {
            file: "apiserver",
            common_name: "kube-apiserver",
            organization: None,
            usage: Usage::Server,
            dns: &apiserver_dns,
            ips: &apiserver_ips,
        },
    )?;
    let node_cn = format!("system:node:{}", identity.node_name);
    for leaf in [
        Leaf::client(
            "apiserver-kubelet-client",
            "kube-apiserver-kubelet-client",
            Some("system:masters"),
        ),
        Leaf::client("admin", "oasys-admin", Some("system:masters")),
        Leaf::client("controller-manager", "system:kube-controller-manager", None),
        Leaf::client("scheduler", "system:kube-scheduler", None),
        Leaf::client("kubelet", &node_cn, Some("system:nodes")),
    ] {
        issue(&ca, dir, leaf)?;
    }
    issue(
        &ca,
        dir,
        Leaf {
            file: "kubelet-server",
            common_name: &identity.node_name,
            organization: None,
            usage: Usage::Server,
            dns: std::slice::from_ref(&identity.node_name),
            ips: &[IpAddr::V4(identity.node_ip)],
        },
    )?;
    let (sa_key, sa_pub) = (dir.join("sa.key"), dir.join("sa.pub"));
    if !(sa_key.exists() && sa_pub.exists()) {
        let key = KeyPair::generate().context("génération de la clé des comptes de service")?;
        write_secret_file(&sa_key, &key.serialize_pem())?;
        write_file_ensuring_parent(&sa_pub, &key.public_key_pem())?;
    }
    Ok(())
}

fn file_base64(path: &Path) -> Result<String> {
    use base64::Engine;
    let bytes = fs::read(path).with_context(|| format!("lecture de {}", path.display()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// Kubeconfig autonome (certificats embarqués) pour l'utilisateur `name` de la PKI.
pub fn kubeconfig(pki: &Path, name: &str, server: &str) -> Result<String> {
    let ca = file_base64(&pki.join("ca.crt"))?;
    let cert = file_base64(&pki.join(format!("{name}.crt")))?;
    let key = file_base64(&pki.join(format!("{name}.key")))?;
    Ok(format!(
        "apiVersion: v1\nkind: Config\nclusters:\n  - name: oasys-cri\n    cluster:\n      server: {server}\n      certificate-authority-data: {ca}\nusers:\n  - name: {name}\n    user:\n      client-certificate-data: {cert}\n      client-key-data: {key}\ncontexts:\n  - name: oasys-cri\n    context:\n      cluster: oasys-cri\n      user: {name}\ncurrent-context: oasys-cri\n"
    ))
}

/// Copie des fichiers de la PKI vers un dossier partagé avec une VM.
pub fn copy_pki_files(pki: &Path, target: &Path, names: &[&str]) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(target).with_context(|| format!("création de {}", target.display()))?;
    names
        .iter()
        .map(|name| {
            let destination = target.join(name);
            fs::copy(pki.join(name), &destination).with_context(|| format!("copie de {name}"))?;
            Ok(destination)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    fn identity() -> ClusterIdentity {
        ClusterIdentity {
            control_plane_ip: Ipv4Addr::new(10, 244, 255, 254),
            node_ip: Ipv4Addr::new(10, 244, 255, 253),
            kubernetes_service_ip: Ipv4Addr::new(10, 96, 0, 1),
            node_name: "oasys-node".into(),
        }
    }

    #[test]
    fn pki_is_complete_idempotent_and_signed_by_the_ca() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().to_path_buf();
        ensure_pki(&dir, &identity()).expect("pki");
        let before = fs::read(dir.join("apiserver.crt")).expect("apiserver");
        ensure_pki(&dir, &identity()).expect("idempotent");
        assert_eq!(
            fs::read(dir.join("apiserver.crt")).expect("apiserver"),
            before
        );
        for name in [
            "ca",
            "apiserver",
            "apiserver-kubelet-client",
            "admin",
            "controller-manager",
            "scheduler",
            "kubelet",
            "kubelet-server",
        ] {
            assert!(dir.join(format!("{name}.crt")).is_file(), "{name}.crt");
        }
        assert!(dir.join("sa.pub").is_file());

        let pem = ::pem::parse(before).expect("pem");
        let (_, cert) = X509Certificate::from_der(pem.contents()).expect("x509");
        let sans = cert
            .subject_alternative_name()
            .expect("ext")
            .expect("san")
            .value
            .general_names
            .clone();
        let ips: Vec<String> = sans
            .iter()
            .filter_map(|n| match n {
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
                }
                _ => None,
            })
            .collect();
        assert!(
            ips.contains(&"10.244.255.254".to_string()) && ips.contains(&"10.96.0.1".to_string())
        );
        let kubelet =
            ::pem::parse(fs::read(dir.join("kubelet.crt")).expect("kubelet")).expect("pem");
        let (_, kubelet) = X509Certificate::from_der(kubelet.contents()).expect("x509");
        assert_eq!(
            kubelet.subject().to_string(),
            "CN=system:node:oasys-node, O=system:nodes"
        );
        let kubeconfig =
            kubeconfig(&dir, "admin", "https://10.244.255.254:6443").expect("kubeconfig");
        assert!(kubeconfig.contains("server: https://10.244.255.254:6443"));
    }
}
