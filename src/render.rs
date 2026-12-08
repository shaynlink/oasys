use crate::config::Manifest;
use crate::dns::DnsStore;
use crate::internal_db::{InternalDb, SPACE_ENVIRONMENTS};
use crate::network::render_network_manifests;
use crate::pki::{init_root_ca, issue_domain_cert};
use crate::services::{
    ensure_service_credentials, render_k8s_credentials_secret, render_postgres_provisioning_sql,
    render_redis_acl, render_shared_platform_manifests,
};
use crate::state::{write_file_ensuring_parent, write_secret_file, OasysPaths};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize)]
struct EnvironmentStateRecord {
    project: String,
    environment: String,
    namespace: String,
    fqdn: String,
    tls: bool,
    network_mode: crate::config::NetworkMode,
}

#[derive(Debug, Clone)]
pub struct RenderedBundle {
    pub output_dir: PathBuf,
    pub files: Vec<PathBuf>,
}

/// Renders all Kubernetes manifests, network policies, TLS certificates, CoreDNS rules,
/// and strict Postgres/Redis provisioning scripts for an environment.
pub fn render_environment(
    paths: &OasysPaths,
    manifest: &Manifest,
    out_override: Option<&Path>,
) -> Result<RenderedBundle> {
    paths.ensure_layout()?;
    let ns = manifest.namespace();
    let out_dir = out_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| paths.manifests_dir(&ns));

    let mut files = Vec::new();

    // 1. Strict Postgres & Redis credentials + shared platform
    let creds = ensure_service_credentials(paths, manifest)?;
    let platform_path = out_dir.join("00-platform-shared.yaml");
    write_file_ensuring_parent(
        &platform_path,
        &render_shared_platform_manifests(&creds.platform_postgres_admin_password),
    )?;
    files.push(platform_path);

    // 2. Network isolation (Namespace + NetworkPolicy + CiliumNetworkPolicy)
    let net_path = out_dir.join("01-network.yaml");
    write_file_ensuring_parent(&net_path, &render_network_manifests(manifest))?;
    files.push(net_path);

    // 3. PKI / CA bundle + TLS Secret
    if manifest.domain.tls {
        if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
            init_root_ca(paths, false)?;
        }
        let routes = manifest.all_routes();
        let primary = manifest.fqdn();
        let extra: Vec<String> = routes.into_iter().filter(|r| r != &primary).collect();
        let issued = issue_domain_cert(paths, &primary, &extra)?;

        let ca_pem = fs::read_to_string(paths.root_ca_cert())?;
        let cert_pem = fs::read_to_string(&issued.fullchain_pem)?;
        let key_pem = fs::read_to_string(&issued.key_pem)?;

        let ca_cm_path = out_dir.join("02-ca-bundle.yaml");
        write_file_ensuring_parent(&ca_cm_path, &render_ca_configmap(&ns, &ca_pem))?;
        files.push(ca_cm_path);

        let tls_secret_path = out_dir.join("03-tls-secret.yaml");
        write_secret_file(&tls_secret_path, &render_tls_secret(&ns, &cert_pem, &key_pem))?;
        files.push(tls_secret_path);
    }

    // 4. Write service credentials Secret & provisioning scripts
    if let Some(secret_yaml) = render_k8s_credentials_secret(&creds) {
        let sec_path = out_dir.join("04-service-credentials.yaml");
        write_secret_file(&sec_path, &secret_yaml)?;
        files.push(sec_path);
    }
    if let Some(pg) = &creds.postgres {
        let sql_path = out_dir.join("provision-postgres.sql");
        write_secret_file(&sql_path, &render_postgres_provisioning_sql(pg))?;
        files.push(sql_path);
    }
    if let Some(redis) = &creds.redis {
        let acl_path = out_dir.join("provision-redis.acl");
        write_secret_file(&acl_path, &render_redis_acl(redis))?;
        files.push(acl_path);
    }

    // 5. Workloads + Services + Ingress
    if !manifest.workloads.is_empty() {
        let workloads_yaml = render_workloads_yaml(manifest, &creds);
        let wl_path = out_dir.join("05-workloads.yaml");
        write_file_ensuring_parent(&wl_path, &workloads_yaml)?;
        files.push(wl_path);
    }

    // 6. CoreDNS internal sync rules
    let coredns_path = out_dir.join("coredns-rewrite.conf");
    write_file_ensuring_parent(&coredns_path, &render_coredns_snippet(manifest))?;
    files.push(coredns_path);

    // 7. Persist environment state in internal LiliaDB
    let db = InternalDb::open(paths)?;
    db.put_json(
        SPACE_ENVIRONMENTS,
        &ns,
        &EnvironmentStateRecord {
            project: manifest.project.clone(),
            environment: manifest.environment.clone(),
            namespace: ns.clone(),
            fqdn: manifest.fqdn(),
            tls: manifest.domain.tls,
            network_mode: manifest.network.mode,
        },
    )?;
    db.record_audit("env_render", &ns)?;

    Ok(RenderedBundle {
        output_dir: out_dir,
        files,
    })
}

/// Applies rendered Kubernetes manifests via `kubectl` and registers routes in local DNS store.
pub fn apply_environment(paths: &OasysPaths, manifest: &Manifest, dry_run: bool) -> Result<()> {
    let bundle = render_environment(paths, manifest, None)?;
    let k8s_files: Vec<&PathBuf> = bundle
        .files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();

    if dry_run {
        println!("Bundle généré dans {}", bundle.output_dir.display());
        for f in &k8s_files {
            println!("  kubectl apply -f {}", f.display());
        }
        for route in manifest.all_routes() {
            println!("  dns register {route} -> 127.0.0.1");
        }
        return Ok(());
    }

    for route in manifest.all_routes() {
        DnsStore::upsert_to_db(paths, &route, "127.0.0.1")?;
    }

    for f in k8s_files {
        let status = Command::new("kubectl")
            .args(["apply", "-f"])
            .arg(f)
            .status()
            .with_context(|| format!("Exécution de `kubectl apply -f {}` impossible", f.display()))?;
        if !status.success() {
            bail!("Échec de `kubectl apply` sur {}", f.display());
        }
    }

    Ok(())
}

fn indent_block(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_ca_configmap(ns: &str, ca_pem: &str) -> String {
    format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: oasys-ca-bundle\n  namespace: {ns}\ndata:\n  oasys-root-ca.crt: |\n{}\n",
        indent_block(ca_pem.trim_end(), 4)
    )
}

fn render_tls_secret(ns: &str, cert_pem: &str, key_pem: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: oasys-tls\n  namespace: {ns}\ntype: kubernetes.io/tls\nstringData:\n  tls.crt: |\n{}\n  tls.key: |\n{}\n",
        indent_block(cert_pem.trim_end(), 4),
        indent_block(key_pem.trim_end(), 4)
    )
}

fn render_workloads_yaml(
    manifest: &Manifest,
    creds: &crate::services::ProjectServiceCredentials,
) -> String {
    let ns = manifest.namespace();
    let has_creds = creds.postgres.is_some() || creds.redis.is_some();
    let mut docs = Vec::new();
    let mut ingress_rules = Vec::new();
    let mut all_tls_hosts = Vec::new();

    for w in &manifest.workloads {
        let env_from = if has_creds {
            "          envFrom:\n            - secretRef:\n                name: oasys-service-credentials\n"
        } else {
            ""
        };

        let (ca_env, ca_mount, ca_vol) = if manifest.domain.tls {
            (
                "          env:\n            - name: SSL_CERT_FILE\n              value: /etc/oasys/ca/oasys-root-ca.crt\n            - name: NODE_EXTRA_CA_CERTS\n              value: /etc/oasys/ca/oasys-root-ca.crt\n            - name: REQUESTS_CA_BUNDLE\n              value: /etc/oasys/ca/oasys-root-ca.crt\n",
                "          volumeMounts:\n            - name: oasys-ca\n              mountPath: /etc/oasys/ca\n              readOnly: true\n",
                "      volumes:\n        - name: oasys-ca\n          configMap:\n            name: oasys-ca-bundle\n",
            )
        } else {
            ("", "", "")
        };

        docs.push(format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n  namespace: {ns}\nspec:\n  replicas: {replicas}\n  selector:\n    matchLabels:\n      app: {name}\n  template:\n    metadata:\n      labels:\n        app: {name}\n    spec:\n      containers:\n        - name: {name}\n          image: {image}\n          ports:\n            - containerPort: {port}\n{ca_env}{env_from}{ca_mount}{ca_vol}---\napiVersion: v1\nkind: Service\nmetadata:\n  name: {name}\n  namespace: {ns}\nspec:\n  selector:\n    app: {name}\n  ports:\n    - port: {port}\n      targetPort: {port}",
            name = w.name,
            replicas = w.replicas,
            image = w.image,
            port = w.port
        ));

        for host in &w.routes {
            all_tls_hosts.push(format!("        - {host}"));
            ingress_rules.push(format!(
                "    - host: {host}\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: {}\n                port:\n                  number: {}",
                w.name, w.port
            ));
        }
    }

    if !ingress_rules.is_empty() {
        let tls_section = if manifest.domain.tls {
            format!(
                "  tls:\n    - hosts:\n{}\n      secretName: oasys-tls\n",
                all_tls_hosts.join("\n")
            )
        } else {
            String::new()
        };
        docs.push(format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: oasys-ingress\n  namespace: {ns}\nspec:\n{tls_section}  rules:\n{}",
            ingress_rules.join("\n")
        ));
    }

    docs.join("\n---\n")
}

fn render_coredns_snippet(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let mut lines = vec![format!("# CoreDNS rules for {ns} (.{} / custom TLD)", manifest.domain.tld)];
    for w in &manifest.workloads {
        for route in &w.routes {
            lines.push(format!(
                "rewrite name exact {route} {}.{ns}.svc.cluster.local",
                w.name
            ));
        }
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn renders_complete_environment_bundle() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-render-{nanos}")),
        };
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: test
  tls: true
network:
  mode: strict
  egress: dns-only
services:
  postgres:
    enabled: true
  redis:
    enabled: true
workloads:
  - name: api
    image: 127.0.0.1:5050/disblock/api:dev
    port: 8080
    routes:
      - api.disblock.test
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let bundle = render_environment(&paths, &m, None).unwrap();

        assert!(bundle.output_dir.join("01-network.yaml").exists());
        assert!(bundle.output_dir.join("02-ca-bundle.yaml").exists());
        assert!(bundle.output_dir.join("03-tls-secret.yaml").exists());
        assert!(bundle.output_dir.join("04-service-credentials.yaml").exists());
        assert!(bundle.output_dir.join("05-workloads.yaml").exists());
        assert!(bundle.output_dir.join("provision-postgres.sql").exists());
        assert!(bundle.output_dir.join("provision-redis.acl").exists());
        assert!(bundle.output_dir.join("coredns-rewrite.conf").exists());

        let coredns = fs::read_to_string(bundle.output_dir.join("coredns-rewrite.conf")).unwrap();
        assert!(coredns.contains("api.disblock.test api.disblock-dev.svc.cluster.local"));

        // Verify every generated .yaml file parses cleanly across multi-doc YAML streams
        use serde::Deserialize;
        for file in &bundle.files {
            if file.extension().is_some_and(|e| e == "yaml") {
                let raw = fs::read_to_string(file).unwrap();
                for doc in serde_yaml_ng::Deserializer::from_str(&raw) {
                    let val = serde_yaml_ng::Value::deserialize(doc)
                        .unwrap_or_else(|e| panic!("Invalid YAML in {}: {e}", file.display()));
                    assert!(val.is_mapping(), "Expected K8s mapping in {}", file.display());
                }
            }
        }

        let _ = fs::remove_dir_all(&paths.root);
    }
}
