use crate::config::Manifest;
use crate::internal_db::{InternalDb, SPACE_SERVICE_BINDINGS};
use crate::platform_shared::{POSTGRES_HOST, VALKEY_HOST, ensure_postgres_admin_password};
use crate::state::OasysPaths;
use anyhow::Result;
use rand::Rng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectServiceCredentials {
    pub namespace: String,
    pub platform_postgres_admin_password: String,
    #[serde(default)]
    pub postgres: Option<PostgresBinding>,
    #[serde(default)]
    pub redis: Option<RedisBinding>,
    #[serde(default)]
    pub nats: Option<NatsBinding>,
    #[serde(default)]
    pub kafka: Option<KafkaBinding>,
    #[serde(default)]
    pub dapr: Option<DaprBinding>,
    #[serde(default)]
    pub openfeature: Option<OpenFeatureBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresBinding {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub connection_limit: u32,
    pub extensions: Vec<String>,
}

impl PostgresBinding {
    /// Connection string when the server is reached at `host:port`.
    pub fn url(&self, host: &str, port: u16) -> String {
        format!(
            "postgres://{}:{}@{host}:{port}/{}?sslmode=require",
            self.username, self.password, self.database
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisBinding {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub key_prefix: String,
    pub read_only: bool,
    pub allow_keys_command: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatsBinding {
    pub host: String,
    pub port: u16,
    pub subject_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KafkaBinding {
    pub bootstrap_servers: String,
    pub topic_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaprBinding {
    pub http_port: u16,
    pub grpc_port: u16,
    pub pubsub_component: String,
    pub state_component: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFeatureBinding {
    pub host: String,
    pub port: u16,
    pub source: String,
}

/// Ensures deterministic per-project/env credentials exist in internal LiliaDB (`oasys.lilia`).
/// The database is written only when they change.
pub fn ensure_service_credentials(
    paths: &OasysPaths,
    manifest: &Manifest,
) -> Result<ProjectServiceCredentials> {
    let db = InternalDb::open(paths)?;
    let ns = manifest.namespace();
    let admin_password = ensure_postgres_admin_password(&db)?;
    let existing = db.get_json::<ProjectServiceCredentials>(SPACE_SERVICE_BINDINGS, &ns)?;
    let creds = bind_services(manifest, existing.as_ref(), admin_password, &|| {
        random_secret(28)
    });
    if existing.as_ref() != Some(&creds) {
        db.put_json(SPACE_SERVICE_BINDINGS, &ns, &creds)?;
        db.record_audit("ensure_service_credentials", &ns)?;
    }
    Ok(creds)
}

/// Credentials of a namespace as already recorded, without generating any.
pub fn recorded_service_credentials(
    paths: &OasysPaths,
    namespace: &str,
) -> Result<Option<ProjectServiceCredentials>> {
    match InternalDb::snapshot(paths)? {
        Some(db) => db.get_json(SPACE_SERVICE_BINDINGS, namespace),
        None => Ok(None),
    }
}

/// Same credentials read from a snapshot of the state, with `placeholder` for each password still
/// to be generated.
pub fn preview_service_credentials(
    state: Option<&InternalDb>,
    manifest: &Manifest,
    placeholder: &str,
) -> Result<ProjectServiceCredentials> {
    let existing = match state {
        Some(db) => db.get_json(SPACE_SERVICE_BINDINGS, &manifest.namespace())?,
        None => None,
    };
    Ok(bind_services(
        manifest,
        existing.as_ref(),
        placeholder.to_string(),
        &|| placeholder.to_string(),
    ))
}

/// Services a manifest enables, bound to the project's own names and existing passwords.
fn bind_services(
    manifest: &Manifest,
    existing: Option<&ProjectServiceCredentials>,
    admin_password: String,
    new_password: &dyn Fn() -> String,
) -> ProjectServiceCredentials {
    let slug = format!("{}_{}", manifest.project, manifest.environment).replace('-', "_");

    let pg = manifest
        .services
        .postgres
        .as_ref()
        .filter(|c| c.enabled)
        .map(|cfg| {
            let password = existing
                .and_then(|e| e.postgres.as_ref())
                .map(|p| p.password.clone())
                .unwrap_or_else(new_password);
            PostgresBinding {
                host: POSTGRES_HOST.into(),
                port: 5432,
                database: format!("db_{slug}"),
                username: format!("u_{slug}"),
                password,
                connection_limit: cfg.connection_limit,
                extensions: cfg.extensions.clone(),
            }
        });

    let redis = manifest
        .services
        .redis
        .as_ref()
        .filter(|c| c.enabled)
        .map(|cfg| {
            let password = existing
                .and_then(|e| e.redis.as_ref())
                .map(|r| r.password.clone())
                .unwrap_or_else(new_password);
            RedisBinding {
                host: VALKEY_HOST.into(),
                port: 6379,
                username: format!("u_{slug}"),
                password,
                key_prefix: format!("{}:{}:*", manifest.project, manifest.environment),
                read_only: cfg.read_only,
                allow_keys_command: cfg.allow_keys_command,
            }
        });

    let nats = manifest
        .services
        .nats
        .as_ref()
        .filter(|c| c.enabled)
        .map(|cfg| NatsBinding {
            host: "oasys-nats.oasys-platform.svc.cluster.local".into(),
            port: 4222,
            subject_prefix: cfg
                .subject_prefix
                .clone()
                .unwrap_or_else(|| format!("{}.{}", manifest.project, manifest.environment)),
        });

    let kafka = manifest
        .services
        .kafka
        .as_ref()
        .filter(|c| c.enabled)
        .map(|cfg| KafkaBinding {
            bootstrap_servers: "oasys-kafka-kafka-bootstrap.oasys-platform.svc.cluster.local:9092"
                .into(),
            topic_prefix: cfg
                .topic_prefix
                .clone()
                .unwrap_or_else(|| format!("{}.{}", manifest.project, manifest.environment)),
        });

    let dapr = manifest
        .services
        .dapr
        .as_ref()
        .filter(|c| c.enabled)
        .map(|_| DaprBinding {
            http_port: 3500,
            grpc_port: 50001,
            pubsub_component: "oasys-jetstream".into(),
            state_component: "oasys-jetstream-kv".into(),
        });

    let openfeature = manifest
        .services
        .openfeature
        .as_ref()
        .filter(|c| c.enabled)
        .map(|_| OpenFeatureBinding {
            host: "oasys-flagd.oasys-platform.svc.cluster.local".into(),
            port: 8013,
            source: "oasys-flags".into(),
        });

    ProjectServiceCredentials {
        namespace: manifest.namespace(),
        platform_postgres_admin_password: admin_password,
        postgres: pg,
        redis,
        nats,
        kafka,
        dapr,
        openfeature,
    }
}

/// Renders strict PostgreSQL SQL provisioning commands isolating database, schema, and connection limits.
pub fn render_postgres_provisioning_sql(pg: &PostgresBinding) -> String {
    let mut lines = vec![
        format!("-- Provisioning PostgreSQL strict pour {}", pg.database),
        format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{}') THEN CREATE ROLE {} WITH LOGIN PASSWORD '{}' CONNECTION LIMIT {}; ELSE ALTER ROLE {} WITH LOGIN PASSWORD '{}' CONNECTION LIMIT {}; END IF; END $$;",
            pg.username,
            pg.username,
            pg.password,
            pg.connection_limit,
            pg.username,
            pg.password,
            pg.connection_limit
        ),
        format!(
            "SELECT 'CREATE DATABASE {} OWNER {}' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{}')\\gexec",
            pg.database, pg.username, pg.database
        ),
        format!("REVOKE ALL ON DATABASE {} FROM PUBLIC;", pg.database),
        format!(
            "GRANT ALL PRIVILEGES ON DATABASE {} TO {};",
            pg.database, pg.username
        ),
        format!("\\c {}", pg.database),
        "REVOKE ALL ON SCHEMA public FROM PUBLIC;".to_string(),
        format!("GRANT USAGE, CREATE ON SCHEMA public TO {};", pg.username),
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO {};",
            pg.username
        ),
        format!(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO {};",
            pg.username
        ),
    ];
    for ext in &pg.extensions {
        lines.push(format!("CREATE EXTENSION IF NOT EXISTS \"{ext}\";"));
    }
    lines.join("\n")
}

/// Renders strict Redis/Valkey ACL commands isolating keys by prefix and blocking dangerous admin commands.
pub fn render_redis_acl(redis: &RedisBinding) -> String {
    let perms = if redis.read_only {
        "+@read +ping +info"
    } else {
        "+@all -@dangerous -@admin"
    };
    // `KEYS` belongs to @dangerous: allowing it takes an explicit rule after the category is removed.
    let keys_rule = if redis.allow_keys_command {
        " +keys"
    } else {
        " -keys"
    };
    format!(
        "ACL SETUSER {} reset on >{} ~{} {}{}\nACL SAVE",
        redis.username, redis.password, redis.key_prefix, perms, keys_rule
    )
}

/// Variables through which the applications reach the services their project enables.
pub fn service_variables(creds: &ProjectServiceCredentials) -> Vec<(&'static str, String)> {
    let mut entries = Vec::new();
    if let Some(pg) = &creds.postgres {
        entries.push(("DATABASE_URL", pg.url(&pg.host, pg.port)));
    }
    if let Some(r) = &creds.redis {
        entries.push((
            "REDIS_URL",
            format!(
                "redis://{}:{}@{}:{}/0",
                r.username, r.password, r.host, r.port
            ),
        ));
        entries.push((
            "REDIS_KEY_PREFIX",
            r.key_prefix.trim_end_matches('*').to_string(),
        ));
    }
    if let Some(n) = &creds.nats {
        entries.push(("NATS_URL", format!("nats://{}:{}", n.host, n.port)));
        entries.push(("NATS_SUBJECT_PREFIX", n.subject_prefix.clone()));
    }
    if let Some(k) = &creds.kafka {
        entries.push(("KAFKA_BOOTSTRAP_SERVERS", k.bootstrap_servers.clone()));
        entries.push(("KAFKA_TOPIC_PREFIX", k.topic_prefix.clone()));
    }
    if let Some(d) = &creds.dapr {
        entries.push((
            "DAPR_HTTP_ENDPOINT",
            format!("http://127.0.0.1:{}", d.http_port),
        ));
        entries.push((
            "DAPR_GRPC_ENDPOINT",
            format!("http://127.0.0.1:{}", d.grpc_port),
        ));
        entries.push(("DAPR_PUBSUB_COMPONENT", d.pubsub_component.clone()));
        entries.push(("DAPR_STATE_STORE", d.state_component.clone()));
    }
    if let Some(f) = &creds.openfeature {
        entries.push(("FLAGD_HOST", "127.0.0.1".to_string()));
        entries.push(("FLAGD_PORT", "8013".to_string()));
        entries.push(("OPENFEATURE_FLAG_SOURCE", f.source.clone()));
    }
    entries
}

/// Renders a Kubernetes Secret YAML holding the `service_variables`, unless there are none.
pub fn render_k8s_credentials_secret(creds: &ProjectServiceCredentials) -> Option<String> {
    let entries = service_variables(creds)
        .into_iter()
        .map(|(name, value)| format!("  {name}: \"{value}\""))
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return None;
    }
    Some(format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: oasys-service-credentials
  namespace: {}
type: Opaque
stringData:
{}"#,
        creds.namespace,
        entries.join("\n")
    ))
}

/// Renders `.env.oasys` for local macOS native runs (mapping service ports to `127.0.0.1`).
pub fn render_local_env_file(
    paths: &OasysPaths,
    manifest: &Manifest,
    creds: &ProjectServiceCredentials,
) -> String {
    let tld = manifest.domain.tld.trim_start_matches('.');
    let mut lines = vec![
        format!("# Généré par oasys pour {}", creds.namespace),
        format!("SSL_CERT_FILE={}", paths.root_ca_cert().display()),
        format!("NODE_EXTRA_CA_CERTS={}", paths.root_ca_cert().display()),
        format!("REQUESTS_CA_BUNDLE={}", paths.root_ca_cert().display()),
        format!("OTEL_SERVICE_NAME={}", manifest.project),
        format!(
            "OTEL_RESOURCE_ATTRIBUTES=deployment.environment={},oasys.project={}",
            manifest.environment, manifest.project
        ),
        format!("OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.{tld}"),
        format!("PYROSCOPE_SERVER_ADDRESS=https://pyroscope.{tld}"),
        format!("FARO_COLLECTOR_URL=https://faro-collect.{tld}/collect"),
        format!("FARO_SDK_URL=https://faro.{tld}/"),
        format!("PROMETHEUS_REMOTE_WRITE_URL=https://prometheus.{tld}/api/v1/write"),
        format!("MIMIR_URL=https://mimir.{tld}/prometheus"),
        format!("LOKI_URL=https://loki.{tld}"),
        format!("TEMPO_URL=https://tempo.{tld}"),
    ];
    if let Some(pg) = &creds.postgres {
        lines.push(format!("DATABASE_URL={}", pg.url("127.0.0.1", pg.port)));
    }
    if let Some(r) = &creds.redis {
        lines.push(format!(
            "REDIS_URL=redis://{}:{}@127.0.0.1:{}/0",
            r.username, r.password, r.port
        ));
        lines.push(format!(
            "REDIS_KEY_PREFIX={}",
            r.key_prefix.trim_end_matches('*')
        ));
    }
    if let Some(n) = &creds.nats {
        lines.push(format!("NATS_URL=nats://127.0.0.1:{}", n.port));
        lines.push(format!("NATS_SUBJECT_PREFIX={}", n.subject_prefix));
    }
    if let Some(k) = &creds.kafka {
        lines.push("KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092".to_string());
        lines.push(format!("KAFKA_TOPIC_PREFIX={}", k.topic_prefix));
    }
    if let Some(d) = &creds.dapr {
        lines.push(format!(
            "DAPR_HTTP_ENDPOINT=http://127.0.0.1:{}",
            d.http_port
        ));
        lines.push(format!(
            "DAPR_GRPC_ENDPOINT=http://127.0.0.1:{}",
            d.grpc_port
        ));
        lines.push(format!("DAPR_PUBSUB_COMPONENT={}", d.pubsub_component));
        lines.push(format!("DAPR_STATE_STORE={}", d.state_component));
    }
    if let Some(f) = &creds.openfeature {
        lines.push("FLAGD_HOST=127.0.0.1".to_string());
        lines.push(format!("FLAGD_PORT={}", f.port));
        lines.push(format!("OPENFEATURE_FLAG_SOURCE={}", f.source));
    }
    lines.join("\n") + "\n"
}

pub(crate) fn random_secret(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..ALPHABET.len());
            ALPHABET[idx] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn generates_strict_postgres_and_redis_acl_bindings() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-svc-{nanos}")),
        };
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: strict
services:
  postgres:
    enabled: true
    connection_limit: 15
    extensions: [pgcrypto]
  redis:
    enabled: true
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let creds = ensure_service_credentials(&paths, &m).unwrap();
        let creds2 = ensure_service_credentials(&paths, &m).unwrap();
        assert_eq!(
            creds.postgres.as_ref().unwrap().password,
            creds2.postgres.as_ref().unwrap().password
        );

        let sql = render_postgres_provisioning_sql(creds.postgres.as_ref().unwrap());
        assert!(sql.contains("REVOKE ALL ON SCHEMA public FROM PUBLIC"));
        assert!(sql.contains("CONNECTION LIMIT 15"));
        assert!(sql.contains("CREATE EXTENSION IF NOT EXISTS \"pgcrypto\""));

        let acl = render_redis_acl(creds.redis.as_ref().unwrap());
        assert!(acl.contains("~disblock:dev:*"));
        assert!(acl.contains("-@dangerous -@admin -keys"));
        let with_keys = render_redis_acl(&RedisBinding {
            allow_keys_command: true,
            ..creds.redis.clone().unwrap()
        });
        assert!(with_keys.contains("-@dangerous -@admin +keys\nACL SAVE"));

        let _ = fs::remove_dir_all(&paths.root);
    }

    #[test]
    fn generates_messaging_and_feature_flag_bindings() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let paths = OasysPaths {
            root: std::env::temp_dir().join(format!("oasys-svc-messaging-{nanos}")),
        };
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: strict
services:
  nats:
    enabled: true
    subject_prefix: disblock.dev
  kafka:
    enabled: true
  dapr:
    enabled: true
  openfeature:
    enabled: true
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let creds = ensure_service_credentials(&paths, &m).unwrap();
        assert_eq!(creds.nats.as_ref().unwrap().subject_prefix, "disblock.dev");
        assert_eq!(creds.kafka.as_ref().unwrap().topic_prefix, "disblock.dev");
        assert_eq!(creds.dapr.as_ref().unwrap().http_port, 3500);
        assert_eq!(creds.openfeature.as_ref().unwrap().port, 8013);

        let secret = render_k8s_credentials_secret(&creds).unwrap();
        assert!(secret.contains("NATS_URL"));
        assert!(secret.contains("KAFKA_BOOTSTRAP_SERVERS"));
        assert!(secret.contains("DAPR_HTTP_ENDPOINT"));
        assert!(secret.contains("FLAGD_PORT"));

        let env = render_local_env_file(&paths, &m, &creds);
        assert!(env.contains("NATS_URL=nats://127.0.0.1:4222"));
        assert!(env.contains("KAFKA_TOPIC_PREFIX=disblock.dev"));
        assert!(env.contains("DAPR_GRPC_ENDPOINT=http://127.0.0.1:50001"));
        assert!(env.contains("OPENFEATURE_FLAG_SOURCE=oasys-flags"));

        let _ = fs::remove_dir_all(&paths.root);
    }
}
