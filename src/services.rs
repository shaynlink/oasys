use crate::config::Manifest;
use crate::internal_db::{InternalDb, SPACE_PLATFORM_META, SPACE_SERVICE_BINDINGS};
use crate::state::OasysPaths;
use anyhow::Result;
use rand::Rng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectServiceCredentials {
    pub namespace: String,
    pub platform_postgres_admin_password: String,
    pub postgres: Option<PostgresBinding>,
    pub redis: Option<RedisBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresBinding {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub connection_limit: u32,
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisBinding {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub key_prefix: String,
    pub read_only: bool,
    pub allow_keys_command: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlatformAdminMeta {
    password: String,
}

/// Ensures deterministic per-project/env credentials exist in internal LiliaDB (`oasys.lilia`).
pub fn ensure_service_credentials(
    paths: &OasysPaths,
    manifest: &Manifest,
) -> Result<ProjectServiceCredentials> {
    let db = InternalDb::open(paths)?;
    let ns = manifest.namespace();
    let slug = format!("{}_{}", manifest.project, manifest.environment).replace('-', "_");

    let admin_password = match db.get_json::<PlatformAdminMeta>(SPACE_PLATFORM_META, "postgres_admin")? {
        Some(meta) => meta.password,
        None => {
            let pass = random_secret(32);
            db.put_json(
                SPACE_PLATFORM_META,
                "postgres_admin",
                &PlatformAdminMeta {
                    password: pass.clone(),
                },
            )?;
            pass
        }
    };

    let existing = db.get_json::<ProjectServiceCredentials>(SPACE_SERVICE_BINDINGS, &ns)?;

    let pg = manifest
        .services
        .postgres
        .as_ref()
        .filter(|c| c.enabled)
        .map(|cfg| {
            let password = existing
                .as_ref()
                .and_then(|e| e.postgres.as_ref())
                .map(|p| p.password.clone())
                .unwrap_or_else(|| random_secret(28));
            PostgresBinding {
                host: "oasys-postgres.oasys-platform.svc.cluster.local".into(),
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
                .as_ref()
                .and_then(|e| e.redis.as_ref())
                .map(|r| r.password.clone())
                .unwrap_or_else(|| random_secret(28));
            RedisBinding {
                host: "oasys-valkey.oasys-platform.svc.cluster.local".into(),
                port: 6379,
                username: format!("u_{slug}"),
                password,
                key_prefix: format!("{}:{}:*", manifest.project, manifest.environment),
                read_only: cfg.read_only,
                allow_keys_command: cfg.allow_keys_command,
            }
        });

    let creds = ProjectServiceCredentials {
        namespace: ns.clone(),
        platform_postgres_admin_password: admin_password,
        postgres: pg,
        redis,
    };

    db.put_json(SPACE_SERVICE_BINDINGS, &ns, &creds)?;
    db.record_audit("ensure_service_credentials", &ns)?;
    Ok(creds)
}

/// Renders strict PostgreSQL SQL provisioning commands isolating database, schema, and connection limits.
pub fn render_postgres_provisioning_sql(pg: &PostgresBinding) -> String {
    let mut lines = vec![
        format!("-- Provisioning PostgreSQL strict pour {}", pg.database),
        format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{}') THEN CREATE ROLE {} WITH LOGIN PASSWORD '{}' CONNECTION LIMIT {}; ELSE ALTER ROLE {} WITH PASSWORD '{}' CONNECTION LIMIT {}; END IF; END $$;",
            pg.username, pg.username, pg.password, pg.connection_limit, pg.username, pg.password, pg.connection_limit
        ),
        format!(
            "SELECT 'CREATE DATABASE {} OWNER {}' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{}')\\gexec",
            pg.database, pg.username, pg.database
        ),
        format!("REVOKE ALL ON DATABASE {} FROM PUBLIC;", pg.database),
        format!("GRANT ALL PRIVILEGES ON DATABASE {} TO {};", pg.database, pg.username),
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
    let keys_rule = if redis.allow_keys_command { "" } else { " -keys" };
    format!(
        "ACL SETUSER {} reset on >{} ~{} {}{}\nACL SAVE",
        redis.username, redis.password, redis.key_prefix, perms, keys_rule
    )
}

/// Renders a Kubernetes Secret YAML holding `DATABASE_URL` and `REDIS_URL`.
pub fn render_k8s_credentials_secret(creds: &ProjectServiceCredentials) -> Option<String> {
    if creds.postgres.is_none() && creds.redis.is_none() {
        return None;
    }
    let mut entries = Vec::new();
    if let Some(pg) = &creds.postgres {
        entries.push(format!(
            "  DATABASE_URL: \"postgres://{}:{}@{}:{}/{}?sslmode=require\"",
            pg.username, pg.password, pg.host, pg.port, pg.database
        ));
    }
    if let Some(r) = &creds.redis {
        entries.push(format!(
            "  REDIS_URL: \"redis://{}:{}@{}:{}/0\"",
            r.username, r.password, r.host, r.port
        ));
        entries.push(format!("  REDIS_KEY_PREFIX: \"{}\"", r.key_prefix.trim_end_matches('*')));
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
pub fn render_local_env_file(paths: &OasysPaths, creds: &ProjectServiceCredentials) -> String {
    let mut lines = vec![
        format!("# Généré par oasys pour {}", creds.namespace),
        format!("SSL_CERT_FILE={}", paths.root_ca_cert().display()),
        format!("NODE_EXTRA_CA_CERTS={}", paths.root_ca_cert().display()),
        format!("REQUESTS_CA_BUNDLE={}", paths.root_ca_cert().display()),
    ];
    if let Some(pg) = &creds.postgres {
        lines.push(format!(
            "DATABASE_URL=postgres://{}:{}@127.0.0.1:{}/{}?sslmode=require",
            pg.username, pg.password, pg.port, pg.database
        ));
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
    lines.join("\n") + "\n"
}

/// Renders shared platform Kubernetes manifests (`oasys-platform` Postgres + Valkey).
pub fn render_shared_platform_manifests(postgres_admin_password: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: oasys-platform
  labels:
    kubernetes.io/metadata.name: oasys-platform
    oasys.dev/managed: "true"
---
apiVersion: v1
kind: Secret
metadata:
  name: oasys-platform-admin
  namespace: oasys-platform
type: Opaque
stringData:
  postgres-admin-password: "{postgres_admin_password}"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: oasys-postgres
  namespace: oasys-platform
spec:
  serviceName: oasys-postgres
  replicas: 1
  selector:
    matchLabels:
      app: oasys-postgres
  template:
    metadata:
      labels:
        app: oasys-postgres
    spec:
      containers:
        - name: postgres
          image: postgres:17-alpine
          ports:
            - containerPort: 5432
          env:
            - name: POSTGRES_USER
              value: oasys_admin
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: oasys-platform-admin
                  key: postgres-admin-password
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-postgres
  namespace: oasys-platform
spec:
  selector:
    app: oasys-postgres
  ports:
    - port: 5432
      targetPort: 5432
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: oasys-valkey
  namespace: oasys-platform
spec:
  serviceName: oasys-valkey
  replicas: 1
  selector:
    matchLabels:
      app: oasys-valkey
  template:
    metadata:
      labels:
        app: oasys-valkey
    spec:
      containers:
        - name: valkey
          image: valkey/valkey:8-alpine
          args: ["--appendonly", "yes"]
          ports:
            - containerPort: 6379
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-valkey
  namespace: oasys-platform
spec:
  selector:
    app: oasys-valkey
  ports:
    - port: 6379
      targetPort: 6379"#
    )
}

fn random_secret(len: usize) -> String {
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

        let _ = fs::remove_dir_all(&paths.root);
    }
}
