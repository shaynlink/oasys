//! Shared backends wired once and consumed by every platform module.
//!
//! Oasys never lets a module spawn its own copy of a backend: one PostgreSQL (CloudNativePG),
//! one Valkey, one OCI registry (zot), one OIDC issuer (Dex), one CA issuer (Oasys Root CA via
//! cert-manager) and the self-built observability stack (Prometheus, Loki, OpenTelemetry).
//! Consumers get dedicated roles, databases, ACL users and OIDC clients on those backends.

use crate::internal_db::{InternalDb, SPACE_PLATFORM_META};
use crate::kube_client::OasysKubeClient;
use crate::pki::init_root_ca;
use crate::platform::{PLATFORM_NAMESPACE, PlatformComponent, UiRoute};
use crate::pocket_id::{DEX_CLIENT, GATEWAY_CLIENT};
use crate::render::indent_block;
use crate::services::random_secret;
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;

/// Namespace hosting the identity plane (Dex, OAuth2 Proxy, OpenFGA).
pub const AUTH_NAMESPACE: &str = "oasys-auth";
/// Namespace hosting the self-built observability stack.
pub const OBSERVABILITY_NAMESPACE: &str = "oasys-observability";
/// Namespace hosting the unified OCI registry and package caches.
pub const REGISTRY_NAMESPACE: &str = "oasys-cache";

pub const POSTGRES_CLUSTER: &str = "oasys-postgres";
pub const POSTGRES_HOST: &str = "oasys-postgres.oasys-platform.svc.cluster.local";
pub const POSTGRES_PORT: u16 = 5432;
pub const POSTGRES_ADMIN_USER: &str = "oasys_admin";
pub const POSTGRES_IMAGE: &str = "ghcr.io/cloudnative-pg/postgresql:17.6";

pub const VALKEY_HOST: &str = "oasys-valkey.oasys-platform.svc.cluster.local";
pub const VALKEY_PORT: u16 = 6379;
pub const VALKEY_ADMIN_USER: &str = "oasys_admin";
const VALKEY_IMAGE: &str = "valkey/valkey:9.2.1-alpine";

pub const PROMETHEUS_SERVICE: &str = "oasys-prometheus";
pub const PROMETHEUS_PORT: u16 = 9090;
pub const PROMETHEUS_URL: &str =
    "http://oasys-prometheus.oasys-observability.svc.cluster.local:9090";
pub const LOKI_URL: &str = "http://oasys-loki.oasys-observability.svc.cluster.local:3100";
pub const OTLP_GRPC_ENDPOINT: &str = "oasys-otel.oasys-observability.svc.cluster.local:4317";

pub const REGISTRY_SERVICE: &str = "oasys-oci-cache";
pub const REGISTRY_PORT: u16 = 5050;
pub const REGISTRY_ENDPOINT: &str = "oasys-oci-cache.oasys-cache.svc.cluster.local:5050";
pub const ZOT_IMAGE: &str = "ghcr.io/project-zot/zot-linux-arm64:v2.1.24";

pub const CA_ISSUER: &str = "oasys-ca-issuer";
pub const CA_SECRET: &str = "oasys-root-ca";

pub const DEX_HOST: &str = "dex";
pub const DEX_SERVICE: &str = "dex";
/// Port https du Service Dex : l'issuer `https://dex.<tld>/dex` se joint tel quel depuis les pods
/// (réécriture CoreDNS) comme depuis le Mac (gateway).
pub const DEX_HTTPS_PORT: u16 = 443;
/// Secret TLS de Dex, émis par la Root CA Oasys pour `dex.<tld>`.
pub const DEX_TLS_SECRET: &str = "dex-tls";
/// ConfigMap portant la Root CA Oasys dans le namespace d'un module.
pub const CA_BUNDLE_CONFIGMAP: &str = "oasys-ca-bundle";
/// Répertoire où la Root CA est montée ; ajouté aux racines des programmes Go par `SSL_CERT_DIR`.
pub const CA_BUNDLE_DIR: &str = "/etc/oasys/ca";
pub const DEX_ADMIN_EMAIL: &str = "admin@oasys.local";
pub const OAUTH2_PROXY_COOKIE: &str = "_oasys_auth";

/// Backend shared by several modules: each one exists exactly once in the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharedBackend {
    Postgres,
    Valkey,
    Nats,
    Prometheus,
    Loki,
    Otlp,
    Oidc,
    Registry,
}

impl SharedBackend {
    pub fn label(self) -> &'static str {
        match self {
            SharedBackend::Postgres => "postgres",
            SharedBackend::Valkey => "valkey",
            SharedBackend::Nats => "nats",
            SharedBackend::Prometheus => "prometheus",
            SharedBackend::Loki => "loki",
            SharedBackend::Otlp => "otlp",
            SharedBackend::Oidc => "oidc",
            SharedBackend::Registry => "registry",
        }
    }

    pub fn endpoint(self) -> &'static str {
        match self {
            SharedBackend::Postgres => POSTGRES_HOST,
            SharedBackend::Valkey => VALKEY_HOST,
            SharedBackend::Nats => "oasys-nats.oasys-platform.svc.cluster.local:4222",
            SharedBackend::Prometheus => PROMETHEUS_URL,
            SharedBackend::Loki => LOKI_URL,
            SharedBackend::Otlp => OTLP_GRPC_ENDPOINT,
            SharedBackend::Oidc => {
                "https://dex.<tld>/dex (in-cluster: dex.oasys-auth.svc.cluster.local:443)"
            }
            SharedBackend::Registry => REGISTRY_ENDPOINT,
        }
    }

    /// Platform component that provides this backend. `None` means the self-built observability
    /// stack (`oasys stack` / `cluster bootstrap-internal`) provides it.
    pub fn provider(self) -> Option<PlatformComponent> {
        match self {
            SharedBackend::Postgres => Some(PlatformComponent::Postgres),
            SharedBackend::Valkey => Some(PlatformComponent::Valkey),
            SharedBackend::Nats => Some(PlatformComponent::Nats),
            SharedBackend::Oidc => Some(PlatformComponent::Dex),
            SharedBackend::Registry => Some(PlatformComponent::Zot),
            SharedBackend::Prometheus | SharedBackend::Loki | SharedBackend::Otlp => None,
        }
    }
}

/// A module owning a dedicated role + database on the shared PostgreSQL cluster.
#[derive(Debug, Clone, Copy)]
pub struct PostgresConsumer {
    pub component: PlatformComponent,
    pub name: &'static str,
}

pub const POSTGRES_CONSUMERS: &[PostgresConsumer] = &[
    PostgresConsumer {
        component: PlatformComponent::Dex,
        name: "dex",
    },
    PostgresConsumer {
        component: PlatformComponent::OpenFga,
        name: "openfga",
    },
    PostgresConsumer {
        component: PlatformComponent::PocketId,
        name: crate::pocket_id::POCKET_ID_DATABASE,
    },
    PostgresConsumer {
        component: PlatformComponent::Spire,
        name: "spire",
    },
];

/// A module owning a dedicated ACL user on the shared Valkey instance.
#[derive(Debug, Clone, Copy)]
pub struct ValkeyConsumer {
    pub component: PlatformComponent,
    pub user: &'static str,
    pub key_pattern: &'static str,
    pub commands: &'static str,
}

pub const VALKEY_CONSUMERS: &[ValkeyConsumer] = &[
    ValkeyConsumer {
        component: PlatformComponent::ArgoCd,
        user: "argocd",
        key_pattern: "~*",
        commands: "+@all -@admin -flushall -flushdb",
    },
    ValkeyConsumer {
        component: PlatformComponent::OAuth2Proxy,
        user: "oauth2_proxy",
        key_pattern: "~_oasys_auth*",
        commands: "+@all -@admin -@dangerous",
    },
];

/// A module registered as an OIDC client of the shared Dex issuer.
#[derive(Debug, Clone, Copy)]
pub struct OidcClient {
    pub component: PlatformComponent,
    pub id: &'static str,
    pub name: &'static str,
    pub host: &'static str,
    pub callback_path: &'static str,
}

/// Audience of the ID tokens issued for the Headlamp web client.
pub const HEADLAMP_CLIENT_ID: &str = "headlamp";

pub const OIDC_CLIENTS: &[OidcClient] = &[
    OidcClient {
        component: PlatformComponent::OAuth2Proxy,
        id: "oauth2-proxy",
        name: "Oasys OAuth2 Proxy",
        host: "auth",
        callback_path: "/oauth2/callback",
    },
    OidcClient {
        component: PlatformComponent::ArgoCd,
        id: "argo-cd",
        name: "Argo CD",
        host: "argocd",
        callback_path: "/auth/callback",
    },
    OidcClient {
        component: PlatformComponent::Headlamp,
        id: HEADLAMP_CLIENT_ID,
        name: "Headlamp",
        host: "headlamp",
        callback_path: "/oidc-callback",
    },
];

pub fn postgres_consumer(component: PlatformComponent) -> Option<&'static PostgresConsumer> {
    POSTGRES_CONSUMERS.iter().find(|c| c.component == component)
}

pub fn valkey_consumer(component: PlatformComponent) -> Option<&'static ValkeyConsumer> {
    VALKEY_CONSUMERS.iter().find(|c| c.component == component)
}

pub fn oidc_client(component: PlatformComponent) -> Option<&'static OidcClient> {
    OIDC_CLIENTS.iter().find(|c| c.component == component)
}

/// OIDC issuer advertised by Dex: reachable from the browser through the Oasys host gateway
/// (`oasys gateway serve` + `pf-setup`) and from pods through the CoreDNS rewrite installed with Dex.
/// Dex sert lui-même le TLS (Root CA Oasys), si bien que l'URL est identique partout.
pub fn oidc_issuer(tld: &str) -> String {
    format!("https://{DEX_HOST}.{tld}/dex")
}

/// Le module joint Dex (ou un autre service Oasys en https) et doit donc faire confiance à la
/// Root CA Oasys. Argo CD la reçoit dans sa configuration OIDC (`rootCA`).
pub fn trusts_oasys_ca(component: PlatformComponent) -> bool {
    matches!(
        component,
        PlatformComponent::Dex | PlatformComponent::OAuth2Proxy | PlatformComponent::Headlamp
    )
}

/// Hôtes servis derrière oauth2-proxy (`oasys.dev/auth: sso`) : la stack observabilité et les
/// modules plateforme annotés. Chacun reçoit `/oauth2/*` et donc une URI de redirection chez Dex.
pub fn sso_protected_hosts() -> Vec<&'static str> {
    let mut hosts = crate::stack::sso_hosts();
    for component in crate::platform_catalog::ALL_PLATFORM_COMPONENTS {
        if let Some(ui) = crate::platform_catalog::platform_spec(*component).ui
            && ui
                .annotations
                .contains(&(crate::gateway::AUTH_ANNOTATION, "sso"))
        {
            hosts.push(ui.host);
        }
    }
    hosts.sort_unstable();
    hosts.dedup();
    hosts
}

pub fn public_url(host: &str, tld: &str) -> String {
    format!("https://{host}.{tld}")
}

/// Every credential of the shared backends, generated once and persisted in LiliaDB.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformSecrets {
    pub postgres_admin: String,
    pub postgres_superuser: String,
    #[serde(default)]
    pub postgres_roles: BTreeMap<String, String>,
    pub valkey_admin: String,
    #[serde(default)]
    pub valkey_users: BTreeMap<String, String>,
    #[serde(default)]
    pub oidc_clients: BTreeMap<String, String>,
    pub dex_admin_password: String,
    pub dex_admin_hash: String,
    pub oauth2_cookie_secret: String,
    /// Clé de chiffrement des clés de signature et secrets stockés par Pocket ID.
    #[serde(default)]
    pub pocket_id_encryption_key: String,
    /// Clé d'API administrateur de Pocket ID (`STATIC_API_KEY`), pour y inscrire Dex.
    #[serde(default)]
    pub pocket_id_api_key: String,
}

impl PlatformSecrets {
    pub fn postgres_role_password(&self, name: &str) -> Result<&str> {
        self.postgres_roles
            .get(name)
            .map(String::as_str)
            .with_context(|| format!("Mot de passe Postgres absent pour le rôle `{name}`"))
    }

    pub fn valkey_user_password(&self, user: &str) -> Result<&str> {
        self.valkey_users
            .get(user)
            .map(String::as_str)
            .with_context(|| format!("Mot de passe Valkey absent pour l'utilisateur `{user}`"))
    }

    pub fn oidc_client_secret(&self, id: &str) -> Result<&str> {
        self.oidc_clients
            .get(id)
            .map(String::as_str)
            .with_context(|| format!("Secret OIDC absent pour le client `{id}`"))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PostgresAdminMeta {
    password: String,
}

#[derive(Debug, Deserialize)]
struct LegacyCnpgCredentials {
    superuser_password: String,
}

const META_POSTGRES_ADMIN: &str = "postgres_admin";
const META_LEGACY_CNPG: &str = "cloudnative_pg";
const META_PLATFORM_SECRETS: &str = "platform_secrets";

/// Returns the `oasys_admin` password of the shared PostgreSQL (shared with project bindings).
pub fn ensure_postgres_admin_password(db: &InternalDb) -> Result<String> {
    if let Some(meta) =
        db.get_json::<PostgresAdminMeta>(SPACE_PLATFORM_META, META_POSTGRES_ADMIN)?
    {
        return Ok(meta.password);
    }
    let password = random_secret(32);
    db.put_json(
        SPACE_PLATFORM_META,
        META_POSTGRES_ADMIN,
        &PostgresAdminMeta {
            password: password.clone(),
        },
    )?;
    db.record_audit("platform_postgres_admin", PLATFORM_NAMESPACE)?;
    Ok(password)
}

/// Administration password of the shared Valkey as already recorded, without generating it.
pub fn recorded_valkey_admin_password(db: &InternalDb) -> Result<Option<String>> {
    Ok(db
        .get_json::<PlatformSecrets>(SPACE_PLATFORM_META, META_PLATFORM_SECRETS)?
        .map(|secrets| secrets.valkey_admin)
        .filter(|password| !password.is_empty()))
}

/// Loads every shared-backend credential, generating and persisting the missing ones.
pub fn ensure_platform_secrets(paths: &OasysPaths) -> Result<PlatformSecrets> {
    let db = InternalDb::open(paths)?;
    let postgres_admin = ensure_postgres_admin_password(&db)?;
    let stored = db.get_json::<PlatformSecrets>(SPACE_PLATFORM_META, META_PLATFORM_SECRETS)?;
    let mut changed = stored.is_none();
    let mut secrets = stored.unwrap_or_default();

    if secrets.postgres_admin != postgres_admin {
        secrets.postgres_admin = postgres_admin;
        changed = true;
    }
    if secrets.postgres_superuser.is_empty() {
        secrets.postgres_superuser = db
            .get_json::<LegacyCnpgCredentials>(SPACE_PLATFORM_META, META_LEGACY_CNPG)?
            .map(|legacy| legacy.superuser_password)
            .unwrap_or_else(|| random_secret(32));
        changed = true;
    }
    if secrets.valkey_admin.is_empty() {
        secrets.valkey_admin = random_secret(32);
        changed = true;
    }
    for consumer in POSTGRES_CONSUMERS {
        if !secrets.postgres_roles.contains_key(consumer.name) {
            secrets
                .postgres_roles
                .insert(consumer.name.to_string(), random_secret(28));
            changed = true;
        }
    }
    for consumer in VALKEY_CONSUMERS {
        if !secrets.valkey_users.contains_key(consumer.user) {
            secrets
                .valkey_users
                .insert(consumer.user.to_string(), random_secret(28));
            changed = true;
        }
    }
    for client in OIDC_CLIENTS {
        if !secrets.oidc_clients.contains_key(client.id) {
            secrets
                .oidc_clients
                .insert(client.id.to_string(), random_secret(32));
            changed = true;
        }
    }
    if secrets.dex_admin_password.is_empty() || secrets.dex_admin_hash.is_empty() {
        secrets.dex_admin_password = random_secret(20);
        secrets.dex_admin_hash = bcrypt::hash(&secrets.dex_admin_password, bcrypt::DEFAULT_COST)
            .context("Hachage bcrypt du mot de passe admin Dex impossible")?;
        changed = true;
    }
    for client in [DEX_CLIENT, GATEWAY_CLIENT] {
        if !secrets.oidc_clients.contains_key(client.secret) {
            secrets
                .oidc_clients
                .insert(client.secret.to_string(), random_secret(32));
            changed = true;
        }
    }
    for key in [
        &mut secrets.pocket_id_encryption_key,
        &mut secrets.pocket_id_api_key,
    ] {
        if key.is_empty() {
            *key = random_secret(32);
            changed = true;
        }
    }
    if secrets.oauth2_cookie_secret.len() != 32 {
        secrets.oauth2_cookie_secret = random_secret(32);
        changed = true;
    }

    if changed {
        db.put_json(SPACE_PLATFORM_META, META_PLATFORM_SECRETS, &secrets)?;
        db.record_audit("platform_secrets", PLATFORM_NAMESPACE)?;
    }
    Ok(secrets)
}

fn postgres_role_secret_name(name: &str) -> String {
    format!("oasys-pg-{name}")
}

/// Renders the single shared PostgreSQL: a CloudNativePG cluster with one managed role per
/// consuming module, plus the stable `oasys-postgres` Service used by modules and projects.
pub fn render_postgres_manifests(secrets: &PlatformSecrets, storage_class: &str) -> Result<String> {
    let mut docs = vec![
        basic_auth_secret(
            PLATFORM_NAMESPACE,
            "oasys-postgres-superuser",
            "postgres",
            &secrets.postgres_superuser,
        ),
        basic_auth_secret(
            PLATFORM_NAMESPACE,
            "oasys-postgres-admin",
            POSTGRES_ADMIN_USER,
            &secrets.postgres_admin,
        ),
    ];
    let mut roles = Vec::new();
    for consumer in POSTGRES_CONSUMERS {
        let secret_name = postgres_role_secret_name(consumer.name);
        docs.push(basic_auth_secret(
            PLATFORM_NAMESPACE,
            &secret_name,
            consumer.name,
            secrets.postgres_role_password(consumer.name)?,
        ));
        roles.push(format!(
            "      - name: {name}\n        ensure: present\n        login: true\n        connectionLimit: 20\n        passwordSecret:\n          name: {secret_name}",
            name = consumer.name
        ));
    }

    docs.push(format!(
        r#"apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: {POSTGRES_CLUSTER}
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  instances: 1
  imageName: {POSTGRES_IMAGE}
  primaryUpdateStrategy: unsupervised
  enableSuperuserAccess: true
  superuserSecret:
    name: oasys-postgres-superuser
  storage:
    size: 4Gi
    storageClass: {storage_class}
  postgresql:
    parameters:
      shared_buffers: 64MB
      max_connections: "120"
      work_mem: 4MB
  resources:
    requests:
      cpu: 100m
      memory: 192Mi
    limits:
      memory: 768Mi
  bootstrap:
    initdb:
      database: oasys
      owner: {POSTGRES_ADMIN_USER}
      secret:
        name: oasys-postgres-admin
  managed:
    roles:
{roles}
  monitoring:
    enablePodMonitor: false
  inheritedMetadata:
    annotations:
      prometheus.io/scrape: "true"
      prometheus.io/port: "9187"
      prometheus.io/path: /metrics
"#,
        roles = roles.join("\n")
    ));

    docs.push(format!(
        r#"apiVersion: v1
kind: Service
metadata:
  name: oasys-postgres
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  selector:
    cnpg.io/cluster: {POSTGRES_CLUSTER}
    cnpg.io/instanceRole: primary
  ports:
    - name: postgres
      port: {POSTGRES_PORT}
      targetPort: 5432
"#
    ));
    Ok(docs.join("---\n"))
}

/// Renders the CloudNativePG `Database` owned by a consuming module.
pub fn render_postgres_database(consumer: &PostgresConsumer) -> String {
    format!(
        r#"apiVersion: postgresql.cnpg.io/v1
kind: Database
metadata:
  name: oasys-db-{name}
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
    oasys.dev/consumer: {name}
spec:
  name: {name}
  owner: {name}
  ensure: present
  databaseReclaimPolicy: retain
  cluster:
    name: {POSTGRES_CLUSTER}
"#,
        name = consumer.name
    )
}

/// `postgres://` URI of a consumer database on the shared cluster (TLS served by CloudNativePG).
pub fn postgres_uri(secrets: &PlatformSecrets, consumer: &PostgresConsumer) -> Result<String> {
    Ok(format!(
        "postgres://{user}:{password}@{POSTGRES_HOST}:{POSTGRES_PORT}/{db}?sslmode=require",
        user = consumer.name,
        password = secrets.postgres_role_password(consumer.name)?,
        db = consumer.name
    ))
}

/// Merges the accounts of `/seed/platform.acl` into the ones `/data/users.acl` keeps for the
/// projects. The file is replaced in one step and written to the disk at once: a power cut
/// during a start must not lose the accounts of the projects.
const VALKEY_SEED_ACL: &str = r#"touch /data/users.acl
cp /data/users.acl /tmp/users.acl
while IFS= read -r line; do
  [ -z "$line" ] && continue
  name=$(echo "$line" | awk '{print $2}')
  grep -v "^user $name " /tmp/users.acl > /tmp/users.next || true
  echo "$line" >> /tmp/users.next
  mv /tmp/users.next /tmp/users.acl
done < /seed/platform.acl
cp /tmp/users.acl /data/users.acl.next
sync
mv /data/users.acl.next /data/users.acl
sync"#;

/// Settings of `valkey.conf` that are the same on both engines. Every account has a password, and
/// the default one is off: the protected mode would only refuse the applications.
pub const VALKEY_SETTINGS: &str = r#"appendonly yes
appendfsync everysec
save ""
maxmemory 256mb
maxmemory-policy volatile-lru
protected-mode no"#;

/// `valkey.conf` on Kubernetes.
fn render_valkey_config() -> String {
    format!("port {VALKEY_PORT}\ndir /data\naclfile /data/users.acl\n{VALKEY_SETTINGS}")
}

/// Renders the platform-owned ACL lines (admin + one user per consuming module).
pub fn render_valkey_platform_acl(secrets: &PlatformSecrets) -> Result<String> {
    let mut lines = vec![
        "user default off".to_string(),
        format!(
            "user {VALKEY_ADMIN_USER} on >{} ~* &* +@all",
            secrets.valkey_admin
        ),
    ];
    for consumer in VALKEY_CONSUMERS {
        lines.push(format!(
            "user {} on >{} {} {}",
            consumer.user,
            secrets.valkey_user_password(consumer.user)?,
            consumer.key_pattern,
            consumer.commands
        ));
    }
    Ok(lines.join("\n") + "\n")
}

/// Renders the single shared Valkey (ACL file on the PVC so project `ACL SAVE` persists, while
/// platform users are re-seeded on every start).
pub fn render_valkey_manifests(secrets: &PlatformSecrets, storage_class: &str) -> Result<String> {
    let acl = render_valkey_platform_acl(secrets)?;
    Ok(format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: oasys-valkey-acl
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
type: Opaque
stringData:
  platform.acl: |
{acl}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-valkey-config
  namespace: {PLATFORM_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
data:
  valkey.conf: |
{config}
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: oasys-valkey
  namespace: {PLATFORM_NAMESPACE}
  labels:
    app.kubernetes.io/name: valkey
    oasys.dev/managed: "true"
spec:
  serviceName: oasys-valkey
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: valkey
  template:
    metadata:
      labels:
        app.kubernetes.io/name: valkey
        oasys.dev/managed: "true"
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 999
        runAsGroup: 999
        fsGroup: 999
      initContainers:
        - name: seed-acl
          image: {VALKEY_IMAGE}
          imagePullPolicy: IfNotPresent
          command:
            - sh
            - -ec
            - |
{seed}
          volumeMounts:
            - name: data
              mountPath: /data
            - name: seed
              mountPath: /seed
              readOnly: true
      containers:
        - name: valkey
          image: {VALKEY_IMAGE}
          imagePullPolicy: IfNotPresent
          args: ["/etc/valkey/valkey.conf"]
          ports:
            - name: valkey
              containerPort: {VALKEY_PORT}
          readinessProbe:
            tcpSocket:
              port: valkey
            initialDelaySeconds: 2
            periodSeconds: 5
          livenessProbe:
            tcpSocket:
              port: valkey
            initialDelaySeconds: 10
            periodSeconds: 10
          resources:
            requests:
              cpu: 25m
              memory: 32Mi
            limits:
              memory: 320Mi
          volumeMounts:
            - name: data
              mountPath: /data
            - name: config
              mountPath: /etc/valkey
              readOnly: true
      volumes:
        - name: config
          configMap:
            name: oasys-valkey-config
        - name: seed
          secret:
            secretName: oasys-valkey-acl
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: {storage_class}
        resources:
          requests:
            storage: 1Gi
---
apiVersion: v1
kind: Service
metadata:
  name: oasys-valkey
  namespace: {PLATFORM_NAMESPACE}
  labels:
    app.kubernetes.io/name: valkey
    oasys.dev/managed: "true"
spec:
  selector:
    app.kubernetes.io/name: valkey
  ports:
    - name: valkey
      port: {VALKEY_PORT}
      targetPort: valkey
"#,
        acl = indent_block(acl.trim_end(), 4),
        config = indent_block(&render_valkey_config(), 4),
        seed = indent_block(VALKEY_SEED_ACL, 14)
    ))
}

/// Renders zot's configuration: pull-through cache (docker.io, ghcr.io, quay.io, registry.k8s.io)
/// and local push registry in the same instance, with Prometheus metrics and the search/UI extensions.
pub fn render_zot_config() -> String {
    let mirrors = [
        ("https://registry-1.docker.io", "/docker.io"),
        ("https://ghcr.io", "/ghcr.io"),
        ("https://quay.io", "/quay.io"),
        ("https://registry.k8s.io", "/registry.k8s.io"),
    ]
    .iter()
    .map(|(url, dest)| {
        serde_json::json!({
            "urls": [url],
            "onDemand": true,
            "tlsVerify": true,
            "content": [{"prefix": "**", "destination": dest}]
        })
    })
    .collect::<Vec<_>>();
    let config = serde_json::json!({
        "distSpecVersion": "1.1.1",
        "storage": {"rootDirectory": "/var/lib/registry", "dedupe": true, "gc": true},
        "http": {"address": "0.0.0.0", "port": REGISTRY_PORT.to_string()},
        "log": {"level": "info"},
        "extensions": {
            "sync": {"enable": true, "registries": mirrors},
            "metrics": {"enable": true, "prometheus": {"path": "/metrics"}},
            "search": {"enable": true},
            "ui": {"enable": true}
        }
    });
    serde_json::to_string_pretty(&config).unwrap_or_default()
}

/// Renders the single zot registry (shared by `oasys cache`, Shipwright builds and GitOps OCI sources).
pub fn render_zot_manifests(storage_class: &str) -> String {
    let config = render_zot_config();
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: {REGISTRY_NAMESPACE}
  labels:
    kubernetes.io/metadata.name: {REGISTRY_NAMESPACE}
    oasys.dev/managed: "true"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: oasys-zot-config
  namespace: {REGISTRY_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
data:
  config.json: |
{config}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: oasys-oci-cache-data
  namespace: {REGISTRY_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  accessModes: ["ReadWriteOnce"]
  storageClassName: {storage_class}
  resources:
    requests:
      storage: 20Gi
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {REGISTRY_SERVICE}
  namespace: {REGISTRY_NAMESPACE}
  labels:
    app: {REGISTRY_SERVICE}
    oasys.dev/managed: "true"
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: {REGISTRY_SERVICE}
  template:
    metadata:
      labels:
        app: {REGISTRY_SERVICE}
        oasys.dev/managed: "true"
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "{REGISTRY_PORT}"
        prometheus.io/path: /metrics
    spec:
      containers:
        - name: zot
          image: {ZOT_IMAGE}
          imagePullPolicy: IfNotPresent
          args: ["serve", "/etc/zot/config.json"]
          ports:
            - name: http
              containerPort: {REGISTRY_PORT}
          readinessProbe:
            httpGet:
              path: /v2/
              port: http
            periodSeconds: 10
          resources:
            requests:
              cpu: 25m
              memory: 64Mi
            limits:
              memory: 512Mi
          volumeMounts:
            - name: zot-config
              mountPath: /etc/zot
              readOnly: true
            - name: data
              mountPath: /var/lib/registry
      volumes:
        - name: zot-config
          configMap:
            name: oasys-zot-config
        - name: data
          persistentVolumeClaim:
            claimName: oasys-oci-cache-data
---
apiVersion: v1
kind: Service
metadata:
  name: {REGISTRY_SERVICE}
  namespace: {REGISTRY_NAMESPACE}
  labels:
    app: {REGISTRY_SERVICE}
    oasys.dev/managed: "true"
spec:
  selector:
    app: {REGISTRY_SERVICE}
  ports:
    - name: http
      port: {REGISTRY_PORT}
      targetPort: http
"#,
        config = indent_block(&config, 4)
    )
}

/// Renders the cert-manager CA issuer backed by the Oasys Root CA (trusted by macOS via `oasys pki trust`),
/// so every in-cluster certificate is trusted by the host browsers and the project TLS bundle.
pub fn render_ca_issuer_manifests(paths: &OasysPaths) -> Result<String> {
    if !paths.root_ca_cert().exists() || !paths.root_ca_key().exists() {
        init_root_ca(paths, false)?;
    }
    let cert = fs::read_to_string(paths.root_ca_cert())
        .with_context(|| format!("Lecture {} impossible", paths.root_ca_cert().display()))?;
    let key = fs::read_to_string(paths.root_ca_key())
        .with_context(|| format!("Lecture {} impossible", paths.root_ca_key().display()))?;
    Ok(format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: {CA_SECRET}
  namespace: cert-manager
  labels:
    oasys.dev/managed: "true"
type: kubernetes.io/tls
stringData:
  tls.crt: |
{cert}
  tls.key: |
{key}
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: {CA_ISSUER}
  labels:
    oasys.dev/managed: "true"
spec:
  ca:
    secretName: {CA_SECRET}
"#,
        cert = indent_block(cert.trim_end(), 4),
        key = indent_block(key.trim_end(), 4)
    ))
}

/// Renders an Ingress discovered by the Oasys host gateway (`oasys gateway serve`) for a module UI.
pub fn render_ui_ingress(namespace: &str, name: &str, ui: &UiRoute, tld: &str) -> String {
    let UiRoute {
        host,
        service,
        port,
        annotations,
    } = *ui;
    let annotations = if annotations.is_empty() {
        String::new()
    } else {
        let lines: String = annotations
            .iter()
            .map(|(key, value)| format!("    {key}: \"{value}\"\n"))
            .collect();
        format!("  annotations:\n{lines}")
    };
    format!(
        r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {name}
  namespace: {namespace}
  labels:
    oasys.dev/managed: "true"
{annotations}spec:
  rules:
    - host: {host}.{tld}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: {service}
                port:
                  number: {port}
"#
    )
}

/// Inserts a CoreDNS `rewrite` rule (with answer rewriting) into the root server block.
/// Returns `None` when the rule is already present or no root block exists.
pub fn insert_coredns_rewrite(corefile: &str, from: &str, to: &str) -> Option<String> {
    let rule = format!("rewrite name exact {from} {to} answer auto");
    if corefile.lines().any(|line| line.trim() == rule) {
        return None;
    }
    let mut out = Vec::new();
    let mut inserted = false;
    for line in corefile.lines() {
        out.push(line.to_string());
        if !inserted && line.trim_start().starts_with(".:53") && line.trim_end().ends_with('{') {
            out.push(format!("    {rule}"));
            inserted = true;
        }
    }
    inserted.then(|| out.join("\n") + "\n")
}

/// Returns the exact-name rewrites managed in a CoreDNS root block.
///
/// The cluster bootstrap reapplies the CoreDNS base manifest after a host restart. Keeping
/// these rules separate from the base configuration prevents public OIDC names such as
/// `dex.oasys` from falling back to the host resolver between restarts.
pub fn coredns_exact_name_rewrites(corefile: &str) -> Vec<(String, String)> {
    corefile
        .lines()
        .filter_map(|line| {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            (parts.len() >= 5 && parts[0] == "rewrite" && parts[1] == "name" && parts[2] == "exact")
                .then(|| (parts[3].to_string(), parts[4].to_string()))
        })
        .collect()
}

/// Makes a public `<host>.<tld>` name resolve to its in-cluster Service from every pod.
pub fn ensure_coredns_rewrite(client: &OasysKubeClient, from: &str, to: &str) -> Result<bool> {
    let corefile = client
        .configmap_value("kube-system", "coredns", "Corefile")?
        .context("ConfigMap kube-system/coredns sans clé Corefile")?;
    match insert_coredns_rewrite(&corefile, from, to) {
        Some(updated) => {
            client.patch_configmap_value("kube-system", "coredns", "Corefile", &updated)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

fn basic_auth_secret(namespace: &str, name: &str, username: &str, password: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: {name}
  namespace: {namespace}
  labels:
    oasys.dev/managed: "true"
type: kubernetes.io/basic-auth
stringData:
  username: {username}
  password: "{password}"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secrets() -> PlatformSecrets {
        let mut secrets = PlatformSecrets {
            postgres_admin: "admin-pw".into(),
            postgres_superuser: "super-pw".into(),
            valkey_admin: "valkey-pw".into(),
            dex_admin_password: "dex-pw".into(),
            dex_admin_hash: "$2b$12$hash".into(),
            oauth2_cookie_secret: "0123456789abcdef0123456789abcdef".into(),
            ..Default::default()
        };
        for c in POSTGRES_CONSUMERS {
            secrets
                .postgres_roles
                .insert(c.name.into(), format!("{}-pw", c.name));
        }
        for c in VALKEY_CONSUMERS {
            secrets
                .valkey_users
                .insert(c.user.into(), format!("{}-pw", c.user));
        }
        for c in OIDC_CLIENTS {
            secrets
                .oidc_clients
                .insert(c.id.into(), format!("{}-secret", c.id));
        }
        secrets
    }

    fn kinds(raw: &str) -> Vec<String> {
        serde_yaml_ng::Deserializer::from_str(raw)
            .map(|doc| {
                let v = serde_yaml_ng::Value::deserialize(doc).unwrap();
                v.get("kind").and_then(|k| k.as_str()).unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn stateful_modules_use_the_cluster_storage_class() {
        let postgres = render_postgres_manifests(&sample_secrets(), "oasys-apfs").unwrap();
        let valkey = render_valkey_manifests(&sample_secrets(), "oasys-apfs").unwrap();
        let zot = render_zot_manifests("oasys-apfs");
        for yaml in [&postgres, &valkey, &zot] {
            assert!(yaml.contains("oasys-apfs"));
            assert!(!yaml.contains(crate::platform::LOCAL_PATH_STORAGE_CLASS));
        }
    }

    #[test]
    fn single_postgres_cluster_declares_one_role_per_consumer() {
        let yaml =
            render_postgres_manifests(&sample_secrets(), crate::platform::LOCAL_PATH_STORAGE_CLASS)
                .unwrap();
        let kinds = kinds(&yaml);
        assert_eq!(kinds.iter().filter(|k| *k == "Cluster").count(), 1);
        assert_eq!(kinds.iter().filter(|k| *k == "Service").count(), 1);
        for consumer in POSTGRES_CONSUMERS {
            assert!(yaml.contains(&format!("- name: {}\n", consumer.name)));
            assert!(yaml.contains(&format!("name: oasys-pg-{}", consumer.name)));
        }
        assert!(yaml.contains("cnpg.io/instanceRole: primary"));
        assert!(yaml.contains("owner: oasys_admin"));
    }

    #[test]
    fn consumer_database_targets_shared_cluster() {
        let consumer = postgres_consumer(PlatformComponent::OpenFga).unwrap();
        let yaml = render_postgres_database(consumer);
        assert!(yaml.contains("kind: Database"));
        assert!(yaml.contains("name: oasys-postgres"));
        assert!(yaml.contains("owner: openfga"));
        let uri = postgres_uri(&sample_secrets(), consumer).unwrap();
        assert_eq!(
            uri,
            "postgres://openfga:openfga-pw@oasys-postgres.oasys-platform.svc.cluster.local:5432/openfga?sslmode=require"
        );
    }

    #[test]
    fn valkey_acl_disables_default_user_and_isolates_consumers() {
        let acl = render_valkey_platform_acl(&sample_secrets()).unwrap();
        assert!(acl.starts_with("user default off\n"));
        assert!(acl.contains("user argocd on >argocd-pw ~* +@all -@admin"));
        assert!(acl.contains("user oauth2_proxy on >oauth2_proxy-pw ~_oasys_auth*"));
        let yaml =
            render_valkey_manifests(&sample_secrets(), crate::platform::LOCAL_PATH_STORAGE_CLASS)
                .unwrap();
        assert_eq!(
            kinds(&yaml),
            vec!["Secret", "ConfigMap", "StatefulSet", "Service"]
        );
        assert!(yaml.contains("aclfile /data/users.acl"));
        assert!(yaml.contains(VALKEY_IMAGE));
    }

    #[test]
    fn zot_is_pinned_and_serves_cache_and_push() {
        let yaml = render_zot_manifests(crate::platform::LOCAL_PATH_STORAGE_CLASS);
        assert!(yaml.contains(ZOT_IMAGE));
        assert!(!yaml.contains(":latest"));
        let config: serde_json::Value = serde_json::from_str(&render_zot_config()).unwrap();
        assert_eq!(
            config["extensions"]["sync"]["registries"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(config["extensions"]["metrics"]["enable"], true);
        assert_eq!(
            kinds(&yaml),
            vec![
                "Namespace",
                "ConfigMap",
                "PersistentVolumeClaim",
                "Deployment",
                "Service"
            ]
        );
    }

    #[test]
    fn coredns_rewrite_is_inserted_once_in_root_block() {
        let corefile = ".:53 {\n    errors\n    forward . /etc/resolv.conf\n}\n";
        let updated =
            insert_coredns_rewrite(corefile, "dex.oasys", "dex.oasys-auth.svc.cluster.local")
                .unwrap();
        assert!(updated.contains(
            ".:53 {\n    rewrite name exact dex.oasys dex.oasys-auth.svc.cluster.local answer auto\n    errors"
        ));
        assert!(
            insert_coredns_rewrite(&updated, "dex.oasys", "dex.oasys-auth.svc.cluster.local")
                .is_none()
        );
        assert!(insert_coredns_rewrite("example.org {\n}\n", "a", "b").is_none());
    }

    #[test]
    fn coredns_rewrites_are_recoverable_from_a_previous_corefile() {
        let corefile = ".:53 {\n    rewrite name exact dex.oasys dex.oasys-auth.svc.cluster.local answer auto\n    rewrite name suffix apps.oasys apps.internal\n    rewrite name exact pocket.oasys pocket.oasys-auth.svc.cluster.local answer auto\n}\n";
        assert_eq!(
            coredns_exact_name_rewrites(corefile),
            vec![
                (
                    "dex.oasys".into(),
                    "dex.oasys-auth.svc.cluster.local".into()
                ),
                (
                    "pocket.oasys".into(),
                    "pocket.oasys-auth.svc.cluster.local".into()
                ),
            ]
        );
    }

    #[test]
    fn ui_ingress_carries_gateway_annotations() {
        let ui = UiRoute {
            host: "dex",
            service: "dex",
            port: 443,
            annotations: &[("oasys.dev/backend-protocol", "https")],
        };
        let yaml = render_ui_ingress("oasys-auth", "oasys-dex", &ui, "oasys");
        assert!(yaml.contains("  annotations:\n    oasys.dev/backend-protocol: \"https\"\nspec:"));
        assert!(yaml.contains("host: dex.oasys") && yaml.contains("number: 443"));
        let plain = UiRoute {
            annotations: &[],
            ..ui
        };
        assert!(
            !render_ui_ingress("oasys-auth", "oasys-dex", &plain, "oasys").contains("annotations")
        );
    }

    #[test]
    fn every_backend_provider_is_a_known_component_or_the_stack() {
        assert_eq!(
            SharedBackend::Postgres.provider(),
            Some(PlatformComponent::Postgres)
        );
        assert_eq!(SharedBackend::Oidc.provider(), Some(PlatformComponent::Dex));
        assert!(SharedBackend::Prometheus.provider().is_none());
        assert_eq!(oidc_issuer("oasys"), "https://dex.oasys/dex");
    }
}
