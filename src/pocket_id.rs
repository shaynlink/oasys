//! Pocket ID : fournisseur OIDC à passkeys seules (Touch ID, clé de sécurité), branché en amont
//! de Dex (connecteur « Passkey »). Rendu natif plutôt que le chart : Pocket ID sert lui-même le
//! TLS (Root CA Oasys) pour que son issuer `https://id.<tld>` soit le même depuis le Mac et depuis
//! Dex, et les sondes du chart parlent HTTP clair sur ce port.

use crate::pki::ensure_domain_cert;
use crate::platform::PlatformContext;
use crate::platform_shared::{
    AUTH_NAMESPACE, POSTGRES_CONSUMERS, PlatformSecrets, postgres_uri, public_url,
};
use crate::render::{indent_block, render_tls_secret};
use anyhow::{Context, Result, bail};
use http::{Method, Request, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

pub const POCKET_ID_HOST: &str = "id";
pub const POCKET_ID_SERVICE: &str = "pocket-id";
pub const POCKET_ID_HTTPS_PORT: u16 = 443;
pub const POCKET_ID_IMAGE: &str = "ghcr.io/pocket-id/pocket-id:v3.0.0";
pub const POCKET_ID_VERSION: &str = "3.0.0";
const POCKET_ID_TLS_SECRET: &str = "pocket-id-tls";
const POCKET_ID_ENV_SECRET: &str = "pocket-id-env";
/// Rôle et base Postgres de Pocket ID.
pub const POCKET_ID_DATABASE: &str = "pocketid";
/// Client OIDC de Dex dans Pocket ID (identifiant choisi par Oasys, donc stable).
pub const DEX_CLIENT_ID: &str = "dex";
/// Clé du secret de ce client dans `PlatformSecrets::oidc_clients`.
pub const DEX_CLIENT_SECRET_KEY: &str = "pocket-id/dex";

/// Un client OIDC de Pocket ID, sous un identifiant choisi par Oasys, donc stable.
pub struct Client {
    pub id: &'static str,
    name: &'static str,
    /// Clé de son secret dans `PlatformSecrets::oidc_clients`.
    pub secret: &'static str,
    pkce: bool,
}

/// Dex, sur le cluster.
pub const DEX_CLIENT: Client = Client {
    id: DEX_CLIENT_ID,
    name: "Oasys (Dex)",
    secret: DEX_CLIENT_SECRET_KEY,
    pkce: false,
};
/// Le gateway, pour le moteur natif.
pub const GATEWAY_CLIENT: Client = Client {
    id: "oasys",
    name: "Oasys",
    secret: "pocket-id/gateway",
    pkce: true,
};
/// Identifiant du connecteur Dex (apparaît dans les `sub` émis par Dex).
pub const DEX_CONNECTOR_ID: &str = "passkey";

/// Nom du répertoire d'adresses interne. Les adresses sont des identités Oasys : elles ne
/// dépendent ni d'un fournisseur SMTP tiers, ni de l'adresse personnelle renseignée lors du
/// bootstrap.
pub const INTERNAL_MAIL_DOMAIN: &str = "mail.oasys";
const IDENTITY_MAIL_ENV_SECRET: &str = "oasys-identity-mail-env";
const IDENTITY_MAIL_CONFIGMAP: &str = "oasys-identity-mail-sync";
const IDENTITY_MAIL_JOB: &str = "oasys-identity-mail-sync";
const IDENTITY_MAIL_NODE_IMAGE: &str = "node:24.13.0-alpine3.22";
const IDENTITY_MAIL_POSTGRES_IMAGE: &str = "postgres:17.6-alpine3.22";

pub fn issuer(tld: &str) -> String {
    public_url(POCKET_ID_HOST, tld)
}

/// Rend le réconciliateur qui fait de Pocket ID une projection de l'identité Oasys.
///
/// Chaque passage conserve une adresse Oasys déjà attribuée (un renommage ne casse donc pas les
/// sessions ni les liens), attribue une adresse aux nouveaux comptes, met `emailVerified=true`
/// dans Pocket ID, puis écrit le même annuaire dans PostgreSQL. Les deux écritures sont
/// idempotentes : un échec temporaire est repris par l'exécution suivante.
fn render_identity_mail_manifests(ctx: &PlatformContext<'_>) -> Result<String> {
    let postgres_password = ctx.secrets.postgres_role_password(POCKET_ID_DATABASE)?;
    let script = identity_mail_sync_script(INTERNAL_MAIL_DOMAIN);
    Ok(format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: {IDENTITY_MAIL_ENV_SECRET}
  namespace: {AUTH_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
    oasys.dev/identity-plane: "true"
type: Opaque
stringData:
  POCKET_ID_API_KEY: "{api_key}"
  PGHOST: "{postgres_host}"
  PGPORT: "{postgres_port}"
  PGDATABASE: "{database}"
  PGUSER: "{database}"
  PGPASSWORD: "{postgres_password}"
  PGSSLMODE: "require"
  POCKET_ID_URL: "{issuer}"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {IDENTITY_MAIL_CONFIGMAP}
  namespace: {AUTH_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
    oasys.dev/identity-plane: "true"
data:
  sync.mjs: |
{script}
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: {IDENTITY_MAIL_JOB}
  namespace: {AUTH_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
    oasys.dev/identity-plane: "true"
spec:
  schedule: "*/1 * * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 1
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 3
      activeDeadlineSeconds: 240
      template:
        metadata:
          labels:
            app: {IDENTITY_MAIL_JOB}
            oasys.dev/managed: "true"
        spec:
          automountServiceAccountToken: false
          restartPolicy: OnFailure
          securityContext:
            runAsNonRoot: true
            fsGroup: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: reconcile-pocket-id
              image: {IDENTITY_MAIL_NODE_IMAGE}
              imagePullPolicy: IfNotPresent
              command: ["node", "/script/sync.mjs"]
              envFrom:
                - secretRef:
                    name: {IDENTITY_MAIL_ENV_SECRET}
              env:
                - name: NODE_EXTRA_CA_CERTS
                  value: /etc/oasys/ca/oasys-root-ca.crt
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities:
                  drop: ["ALL"]
                runAsUser: 1000
                runAsGroup: 1000
              volumeMounts:
                - name: script
                  mountPath: /script
                  readOnly: true
                - name: ca
                  mountPath: /etc/oasys/ca
                  readOnly: true
                - name: work
                  mountPath: /work
            - name: persist-directory
              image: {IDENTITY_MAIL_POSTGRES_IMAGE}
              imagePullPolicy: IfNotPresent
              command:
                - sh
                - -ec
                - |
                  for attempt in $(seq 1 120); do
                    test -s /work/identity.sql && exec psql -v ON_ERROR_STOP=1 -f /work/identity.sql
                    sleep 1
                  done
                  echo "identity synchronizer did not produce a PostgreSQL transaction" >&2
                  exit 1
              envFrom:
                - secretRef:
                    name: {IDENTITY_MAIL_ENV_SECRET}
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities:
                  drop: ["ALL"]
                runAsUser: 999
                runAsGroup: 999
              volumeMounts:
                - name: work
                  mountPath: /work
          volumes:
            - name: script
              configMap:
                name: {IDENTITY_MAIL_CONFIGMAP}
            - name: ca
              configMap:
                name: oasys-ca-bundle
            - name: work
              emptyDir: {{}}
"#,
        api_key = ctx.secrets.pocket_id_api_key,
        postgres_host = crate::platform_shared::POSTGRES_HOST,
        postgres_port = crate::platform_shared::POSTGRES_PORT,
        database = POCKET_ID_DATABASE,
        postgres_password = postgres_password,
        issuer = issuer(ctx.tld),
        script = indent_block(&script, 4),
    ))
}

fn identity_mail_sync_script(domain: &str) -> String {
    // No external npm package: this runs in the stock Node image and keeps both the Pocket ID
    // API interaction and SQL generation reviewable in the Oasys manifest.
    format!("const domain = {domain:?};\n")
        + r#"import { writeFileSync } from "node:fs";

const apiUrl = process.env.POCKET_ID_URL;
const apiKey = process.env.POCKET_ID_API_KEY;
if (!apiUrl || !apiKey) throw new Error("identity mail credentials are missing");

const quoteSql = (value) => `'${String(value).replaceAll("'", "''")}'`;
const canonicalLocalPart = (username, id) => {
  const normalized = String(username ?? "").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return normalized || `user-${String(id).toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12)}`;
};
const isInternalAddress = (email) => typeof email === "string" && email.toLowerCase().endsWith(`@${domain}`);
const request = async (path, options = {}) => {
  const response = await fetch(new URL(path, apiUrl), {
    ...options,
    headers: { "accept": "application/json", "x-api-key": apiKey, ...(options.headers ?? {}) },
  });
  if (!response.ok) throw new Error(`Pocket ID API request failed: ${response.status}`);
  return response.status === 204 ? null : response.json();
};

const users = [];
for (let page = 1; ; page += 1) {
  const payload = await request(`/api/admin/users?pagination%5Bpage%5D=${page}&pagination%5Blimit%5D=100`);
  users.push(...(payload.data ?? payload));
  if (!payload.pagination || page >= payload.pagination.totalPages) break;
}

const allocatedAddresses = new Set(
  users.filter((user) => isInternalAddress(user.email)).map((user) => user.email.toLowerCase()),
);
const rows = [];
for (const user of users) {
  let address = isInternalAddress(user.email)
    ? user.email.toLowerCase()
    : `${canonicalLocalPart(user.username, user.id)}@${domain}`;
  if (!isInternalAddress(user.email) && allocatedAddresses.has(address)) {
    address = `${canonicalLocalPart(user.username, user.id)}-${String(user.id).replace(/[^a-z0-9]/gi, "").slice(0, 8)}@${domain}`;
  }
  allocatedAddresses.add(address);
  if (user.email !== address || user.emailVerified !== true) {
    await request(`/api/admin/users/${encodeURIComponent(user.id)}`, {
      method: "PATCH",
      headers: { "content-type": "application/merge-patch+json" },
      body: JSON.stringify({
        email: address,
        emailVerified: true,
      }),
    });
  }
  rows.push(`(${quoteSql(user.id)}, ${quoteSql(user.username)}, ${quoteSql(address)}, true, ${Boolean(user.disabled)})`);
}

const sql = [
  "BEGIN;",
  "CREATE TABLE IF NOT EXISTS oasys_identity_mailboxes (pocket_id_user_id text PRIMARY KEY, username text NOT NULL UNIQUE, address text NOT NULL UNIQUE CHECK (address = lower(address)), email_verified boolean NOT NULL CHECK (email_verified), disabled boolean NOT NULL DEFAULT false, provisioned_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());",
  "CREATE OR REPLACE FUNCTION oasys_identity_mailboxes_touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.updated_at = now(); RETURN NEW; END; $$;",
  "DROP TRIGGER IF EXISTS oasys_identity_mailboxes_touch_updated_at ON oasys_identity_mailboxes;",
  "CREATE TRIGGER oasys_identity_mailboxes_touch_updated_at BEFORE UPDATE ON oasys_identity_mailboxes FOR EACH ROW EXECUTE FUNCTION oasys_identity_mailboxes_touch_updated_at();",
  rows.length ? `INSERT INTO oasys_identity_mailboxes (pocket_id_user_id, username, address, email_verified, disabled) VALUES ${rows.join(", ")} ON CONFLICT (pocket_id_user_id) DO UPDATE SET username = EXCLUDED.username, address = EXCLUDED.address, email_verified = EXCLUDED.email_verified, disabled = EXCLUDED.disabled;` : "SELECT 1;",
  "COMMIT;",
].join("\n");
writeFileSync("/work/identity.sql", sql, { mode: 0o644 });
"#
}

/// Secret d'environnement, certificat, Deployment et Service de Pocket ID.
pub fn render_manifests(ctx: &PlatformContext<'_>) -> Result<String> {
    let secrets = ctx.secrets;
    let consumer = POSTGRES_CONSUMERS
        .iter()
        .find(|c| c.name == POCKET_ID_DATABASE)
        .context("Pocket ID doit être consommateur Postgres")?;
    let env = json!({
        "DB_CONNECTION_STRING": postgres_uri(secrets, consumer)?,
        "ENCRYPTION_KEY": secrets.pocket_id_encryption_key,
        "STATIC_API_KEY": secrets.pocket_id_api_key,
    });
    let env_yaml = serde_yaml_ng::to_string(&env).context("Sérialisation de l'environnement")?;
    let checksum = hex::encode(Sha256::digest(env_yaml.as_bytes()));
    let (fullchain, key) =
        ensure_domain_cert(ctx.paths, &format!("{POCKET_ID_HOST}.{}", ctx.tld), &[])?;
    let tls = render_tls_secret(AUTH_NAMESPACE, POCKET_ID_TLS_SECRET, &fullchain, &key);
    let app_url = issuer(ctx.tld);
    let pocket_id = format!(
        r#"apiVersion: v1
kind: Secret
metadata:
  name: {POCKET_ID_ENV_SECRET}
  namespace: {AUTH_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
type: Opaque
stringData:
{env}
---
{tls}---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {POCKET_ID_SERVICE}
  namespace: {AUTH_NAMESPACE}
  labels:
    app: {POCKET_ID_SERVICE}
    oasys.dev/managed: "true"
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: {POCKET_ID_SERVICE}
  template:
    metadata:
      labels:
        app: {POCKET_ID_SERVICE}
      annotations:
        checksum/env: "{checksum}"
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: pocket-id
          image: {POCKET_ID_IMAGE}
          env:
            - name: APP_URL
              value: "{app_url}"
            - name: TRUST_PROXY
              value: "true"
            - name: FILE_BACKEND
              value: database
            - name: TLS_CERT_FILE
              value: /etc/pocket-id-tls/tls.crt
            - name: TLS_KEY_FILE
              value: /etc/pocket-id-tls/tls.key
            - name: AUTO_CREATE_CLIENT_SECRET
              value: "false"
            - name: ANALYTICS_DISABLED
              value: "true"
            - name: VERSION_CHECK_DISABLED
              value: "true"
          envFrom:
            - secretRef:
                name: {POCKET_ID_ENV_SECRET}
          ports:
            - name: https
              containerPort: 1411
              protocol: TCP
          startupProbe:
            httpGet:
              path: /livez
              port: https
              scheme: HTTPS
            periodSeconds: 5
            failureThreshold: 60
          livenessProbe:
            httpGet:
              path: /livez
              port: https
              scheme: HTTPS
            periodSeconds: 20
          readinessProbe:
            httpGet:
              path: /healthz
              port: https
              scheme: HTTPS
            periodSeconds: 5
          resources:
            requests:
              cpu: 10m
              memory: 64Mi
            limits:
              memory: 192Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          volumeMounts:
            - name: data
              mountPath: /app/data
            - name: cache
              mountPath: /app/cache
            - name: tmp
              mountPath: /tmp
            - name: tls
              mountPath: /etc/pocket-id-tls
              readOnly: true
      volumes:
        - name: data
          emptyDir: {{}}
        - name: cache
          emptyDir: {{}}
        - name: tmp
          emptyDir: {{}}
        - name: tls
          secret:
            secretName: {POCKET_ID_TLS_SECRET}
---
apiVersion: v1
kind: Service
metadata:
  name: {POCKET_ID_SERVICE}
  namespace: {AUTH_NAMESPACE}
  labels:
    oasys.dev/managed: "true"
spec:
  selector:
    app: {POCKET_ID_SERVICE}
  ports:
    - name: https
      port: {POCKET_ID_HTTPS_PORT}
      targetPort: https
"#,
        env = indent_block(env_yaml.trim_end(), 2),
    );
    Ok(format!(
        "{pocket_id}---\n{}",
        render_identity_mail_manifests(ctx)?
    ))
}

/// Connecteur Dex « Passkey » : Dex délègue l'authentification à Pocket ID. Les deux adresses sont
/// les issuers de Pocket ID et de Dex.
pub fn dex_connector(secrets: &PlatformSecrets, pocket_id: &str, dex: &str) -> Result<Value> {
    Ok(json!({
        "type": "oidc",
        "id": DEX_CONNECTOR_ID,
        "name": "Passkey",
        "config": {
            "issuer": pocket_id,
            "clientID": DEX_CLIENT_ID,
            "clientSecret": secrets.oidc_client_secret(DEX_CLIENT_SECRET_KEY)?,
            "redirectURI": dex_callback(dex),
            "scopes": ["openid", "profile", "email", "groups"],
            "getUserInfo": true,
            "insecureEnableGroups": true,
            // Oasys attribue et vérifie l'adresse interne dans le réconciliateur de l'identity
            // plane. Dex ne doit jamais transformer un e-mail externe non vérifié en identité.
            "insecureSkipEmailVerified": false,
            "userNameKey": "preferred_username"
        }
    }))
}

fn dex_callback(dex: &str) -> String {
    format!("{dex}/callback")
}

/// Adresses internes des comptes, par identifiant. `known` contient celles déjà attribuées : un
/// compte garde la sienne quoi qu'il saisisse, même renommé. Les autres en reçoivent une libre,
/// tirée de leur nom d'utilisateur. Sans registre (`None`), les adresses internes en place sont
/// reprises. Un compte supprimé libère la sienne.
pub fn assign_addresses(
    accounts: &[Account],
    known: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut addresses = accounts
        .iter()
        .filter_map(|account| {
            let address = match known {
                Some(known) => known.get(&account.id)?.clone(),
                None => Some(account.email.to_lowercase()).filter(|email| is_internal(email))?,
            };
            Some((account.id.clone(), address))
        })
        .collect::<BTreeMap<_, _>>();
    let mut taken = addresses.values().cloned().collect::<HashSet<_>>();
    for account in accounts {
        if !addresses.contains_key(&account.id) {
            let address = new_address(account, &taken);
            taken.insert(address.clone());
            addresses.insert(account.id.clone(), address);
        }
    }
    addresses
}

fn new_address(account: &Account, taken: &HashSet<String>) -> String {
    let mut name = String::new();
    for c in account.username.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    let id = |length| {
        let id = account.id.to_lowercase();
        id.chars()
            .filter(char::is_ascii_alphanumeric)
            .take(length)
            .collect::<String>()
    };
    let name = match name.trim_end_matches('-') {
        "" => format!("user-{}", id(12)),
        name => name.to_string(),
    };
    let address = format!("{name}@{INTERNAL_MAIL_DOMAIN}");
    if taken.contains(&address) {
        return format!("{name}-{}@{INTERNAL_MAIL_DOMAIN}", id(8));
    }
    address
}

/// `email` en minuscules.
fn is_internal(email: &str) -> bool {
    email
        .strip_suffix(INTERNAL_MAIL_DOMAIN)
        .is_some_and(|local| local.ends_with('@'))
}

/// Compte de Pocket ID, tel que son API d'administration le décrit.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub id: String,
    pub username: String,
    #[serde(default, deserialize_with = "null_is_empty")]
    pub email: String,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub disabled: bool,
}

fn null_is_empty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

pub fn api_request(
    api_key: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Request<Vec<u8>>> {
    let content_type = match method {
        Method::PATCH => "application/merge-patch+json",
        _ => "application/json",
    };
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header("x-api-key", api_key)
        .header("accept", "application/json");
    Ok(match body {
        Some(body) => builder
            .header("content-type", content_type)
            .body(serde_json::to_vec(body)?)?,
        None => builder.body(Vec::new())?,
    })
}

/// N'exige plus d'adresse à la création d'un compte : Oasys attribue la sienne.
pub fn make_email_optional(
    send: impl Fn(Request<Vec<u8>>) -> Result<(StatusCode, String)>,
    api_key: &str,
) -> Result<()> {
    let (status, body) = send(api_request(
        api_key,
        Method::PATCH,
        "/api/admin/application-configuration",
        Some(&json!({"requireUserEmail": "false"})),
    )?)?;
    if !status.is_success() {
        bail!("Réglage de l'adresse des comptes dans Pocket ID impossible : {status} {body}");
    }
    Ok(())
}

/// Inscrit Dex comme client OIDC de Pocket ID ; `dex` est son issuer.
pub fn ensure_dex_client(
    send: impl Fn(Request<Vec<u8>>) -> Result<(StatusCode, String)>,
    secrets: &PlatformSecrets,
    dex: &str,
) -> Result<()> {
    ensure_client(send, secrets, &DEX_CLIENT, &dex_callback(dex))
}

/// Inscrit un client OIDC dans Pocket ID (idempotent), avec son adresse de retour et le secret
/// généré par Oasys. `send` transmet une requête à Pocket ID.
pub fn ensure_client(
    send: impl Fn(Request<Vec<u8>>) -> Result<(StatusCode, String)>,
    secrets: &PlatformSecrets,
    client: &Client,
    callback: &str,
) -> Result<()> {
    let call = |method: Method, path: &str, body: Option<&Value>| {
        send(api_request(&secrets.pocket_id_api_key, method, path, body)?)
    };
    let id = client.id;
    let path = format!("/api/admin/clients/{id}");

    // Pocket ID vient d'être (re)déployé : attendre qu'il réponde.
    let deadline = Instant::now() + Duration::from_secs(180);
    let (status, _) = loop {
        match call(Method::GET, &path, None) {
            Ok((status, body)) if status != StatusCode::SERVICE_UNAVAILABLE => {
                break (status, body);
            }
            result if Instant::now() > deadline => {
                let detail = match result {
                    Ok((status, body)) => format!("{status} {body}"),
                    Err(e) => format!("{e:#}"),
                };
                bail!("Pocket ID ne répond pas : {detail}");
            }
            _ => std::thread::sleep(Duration::from_secs(3)),
        }
    };

    let client_body = json!({
        "id": id,
        "name": client.name,
        "callbackURLs": [callback],
        "isPublic": false,
        "pkceEnabled": client.pkce,
        "skipConsent": true
    });
    match status {
        StatusCode::OK => {
            let (status, body) = call(Method::PUT, &path, Some(&client_body))?;
            if !status.is_success() {
                bail!("Mise à jour du client {id} dans Pocket ID impossible : {status} {body}");
            }
        }
        StatusCode::NOT_FOUND => {
            let (status, body) = call(Method::POST, "/api/admin/clients", Some(&client_body))?;
            if !status.is_success() {
                bail!("Création du client {id} dans Pocket ID impossible : {status} {body}");
            }
            println!("    Pocket ID : client OIDC « {id} » créé");
        }
        other => bail!("Pocket ID : lecture du client {id} impossible ({other})"),
    }

    let (status, body) = call(Method::GET, &format!("{path}/secrets"), None)?;
    if !status.is_success() {
        bail!("Pocket ID : lecture des secrets du client {id} impossible : {status} {body}");
    }
    let listed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let has_secret = listed
        .as_array()
        .or_else(|| listed.get("data").and_then(Value::as_array))
        .is_some_and(|secrets| !secrets.is_empty());
    if !has_secret {
        let secret = json!({"secret": secrets.oidc_client_secret(client.secret)?});
        let (status, body) = call(Method::POST, &format!("{path}/secrets"), Some(&secret))?;
        if !status.is_success() {
            bail!(
                "Pocket ID : enregistrement du secret du client {id} impossible : {status} {body}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> PlatformSecrets {
        let mut secrets = PlatformSecrets {
            pocket_id_encryption_key: "k".repeat(32),
            pocket_id_api_key: "a".repeat(32),
            ..Default::default()
        };
        secrets
            .postgres_roles
            .insert(POCKET_ID_DATABASE.into(), "pw".into());
        secrets
            .oidc_clients
            .insert(DEX_CLIENT_SECRET_KEY.into(), "s".repeat(32));
        secrets
    }

    #[test]
    fn dex_connector_points_at_pocket_id() {
        let connector =
            dex_connector(&secrets(), &issuer("oasys"), "https://dex.oasys/dex").unwrap();
        assert_eq!(connector["config"]["issuer"], "https://id.oasys");
        assert_eq!(
            connector["config"]["redirectURI"],
            "https://dex.oasys/dex/callback"
        );
        assert_eq!(connector["config"]["clientID"], DEX_CLIENT_ID);
        assert_eq!(connector["config"]["insecureSkipEmailVerified"], false);
    }

    #[test]
    fn identity_sync_persists_verified_internal_addresses() {
        let script = identity_mail_sync_script(INTERNAL_MAIL_DOMAIN);
        assert!(script.contains("mail.oasys"));
        assert!(script.contains("emailVerified: true"));
        assert!(script.contains("oasys_identity_mailboxes"));
        assert!(script.contains("ON CONFLICT (pocket_id_user_id)"));
        assert!(script.contains("pagination%5Bpage%5D"));
        assert!(script.contains("method: \"PATCH\""));
    }

    fn account(id: &str, username: &str, email: &str) -> Account {
        Account {
            id: id.into(),
            username: username.into(),
            email: email.into(),
            email_verified: false,
            disabled: false,
        }
    }

    #[test]
    fn accounts_get_one_internal_address_each() {
        let accounts = [
            account("2", "Ada", "a@b.c"),
            account("1", "x", "Ada@mail.oasys"),
            account("3", "Jean  Dupont!", ""),
            account("4-F", "é", ""),
            // Le domaine d'un autre, qui finit pareil, n'est pas le nôtre.
            account("5", "eve", "a@notmail.oasys"),
        ];
        let addresses = assign_addresses(&accounts, None);
        let expected = [
            ("1", "ada@mail.oasys"),
            ("2", "ada-2@mail.oasys"),
            ("3", "jean-dupont@mail.oasys"),
            ("4-F", "user-4f@mail.oasys"),
            ("5", "eve@mail.oasys"),
        ];
        assert_eq!(
            addresses,
            expected.map(|(id, email)| (id.into(), email.into())).into()
        );
    }

    #[test]
    fn nobody_chooses_an_internal_address() {
        let known = BTreeMap::from([
            ("1".to_string(), "ada@mail.oasys".to_string()),
            ("gone".to_string(), "bob@mail.oasys".to_string()),
        ]);
        let accounts = [
            // Renommé, et son adresse remplacée dans les réglages du compte.
            account("1", "lovelace", "boss@mail.oasys"),
            // Saisie à l'inscription.
            account("2", "eve", "ada@mail.oasys"),
            account("3", "bob", ""),
        ];
        let addresses = assign_addresses(&accounts, Some(&known));
        let expected = [
            ("1", "ada@mail.oasys"),
            ("2", "eve@mail.oasys"),
            ("3", "bob@mail.oasys"),
        ];
        assert_eq!(
            addresses,
            expected.map(|(id, email)| (id.into(), email.into())).into()
        );
    }

    #[test]
    fn api_requests_carry_the_static_key() {
        let req =
            api_request(&"a".repeat(32), Method::GET, "/api/admin/clients/dex", None).unwrap();
        assert_eq!(req.headers()["x-api-key"], "a".repeat(32).as_str());
    }
}
