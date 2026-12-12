//! Pocket ID : fournisseur OIDC à passkeys seules (Touch ID, clé de sécurité), branché en amont
//! de Dex (connecteur « Passkey »). Rendu natif plutôt que le chart : Pocket ID sert lui-même le
//! TLS (Root CA Oasys) pour que son issuer `https://id.<tld>` soit le même depuis le Mac et depuis
//! Dex, et les sondes du chart parlent HTTP clair sur ce port.

use crate::kube_client::OasysKubeClient;
use crate::pki::ensure_domain_cert;
use crate::platform::PlatformContext;
use crate::platform_shared::{
    AUTH_NAMESPACE, DEX_HOST, POSTGRES_CONSUMERS, PlatformSecrets, postgres_uri, public_url,
};
use crate::render::{indent_block, render_tls_secret};
use anyhow::{Context, Result, bail};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
/// Identifiant du connecteur Dex (apparaît dans les `sub` émis par Dex).
pub const DEX_CONNECTOR_ID: &str = "passkey";

pub fn issuer(tld: &str) -> String {
    public_url(POCKET_ID_HOST, tld)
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
    let (fullchain, key) = ensure_domain_cert(ctx.paths, &format!("{POCKET_ID_HOST}.{}", ctx.tld))?;
    let tls = render_tls_secret(AUTH_NAMESPACE, POCKET_ID_TLS_SECRET, &fullchain, &key);
    let app_url = issuer(ctx.tld);
    Ok(format!(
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
    ))
}

/// Connecteur Dex « Passkey » : Dex délègue l'authentification à Pocket ID.
pub fn dex_connector(secrets: &PlatformSecrets, tld: &str) -> Result<Value> {
    Ok(json!({
        "type": "oidc",
        "id": DEX_CONNECTOR_ID,
        "name": "Passkey",
        "config": {
            "issuer": issuer(tld),
            "clientID": DEX_CLIENT_ID,
            "clientSecret": secrets.oidc_client_secret(DEX_CLIENT_SECRET_KEY)?,
            "redirectURI": dex_callback(tld),
            "scopes": ["openid", "profile", "email", "groups"],
            "getUserInfo": true,
            "insecureEnableGroups": true,
            // Pocket ID n'envoie pas de courriel de vérification en local.
            "insecureSkipEmailVerified": true,
            "userNameKey": "preferred_username"
        }
    }))
}

fn dex_callback(tld: &str) -> String {
    format!("{}/dex/callback", public_url(DEX_HOST, tld))
}

fn api_request(
    secrets: &PlatformSecrets,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Request<Vec<u8>>> {
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header("x-api-key", &secrets.pocket_id_api_key)
        .header("accept", "application/json");
    Ok(match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body)?)?,
        None => builder.body(Vec::new())?,
    })
}

/// Inscrit Dex comme client OIDC de Pocket ID (idempotent) : identifiant `dex`, callback de Dex,
/// secret généré par Oasys. Pocket ID est joint par le proxy de service de l'apiserver.
pub fn ensure_dex_client(
    client: &OasysKubeClient,
    secrets: &PlatformSecrets,
    tld: &str,
) -> Result<()> {
    let service = format!("https:{POCKET_ID_SERVICE}:{POCKET_ID_HTTPS_PORT}");
    let call = |method: Method, path: &str, body: Option<&Value>| {
        client.service_proxy(
            AUTH_NAMESPACE,
            &service,
            api_request(secrets, method, path, body)?,
        )
    };
    let path = format!("/api/admin/clients/{DEX_CLIENT_ID}");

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
        "id": DEX_CLIENT_ID,
        "name": "Oasys (Dex)",
        "callbackURLs": [dex_callback(tld)],
        "isPublic": false,
        "pkceEnabled": false,
        "skipConsent": true
    });
    match status {
        StatusCode::OK => {
            let (status, body) = call(Method::PUT, &path, Some(&client_body))?;
            if !status.is_success() {
                bail!("Mise à jour du client Dex dans Pocket ID impossible : {status} {body}");
            }
        }
        StatusCode::NOT_FOUND => {
            let (status, body) = call(Method::POST, "/api/admin/clients", Some(&client_body))?;
            if !status.is_success() {
                bail!("Création du client Dex dans Pocket ID impossible : {status} {body}");
            }
            println!("    Pocket ID : client OIDC « {DEX_CLIENT_ID} » créé");
        }
        other => bail!("Pocket ID : lecture du client Dex impossible ({other})"),
    }

    let (status, body) = call(Method::GET, &format!("{path}/secrets"), None)?;
    if !status.is_success() {
        bail!("Pocket ID : lecture des secrets du client Dex impossible : {status} {body}");
    }
    let listed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let has_secret = listed
        .as_array()
        .or_else(|| listed.get("data").and_then(Value::as_array))
        .is_some_and(|secrets| !secrets.is_empty());
    if !has_secret {
        let secret = json!({"secret": secrets.oidc_client_secret(DEX_CLIENT_SECRET_KEY)?});
        let (status, body) = call(Method::POST, &format!("{path}/secrets"), Some(&secret))?;
        if !status.is_success() {
            bail!(
                "Pocket ID : enregistrement du secret du client Dex impossible : {status} {body}"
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
        let connector = dex_connector(&secrets(), "oasys").unwrap();
        assert_eq!(connector["config"]["issuer"], "https://id.oasys");
        assert_eq!(
            connector["config"]["redirectURI"],
            "https://dex.oasys/dex/callback"
        );
        assert_eq!(connector["config"]["clientID"], DEX_CLIENT_ID);
    }

    #[test]
    fn api_requests_carry_the_static_key() {
        let req = api_request(&secrets(), Method::GET, "/api/admin/clients/dex", None).unwrap();
        assert_eq!(req.headers()["x-api-key"], "a".repeat(32).as_str());
    }
}
