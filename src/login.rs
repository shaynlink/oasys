//! Connexion des outils en ligne de commande par le flux « device code » de Dex (RFC 8628).
//!
//! `oasys login` affiche un code à confirmer dans le navigateur (passkey ou certificat de
//! l'appareil), garde l'id_token et le refresh_token dans `~/.oasys/auth`, puis écrit un
//! kubeconfig dont l'utilisateur obtient ses jetons par `oasys auth token` (plugin exec de
//! kubectl). L'apiserver vérifie ces jetons auprès de Dex (`AuthenticationConfiguration`).

use std::fs;
use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::cri_infra::CriLayout;
use crate::kube_client::OasysKubeClient;
use crate::platform_shared::{HEADLAMP_CLIENT_ID, oidc_issuer};
use crate::state::{OasysPaths, write_file_ensuring_parent, write_secret_file};

/// Client public de Dex utilisé par la CLI (pas de secret : flux device code).
pub const CLI_CLIENT_ID: &str = "oasys-cli";
const SCOPES: &str = "openid email profile groups offline_access";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// En deçà de cette marge avant expiration, l'id_token est renouvelé.
const EXPIRY_MARGIN_SECS: i64 = 60;
const KUBE_CONTEXT: &str = "oasys-sso";
/// Préfixe des groupes Dex vus par Kubernetes (`oasys:<groupe>`).
const GROUP_PREFIX: &str = "oasys:";

/// Fichiers partagés avec la VM du control plane (dossier `cri/cp`, virtiofs).
const APISERVER_AUTH_CONFIG: &str = "authentication-config.yaml";
const APISERVER_HOSTS: &str = "hosts";
const APISERVER_HOST_GATEWAY: &str = "host-gateway";
const BASE_HOSTS: &str = "127.0.0.1 localhost\n::1 localhost\n";

#[derive(Serialize, Deserialize)]
struct Session {
    id_token: String,
    refresh_token: Option<String>,
    expires_at: i64,
}

#[derive(Deserialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenError {
    error: String,
    error_description: Option<String>,
}

fn auth_dir(paths: &OasysPaths) -> PathBuf {
    paths.root.join("auth")
}

fn session_path(paths: &OasysPaths, tld: &str) -> PathBuf {
    auth_dir(paths).join(format!("session-{tld}.json"))
}

pub fn kubeconfig_path(paths: &OasysPaths) -> PathBuf {
    auth_dir(paths).join("kubeconfig")
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("runtime Tokio")
}

/// Client HTTP qui fait confiance à la Root CA Oasys (certificat de dex.<tld>).
fn http_client(paths: &OasysPaths) -> Result<reqwest::Client> {
    let ca = fs::read(paths.root_ca_cert()).context(
        "Root CA Oasys absente : installe d'abord la plateforme (`oasys platform install dex`)",
    )?;
    reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca)?)
        .build()
        .context("client HTTP")
}

/// Revendications de l'id_token, sans vérification de signature : la CLI ne s'en sert que pour
/// l'affichage et l'expiration, l'apiserver vérifie le jeton auprès de Dex.
pub fn token_claims(id_token: &str) -> Result<Value> {
    let payload = id_token.split('.').nth(1).context("id_token mal formé")?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("id_token mal formé (base64)")?;
    serde_json::from_slice(&raw).context("id_token mal formé (JSON)")
}

fn session_from(tokens: TokenResponse, previous_refresh: Option<String>) -> Result<Session> {
    let expires_at = token_claims(&tokens.id_token)?["exp"]
        .as_i64()
        .context("id_token sans `exp`")?;
    Ok(Session {
        id_token: tokens.id_token,
        refresh_token: tokens.refresh_token.or(previous_refresh),
        expires_at,
    })
}

async fn token_request(
    client: &reqwest::Client,
    tld: &str,
    form: &[(&str, &str)],
) -> Result<std::result::Result<TokenResponse, TokenError>> {
    let resp = client
        .post(format!("{}/token", oidc_issuer(tld)))
        .form(form)
        .send()
        .await
        .with_context(|| format!("Dex injoignable ({})", oidc_issuer(tld)))?;
    let ok = resp.status().is_success();
    let body = resp.bytes().await?;
    if ok {
        Ok(Ok(
            serde_json::from_slice(&body).context("réponse /token de Dex illisible")?
        ))
    } else {
        Ok(Err(
            serde_json::from_slice(&body).context("erreur /token de Dex illisible")?
        ))
    }
}

async fn device_login(client: &reqwest::Client, tld: &str, open_browser: bool) -> Result<Session> {
    let issuer = oidc_issuer(tld);
    let resp = client
        .post(format!("{issuer}/device/code"))
        .form(&[("client_id", CLI_CLIENT_ID), ("scope", SCOPES)])
        .send()
        .await
        .with_context(|| format!("Dex injoignable ({issuer})"))?;
    if !resp.status().is_success() {
        bail!(
            "Dex refuse le flux device code ({}) : {}",
            resp.status(),
            resp.text().await.unwrap_or_default().trim()
        );
    }
    let auth: DeviceAuthorization =
        serde_json::from_slice(&resp.bytes().await?).context("réponse device/code illisible")?;
    let url = auth
        .verification_uri_complete
        .clone()
        .unwrap_or_else(|| auth.verification_uri.clone());
    eprintln!("Connexion Oasys : ouvre {url}");
    eprintln!(
        "et confirme le code {} (passkey ou « Cet appareil »).",
        auth.user_code
    );
    if open_browser {
        // Ouverture best-effort : l'URL reste affichée si aucun navigateur ne répond.
        let _ = std::process::Command::new("/usr/bin/open")
            .arg(&url)
            .status();
    }

    let deadline = Instant::now() + Duration::from_secs(auth.expires_in);
    let mut interval = Duration::from_secs(auth.interval.unwrap_or(5).max(1));
    loop {
        tokio::time::sleep(interval).await;
        if Instant::now() > deadline {
            bail!("code expiré : relance `oasys login`");
        }
        let form = [
            ("grant_type", DEVICE_GRANT),
            ("device_code", auth.device_code.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ];
        match token_request(client, tld, &form).await? {
            Ok(tokens) => return session_from(tokens, None),
            Err(e) if e.error == "authorization_pending" => {}
            Err(e) if e.error == "slow_down" => interval += Duration::from_secs(5),
            Err(e) => bail!(
                "connexion refusée par Dex : {} {}",
                e.error,
                e.error_description.unwrap_or_default()
            ),
        }
    }
}

async fn refresh(client: &reqwest::Client, tld: &str, refresh_token: &str) -> Result<Session> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", CLI_CLIENT_ID),
    ];
    match token_request(client, tld, &form).await? {
        Ok(tokens) => session_from(tokens, Some(refresh_token.to_string())),
        Err(e) => bail!("renouvellement refusé par Dex : {}", e.error),
    }
}

fn load_session(paths: &OasysPaths, tld: &str) -> Option<Session> {
    let raw = fs::read(session_path(paths, tld)).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn save_session(paths: &OasysPaths, tld: &str, session: &Session) -> Result<()> {
    write_secret_file(&session_path(paths, tld), &serde_json::to_string(session)?)
}

fn identity(session: &Session) -> String {
    let claims = token_claims(&session.id_token).unwrap_or(Value::Null);
    let email = claims["email"].as_str().unwrap_or("?");
    match claims["name"].as_str() {
        Some(name) if !name.is_empty() => format!("{name} <{email}>"),
        _ => email.to_string(),
    }
}

/// `oasys login` : flux device code, session enregistrée, kubeconfig SSO écrit.
pub fn login(paths: &OasysPaths, tld: &str, open_browser: bool) -> Result<()> {
    let client = http_client(paths)?;
    let session = runtime()?.block_on(device_login(&client, tld, open_browser))?;
    save_session(paths, tld, &session)?;
    println!("Connecté : {}", identity(&session));
    match write_kubeconfig(paths, tld) {
        Ok(path) => {
            println!("kubectl : export KUBECONFIG={}", path.display());
            println!(
                "Droits Kubernetes : `oasys auth grant <email>` (depuis le kubeconfig admin du Mac)."
            );
        }
        Err(e) => println!("kubeconfig SSO non écrit : {e:#}"),
    }
    Ok(())
}

pub fn logout(paths: &OasysPaths, tld: &str) -> Result<()> {
    let path = session_path(paths, tld);
    if path.exists() {
        fs::remove_file(&path).with_context(|| format!("suppression de {}", path.display()))?;
        println!("Session Oasys ({tld}) supprimée.");
    } else {
        println!("Aucune session Oasys ({tld}).");
    }
    Ok(())
}

pub fn whoami(paths: &OasysPaths, tld: &str) -> Result<()> {
    let session = load_session(paths, tld).context("pas de session : lance `oasys login`")?;
    let claims = token_claims(&session.id_token)?;
    println!("{}", identity(&session));
    if let Some(groups) = claims["groups"].as_array().filter(|g| !g.is_empty()) {
        let groups: Vec<&str> = groups.iter().filter_map(Value::as_str).collect();
        println!("groupes : {}", groups.join(", "));
    }
    let remaining = session.expires_at - OffsetDateTime::now_utc().unix_timestamp();
    if remaining > 0 {
        println!("id_token valable encore {} min", remaining / 60);
    } else if session.refresh_token.is_some() {
        println!("id_token expiré, renouvelé à la prochaine utilisation");
    } else {
        println!("session expirée : relance `oasys login`");
    }
    Ok(())
}

/// `oasys auth token` : `ExecCredential` pour kubectl. Renouvelle l'id_token si besoin, sinon
/// relance le flux device code (instructions sur stderr, que kubectl transmet).
pub fn exec_credential(paths: &OasysPaths, tld: &str) -> Result<String> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let session = match load_session(paths, tld) {
        Some(session) if session.expires_at - EXPIRY_MARGIN_SECS > now => session,
        previous => {
            let client = http_client(paths)?;
            let rt = runtime()?;
            let refreshed = previous
                .and_then(|s| s.refresh_token)
                .and_then(|token| rt.block_on(refresh(&client, tld, &token)).ok());
            let session = match refreshed {
                Some(session) => session,
                // Dans un script, personne ne peut confirmer le code : échouer sans attendre.
                None if !std::io::stderr().is_terminal() => {
                    bail!("session Oasys expirée : lance `oasys login`")
                }
                None => rt.block_on(device_login(&client, tld, true))?,
            };
            save_session(paths, tld, &session)?;
            session
        }
    };
    Ok(serde_json::to_string(&json!({
        "apiVersion": "client.authentication.k8s.io/v1",
        "kind": "ExecCredential",
        "status": {
            "token": session.id_token,
            "expirationTimestamp": rfc3339(session.expires_at)?
        }
    }))?)
}

fn rfc3339(unix: i64) -> Result<String> {
    let t = OffsetDateTime::from_unix_timestamp(unix)?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

/// Binaire appelé par kubectl : celui installé par `oasys upgrade`, sinon l'exécutable courant.
fn oasys_command(paths: &OasysPaths) -> Result<PathBuf> {
    let installed = paths.root.join("bin").join("oasys");
    if installed.exists() {
        return Ok(installed);
    }
    std::env::current_exe().context("chemin de l'exécutable oasys")
}

/// Kubeconfig du cluster oasys-cri dont l'utilisateur s'authentifie par le SSO Oasys.
fn render_kubeconfig(server: &str, ca_data: &str, command: &Path, tld: &str) -> Result<String> {
    let config = json!({
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{
            "name": "oasys-cri",
            "cluster": {"server": server, "certificate-authority-data": ca_data}
        }],
        "users": [{
            "name": KUBE_CONTEXT,
            "user": {"exec": {
                "apiVersion": "client.authentication.k8s.io/v1",
                "command": command.to_string_lossy(),
                "args": ["auth", "token", "--tld", tld],
                "interactiveMode": "Never",
                "provideClusterInfo": false
            }}
        }],
        "contexts": [{
            "name": KUBE_CONTEXT,
            "context": {"cluster": "oasys-cri", "user": KUBE_CONTEXT}
        }],
        "current-context": KUBE_CONTEXT
    });
    Ok(serde_yaml_ng::to_string(&config)?)
}

fn write_kubeconfig(paths: &OasysPaths, tld: &str) -> Result<PathBuf> {
    let admin = kube::config::Kubeconfig::read_from(CriLayout::new(paths).kubeconfig())
        .context("cluster oasys-cri absent (`oasys cri up`)")?;
    let cluster = admin
        .clusters
        .first()
        .and_then(|c| c.cluster.as_ref())
        .context("kubeconfig admin sans cluster")?;
    let server = cluster
        .server
        .as_deref()
        .context("kubeconfig admin sans serveur")?;
    let ca = cluster
        .certificate_authority_data
        .as_deref()
        .context("kubeconfig admin sans CA")?;
    let path = kubeconfig_path(paths);
    write_secret_file(
        &path,
        &render_kubeconfig(server, ca, &oasys_command(paths)?, tld)?,
    )?;
    Ok(path)
}

/// Nom de ClusterRoleBinding dérivé de l'adresse (`oasys-user-<adresse normalisée>`).
fn binding_name(email: &str) -> String {
    let slug: String = email
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("oasys-user-{}", slug.trim_matches('-'))
}

fn render_grant(email: &str, role: &str) -> String {
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {
            "name": binding_name(email),
            "labels": {"app.kubernetes.io/managed-by": "oasys", "oasys.dev/sso-user": "true"}
        },
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": email}]
    })
    .to_string()
}

/// `oasys auth grant` : lie l'identité SSO `email` à un ClusterRole (kubeconfig admin du Mac).
pub fn grant(paths: &OasysPaths, email: &str, role: &str) -> Result<()> {
    if !email.contains('@') {
        bail!("adresse e-mail attendue (revendication `email` de Dex) : {email}");
    }
    let client =
        OasysKubeClient::connect_kubeconfig(&CriLayout::new(paths).kubeconfig(), "oasys-cri")?;
    client.apply_yaml_str(&render_grant(email, role))?;
    println!("{email} : ClusterRole {role} ({}).", binding_name(email));
    Ok(())
}

/// Configuration JWT de l'apiserver : jetons Dex de la CLI et de Headlamp, nom d'utilisateur =
/// e-mail.
fn render_apiserver_auth(tld: &str, root_ca_pem: Option<&str>) -> String {
    let jwt = match root_ca_pem {
        Some(ca) => json!([{
            "issuer": {
                "url": oidc_issuer(tld),
                // Headlamp obtains an ID token whose `aud` is its OIDC client ID. Accepting
                // only the CLI audience makes an otherwise successful Headlamp OIDC login fail
                // when its bearer token is forwarded to the Kubernetes API.
                "audiences": [CLI_CLIENT_ID, HEADLAMP_CLIENT_ID],
                "audienceMatchPolicy": "MatchAny",
                "certificateAuthority": ca
            },
            "claimMappings": {
                "username": {"claim": "email", "prefix": ""},
                "groups": {"claim": "groups", "prefix": GROUP_PREFIX}
            }
        }]),
        None => json!([]),
    };
    json!({
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "AuthenticationConfiguration",
        "jwt": jwt
    })
    .to_string()
}

/// Fichiers lus par `cp-start.sh` au démarrage du control plane : passerelle de l'hôte (le
/// gateway y écoute aussi) et, s'ils n'existent pas encore, une configuration JWT vide et un
/// `/etc/hosts` minimal. `oasys platform install dex` les complète.
pub fn ensure_apiserver_files(
    cp: &Path,
    host_gateway: Ipv4Addr,
    gateway_https_port: u16,
) -> Result<()> {
    write_file_ensuring_parent(
        &cp.join(APISERVER_HOST_GATEWAY),
        &format!("{host_gateway} {gateway_https_port}\n"),
    )?;
    if !cp.join(APISERVER_AUTH_CONFIG).exists() {
        write_file_ensuring_parent(
            &cp.join(APISERVER_AUTH_CONFIG),
            &render_apiserver_auth("", None),
        )?;
    }
    if !cp.join(APISERVER_HOSTS).exists() {
        write_file_ensuring_parent(&cp.join(APISERVER_HOSTS), BASE_HOSTS)?;
    }
    Ok(())
}

/// Fait accepter les jetons Dex par l'apiserver d'oasys-cri : `dex.<tld>` résolu vers la
/// passerelle de l'hôte (gateway) dans la VM du control plane, issuer ajouté à la configuration
/// JWT (rechargée à chaud par l'apiserver). Sans cluster oasys-cri, rien à faire.
pub fn configure_apiserver(paths: &OasysPaths, tld: &str) -> Result<bool> {
    let cp = CriLayout::new(paths).dir("cp");
    if !cp.join(APISERVER_HOST_GATEWAY).exists() {
        return Ok(false);
    }
    let gateway = crate::cri_cluster::pod_network_gateway()?;
    let root_ca = fs::read_to_string(paths.root_ca_cert()).context("Root CA Oasys illisible")?;
    write_file_ensuring_parent(
        &cp.join(APISERVER_HOSTS),
        &format!(
            "{BASE_HOSTS}{gateway} {}.{tld}\n",
            crate::platform_shared::DEX_HOST
        ),
    )?;
    write_file_ensuring_parent(
        &cp.join(APISERVER_AUTH_CONFIG),
        &render_apiserver_auth(tld, Some(&root_ca)),
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_token(claims: &Value) -> String {
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.sig",
            enc.encode(br#"{"alg":"RS256"}"#),
            enc.encode(claims.to_string())
        )
    }

    #[test]
    fn reads_claims_and_expiry_from_id_token() {
        let token = fake_token(&json!({"email": "a@b.c", "name": "A", "exp": 1_800_000_000}));
        let session = session_from(
            TokenResponse {
                id_token: token,
                refresh_token: None,
            },
            Some("old".into()),
        )
        .unwrap();
        assert_eq!(session.expires_at, 1_800_000_000);
        assert_eq!(session.refresh_token.as_deref(), Some("old"));
        assert_eq!(identity(&session), "A <a@b.c>");
        assert_eq!(rfc3339(1_800_000_000).unwrap(), "2027-01-15T08:00:00Z");
    }

    #[test]
    fn kubeconfig_uses_exec_plugin() {
        let raw = render_kubeconfig(
            "https://10.244.255.254:6443",
            "Q0E=",
            Path::new("/x/oasys"),
            "oasys",
        )
        .unwrap();
        let cfg: Value = serde_yaml_ng::from_str(&raw).unwrap();
        let exec = &cfg["users"][0]["user"]["exec"];
        assert_eq!(exec["command"], "/x/oasys");
        assert_eq!(exec["args"], json!(["auth", "token", "--tld", "oasys"]));
        assert_eq!(cfg["current-context"], KUBE_CONTEXT);
    }

    #[test]
    fn grant_binds_email_user() {
        let doc: Value =
            serde_json::from_str(&render_grant("Me.X@Example.com", "cluster-admin")).unwrap();
        assert_eq!(doc["metadata"]["name"], "oasys-user-me-x-example-com");
        assert_eq!(doc["subjects"][0]["name"], "Me.X@Example.com");
        assert_eq!(doc["roleRef"]["name"], "cluster-admin");
    }

    #[test]
    fn apiserver_trusts_dex_cli_and_headlamp_tokens() {
        let cfg: Value =
            serde_json::from_str(&render_apiserver_auth("oasys", Some("PEM"))).unwrap();
        let jwt = &cfg["jwt"][0];
        assert_eq!(jwt["issuer"]["url"], "https://dex.oasys/dex");
        assert_eq!(
            jwt["issuer"]["audiences"],
            json!([CLI_CLIENT_ID, HEADLAMP_CLIENT_ID])
        );
        assert_eq!(jwt["issuer"]["audienceMatchPolicy"], "MatchAny");
        assert_eq!(jwt["claimMappings"]["username"]["claim"], "email");
        let empty: Value = serde_json::from_str(&render_apiserver_auth("", None)).unwrap();
        assert_eq!(empty["jwt"], json!([]));
    }
}
