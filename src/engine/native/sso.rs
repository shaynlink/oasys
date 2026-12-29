//! Sign-in for the routes declared with `sso = true`: Pocket ID holds the accounts and their
//! passkeys, Dex issues the identities, and oauth2-proxy tells the gateway who is signed in. Same
//! programs and settings as on Kubernetes, started by the first environment that needs them.
//!
//! They answer under their own names: on a Mac that also runs the cluster, `dex.oasys` and
//! `id.oasys` remain those of the cluster, which `kubectl` depends on.

use super::platform::Shell;
use super::ports::{listen, relay_all};
use super::spec::{AppSpec, EnvironmentSpec, FILES, Readiness, RouteSpec};
use super::store::{Layout, app_key};
use super::{NativeEngine, PLATFORM_NAMESPACE};
use crate::config::WorkloadReadinessConfig;
use crate::pki::ensure_domain_cert;
use crate::platform::PlatformComponent;
use crate::platform_shared::{
    OAUTH2_PROXY_COOKIE, POSTGRES_HOST, POSTGRES_PORT, PlatformSecrets, VALKEY_HOST, VALKEY_PORT,
    oidc_client, postgres_consumer, postgres_uri, valkey_consumer,
};
use crate::platform_values::{DexSite, dex_client, dex_config};
use crate::pocket_id::{
    Account, POCKET_ID_IMAGE, api_request, assign_addresses, ensure_dex_client, make_email_optional,
};
use crate::provision::provision_backends;
use crate::services::{PostgresBinding, ProjectServiceCredentials};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use http::{Method, Request, StatusCode};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

/// Names of the applications.
pub const POCKET_ID: &str = "oasys-pocket-id";
pub const DEX: &str = "oasys-dex";
pub const PROXY: &str = "oasys-oauth2-proxy";
pub const PROXY_PORT: u16 = 4180;

const DEX_HOST: &str = "sso.oasys";
const POCKET_ID_HOST: &str = "passkey.oasys";
/// Names no project may take.
pub const HOSTS: [&str; 2] = [DEX_HOST, POCKET_ID_HOST];

/// Both answer on the usual port: an identity names its issuer, so that its address has to be the
/// same for a browser and between machines.
const HTTPS_PORT: u16 = 443;
const DEX_IMAGE: &str = "ghcr.io/dexidp/dex:v2.46.0";
const PROXY_IMAGE: &str = "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6";
const CONNECTION_LIMIT: u32 = 20;
const API_TIMEOUT: Duration = Duration::from_secs(10);
/// Someone who has just created an account signs in right after.
const DIRECTORY_PERIOD: Duration = Duration::from_secs(5);
const PAGE: usize = 100;

fn issuer() -> String {
    format!("https://{DEX_HOST}/dex")
}

fn pocket_id_url() -> String {
    format!("https://{POCKET_ID_HOST}")
}

/// Where the first account is created.
pub fn setup_url() -> String {
    format!("{}/signup/setup", pocket_id_url())
}

/// Routes of the shared environment, once it runs these applications.
pub fn routes(apps: &BTreeMap<String, AppSpec>) -> BTreeMap<String, RouteSpec> {
    [(DEX_HOST, DEX, true), (POCKET_ID_HOST, POCKET_ID, false)]
        .into_iter()
        .filter(|(_, app, _)| apps.contains_key(*app))
        .map(|(host, app, device_identity)| {
            let route = RouteSpec {
                app: app.into(),
                port: HTTPS_PORT,
                sso: false,
                tls: true,
                device_identity,
            };
            (host.to_string(), route)
        })
        .collect()
}

pub fn is_used(environment: &EnvironmentSpec) -> bool {
    environment.routes.values().any(|route| route.sso)
}

/// Hosts behind the sign-in, where oauth2-proxy brings people back.
fn protected_hosts(environments: &BTreeMap<String, EnvironmentSpec>) -> BTreeSet<String> {
    environments
        .values()
        .flat_map(|environment| &environment.routes)
        .filter(|(_, route)| route.sso)
        .map(|(host, _)| host.clone())
        .collect()
}

fn application(image: &str, command: &[&str], memory_mib: u64, readiness: Readiness) -> AppSpec {
    AppSpec {
        image: image.into(),
        command: command.iter().map(|arg| arg.to_string()).collect(),
        env: BTreeMap::new(),
        secrets: BTreeMap::new(),
        env_from: Vec::new(),
        cpus: 1,
        memory_mib,
        readiness: Some(readiness),
        workspace: false,
        caches: Vec::new(),
        data: None,
        files: BTreeMap::new(),
        job: false,
        root: false,
        targets: false,
    }
}

fn http(path: &str, port: u16) -> Readiness {
    Readiness::Http(WorkloadReadinessConfig {
        path: path.into(),
        port: Some(port),
        period_seconds: 2,
        timeout_seconds: 5,
    })
}

/// Certificate files of a host, and the authority the others are checked against.
fn certificate(paths: &OasysPaths, host: &str) -> Result<BTreeMap<String, String>> {
    let (chain, key) = ensure_domain_cert(paths, host, &[])?;
    Ok(BTreeMap::from([
        ("tls.crt".to_string(), chain),
        ("tls.key".to_string(), key),
        ("ca.crt".to_string(), authority(paths)?),
    ]))
}

fn authority(paths: &OasysPaths) -> Result<String> {
    let path = paths.root_ca_cert();
    std::fs::read_to_string(&path).with_context(|| format!("lecture de {}", path.display()))
}

fn variables<const N: usize>(entries: [(&str, String); N]) -> BTreeMap<String, String> {
    entries.map(|(name, value)| (name.into(), value)).into()
}

fn pocket_id(paths: &OasysPaths, secrets: &PlatformSecrets) -> Result<AppSpec> {
    let consumer = postgres_consumer(PlatformComponent::PocketId)
        .context("Pocket ID doit être consommateur Postgres")?;
    let check = Readiness::Command {
        args: vec![
            "/app/pocket-id".into(),
            "healthcheck".into(),
            "--endpoint".into(),
            pocket_id_url(),
        ],
        // The key too: this command checks the settings it does not use.
        env: vec![
            format!("SSL_CERT_FILE={FILES}/ca.crt"),
            format!("ENCRYPTION_KEY={}", secrets.pocket_id_encryption_key),
        ],
    };
    Ok(AppSpec {
        env: variables([
            ("APP_URL", pocket_id_url()),
            ("PORT", HTTPS_PORT.to_string()),
            ("TRUST_PROXY", "true".into()),
            ("FILE_BACKEND", "database".into()),
            ("TLS_CERT_FILE", format!("{FILES}/tls.crt")),
            ("TLS_KEY_FILE", format!("{FILES}/tls.key")),
            ("AUTO_CREATE_CLIENT_SECRET", "false".into()),
            ("ANALYTICS_DISABLED", "true".into()),
            ("VERSION_CHECK_DISABLED", "true".into()),
        ]),
        secrets: BTreeMap::from([(
            "pocket-id".to_string(),
            variables([
                ("DB_CONNECTION_STRING", postgres_uri(secrets, consumer)?),
                ("ENCRYPTION_KEY", secrets.pocket_id_encryption_key.clone()),
                ("STATIC_API_KEY", secrets.pocket_id_api_key.clone()),
            ]),
        )]),
        env_from: vec!["pocket-id".into()],
        files: certificate(paths, POCKET_ID_HOST)?,
        ..application(POCKET_ID_IMAGE, &[], 192, check)
    })
}

fn dex(
    paths: &OasysPaths,
    secrets: &PlatformSecrets,
    protected: &BTreeSet<String>,
) -> Result<AppSpec> {
    let client = oidc_client(PlatformComponent::OAuth2Proxy)
        .context("OAuth2 Proxy doit être client OIDC")?;
    let redirects = protected
        .iter()
        .map(|host| format!("https://{host}{}", client.callback_path))
        .collect::<Vec<_>>();
    let config = dex_config(
        paths,
        secrets,
        &DexSite {
            issuer: &issuer(),
            pocket_id: &pocket_id_url(),
            web: json!({
                "https": format!("0.0.0.0:{HTTPS_PORT}"),
                "tlsCert": format!("{FILES}/tls.crt"),
                "tlsKey": format!("{FILES}/tls.key")
            }),
        },
        vec![dex_client(secrets, client, &redirects)?],
    )?;
    let mut files = certificate(paths, DEX_HOST)?;
    files.insert("config.json".into(), config.to_string());
    Ok(AppSpec {
        env: variables([
            ("DEX_SESSIONS_ENABLED", "true".into()),
            ("SSL_CERT_FILE", format!("{FILES}/ca.crt")),
        ]),
        files,
        ..application(
            DEX_IMAGE,
            &["dex", "serve", &format!("{FILES}/config.json")],
            128,
            http("/healthz/ready", 5558),
        )
    })
}

fn proxy(paths: &OasysPaths, secrets: &PlatformSecrets) -> Result<AppSpec> {
    let client = oidc_client(PlatformComponent::OAuth2Proxy)
        .context("OAuth2 Proxy doit être client OIDC")?;
    let valkey = valkey_consumer(PlatformComponent::OAuth2Proxy)
        .context("OAuth2 Proxy doit être client Valkey")?;
    Ok(AppSpec {
        env: variables([
            ("OAUTH2_PROXY_HTTP_ADDRESS", format!("0.0.0.0:{PROXY_PORT}")),
            ("OAUTH2_PROXY_PROVIDER", "oidc".into()),
            ("OAUTH2_PROXY_OIDC_ISSUER_URL", issuer()),
            ("OAUTH2_PROXY_CLIENT_ID", client.id.into()),
            ("OAUTH2_PROXY_COOKIE_NAME", OAUTH2_PROXY_COOKIE.into()),
            ("OAUTH2_PROXY_EMAIL_DOMAINS", "*".into()),
            // It only answers the gateway, which knows the way to the applications.
            ("OAUTH2_PROXY_UPSTREAMS", "static://404".into()),
            ("OAUTH2_PROXY_REVERSE_PROXY", "true".into()),
            ("OAUTH2_PROXY_SET_XAUTHREQUEST", "true".into()),
            ("OAUTH2_PROXY_SKIP_PROVIDER_BUTTON", "true".into()),
            // By default, Dex would ask for an approval at every site.
            ("OAUTH2_PROXY_APPROVAL_PROMPT", "auto".into()),
            ("OAUTH2_PROXY_CODE_CHALLENGE_METHOD", "S256".into()),
            ("OAUTH2_PROXY_SESSION_STORE_TYPE", "redis".into()),
            (
                "OAUTH2_PROXY_REDIS_CONNECTION_URL",
                format!("redis://{}@{VALKEY_HOST}:{VALKEY_PORT}", valkey.user),
            ),
            // Otherwise, the readiness checks fill its log.
            ("OAUTH2_PROXY_EXCLUDE_LOGGING_PATHS", "/ready".into()),
            ("SSL_CERT_FILE", format!("{FILES}/ca.crt")),
        ]),
        secrets: BTreeMap::from([(
            "proxy".to_string(),
            variables([
                (
                    "OAUTH2_PROXY_CLIENT_SECRET",
                    secrets.oidc_client_secret(client.id)?.into(),
                ),
                (
                    "OAUTH2_PROXY_COOKIE_SECRET",
                    secrets.oauth2_cookie_secret.clone(),
                ),
                (
                    "OAUTH2_PROXY_REDIS_PASSWORD",
                    secrets.valkey_user_password(valkey.user)?.into(),
                ),
            ]),
        )]),
        env_from: vec!["proxy".into()],
        files: BTreeMap::from([("ca.crt".to_string(), authority(paths)?)]),
        ..application(PROXY_IMAGE, &[], 96, http("/ready", PROXY_PORT))
    })
}

impl NativeEngine<'_> {
    /// Starts the sign-in, or lets it know the hosts of the environments recorded so far. Needs
    /// both shared servers.
    pub(super) fn start_sso(&self, secrets: &PlatformSecrets) -> Result<()> {
        let shell = Shell::new(&self.layout)?;
        for component in [PlatformComponent::PocketId, PlatformComponent::Dex] {
            let account = postgres_consumer(component).context("compte PostgreSQL inconnu")?;
            let credentials = ProjectServiceCredentials {
                namespace: PLATFORM_NAMESPACE.into(),
                platform_postgres_admin_password: secrets.postgres_admin.clone(),
                postgres: Some(PostgresBinding {
                    host: POSTGRES_HOST.into(),
                    port: POSTGRES_PORT,
                    database: account.name.into(),
                    username: account.name.into(),
                    password: secrets.postgres_role_password(account.name)?.into(),
                    connection_limit: CONNECTION_LIMIT,
                    extensions: Vec::new(),
                }),
                redis: None,
                nats: None,
                kafka: None,
                dapr: None,
                openfeature: None,
            };
            for summary in provision_backends(&shell, &credentials, &secrets.valkey_admin)? {
                println!("~ {summary}");
            }
        }

        let known = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .is_some_and(|platform| platform.apps.contains_key(POCKET_ID));
        self.start_services(|| {
            let server = pocket_id(self.paths, secrets)?;
            Ok(BTreeMap::from([(POCKET_ID.to_string(), server)]))
        })?;
        let listener = listen(0)?;
        let directory = AccountDirectory {
            address: listener.local_addr()?,
            api_key: secrets.pocket_id_api_key.clone(),
        };
        let machine = app_key(PLATFORM_NAMESPACE, POCKET_ID);
        let _relay = relay_all(&self.layout, vec![(listener, machine, HTTPS_PORT)])?;
        let api = PocketIdApi::new(self.paths, directory)?;
        let send = |request| shell.runtime.block_on(api.send(request));
        ensure_dex_client(send, secrets, &issuer())?;
        make_email_optional(send, &secrets.pocket_id_api_key)?;

        // Read under the lock of the shared services: two projects applied together both count.
        self.start_services(|| {
            let protected = protected_hosts(&self.layout.environments()?);
            Ok(BTreeMap::from([
                (DEX.to_string(), dex(self.paths, secrets, &protected)?),
                (PROXY.to_string(), proxy(self.paths, secrets)?),
            ]))
        })?;
        if !known {
            println!("connexion : crée le premier compte sur {}", setup_url());
        }
        Ok(())
    }
}

/// How to reach the administration of Pocket ID from the Mac.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountDirectory {
    pub address: SocketAddr,
    pub api_key: String,
}

impl AccountDirectory {
    pub fn new(platform: &EnvironmentSpec, address: SocketAddr) -> Option<Self> {
        let mut variables = platform.apps.get(POCKET_ID)?.variables();
        let (_, api_key) = variables.find(|(name, _)| name == "STATIC_API_KEY")?;
        Some(Self { address, api_key })
    }
}

struct PocketIdApi {
    layout: Layout,
    http: reqwest::Client,
    directory: AccountDirectory,
}

#[derive(Deserialize)]
struct Page {
    data: Vec<Account>,
    pagination: Pagination,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pagination {
    total_pages: usize,
}

impl PocketIdApi {
    fn new(paths: &OasysPaths, directory: AccountDirectory) -> Result<Self> {
        let authority = reqwest::Certificate::from_pem(authority(paths)?.as_bytes())?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .add_root_certificate(authority)
            .resolve(POCKET_ID_HOST, directory.address)
            .timeout(API_TIMEOUT)
            .build()?;
        Ok(Self {
            layout: Layout::new(paths),
            http,
            directory,
        })
    }

    async fn send(&self, mut request: Request<Vec<u8>>) -> Result<(StatusCode, String)> {
        let port = self.directory.address.port();
        *request.uri_mut() = format!("{}:{port}{}", pocket_id_url(), request.uri()).parse()?;
        let response = self
            .http
            .execute(reqwest::Request::try_from(request)?)
            .await
            .context("Pocket ID ne répond pas")?;
        Ok((response.status(), response.text().await?))
    }

    async fn accounts(&self) -> Result<Vec<Account>> {
        let mut accounts = Vec::new();
        for page in 1.. {
            let path = format!(
                "/api/admin/users?pagination%5Bpage%5D={page}&pagination%5Blimit%5D={PAGE}"
            );
            let request = api_request(&self.directory.api_key, Method::GET, &path, None)?;
            let (status, body) = self.send(request).await?;
            if !status.is_success() {
                bail!("comptes illisibles ({status})");
            }
            let found = serde_json::from_str::<Page>(&body)?;
            accounts.extend(found.data);
            if page >= found.pagination.total_pages {
                break;
            }
        }
        Ok(accounts)
    }

    /// Gives every account its internal address, marked as verified: Dex refuses any other.
    async fn verify(&self) -> Result<()> {
        let accounts = self.accounts().await?;
        let known = self.layout.account_addresses()?;
        let addresses = assign_addresses(&accounts, known.as_ref());
        if known.as_ref() != Some(&addresses) {
            self.layout.write_account_addresses(&addresses)?;
        }
        // An address can be held by an account that is about to lose it: the others go on, and
        // the next pass gives it to its owner.
        let mut refusal = None;
        for account in &accounts {
            let address = &addresses[&account.id];
            if account.email_verified && account.email == *address {
                continue;
            }
            let request = api_request(
                &self.directory.api_key,
                Method::PATCH,
                &format!("/api/admin/users/{}", account.id),
                Some(&json!({"email": address, "emailVerified": true})),
            )?;
            let (status, _) = self.send(request).await?;
            if status.is_success() {
                println!("Pocket ID : {} a pour adresse {address}", account.username);
            } else {
                refusal = Some(format!(
                    "adresse du compte {} refusée ({status})",
                    account.username
                ));
            }
        }
        match refusal {
            Some(refusal) => bail!(refusal),
            None => Ok(()),
        }
    }
}

/// Keeps the accounts verified for as long as the gateway runs, the only way to create one.
pub async fn verify_accounts(
    paths: OasysPaths,
    directory: watch::Receiver<Option<AccountDirectory>>,
) {
    let mut ticker = tokio::time::interval(DIRECTORY_PERIOD);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut api: Option<PocketIdApi> = None;
    let mut reported = None;
    loop {
        ticker.tick().await;
        let current = directory.borrow().clone();
        let verified = async {
            if api.as_ref().map(|api| &api.directory) != current.as_ref() {
                api = current
                    .map(|directory| PocketIdApi::new(&paths, directory))
                    .transpose()?;
            }
            match &api {
                Some(api) => api.verify().await,
                None => Ok(()),
            }
        };
        let problem = verified.await.err().map(|error| format!("{error:#}"));
        if problem != reported {
            if let Some(problem) = &problem {
                eprintln!("Comptes Pocket ID : {problem}");
            }
            reported = problem;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;
    use crate::engine::native::spec::compile;
    use crate::platform_shared::ensure_platform_secrets;
    use serde_json::Value;

    #[test]
    fn people_only_come_back_to_protected_hosts() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().into(),
        };
        crate::pki::init_root_ca(&paths, false).unwrap();
        let secrets = ensure_platform_secrets(&paths).unwrap();
        let manifest = Manifest::from_hcl(
            r#"
project "demo" {
  environment = "dev"
  domain = "demo.test"
  engine = "native"
}
app "web" {
  image = "x"
  port = 80
  route = "demo.test"
  sso = true
}
app "api" {
  image = "x"
  port = 80
  route = "api.demo.test"
}
"#,
        )
        .unwrap();
        let environment = compile(&manifest, Vec::new(), Vec::new()).unwrap();
        assert!(is_used(&environment));
        let environments = BTreeMap::from([("demo-dev".to_string(), environment)]);
        let app = dex(&paths, &secrets, &protected_hosts(&environments)).unwrap();
        let config: Value = serde_json::from_str(&app.files["config.json"]).unwrap();
        assert_eq!(config["issuer"], "https://sso.oasys/dex");
        assert_eq!(
            config["staticClients"][0]["redirectURIs"],
            json!(["https://demo.test/oauth2/callback"])
        );
        assert_eq!(config["staticClients"].as_array().unwrap().len(), 1);
        assert_eq!(
            config["connectors"][0]["config"]["redirectURI"],
            "https://sso.oasys/dex/callback"
        );
    }

    #[test]
    fn only_dex_receives_device_certificates() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().into(),
        };
        crate::pki::init_root_ca(&paths, false).unwrap();
        let secrets = ensure_platform_secrets(&paths).unwrap();
        let mut apps =
            BTreeMap::from([(POCKET_ID.to_string(), pocket_id(&paths, &secrets).unwrap())]);
        assert_eq!(routes(&apps).len(), 1);
        apps.insert(DEX.into(), dex(&paths, &secrets, &BTreeSet::new()).unwrap());
        apps.insert(PROXY.into(), proxy(&paths, &secrets).unwrap());
        let routes = routes(&apps);
        assert_eq!(
            routes.keys().collect::<Vec<_>>(),
            [POCKET_ID_HOST, DEX_HOST]
        );
        assert!(routes[DEX_HOST].device_identity && !routes[POCKET_ID_HOST].device_identity);
        assert!(routes.values().all(|route| route.tls && !route.sso));
    }
}
