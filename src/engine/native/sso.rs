//! Sign-in for the routes declared with `sso = true`: Pocket ID holds the accounts and their
//! passkeys, and the gateway the sessions (`portal.rs`). The first environment that needs it starts
//! Pocket ID.
//!
//! They answer under their own names: on a Mac that also runs the cluster, `dex.oasys` and
//! `id.oasys` remain those of the cluster, which `kubectl` depends on.

use super::platform::Shell;
use super::portal::{self, Listed, Person, Portal};
use super::process::{Place, Service};
use super::spec::{AppSpec, EnvironmentSpec, RouteSpec};
use super::store::Layout;
use super::{NativeEngine, PLATFORM_NAMESPACE, pocket_id};
use crate::platform::PlatformComponent;
use crate::platform_shared::{POSTGRES_HOST, POSTGRES_PORT, PlatformSecrets, postgres_consumer};
use crate::pocket_id::{
    Account, GATEWAY_CLIENT, api_request, assign_addresses, ensure_client, make_email_optional,
};
use crate::provision::provision_backends;
use crate::services::{PostgresBinding, ProjectServiceCredentials};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use http::{Method, Request, StatusCode};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

/// Applications of the sign-in of an earlier Oasys, which the gateway replaces.
pub const DEX: &str = "oasys-dex";
pub const PROXY: &str = "oasys-oauth2-proxy";
pub const PROXY_PORT: u16 = 4180;

/// Site of the gateway where people sign in.
pub const PORTAL_HOST: &str = "sso.oasys";
pub const POCKET_ID_HOST: &str = "passkey.oasys";
/// Names no project may take.
pub const HOSTS: [&str; 2] = [PORTAL_HOST, POCKET_ID_HOST];

const HTTPS_PORT: u16 = 443;
const CONNECTION_LIMIT: u32 = 20;
const API_TIMEOUT: Duration = Duration::from_secs(10);
/// Someone who has just created an account signs in right after.
const DIRECTORY_PERIOD: Duration = Duration::from_secs(5);
const PAGE: usize = 100;

pub fn pocket_id_url() -> String {
    format!("https://{POCKET_ID_HOST}")
}

/// Where the first account is created.
pub fn setup_url() -> String {
    format!("{}/signup/setup", pocket_id_url())
}

/// The gateway holds the sessions itself, once Pocket ID runs on the Mac.
pub fn in_gateway(apps: &BTreeMap<String, AppSpec>) -> bool {
    apps.get(pocket_id::APP)
        .is_some_and(|app| app.service.is_some())
}

/// Routes of the shared environment, once it runs these applications.
pub fn routes(apps: &BTreeMap<String, AppSpec>) -> BTreeMap<String, RouteSpec> {
    let portal = if in_gateway(apps) {
        pocket_id::APP
    } else {
        DEX
    };
    [
        (PORTAL_HOST, portal, true),
        (POCKET_ID_HOST, pocket_id::APP, false),
    ]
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

fn authority(paths: &OasysPaths) -> Result<String> {
    let path = paths.root_ca_cert();
    std::fs::read_to_string(&path).with_context(|| format!("lecture de {}", path.display()))
}

impl NativeEngine<'_> {
    /// Starts Pocket ID, and lets the gateway sign people in with it. Needs PostgreSQL.
    pub(super) fn start_sso(&self, secrets: &PlatformSecrets) -> Result<()> {
        let shell = Shell::new(&self.layout)?;
        let account =
            postgres_consumer(PlatformComponent::PocketId).context("compte PostgreSQL inconnu")?;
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

        let known = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .is_some_and(|platform| platform.apps.contains_key(pocket_id::APP));
        self.start_services(|_| {
            let server = pocket_id::service(self.paths, secrets)?;
            Ok(BTreeMap::from([(pocket_id::APP.to_string(), server)]))
        })?;
        let port = Place::new(&self.layout, Service::PocketId).port()?;
        let directory = AccountDirectory {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            api_key: secrets.pocket_id_api_key.clone(),
            client_secret: None,
        };
        let api = PocketIdApi::new(self.paths, directory)?;
        let send = |request| shell.runtime.block_on(api.send(request));
        ensure_client(send, secrets, &GATEWAY_CLIENT, &portal::callback())?;
        make_email_optional(send, &secrets.pocket_id_api_key)?;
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
    /// Secret of the gateway, when it signs people in itself.
    client_secret: Option<String>,
}

impl AccountDirectory {
    pub fn new(platform: &EnvironmentSpec, address: SocketAddr) -> Option<Self> {
        let app = platform.apps.get(pocket_id::APP)?;
        Some(Self {
            address,
            api_key: app.variable(pocket_id::API_KEY).ok()?,
            client_secret: app.variable(pocket_id::CLIENT_SECRET).ok(),
        })
    }
}

pub struct PocketIdApi {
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

    /// Exchanges what Pocket ID gave the browser for the account that signed in.
    pub async fn redeem(&self, code: &str, verifier: &str, nonce: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let secret = self.directory.client_secret.as_deref();
        let form = reqwest::Url::parse_with_params(
            &pocket_id_url(),
            [
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &portal::callback()),
                ("code_verifier", verifier),
                ("client_id", GATEWAY_CLIENT.id),
                ("client_secret", secret.context("secret du gateway absent")?),
            ],
        )?;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/oidc/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(form.query().unwrap_or_default().into())?;
        let (status, body) = self.send(request).await?;
        if !status.is_success() {
            bail!("Pocket ID a refusé la connexion ({status})");
        }
        portal::account_of(&serde_json::from_str::<Tokens>(&body)?.id_token, nonce)
    }

    /// Gives every account its internal address, marked as verified, and lists them. A refused
    /// address comes with the list: the sign-in still has to know who was disabled.
    pub async fn verify(&self) -> Result<(Vec<Listed>, Option<String>)> {
        let accounts = self.accounts().await?;
        let known = self.layout.account_addresses()?;
        let addresses = assign_addresses(&accounts, known.as_ref());
        if known.as_ref() != Some(&addresses) {
            self.layout.write_account_addresses(&addresses)?;
        }
        // An address can be held by an account that is about to lose it: the others go on, and
        // the next pass gives it to its owner.
        let mut refusal = None;
        let mut listed = Vec::new();
        for account in &accounts {
            let address = &addresses[&account.id];
            listed.push(Listed {
                person: Person {
                    id: account.id.clone(),
                    username: account.username.clone(),
                    email: address.clone(),
                },
                disabled: account.disabled,
            });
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
        Ok((listed, refusal))
    }
}

/// Keeps the accounts verified for as long as the gateway runs, the only way to create one, and
/// tells the sign-in about them.
pub async fn verify_accounts(
    paths: OasysPaths,
    mut directory: watch::Receiver<Option<AccountDirectory>>,
    portal: Arc<Portal>,
) {
    let mut ticker = tokio::time::interval(DIRECTORY_PERIOD);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut api: Option<Arc<PocketIdApi>> = None;
    let mut reported = None;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            changed = directory.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let current = directory.borrow_and_update().clone();
        let verified = async {
            if api.as_ref().map(|api| &api.directory) != current.as_ref() {
                api = current
                    .map(|directory| PocketIdApi::new(&paths, directory).map(Arc::new))
                    .transpose()?;
                portal.use_api(api.clone());
            }
            match &api {
                Some(api) => api.verify().await.map(Some),
                None => Ok(None),
            }
        };
        let (accounts, problem) = match verified.await {
            Ok(Some((accounts, refusal))) => (Some(accounts), refusal),
            Ok(None) => (None, None),
            Err(error) => (None, Some(format!("{error:#}"))),
        };
        portal.update(accounts);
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
    use crate::platform_shared::ensure_platform_secrets;

    #[test]
    fn only_the_sign_in_receives_device_certificates() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().into(),
        };
        crate::pki::init_root_ca(&paths, false).unwrap();
        let secrets = ensure_platform_secrets(&paths).unwrap();
        let server = pocket_id::service(&paths, &secrets).unwrap();
        let mut apps = BTreeMap::from([(pocket_id::APP.to_string(), server.clone())]);
        let routes = routes(&apps);
        assert_eq!(
            routes.keys().collect::<Vec<_>>(),
            [POCKET_ID_HOST, PORTAL_HOST]
        );
        assert!(routes[PORTAL_HOST].device_identity && !routes[POCKET_ID_HOST].device_identity);
        assert!(routes.values().all(|route| route.tls && !route.sso));

        // The sign-in of an earlier Oasys goes on until an `apply` replaces it.
        let machine = AppSpec {
            service: None,
            ..server
        };
        apps.insert(pocket_id::APP.into(), machine.clone());
        apps.insert(DEX.into(), machine);
        assert!(!in_gateway(&apps));
        assert_eq!(super::routes(&apps)[PORTAL_HOST].app, DEX);
    }
}
