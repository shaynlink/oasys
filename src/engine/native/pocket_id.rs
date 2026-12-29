//! Pocket ID, which holds the accounts and their passkeys: a process of the Mac built from the
//! official sources. Everything it keeps is in PostgreSQL. It answers in TLS even on the loopback:
//! the gateway checks that it talks to Pocket ID, and not to a program that took its port.

use super::process::{Launch, Place, Service, write_private};
use super::spec::AppSpec;
use super::sso::{POCKET_ID_HOST, pocket_id_url};
use super::store::create_dir;
use crate::pki::ensure_domain_cert;
use crate::platform::PlatformComponent;
use crate::platform_shared::{PlatformSecrets, postgres_consumer};
use crate::pocket_id::GATEWAY_CLIENT;
use crate::state::OasysPaths;
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::ffi::OsString;

/// Name of the application.
pub const APP: &str = "oasys-pocket-id";
pub const PROBE: &[&str] = &[
    "/bin/sh",
    "-c",
    r#"curl --disable --silent --show-error --fail --max-time 5 --output /dev/null \
--cacert "$OASYS_RUN/ca.crt" --resolve "$OASYS_HOST:$OASYS_PORT:127.0.0.1" \
"https://$OASYS_HOST:$OASYS_PORT/healthz""#,
];
/// Variables of its specification, which the gateway reads too.
pub const API_KEY: &str = "STATIC_API_KEY";
pub const CLIENT_SECRET: &str = "GATEWAY_CLIENT_SECRET";
const ENCRYPTION_KEY: &str = "ENCRYPTION_KEY";
const DATABASE_PASSWORD: &str = "DATABASE_PASSWORD";
const FILES: [&str; 3] = ["tls.crt", "tls.key", "ca.crt"];

/// The server to run.
pub fn service(paths: &OasysPaths, secrets: &PlatformSecrets) -> Result<AppSpec> {
    let account = account()?;
    let (certificate, key) = ensure_domain_cert(paths, POCKET_ID_HOST, &[])?;
    let authority = paths.root_ca_cert();
    let authority = std::fs::read_to_string(&authority)
        .with_context(|| format!("lecture de {}", authority.display()))?;
    let variables = [
        (
            DATABASE_PASSWORD,
            secrets.postgres_role_password(account)?.to_string(),
        ),
        (ENCRYPTION_KEY, secrets.pocket_id_encryption_key.clone()),
        (API_KEY, secrets.pocket_id_api_key.clone()),
        (
            CLIENT_SECRET,
            secrets
                .oidc_client_secret(GATEWAY_CLIENT.secret)?
                .to_string(),
        ),
    ];
    Ok(AppSpec {
        image: String::new(),
        command: Vec::new(),
        env: BTreeMap::new(),
        secrets: BTreeMap::from([(
            "pocket-id".to_string(),
            variables
                .map(|(name, value)| (name.to_string(), value))
                .into(),
        )]),
        env_from: vec!["pocket-id".into()],
        cpus: 0,
        memory_mib: 0,
        readiness: None,
        workspace: false,
        files: FILES
            .map(String::from)
            .into_iter()
            .zip([certificate, key, authority])
            .collect(),
        job: false,
        root: false,
        targets: false,
        service: Some(Service::PocketId),
        caches: Vec::new(),
        data: None,
    })
}

/// Its role on PostgreSQL, and the name of its database.
fn account() -> Result<&'static str> {
    postgres_consumer(PlatformComponent::PocketId)
        .map(|consumer| consumer.name)
        .context("Pocket ID doit être consommateur Postgres")
}

/// Writes its certificate and its secrets, which its environment only names.
pub fn prepare(place: &Place, spec: &AppSpec, port: u16) -> Result<Launch> {
    create_dir(&place.data)?;
    for name in FILES {
        let contents = spec
            .files
            .get(name)
            .with_context(|| format!("Pocket ID sans {name}"))?;
        write_private(&place.run.join(name), contents)?;
    }
    let account = account()?;
    let database = format!(
        "postgres://{account}:{}@127.0.0.1:{}/{account}?sslmode=require",
        spec.variable(DATABASE_PASSWORD)?,
        place
            .upstream_port()?
            .context("Pocket ID sans PostgreSQL")?
    );
    let mut env = [
        ("APP_ENV", "production"),
        ("APP_URL", &pocket_id_url()),
        ("HOST", "127.0.0.1"),
        ("PORT", &port.to_string()),
        // Over UDP, for other instances: the usual one could serve another Oasys.
        ("CLUSTER_ADDRESS", "127.0.0.1"),
        ("CLUSTER_PORT", &port.to_string()),
        ("TRUST_PROXY", "true"),
        ("FILE_BACKEND", "database"),
        ("AUTO_CREATE_CLIENT_SECRET", "false"),
        // Its sandbox only lets it reach PostgreSQL.
        ("ANALYTICS_DISABLED", "true"),
        ("VERSION_CHECK_DISABLED", "true"),
        ("FIDO_MDS_URL", "disabled"),
        ("FIDO_CMDS_URL", "disabled"),
        ("ICON_LIBRARY_URL", "disabled"),
    ]
    .map(|(name, value)| (name, OsString::from(value)))
    .to_vec();
    for (name, file, contents) in [
        ("DB_CONNECTION_STRING_FILE", "database", database),
        (
            "ENCRYPTION_KEY_FILE",
            "encryption-key",
            spec.variable(ENCRYPTION_KEY)?,
        ),
        ("STATIC_API_KEY_FILE", "api-key", spec.variable(API_KEY)?),
    ] {
        let path = place.run.join(file);
        write_private(&path, &contents)?;
        env.push((name, path.into()));
    }
    env.extend([
        ("TLS_CERT_FILE", place.run.join("tls.crt").into()),
        ("TLS_KEY_FILE", place.run.join("tls.key").into()),
        ("CACHE_PATH", place.data.join("cache").into()),
        ("TMPDIR", place.run.clone().into()),
    ]);
    Ok(Launch {
        program: place.program.join("bin/pocket-id"),
        args: Vec::new(),
        env,
    })
}

pub fn client_environment(place: &Place, port: u16) -> Vec<(&'static str, OsString)> {
    vec![
        ("PATH", "/usr/bin:/bin".into()),
        ("OASYS_RUN", place.run.clone().into()),
        ("OASYS_PORT", port.to_string().into()),
        ("OASYS_HOST", POCKET_ID_HOST.into()),
    ]
}
