//! The Valkey shared by every environment: one server, with one account per environment limited to
//! its own keys. Same configuration, accounts and name as on Kubernetes, so `REDIS_URL` is the same
//! on both engines.

use super::spec::{AppSpec, Readiness};
use crate::platform_shared::{
    PlatformSecrets, VALKEY_ADMIN_USER, VALKEY_IMAGE, VALKEY_SEED_ACL, render_valkey_config,
    render_valkey_platform_acl,
};
use anyhow::Result;
use std::collections::BTreeMap;

/// Name of the application, which makes `VALKEY_HOST` resolve.
pub const APP: &str = "oasys-valkey";
pub const PATH: &str = "PATH=/usr/local/bin:/usr/bin:/bin";
/// `maxmemory`, plus what the server needs around it.
const MEMORY_MIB: u64 = 320;

/// The entrypoint of the image gives `/data` to the server's user, and leaves root.
fn start() -> String {
    format!(
        r#"set -eu
umask 077
mkdir -p /seed
printf '%s\n' "$PLATFORM_ACL" > /seed/platform.acl
{VALKEY_SEED_ACL}
rm -r /seed /tmp/users.acl
( umask 022; printf '%s\n' "$CONFIG" > /etc/valkey.conf )
unset PLATFORM_ACL CONFIG
cd /data
exec docker-entrypoint.sh valkey-server /etc/valkey.conf
"#
    )
}

/// The server to run.
pub fn service(secrets: &PlatformSecrets) -> Result<AppSpec> {
    let accounts = BTreeMap::from([(
        "PLATFORM_ACL".to_string(),
        render_valkey_platform_acl(secrets)?,
    )]);
    Ok(AppSpec {
        image: format!("docker.io/{VALKEY_IMAGE}"),
        command: vec!["/bin/sh".into(), "-c".into(), start()],
        env: BTreeMap::from([("CONFIG".to_string(), render_valkey_config())]),
        secrets: BTreeMap::from([("accounts".to_string(), accounts)]),
        env_from: vec!["accounts".into()],
        cpus: 1,
        memory_mib: MEMORY_MIB,
        // An authenticated command: the server refuses those until it has loaded its data.
        readiness: Some(Readiness::Command {
            args: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("valkey-cli --user {VALKEY_ADMIN_USER} ping | grep -qx PONG"),
            ],
            env: vec![
                PATH.into(),
                format!("REDISCLI_AUTH={}", secrets.valkey_admin),
            ],
        }),
        workspace: false,
        files: BTreeMap::new(),
        job: false,
        root: false,
        targets: false,
        service: None,
        caches: Vec::new(),
        data: Some("/data".into()),
    })
}
