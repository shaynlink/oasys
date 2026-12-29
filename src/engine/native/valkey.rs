//! The Valkey shared by every environment: one server, a process of the Mac built from the official
//! sources, with one account per environment limited to its own keys. Same settings, accounts and
//! name as on Kubernetes, so `REDIS_URL` is the same on both engines.

use super::NativeEngine;
use super::platform::Shell;
use super::process::{Launch, Place, Service, write_private};
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::create_dir;
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{
    PlatformSecrets, VALKEY_ADMIN_USER, VALKEY_PORT, VALKEY_SETTINGS, render_valkey_platform_acl,
};
use crate::provision::Backend;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;

/// Name of the application, which makes `VALKEY_HOST` resolve.
pub const APP: &str = "oasys-valkey";
/// `PATH` of the image that ran the server before.
pub const MACHINE_PATH: &str = "PATH=/usr/local/bin:/usr/bin:/bin";
/// An authenticated command: the server refuses those until it has loaded its data.
pub const PROBE: &[&str] = &[
    "/bin/sh",
    "-c",
    r#"REDISCLI_AUTH=$(cat "$OASYS_RUN/admin") valkey-cli -p "$OASYS_PORT" --user "$OASYS_ADMIN" ping | grep -qx PONG"#,
];
const ACCOUNTS: &str = "users.acl";
const PLATFORM_ACCOUNTS: &str = "PLATFORM_ACL";
const ADMIN_PASSWORD: &str = "ADMIN_PASSWORD";
/// Longer than any copy: the server lets its clients write again by itself afterwards.
const PAUSE_MS: u64 = 5 * 60 * 1000;

/// The server to run.
pub fn service(secrets: &PlatformSecrets) -> Result<AppSpec> {
    let accounts = BTreeMap::from([
        (
            PLATFORM_ACCOUNTS.to_string(),
            render_valkey_platform_acl(secrets)?,
        ),
        (ADMIN_PASSWORD.to_string(), secrets.valkey_admin.clone()),
    ]);
    Ok(AppSpec {
        image: String::new(),
        command: Vec::new(),
        env: BTreeMap::new(),
        secrets: BTreeMap::from([("accounts".to_string(), accounts)]),
        env_from: vec!["accounts".into()],
        cpus: 0,
        memory_mib: 0,
        readiness: None,
        workspace: false,
        files: BTreeMap::new(),
        job: false,
        root: false,
        targets: false,
        service: Some(Service::Valkey),
        caches: Vec::new(),
        data: None,
    })
}

fn variable(spec: &AppSpec, name: &str) -> Result<String> {
    spec.variables()
        .find_map(|(key, value)| (key == name).then_some(value))
        .with_context(|| format!("Valkey sans {name}"))
}

/// Name of the account a line of an ACL file is about.
fn account(line: &str) -> Option<&str> {
    line.strip_prefix("user ")?.split_whitespace().next()
}

/// The accounts of the projects, as they are, with those of the platform up to date.
fn merge_accounts(current: &str, platform: &str) -> String {
    let names = platform
        .lines()
        .filter_map(account)
        .collect::<BTreeSet<_>>();
    current
        .lines()
        .filter(|line| account(line).is_some_and(|name| !names.contains(name)))
        .chain(platform.lines().filter(|line| !line.is_empty()))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Replaces the accounts in one step, written to the disk at once: a power cut during a start must
/// not lose those of the projects.
fn seed_accounts(data: &Path, platform: &str) -> Result<()> {
    let path = data.join(ACCOUNTS);
    let current = match fs::read_to_string(&path) {
        Ok(current) => current,
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).with_context(|| format!("lecture de {}", path.display())),
    };
    let mut next = tempfile::NamedTempFile::new_in(data)?;
    next.write_all(merge_accounts(&current, platform).as_bytes())?;
    next.as_file().sync_all()?;
    next.persist(&path)?;
    File::open(data)?.sync_all()?;
    Ok(())
}

/// A value of `valkey.conf`, between quotes.
fn quoted(path: &Path) -> Result<String> {
    let path = path.to_str().context("chemin illisible pour Valkey")?;
    Ok(format!(
        "\"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Writes the configuration of the server and the accounts of the platform.
pub fn prepare(place: &Place, spec: &AppSpec, port: u16) -> Result<Launch> {
    create_dir(&place.data)?;
    seed_accounts(&place.data, &variable(spec, PLATFORM_ACCOUNTS)?)?;
    write_private(&place.run.join("admin"), &variable(spec, ADMIN_PASSWORD)?)?;
    let config = place.run.join("valkey.conf");
    let contents = format!(
        "bind 127.0.0.1\nport {port}\ndir {}\naclfile {}\n{VALKEY_SETTINGS}\n",
        quoted(&place.data)?,
        quoted(&place.data.join(ACCOUNTS))?
    );
    write_private(&config, &contents)?;
    Ok(Launch {
        program: place.program.join("bin/valkey-server"),
        args: vec![config.into_os_string()],
    })
}

pub fn client_environment(place: &Place, port: u16) -> Vec<(&'static str, OsString)> {
    let mut path = place.program.join("bin").into_os_string();
    path.push(":/usr/bin:/bin");
    vec![
        ("PATH", path),
        ("OASYS_RUN", place.run.clone().into_os_string()),
        ("OASYS_PORT", port.to_string().into()),
        ("OASYS_ADMIN", VALKEY_ADMIN_USER.into()),
    ]
}

impl NativeEngine<'_> {
    /// Moves the server from its machine to the Mac.
    pub(super) fn move_valkey(&self, platform: &EnvironmentSpec, server: &AppSpec) -> Result<bool> {
        let shell = Shell::new(&self.layout)?;
        let password = variable(server, ADMIN_PASSWORD)?;
        self.leave_machine(
            platform,
            Service::Valkey,
            |draft| {
                let keys = self.copy_valkey(&shell, draft, server, &password)?;
                Ok(format!("{keys} clé(s) copiée(s)"))
            },
            || {
                shell
                    .valkey(VALKEY_PORT, &password, &["CLIENT UNPAUSE"])
                    .map(drop)
            },
        )
    }

    /// Copies the keys and the accounts to a new server, and returns how many keys there are.
    fn copy_valkey(
        &self,
        shell: &Shell,
        draft: &Place,
        server: &AppSpec,
        password: &str,
    ) -> Result<u64> {
        let pause = format!("CLIENT PAUSE {PAUSE_MS} WRITE");
        let answers = shell
            .valkey(VALKEY_PORT, password, &[&pause, "SAVE", "DBSIZE"])
            .context("instantané de Valkey")?;
        let [paused, saved, keys] = &answers[..] else {
            bail!("réponse inattendue de Valkey : {}", answers.join(" | "));
        };
        if paused != "OK" || saved != "OK" {
            bail!("instantané refusé par Valkey : {}", answers.join(" | "));
        }
        let keys = keys.parse::<u64>().context("nombre de clés")?;

        // The new server reads its append-only file and nothing else: the snapshot is its base.
        let log = draft.data.join("appendonlydir");
        create_dir(&log)?;
        let base = "appendonly.aof.1.base.rdb";
        shell.download("cat /data/dump.rdb && rm /data/dump.rdb", &log.join(base))?;
        write_private(
            &log.join("appendonly.aof.manifest"),
            &format!("file {base} seq 1 type b\n"),
        )?;
        shell.download("cat /data/users.acl", &draft.data.join(ACCOUNTS))?;

        let output = self.layout.app_log(PLATFORM_NAMESPACE, APP);
        let new = Shell::to(&self.layout, draft.clone())?;
        let _process = new.runtime.block_on(async {
            let process = draft.start(server, &output).await?;
            draft.wait_until_ready().await?;
            anyhow::Ok(process)
        })?;
        let answers = new.valkey(draft.port()?, password, &["INFO persistence"])?;
        let count = |name: &str| {
            answers
                .iter()
                .find_map(|line| {
                    line.strip_prefix(name)?
                        .strip_prefix(':')?
                        .parse::<u64>()
                        .ok()
                })
                .with_context(|| format!("Valkey ne donne pas {name}"))
        };
        // Keys can expire between both servers.
        let read = count("rdb_last_load_keys_loaded")? + count("rdb_last_load_keys_expired")?;
        if read != keys {
            bail!("{read} clés relues sur {keys}");
        }
        Ok(keys)
    }
}

impl Shell<'_> {
    /// Answers to commands of the administrator, one per line. The password only goes through the
    /// standard input.
    fn valkey(&self, port: u16, password: &str, commands: &[&str]) -> Result<Vec<String>> {
        let script = format!(
            "AUTH {VALKEY_ADMIN_USER} {password}\n{}\nQUIT\n",
            commands.join("\n")
        );
        let args = ["valkey-cli", "-h", "127.0.0.1", "-p", &port.to_string()].map(String::from);
        let mut output = Vec::new();
        let (code, stderr) = self.exec(Backend::Valkey, &args, script.as_bytes(), &mut output)?;
        let output = String::from_utf8_lossy(&output);
        let mut answers = output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(String::from);
        if code != 0 || answers.next().as_deref() != Some("OK") {
            bail!("valkey-cli a échoué (code {code}) : {}", stderr.trim());
        }
        Ok(answers.collect())
    }

    /// Writes what a command prints in the machine to a file.
    fn download(&self, command: &str, path: &Path) -> Result<()> {
        let mut file = tokio::fs::File::from_std(
            File::create_new(path).with_context(|| format!("écriture de {}", path.display()))?,
        );
        let args = ["/bin/sh", "-c", command].map(String::from);
        let (code, stderr) = self.exec(Backend::Valkey, &args, tokio::io::empty(), &mut file)?;
        if code != 0 {
            bail!("{command} a échoué (code {code}) : {}", stderr.trim());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_keeps_the_accounts_of_the_projects() {
        let home = tempfile::tempdir().unwrap();
        let platform = "user default off\nuser oasys_admin on >new ~* &* +@all\n";
        seed_accounts(home.path(), platform).unwrap();
        let path = home.path().join(ACCOUNTS);
        assert_eq!(fs::read_to_string(&path).unwrap(), platform);
        fs::write(
            &path,
            "user default off\nuser oasys_admin on >old ~* &* +@all\nuser oasys_admin_2 on >x ~a:*\n",
        )
        .unwrap();
        seed_accounts(home.path(), platform).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("user oasys_admin_2 on >x ~a:*\n{platform}")
        );
    }

    #[test]
    fn a_path_cannot_add_a_setting() {
        assert_eq!(quoted(Path::new("/a b/\"c")).unwrap(), r#""/a b/\"c""#);
    }
}
