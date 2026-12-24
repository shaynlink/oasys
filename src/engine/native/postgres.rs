//! The PostgreSQL shared by every environment: one server from the official image, in a machine of
//! its own, with one role and one database per environment.
//!
//! It is an ordinary application of the reserved `oasys-platform` environment, to which a manifest
//! has no access. It answers under the name it has on Kubernetes, so `DATABASE_URL` is the same on
//! both engines.

use super::exec::exec;
use super::spec::{AppSpec, EnvironmentSpec, Readiness};
use super::store::{Layout, Phase, app_key};
use super::{NativeEngine, ports};
use crate::config::EgressPolicy;
use crate::kube_client::ExecOutput;
use crate::pki::ensure_domain_cert;
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{POSTGRES_CLUSTER, POSTGRES_HOST, POSTGRES_PORT};
use crate::provision::{Backend, BackendShell};
use crate::services::{
    PostgresBinding, random_secret, recorded_service_credentials, render_postgres_provisioning_sql,
};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_vmd_client::VmdClient;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;

/// Name of the application, which makes `POSTGRES_HOST` resolve.
pub const APP: &str = POSTGRES_CLUSTER;
/// Same version as on Kubernetes. A data directory belongs to one major version: going to another
/// takes a backup and a restore.
const IMAGE: &str = "docker.io/library/postgres:17.6-bookworm";
const DATA: &str = "/var/lib/postgresql/data";
/// `PATH` of the image, whose clients are not in the usual directories.
const PATH: &str = "PATH=/usr/lib/postgresql/17/bin:/usr/local/bin:/usr/bin:/bin";
/// Database that exists before any other, from which the others are managed.
const MAINTENANCE_DATABASE: &str = "postgres";
const MEMORY_MIB: u64 = 768;
const CPUS: u32 = 2;

/// The certificate must belong to the server's user. Local connections come from this machine
/// alone, through its socket; any other needs TLS and a password, and never is the superuser.
const START: &str = r#"set -eu
dir=/etc/oasys-postgres
mkdir -p "$dir"
printf '%s\n' "$TLS_CERT" > "$dir/server.crt"
( umask 077; printf '%s\n' "$TLS_KEY" > "$dir/server.key" )
printf '%s\n' \
  'local all all trust' \
  'hostssl all postgres all reject' \
  'hostssl all all all scram-sha-256' > "$dir/pg_hba.conf"
chown -R postgres:postgres "$dir"
unset TLS_CERT TLS_KEY
exec docker-entrypoint.sh postgres \
  -c hba_file="$dir/pg_hba.conf" \
  -c ssl=on -c ssl_cert_file="$dir/server.crt" -c ssl_key_file="$dir/server.key" \
  -c shared_buffers=64MB -c work_mem=4MB -c max_connections=120
"#;

/// Restores the dump read on stdin into `$1`, owned by `$2`. The project's role creates everything
/// but the extensions, which only the superuser may install, in a schema that may come from the
/// dump. The dump goes through a file, on the data disk, because its contents are read twice.
const RESTORE: &str = r#"set -eu
database=$1
owner=$2
work=$(mktemp -d /var/lib/postgresql/data/oasys-restore.XXXXXX)
trap 'rm -rf "$work"' EXIT
cat > "$work/dump"
pg_restore --list "$work/dump" > "$work/all"
entry='^[0-9]+; [0-9]+ [0-9]+'
grep -E "$entry SCHEMA - " "$work/all" > "$work/schemas" || true
grep -E "$entry (EXTENSION - |COMMENT - EXTENSION )" "$work/all" > "$work/extensions" || true
grep -vE "$entry (SCHEMA - |EXTENSION - |COMMENT - EXTENSION )" "$work/all" > "$work/objects" || true
restore() {
  list=$1
  shift
  pg_restore --username=postgres --dbname="$database" --exit-on-error --no-owner --no-acl \
    --use-list="$work/$list" "$@" "$work/dump"
}
restore schemas --role="$owner"
restore extensions
restore objects --role="$owner"
"#;

/// The server, with the certificate it presents and the password of its superuser.
fn server(certificate: String, key: String, password: String) -> AppSpec {
    let secret = BTreeMap::from([
        ("TLS_CERT".to_string(), certificate),
        ("TLS_KEY".to_string(), key),
        ("POSTGRES_PASSWORD".to_string(), password),
    ]);
    AppSpec {
        image: IMAGE.into(),
        command: vec!["/bin/sh".into(), "-c".into(), START.into()],
        // Not the root of the disk, which holds `lost+found`: `initdb` wants an empty directory.
        env: BTreeMap::from([("PGDATA".to_string(), format!("{DATA}/pgdata"))]),
        secrets: BTreeMap::from([("server".to_string(), secret)]),
        env_from: vec!["server".into()],
        cpus: CPUS,
        memory_mib: MEMORY_MIB,
        // Through TCP: while it initialises its data, the image runs a server on its socket only.
        readiness: Some(Readiness::Command {
            args: ["pg_isready", "--quiet", "--host=127.0.0.1"]
                .map(String::from)
                .to_vec(),
            env: vec![PATH.into()],
        }),
        workspace: false,
        caches: Vec::new(),
        data: Some(DATA.into()),
    }
}

/// Runs the clients of the server inside its machine.
pub struct Shell<'a> {
    layout: &'a Layout,
    runtime: Runtime,
}

impl<'a> Shell<'a> {
    pub fn new(layout: &'a Layout) -> Result<Self> {
        Ok(Self {
            layout,
            runtime: Runtime::new().context("runtime Tokio")?,
        })
    }

    fn is_ready(&self) -> Result<bool> {
        let key = app_key(PLATFORM_NAMESPACE, APP);
        Ok(self
            .layout
            .status()?
            .and_then(|mut status| status.apps.remove(&key))
            .is_some_and(|app| app.phase == Phase::Ready))
    }

    /// Exit code and standard error of a command.
    fn exec(
        &self,
        args: &[String],
        stdin: impl AsyncRead + Unpin,
        stdout: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(i32, String)> {
        self.runtime.block_on(async {
            let vmd = VmdClient::connect(self.layout.vmd_socket()).await?;
            let machine = app_key(PLATFORM_NAMESPACE, APP);
            exec(&vmd, &machine, args, &[PATH.into()], stdin, stdout).await
        })
    }

    /// Output of a SQL script, stopped at its first error. Its text never appears in messages: it
    /// may hold a password.
    fn sql(&self, script: &str) -> Result<String> {
        let args = [
            "psql",
            "--no-psqlrc",
            "--quiet",
            "--tuples-only",
            "--no-align",
            "--field-separator=\t",
            "--set=ON_ERROR_STOP=1",
            "--set=VERBOSITY=terse",
            "--username=postgres",
            "--dbname",
            MAINTENANCE_DATABASE,
            "--file=-",
        ]
        .map(String::from);
        let mut stdout = Vec::new();
        let (code, stderr) = self.exec(&args, script.as_bytes(), &mut stdout)?;
        if code != 0 {
            let errors = stderr
                .lines()
                .filter(|line| line.contains("ERROR:") || line.contains("FATAL:"))
                .collect::<Vec<_>>()
                .join("\n");
            bail!("psql a échoué (code {code}) : {errors}");
        }
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }

    fn exists(&self, database: &str) -> Result<bool> {
        let rows = self.sql(&format!(
            "SELECT 1 FROM pg_database WHERE datname = '{database}';"
        ))?;
        Ok(!rows.trim().is_empty())
    }
}

impl BackendShell for Shell<'_> {
    fn ready_instance(&self, backend: Backend) -> Result<Option<String>> {
        Ok(match backend {
            Backend::Postgres if self.is_ready()? => Some(app_key(PLATFORM_NAMESPACE, APP)),
            Backend::Postgres | Backend::Valkey => None,
        })
    }

    fn run(
        &self,
        _backend: Backend,
        _instance: &str,
        command: &[String],
        script: &str,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let mut stdout = Vec::new();
        let env = [PATH.to_string()];
        let result = self.runtime.block_on(async {
            let vmd = VmdClient::connect(self.layout.vmd_socket()).await?;
            let machine = app_key(PLATFORM_NAMESPACE, APP);
            let run = exec(
                &vmd,
                &machine,
                command,
                &env,
                script.as_bytes(),
                &mut stdout,
            );
            tokio::time::timeout(timeout, run)
                .await
                .with_context(|| format!("pas de réponse en {} s", timeout.as_secs()))?
        });
        let (code, stderr) = result?;
        Ok(ExecOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr,
            failure: (code != 0).then(|| format!("code de sortie {code}")),
        })
    }
}

/// `oasys native postgres`, and what `apply` needs of the server.
pub struct Postgres<'a> {
    engine: &'a NativeEngine<'a>,
    paths: &'a OasysPaths,
    layout: &'a Layout,
    shell: Shell<'a>,
}

impl<'a> Postgres<'a> {
    pub fn new(engine: &'a NativeEngine<'a>) -> Result<Self> {
        Ok(Self {
            engine,
            paths: engine.paths,
            layout: &engine.layout,
            shell: Shell::new(&engine.layout)?,
        })
    }

    pub fn shell(&self) -> &Shell<'a> {
        &self.shell
    }

    /// Starts the server, or brings it up to date, and waits until it answers. Its certificate comes
    /// from the local authority; renewing it restarts the server.
    pub fn start(&self, password: &str) -> Result<()> {
        // `.local` is refused as the main name of a certificate, which macOS keeps for Bonjour.
        let main = format!("{POSTGRES_CLUSTER}.{PLATFORM_NAMESPACE}.svc");
        let names = [
            POSTGRES_HOST.to_string(),
            format!("{POSTGRES_CLUSTER}.{PLATFORM_NAMESPACE}"),
            POSTGRES_CLUSTER.to_string(),
        ];
        let (certificate, key) = ensure_domain_cert(self.paths, &main, &names)?;
        let mut platform = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .unwrap_or_else(|| EnvironmentSpec {
                project: "oasys".into(),
                environment: "platform".into(),
                egress: EgressPolicy::Deny,
                services: BTreeMap::new(),
                apps: BTreeMap::new(),
            });
        let server = server(certificate, key, password.into());
        platform.apps.insert(APP.into(), server);
        self.engine.converge_service(&platform, APP)
    }

    /// Makes sure a server already set up by `apply` answers.
    fn ready(&self) -> Result<()> {
        let platform = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .filter(|platform| platform.apps.contains_key(APP))
            .context(
                "aucun serveur PostgreSQL : `oasys apply` en démarre un pour un projet qui active postgres",
            )?;
        if self.shell.is_ready()? {
            return Ok(());
        }
        self.engine.converge_service(&platform, APP)
    }

    fn binding(&self, namespace: &str) -> Result<PostgresBinding> {
        recorded_service_credentials(self.paths, namespace)?
            .and_then(|credentials| credentials.postgres)
            .with_context(|| format!("aucune base connue pour l'environnement {namespace}"))
    }

    /// `oasys native postgres list`.
    pub fn list(&self) -> Result<()> {
        self.ready()?;
        let rows = self.shell.sql(
            "SELECT datname, pg_size_pretty(pg_database_size(datname)) FROM pg_database WHERE datname LIKE 'db\\_%' ORDER BY 1;",
        )?;
        if rows.trim().is_empty() {
            println!("aucune base");
        }
        for (database, size) in rows.lines().filter_map(|row| row.split_once('\t')) {
            println!("{database}  {size}");
        }
        Ok(())
    }

    /// `oasys native postgres backup`: a consistent copy, taken while the applications run.
    pub fn backup(&self, namespace: &str, output: Option<PathBuf>) -> Result<PathBuf> {
        let binding = self.binding(namespace)?;
        self.ready()?;
        let path = output.unwrap_or_else(|| {
            self.paths
                .root
                .join("backups/native")
                .join(namespace)
                .join(format!("{}.dump", timestamp(OffsetDateTime::now_utc())))
        });
        self.dump(&binding.database, &path)?;
        println!("{} sauvegardée : {}", binding.database, path.display());
        Ok(path)
    }

    /// Writes the file in one step, readable by its owner only, and never over another one.
    fn dump(&self, database: &str, path: &Path) -> Result<()> {
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        super::store::create_dir(directory)?;
        let file = tempfile::NamedTempFile::new_in(directory)?;
        let args = [
            "pg_dump",
            "--username=postgres",
            "--format=custom",
            "--dbname",
            database,
        ]
        .map(String::from);
        let mut output = tokio::fs::File::from_std(file.reopen()?);
        let (code, stderr) = self.shell.exec(&args, tokio::io::empty(), &mut output)?;
        if code != 0 {
            bail!("pg_dump a échoué (code {code}) : {}", stderr.trim());
        }
        file.as_file().sync_all()?;
        file.persist_noclobber(path)
            .with_context(|| format!("écriture de {}", path.display()))?;
        Ok(())
    }

    /// `oasys native postgres restore`: the dump is restored next to the current database, which is
    /// saved then replaced only once everything went well.
    pub fn restore(&self, namespace: &str, dump: &Path) -> Result<()> {
        let binding = self.binding(namespace)?;
        let file =
            std::fs::File::open(dump).with_context(|| format!("lecture de {}", dump.display()))?;
        self.ready()?;
        let suffix = random_secret(12).to_lowercase();
        let restored = PostgresBinding {
            database: format!("oasys_restore_{suffix}"),
            ..binding.clone()
        };
        let result = self.restore_next_to(&binding, &restored, file, namespace, &suffix);
        if result.is_err() {
            // Whatever the step that failed, the project finds its database as it was.
            let undo = format!(
                "ALTER ROLE {} LOGIN;\nDROP DATABASE IF EXISTS {} WITH (FORCE);\n",
                binding.username, restored.database,
            );
            if let Err(error) = self.shell.sql(&undo) {
                eprintln!("nettoyage de {} impossible : {error:#}", restored.database);
            }
        }
        result?;
        println!("{} restaurée depuis {}", binding.database, dump.display());
        Ok(())
    }

    fn restore_next_to(
        &self,
        current: &PostgresBinding,
        restored: &PostgresBinding,
        dump: std::fs::File,
        namespace: &str,
        suffix: &str,
    ) -> Result<()> {
        self.shell
            .sql(&render_postgres_provisioning_sql(restored))
            .context("création de la base à restaurer")?;
        let args = [
            "/bin/sh",
            "-c",
            RESTORE,
            "restore",
            &restored.database,
            &restored.username,
        ]
        .map(String::from);
        let dump = tokio::fs::File::from_std(dump);
        let (code, stderr) = self.shell.exec(&args, dump, &mut tokio::io::sink())?;
        if code != 0 {
            bail!("pg_restore a échoué (code {code}) : {}", stderr.trim());
        }
        let (name, next) = (&current.database, &restored.database);
        if !self.shell.exists(name)? {
            self.shell
                .sql(&format!("ALTER DATABASE {next} RENAME TO {name};"))?;
            return Ok(());
        }
        self.shell
            .sql(&lock_out(current))
            .context("fermeture des connexions")?;
        self.backup(namespace, None)
            .context("sauvegarde de la base à remplacer")?;
        let replaced = format!("oasys_replaced_{suffix}");
        self.shell
            .sql(&swap(current, next, &replaced))
            .context("remplacement de la base")?;
        Ok(())
    }

    /// `oasys native postgres drop`: deletes the database of an environment that no longer uses it,
    /// after a last backup.
    pub fn drop_database(&self, namespace: &str) -> Result<()> {
        let binding = self.binding(namespace)?;
        let used = self
            .layout
            .environment(namespace)?
            .is_some_and(|environment| environment.services.contains_key(APP));
        if used {
            bail!("{namespace} utilise encore sa base : `oasys native remove {namespace}` d'abord");
        }
        self.ready()?;
        if !self.shell.exists(&binding.database)? {
            bail!("{} n'existe pas", binding.database);
        }
        self.backup(namespace, None)?;
        self.shell.sql(&format!(
            "DROP DATABASE {} WITH (FORCE);\nDROP ROLE IF EXISTS {};\n",
            binding.database, binding.username
        ))?;
        println!("{} supprimée", binding.database);
        Ok(())
    }

    /// `oasys native postgres forward`: opens the server on the Mac until Ctrl-C.
    pub fn forward(&self, namespace: &str, port: u16) -> Result<()> {
        let binding = self.binding(namespace)?;
        self.ready()?;
        let machine = app_key(PLATFORM_NAMESPACE, APP);
        let _relay = ports::relay_all(
            self.layout,
            vec![(ports::listen(port)?, machine, POSTGRES_PORT)],
        )?;
        println!("{}", binding.url("127.0.0.1", port));
        println!("ouvert sur ce Mac uniquement ; Ctrl-C ferme la connexion");
        self.shell.runtime.block_on(tokio::signal::ctrl_c())?;
        Ok(())
    }
}

/// Closes the connections of a project, whose applications would reconnect at once if they could.
/// What is saved next is then exactly what gets replaced.
fn lock_out(binding: &PostgresBinding) -> String {
    format!(
        "ALTER ROLE {} NOLOGIN;
SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = '{}';
",
        binding.username, binding.database
    )
}

/// Gives the name of a locked out database to another one, then lets the project in. Both renames
/// happen, or none.
fn swap(current: &PostgresBinding, next: &str, replaced: &str) -> String {
    let (name, role) = (&current.database, &current.username);
    format!(
        "BEGIN;
ALTER DATABASE {name} RENAME TO {replaced};
ALTER DATABASE {next} RENAME TO {name};
ALTER ROLE {role} LOGIN;
COMMIT;
DROP DATABASE {replaced} WITH (FORCE);
"
    )
}

/// Sorts like the dates it stands for.
fn timestamp(at: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_keeps_its_secrets_out_of_its_command() {
        let spec = server("CERT".into(), "KEY".into(), "hidden".into());
        assert!(!spec.command.concat().contains("hidden"));
        assert!(spec.variables().any(|(name, _)| name == "TLS_KEY"));
        assert!(spec.data.is_some());
    }

    #[test]
    fn only_tls_connections_come_from_outside() {
        assert!(START.contains("hostssl all all all scram-sha-256"));
        assert!(!START.contains("'host all"));
        let reject = START.find("hostssl all postgres all reject").unwrap();
        assert!(reject < START.find("hostssl all all all").unwrap());
    }

    #[test]
    fn a_replaced_database_is_out_of_reach_first() {
        let binding = PostgresBinding {
            host: "x".into(),
            port: 5432,
            database: "db_demo".into(),
            username: "u_demo".into(),
            password: "x".into(),
            connection_limit: 5,
            extensions: Vec::new(),
        };
        let lock = lock_out(&binding);
        assert!(lock.find("NOLOGIN").unwrap() < lock.find("pg_terminate_backend").unwrap());
        let sql = swap(&binding, "oasys_restore_x", "oasys_replaced_x");
        let position = |text: &str| sql.find(text).unwrap();
        assert!(position("ALTER ROLE u_demo LOGIN") < position("COMMIT"));
        assert!(position("COMMIT") < position("DROP DATABASE oasys_replaced_x"));
    }

    #[test]
    fn backups_sort_by_date() {
        let at = |seconds| timestamp(OffsetDateTime::from_unix_timestamp(seconds).unwrap());
        assert_eq!(at(0), "19700101-000000");
        assert!(at(1_000_000_000) < at(1_700_000_000));
    }
}
