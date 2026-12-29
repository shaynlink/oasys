//! The PostgreSQL shared by every environment: one server, a process of the Mac built from the
//! official sources, with one role and one database per environment.
//!
//! It is an ordinary application of the reserved `oasys-platform` environment, to which a manifest
//! has no access. It answers under the name it has on Kubernetes, so `DATABASE_URL` is the same on
//! both engines.

use super::platform::Shell;
use super::process::{Launch, Place, Service};
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::{Layout, app_key, create_dir, remove};
use super::{NativeEngine, Until, ports};
use crate::kube_client::OasysKubeClient;
use crate::kube_target::project_context;
use crate::pki::ensure_domain_cert;
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{POSTGRES_CLUSTER, POSTGRES_HOST, POSTGRES_PORT};
use crate::provision::{Backend, BackendShell};
use crate::services::{
    PostgresBinding, recorded_service_credentials, render_postgres_provisioning_sql,
};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Name of the application, which makes `POSTGRES_HOST` resolve.
pub const APP: &str = POSTGRES_CLUSTER;
/// `PATH` of the image that ran the server before, whose clients are not in the usual directories.
pub const MACHINE_PATH: &str = "PATH=/usr/lib/postgresql/17/bin:/usr/local/bin:/usr/bin:/bin";
/// Directory with room for a dump in that machine: on its data disk.
pub const MACHINE_TMPDIR: &str = "TMPDIR=/var/lib/postgresql/data";
/// Database that exists before any other, from which the others are managed.
const MAINTENANCE_DATABASE: &str = "postgres";
/// Through TCP, as the applications.
pub const PROBE: &[&str] = &["pg_isready", "--quiet", "--host=127.0.0.1"];
/// Local connections come from the owner of the Mac's session alone, through a socket nobody else
/// can open; any other needs TLS and a password, and never is the superuser.
const ACCESS: &str = "local all all trust
hostssl all postgres all reject
hostssl all all all scram-sha-256
";
/// How the data is written, for good. `C.UTF-8` comes with PostgreSQL: unlike the locales of macOS,
/// no update changes the order of an index.
const INITDB: [&str; 9] = [
    "--username=postgres",
    "--auth-local=trust",
    "--auth-host=reject",
    "--encoding=UTF8",
    "--locale=C",
    "--locale-provider=builtin",
    "--builtin-locale=C.UTF-8",
    "--data-checksums",
    "--no-instructions",
];
const SETTINGS: [&str; 10] = [
    "listen_addresses=127.0.0.1",
    "unix_socket_permissions=0700",
    "ssl=on",
    "shared_buffers=64MB",
    "work_mem=4MB",
    "max_connections=120",
    "timezone=UTC",
    "log_timezone=UTC",
    // The log already has the date.
    "log_line_prefix=[%p] ",
    "lc_messages=C",
];
const CERTIFICATE: &str = "TLS_CERT";
const KEY: &str = "TLS_KEY";
const PASSWORD: &str = "POSTGRES_PASSWORD";
/// Time for a server whose data was just created to answer.
const START_LIMIT: Duration = Duration::from_secs(60);

/// Fills `$1`, owned by `$2`, with a copy of the database `$3`, or with the dump read on stdin when
/// `$3` is empty. The project's role creates everything
/// but the extensions, which only the superuser may install, in a schema that may come from the
/// dump. The dump goes through a file because its contents are read twice.
const RESTORE: &str = r#"set -eu
database=$1
owner=$2
source=$3
work=$(mktemp -d "$TMPDIR/oasys-restore.XXXXXX")
trap 'rm -rf "$work"' EXIT
if [ -n "$source" ]; then
  pg_dump --username=postgres --format=custom --compress=gzip:1 --dbname="$source" --file="$work/dump"
else
  cat > "$work/dump"
fi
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

/// The server to run. Its certificate comes from the local authority; renewing it restarts the
/// server.
pub fn service(paths: &OasysPaths, password: &str) -> Result<AppSpec> {
    // `.local` is refused as the main name of a certificate, which macOS keeps for Bonjour.
    let main = format!("{POSTGRES_CLUSTER}.{PLATFORM_NAMESPACE}.svc");
    let names = [
        POSTGRES_HOST.to_string(),
        format!("{POSTGRES_CLUSTER}.{PLATFORM_NAMESPACE}"),
        POSTGRES_CLUSTER.to_string(),
    ];
    let (certificate, key) = ensure_domain_cert(paths, &main, &names)?;
    Ok(server(certificate, key, password.into()))
}

/// The server, with the certificate it presents and the password of its superuser.
fn server(certificate: String, key: String, password: String) -> AppSpec {
    let secret = BTreeMap::from([
        (CERTIFICATE.to_string(), certificate),
        (KEY.to_string(), key),
        (PASSWORD.to_string(), password),
    ]);
    AppSpec {
        image: String::new(),
        command: Vec::new(),
        env: BTreeMap::new(),
        secrets: BTreeMap::from([("server".to_string(), secret)]),
        env_from: vec!["server".into()],
        cpus: 0,
        memory_mib: 0,
        readiness: None,
        workspace: false,
        files: BTreeMap::new(),
        job: false,
        root: false,
        targets: false,
        service: Some(Service::Postgres),
        caches: Vec::new(),
        data: None,
    }
}

/// Replaces a file that only its owner reads.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    remove(fs::remove_file(path))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("écriture de {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

/// Creates the data directory. It appears complete or not at all.
fn initialise(place: &Place, password: &str) -> Result<()> {
    let draft = place.data.with_extension("init");
    remove(fs::remove_dir_all(&draft))?;
    let password_file = place.run.join("password");
    write_private(&password_file, password)?;
    let output = Command::new(place.program.join("bin/initdb"))
        .args(INITDB)
        .arg("--pgdata")
        .arg(&draft)
        .arg("--pwfile")
        .arg(&password_file)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .output();
    remove(fs::remove_file(&password_file))?;
    let output = output.context("lancement de initdb")?;
    if !output.status.success() {
        bail!(
            "initdb a échoué : {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    fs::rename(&draft, &place.data)?;
    Ok(())
}

/// Writes the configuration of the server, and its data the first time.
pub fn prepare(place: &Place, spec: &AppSpec, port: u16) -> Result<Launch> {
    let variables = spec.variables().collect::<BTreeMap<_, _>>();
    let variable = |name: &str| {
        variables
            .get(name)
            .with_context(|| format!("PostgreSQL sans {name}"))
    };
    if !place.data.exists() {
        initialise(place, variable(PASSWORD)?)?;
    }
    let file = |name: &str| place.run.join(name);
    write_private(&file("server.crt"), variable(CERTIFICATE)?)?;
    write_private(&file("server.key"), variable(KEY)?)?;
    write_private(&file("pg_hba.conf"), ACCESS)?;
    let setting = |name: &str, path: PathBuf| {
        let mut setting = OsString::from(format!("{name}="));
        setting.push(path);
        setting
    };
    let settings = SETTINGS
        .map(OsString::from)
        .into_iter()
        .chain([
            format!("port={port}").into(),
            setting("unix_socket_directories", place.run.clone()),
            setting("ssl_cert_file", file("server.crt")),
            setting("ssl_key_file", file("server.key")),
            setting("hba_file", file("pg_hba.conf")),
        ])
        .flat_map(|setting| ["-c".into(), setting]);
    Ok(Launch {
        program: place.program.join("bin/postgres"),
        args: ["-D".into(), place.data.clone().into_os_string()]
            .into_iter()
            .chain(settings)
            .collect(),
    })
}

pub fn client_environment(place: &Place, port: u16) -> Vec<(&'static str, OsString)> {
    let mut path = place.program.join("bin").into_os_string();
    path.push(":/usr/bin:/bin");
    vec![
        ("PATH", path),
        ("PGHOST", place.run.clone().into_os_string()),
        ("PGPORT", port.to_string().into()),
        ("TMPDIR", place.run.clone().into_os_string()),
    ]
}

/// What a database is filled with.
enum Contents<'a> {
    Dump(File),
    /// Another database of the server, which is only read, even while applications use it.
    Database(&'a str),
}

impl Shell<'_> {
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
        let (code, stderr) = self.exec(Backend::Postgres, &args, script.as_bytes(), &mut stdout)?;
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

    /// Whether the server answers and has no such database yet.
    pub(super) fn misses(&self, database: &str) -> Result<bool> {
        Ok(self.is_ready(Backend::Postgres)? && !self.exists(database)?)
    }

    fn exists(&self, database: &str) -> Result<bool> {
        let rows = self.sql(&format!(
            "SELECT 1 FROM pg_database WHERE datname = '{database}';"
        ))?;
        Ok(!rows.trim().is_empty())
    }
}

fn dump_command(database: &str) -> [String; 5] {
    [
        "pg_dump",
        "--username=postgres",
        "--format=custom",
        "--dbname",
        database,
    ]
    .map(String::from)
}

/// Writes a file in one step, readable by its owner only, and never over another one.
fn save(path: &Path, write: impl FnOnce(File) -> Result<()>) -> Result<()> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    super::store::create_dir(directory)?;
    let file = tempfile::NamedTempFile::new_in(directory)?;
    write(file.reopen()?)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("écriture de {}", path.display()))?;
    Ok(())
}

/// `oasys native postgres`.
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

    /// Makes sure a server already set up by `apply` answers.
    fn ready(&self) -> Result<()> {
        let server = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .and_then(|mut platform| platform.apps.remove(APP))
            .context(
                "aucun serveur PostgreSQL : `oasys apply` en démarre un pour un projet qui active postgres",
            )?;
        if self.shell.is_ready(Backend::Postgres)? {
            return Ok(());
        }
        self.engine
            .start_services(|| Ok(BTreeMap::from([(APP.to_string(), server)])))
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

    fn dump(&self, database: &str, path: &Path) -> Result<()> {
        save(path, |file| {
            let mut output = tokio::fs::File::from_std(file);
            let (code, stderr) = self.shell.exec(
                Backend::Postgres,
                &dump_command(database),
                tokio::io::empty(),
                &mut output,
            )?;
            if code != 0 {
                bail!("pg_dump a échoué (code {code}) : {}", stderr.trim());
            }
            Ok(())
        })
    }

    /// `oasys native postgres import`: takes the database of the same environment on the cluster,
    /// where nothing changes.
    pub fn import(&self, namespace: &str) -> Result<()> {
        let binding = self.binding(namespace)?;
        self.ready()?;
        let context = project_context(self.paths)?;
        let pod = OasysKubeClient::connect(Some(&context))?
            .ready_instance(Backend::Postgres)?
            .context("le serveur PostgreSQL du cluster ne répond pas")?;
        let path = self
            .paths
            .root
            .join("backups/kubernetes")
            .join(namespace)
            .join(format!("{}.dump", timestamp(OffsetDateTime::now_utc())));
        save(&path, |file| {
            let output = Command::new("kubectl")
                .args(["--context", &context, "--namespace", PLATFORM_NAMESPACE])
                .args(["exec", &pod, "--container", Backend::Postgres.name(), "--"])
                .args(dump_command(&binding.database))
                .stdout(file)
                .output()
                .context("lancement de kubectl")?;
            if !output.status.success() {
                bail!(
                    "pg_dump sur le cluster a échoué : {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Ok(())
        })?;
        self.restore(namespace, &path)
    }

    /// `oasys native postgres restore`: the dump is restored next to the current database, which is
    /// saved then replaced only once everything went well.
    pub fn restore(&self, namespace: &str, dump: &Path) -> Result<()> {
        let binding = self.binding(namespace)?;
        let file = File::open(dump).with_context(|| format!("lecture de {}", dump.display()))?;
        self.ready()?;
        self.replace(namespace, &binding, Contents::Dump(file))?;
        println!("{} restaurée depuis {}", binding.database, dump.display());
        Ok(())
    }

    /// `oasys native postgres clone`: starts over from the current data of another environment.
    pub fn clone(&self, source: &str, target: &str) -> Result<()> {
        if source == target {
            bail!("{source} ne peut pas être copié sur lui-même");
        }
        let binding = self.binding(target)?;
        self.ready()?;
        self.copy(source, target, &binding)
    }

    /// Creates the database of an environment as a copy, unless it is there already. It appears
    /// complete or not at all: a failed copy is tried again by the next `apply`.
    pub(super) fn create_from(
        &self,
        source: &str,
        target: &str,
        binding: &PostgresBinding,
    ) -> Result<()> {
        if self.shell.exists(&binding.database)? {
            return Ok(());
        }
        println!("  copie de la base de {source}…");
        self.copy(source, target, binding)
    }

    fn copy(&self, source: &str, target: &str, binding: &PostgresBinding) -> Result<()> {
        let from = self.binding(source)?.database;
        if !self.shell.exists(&from)? {
            bail!("{source} n'a pas de base sur le moteur natif : `oasys apply` la crée");
        }
        self.replace(target, binding, Contents::Database(&from))?;
        println!("{} copiée depuis {from}", binding.database);
        Ok(())
    }

    /// One command at a time creates and deletes temporary databases: those left under their names
    /// are then never in use.
    fn lock(&self) -> Result<File> {
        let lock = File::create(self.layout.daemons.dir("run").join("databases.lock"))?;
        if lock.try_lock().is_err() {
            println!("  une autre copie de base est en cours, attente…");
            lock.lock().context("verrou des copies de bases")?;
        }
        Ok(lock)
    }

    fn replace(
        &self,
        namespace: &str,
        binding: &PostgresBinding,
        contents: Contents,
    ) -> Result<()> {
        let _lock = self.lock()?;
        let suffix = suffix(&binding.database);
        let restored = PostgresBinding {
            database: restored(&suffix),
            ..binding.clone()
        };
        let result = self.fill_next_to(binding, &restored, contents, namespace, &suffix);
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
        result
    }

    fn fill_next_to(
        &self,
        current: &PostgresBinding,
        restored: &PostgresBinding,
        contents: Contents,
        namespace: &str,
        suffix: &str,
    ) -> Result<()> {
        self.shell
            .sql(&discard(suffix))
            .context("nettoyage d'une copie interrompue")?;
        self.shell
            .sql(&render_postgres_provisioning_sql(restored))
            .context("création de la nouvelle base")?;
        let (source, dump) = match contents {
            Contents::Dump(file) => ("", Some(tokio::fs::File::from_std(file))),
            Contents::Database(source) => (source, None),
        };
        let args = [
            "/bin/sh",
            "-c",
            RESTORE,
            "restore",
            &restored.database,
            &restored.username,
            source,
        ]
        .map(String::from);
        let mut output = tokio::io::sink();
        let (code, stderr) = match dump {
            Some(dump) => self
                .shell
                .exec(Backend::Postgres, &args, dump, &mut output)?,
            None => self
                .shell
                .exec(Backend::Postgres, &args, tokio::io::empty(), &mut output)?,
        };
        if code != 0 {
            bail!(
                "copie des données échouée (code {code}) : {}",
                stderr.trim()
            );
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
        self.shell
            .sql(&swap(current, next, &replaced(suffix)))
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
        let _lock = self.lock()?;
        self.shell.sql(&format!(
            "{}DROP DATABASE {} WITH (FORCE);\nDROP ROLE IF EXISTS {};\n",
            discard(&suffix(&binding.database)),
            binding.database,
            binding.username
        ))?;
        println!("{} supprimée", binding.database);
        Ok(())
    }

    /// `oasys native postgres forward`: opens the server on the Mac until Ctrl-C.
    pub fn forward(&self, namespace: &str, port: u16) -> Result<()> {
        let binding = self.binding(namespace)?;
        self.ready()?;
        let listener = ports::listen(port)?;
        println!("{}", binding.url("127.0.0.1", port));
        println!("ouvert sur ce Mac uniquement ; Ctrl-C ferme la connexion");
        let Some(place) = self.shell.place(Backend::Postgres)? else {
            let machine = app_key(PLATFORM_NAMESPACE, APP);
            let _relay = ports::relay_all(self.layout, vec![(listener, machine, POSTGRES_PORT)])?;
            return Ok(self.shell.runtime.block_on(tokio::signal::ctrl_c())?);
        };
        self.shell.runtime.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            tokio::select! {
                never = place.relay(listener, |client| client.is_loopback()) => match never {},
                closed = tokio::signal::ctrl_c() => Ok(closed?),
            }
        })
    }
}

/// A database to move, and its owner.
struct Moved {
    database: String,
    owner: String,
    dump: PathBuf,
}

impl NativeEngine<'_> {
    /// Moves the server from its machine to the Mac. The new one is filled aside, then takes its
    /// place at once: whatever fails before, the machine goes on with its data.
    pub(super) fn leave_machine(&self, platform: &EnvironmentSpec, server: &AppSpec) -> Result<()> {
        let place = Place::new(&self.layout, Service::Postgres);
        let disk = self.layout.app_data(PLATFORM_NAMESPACE, APP);
        if !disk.exists() {
            return Ok(());
        }
        if !platform.apps.contains_key(APP) {
            bail!(
                "{} contient des bases, mais aucun serveur ne les ouvre plus",
                disk.display()
            );
        }
        place.ensure_installed()?;
        println!("  PostgreSQL quitte sa VM pour le Mac, les applications attendent leurs bases…");
        let names = BTreeSet::from([APP.to_string()]);
        self.converge(PLATFORM_NAMESPACE, platform, &names, Until::Ready)?;
        let postgres = Postgres::new(self)?;
        let _lock = postgres.lock()?;
        let draft = Place::draft(&self.layout, Service::Postgres);
        let moved = postgres.move_to(&draft, server);
        // Before the next line: the data must not move while the server uses it.
        let stopped = postgres.shell.runtime.block_on(draft.stop());
        let result = moved.and_then(|saved| {
            stopped?;
            if place.data.exists() {
                // An older Oasys went back to the machine, whose data has moved on since.
                postgres.shell.runtime.block_on(place.stop())?;
                let aside = place
                    .data
                    .with_extension(timestamp(OffsetDateTime::now_utc()));
                fs::rename(&place.data, &aside)?;
                println!("  données précédentes gardées dans {}", aside.display());
            }
            fs::rename(&draft.data, &place.data)?;
            Ok(saved)
        });
        remove(fs::remove_dir_all(&draft.run))?;
        match result {
            Ok(saved) => {
                println!("  bases copiées ; sauvegarde : {}", saved.display());
                println!("  l'ancien disque reste dans {}", disk.display());
                Ok(())
            }
            Err(error) => {
                if draft.running().is_none() {
                    remove(fs::remove_dir_all(&draft.data))?;
                }
                if let Err(error) = postgres.shell.sql(&reopen()) {
                    eprintln!("réouverture des bases de la VM impossible : {error:#}");
                }
                Err(error.context("PostgreSQL reste dans sa VM"))
            }
        }
    }
}

impl Postgres<'_> {
    /// Copies every role and database of the server to a new one, and returns where they are saved.
    fn move_to(&self, draft: &Place, server: &AppSpec) -> Result<PathBuf> {
        let saved = self
            .paths
            .root
            .join("backups/native")
            .join(PLATFORM_NAMESPACE)
            .join(timestamp(OffsetDateTime::now_utc()));
        self.shell
            .sql(&close())
            .context("fermeture des connexions")?;
        let roles = self.shell.sql(ROLES).context("lecture des rôles")?;
        create_dir(&saved)?;
        write_private(&saved.join("roles.sql"), &roles)?;
        let databases = self
            .shell
            .sql(DATABASES)?
            .lines()
            .filter_map(|row| row.split_once('\t'))
            .map(|(database, owner)| Moved {
                database: database.into(),
                owner: owner.into(),
                dump: saved.join(format!("{database}.dump")),
            })
            .collect::<Vec<_>>();
        for moved in &databases {
            self.dump(&moved.database, &moved.dump)
                .with_context(|| format!("copie de {}", moved.database))?;
        }

        remove(fs::remove_dir_all(&draft.data))?;
        let log = self.layout.app_log(PLATFORM_NAMESPACE, APP);
        let shell = Shell::to(self.layout, draft.clone())?;
        let _process = shell.runtime.block_on(async {
            let process = draft.start(server, &log).await?;
            let started = Instant::now();
            while let Err(error) = draft.probe().await {
                if started.elapsed() > START_LIMIT {
                    return Err(error.context("le nouveau serveur ne répond pas"));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            anyhow::Ok(process)
        })?;
        shell.sql(&roles).context("création des rôles")?;
        for moved in &databases {
            shell
                .fill(moved)
                .with_context(|| format!("restauration de {}", moved.database))?;
        }
        Ok(saved)
    }
}

impl Shell<'_> {
    fn fill(&self, moved: &Moved) -> Result<()> {
        let Moved {
            database, owner, ..
        } = moved;
        self.sql(&format!(
            "CREATE DATABASE {database} OWNER {owner};
REVOKE ALL ON DATABASE {database} FROM PUBLIC;
"
        ))?;
        let args = [
            "pg_restore",
            "--username=postgres",
            "--exit-on-error",
            "--dbname",
            database,
        ]
        .map(String::from);
        let dump = tokio::fs::File::from_std(File::open(&moved.dump)?);
        let mut output = tokio::io::sink();
        let (code, stderr) = self.exec(Backend::Postgres, &args, dump, &mut output)?;
        if code != 0 {
            bail!("pg_restore a échoué (code {code}) : {}", stderr.trim());
        }
        Ok(())
    }
}

/// Roles of the projects, with their passwords as the server keeps them.
const ROLES: &str = "SELECT format('CREATE ROLE %I LOGIN PASSWORD %L CONNECTION LIMIT %s;', rolname, rolpassword, rolconnlimit)
FROM pg_authid WHERE rolname <> 'postgres' AND rolname NOT LIKE 'pg\\_%' ORDER BY rolname;
";

/// Those of the projects, without what an interrupted copy may have left.
const DATABASES: &str = "SELECT quote_ident(datname), quote_ident(pg_get_userbyid(datdba)) FROM pg_database
WHERE NOT datistemplate AND datname NOT IN ('postgres') AND datname NOT LIKE 'oasys\\_%' ORDER BY datname;
";

/// Lets no project write any more: what is copied next is everything.
fn close() -> String {
    format!(
        "{}SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
WHERE backend_type = 'client backend' AND pid <> pg_backend_pid();
",
        every_role("NOLOGIN")
    )
}

fn reopen() -> String {
    every_role("LOGIN")
}

fn every_role(option: &str) -> String {
    format!(
        "SELECT format('ALTER ROLE %I {option};', rolname) FROM pg_roles
WHERE rolname <> 'postgres' AND rolname NOT LIKE 'pg\\_%' \\gexec
"
    )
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

/// What tells the temporary databases of a database from those of others, always the same for the
/// next command to find them.
fn suffix(database: &str) -> String {
    hex::encode(Sha256::digest(database.as_bytes()))[..12].to_owned()
}

/// Name of a database being filled.
fn restored(suffix: &str) -> String {
    format!("oasys_restore_{suffix}")
}

/// Deletes what a command killed halfway left: databases as large as the real one, which also keep
/// their role from being deleted.
fn discard(suffix: &str) -> String {
    format!(
        "DROP DATABASE IF EXISTS {} WITH (FORCE);\nDROP DATABASE IF EXISTS {} WITH (FORCE);\n",
        restored(suffix),
        replaced(suffix)
    )
}

/// Name a database takes just before it is deleted.
fn replaced(suffix: &str) -> String {
    format!("oasys_replaced_{suffix}")
}

/// Sorts like the dates it stands for. Down to the millisecond: two backups may follow at once.
fn timestamp(at: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}-{:03}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn the_server_keeps_its_secrets_out_of_its_command() {
        let home = tempfile::tempdir().unwrap();
        let layout = Layout::new(&OasysPaths {
            root: home.path().into(),
        });
        let place = Place::new(&layout, Service::Postgres);
        create_dir(&place.run).unwrap();
        create_dir(&place.data).unwrap();
        let spec = server("CERT".into(), "hidden".into(), "hidden".into());
        let launch = prepare(&place, &spec, 5000).unwrap();
        let args = launch.args.join(&OsString::from(" "));
        let args = args.to_str().unwrap();
        assert!(args.contains("port=5000") && !args.contains("hidden"));
        let mode = fs::metadata(place.run.join("server.key")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn only_tls_connections_come_from_outside() {
        let rules = ACCESS.lines().collect::<Vec<_>>();
        assert!(rules.iter().all(|rule| !rule.starts_with("host ")));
        assert_eq!(rules[1], "hostssl all postgres all reject");
        assert!(SETTINGS.contains(&"listen_addresses=127.0.0.1"));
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
    fn an_interrupted_copy_is_found_again() {
        assert_eq!(suffix("db_demo"), suffix("db_demo"));
        assert_ne!(suffix("db_demo"), suffix("db_other"));
        let sql = discard(&suffix("db_demo"));
        assert!(sql.contains(&restored(&suffix("db_demo"))));
        assert!(sql.contains(&replaced(&suffix("db_demo"))));
    }

    #[test]
    fn backups_sort_by_date() {
        let at = |seconds| timestamp(OffsetDateTime::from_unix_timestamp(seconds).unwrap());
        assert_eq!(at(0), "19700101-000000-000");
        assert!(at(1_000_000_000) < at(1_700_000_000));
    }
}
