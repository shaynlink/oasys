//! Provisions a project on the shared backends: PostgreSQL role + database and Valkey ACL user.
//!
//! Platform modules are declared in the CloudNativePG `Cluster` (`managed.roles`) and in the Valkey
//! seed ACL, both owned by `oasys platform install`. `managed.roles` is one atomic list, so a project
//! adding itself there would be dropped by the next platform install, and a `Database` carries neither
//! grants nor default privileges. Projects therefore run their own idempotent scripts inside the
//! backend pod. Scripts and passwords only travel over the exec stdin, never as arguments.

use crate::kube_client::{ExecOutput, ExecTarget, OasysKubeClient};
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{POSTGRES_CLUSTER, VALKEY_ADMIN_USER, VALKEY_PORT};
use crate::services::{
    PostgresBinding, ProjectServiceCredentials, RedisBinding, render_postgres_provisioning_sql,
    render_redis_acl,
};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// A first install may still be pulling the backend image and running `initdb`.
const READY_TIMEOUT: Duration = Duration::from_secs(600);
const READY_POLL: Duration = Duration::from_secs(3);
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);

const CHECK_ROLE: &str = "role:";
const CHECK_EXTENSIONS: &str = "extensions:";

/// How the success of a script is established once the process has exited with status 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verification {
    /// The exit status is enough (`psql` with `ON_ERROR_STOP`).
    ExitStatus,
    /// `valkey-cli` exits 0 even when a command is refused: each command must answer `OK`.
    OkReplies(usize),
}

/// One script to run in the ready pod of a shared backend.
struct ProvisionStep {
    backend: &'static str,
    /// What gets created, without any secret.
    summary: String,
    pod_selector: String,
    container: &'static str,
    command: Vec<String>,
    script: String,
    /// Values masked in every error message (`psql` quotes the failing line).
    secrets: Vec<String>,
    verification: Verification,
    check: Check,
}

/// Read-only script telling whether the step still has something to do.
struct Check {
    script: String,
    /// Expected answers, one per output line.
    expected: Vec<Reply>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reply {
    Exactly(String),
    /// A refusal, whatever its wording.
    Refused,
}

impl Reply {
    fn accepts(&self, line: &str) -> bool {
        match self {
            Reply::Exactly(expected) => line == expected,
            Reply::Refused => line.contains("has no permissions") || line.contains("NOPERM"),
        }
    }
}

/// What a backend currently grants to the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendState {
    /// Account, data and permissions match the manifest.
    Current,
    /// Something is absent or differs: provisioning will fix it.
    Outdated,
    /// No ready pod to ask.
    Unreachable,
}

/// Read-only answer of one backend about the project's access.
#[derive(Debug, Clone)]
pub struct BackendCheck {
    pub backend: &'static str,
    pub summary: String,
    pub state: BackendState,
}

/// Asks every backend the project enables whether its access is up to date, without changing it.
pub fn check_backends(
    client: &OasysKubeClient,
    creds: &ProjectServiceCredentials,
    valkey_admin_password: &str,
) -> Result<Vec<BackendCheck>> {
    provision_steps(creds, valkey_admin_password)
        .into_iter()
        .map(|step| {
            let state = step
                .state(client)
                .with_context(|| format!("Vérification de {} impossible", step.backend))?;
            Ok(BackendCheck {
                backend: step.backend,
                summary: step.summary,
                state,
            })
        })
        .collect()
}

/// Brings the project's access up to date on every shared backend it enables, and returns what
/// had to change.
pub fn provision_backends(
    client: &OasysKubeClient,
    creds: &ProjectServiceCredentials,
    valkey_admin_password: &str,
) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for step in provision_steps(creds, valkey_admin_password) {
        let provision = || -> Result<bool> {
            if step.state(client)? == BackendState::Current {
                return Ok(false);
            }
            step.run(client)?;
            Ok(true)
        };
        if provision().with_context(|| format!("Provisionnement {} impossible", step.backend))? {
            changed.push(format!("{}: {}", step.backend, step.summary));
        }
    }
    Ok(changed)
}

fn provision_steps(
    creds: &ProjectServiceCredentials,
    valkey_admin_password: &str,
) -> Vec<ProvisionStep> {
    let postgres = creds.postgres.as_ref().map(postgres_step);
    let valkey = creds
        .redis
        .as_ref()
        .map(|redis| valkey_step(redis, valkey_admin_password));
    postgres.into_iter().chain(valkey).collect()
}

fn postgres_step(pg: &PostgresBinding) -> ProvisionStep {
    ProvisionStep {
        backend: "postgres",
        summary: format!("rôle {}, base {}", pg.username, pg.database),
        pod_selector: format!("cnpg.io/cluster={POSTGRES_CLUSTER},cnpg.io/instanceRole=primary"),
        container: "postgres",
        command: to_args(&[
            "psql",
            "--no-psqlrc",
            "--quiet",
            "--set=ON_ERROR_STOP=1",
            "--username=postgres",
            "--dbname=postgres",
            "--file=-",
        ]),
        script: format!("{}\n\\q\n", render_postgres_provisioning_sql(pg)),
        secrets: vec![pg.password.clone()],
        verification: Verification::ExitStatus,
        check: postgres_check(pg),
    }
}

/// The role owns its database with the declared limit, its password opens a session there, and
/// the declared extensions are installed.
fn postgres_check(pg: &PostgresBinding) -> Check {
    let extensions = pg
        .extensions
        .iter()
        .map(|name| format!("'{name}'"))
        .chain(["''".to_string()])
        .collect::<Vec<_>>()
        .join(", ");
    let script = [
        "\\pset tuples_only on".to_string(),
        "\\pset format unaligned".to_string(),
        format!(
            "SELECT '{CHECK_ROLE}' || count(*) FROM pg_roles r JOIN pg_database d ON d.datdba = r.oid WHERE r.rolname = '{}' AND r.rolcanlogin AND r.rolconnlimit = {} AND d.datname = '{}';",
            pg.username, pg.connection_limit, pg.database
        ),
        format!(
            "\\connect \"host=127.0.0.1 port={} dbname={} user={} password={}\"",
            pg.port, pg.database, pg.username, pg.password
        ),
        format!(
            "SELECT '{CHECK_EXTENSIONS}' || count(*) FROM pg_extension WHERE extname IN ({extensions});"
        ),
        "\\q".to_string(),
    ];
    let distinct = pg.extensions.iter().collect::<BTreeSet<_>>().len();
    Check {
        script: script.join("\n") + "\n",
        expected: vec![
            Reply::Exactly(format!("{CHECK_ROLE}1")),
            Reply::Exactly(format!("{CHECK_EXTENSIONS}{distinct}")),
        ],
    }
}

fn valkey_step(redis: &RedisBinding, admin_password: &str) -> ProvisionStep {
    let commands = format!(
        "AUTH {VALKEY_ADMIN_USER} {admin_password}\n{}",
        render_redis_acl(redis)
    );
    ProvisionStep {
        backend: "valkey",
        summary: format!("utilisateur {}, clés {}", redis.username, redis.key_prefix),
        pod_selector: "app.kubernetes.io/name=valkey".to_string(),
        container: "valkey",
        command: to_args(&["valkey-cli", "-h", "127.0.0.1", "-p"])
            .into_iter()
            .chain([VALKEY_PORT.to_string()])
            .collect(),
        verification: Verification::OkReplies(commands.lines().count()),
        script: format!("{commands}\nQUIT\n"),
        secrets: vec![admin_password.to_string(), redis.password.clone()],
        check: valkey_check(redis, admin_password),
    }
}

/// `ACL DRYRUN` evaluates a command for a user without running it: the project reaches its own
/// keys, nobody else's, and only the declared commands. Its password is tried last.
fn valkey_check(redis: &RedisBinding, admin_password: &str) -> Check {
    let user = &redis.username;
    let own_key = format!("{}oasys-check", redis.key_prefix.trim_end_matches('*'));
    let allowed_if = |allowed: bool| {
        if allowed {
            Reply::Exactly("OK".into())
        } else {
            Reply::Refused
        }
    };
    let steps = [
        (
            format!("AUTH {VALKEY_ADMIN_USER} {admin_password}"),
            allowed_if(true),
        ),
        (format!("ACL DRYRUN {user} GET {own_key}"), allowed_if(true)),
        (
            format!("ACL DRYRUN {user} SET {own_key} 1"),
            allowed_if(!redis.read_only),
        ),
        (
            format!("ACL DRYRUN {user} GET oasys-check"),
            allowed_if(false),
        ),
        (
            format!("ACL DRYRUN {user} KEYS *"),
            allowed_if(redis.allow_keys_command),
        ),
        (format!("ACL DRYRUN {user} FLUSHALL"), allowed_if(false)),
        (format!("AUTH {user} {}", redis.password), allowed_if(true)),
    ];
    let (commands, expected): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
    Check {
        script: commands.join("\n") + "\nQUIT\n",
        expected,
    }
}

fn to_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

impl ProvisionStep {
    /// Compares the backend with what the step would set up, by reading only.
    fn state(&self, client: &OasysKubeClient) -> Result<BackendState> {
        let Some(pod) = client.ready_pod(PLATFORM_NAMESPACE, &self.pod_selector)? else {
            return Ok(BackendState::Unreachable);
        };
        let output = client.exec_script(
            &self.target(&pod),
            &self.command,
            &self.check.script,
            EXEC_TIMEOUT,
        )?;
        self.interpret(&output)
    }

    /// Without any answer the client itself failed, which says nothing about the project.
    fn interpret(&self, output: &ExecOutput) -> Result<BackendState> {
        let replies = non_empty_lines(&output.stdout);
        if replies.is_empty() {
            bail!(
                "aucune réponse de {} : {}",
                self.command[0],
                self.redact(output.stderr.trim())
            );
        }
        // The server checks the password before the limit: a saturated role is a valid one.
        let answered = if output.stderr.contains("too many connections for role") {
            &self.check.expected[..replies.len().min(self.check.expected.len())]
        } else {
            &self.check.expected[..]
        };
        let current = replies.len() == answered.len()
            && replies
                .iter()
                .zip(answered)
                .all(|(line, expected)| expected.accepts(line));
        Ok(if current {
            BackendState::Current
        } else {
            BackendState::Outdated
        })
    }

    fn target<'a>(&self, pod: &'a str) -> ExecTarget<'a> {
        ExecTarget {
            namespace: PLATFORM_NAMESPACE,
            pod,
            container: self.container,
        }
    }

    fn run(&self, client: &OasysKubeClient) -> Result<()> {
        let pod = self.wait_for_pod(client)?;
        let output = client.exec_script(
            &self.target(&pod),
            &self.command,
            &self.script,
            EXEC_TIMEOUT,
        )?;
        if let Some(failure) = output.failure {
            bail!(
                "{} dans le pod {pod} : {failure}\n{}",
                self.command[0],
                self.redact(output.stderr.trim())
            );
        }
        self.verify(&output.stdout)
    }

    fn wait_for_pod(&self, client: &OasysKubeClient) -> Result<String> {
        let started = Instant::now();
        let mut announced = false;
        loop {
            if let Some(pod) = client.ready_pod(PLATFORM_NAMESPACE, &self.pod_selector)? {
                return Ok(pod);
            }
            if started.elapsed() >= READY_TIMEOUT {
                bail!(
                    "aucun pod prêt après {} s ({}, namespace {PLATFORM_NAMESPACE})",
                    READY_TIMEOUT.as_secs(),
                    self.pod_selector
                );
            }
            if !announced {
                println!("  {} : attente du backend…", self.backend);
                announced = true;
            }
            std::thread::sleep(READY_POLL);
        }
    }

    fn verify(&self, stdout: &str) -> Result<()> {
        let Verification::OkReplies(expected) = self.verification else {
            return Ok(());
        };
        let replies = non_empty_lines(stdout);
        if replies.len() != expected || replies.iter().any(|reply| *reply != "OK") {
            bail!(
                "réponse inattendue ({expected} « OK » attendus) : {}",
                self.redact(&replies.join(" | "))
            );
        }
        Ok(())
    }

    fn redact(&self, text: &str) -> String {
        self.secrets
            .iter()
            .filter(|secret| !secret.is_empty())
            .fold(text.to_string(), |text, secret| {
                text.replace(secret.as_str(), "***")
            })
    }
}

fn non_empty_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: &str = "AdminSecret";

    fn credentials() -> ProjectServiceCredentials {
        ProjectServiceCredentials {
            namespace: "demo-dev".into(),
            platform_postgres_admin_password: "unused".into(),
            postgres: Some(PostgresBinding {
                host: "pg".into(),
                port: 5432,
                database: "db_demo_dev".into(),
                username: "u_demo_dev".into(),
                password: "PgSecret".into(),
                connection_limit: 20,
                extensions: vec!["pgcrypto".into()],
            }),
            redis: Some(RedisBinding {
                host: "valkey".into(),
                port: 6379,
                username: "u_demo_dev".into(),
                password: "ValkeySecret".into(),
                key_prefix: "demo:dev:*".into(),
                read_only: false,
                allow_keys_command: false,
            }),
            nats: None,
            kafka: None,
            dapr: None,
            openfeature: None,
        }
    }

    #[test]
    fn only_enabled_backends_are_provisioned() {
        let backends = |creds: &ProjectServiceCredentials| {
            provision_steps(creds, ADMIN)
                .iter()
                .map(|step| step.backend)
                .collect::<Vec<_>>()
        };
        let mut creds = credentials();
        assert_eq!(backends(&creds), ["postgres", "valkey"]);
        creds.postgres = None;
        assert_eq!(backends(&creds), ["valkey"]);
        creds.redis = None;
        assert!(backends(&creds).is_empty());
    }

    #[test]
    fn secrets_reach_stdin_but_never_arguments_or_messages() {
        for step in provision_steps(&credentials(), ADMIN) {
            assert!(!step.secrets.is_empty());
            for secret in &step.secrets {
                assert!(step.script.contains(secret.as_str()));
                assert!(!step.command.iter().any(|arg| arg.contains(secret.as_str())));
                assert!(!step.summary.contains(secret.as_str()));
                assert!(!step.redact(&step.script).contains(secret.as_str()));
                assert!(!step.redact(&step.check.script).contains(secret.as_str()));
            }
        }
    }

    #[test]
    fn scripts_end_their_client_and_target_the_shared_pods() {
        let steps = provision_steps(&credentials(), ADMIN);
        assert_eq!(
            steps[0].pod_selector,
            "cnpg.io/cluster=oasys-postgres,cnpg.io/instanceRole=primary"
        );
        assert!(steps[0].command.contains(&"--set=ON_ERROR_STOP=1".into()));
        assert!(steps[0].script.ends_with("\n\\q\n"));
        assert_eq!(steps[1].pod_selector, "app.kubernetes.io/name=valkey");
        assert!(
            steps[1]
                .script
                .starts_with("AUTH oasys_admin AdminSecret\n")
        );
        assert!(steps[1].script.ends_with("\nACL SAVE\nQUIT\n"));
    }

    #[test]
    fn every_valkey_command_must_answer_ok() {
        let steps = provision_steps(&credentials(), ADMIN);
        let valkey = &steps[1];
        assert_eq!(valkey.verification, Verification::OkReplies(3));
        valkey.verify("OK\nOK\nOK\n").unwrap();
        for refused in [
            "",
            "OK\nOK\n",
            "OK\nOK\nERR There was an error trying to save the ACLs.\n",
            "WRONGPASS invalid AdminSecret\nNOAUTH\nNOAUTH\n",
        ] {
            let error = valkey.verify(refused).unwrap_err().to_string();
            assert!(!error.contains(ADMIN));
        }
    }

    #[test]
    fn checks_only_read_the_backends() {
        let steps = provision_steps(&credentials(), ADMIN);
        for statement in ["CREATE", "ALTER", "GRANT", "REVOKE", "DROP"] {
            assert!(!steps[0].check.script.contains(statement));
        }
        for command in steps[1].check.script.lines() {
            assert!(
                ["AUTH ", "ACL DRYRUN ", "QUIT"]
                    .iter()
                    .any(|allowed| command.starts_with(allowed)),
                "{command}"
            );
        }
    }

    #[test]
    fn a_backend_is_current_only_when_every_answer_matches() {
        let steps = provision_steps(&credentials(), ADMIN);
        let state = |step: usize, stdout: &str, stderr: &str| {
            steps[step].interpret(&ExecOutput {
                stdout: stdout.into(),
                stderr: stderr.into(),
                failure: None,
            })
        };
        let (postgres, valkey) = (0, 1);
        assert_eq!(
            state(postgres, "role:1\nextensions:1\n", "").unwrap(),
            BackendState::Current
        );
        for (stdout, stderr) in [
            ("role:0\n", "FATAL: password authentication failed"),
            ("role:1\n", "FATAL: password authentication failed"),
            ("role:1\nextensions:0\n", ""),
        ] {
            assert_eq!(
                state(postgres, stdout, stderr).unwrap(),
                BackendState::Outdated
            );
        }
        let busy = "FATAL: too many connections for role \"u_demo_dev\"";
        assert_eq!(
            state(postgres, "role:1\n", busy).unwrap(),
            BackendState::Current
        );
        let error = state(postgres, "", "refused for PgSecret").unwrap_err();
        assert!(!error.to_string().contains("PgSecret"));

        let denied = "User u_demo_dev has no permissions to run the 'x' command";
        let answers = |keys: &str| format!("OK\nOK\nOK\n{denied}\n{keys}\n{denied}\nOK\n");
        assert_eq!(
            state(valkey, &answers(denied), "").unwrap(),
            BackendState::Current
        );
        assert_eq!(
            state(valkey, &answers("OK"), "").unwrap(),
            BackendState::Outdated
        );
        assert_eq!(
            state(valkey, "OK\nERR User 'u_demo_dev' not found\n", "").unwrap(),
            BackendState::Outdated
        );
    }
}
