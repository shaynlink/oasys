//! Provisions a project on the shared backends: PostgreSQL role + database and Valkey ACL user.
//!
//! Platform modules are declared in the CloudNativePG `Cluster` (`managed.roles`) and in the Valkey
//! seed ACL, both owned by `oasys platform install`. `managed.roles` is one atomic list, so a project
//! adding itself there would be dropped by the next platform install, and a `Database` carries neither
//! grants nor default privileges. Projects therefore run their own idempotent scripts inside the
//! backend pod. Scripts and passwords only travel over the exec stdin, never as arguments.

use crate::kube_client::{ExecTarget, OasysKubeClient};
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{POSTGRES_CLUSTER, VALKEY_ADMIN_USER, VALKEY_PORT};
use crate::services::{
    PostgresBinding, ProjectServiceCredentials, RedisBinding, render_postgres_provisioning_sql,
    render_redis_acl,
};
use anyhow::{Context, Result, bail};
use std::time::{Duration, Instant};

/// A first install may still be pulling the backend image and running `initdb`.
const READY_TIMEOUT: Duration = Duration::from_secs(600);
const READY_POLL: Duration = Duration::from_secs(3);
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);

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
}

/// Creates or updates the project's access to every shared backend it enables. Idempotent.
pub fn provision_backends(
    client: &OasysKubeClient,
    creds: &ProjectServiceCredentials,
    valkey_admin_password: &str,
) -> Result<()> {
    for step in provision_steps(creds, valkey_admin_password) {
        step.run(client)
            .with_context(|| format!("Provisionnement {} impossible", step.backend))?;
        println!("  provisioned {}: {}", step.backend, step.summary);
    }
    Ok(())
}

/// Announces the provisioning steps (`env apply --dry-run`) without contacting the cluster.
pub fn print_provision_plan(creds: &ProjectServiceCredentials, valkey_admin_password: &str) {
    for step in provision_steps(creds, valkey_admin_password) {
        println!("  {}", step.describe());
    }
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
    }
}

fn to_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

impl ProvisionStep {
    fn describe(&self) -> String {
        format!(
            "provision {}: {} (kubectl exec -i -n {PLATFORM_NAMESPACE} <pod {}> -c {} -- {}, script sur stdin)",
            self.backend,
            self.summary,
            self.pod_selector,
            self.container,
            self.command.join(" ")
        )
    }

    fn run(&self, client: &OasysKubeClient) -> Result<()> {
        let pod = self.wait_for_pod(client)?;
        let output = client.exec_script(
            &ExecTarget {
                namespace: PLATFORM_NAMESPACE,
                pod: &pod,
                container: self.container,
            },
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
        let replies: Vec<&str> = stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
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
    fn secrets_reach_stdin_but_never_arguments_or_the_dry_run() {
        for step in provision_steps(&credentials(), ADMIN) {
            assert!(!step.secrets.is_empty());
            for secret in &step.secrets {
                assert!(step.script.contains(secret.as_str()));
                assert!(!step.command.iter().any(|arg| arg.contains(secret.as_str())));
                assert!(!step.describe().contains(secret.as_str()));
                assert!(!step.redact(&step.script).contains(secret.as_str()));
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
}
