//! Development environments isolated per Git worktree.
//!
//! A branch split derives a second environment from the project manifest. Everything the platform
//! keys on the environment follows from its unique name: namespace, PostgreSQL role and database
//! (created empty), Valkey user and key prefix, generated secrets, synced sources. What a manifest
//! can still point at another environment is moved under the branch's own domain or removed, so a
//! branch reaches neither the outside world nor existing data unless its developer opts in. Even
//! then it works on a copy of the data.

use crate::config::{ExposedPort, Manifest, SecretConfig};
use crate::render::read_env_file;
use crate::state::write_secret_file;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Longest readable part of a branch in its domain label.
const DOMAIN_LABEL_LEN: usize = 40;

/// Shared services every project may reach; any other namespace belongs to someone's environment.
const PLATFORM_NAMESPACE_PREFIX: &str = "oasys-";

/// Variables locating a data store. Oasys injects the branch's own ones, and an explicit value
/// would take precedence over them.
const DATA_VARIABLES: &[&str] = &[
    "DATABASE_URL",
    "POSTGRES_URL",
    "POSTGRES_HOST",
    "PGHOST",
    "PGSERVICE",
    "MYSQL_URL",
    "MONGO_URL",
    "MONGODB_URI",
    "REDIS_URL",
    "REDIS_HOST",
    "REDIS_KEY_PREFIX",
    "VALKEY_URL",
    "NATS_URL",
    "NATS_SUBJECT_PREFIX",
    "KAFKA_BOOTSTRAP_SERVERS",
    "KAFKA_TOPIC_PREFIX",
];

const DATA_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "valkey://",
    "nats://",
    "amqp://",
    "amqps://",
];

#[derive(Debug, Clone)]
pub struct BranchSplitPlan {
    pub manifest: Manifest,
    pub ports: Vec<ExposedPort>,
    /// What the source declares and the branch deliberately does not get.
    pub removed: Vec<String>,
    pub secrets: Vec<BranchSecret>,
}

/// Values a branch needs from its developer, kept outside the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchSecret {
    pub name: String,
    pub keys: Vec<String>,
    /// File the branch reads (`~/.oasys/secrets/<namespace>/<name>.env`).
    pub file: PathBuf,
    /// File the source environment reads, only opened on an explicit import.
    pub source: PathBuf,
}

/// Finds the Git branch for a project worktree unless the caller supplied one.
pub fn git_branch(project_dir: &Path, explicit: Option<&str>) -> Result<String> {
    if let Some(name) = explicit {
        if name.trim().is_empty() {
            bail!("--name ne peut pas être vide");
        }
        return Ok(name.trim().to_owned());
    }
    let branch = git(project_dir, &["branch", "--show-current"]).with_context(|| {
        format!(
            "impossible de lire la branche Git du worktree {} (utilise --name hors Git)",
            project_dir.display()
        )
    })?;
    if branch.is_empty() {
        bail!("HEAD détachée: indique un nom stable avec --name");
    }
    Ok(branch)
}

/// Local branches of the repository, empty outside Git (a `--name` was given then).
pub fn local_branches(project_dir: &Path) -> Vec<String> {
    git(
        project_dir,
        &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
    )
    .map(|names| names.lines().map(str::to_owned).collect())
    .unwrap_or_default()
}

/// Whether Git would leave this generated file out of a commit (also true outside Git).
pub fn ignored_by_git(project_dir: &Path, file: &Path) -> bool {
    let Ok(file) = std::path::absolute(file) else {
        return true;
    };
    Command::new("git")
        .arg("-C")
        .arg(directory(project_dir))
        .args(["check-ignore", "--quiet"])
        .arg(file)
        .status()
        .map_or(true, |status| status.code() != Some(1))
}

/// Same file in the repository's main checkout: a new worktree has no `.env` of its own.
pub fn main_checkout_file(project_dir: &Path, file: &Path) -> Option<PathBuf> {
    let root = PathBuf::from(git(project_dir, &["rev-parse", "--show-toplevel"]).ok()?);
    let file = std::path::absolute(file).ok()?;
    let relative = file
        .parent()?
        .canonicalize()
        .ok()?
        .strip_prefix(root.canonicalize().ok()?)
        .ok()?
        .join(file.file_name()?);
    let worktrees = git(project_dir, &["worktree", "list", "--porcelain"]).ok()?;
    let main = worktrees.lines().next()?.strip_prefix("worktree ")?;
    Some(Path::new(main).join(relative))
}

fn git(project_dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(directory(project_dir))
        .args(args)
        .output()
        .context("exécution de git impossible")?;
    if !output.status.success() {
        bail!(
            "git {} a échoué: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The parent of a bare file name is an empty path, which means the current directory.
fn directory(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// Produces the manifest which may safely run beside the source branch. `siblings` are the
/// repository's other branches: two of them never share a domain. `secrets_dir` is where Oasys
/// keeps secrets.
pub fn split(
    source: &Manifest,
    branch: &str,
    siblings: &[String],
    secrets_dir: &Path,
) -> Result<BranchSplitPlan> {
    let mut manifest = source.clone();
    let mut removed = Vec::new();
    manifest.environment = branch_environment(&source.environment, branch);

    let label = domain_label(source, branch, siblings);
    manifest.domain.host = format!("{label}.{}", source.domain.host.trim_end_matches('.'));
    let (from, to) = (source.fqdn(), manifest.fqdn());

    for workload in &mut manifest.workloads {
        workload.routes.retain_mut(|route| {
            relocate_host(route, &from, &to)
                || dropped(&mut removed, format!("route {route} (hors de {from})"))
        });
    }
    manifest.routers.retain_mut(|router| {
        relocate_host(&mut router.host, &from, &to)
            || dropped(
                &mut removed,
                format!("router {} ({} hors de {from})", router.name, router.host),
            )
    });
    removed.extend(
        std::mem::take(&mut manifest.tunnels)
            .iter()
            .map(|tunnel| format!("tunnel {}", tunnel.name)),
    );
    removed.extend(
        std::mem::take(&mut manifest.ci.runners)
            .iter()
            .map(|runner| format!("runner CI {}", runner.name)),
    );
    manifest.network.inter_namespaces.retain(|rule| {
        rule.namespace.starts_with(PLATFORM_NAMESPACE_PREFIX)
            || dropped(
                &mut removed,
                format!("accès réseau au namespace {}", rule.namespace),
            )
    });

    if let Some(postgres) = &mut manifest.services.postgres {
        postgres.clone_from = None;
    }
    // Without an explicit prefix, streams and topics are named after the environment.
    if let Some(nats) = &mut manifest.services.nats {
        nats.subject_prefix = None;
    }
    if let Some(kafka) = &mut manifest.services.kafka {
        kafka.topic_prefix = None;
    }

    let names = source
        .workloads
        .iter()
        .map(|workload| workload.name.clone())
        .collect::<Vec<_>>();
    for workload in &mut manifest.workloads {
        workload.env.retain(|key, value| {
            if reaches_foreign_data(key, value, &names) {
                return dropped(&mut removed, format!("variable {key} de {}", workload.name));
            }
            *value = relocate_text(value, &from, &to);
            true
        });
    }

    let secrets = isolate_secrets(&mut manifest, secrets_dir, &mut removed);

    let mut ports = Vec::new();
    if let Some(local) = &mut manifest.network.local {
        let free = available_loopback_ports(local.expose_ports.len())?;
        for (port, host_port) in local.expose_ports.iter_mut().zip(free) {
            port.host_port = host_port;
            ports.push(port.clone());
        }
    }

    manifest.validate()?;
    Ok(BranchSplitPlan {
        manifest,
        ports,
        removed,
        secrets,
    })
}

impl BranchSplitPlan {
    /// Makes the branch start from a copy of the source environment's database.
    pub fn clone_data(&mut self, source: &Manifest) -> Result<()> {
        let postgres = self.manifest.services.postgres.as_mut();
        let Some(postgres) = postgres.filter(|postgres| postgres.enabled) else {
            bail!("--clone-data : le projet n'active pas postgres");
        };
        postgres.clone_from = Some(source.environment.clone());
        self.manifest.validate()?;
        Ok(())
    }
}

/// Records what is dropped; always false, to end a `retain` predicate.
fn dropped(removed: &mut Vec<String>, what: String) -> bool {
    removed.push(what);
    false
}

/// Points every imported secret at a file owned by the branch. Data store locations are not
/// importable: Oasys provides the branch's own.
fn isolate_secrets(
    manifest: &mut Manifest,
    secrets_dir: &Path,
    removed: &mut Vec<String>,
) -> Vec<BranchSecret> {
    let directory = secrets_dir.join(manifest.namespace());
    let mut imports = Vec::new();
    manifest.secrets.retain_mut(|secret| {
        secret.keys.retain(|key| {
            !is_data_variable(key)
                || dropped(removed, format!("clé {key} du secret {}", secret.name))
        });
        if secret.keys.is_empty() {
            secret.from_env_file = None;
        } else if let Some(source) = secret.env_file_path() {
            let file = directory.join(format!("{}.env", secret.name));
            secret.from_env_file = Some(file.display().to_string());
            imports.push(BranchSecret {
                name: secret.name.clone(),
                keys: secret.keys.clone(),
                file,
                source,
            });
        }
        !secret.keys.is_empty() || !secret.generate.is_empty()
    });
    let declared = |reference: &String, secrets: &[SecretConfig]| {
        let name = reference.strip_prefix("secret.").unwrap_or(reference);
        secrets.iter().any(|secret| secret.name == name)
    };
    for workload in &mut manifest.workloads {
        workload
            .env_from
            .retain(|reference| declared(reference, &manifest.secrets));
    }
    imports
}

impl BranchSecret {
    /// Keys the branch still has no value for.
    pub fn missing(&self) -> Result<Vec<String>> {
        let known = self.values()?;
        Ok(self
            .keys
            .iter()
            .filter(|key| !known.contains_key(*key))
            .cloned()
            .collect())
    }

    /// Creates the branch's file, listing the expected keys without any value.
    pub fn prepare(&self) -> Result<()> {
        if self.file.exists() {
            return Ok(());
        }
        self.write(&BTreeMap::new())
    }

    /// Copies the declared keys the branch lacks from `source`. Values already set for the branch
    /// win, and a value locating a data store is refused. Returns the refused keys.
    pub fn import(&self, source: &Path, workloads: &[String]) -> Result<Vec<String>> {
        let available = read_env_file(source)?;
        let mut values = self.values()?;
        let mut refused = Vec::new();
        for key in &self.keys {
            let Some(value) = available.get(key) else {
                continue;
            };
            if values.contains_key(key) {
                continue;
            }
            if reaches_foreign_data(key, value, workloads) {
                refused.push(key.clone());
            } else {
                values.insert(key.clone(), value.clone());
            }
        }
        self.write(&values)?;
        Ok(refused)
    }

    fn values(&self) -> Result<BTreeMap<String, String>> {
        if self.file.exists() {
            read_env_file(&self.file)
        } else {
            Ok(BTreeMap::new())
        }
    }

    fn write(&self, values: &BTreeMap<String, String>) -> Result<()> {
        let mut lines = vec![format!(
            "# Secret {} de cet environnement de branche, lu par Oasys. Clés attendues: {}",
            self.name,
            self.keys.join(", ")
        )];
        // The reader strips one level of quotes, which keeps outer spaces and quotes intact.
        lines.extend(
            values
                .iter()
                .map(|(key, value)| format!("{key}=\"{value}\"")),
        );
        write_secret_file(&self.file, &(lines.join("\n") + "\n"))
    }
}

/// Renders an intentionally YAML-only generated file. The conventional
/// `oasys.yaml` is never created, so an HCL source manifest remains the only
/// canonical project configuration.
pub fn render(plan: &BranchSplitPlan, source_file: &Path, branch: &str) -> Result<String> {
    let yaml = serde_yaml_ng::to_string(&plan.manifest)
        .context("sérialisation du manifeste isolé impossible")?;
    Ok(format!(
        "# Generated by `oasys branch split` from {} for Git branch {:?}.\n# Local-only: do not commit it. Tunnels, CI runners and external data stores are intentionally absent.\n{}",
        source_file.display(),
        branch,
        yaml
    ))
}

/// Moves a project host under the branch's domain. False when it lies outside the project's domain.
fn relocate_host(host: &mut String, from: &str, to: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(prefix) = normalized.strip_suffix(from) else {
        return false;
    };
    if !prefix.is_empty() && !prefix.ends_with('.') {
        return false;
    }
    *host = format!("{prefix}{to}");
    true
}

/// Rewrites the project's domain inside a free-form value (URL, host list), subdomains included.
fn relocate_text(text: &str, from: &str, to: &str) -> String {
    let part_of_name =
        |character: char| character.is_ascii_alphanumeric() || matches!(character, '-' | '_');
    let mut output = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(from) {
        let (before, after) = (&rest[..start], &rest[start + from.len()..]);
        let mut following = after.chars();
        let continues = match following.next() {
            Some('.') => following.next().is_some_and(part_of_name),
            Some(character) => part_of_name(character),
            None => false,
        };
        output.push_str(before);
        let whole = !output.chars().next_back().is_some_and(part_of_name) && !continues;
        output.push_str(if whole { to } else { from });
        rest = after;
    }
    output.push_str(rest);
    output
}

fn is_data_variable(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    DATA_VARIABLES.iter().any(|name| {
        key.strip_suffix(name)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('_'))
    })
}

/// Whether a variable designates a data store the branch does not own. A store run by one of the
/// project's workloads lives in the branch's namespace and is therefore its own.
fn reaches_foreign_data(key: &str, value: &str, workloads: &[String]) -> bool {
    let mut urls = DATA_SCHEMES
        .iter()
        .flat_map(|scheme| {
            value
                .match_indices(scheme)
                .map(move |(start, _)| &value[start + scheme.len()..])
        })
        .peekable();
    if urls.peek().is_none() {
        return is_data_variable(key);
    }
    urls.any(|url| {
        let authority = url.split(['/', '?', '#']).next().unwrap_or(url);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        let host = host.split(':').next().unwrap_or(host);
        !workloads.iter().any(|name| name == host)
    })
}

fn branch_environment(base: &str, branch: &str) -> String {
    // Kubernetes environments are capped at 20 characters by Manifest::validate.
    // Keeping a readable base and a hash avoids collisions after branch-name truncation.
    let base = truncate_slug(&slug(base), 10);
    format!("{base}-{}", digest(branch, 8))
}

/// Readable domain label of a branch, completed by a hash as soon as it would be ambiguous:
/// truncated, already a host of the project, or shared with another branch.
fn domain_label(source: &Manifest, branch: &str, siblings: &[String]) -> String {
    let full = slug(branch);
    let label = truncate_slug(&full, DOMAIN_LABEL_LEN);
    let suffix = format!(".{}", source.fqdn());
    let used_by_project = source.all_routes().iter().any(|host| {
        host.strip_suffix(&suffix)
            .and_then(|prefix| prefix.rsplit('.').next())
            == Some(label.as_str())
    });
    let shared = siblings
        .iter()
        .any(|other| other != branch && truncate_slug(&slug(other), DOMAIN_LABEL_LEN) == label);
    if label != full || used_by_project || shared {
        format!("{label}-{}", digest(branch, 8))
    } else {
        label
    }
}

fn digest(branch: &str, length: usize) -> String {
    hex::encode(Sha256::digest(branch.as_bytes()))[..length].to_owned()
}

fn slug(value: &str) -> String {
    let mut result = String::new();
    let mut previous_dash = false;
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            result.push(character.to_ascii_lowercase());
            previous_dash = false;
        } else if !previous_dash && !result.is_empty() {
            result.push('-');
            previous_dash = true;
        }
    }
    let trimmed = result.trim_matches('-');
    if trimmed.is_empty() {
        "branch".into()
    } else {
        trimmed.into()
    }
}

fn truncate_slug(value: &str, limit: usize) -> String {
    let shortened = value.chars().take(limit).collect::<String>();
    shortened.trim_end_matches('-').to_owned()
}

/// Distinct free ports: every listener stays open until the last one is allocated.
fn available_loopback_ports(count: usize) -> Result<Vec<u16>> {
    let listeners = (0..count)
        .map(|_| {
            TcpListener::bind(("127.0.0.1", 0))
                .context("impossible d'allouer un port loopback libre pour le worktree")
        })
        .collect::<Result<Vec<_>>>()?;
    listeners
        .iter()
        .map(|listener| {
            listener
                .local_addr()
                .map(|address| address.port())
                .context("impossible de lire le port loopback alloué")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn source_manifest() -> Manifest {
        serde_yaml_ng::from_str(
            r#"
version: v1
project: demo
environment: dev
domain: { host: demo, tld: test }
network:
  mode: local
  inter_namespaces:
    - { namespace: oasys-platform, ports: [5432] }
    - { namespace: demo-production, ports: [5432] }
  local:
    enabled: true
    expose_ports:
      - { service: api, host_port: 18080, target_port: 8080 }
      - { service: api, host_port: 18081, target_port: 8081 }
services:
  postgres: { enabled: true }
  redis: { enabled: true }
  nats: { enabled: true, subject_prefix: demo.shared }
  kafka: { enabled: true, topic_prefix: demo.shared }
secrets:
  - { name: app, from_env_file: .env, keys: [CLIENT_ID, DATABASE_URL], generate: [ENCRYPTION_KEY] }
  - { name: warehouse, from_env_file: .env, keys: [WAREHOUSE_DATABASE_URL] }
workloads:
  - name: api
    image: example/api
    port: 8080
    ports: [8081]
    routes: [demo.test, api.demo.test, www.example.com]
    env_from: [secret.app, secret.warehouse]
    env:
      PUBLIC_URL: https://demo.test
      ALLOWED: "https://api.demo.test,https://notdemo.test,https://demo.test.example"
      ANALYTICS: postgres://reader:pw@db.example.com/prod
      SESSIONS: redis://sessions:6379/0
      REDIS_URL: redis://cache.example.com
  - { name: sessions, image: valkey, port: 6379 }
routers:
  - { name: hook, kind: webhook, host: hooks.demo.test, service: api, path: / }
tunnels:
  - { name: hook, provider: cloudflare, routers: [hook] }
ci:
  runners:
    - { name: demo-linux, github_url: "https://github.com/acme/demo", secret: github-app, mode: linux-dind }
"#,
        )
        .unwrap()
    }

    fn split_demo(branch: &str) -> BranchSplitPlan {
        split(&source_manifest(), branch, &[], Path::new("/oasys/secrets")).unwrap()
    }

    #[test]
    fn a_branch_gets_its_own_namespace_ports_and_domain() {
        let plan = split_demo("feature/admin-ui");
        let manifest = &plan.manifest;
        assert_ne!(manifest.namespace(), source_manifest().namespace());
        assert!(manifest.namespace().starts_with("demo-dev-"));
        assert_eq!(manifest.fqdn(), "feature-admin-ui.demo.test");
        assert_eq!(
            manifest.workloads[0].routes,
            [
                "feature-admin-ui.demo.test",
                "api.feature-admin-ui.demo.test"
            ]
        );
        assert_eq!(manifest.routers[0].host, "hooks.feature-admin-ui.demo.test");
        let env = &manifest.workloads[0].env;
        assert_eq!(env["PUBLIC_URL"], "https://feature-admin-ui.demo.test");
        assert_eq!(
            env["ALLOWED"],
            "https://api.feature-admin-ui.demo.test,https://notdemo.test,https://demo.test.example"
        );
        assert_eq!(plan.ports.len(), 2);
        assert_ne!(plan.ports[0].host_port, plan.ports[1].host_port);
        assert!(plan.ports.iter().all(|port| port.host_port >= 1024));
    }

    #[test]
    fn a_branch_reaches_neither_the_outside_nor_existing_data() {
        let plan = split_demo("feature/admin-ui");
        let manifest = &plan.manifest;
        assert!(manifest.tunnels.is_empty());
        assert!(manifest.ci.runners.is_empty());
        let namespaces = &manifest.network.inter_namespaces;
        assert_eq!(namespaces.len(), 1);
        assert_eq!(namespaces[0].namespace, "oasys-platform");
        let services = &manifest.services;
        assert_eq!(services.nats.as_ref().unwrap().subject_prefix, None);
        assert_eq!(services.kafka.as_ref().unwrap().topic_prefix, None);
        let env = &manifest.workloads[0].env;
        assert!(!env.contains_key("ANALYTICS"));
        assert!(!env.contains_key("REDIS_URL"));
        assert_eq!(
            env["SESSIONS"], "redis://sessions:6379/0",
            "un service du projet vit dans le namespace de la branche"
        );
        assert_eq!(
            plan.removed,
            [
                "route www.example.com (hors de demo.test)",
                "tunnel hook",
                "runner CI demo-linux",
                "accès réseau au namespace demo-production",
                "variable ANALYTICS de api",
                "variable REDIS_URL de api",
                "clé DATABASE_URL du secret app",
                "clé WAREHOUSE_DATABASE_URL du secret warehouse",
            ]
        );
    }

    #[test]
    fn a_branch_copies_the_data_of_its_source_only_when_asked() {
        let mut source = source_manifest();
        let mut plan = split(&source, "feat/x", &[], Path::new("/oasys/secrets")).unwrap();
        assert_eq!(plan.manifest.cloned_namespace(), None);
        plan.clone_data(&source).unwrap();
        assert_eq!(
            plan.manifest.cloned_namespace().as_deref(),
            Some("demo-dev")
        );
        let body = render(&plan, Path::new("oasys.hcl"), "feat/x").unwrap();
        let read: Manifest = serde_yaml_ng::from_str(&body).unwrap();
        assert_eq!(read.cloned_namespace().as_deref(), Some("demo-dev"));

        // A branch of a branch does not inherit the choice.
        let next = split(&read, "feat/y", &[], Path::new("/oasys/secrets")).unwrap();
        assert_eq!(next.manifest.cloned_namespace(), None);

        source.services.postgres = None;
        let mut plan = split(&source, "feat/x", &[], Path::new("/oasys/secrets")).unwrap();
        assert!(plan.clone_data(&source).is_err());
    }

    #[test]
    fn imported_secrets_move_to_a_file_owned_by_the_branch() {
        let plan = split_demo("feature/admin-ui");
        let manifest = &plan.manifest;
        assert_eq!(manifest.secrets.len(), 1, "un secret vidé disparaît");
        assert_eq!(manifest.workloads[0].env_from, ["secret.app"]);
        assert_eq!(plan.secrets.len(), 1);
        let secret = &plan.secrets[0];
        assert_eq!(secret.keys, ["CLIENT_ID"]);
        assert_eq!(secret.source, Path::new(".env"));
        assert_eq!(
            manifest.secrets[0].env_file_path().as_deref(),
            Some(secret.file.as_path())
        );
        assert_eq!(
            secret.file,
            Path::new("/oasys/secrets")
                .join(manifest.namespace())
                .join("app.env")
        );
    }

    #[test]
    fn importing_is_explicit_and_refuses_data_store_locations() {
        let dir = tempfile::tempdir().unwrap();
        let secret = BranchSecret {
            name: "app".into(),
            keys: vec!["CLIENT_ID".into(), "QUOTED".into(), "STORE".into()],
            file: dir.path().join("branch/app.env"),
            source: dir.path().join(".env"),
        };
        fs::write(
            &secret.source,
            "CLIENT_ID=source\nQUOTED='\"kept\"'\nSTORE=postgres://u:p@prod.example.com/db\nOTHER=unlisted\n",
        )
        .unwrap();

        secret.prepare().unwrap();
        assert_eq!(secret.missing().unwrap(), secret.keys);

        let refused = secret.import(&secret.source, &[]).unwrap();
        assert_eq!(refused, ["STORE"]);
        assert_eq!(secret.missing().unwrap(), ["STORE"]);
        let values = read_env_file(&secret.file).unwrap();
        assert_eq!(values["CLIENT_ID"], "source");
        assert_eq!(values["QUOTED"], "\"kept\"");
        assert!(!values.contains_key("OTHER"));

        fs::write(&secret.file, "CLIENT_ID=branch\n").unwrap();
        secret.import(&secret.source, &[]).unwrap();
        assert_eq!(read_env_file(&secret.file).unwrap()["CLIENT_ID"], "branch");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&secret.file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn branch_names_are_stable_and_collision_resistant() {
        let environment = |branch| branch_environment("development", branch);
        assert_eq!(environment("feature/long"), environment("feature/long"));
        assert_ne!(environment("feature/a"), environment("feature/b"));
        assert_ne!(environment("feat/x"), environment("feat-x"));
        assert!(environment("feature/a").len() <= 20);

        let source = source_manifest();
        let label = |branch: &str, siblings: &[&str]| {
            let siblings = siblings.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            domain_label(&source, branch, &siblings)
        };
        assert_eq!(label("feat/x", &["feat/x", "main"]), "feat-x");
        assert_ne!(
            label("feat/x", &["feat/x", "feat-x"]),
            label("feat-x", &["feat/x", "feat-x"])
        );
        assert_ne!(label("hooks", &[]), "hooks", "hôte déjà pris par le projet");
        assert!(label(&"long-".repeat(30), &[]).len() <= 63);
    }

    #[test]
    fn rendered_manifest_remains_loadable_and_local() {
        let plan = split_demo("fix/router");
        let body = render(&plan, Path::new("oasys.hcl"), "fix/router").unwrap();
        let manifest: Manifest = serde_yaml_ng::from_str(&body).unwrap();
        manifest.validate().unwrap();
        assert!(
            manifest
                .all_routes()
                .iter()
                .all(|host| host.ends_with("fix-router.demo.test"))
        );
    }
}
