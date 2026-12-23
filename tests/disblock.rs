//! Runs the `oasys` binary on Disblock's own manifest against an in-memory cluster: a plan changes
//! nothing, an apply is idempotent, and two worktrees share neither names, data nor secrets.

mod support;

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;
use support::FakeCluster;

const MANIFEST: &str = include_str!("fixtures/disblock/oasys.hcl");
const DEV: &str = "disblock-dev";
const CLIENT_SECRET: &str = "discord-client-secret-value";

struct Project {
    cluster: FakeCluster,
    dir: tempfile::TempDir,
}

impl Project {
    /// A project whose current context leads to the cluster of `oasys cri`.
    fn new() -> Self {
        let project = Self::on_unknown_cluster();
        fs::create_dir_all(project.home().join("cri")).expect("home");
        project
            .cluster
            .write_kubeconfig(&project.home().join("cri/kubeconfig"));
        project
    }

    fn on_unknown_cluster() -> Self {
        let cluster = FakeCluster::start();
        let dir = tempfile::tempdir().expect("tempdir");
        cluster.write_kubeconfig(&dir.path().join("kubeconfig"));
        fs::create_dir(dir.path().join("main")).expect("projet");
        let project = Self { cluster, dir };
        project.write("oasys.hcl", MANIFEST);
        project.write(".env", &env_file(CLIENT_SECRET));
        project
    }

    fn main(&self) -> PathBuf {
        self.dir.path().join("main")
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn write(&self, name: &str, contents: &str) {
        fs::write(self.main().join(name), contents).expect("écriture");
    }

    fn run(&self, directory: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_oasys"))
            .current_dir(directory)
            .env("OASYS_HOME", self.home())
            .env("KUBECONFIG", self.dir.path().join("kubeconfig"))
            .env("OASYS_OTLP_HTTP_ADDR", "off")
            .args(args)
            .output()
            .expect("oasys")
    }

    fn ok(&self, directory: &Path, args: &[&str]) -> String {
        let output = self.run(directory, args);
        assert!(output.status.success(), "{args:?}: {}", text(&output));
        text(&output)
    }

    fn git(&self, args: &[&str]) {
        let output = Command::new("git")
            .current_dir(self.main())
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .expect("git");
        assert!(output.status.success(), "git {args:?}: {}", text(&output));
    }

    /// Path, size and date of every file under the Oasys home, except the database's shared memory
    /// index, which SQLite rebuilds at will.
    fn home_files(&self) -> BTreeMap<PathBuf, (u64, SystemTime)> {
        let mut files = BTreeMap::new();
        let mut directories = vec![self.home()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(directory).expect("dossier") {
                let entry = entry.expect("entrée");
                let metadata = entry.metadata().expect("métadonnées");
                if metadata.is_dir() {
                    directories.push(entry.path());
                } else if !entry.path().to_string_lossy().ends_with("-shm") {
                    let modified = metadata.modified().expect("date");
                    files.insert(entry.path(), (metadata.len(), modified));
                }
            }
        }
        files
    }

    fn secret_value(&self, namespace: &str, name: &str, key: &str) -> String {
        self.cluster
            .object(namespace, "secrets", name)
            .unwrap_or_else(|| panic!("{namespace}/{name}"))["data"][key]
            .as_str()
            .unwrap_or_else(|| panic!("{namespace}/{name}/{key}"))
            .to_string()
    }
}

fn env_file(client_secret: &str) -> String {
    format!("DISCORD_CLIENT_ID=client-id\nDISCORD_CLIENT_SECRET={client_secret}\n")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_plan_changes_neither_the_cluster_nor_the_local_state() {
    let project = Project::new();
    let before = project.home_files();
    let output = project.run(&project.main(), &["plan", "--check"]);
    let shown = text(&output);
    assert_eq!(output.status.code(), Some(2), "{shown}");
    for line in [
        "+ namespace/disblock-dev",
        "+ deployment/api",
        "+ secret/oasys-app-app",
        "+ dns/disblock.oasys",
        "~ postgres/disblock-dev",
    ] {
        assert!(shown.contains(line), "{line} absent de:\n{shown}");
    }
    assert!(!shown.contains(CLIENT_SECRET));
    assert!(project.cluster.take_writes().is_empty());
    assert_eq!(project.home_files(), before, "plan a créé un état local");

    project.ok(&project.main(), &["apply"]);
    project.cluster.take_writes();
    // A new host calls for another certificate, which only `apply` may issue.
    let renamed = MANIFEST.replace("interactions.disblock.oasys", "events.disblock.oasys");
    project.write("oasys.hcl", &renamed);
    project.write(".env", &env_file("rotated"));
    let before = project.home_files();
    let shown = project.ok(&project.main(), &["plan"]);
    assert!(shown.contains("~ secret/oasys-tls"), "{shown}");
    project.ok(&project.main(), &["env", "apply", "--dry-run"]);
    assert_eq!(project.home_files(), before);
    assert!(project.cluster.take_writes().is_empty());
}

#[test]
fn a_cluster_foreign_to_oasys_is_refused_until_trusted() {
    let project = Project::on_unknown_cluster();
    for args in [&["plan"][..], &["apply"], &["env", "apply"]] {
        let refused = project.run(&project.main(), args);
        assert!(!refused.status.success(), "{args:?}");
        let shown = text(&refused);
        assert!(shown.contains("oasys cluster trust fake"), "{shown}");
    }
    assert!(!project.home().exists(), "un refus a créé un état local");
    assert!(project.cluster.take_writes().is_empty());
    assert!(
        project
            .cluster
            .state()
            .objects
            .keys()
            .all(|path| !path.contains(DEV))
    );

    let unknown = project.run(&project.main(), &["cluster", "trust", "absent"]);
    assert!(!unknown.status.success());
    project.ok(&project.main(), &["cluster", "trust", "fake"]);
    project.ok(&project.main(), &["apply"]);
    project.ok(&project.main(), &["plan", "--check"]);
}

#[test]
fn applying_twice_changes_nothing() {
    let project = Project::new();
    let first = project.ok(&project.main(), &["apply"]);
    assert!(first.contains("+ deployment/api"), "{first}");
    assert!(!first.contains(CLIENT_SECRET));
    assert_eq!(project.cluster.take_writes()[0], "EXEC psql");
    assert!(
        project
            .cluster
            .state()
            .databases
            .contains("db_disblock_dev")
    );

    let plan = project.ok(&project.main(), &["plan", "--check"]);
    assert!(plan.contains("rien à changer"), "{plan}");
    let before = project.home_files();
    let second = project.ok(&project.main(), &["apply"]);
    assert!(second.contains("rien à changer"), "{second}");
    assert!(project.cluster.take_writes().is_empty());

    // Rendered files may be rewritten; generated secrets and certificates are not.
    let generated = |files: BTreeMap<PathBuf, (u64, SystemTime)>| {
        let durable = ["pki", "secrets"].map(|name| project.home().join(name));
        files
            .into_iter()
            .filter(|(path, _)| durable.iter().any(|root| path.starts_with(root)))
            .collect::<BTreeMap<_, _>>()
    };
    let before = generated(before);
    assert!(!before.is_empty());
    assert_eq!(generated(project.home_files()), before);
}

#[test]
fn drift_is_shown_without_secret_values_then_repaired() {
    let project = Project::new();
    project.ok(&project.main(), &["apply"]);
    let deployment = "/apis/apps/v1/namespaces/disblock-dev/deployments/api";
    project
        .cluster
        .state()
        .objects
        .get_mut(deployment)
        .expect("deployment")["spec"]["replicas"] = 0.into();
    project.write(".env", &env_file("rotated-secret-value"));
    project.cluster.take_writes();

    let output = project.ok(&project.main(), &["plan", "--json"]);
    let plan: Value = serde_json::from_str(&output).expect("JSON");
    let change = |resource: &str| {
        plan["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .find(|change| change["resource"] == resource)
            .unwrap_or_else(|| panic!("{resource} absent de {plan}"))
    };
    assert_eq!(plan["changes"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        change("deployment/api")["details"][0],
        "spec.replicas: 0 → 1"
    );
    assert_eq!(
        change("secret/oasys-app-app")["details"][0],
        "data.DISCORD_CLIENT_SECRET"
    );
    assert!(!output.contains("rotated-secret-value"));
    assert!(!output.contains(CLIENT_SECRET));

    project.ok(&project.main(), &["apply"]);
    assert_eq!(project.cluster.take_writes().len(), 2);
    project.ok(&project.main(), &["plan", "--check"]);
}

#[test]
fn undeclared_objects_are_deleted_only_on_request() {
    let project = Project::new();
    project.ok(&project.main(), &["apply"]);
    let foreign = "/api/v1/namespaces/disblock-dev/configmaps/foreign";
    project.cluster.state().objects.insert(
        foreign.into(),
        serde_json::json!({ "metadata": { "name": "foreign", "namespace": DEV } }),
    );
    let start = MANIFEST.find("tunnel \"discord\"").expect("tunnel");
    let end = MANIFEST.find("app \"web\"").expect("web");
    let mut reduced = MANIFEST.to_string();
    reduced.replace_range(start..end, "");
    let start = reduced
        .find("router \"discord-interactions\"")
        .expect("router");
    let end = start + reduced[start..].find("\n}\n").expect("fin") + 3;
    reduced.replace_range(start..end, "");
    project.write("oasys.hcl", &reduced);

    let router = "oasys-router-discord-interactions";
    let plan = project.ok(&project.main(), &["plan"]);
    assert!(plan.contains(&format!("- ingress/{router}")), "{plan}");
    assert!(!plan.contains("foreign"));

    let kept = project.ok(&project.main(), &["apply"]);
    assert!(kept.contains("--prune"), "{kept}");
    assert!(project.cluster.object(DEV, "ingresses", router).is_some());

    project.ok(&project.main(), &["apply", "--prune"]);
    assert!(project.cluster.object(DEV, "ingresses", router).is_none());
    assert!(
        project
            .cluster
            .object(DEV, "configmaps", "foreign")
            .is_some()
    );
    project.ok(&project.main(), &["plan", "--check"]);
}

#[test]
fn two_worktrees_of_disblock_run_side_by_side() {
    let project = Project::new();
    project.write(".gitignore", ".env\noasys.branch.yaml\n");
    project.git(&["init", "--quiet", "--initial-branch=main"]);
    project.git(&["add", "."]);
    project.git(&["commit", "--quiet", "--message=init"]);
    project.git(&[
        "worktree",
        "add",
        "--quiet",
        "../blog",
        "-b",
        "feat/v1-blog",
    ]);
    let blog = project.dir.path().join("blog");

    project.ok(&project.main(), &["apply"]);
    project.cluster.take_writes();

    // Without an explicit import the branch has no value, and nothing is applied.
    let split = project.ok(&blog, &["branch", "split"]);
    assert!(split.contains("tunnel discord"), "{split}");
    let refused = project.run(&blog, &["apply", "--file", "oasys.branch.yaml"]);
    assert!(!refused.status.success());
    assert!(text(&refused).contains("DISCORD_CLIENT_ID"));
    assert!(project.cluster.take_writes().is_empty());

    let split = project.ok(&blog, &["branch", "split", "--force", "--import-secrets"]);
    assert!(!split.contains(CLIENT_SECRET));
    project.ok(&blog, &["apply", "--file", "oasys.branch.yaml"]);
    project.ok(&blog, &["plan", "--check", "--file", "oasys.branch.yaml"]);

    let namespace = split
        .split_whitespace()
        .find_map(|word| word.strip_prefix("namespace="))
        .expect("namespace")
        .to_string();
    assert_ne!(namespace, DEV);
    let writes = project.cluster.take_writes();
    assert!(!writes.is_empty());
    assert!(
        writes
            .iter()
            .all(|write| write == "EXEC psql" || write.contains(&namespace)),
        "écriture hors de la branche: {writes:?}"
    );

    let database = format!("db_{}", namespace.replace('-', "_"));
    assert!(project.cluster.state().databases.contains(&database));
    let url =
        |namespace| project.secret_value(namespace, "oasys-service-credentials", "DATABASE_URL");
    assert_ne!(url(DEV), url(&namespace));
    let value = |namespace, key| project.secret_value(namespace, "oasys-app-app", key);
    assert_ne!(
        value(DEV, "ENCRYPTION_KEY"),
        value(&namespace, "ENCRYPTION_KEY")
    );
    assert_eq!(
        value(DEV, "DISCORD_CLIENT_SECRET"),
        value(&namespace, "DISCORD_CLIENT_SECRET"),
        "copié à la demande explicite de --import-secrets"
    );

    let host = |namespace| {
        project
            .cluster
            .object(namespace, "ingresses", "oasys-ingress")
            .expect("ingress")["spec"]["rules"][0]["host"]
            .clone()
    };
    assert_eq!(host(DEV), "disblock.oasys");
    assert_eq!(host(&namespace), "feat-v1-blog.disblock.oasys");
    let api = project
        .cluster
        .object(&namespace, "deployments", "api")
        .expect("api")
        .to_string();
    assert!(api.contains("https://hooks.feat-v1-blog.disblock.oasys"));
    assert!(api.contains(&format!("/var/lib/oasys/hostpaths/{namespace}")));

    project.ok(&project.main(), &["plan", "--check"]);
}
