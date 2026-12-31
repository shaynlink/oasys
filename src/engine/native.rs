//! Environments run by Oasys itself, without Kubernetes: each application is a micro-VM.
//!
//! `apply` writes what must run in `~/.oasys/native/environments` and makes sure a supervisor is
//! there to carry it out. The supervisor owns its own oasys-vmd, apart from the one of `oasys cri`:
//! both engines can run at the same time.

mod exec;
mod github;
mod logs;
mod mac;
mod machine;
mod metrics;
mod network;
mod observe;
mod perses;
mod platform;
mod pocket_id;
mod portal;
mod ports;
mod postgres;
mod process;
mod rollout;
mod routes;
mod runners;
mod scrape;
mod shield;
mod spec;
mod sso;
mod store;
mod supervisor;
mod valkey;
mod wording;

pub use logs::LogQuery;
pub use portal::{Access, Person, Portal, hide_cookies};
pub use postgres::Postgres;
pub use routes::{Judge, NativeRoutes, NativeTable};
pub use sso::{AccountDirectory, PORTAL_HOST, verify_accounts};
pub use supervisor::serve;

use super::{Action, Engine, ObserveRequest, Observers, PortForwards, ProjectPlan};
use crate::config::Manifest;
use crate::cri_infra::{daemon_pid, start_daemon, stop_daemon};
use crate::internal_db::InternalDb;
use crate::platform::PLATFORM_NAMESPACE;
use crate::platform_shared::{ensure_platform_secrets, recorded_valkey_admin_password};
use crate::provision::{plan_backends, provision_backends};
use crate::render::{Missing, PENDING_VALUE, project_secrets};
use crate::services::{
    ProjectServiceCredentials, ensure_service_credentials, preview_service_credentials,
    service_variables,
};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_cri_state::CriStore;
use platform::Shell;
use process::{Place, Service};
use rollout::machine_name;
use spec::{AppSpec, EnvironmentSpec, compile, diff};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use store::{
    AppStatus, Layout, Phase, RunnerStatus, SUPERVISOR, Status, VMD, app_key, current_build, remove,
};
use tokio::task::JoinSet;

const POLL: Duration = Duration::from_millis(300);
/// An application that does not even last this long is reported as failing by `oasys apply`.
const SETTLE: Duration = Duration::from_secs(2);
/// The first start of a service downloads its image and creates its data.
const READY_LIMIT: Duration = Duration::from_secs(600);
/// How long an update waits for its first machines to be ready.
const UPDATE_LIMIT: Duration = Duration::from_secs(120);
/// Beyond, `oasys native down` gives up on a machine.
const STOP_LIMIT: Duration = Duration::from_secs(45);
/// How long `oasys apply` waits for GitHub to accept a runner.
const GITHUB_LIMIT: Duration = Duration::from_secs(60);

/// What `converge` waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Until {
    Running,
    Ready,
}

pub struct NativeEngine<'a> {
    paths: &'a OasysPaths,
    layout: Layout,
}

impl<'a> NativeEngine<'a> {
    pub fn new(paths: &'a OasysPaths) -> Self {
        Self {
            paths,
            layout: Layout::new(paths),
        }
    }

    /// The environment, and the credentials of the services it uses, if any.
    fn compile(
        &self,
        manifest: &Manifest,
        missing: Missing,
    ) -> Result<(EnvironmentSpec, Option<ProjectServiceCredentials>)> {
        let services = &manifest.services;
        let uses_services = services.postgres.as_ref().is_some_and(|s| s.enabled)
            || services.redis.as_ref().is_some_and(|s| s.enabled);
        let credentials = match missing {
            _ if !uses_services => None,
            Missing::Generate => {
                self.paths.ensure_layout()?;
                Some(ensure_service_credentials(self.paths, manifest)?)
            }
            Missing::Placeholder => {
                let state = InternalDb::snapshot(self.paths)?;
                let state = state.as_ref();
                Some(preview_service_credentials(state, manifest, PENDING_VALUE)?)
            }
        };
        let variables = credentials
            .as_ref()
            .map_or_else(Vec::new, service_variables);
        let secrets = project_secrets(self.paths, manifest, missing)?;
        let environment = compile(manifest, secrets, variables)?;
        if let Some(host) = sso::HOSTS
            .iter()
            .find(|h| environment.routes.contains_key(**h))
        {
            bail!("{host} est réservé à la connexion d'Oasys");
        }
        let namespace = manifest.namespace();
        for (other, applied) in self.layout.environments()? {
            let taken = |host: &&String| applied.routes.contains_key(*host);
            if other != namespace
                && let Some(host) = environment.routes.keys().find(taken)
            {
                bail!("{host} mène déjà à l'environnement {other}");
            }
        }
        Ok((environment, credentials))
    }

    /// Records the environment, then waits for the applications of `names`.
    fn converge(
        &self,
        namespace: &str,
        environment: &EnvironmentSpec,
        names: &BTreeSet<String>,
        until: Until,
    ) -> Result<()> {
        self.layout.ensure()?;
        self.layout.write_environment(namespace, environment)?;
        self.start_supervisor()?;
        let expected = names
            .iter()
            .filter_map(|name| Some((name, environment.apps.get(name)?.fingerprint())))
            .flat_map(|(name, fingerprint)| {
                let scale = environment.scale(name);
                scale.slots().map(move |slot| {
                    let machine = app_key(namespace, &machine_name(name, slot));
                    (
                        machine,
                        (fingerprint.clone(), scale.replicas().contains(&slot)),
                    )
                })
            })
            .collect::<BTreeMap<_, _>>();
        let replicas = expected.values().filter(|(_, replica)| *replica).count();
        let mut shown = BTreeMap::new();
        let mut settled: Option<Instant> = None;
        let mut blocked: Option<Instant> = None;
        let started = Instant::now();
        loop {
            let status = self.layout.status()?.with_context(|| {
                format!(
                    "le superviseur s'est arrêté, journal : {}",
                    self.log(SUPERVISOR)
                )
            })?;
            if let Some(problem) = status.problem {
                bail!("{problem} (journal : {})", self.log(SUPERVISOR));
            }
            let mut running = 0;
            let mut starting = false;
            let mut waiting = None;
            for (key, (fingerprint, replica)) in &expected {
                let Some(app) = status
                    .apps
                    .get(key)
                    .filter(|app| app.fingerprint == *fingerprint)
                else {
                    continue;
                };
                if app.phase == Phase::Failing {
                    bail!(
                        "{} : {} (journal : {}). Oasys réessaie en arrière-plan",
                        app.app,
                        app.detail,
                        self.layout.app_log(namespace, &app.app).display()
                    );
                }
                running += usize::from(
                    *replica
                        && match until {
                            Until::Running => matches!(app.phase, Phase::Running | Phase::Ready),
                            Until::Ready => app.phase == Phase::Ready,
                        },
                );
                starting |= app.phase == Phase::Starting;
                if app.phase == Phase::Running {
                    waiting = Some(&app.app);
                }
                let line = describe(app);
                if shown.get(key) != Some(&line) {
                    println!("  {} : {line}", app.app);
                    shown.insert(key, line);
                }
            }
            if let Some(app) = waiting
                && running < replicas
                && !starting
            {
                if blocked.get_or_insert_with(Instant::now).elapsed() > UPDATE_LIMIT {
                    bail!(
                        "{app} n'est pas prête après {} s : la mise à jour attend, et les machines \
                         restantes gardent l'ancienne version (oasys native status)",
                        UPDATE_LIMIT.as_secs()
                    );
                }
            } else {
                blocked = None;
            }
            if running < replicas {
                settled = None;
            } else if expected.is_empty()
                || until == Until::Ready
                || settled.get_or_insert_with(Instant::now).elapsed() >= SETTLE
            {
                return Ok(());
            }
            if until == Until::Ready && started.elapsed() > READY_LIMIT {
                bail!(
                    "{namespace} n'est pas prêt après {} s (oasys native status)",
                    READY_LIMIT.as_secs()
                );
            }
            std::thread::sleep(POLL);
        }
    }

    /// Waits until GitHub sends the jobs of the runners here.
    fn wait_for_runners(&self, namespace: &str, environment: &EnvironmentSpec) -> Result<()> {
        let started = Instant::now();
        let mut waiting = environment.runners.iter().collect::<Vec<_>>();
        while let Some((name, spec)) = waiting.last() {
            let status = self
                .layout
                .status()?
                .and_then(|mut status| status.runners.remove(&app_key(namespace, name)))
                .filter(|status| status.fingerprint == spec.fingerprint());
            match status {
                Some(status) if status.connected => {
                    println!("  runner {name} : {}", describe_runner(&status));
                    waiting.pop();
                    continue;
                }
                Some(RunnerStatus {
                    problem: Some(problem),
                    ..
                }) => bail!("runner {name} : {problem}. Oasys réessaie en arrière-plan"),
                _ if started.elapsed() > GITHUB_LIMIT => {
                    bail!("runner {name} : pas de réponse de GitHub (oasys native status)")
                }
                _ => std::thread::sleep(POLL),
            }
        }
        Ok(())
    }

    fn log(&self, daemon: &str) -> String {
        self.layout.daemons.log_file(daemon).display().to_string()
    }

    /// Starts the supervisor, or replaces the one of another build of `oasys`.
    fn start_supervisor(&self) -> Result<()> {
        self.layout.ensure()?;
        // Two commands started together must not start two supervisors.
        let lock = File::create(self.layout.daemons.dir("run").join("supervisor.lock"))?;
        lock.lock().context("verrou du superviseur natif")?;
        match self.layout.status() {
            Ok(Some(status)) if status.build == current_build()? => return Ok(()),
            Ok(None) => {}
            // Another build may not even describe its status the same way.
            Ok(Some(_)) | Err(_) => {
                stop_daemon(&self.layout.daemons, SUPERVISOR);
            }
        }
        start_daemon(
            &self.layout.daemons,
            SUPERVISOR,
            &std::env::current_exe().context("chemin de l'exécutable oasys")?,
            &[
                "--home".into(),
                self.paths.root.display().to_string(),
                "native".into(),
                "serve".into(),
            ],
            &self.layout.status_socket(),
        )?;
        Ok(())
    }

    /// `oasys native up`: brings back every applied environment. An agent runs it at every login,
    /// where the native engine may never have been used.
    pub fn up(&self) -> Result<()> {
        self.layout.ensure()?;
        let environments = self.layout.environments()?;
        // A runner without its environment still has to leave GitHub.
        if environments.is_empty()
            && self.layout.runners()?.is_empty()
            && matches!(self.layout.status(), Ok(None))
        {
            println!("aucun environnement natif à relancer");
            return Ok(());
        }
        self.start_supervisor()?;
        for (namespace, environment) in environments {
            println!("{namespace} : {} application(s)", environment.apps.len());
        }
        println!("superviseur en marche ; suivi : oasys native status");
        Ok(())
    }

    /// `oasys native down`: stops everything. Environments stay recorded for `up`.
    pub fn down(&self) -> Result<()> {
        // First, so that it does not restart what is being stopped.
        stop_daemon(&self.layout.daemons, SUPERVISOR);
        if daemon_pid(&self.layout.daemons, VMD).is_some()
            && let Some(subnet) = self.layout.subnet()?
        {
            let runtime = tokio::runtime::Runtime::new().context("runtime Tokio")?;
            let stopped = runtime.block_on(async {
                let store = Arc::new(CriStore::open(&self.layout.state())?);
                let host = Arc::new(machine::Host::open(&self.layout, store, subnet).await?);
                let keys = host.machines().await?;
                let count = keys.len();
                // The servers last: the others still write to them while they stop.
                let servers =
                    [postgres::APP, valkey::APP].map(|app| app_key(PLATFORM_NAMESPACE, app));
                let (servers, others) = keys
                    .into_iter()
                    .partition::<Vec<_>, _>(|key| servers.contains(key));
                for keys in [others, servers] {
                    let mut stops = JoinSet::new();
                    for key in keys {
                        let host = host.clone();
                        stops.spawn(async move {
                            // A machine can die while it stops: the next attempt finds it stopped.
                            tokio::time::timeout(STOP_LIMIT, host.stop_surely(&key))
                                .await
                                .with_context(|| format!("{key} ne s'arrête pas"))
                        });
                    }
                    while let Some(result) = stops.join_next().await {
                        result??;
                    }
                }
                // Not only this engine's: macOS keeps the network of a daemon that dies with VMs.
                let left = host.vmd.list_vms(HashMap::new()).await?;
                if !left.is_empty() {
                    bail!(
                        "{} VM encore présentes, oasys-vmd reste en marche",
                        left.len()
                    );
                }
                anyhow::Ok(count)
            })?;
            stop_daemon(&self.layout.daemons, VMD);
            println!("{stopped} VM arrêtée(s)");
        }
        // After the machines, which write to them until they stop.
        let runtime = tokio::runtime::Runtime::new().context("runtime Tokio")?;
        for (namespace, app) in mac::recorded(&self.layout)? {
            let home = mac::Home::new(&self.layout, &namespace, &app);
            if home.process().running().is_some() {
                println!("{namespace}/{app} arrêtée");
            }
            runtime.block_on(home.stop())?;
        }
        for service in Service::ALL {
            let place = Place::new(&self.layout, service);
            if place.running().is_some() {
                runtime.block_on(place.stop())?;
                println!("{} arrêté", service.app());
            }
        }
        println!("moteur natif arrêté ; oasys native up relance les environnements");
        Ok(())
    }

    /// `oasys native remove`: stops an environment and deletes what the engine kept of it.
    pub fn remove(&self, namespace: &str) -> Result<()> {
        if namespace == PLATFORM_NAMESPACE {
            bail!("{namespace} sert à tous les environnements ; oasys native down l'arrête");
        }
        let environment = self
            .layout
            .environment(namespace)?
            .with_context(|| format!("environnement inconnu du moteur natif : {namespace}"))?;
        self.layout.remove_environment(namespace)?;
        // Even when nothing runs: it alone gives back addresses and caches.
        self.start_supervisor()?;
        loop {
            let status = self.layout.status()?.with_context(|| {
                format!(
                    "le superviseur s'est arrêté, journal : {}",
                    self.log(SUPERVISOR)
                )
            })?;
            if let Some(problem) = status.problem {
                bail!("{problem} (journal : {})", self.log(SUPERVISOR));
            }
            let runs = status.apps.values().any(|app| app.namespace == namespace)
                || status.runners.values().any(|r| r.namespace == namespace);
            if status.synced && !runs {
                break;
            }
            std::thread::sleep(POLL);
        }
        // Caches too: those of an application pruned while no supervisor ran are still there.
        for name in ["workspaces", "network", "caches", "mac"] {
            let directory = self.layout.daemons.dir(name).join(namespace);
            remove(std::fs::remove_dir_all(directory))?;
        }
        for app in environment.apps.keys().chain(environment.runners.keys()) {
            remove(std::fs::remove_dir_all(
                self.layout.app_logs(namespace, app),
            ))?;
        }
        println!("{namespace} supprimé ; ses secrets générés sont conservés");
        for app in environment.apps.keys() {
            let data = self.layout.app_data(namespace, app);
            if data.exists() {
                println!("les données de {app} aussi : {}", data.display());
            }
        }
        if environment.services.contains_key(valkey::APP) {
            println!("ses clés Valkey aussi");
        }
        if environment.services.contains_key(postgres::APP) {
            println!("sa base aussi : oasys native postgres drop {namespace} la supprime");
        }
        Ok(())
    }

    /// `oasys native logs`.
    pub fn logs(&self, query: &LogQuery) -> Result<()> {
        logs::show(&self.layout, query)
    }

    /// `oasys native status`.
    pub fn status(&self) -> Result<()> {
        let Some(Status {
            problem,
            apps,
            runners,
            ..
        }) = self.layout.status()?
        else {
            println!("superviseur arrêté ; oasys native up le relance");
            return Ok(());
        };
        if let Some(problem) = problem {
            println!("problème : {problem}");
        }
        for runner in runners.values() {
            println!(
                "{}/{}  runner GitHub  {}",
                runner.namespace,
                runner.runner,
                describe_runner(runner)
            );
        }
        if apps.is_empty() {
            println!("aucune application");
        }
        for app in apps.values() {
            println!(
                "{}/{}  {}  {}  redémarrages : {}",
                app.namespace,
                app.app,
                location(app),
                describe(app),
                app.restarts
            );
        }
        Ok(())
    }
}

/// Whether an earlier Oasys started this shared service in a machine.
fn in_machine(platform: &BTreeMap<String, AppSpec>, service: &str) -> bool {
    platform
        .get(service)
        .is_some_and(|app| app.service.is_none())
}

/// The shared databases that applying an environment brings up to date: those it uses, and those
/// still in a machine, which no project may ask for any more.
fn databases(
    wanted: &EnvironmentSpec,
    platform: &BTreeMap<String, AppSpec>,
) -> BTreeSet<&'static str> {
    let sso = sso::is_used(wanted);
    if !sso && wanted.services.is_empty() {
        return BTreeSet::new();
    }
    [postgres::APP, valkey::APP]
        .into_iter()
        .filter(|app| {
            wanted.services.contains_key(*app)
                || sso && *app == postgres::APP
                || in_machine(platform, app)
        })
        .collect()
}

/// Address of a machine, or ports of an application that runs on the Mac.
fn location(app: &AppStatus) -> String {
    if app.ports.is_empty() {
        return app.address.clone();
    }
    let ports = app.ports.iter();
    let ports = ports.map(|(port, local)| format!("127.0.0.1:{local} (port {port})"));
    ports.collect::<Vec<_>>().join(", ")
}

fn describe(app: &AppStatus) -> String {
    let phase = match app.phase {
        Phase::Starting => "démarrage",
        Phase::Running => "en marche",
        Phase::Ready => "prête",
        Phase::Failing => "en échec",
        Phase::Stopping => "arrêt",
    };
    if app.detail.is_empty() {
        phase.into()
    } else {
        format!("{phase} ({})", app.detail)
    }
}

fn describe_runner(runner: &RunnerStatus) -> String {
    let state = if runner.connected {
        format!(
            "à l'écoute, {} job(s), {} VM",
            runner.assigned, runner.machines
        )
    } else {
        "pas encore à l'écoute".into()
    };
    match &runner.problem {
        Some(problem) => format!("{state} ({problem})"),
        None => state,
    }
}

impl Engine for NativeEngine<'_> {
    fn plan(&self, manifest: &Manifest) -> Result<ProjectPlan> {
        let (wanted, credentials) = self.compile(manifest, Missing::Placeholder)?;
        let current = self.layout.environment(&manifest.namespace())?;
        let mut plan = diff(current.as_ref(), &wanted);
        let mut services = wanted
            .services
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if sso::is_used(&wanted) {
            services.insert(pocket_id::APP);
        }
        if !wanted.metrics.is_empty() {
            services.extend([metrics::APP, perses::APP]);
        }
        let platform = self.layout.environment(PLATFORM_NAMESPACE)?;
        let platform = platform.map_or_else(BTreeMap::new, |platform| platform.apps);
        services.extend(databases(&wanted, &platform));
        for service in services {
            let resource = format!("service/{service}");
            if in_machine(&platform, service) {
                let details = vec!["quitte sa VM pour le Mac".into()];
                plan.pending(Action::Update, resource, details);
            } else if platform.contains_key(service) {
                plan.unchanged += 1;
            } else {
                plan.pending(Action::Create, resource, Vec::new());
            }
        }
        if let Some(credentials) = &credentials {
            let valkey_admin = match InternalDb::snapshot(self.paths)? {
                Some(state) => recorded_valkey_admin_password(&state)?,
                None => None,
            };
            let valkey_admin = valkey_admin.as_deref().unwrap_or(PENDING_VALUE);
            let shell = Shell::new(&self.layout)?;
            if let (Some(source), Some(binding)) =
                (manifest.cloned_namespace(), &credentials.postgres)
                && shell.misses(&binding.database)?
            {
                plan.pending(
                    Action::Create,
                    format!("data/{}", manifest.namespace()),
                    vec![format!("copie de la base de {source}")],
                );
            }
            plan_backends(&mut plan, &shell, credentials, valkey_admin)?;
        }
        Ok(plan)
    }

    fn apply(&self, manifest: &Manifest, prune: bool) -> Result<()> {
        let namespace = manifest.namespace();
        let (mut wanted, credentials) = self.compile(manifest, Missing::Generate)?;
        let current = self.layout.environment(&namespace)?;
        let plan = diff(current.as_ref(), &wanted);
        let names = wanted.apps.keys().cloned().collect();
        if !prune && let Some(current) = current {
            for (name, app) in current.apps {
                if let Entry::Vacant(entry) = wanted.apps.entry(name) {
                    if let Some(scale) = current.scales.get(entry.key()) {
                        wanted.scales.insert(entry.key().clone(), *scale);
                    }
                    entry.insert(app);
                }
            }
            for (host, route) in current.routes {
                wanted.routes.entry(host).or_insert(route);
            }
            for (name, runner) in current.runners {
                wanted.runners.entry(name).or_insert(runner);
            }
            for (name, metrics) in current.metrics {
                wanted.metrics.entry(name).or_insert(metrics);
            }
        }
        let sso = sso::is_used(&wanted);
        let secrets = if sso || credentials.is_some() {
            Some(ensure_platform_secrets(self.paths)?)
        } else {
            None
        };
        if secrets.is_some() || !wanted.metrics.is_empty() {
            self.start_services(|platform| {
                let mut services = BTreeMap::new();
                if let Some(secrets) = &secrets {
                    let databases = databases(&wanted, platform);
                    if databases.contains(postgres::APP) {
                        let server = postgres::service(self.paths, &secrets.postgres_admin)?;
                        services.insert(postgres::APP.to_string(), server);
                    }
                    if databases.contains(valkey::APP) {
                        services.insert(valkey::APP.to_string(), valkey::service(secrets)?);
                    }
                }
                if !wanted.metrics.is_empty() {
                    services.insert(metrics::APP.to_string(), metrics::service());
                }
                Ok(services)
            })?;
        }
        if !wanted.metrics.is_empty() {
            // Apart: it needs to know where Prometheus is.
            self.start_services(|_| {
                Ok(BTreeMap::from([(
                    perses::APP.to_string(),
                    perses::service(),
                )]))
            })?;
        }
        if let (Some(credentials), Some(secrets)) = (&credentials, &secrets) {
            // Before the applications start, and create their tables in an empty database.
            if let (Some(source), Some(binding)) =
                (manifest.cloned_namespace(), &credentials.postgres)
            {
                Postgres::new(self)?.create_from(&source, &namespace, binding)?;
            }
            let shell = Shell::new(&self.layout)?;
            for summary in provision_backends(&shell, credentials, &secrets.valkey_admin)? {
                println!("~ {summary}");
            }
        }
        for change in &plan.changes {
            if change.action == Action::Delete && !prune {
                println!(
                    "  {} n'est plus déclarée : --prune la supprime",
                    change.resource
                );
            } else {
                println!("{} {}", change.action.symbol(), change.resource);
            }
        }
        if sso && let Some(secrets) = &secrets {
            // First, for its hosts to be known. Until the sign-in runs, the gateway refuses them.
            self.layout.write_environment(&namespace, &wanted)?;
            self.start_sso(secrets)?;
        }
        self.converge(&namespace, &wanted, &names, Until::Running)?;
        self.wait_for_runners(&namespace, &wanted)?;
        println!("{namespace} est en marche sur le moteur natif");
        for (host, route) in &wanted.routes {
            let access = if route.sso {
                " (connexion requise)"
            } else {
                ""
            };
            println!("  https://{host} -> {}{access}", route.app);
        }
        Ok(())
    }

    fn workspace(&self, manifest: &Manifest) -> PathBuf {
        self.layout.workspace(&manifest.namespace())
    }

    fn forward_ports(&self, manifest: &Manifest) -> Result<PortForwards> {
        ports::forward(&self.layout, manifest)
    }

    fn reload_secrets(&self, manifest: &Manifest, changed: &BTreeSet<&str>) -> Result<()> {
        let namespace = manifest.namespace();
        let mut environment = self
            .layout
            .environment(&namespace)?
            .with_context(|| format!("{namespace} n'est pas appliqué"))?;
        let mut restarted = BTreeSet::new();
        for (secret, values) in project_secrets(self.paths, manifest, Missing::Generate)? {
            if !changed.contains(secret.as_str()) {
                continue;
            }
            for (name, app) in &mut environment.apps {
                if let Some(current) = app.secrets.get_mut(&secret) {
                    current.clone_from(&values);
                    restarted.insert(name.clone());
                }
            }
        }
        self.converge(&namespace, &environment, &restarted, Until::Running)
    }

    fn observe(&self, request: ObserveRequest, observers: Observers) -> Result<()> {
        observe::observe(&self.layout, request, observers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_starts_nothing_without_an_environment() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().join("oasys"),
        };
        let engine = NativeEngine::new(&paths);
        engine.up().unwrap();
        assert!(engine.layout.status().unwrap().is_none());
        assert_eq!(daemon_pid(&engine.layout.daemons, SUPERVISOR), None);
    }

    #[test]
    fn plan_reads_without_creating_anything() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().join("oasys"),
        };
        let manifest = Manifest::from_hcl(
            r#"
project "demo" {
  environment = "dev"
  domain = "demo.test"
  engine = "native"
}
postgres "main" { enabled = true }
valkey "main" { enabled = true }
secret "app" { generate = ["KEY"] }
app "api" {
  image = "example/api"
  port = 80
  route = "demo.test"
  env_from = ["app"]
}
"#,
        )
        .unwrap();
        let plan = NativeEngine::new(&paths).plan(&manifest).unwrap();
        let resources = plan.changes.iter().map(|change| change.resource.as_str());
        assert_eq!(
            resources.collect::<Vec<_>>(),
            [
                "network",
                "app/api",
                "route/demo.test",
                "service/oasys-postgres",
                "service/oasys-valkey",
                "postgres/demo-dev",
                "valkey/demo-dev"
            ]
        );
        assert!(!paths.root.exists());
    }

    #[test]
    fn a_service_nobody_uses_any_more_leaves_its_machine_too() {
        let home = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: home.path().join("oasys"),
        };
        let engine = NativeEngine::new(&paths);
        let manifest = |body: &str| {
            let header = r#"project "demo" {
  environment = "dev"
  domain = "demo.test"
  engine = "native"
}
"#;
            Manifest::from_hcl(&format!("{header}{body}")).unwrap()
        };
        let compiled = |body| engine.compile(&manifest(body), Missing::Placeholder);
        let (wanted, _) = compiled("postgres \"main\" { enabled = true }\n").unwrap();
        let (alone, _) =
            compiled("app \"api\" {\n image = \"example/api\"\n port = 80\n}\n").unwrap();

        let on_mac = AppSpec::on_mac(Service::Valkey);
        let machine = AppSpec {
            service: None,
            ..on_mac.clone()
        };
        let before = BTreeMap::from([(valkey::APP.to_string(), machine)]);
        let after = BTreeMap::from([(valkey::APP.to_string(), on_mac)]);
        assert_eq!(
            databases(&wanted, &before),
            BTreeSet::from([postgres::APP, valkey::APP])
        );
        assert_eq!(databases(&wanted, &after), BTreeSet::from([postgres::APP]));
        assert!(databases(&alone, &before).is_empty());

        let platform = EnvironmentSpec {
            apps: before,
            ..alone
        };
        engine.layout.ensure().unwrap();
        engine
            .layout
            .write_environment(PLATFORM_NAMESPACE, &platform)
            .unwrap();
        let plan = engine
            .plan(&manifest("valkey \"main\" { enabled = true }\n"))
            .unwrap();
        let change = plan
            .changes
            .iter()
            .find(|change| change.resource == "service/oasys-valkey")
            .unwrap();
        assert_eq!(change.action, Action::Update);
        assert_eq!(change.details, ["quitte sa VM pour le Mac"]);
    }
}
