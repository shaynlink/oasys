//! `oasys native serve`: keeps one machine running per application of every environment, and answers
//! on its socket with their status. Environments are files; whatever writes them has nothing to say
//! to this process, which catches up by itself.

use super::machine::{App, Host, ensure_vmd};
use super::network::{hosts, ruleset};
use super::ports::probe;
use super::store::{AppStatus, Layout, Phase, Status, app_key, current_build};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_cri_state::CriStore;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const TICK: Duration = Duration::from_millis(500);
/// After a failure that prevents everything, such as a network macOS has not released yet.
const RETRY: Duration = Duration::from_secs(3);
const LOG_CHECK: Duration = Duration::from_secs(30);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// An application that ran this long starts over with the shortest delay.
const STABLE: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Board(Arc<Mutex<Status>>);

impl Board {
    fn lock(&self) -> MutexGuard<'_, Status> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, app: &App, phase: Phase, detail: impl Into<String>) {
        let detail = detail.into();
        let mut status = self.lock();
        let key = app.key();
        let previous = status.apps.get(&key);
        let same_version = previous.filter(|p| p.fingerprint == app.fingerprint);
        let restarts = same_version.map_or(0, |p| p.restarts) + i32::from(phase == Phase::Failing);
        let next = AppStatus {
            namespace: app.namespace.clone(),
            app: app.name.clone(),
            fingerprint: app.fingerprint.clone(),
            phase,
            detail,
            restarts,
            address: app.address.to_string(),
        };
        if previous != Some(&next) {
            eprintln!("{key} : {:?} {}", next.phase, next.detail);
            status.apps.insert(key, next);
        }
    }
}

/// An application and the task in charge of its machine.
struct Supervised {
    namespace: String,
    name: String,
    fingerprint: String,
    address: Ipv4Addr,
    stop: watch::Sender<bool>,
    ruleset: watch::Sender<String>,
    task: JoinHandle<()>,
}

struct Supervisor {
    paths: OasysPaths,
    layout: Layout,
    board: Board,
    store: Arc<CriStore>,
    /// Known once oasys-vmd has answered, and replaced when it moves to another subnet.
    host: Option<Arc<Host>>,
    /// Whether machines nobody wants any more have been looked for.
    swept: bool,
    apps: BTreeMap<String, Supervised>,
}

pub fn serve(paths: &OasysPaths) -> Result<()> {
    let layout = Layout::new(paths);
    layout.ensure()?;
    if layout.status()?.is_some() {
        bail!("un superviseur natif tourne déjà");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("runtime Tokio")?;
    let store = Arc::new(CriStore::open(&layout.state())?);
    let supervisor = Supervisor {
        paths: paths.clone(),
        layout,
        board: Board(Arc::new(Mutex::new(Status {
            build: current_build()?,
            ..Default::default()
        }))),
        store,
        host: None,
        swept: false,
        apps: BTreeMap::new(),
    };
    runtime.block_on(supervisor.run())
}

impl Supervisor {
    /// Runs until a signal. The machines are left alone: the next supervisor takes them back.
    async fn run(mut self) -> Result<()> {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let socket = self.layout.status_socket();
        super::store::remove(std::fs::remove_file(&socket))?;
        let listener = UnixListener::bind(&socket)
            .with_context(|| format!("ouverture de {}", socket.display()))?;
        tokio::spawn(publish(listener, self.board.clone()));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = terminate.recv() => return Ok(()),
                _ = interrupt.recv() => return Ok(()),
                _ = tick.tick() => {}
            }
            let problem = self
                .reconcile()
                .await
                .err()
                .map(|error| format!("{error:#}"));
            if problem.is_some() {
                tick.reset_after(RETRY);
            }
            let mut status = self.board.lock();
            status.synced |= problem.is_none();
            if status.problem != problem {
                if let Some(problem) = &problem {
                    eprintln!("{problem}");
                }
                status.problem = problem;
            }
        }
    }

    async fn host(&mut self) -> Result<Arc<Host>> {
        let (paths, layout) = (self.paths.clone(), self.layout.clone());
        let subnet = tokio::task::spawn_blocking(move || ensure_vmd(&paths, &layout)).await??;
        if let Some(host) = &self.host
            && host.subnet() == subnet
        {
            return Ok(host.clone());
        }
        let host = Arc::new(Host::open(&self.layout, self.store.clone(), subnet).await?);
        self.host = Some(host.clone());
        Ok(host)
    }

    /// Brings the machines closer to the environments.
    async fn reconcile(&mut self) -> Result<()> {
        let environments = self.layout.environments()?;
        let host = self.host().await?;
        let mut wanted = BTreeMap::new();
        for (namespace, environment) in environments {
            let mut addresses = BTreeMap::new();
            for name in environment.apps.keys() {
                let address = host.address(&app_key(&namespace, name))?;
                addresses.insert(name.clone(), address);
            }
            self.layout
                .write_hosts(&namespace, &hosts(&namespace, &addresses))?;
            let ruleset = ruleset(&addresses, host.gateway(), environment.egress);
            for (name, spec) in environment.apps {
                let app = App {
                    namespace: namespace.clone(),
                    fingerprint: spec.fingerprint(),
                    address: addresses[&name],
                    name,
                    spec,
                };
                wanted.insert(app.key(), (app, ruleset.clone()));
            }
        }
        if !self.swept {
            remove_orphans(&host, &wanted).await?;
            self.swept = true;
        }

        for (key, app) in &self.apps {
            match wanted.get(key) {
                Some((next, ruleset))
                    if next.fingerprint == app.fingerprint && next.address == app.address =>
                {
                    app.ruleset.send_if_modified(|current| {
                        let changed = current != ruleset;
                        if changed {
                            current.clone_from(ruleset);
                        }
                        changed
                    });
                }
                _ => {
                    app.stop.send_replace(true);
                }
            }
        }
        let over = self
            .apps
            .iter()
            .filter(|(_, app)| app.task.is_finished())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in over {
            if let Some(app) = self.apps.remove(&key)
                && !wanted.contains_key(&key)
            {
                self.board.lock().apps.remove(&key);
                host.forget(&app.namespace, &app.name)?;
            }
        }
        for (key, (app, rules)) in wanted {
            if self.apps.contains_key(&key) {
                continue;
            }
            let (stop, stopped) = watch::channel(false);
            let (ruleset, rules) = watch::channel(rules);
            self.apps.insert(
                key,
                Supervised {
                    namespace: app.namespace.clone(),
                    name: app.name.clone(),
                    fingerprint: app.fingerprint.clone(),
                    address: app.address,
                    stop,
                    ruleset,
                    task: tokio::spawn(supervise(
                        host.clone(),
                        app,
                        self.board.clone(),
                        stopped,
                        rules,
                    )),
                },
            );
        }
        Ok(())
    }
}

/// Machines of applications removed while no supervisor was running.
async fn remove_orphans<T>(host: &Host, wanted: &BTreeMap<String, T>) -> Result<()> {
    for key in host.machines().await? {
        if wanted.contains_key(&key) {
            continue;
        }
        host.stop_surely(&key).await;
        if let Some((namespace, name)) = key.split_once('.') {
            host.forget(namespace, name)?;
        }
    }
    Ok(())
}

/// Sends the status to each connection, then closes it.
async fn publish(listener: UnixListener, board: Board) {
    loop {
        match listener.accept().await {
            Ok((mut stream, _)) => {
                let status = serde_json::to_vec(&*board.lock());
                tokio::spawn(async move {
                    // A client that left early is its own problem.
                    if let Ok(status) = status {
                        let _ = stream.write_all(&status).await;
                    }
                });
            }
            Err(error) => {
                eprintln!("socket d'état : {error}");
                tokio::time::sleep(TICK).await;
            }
        }
    }
}

/// Ends when asked to stop, never when the supervisor goes away.
async fn requested(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn supervise(
    host: Arc<Host>,
    app: App,
    board: Board,
    mut stop: watch::Receiver<bool>,
    ruleset: watch::Receiver<String>,
) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = Instant::now();
        let end = tokio::select! {
            biased;
            () = requested(&mut stop) => break,
            end = run(&host, &app, &board, ruleset.clone()) => end,
        };
        if started.elapsed() > STABLE {
            backoff = MIN_BACKOFF;
        }
        let reason = match end {
            Ok(code) => format!("terminée avec le code {code}"),
            Err(error) => format!("{error:#}"),
        };
        board.set(&app, Phase::Failing, reason);
        // Nothing of a failed machine is worth taking back: the next attempt starts a new one.
        host.stop_surely(&app.key()).await;
        tokio::select! {
            biased;
            () = requested(&mut stop) => break,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    host.stop_surely(&app.key()).await;
}

/// Runs the application once, until it ends by itself, and returns its exit code.
async fn run(
    host: &Host,
    app: &App,
    board: &Board,
    mut ruleset: watch::Receiver<String>,
) -> Result<i32> {
    let rules = ruleset.borrow_and_update().clone();
    if host.is_running(app).await? {
        host.apply_ruleset(app, &rules).await?;
    } else {
        host.stop_surely(&app.key()).await;
        host.boot(app, &rules, |step| board.set(app, Phase::Starting, step))
            .await?;
    }
    let readiness = app.spec.readiness.as_ref();
    let mut probes = tokio::time::interval(Duration::from_secs(
        readiness.map_or(1, |readiness| readiness.period_seconds.into()),
    ));
    probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    match readiness {
        Some(_) => board.set(app, Phase::Running, "pas encore prête"),
        None => board.set(app, Phase::Ready, ""),
    }
    let mut log_checks = tokio::time::interval(LOG_CHECK);
    let end = host.wait(app);
    tokio::pin!(end);
    loop {
        tokio::select! {
            code = &mut end => return code,
            Ok(()) = ruleset.changed() => {
                let rules = ruleset.borrow_and_update().clone();
                host.apply_ruleset(app, &rules).await?;
            }
            _ = probes.tick(), if readiness.is_some() => {
                if let Some(readiness) = readiness {
                    match probe(&host.vmd, &app.key(), readiness).await {
                        Ok(()) => board.set(app, Phase::Ready, ""),
                        Err(error) => board.set(app, Phase::Running, format!("{error:#}")),
                    }
                }
            }
            _ = log_checks.tick() => {
                if let Err(error) = host.rotate_log(app).await {
                    eprintln!("{} : rotation du journal : {error:#}", app.key());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;
    use crate::engine::native::spec::compile;

    fn app(image: &str) -> App {
        let manifest = Manifest::from_hcl(&format!(
            "project \"demo\" {{\n environment = \"dev\"\n domain = \"demo.test\"\n}}\napp \"api\" {{\n image = \"{image}\"\n port = 80\n}}\n"
        ))
        .unwrap();
        let spec = compile(&manifest, Vec::new())
            .unwrap()
            .apps
            .remove("api")
            .unwrap();
        App {
            namespace: manifest.namespace(),
            name: "api".into(),
            fingerprint: spec.fingerprint(),
            spec,
            address: Ipv4Addr::LOCALHOST,
        }
    }

    #[test]
    fn restarts_are_counted_per_version() {
        let board = Board(Arc::new(Mutex::new(Status::default())));
        let restarts = |app: &App| board.lock().apps[&app.key()].restarts;
        let before = app("example/api:1");
        for _ in 0..2 {
            board.set(&before, Phase::Starting, "");
            board.set(&before, Phase::Failing, "terminée");
        }
        board.set(&before, Phase::Ready, "");
        assert_eq!(restarts(&before), 2);
        let after = app("example/api:2");
        board.set(&after, Phase::Starting, "");
        assert_eq!(restarts(&after), 0);
    }

    #[tokio::test]
    async fn a_vanished_supervisor_does_not_stop_applications() {
        let (sender, mut stop) = watch::channel(false);
        drop(sender);
        let waited = tokio::time::timeout(Duration::from_millis(50), requested(&mut stop)).await;
        assert!(waited.is_err());
        let (sender, mut stop) = watch::channel(false);
        sender.send_replace(true);
        requested(&mut stop).await;
    }
}
