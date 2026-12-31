//! `oasys native serve`: keeps one machine running per application of every environment, and answers
//! on its socket with their status. Environments are files; whatever writes them has nothing to say
//! to this process, which catches up by itself.

use super::mac::{self, MacSpec};
use super::machine::{App, Host, ensure_vmd};
use super::metrics::{self, report, targets, write_targets};
use super::network::{Policy, hosts, ruleset};
use super::ports::{http_status_on_mac, probe, probe_http};
use super::process::{Place, exit_code, listen, relay};
use super::rollout::{Slot, application, machine_name};
use super::runners::{Budget, End, Order, Pool, Record, declared};
use super::scrape::Sources;
use super::shield::Shield;
use super::spec::{EnvironmentSpec, Readiness};
use super::store::{AppStatus, Layout, Phase, Status, app_key, current_build};
use crate::config::EgressPolicy;
use crate::cri_infra::host_resources;
use crate::platform::PLATFORM_NAMESPACE;
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_cri_state::CriStore;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

const TICK: Duration = Duration::from_millis(500);
/// After a failure that prevents everything, such as a network macOS has not released yet.
const RETRY: Duration = Duration::from_secs(3);
/// Seconds between two readiness commands.
const COMMAND_PERIOD: u64 = 2;
/// A ready application may miss some checks, on a busy Mac for instance, before it counts as down.
const MISSED_CHECKS: u32 = 3;
const LOG_CHECK: Duration = Duration::from_secs(30);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// An application that ran this long starts over with the shortest delay.
const STABLE: Duration = Duration::from_secs(60);
/// A job whose machine does not start is given up: GitHub gives it to another one.
const JOB_ATTEMPTS: u32 = 3;
/// Time for everything that sends connections to a replica to choose another one, before it stops.
const DRAIN: Duration = Duration::from_secs(2);
/// `oasys native down` waits a little longer than that.
const LEAVE_LIMIT: Duration = Duration::from_secs(7);

#[derive(Clone)]
struct Board(Arc<Mutex<Status>>);

impl Board {
    fn is_ready(&self, app: &App) -> bool {
        self.lock()
            .apps
            .get(&app.key())
            .is_some_and(|status| status.phase == Phase::Ready)
    }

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
            ports: same_version.map_or_else(BTreeMap::new, |p| p.ports.clone()),
        };
        if previous != Some(&next) {
            eprintln!("{key} : {:?} {}", next.phase, next.detail);
            status.apps.insert(key, next);
        }
    }
}

impl Board {
    /// Where an application that runs on the Mac listens, once it has started.
    fn open(&self, app: &App, ports: &BTreeMap<u16, u16>) {
        if let Some(status) = self.lock().apps.get_mut(&app.key()) {
            status.ports.clone_from(ports);
        }
    }

    /// Whether the application is ready, after a check. `missed` counts those that failed in a row.
    fn judge(&self, app: &App, check: Result<()>, missed: &mut u32) -> bool {
        match check {
            Ok(()) => {
                *missed = 0;
                self.set(app, Phase::Ready, "");
            }
            Err(error) => {
                *missed += 1;
                if *missed >= MISSED_CHECKS || !self.is_ready(app) {
                    self.set(app, Phase::Running, format!("{error:#}"));
                }
            }
        }
        self.is_ready(app)
    }

    /// Where machines find the applications of an environment that run on the Mac.
    fn relayed(
        &self,
        namespace: &str,
        environment: &EnvironmentSpec,
        addresses: &Addresses,
        gateway: Ipv4Addr,
    ) -> BTreeMap<SocketAddrV4, SocketAddrV4> {
        let status = self.lock();
        let mut relayed = BTreeMap::new();
        for app in environment.apps.keys() {
            let Some(status) = status.apps.get(&app_key(namespace, app)) else {
                continue;
            };
            let address = addresses[&(namespace.to_string(), app.clone())];
            relayed.extend(status.ports.iter().map(|(port, local)| {
                (
                    SocketAddrV4::new(address, *port),
                    SocketAddrV4::new(gateway, *local),
                )
            }));
        }
        relayed
    }
}

/// An application and the task in charge of its machine.
struct Supervised {
    namespace: String,
    name: String,
    fingerprint: String,
    address: Ipv4Addr,
    /// Once it has to stop, how long it goes on first.
    stop: watch::Sender<Option<Duration>>,
    access: watch::Sender<Access>,
    /// Key of the runner it takes a job for.
    runner: Option<String>,
    task: JoinHandle<End>,
}

/// Who may reach an application, and what it may reach.
#[derive(Clone, PartialEq, Eq)]
enum Access {
    /// Firewall of its machine.
    Ruleset(String),
    /// Machines let in to a program of the Mac.
    Clients(Vec<Ipv4Addr>),
}

/// A machine that should run, or a program of the Mac.
struct Wanted {
    app: App,
    access: Access,
    runner: Option<String>,
}

struct SupervisedPool {
    pool: Pool,
    order: watch::Sender<Order>,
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
    pools: BTreeMap<String, SupervisedPool>,
    budget: Budget,
    /// What Prometheus may read, once it is served.
    sources: Option<Sources>,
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
        budget: Budget::new(&layout, host_resources()?.1),
        layout,
        board: Board(Arc::new(Mutex::new(Status {
            build: current_build()?,
            ..Default::default()
        }))),
        store,
        host: None,
        swept: false,
        apps: BTreeMap::new(),
        pools: BTreeMap::new(),
        sources: None,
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
        self.sources = Some(Sources::serve(&self.layout).await?);
        let (board, server) = (
            self.board.clone(),
            app_key(PLATFORM_NAMESPACE, metrics::APP),
        );
        tokio::spawn(report(self.layout.clone(), metrics::client()?, move || {
            let status = board.lock();
            status
                .apps
                .get(&server)
                .is_some_and(|app| app.phase == Phase::Ready)
        }));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = terminate.recv() => break,
                _ = interrupt.recv() => break,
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
        self.leave_github().await;
        Ok(())
    }

    /// Stops listening to GitHub, for the next supervisor to be able to at once.
    async fn leave_github(&mut self) {
        for pool in self.pools.values() {
            pool.order.send_replace(Order::Pause);
        }
        let ends = async {
            for pool in self.pools.values_mut() {
                let _ = (&mut pool.task).await;
            }
        };
        if tokio::time::timeout(LEAVE_LIMIT, ends).await.is_err() {
            eprintln!("GitHub ne répond pas, il gardera la place des runners quelques minutes");
        }
    }

    /// Runs one pool per declared runner, and closes the others.
    fn follow_runners(&mut self, environments: &BTreeMap<String, EnvironmentSpec>) -> Result<()> {
        let declared = declared(environments);
        for pool in self.pools.values() {
            let key = (pool.pool.namespace.clone(), pool.pool.name.clone());
            let spec = pool.pool.spec();
            let order = match declared.get(&key) {
                Some(wanted) if *wanted == spec => continue,
                Some(wanted) if wanted.github_url == spec.github_url => Order::Pause,
                _ => Order::Close,
            };
            // A closed pool does not come back: another one follows it.
            pool.order.send_if_modified(|current| {
                let changed = *current == Order::Run;
                if changed {
                    *current = order;
                }
                changed
            });
        }
        self.pools.retain(|_, pool| !pool.task.is_finished());
        let mut recorded = self.layout.runners()?;
        let mut start = |namespace: &str, name: &str, record, order| {
            let key = app_key(namespace, name);
            if self.pools.contains_key(&key) {
                return;
            }
            let pool = Pool::new(&self.layout, &self.budget, namespace, name, record);
            let (order, orders) = watch::channel(order);
            let task = tokio::spawn(pool.clone().run(orders));
            self.pools.insert(key, SupervisedPool { pool, order, task });
        };
        for ((namespace, name), spec) in declared {
            match recorded.remove(&(namespace.clone(), name.clone())) {
                // The runner of the previous address must leave first.
                Some(record) if record.spec.github_url != spec.github_url => {
                    start(&namespace, &name, record, Order::Close);
                }
                Some(record) => {
                    start(&namespace, &name, record.with(spec), Order::Run);
                }
                None => start(&namespace, &name, Record::new(spec), Order::Run),
            }
        }
        for ((namespace, name), record) in recorded {
            start(&namespace, &name, record, Order::Close);
        }
        let status = self
            .pools
            .iter()
            .map(|(key, pool)| (key.clone(), pool.pool.status()))
            .collect();
        self.board.lock().runners = status;
        Ok(())
    }

    /// Machines the runners ask for, with the key of their runner.
    fn jobs(&self, host: &Host) -> Result<Vec<(App, String)>> {
        let mut jobs = Vec::new();
        for (runner, pool) in &self.pools {
            for (name, spec) in pool.pool.machines() {
                let namespace = pool.pool.namespace.clone();
                let app = App {
                    address: host.address(&app_key(&namespace, &name))?,
                    fingerprint: spec.fingerprint(),
                    namespace,
                    name,
                    spec,
                };
                jobs.push((app, runner.clone()));
            }
        }
        Ok(jobs)
    }

    /// A job does not outlive its machine: those that ran without a supervisor and are gone will
    /// not come back.
    async fn end_lost_jobs(&self, host: &Host) -> Result<()> {
        let machines = host.machines().await?;
        for pool in self.pools.values() {
            for (name, _) in pool.pool.machines() {
                if !machines.contains(&app_key(&pool.pool.namespace, &name)) {
                    pool.pool.end(&name, End::Done)?;
                }
            }
        }
        Ok(())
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
        self.follow_runners(&environments)?;
        if !self.swept {
            self.end_lost_jobs(&host).await?;
        }
        self.collect(&host, &environments).await?;
        let mut addresses = BTreeMap::new();
        for (namespace, environment) in &environments {
            for app in environment.apps.keys() {
                for slot in environment.scale(app).slots() {
                    let machine = machine_name(app, slot);
                    let address = if environment.apps[app].service.is_some() {
                        host.gateway()
                    } else {
                        host.address(&app_key(namespace, &machine))?
                    };
                    addresses.insert((namespace.clone(), machine), address);
                }
            }
        }
        // Replicas that are no longer wanted, until they stop.
        for app in self.apps.values().filter(|app| app.runner.is_none()) {
            let key = (app.namespace.clone(), app.name.clone());
            addresses.entry(key).or_insert(app.address);
        }
        if let Some(sources) = &self.sources {
            let targets = targets(&environments);
            sources.follow(&targets);
            write_targets(&self.layout, &targets, sources.port)?;
        }
        let mut stops = BTreeSet::new();
        let mut wanted = BTreeMap::new();
        for (namespace, environment) in &environments {
            let public = environment
                .routes
                .iter()
                .filter(|(_, route)| route.tls)
                .filter_map(|(host, route)| {
                    let address = addresses.get(&(namespace.clone(), route.app.clone()))?;
                    Some((host.as_str(), *address))
                });
            let mut shared = BTreeMap::new();
            let mut balanced = BTreeMap::new();
            for app in environment.scales.keys() {
                let address = host.shared_address(namespace, app)?;
                shared.insert(app.as_str(), address);
                let machines = self.endpoints(namespace, app, environment, &addresses);
                balanced.insert(address, machines);
            }
            let relayed = self
                .board
                .relayed(namespace, environment, &addresses, host.gateway());
            let hosts = hosts(visible(namespace, environment, &addresses, &shared), public);
            self.layout.write_hosts(namespace, &hosts)?;
            for (name, spec) in &environment.apps {
                let fingerprint = spec.fingerprint();
                let slots = self.slots(namespace, name, &fingerprint, &addresses);
                let step = environment.scale(name).step(&slots);
                let machine = |slot| machine_name(name, slot);
                stops.extend(
                    step.stop
                        .iter()
                        .map(|slot| app_key(namespace, &machine(*slot))),
                );
                for slot in slots.keys().chain(&step.start) {
                    let machine = machine(*slot);
                    let mut policy = policy(
                        namespace,
                        &machine,
                        &environments,
                        &addresses,
                        host.gateway(),
                    );
                    policy.balanced.clone_from(&balanced);
                    policy.relayed.clone_from(&relayed);
                    let app = App {
                        namespace: namespace.clone(),
                        fingerprint: fingerprint.clone(),
                        address: addresses[&(namespace.clone(), machine.clone())],
                        name: machine,
                        spec: spec.clone(),
                    };
                    let machine = Wanted {
                        access: match spec.service {
                            Some(service) => Access::Clients(
                                service
                                    .port()
                                    .map_or_else(Vec::new, |port| policy.clients_of(port)),
                            ),
                            None if spec.mac.is_some() => Access::Clients(policy.peers),
                            None => Access::Ruleset(ruleset(&policy, host.gateway())),
                        },
                        runner: None,
                        app,
                    };
                    wanted.insert(machine.app.key(), machine);
                }
            }
        }
        for (job, runner) in self.jobs(&host)? {
            self.layout.ensure_hosts(&job.namespace)?;
            let rules = ruleset(&job_policy(job.address), host.gateway());
            let machine = Wanted {
                app: job,
                access: Access::Ruleset(rules),
                runner: Some(runner),
            };
            wanted.insert(machine.app.key(), machine);
        }
        if !self.swept {
            remove_orphans(&host, &wanted).await?;
            self.swept = true;
        }

        for (key, app) in &self.apps {
            match wanted.get(key) {
                Some(next) if !stops.contains(key) => {
                    app.access.send_if_modified(|current| {
                        let changed = *current != next.access;
                        if changed {
                            current.clone_from(&next.access);
                        }
                        changed
                    });
                }
                _ => {
                    let (name, _) = application(&app.name);
                    let shared = environments
                        .get(&app.namespace)
                        .is_some_and(|environment| environment.scales.contains_key(name));
                    let drain = if shared { DRAIN } else { Duration::ZERO };
                    app.stop.send_replace(Some(drain));
                }
            }
        }
        for (key, machine) in wanted {
            if self.apps.contains_key(&key) {
                continue;
            }
            let Wanted {
                app,
                access,
                runner,
            } = machine;
            let (stop, stopped) = watch::channel(None);
            let (access, accesses) = watch::channel(access);
            self.apps.insert(
                key,
                Supervised {
                    namespace: app.namespace.clone(),
                    name: app.name.clone(),
                    fingerprint: app.fingerprint.clone(),
                    address: app.address,
                    stop,
                    access,
                    runner,
                    task: tokio::spawn(supervise(
                        host.clone(),
                        app,
                        self.board.clone(),
                        stopped,
                        accesses,
                    )),
                },
            );
        }
        Ok(())
    }

    /// Takes away the machines that have stopped. Those of a replica come back, with a new version
    /// for instance: they keep their address, their caches and their log.
    async fn collect(
        &mut self,
        host: &Host,
        environments: &BTreeMap<String, EnvironmentSpec>,
    ) -> Result<()> {
        let over = self
            .apps
            .iter()
            .filter(|(_, app)| app.task.is_finished())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for key in over {
            let Some(app) = self.apps.remove(&key) else {
                continue;
            };
            if let Some(runner) = &app.runner {
                let end = app.task.await.unwrap_or(End::Done);
                if let Some(pool) = self.pools.get(runner) {
                    if matches!(end, End::Failed(_)) {
                        host.keep_log(&app.namespace, &app.name, &pool.pool.name)?;
                    }
                    pool.pool.end(&app.name, end)?;
                }
            } else if is_replica(environments, &app.namespace, &app.name) {
                continue;
            }
            self.board.lock().apps.remove(&key);
            host.forget(&app.namespace, &app.name)?;
        }
        Ok(())
    }

    /// Machines of an application, compared with its wanted version.
    fn slots(
        &self,
        namespace: &str,
        name: &str,
        fingerprint: &str,
        addresses: &Addresses,
    ) -> BTreeMap<u32, Slot> {
        let board = self.board.lock();
        self.apps
            .iter()
            .filter(|(_, app)| app.runner.is_none() && app.namespace == namespace)
            .filter_map(|(key, app)| {
                let (application, slot) = application(&app.name);
                let address = addresses.get(&(namespace.to_string(), app.name.clone()));
                let stopping = app.stop.borrow().is_some();
                let status = board.apps.get(key);
                let state = Slot {
                    current: app.fingerprint == fingerprint && address == Some(&app.address),
                    ready: !stopping && status.is_some_and(|status| status.phase == Phase::Ready),
                    stopping,
                };
                (application == name).then_some((slot, state))
            })
            .collect()
    }

    /// Machines that get the connections of an application: those that are ready or, failing that,
    /// all its replicas. A supervisor that has just started does not know yet who is ready.
    fn endpoints(
        &self,
        namespace: &str,
        app: &str,
        environment: &EnvironmentSpec,
        addresses: &Addresses,
    ) -> Vec<Ipv4Addr> {
        let address = |slot| addresses[&(namespace.to_string(), machine_name(app, slot))];
        let ready = self
            .slots(namespace, app, "", addresses)
            .into_iter()
            .filter(|(_, slot)| slot.ready)
            .map(|(slot, _)| address(slot))
            .collect::<Vec<_>>();
        if ready.is_empty() {
            environment.scale(app).replicas().map(address).collect()
        } else {
            ready
        }
    }
}

/// Whether the machine is one of the replicas of an application, rather than an addition for the
/// time of an update.
fn is_replica(
    environments: &BTreeMap<String, EnvironmentSpec>,
    namespace: &str,
    machine: &str,
) -> bool {
    let (app, slot) = application(machine);
    environments.get(namespace).is_some_and(|environment| {
        environment.apps.contains_key(app) && environment.scale(app).replicas().contains(&slot)
    })
}

/// Addresses by namespace and machine.
type Addresses = BTreeMap<(String, String), Ipv4Addr>;

/// Applications an environment knows by name: its own, then the shared services it uses. `shared`
/// has the address of those that several machines run.
fn visible<'a>(
    namespace: &'a str,
    environment: &'a EnvironmentSpec,
    addresses: &'a Addresses,
    shared: &'a BTreeMap<&'a str, Ipv4Addr>,
) -> impl Iterator<Item = (&'a str, &'a str, Ipv4Addr)> {
    let own = environment.apps.keys().map(move |app| (namespace, app));
    let services = environment
        .services
        .keys()
        .map(|service| (PLATFORM_NAMESPACE, service));
    own.chain(services).filter_map(move |(owner, app)| {
        let address = shared
            .get(app.as_str())
            .filter(|_| owner == namespace)
            .or_else(|| addresses.get(&(owner.to_string(), app.clone())))?;
        Some((owner, app.as_str(), *address))
    })
}

/// A job may run code from anyone who can open a pull request: it reaches the Internet, and none of
/// the applications.
fn job_policy(address: Ipv4Addr) -> Policy {
    Policy {
        peers: vec![address],
        egress: EgressPolicy::AllowAll,
        ..Default::default()
    }
}

fn policy(
    namespace: &str,
    machine: &str,
    environments: &BTreeMap<String, EnvironmentSpec>,
    addresses: &Addresses,
    gateway: Ipv4Addr,
) -> Policy {
    let of = |namespace: &str| {
        addresses
            .iter()
            .filter(|((owner, _), address)| owner == namespace && **address != gateway)
            .map(|(_, address)| *address)
            .collect::<Vec<_>>()
    };
    let environment = &environments[namespace];
    let mut policy = Policy {
        peers: of(namespace),
        egress: environment.egress,
        services: environment
            .services
            .iter()
            .filter_map(|(service, port)| {
                let key = (PLATFORM_NAMESPACE.to_string(), service.clone());
                Some(SocketAddrV4::new(*addresses.get(&key)?, *port))
            })
            .collect(),
        clients: BTreeMap::new(),
        balanced: BTreeMap::new(),
        relayed: BTreeMap::new(),
    };
    // The Mac is not a peer: only the ports of its services are open.
    let services = environment
        .apps
        .values()
        .filter_map(|app| app.service?.port());
    policy
        .services
        .extend(services.map(|port| SocketAddrV4::new(gateway, port)));
    if namespace == PLATFORM_NAMESPACE {
        for (client, environment) in environments {
            if let Some(port) = environment.services.get(machine) {
                let clients = policy.clients.entry(*port).or_default();
                clients.extend(of(client));
            }
        }
    }
    policy
}

/// Machines of applications removed, or moved to the Mac, while no supervisor was running. The
/// reverse too.
async fn remove_orphans(host: &Host, wanted: &BTreeMap<String, Wanted>) -> Result<()> {
    for key in host.machines().await? {
        if wanted
            .get(&key)
            .is_some_and(|wanted| wanted.app.spec.has_machine())
        {
            continue;
        }
        host.stop_surely(&key).await;
        if let Some((namespace, name)) = key.split_once('.') {
            host.forget(namespace, name)?;
        }
    }
    for (namespace, name) in mac::recorded(host.layout())? {
        let wanted = wanted.get(&app_key(&namespace, &name));
        if wanted.is_some_and(|wanted| wanted.app.spec.mac.is_some()) {
            continue;
        }
        mac::Home::new(host.layout(), &namespace, &name)
            .stop()
            .await?;
        if wanted.is_none() {
            host.forget(&namespace, &name)?;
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
async fn requested(stop: &mut watch::Receiver<Option<Duration>>) {
    if stop.wait_for(Option::is_some).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn supervise(
    host: Arc<Host>,
    app: App,
    board: Board,
    mut stop: watch::Receiver<Option<Duration>>,
    access: watch::Receiver<Access>,
) -> End {
    let mut backoff = MIN_BACKOFF;
    let mut attempts = 0;
    let result = loop {
        let started = Instant::now();
        let end = tokio::select! {
            biased;
            () = requested(&mut stop) => break End::Done,
            end = run(&host, &app, &board, access.clone()) => end,
        };
        if started.elapsed() > STABLE {
            backoff = MIN_BACKOFF;
        }
        attempts += 1;
        let (over, reason) = match end {
            Ok(0) if app.spec.job => break End::Done,
            Ok(code) => (true, format!("terminée avec le code {code}")),
            Err(error) => (attempts == JOB_ATTEMPTS, format!("{error:#}")),
        };
        if app.spec.job && over {
            break End::Failed(reason);
        }
        board.set(&app, Phase::Failing, reason);
        // Nothing of a failed machine is worth taking back: the next attempt starts a new one.
        stop_surely(&host, &app).await;
        tokio::select! {
            biased;
            () = requested(&mut stop) => break End::Done,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    };
    let drain = (*stop.borrow()).unwrap_or_default();
    if !drain.is_zero() && host.is_running(&app).await.unwrap_or(false) {
        board.set(&app, Phase::Stopping, "");
        tokio::time::sleep(drain).await;
    }
    stop_surely(&host, &app).await;
    result
}

async fn stop_surely(host: &Host, app: &App) {
    if app.spec.mac.is_some() {
        let home = mac::Home::new(host.layout(), &app.namespace, &app.name);
        stop_on_mac(app, || home.stop()).await;
    } else if let Some(service) = app.spec.service {
        let place = Place::new(host.layout(), service);
        stop_on_mac(app, || place.stop()).await;
    } else {
        host.stop_surely(&app.key()).await;
    }
}

async fn stop_on_mac<S: Future<Output = Result<()>>>(app: &App, stop: impl Fn() -> S) {
    while let Err(error) = stop().await {
        eprintln!("{} : arrêt impossible, nouvel essai : {error:#}", app.key());
        tokio::time::sleep(RETRY).await;
    }
}

/// Runs an application on the Mac once, until it ends by itself, and returns its exit code.
async fn run_app_on_mac(
    host: &Host,
    app: &App,
    mac: &MacSpec,
    board: &Board,
    access: watch::Receiver<Access>,
) -> Result<i32> {
    board.set(app, Phase::Starting, "processus en démarrage");
    let layout = host.layout();
    let mut relays = JoinSet::new();
    let reaches = mac::open(layout, mac, &mut relays).await?;
    let log = layout.app_log(&app.namespace, &app.name);
    let home = mac::Home::new(layout, &app.namespace, &app.name);
    let ports = mac::free_ports(mac)?;
    let mut shield = Shield::raise(ports.values().copied(), host.gateway())?;
    let mut child = home.start(app, mac, &ports, &reaches, &log).await?;
    board.open(app, &ports);
    for local in ports.values().copied() {
        let (name, access) = (app.key(), access.clone());
        let address = SocketAddrV4::new(host.gateway(), local);
        relays.spawn(async move {
            let listener = listen(&name, address).await;
            match relay(&name, listener, || Ok(local), lets_in(access)).await {}
        });
    }
    let readiness = match &app.spec.readiness {
        Some(Readiness::Http(request)) => Some(request),
        Some(Readiness::Command { .. }) => bail!("cette sonde demande une VM"),
        None => None,
    };
    match readiness {
        Some(_) => board.set(app, Phase::Running, "pas encore prête"),
        None => board.set(app, Phase::Ready, ""),
    }
    let period = readiness.map_or(1, |request| request.period_seconds.into());
    let mut checks = tokio::time::interval(Duration::from_secs(period));
    checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut addresses = tokio::time::interval(TICK);
    addresses.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut missed = 0;
    loop {
        tokio::select! {
            status = child.wait() => return Ok(exit_code(status?)),
            _ = addresses.tick() => shield.follow()?,
            _ = checks.tick() => {
                if mac::has_moved(layout, &reaches) {
                    bail!("un service partagé a changé de port");
                }
                if let Some(request) = readiness {
                    let check = probe_http(request, |port, request| {
                        let local = ports.get(&port).copied();
                        async move {
                            http_status_on_mac(local.context("port non déclaré")?, request).await
                        }
                    });
                    board.judge(app, check.await, &mut missed);
                }
            }
        }
    }
}

/// Whether an address may use a program of the Mac.
fn lets_in(access: watch::Receiver<Access>) -> impl Fn(Ipv4Addr) -> bool {
    move |client| matches!(&*access.borrow(), Access::Clients(clients) if clients.contains(&client))
}

/// Runs a service of the Mac once, until it ends by itself, and returns its exit code.
async fn run_on_mac(
    host: &Host,
    app: &App,
    place: &Place,
    board: &Board,
    access: watch::Receiver<Access>,
) -> Result<i32> {
    board.set(app, Phase::Starting, "processus en démarrage");
    let log = host.layout().app_log(&app.namespace, &app.name);
    let mut process = place.start(&app.spec, &log).await?;
    let upstream = process.upstream;
    let watch = async {
        let mut probes = tokio::time::interval(Duration::from_secs(COMMAND_PERIOD));
        probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut missed = 0;
        loop {
            probes.tick().await;
            if !board.judge(app, place.probe().await, &mut missed) {
                probes.reset_after(TICK);
            }
            // Another start leads to the new port.
            if place.upstream_port().is_ok_and(|port| port != upstream) {
                stop_on_mac(app, || place.stop()).await;
            }
        }
    };
    tokio::select! {
        code = process.wait() => code,
        never = place.serve(host.gateway(), lets_in(access)) => match never {},
        () = watch => bail!("surveillance interrompue"),
    }
}

/// A machine never starts without its firewall.
fn rules_of(access: &Access) -> Result<String> {
    match access {
        Access::Ruleset(rules) => Ok(rules.clone()),
        Access::Clients(_) => bail!("aucune règle de pare-feu pour cette VM"),
    }
}

/// Runs the application once, until it ends by itself, and returns its exit code.
async fn run(
    host: &Host,
    app: &App,
    board: &Board,
    mut access: watch::Receiver<Access>,
) -> Result<i32> {
    if let Some(service) = app.spec.service {
        let place = Place::new(host.layout(), service);
        return run_on_mac(host, app, &place, board, access).await;
    }
    if let Some(mac) = &app.spec.mac {
        return run_app_on_mac(host, app, mac, board, access).await;
    }
    let rules = rules_of(&access.borrow_and_update())?;
    if host.is_running(app).await? {
        // The rules of a job never change, and setting them again would erase those of Docker.
        if !app.spec.job {
            host.apply_ruleset(app, &rules).await?;
        }
    } else {
        host.stop_surely(&app.key()).await;
        host.boot(app, &rules, |step| board.set(app, Phase::Starting, step))
            .await?;
    }
    let readiness = app.spec.readiness.as_ref();
    let mut probes = tokio::time::interval(Duration::from_secs(match readiness {
        Some(Readiness::Http(request)) => request.period_seconds.into(),
        Some(Readiness::Command { .. }) => COMMAND_PERIOD,
        None => 1,
    }));
    probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    match readiness {
        Some(_) => board.set(app, Phase::Running, "pas encore prête"),
        None => board.set(app, Phase::Ready, ""),
    }
    let mut missed = 0;
    let mut log_checks = tokio::time::interval(LOG_CHECK);
    let end = host.wait(app);
    tokio::pin!(end);
    loop {
        tokio::select! {
            code = &mut end => return code,
            Ok(()) = access.changed(), if !app.spec.job => {
                let rules = rules_of(&access.borrow_and_update())?;
                host.apply_ruleset(app, &rules).await?;
            }
            _ = probes.tick(), if readiness.is_some() => {
                if let Some(readiness) = readiness {
                    let check = probe(&host.vmd, &app.key(), readiness).await;
                    board.judge(app, check, &mut missed);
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
    use crate::config::{EgressPolicy, Manifest};
    use crate::engine::native::process::Service;
    use crate::engine::native::spec::compile;

    fn app(image: &str) -> App {
        let manifest = Manifest::from_hcl(&format!(
            "project \"demo\" {{\n environment = \"dev\"\n domain = \"demo.test\"\n}}\napp \"api\" {{\n image = \"{image}\"\n port = 80\n}}\n"
        ))
        .unwrap();
        let spec = compile(&manifest, Vec::new(), Vec::new())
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

    #[test]
    fn only_the_environments_using_a_service_reach_it() {
        let environment = |services: &[(&str, u16)], apps: &[&str]| EnvironmentSpec {
            project: "demo".into(),
            environment: "dev".into(),
            egress: EgressPolicy::Deny,
            services: services
                .iter()
                .map(|(name, port)| (name.to_string(), *port))
                .collect(),
            routes: BTreeMap::new(),
            apps: apps
                .iter()
                .map(|name| (name.to_string(), app("x").spec))
                .collect(),
            runners: BTreeMap::new(),
            metrics: BTreeMap::new(),
            scales: BTreeMap::new(),
        };
        let environments = BTreeMap::from([
            ("one".to_string(), environment(&[("db", 5432)], &["api"])),
            ("two".to_string(), environment(&[], &["api"])),
            (PLATFORM_NAMESPACE.to_string(), environment(&[], &["db"])),
        ]);
        let ip = |last| Ipv4Addr::new(10, 245, 0, last);
        let addresses = BTreeMap::from([
            (("one".to_string(), "api".to_string()), ip(2)),
            (("two".to_string(), "api".to_string()), ip(3)),
            ((PLATFORM_NAMESPACE.to_string(), "db".to_string()), ip(4)),
        ]);
        let policy = |namespace, app| policy(namespace, app, &environments, &addresses, ip(1));
        assert_eq!(
            policy(PLATFORM_NAMESPACE, "db").clients,
            BTreeMap::from([(5432, vec![ip(2)])])
        );
        assert_eq!(
            policy("one", "api").services,
            [SocketAddrV4::new(ip(4), 5432)]
        );
        assert!(policy("two", "api").services.is_empty());
        let shared = BTreeMap::from([("api", ip(9))]);
        let own = visible("one", &environments["one"], &addresses, &shared).next();
        assert_eq!(own, Some(("one", "api", ip(9))));
        let names = |namespace: &'static str| {
            visible(namespace, &environments[namespace], &addresses, &shared)
                .map(|(_, app, _)| app.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(names("one"), ["api", "db"]);
        assert_eq!(names("two"), ["api"]);
    }

    #[test]
    fn a_service_of_the_mac_opens_its_port_and_nothing_else() {
        let environment = |services: &[(&str, u16)], apps: &[(&str, bool)]| EnvironmentSpec {
            project: "demo".into(),
            environment: "dev".into(),
            egress: EgressPolicy::Deny,
            services: services
                .iter()
                .map(|(name, port)| (name.to_string(), *port))
                .collect(),
            routes: BTreeMap::new(),
            apps: apps
                .iter()
                .map(|(name, on_mac)| {
                    let mut spec = app("x").spec;
                    spec.service = on_mac.then_some(Service::Postgres);
                    (name.to_string(), spec)
                })
                .collect(),
            runners: BTreeMap::new(),
            metrics: BTreeMap::new(),
            scales: BTreeMap::new(),
        };
        let environments = BTreeMap::from([
            (
                "one".to_string(),
                environment(&[("db", 5432)], &[("api", false)]),
            ),
            ("two".to_string(), environment(&[], &[("api", false)])),
            (
                PLATFORM_NAMESPACE.to_string(),
                environment(&[], &[("db", true), ("id", false)]),
            ),
        ]);
        let ip = |last| Ipv4Addr::new(10, 245, 0, last);
        let platform = |app: &str| (PLATFORM_NAMESPACE.to_string(), app.to_string());
        let addresses = BTreeMap::from([
            (("one".to_string(), "api".to_string()), ip(2)),
            (("two".to_string(), "api".to_string()), ip(3)),
            (platform("db"), ip(1)),
            (platform("id"), ip(4)),
        ]);
        let policy = |namespace, app| policy(namespace, app, &environments, &addresses, ip(1));
        // Its environment, then those that declare it.
        let server = policy(PLATFORM_NAMESPACE, "db");
        assert_eq!(server.clients_of(5432), [ip(4), ip(2)]);
        // A machine next to it gets this port of the Mac, not the whole Mac.
        let neighbour = policy(PLATFORM_NAMESPACE, "id");
        assert_eq!(neighbour.services, [SocketAddrV4::new(ip(1), 5432)]);
        assert_eq!(neighbour.peers, [ip(4)]);
        assert_eq!(
            policy("one", "api").services,
            [SocketAddrV4::new(ip(1), 5432)]
        );
        assert!(policy("two", "api").services.is_empty());
    }

    #[tokio::test]
    async fn a_vanished_supervisor_does_not_stop_applications() {
        let (sender, mut stop) = watch::channel(None);
        drop(sender);
        let waited = tokio::time::timeout(Duration::from_millis(50), requested(&mut stop)).await;
        assert!(waited.is_err());
        let (sender, mut stop) = watch::channel(None);
        sender.send_replace(Some(Duration::ZERO));
        requested(&mut stop).await;
    }
}
