//! GitHub Actions runners: one machine per job, started when GitHub announces the job and deleted
//! with it. The pool of a runner decides which machines must exist; the supervisor runs them.

use super::github::{Credentials, GitHub, Message, Session, refusal};
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::{Layout, RunnerStatus};
use crate::ci_runners::{LINUX_RUNNER_IMAGE, RUNNER_VERSION};
use crate::config::{DevCacheConfig, RunnerConfig, RunnerMode};
use crate::services::random_secret;
use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Ceilings of a job, as generous as the machines of GitHub: what it does not use stays with macOS.
const CPUS: u32 = 4;
const MEMORY_MIB: u64 = 8192;
const TICK: Duration = Duration::from_secs(1);
const MIN_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(300);
/// Leaving is a courtesy to GitHub: it must not hold the supervisor back.
const GOODBYE: Duration = Duration::from_secs(5);
const CLOSE_ATTEMPTS: u32 = 3;
const JIT_CONFIG: &str = "ACTIONS_RUNNER_INPUT_JITCONFIG";
const WORK: &str = "/home/runner/_work";

/// The official image has dockerd and sudo, but neither a cgroup of its own for the containers nor
/// anyone to start it. An image without them still runs the jobs that do not use Docker.
const START: &str = r#"set -eu
if command -v dockerd >/dev/null && command -v sudo >/dev/null; then
  sudo -n /bin/sh -eu -c '
    chown "$1:$2" "$3"
    echo 1 > /proc/sys/net/ipv4/ip_forward
    cd /sys/fs/cgroup
    mkdir -p init
    for pid in $(cat cgroup.procs); do echo "$pid" > init/cgroup.procs 2>/dev/null || true; done
    sed "s/ / +/g; s/^/+/" cgroup.controllers > cgroup.subtree_control
    exec dockerd --firewall-backend=nftables --group "$2" >/var/log/dockerd.log 2>&1 </dev/null
  ' oasys "$(id -u)" "$(id -g)" "$OASYS_WORK" &
  for _ in $(seq 60); do
    docker version >/dev/null 2>&1 && break
    sleep 0.5
  done
  if ! docker version >/dev/null 2>&1; then
    echo "Docker ne démarre pas :" >&2
    sudo -n tail -n 20 /var/log/dockerd.log >&2
    exit 1
  fi
elif command -v sudo >/dev/null; then
  sudo -n chown "$(id -u):$(id -g)" "$OASYS_WORK"
fi
exec /home/runner/run.sh
"#;

/// Contains the credentials of GitHub, as `EnvironmentSpec` contains secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSpec {
    pub github_url: String,
    pub credentials: Credentials,
    pub image: String,
    pub min: u32,
    pub max: u32,
}

impl RunnerSpec {
    pub fn compile(
        runner: &RunnerConfig,
        secrets: &BTreeMap<String, BTreeMap<String, String>>,
    ) -> Result<Self> {
        let secret = &runner.secret;
        let values = secrets.get(secret).with_context(|| {
            format!(
                "secret {secret} absent du manifeste : déclare secret \"{secret}\" avec \
                 from_env_file et keys = [\"github_token\"]"
            )
        })?;
        Ok(Self {
            github_url: runner.github_url.trim_end_matches('/').into(),
            credentials: Credentials::from_secret(values)
                .with_context(|| format!("secret {secret}"))?,
            image: runner
                .image
                .clone()
                .unwrap_or_else(|| format!("{LINUX_RUNNER_IMAGE}:{RUNNER_VERSION}")),
            min: runner.min,
            max: runner.max,
        })
    }

    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_vec(self).expect("a specification always serializes to JSON");
        hex::encode(Sha256::digest(json))
    }

    fn machine(&self, jit_config: String) -> AppSpec {
        let host = std::thread::available_parallelism().map_or(CPUS, |n| n.get() as u32);
        let cache = |name: &str, path: &str| DevCacheConfig {
            name: name.into(),
            mount_path: path.into(),
        };
        AppSpec {
            image: self.image.clone(),
            command: vec!["/bin/bash".into(), "-c".into(), START.into()],
            args: Vec::new(),
            env: BTreeMap::from([("OASYS_WORK".into(), WORK.into())]),
            secrets: BTreeMap::from([(
                "github".into(),
                BTreeMap::from([(JIT_CONFIG.into(), jit_config)]),
            )]),
            env_from: vec!["github".into()],
            cpus: CPUS.min(host),
            memory_mib: MEMORY_MIB,
            readiness: None,
            workspace: false,
            // The disk of the image is small, and Docker needs one that is not an overlay.
            caches: vec![cache("docker", "/var/lib/docker"), cache("work", WORK)],
            data: None,
            files: BTreeMap::new(),
            job: true,
            root: false,
            service: None,
            mac: None,
        }
    }
}

/// Why this engine cannot run a runner, if it cannot.
pub fn unsupported(runner: &RunnerConfig) -> Option<String> {
    let mode = match runner.mode {
        RunnerMode::LinuxDind => return None,
        RunnerMode::LinuxKubernetes => "linux-kubernetes",
        RunnerMode::Macos => "macos",
        RunnerMode::Windows => "windows",
        RunnerMode::Darwin => "darwin",
    };
    Some(format!("runner {} : mode {mode}", runner.name))
}

/// How the machine of a job ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum End {
    Done,
    /// Without having been able to take a job, most of the time.
    Failed(String),
}

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    /// Identifier at GitHub.
    runner: i64,
    /// Fingerprint of the runner's specification it was created from.
    origin: String,
    spec: AppSpec,
    end: Option<End>,
}

/// What must survive the supervisor: the jobs that go on without it, and what to clean at GitHub.
#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub spec: RunnerSpec,
    /// Whether the scale set has been listened to, and is therefore ours to delete.
    owned: bool,
    jobs: BTreeMap<String, Job>,
}

impl Record {
    pub fn new(spec: RunnerSpec) -> Self {
        Self {
            spec,
            owned: false,
            jobs: BTreeMap::new(),
        }
    }

    pub fn with(self, spec: RunnerSpec) -> Self {
        Self { spec, ..self }
    }
}

/// What the supervisor asks of a pool.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Run,
    /// Stop listening. The jobs go on, and another pool takes them back.
    Pause,
    /// The runner is not declared any more: stop its machines, and forget it at GitHub.
    Close,
}

/// A runner and its machines, shared between its task and the supervisor.
#[derive(Clone)]
pub struct Pool {
    pub namespace: String,
    pub name: String,
    layout: Layout,
    record: Arc<Mutex<Record>>,
    status: Arc<Mutex<RunnerStatus>>,
}

fn locked<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pool {
    pub fn new(layout: &Layout, namespace: &str, name: &str, record: Record) -> Self {
        let status = RunnerStatus {
            namespace: namespace.into(),
            runner: name.into(),
            fingerprint: record.spec.fingerprint(),
            ..Default::default()
        };
        Self {
            namespace: namespace.into(),
            name: name.into(),
            layout: layout.clone(),
            record: Arc::new(Mutex::new(record)),
            status: Arc::new(Mutex::new(status)),
        }
    }

    pub fn spec(&self) -> RunnerSpec {
        locked(&self.record).spec.clone()
    }

    pub fn status(&self) -> RunnerStatus {
        locked(&self.status).clone()
    }

    /// Changes the record, and writes it before anyone acts on it.
    fn update<T>(&self, change: impl FnOnce(&mut Record) -> T) -> Result<T> {
        let mut record = locked(&self.record);
        let result = change(&mut record);
        self.layout
            .write_runner(&self.namespace, &self.name, &record)?;
        Ok(result)
    }

    /// Machines that must exist.
    pub fn machines(&self) -> Vec<(String, AppSpec)> {
        locked(&self.record)
            .jobs
            .iter()
            .filter(|(_, job)| job.end.is_none())
            .map(|(name, job)| (name.clone(), job.spec.clone()))
            .collect()
    }

    /// The machine of a job is over. Its first end is the one that counts.
    pub fn end(&self, job: &str, end: End) -> Result<()> {
        self.update(|record| {
            if let Some(job) = record.jobs.get_mut(job) {
                job.end.get_or_insert(end);
            }
        })
    }

    /// Follows GitHub until told otherwise.
    pub async fn run(self, mut order: watch::Receiver<Order>) {
        let mut retry = MIN_RETRY;
        let mut listener = Listener::new(self.clone());
        while *order.borrow_and_update() == Order::Run {
            let started = Instant::now();
            let Err(error) = listener.serve(&mut order).await else {
                continue;
            };
            if started.elapsed() > MAX_RETRY {
                retry = MIN_RETRY;
            }
            self.report(format!("{error:#}"));
            tokio::select! {
                _ = order.changed() => {}
                () = tokio::time::sleep(retry) => {}
            }
            retry = (retry * 2).min(MAX_RETRY);
        }
        if *order.borrow() == Order::Close
            && let Err(error) = self.close().await
        {
            eprintln!("{}.{} : {error:#}", self.namespace, self.name);
        }
    }

    fn report(&self, problem: String) {
        let mut status = locked(&self.status);
        status.connected = false;
        if status.problem.as_ref() != Some(&problem) {
            eprintln!("{}.{} : {problem}", self.namespace, self.name);
            status.problem = Some(problem);
        }
    }

    async fn close(&self) -> Result<()> {
        let record = self.update(|record| {
            for job in record.jobs.values_mut() {
                job.end.get_or_insert(End::Done);
            }
            record.clone()
        })?;
        let mut result = Ok(());
        if record.owned {
            for attempt in 0..CLOSE_ATTEMPTS {
                if attempt > 0 {
                    tokio::time::sleep(MIN_RETRY).await;
                }
                result = self.forget(&record).await;
                if result.is_ok() {
                    break;
                }
            }
        }
        // Even after a failure: a runner that GitHub cannot reach any more expires by itself.
        self.layout.remove_runner(&self.namespace, &self.name)?;
        result.context("le runner reste inscrit chez GitHub, à supprimer dans Settings > Actions")
    }

    async fn forget(&self, record: &Record) -> Result<()> {
        let mut github = GitHub::new(&record.spec.github_url, record.spec.credentials.clone())?;
        for job in record.jobs.values() {
            match github.remove_runner(job.runner).await {
                // It was running a job: GitHub finds out by itself that the machine is gone.
                Err(error) if refusal(&error).is_none() => return Err(error),
                _ => {}
            }
        }
        github.delete_scale_set(&self.name).await
    }
}

/// The side of a pool that talks to GitHub.
struct Listener {
    pool: Pool,
    /// Runners known to have a job.
    busy: BTreeSet<String>,
    /// Runners whose job is over, until their machine stops.
    leaving: BTreeSet<String>,
    /// Machines that failed in a row, and when to try another one.
    failures: u32,
    next: Instant,
}

impl Listener {
    fn new(pool: Pool) -> Self {
        Self {
            pool,
            busy: BTreeSet::new(),
            leaving: BTreeSet::new(),
            failures: 0,
            next: Instant::now(),
        }
    }

    /// Returns when the order changes.
    async fn serve(&mut self, order: &mut watch::Receiver<Order>) -> Result<()> {
        let spec = self.pool.spec();
        let mut github = GitHub::new(&spec.github_url, spec.credentials.clone())?;
        self.listen(&mut github, &spec, order).await
    }

    async fn listen(
        &mut self,
        github: &mut GitHub,
        spec: &RunnerSpec,
        order: &mut watch::Receiver<Order>,
    ) -> Result<()> {
        let scale_set = github.scale_set(&self.pool.name).await?;
        let owner = format!("oasys-{}", self.pool.namespace);
        let mut session = match github.open_session(scale_set, &owner).await {
            Err(error) if refusal(&error) == Some(StatusCode::CONFLICT) => bail!(
                "un autre Oasys écoute déjà ce runner, ou le précédent s'est arrêté brutalement : \
                 GitHub garde sa place quelques minutes"
            ),
            session => session?,
        };
        let result = match self.pool.update(|record| record.owned = true) {
            Ok(()) => {
                self.follow(github, spec, scale_set, &mut session, order)
                    .await
            }
            Err(error) => Err(error),
        };
        // Otherwise GitHub would refuse the next session for a while.
        let goodbye = github.close_session(scale_set, &session);
        match tokio::time::timeout(GOODBYE, goodbye).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("{} : {error:#}", self.pool.name),
            Err(_) => eprintln!("{} : GitHub ne répond pas", self.pool.name),
        }
        result
    }

    async fn follow(
        &mut self,
        github: &mut GitHub,
        spec: &RunnerSpec,
        scale_set: i64,
        session: &mut Session,
        order: &mut watch::Receiver<Order>,
    ) -> Result<()> {
        let mut assigned = session.assigned();
        let mut last = 0;
        let mut poll = Box::pin(github.next_message(session, last, spec.max));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                changed = order.changed() => {
                    changed.context("superviseur arrêté")?;
                    if *order.borrow_and_update() != Order::Run {
                        return Ok(());
                    }
                }
                _ = tick.tick() => {}
                message = &mut poll => {
                    match message {
                        Ok(Some(message)) => {
                            assigned = message.assigned.unwrap_or(assigned);
                            last = message.id;
                            match self.handle(github, scale_set, session, message).await {
                                Err(error) if refusal(&error) == Some(StatusCode::UNAUTHORIZED) => {
                                    // The message comes back, and nothing was lost.
                                    github.refresh_session(scale_set, session).await?;
                                    last = 0;
                                }
                                result => result?,
                            }
                        }
                        Ok(None) => {}
                        Err(error) if refusal(&error) == Some(StatusCode::UNAUTHORIZED) => {
                            github.refresh_session(scale_set, session).await?;
                        }
                        Err(error) => return Err(error),
                    }
                    poll = Box::pin(github.next_message(session, last, spec.max));
                }
            }
            self.scale(github, spec, scale_set, assigned).await?;
        }
    }

    async fn handle(
        &mut self,
        github: &mut GitHub,
        scale_set: i64,
        session: &Session,
        message: Message,
    ) -> Result<()> {
        if !message.available.is_empty() {
            github
                .acquire(scale_set, session, &message.available)
                .await?;
        }
        self.busy.extend(message.started);
        self.leaving.extend(message.completed);
        github.delete_message(session, message.id).await
    }

    /// Brings the number of machines closer to the number of jobs.
    async fn scale(
        &mut self,
        github: &mut GitHub,
        spec: &RunnerSpec,
        scale_set: i64,
        assigned: u32,
    ) -> Result<()> {
        let jobs = locked(&self.pool.record).jobs.clone();
        let origin = spec.fingerprint();
        let mut active = Vec::new();
        let mut last_failure = None;
        for (name, job) in jobs {
            let Some(end) = job.end else {
                active.push((name, job.runner, job.origin == origin));
                continue;
            };
            match github.remove_runner(job.runner).await {
                Err(error) if refusal(&error).is_none() => return Err(error),
                _ => {}
            }
            self.busy.remove(&name);
            self.leaving.remove(&name);
            self.pool.update(|record| record.jobs.remove(&name))?;
            match end {
                End::Done => self.failures = 0,
                End::Failed(reason) => {
                    self.failures += 1;
                    let delay = MIN_RETRY * 2_u32.pow(self.failures.min(6) - 1);
                    self.next = Instant::now() + delay.min(MAX_RETRY);
                    last_failure = Some(reason);
                }
            }
        }
        let wanted = spec.max.min(spec.min.saturating_add(assigned)) as usize;
        // First those of a previous version of the manifest.
        active.sort_by_key(|(_, _, current)| *current);
        // Those that stop by themselves still take up room, but no job counts on them any more.
        let (leaving, active) = active
            .into_iter()
            .partition::<Vec<_>, _>(|(name, ..)| self.leaving.contains(name));
        let mut left = active.len();
        for (name, runner, current) in active {
            if (current && left <= wanted) || self.busy.contains(&name) {
                continue;
            }
            match github.remove_runner(runner).await {
                Ok(()) => {
                    self.pool.end(&name, End::Done)?;
                    left -= 1;
                }
                // It has just taken a job.
                Err(error) if refusal(&error).is_some() => {
                    self.busy.insert(name);
                }
                Err(error) => return Err(error),
            }
        }
        let room = (spec.max as usize).saturating_sub(leaving.len());
        while left < wanted.min(room) && Instant::now() >= self.next {
            let suffix = random_secret(6).to_ascii_lowercase();
            let name = format!("{}-{suffix}", self.pool.name);
            let registration = github.register(scale_set, &name).await?;
            let job = Job {
                runner: registration.id,
                origin: origin.clone(),
                spec: spec.machine(registration.jit_config),
                end: None,
            };
            self.pool.update(|record| record.jobs.insert(name, job))?;
            left += 1;
        }
        let mut status = locked(&self.pool.status);
        status.connected = true;
        status.assigned = assigned;
        status.machines = (left + leaving.len()) as u32;
        if last_failure.is_some() {
            status.problem = last_failure;
        } else if self.failures == 0 {
            status.problem = None;
        }
        Ok(())
    }
}

/// Runners every environment wants, by namespace and name.
pub fn declared(
    environments: &BTreeMap<String, EnvironmentSpec>,
) -> BTreeMap<(String, String), RunnerSpec> {
    environments
        .iter()
        .flat_map(|(namespace, environment)| {
            environment
                .runners
                .iter()
                .map(move |(name, spec)| ((namespace.clone(), name.clone()), spec.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::github::tests::FakeGitHub;
    use super::*;
    use crate::state::OasysPaths;
    use serde_json::json;

    fn spec(min: u32, max: u32) -> RunnerSpec {
        RunnerSpec {
            github_url: "https://github.com/acme/app".into(),
            credentials: Credentials::Token("secret".into()),
            image: "example/runner".into(),
            min,
            max,
        }
    }

    fn listener(home: &tempfile::TempDir, spec: &RunnerSpec) -> Listener {
        let layout = Layout::new(&OasysPaths {
            root: home.path().into(),
        });
        layout.ensure().unwrap();
        Listener::new(Pool::new(
            &layout,
            "demo-dev",
            "ci",
            Record::new(spec.clone()),
        ))
    }

    fn names(listener: &Listener) -> Vec<String> {
        let machines = listener.pool.machines().into_iter();
        machines.map(|(name, _)| name).collect()
    }

    #[tokio::test]
    async fn one_machine_per_job_up_to_the_limit() {
        let home = tempfile::tempdir().unwrap();
        let spec = spec(0, 2);
        let mut listener = listener(&home, &spec);
        let (state, mut github) = FakeGitHub::default().start().await;
        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        assert!(names(&listener).is_empty());

        listener.scale(&mut github, &spec, 7, 3).await.unwrap();
        let running = names(&listener);
        assert_eq!(running.len(), 2);
        assert_eq!(state.lock().unwrap().runners.len(), 2);
        listener.scale(&mut github, &spec, 7, 3).await.unwrap();
        assert_eq!(names(&listener), running);

        // The first job is over: its machine makes room for the third one.
        listener.pool.end(&running[0], End::Done).unwrap();
        listener.scale(&mut github, &spec, 7, 2).await.unwrap();
        let after = names(&listener);
        assert_eq!(after.len(), 2);
        assert!(after.contains(&running[1]) && !after.contains(&running[0]));
        assert_eq!(state.lock().unwrap().runners.len(), 2);
    }

    #[tokio::test]
    async fn a_machine_that_works_is_never_stopped() {
        let home = tempfile::tempdir().unwrap();
        let spec = spec(0, 2);
        let mut listener = listener(&home, &spec);
        let (state, mut github) = FakeGitHub::default().start().await;
        listener.scale(&mut github, &spec, 7, 2).await.unwrap();
        let busy = *state.lock().unwrap().runners.keys().next().unwrap();
        state.lock().unwrap().busy.push(busy);
        let kept = state.lock().unwrap().runners[&busy].clone();

        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        assert_eq!(names(&listener), std::slice::from_ref(&kept));
        // This time, the machine that had no job is forgotten.
        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        // Not even when the manifest changes; and GitHub is not asked every second.
        let asked = state.lock().unwrap().requests.len();
        let changed = RunnerSpec {
            image: "example/other".into(),
            ..spec
        };
        listener.scale(&mut github, &changed, 7, 0).await.unwrap();
        assert_eq!(names(&listener), [kept]);
        assert_eq!(state.lock().unwrap().requests.len(), asked);
    }

    #[tokio::test]
    async fn a_machine_about_to_stop_does_not_push_a_new_one_out() {
        let home = tempfile::tempdir().unwrap();
        let spec = spec(0, 2);
        let mut listener = listener(&home, &spec);
        let (_state, mut github) = FakeGitHub::default().start().await;
        listener.scale(&mut github, &spec, 7, 2).await.unwrap();
        let machines = names(&listener);
        listener.leaving.insert(machines[0].clone());
        // One job left for the other machine, then a new job, for which there is no room yet.
        for assigned in [1, 2] {
            listener
                .scale(&mut github, &spec, 7, assigned)
                .await
                .unwrap();
            assert_eq!(names(&listener), machines);
        }
        listener.pool.end(&machines[0], End::Done).unwrap();
        listener.scale(&mut github, &spec, 7, 2).await.unwrap();
        assert_eq!(names(&listener).len(), 2);
        assert!(names(&listener).contains(&machines[1]));
    }

    #[tokio::test]
    async fn a_failing_machine_is_not_replaced_at_once() {
        let home = tempfile::tempdir().unwrap();
        let spec = spec(1, 1);
        let mut listener = listener(&home, &spec);
        let (_state, mut github) = FakeGitHub::default().start().await;
        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        let failure = End::Failed("terminée avec le code 1".into());
        listener.pool.end(&names(&listener)[0], failure).unwrap();
        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        assert!(names(&listener).is_empty());
        let problem = listener.pool.status().problem;
        assert_eq!(problem.as_deref(), Some("terminée avec le code 1"));
        listener.next = Instant::now();
        listener.scale(&mut github, &spec, 7, 0).await.unwrap();
        assert_eq!(names(&listener).len(), 1);
        assert!(listener.pool.status().problem.is_some());
    }

    #[tokio::test]
    async fn messages_start_machines_and_an_expired_token_is_replaced() {
        let home = tempfile::tempdir().unwrap();
        let spec = spec(0, 2);
        let mut listener = listener(&home, &spec);
        let events = json!([{"messageType": "JobAvailable", "runnerRequestId": 5}]);
        let (state, mut github) = FakeGitHub {
            expired: true,
            messages: vec![json!({
                "messageId": 1,
                "body": events.to_string(),
                "statistics": {"totalAssignedJobs": 1},
            })],
            ..Default::default()
        }
        .start()
        .await;
        let pool = listener.pool.clone();
        let (sender, mut order) = watch::channel(Order::Run);
        let task = tokio::spawn(async move {
            let result = listener.listen(&mut github, &spec, &mut order).await;
            (listener, result)
        });
        let started = async {
            while pool.machines().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap();
        sender.send_replace(Order::Pause);
        let (_, result) = task.await.unwrap();
        result.unwrap();

        let requests = state.lock().unwrap().requests.clone();
        let asked = |start: &str| requests.iter().any(|r| r.starts_with(start));
        assert!(asked("PATCH /_apis/runtime/runnerscalesets/7/sessions/s1"));
        assert!(asked("POST /_apis/runtime/runnerscalesets/7/acquirejobs"));
        assert!(asked("DELETE /queue/1"));
        assert!(asked("DELETE /_apis/runtime/runnerscalesets/7/sessions/s1"));
        // A pause leaves the job to the next supervisor.
        assert_eq!(pool.machines().len(), 1);
        let recorded = pool.layout.runners().unwrap();
        let record = &recorded[&("demo-dev".to_string(), "ci".to_string())];
        assert!(record.owned);
        assert_eq!(record.jobs.len(), 1);
    }
}
