//! The reserved environment of the services shared by every project, and how to talk to them.

use super::exec::exec;
use super::postgres::timestamp;
use super::process::{Place, Service};
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::{Layout, Phase, app_key, remove};
use super::{NativeEngine, Until, postgres, sso, valkey};
use crate::config::EgressPolicy;
use crate::kube_client::ExecOutput;
use crate::platform::PLATFORM_NAMESPACE;
use crate::provision::{Backend, BackendShell};
use anyhow::{Context, Result, bail};
use oasys_vmd_client::VmdClient;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;

/// Name of the application running a backend.
fn app(backend: Backend) -> &'static str {
    match backend {
        Backend::Postgres => postgres::APP,
        Backend::Valkey => valkey::APP,
    }
}

impl NativeEngine<'_> {
    /// Starts services, or brings them up to date, and waits until they answer. No other project
    /// changes the shared environment, which `services` receives, before the end.
    pub(super) fn start_services(
        &self,
        services: impl FnOnce(&BTreeMap<String, AppSpec>) -> Result<BTreeMap<String, AppSpec>>,
    ) -> Result<()> {
        self.layout.ensure()?;
        // Two projects applied together must not forget each other's services.
        let lock = File::create(self.layout.daemons.dir("run").join("platform.lock"))?;
        if lock.try_lock().is_err() {
            println!("  un autre projet démarre des services partagés, attente…");
            lock.lock().context("verrou des services partagés")?;
        }
        let mut platform = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .unwrap_or_else(|| EnvironmentSpec {
                project: "oasys".into(),
                environment: "platform".into(),
                egress: EgressPolicy::Deny,
                services: BTreeMap::new(),
                routes: BTreeMap::new(),
                apps: BTreeMap::new(),
                runners: BTreeMap::new(),
                metrics: BTreeMap::new(),
                scales: BTreeMap::new(),
            });
        let services = services(&platform.apps)?;
        for service in Service::ALL {
            let on_mac = |app: &&AppSpec| app.service.is_some();
            let Some(server) = services.get(service.app()).filter(on_mac) else {
                continue;
            };
            Place::new(&self.layout, service).ensure_installed()?;
            if platform
                .apps
                .get(service.app())
                .is_some_and(|app| on_mac(&app))
            {
                continue;
            }
            let moved = match service {
                Service::Postgres => self.move_postgres(&platform, server)?,
                Service::Valkey => self.move_valkey(&platform, server)?,
                // Neither its data, in PostgreSQL, nor old figures have to move.
                Service::Perses | Service::PocketId | Service::Prometheus => false,
            };
            if moved {
                // At once: a problem with the next service does not bring this one back.
                platform.apps.insert(service.app().into(), server.clone());
                let names = BTreeSet::from([service.app().to_string()]);
                self.converge(PLATFORM_NAMESPACE, &platform, &names, Until::Ready)?;
            }
        }
        let names = services.keys().cloned().collect();
        platform.apps.extend(services);
        if sso::in_gateway(&platform.apps) {
            platform
                .apps
                .retain(|name, _| ![sso::DEX, sso::PROXY].contains(&name.as_str()));
        }
        platform.routes = sso::routes(&platform.apps);
        self.converge(PLATFORM_NAMESPACE, &platform, &names, Until::Ready)
    }

    /// Moves a service from its machine to the Mac, if it has one with data. `copy` fills a new
    /// data directory, which then takes its place at once, and says what to tell. Whatever fails
    /// before, the machine goes on with its data once `reopen` has let its clients in again.
    pub(super) fn leave_machine(
        &self,
        platform: &EnvironmentSpec,
        service: Service,
        copy: impl FnOnce(&Place) -> Result<String>,
        reopen: impl FnOnce() -> Result<()>,
    ) -> Result<bool> {
        let (place, draft) = (
            Place::new(&self.layout, service),
            Place::draft(&self.layout, service),
        );
        let app = service.app();
        let disk = self.layout.app_data(PLATFORM_NAMESPACE, app);
        if !disk.exists() {
            return Ok(false);
        }
        if !platform.apps.contains_key(app) {
            bail!(
                "{} contient des données, mais aucun serveur ne les ouvre plus",
                disk.display()
            );
        }
        place.ensure_installed()?;
        println!("  {app} quitte sa VM pour le Mac, les applications attendent leurs données…");
        let names = BTreeSet::from([app.to_string()]);
        self.converge(PLATFORM_NAMESPACE, platform, &names, Until::Ready)?;
        let runtime = Runtime::new().context("runtime Tokio")?;
        runtime.block_on(draft.stop())?;
        remove(fs::remove_dir_all(&draft.data))?;
        let copied = copy(&draft);
        // Before anything else: the data must not move while the server uses it.
        let stopped = runtime
            .block_on(draft.stop())
            .and_then(|()| remove(fs::remove_dir_all(&draft.run)));
        let result = copied.and_then(|told| {
            stopped?;
            if place.data.exists() {
                // An older Oasys went back to the machine, whose data has moved on since.
                runtime.block_on(place.stop())?;
                let now = timestamp(OffsetDateTime::now_utc());
                let aside = place.data.with_extension(now);
                fs::rename(&place.data, &aside)?;
                println!("  données précédentes gardées dans {}", aside.display());
            }
            fs::rename(&draft.data, &place.data)?;
            Ok(told)
        });
        match result {
            Ok(told) => {
                println!("  {told}");
                println!("  l'ancien disque reste dans {}", disk.display());
                Ok(true)
            }
            Err(error) => {
                if let Err(error) = reopen() {
                    eprintln!("réouverture de {app} dans sa VM impossible : {error:#}");
                }
                if draft.running().is_none() {
                    remove(fs::remove_dir_all(&draft.data))?;
                }
                Err(error.context(format!("{app} reste dans sa VM")))
            }
        }
    }
}

/// Runs the clients of a service: inside its machine, or on the Mac when it runs there.
pub struct Shell<'a> {
    layout: &'a Layout,
    /// A server that no environment declares yet.
    draft: Option<Place>,
    pub(super) runtime: Runtime,
}

impl<'a> Shell<'a> {
    pub fn new(layout: &'a Layout) -> Result<Self> {
        Ok(Self {
            layout,
            draft: None,
            runtime: Runtime::new().context("runtime Tokio")?,
        })
    }

    /// Talks to this server, whatever the environment says.
    pub fn to(layout: &'a Layout, place: Place) -> Result<Self> {
        Ok(Self {
            draft: Some(place),
            ..Self::new(layout)?
        })
    }

    /// Where the service runs on the Mac, `None` when it has a machine.
    pub fn place(&self, backend: Backend) -> Result<Option<Place>> {
        if self.draft.is_some() {
            return Ok(self.draft.clone());
        }
        let service = self
            .layout
            .environment(PLATFORM_NAMESPACE)?
            .and_then(|platform| platform.apps.get(app(backend))?.service);
        Ok(service.map(|service| Place::new(self.layout, service)))
    }

    pub fn is_ready(&self, backend: Backend) -> Result<bool> {
        let key = app_key(PLATFORM_NAMESPACE, app(backend));
        Ok(self
            .layout
            .status()?
            .and_then(|mut status| status.apps.remove(&key))
            .is_some_and(|app| app.phase == Phase::Ready))
    }

    /// Exit code and standard error of a command.
    pub fn exec(
        &self,
        backend: Backend,
        args: &[String],
        stdin: impl AsyncRead + Unpin,
        stdout: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(i32, String)> {
        self.runtime
            .block_on(self.exec_async(backend, args, stdin, stdout))
    }

    async fn exec_async(
        &self,
        backend: Backend,
        args: &[String],
        stdin: impl AsyncRead + Unpin,
        stdout: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(i32, String)> {
        if let Some(place) = self.place(backend)? {
            return place.exec(args, stdin, stdout).await;
        }
        let vmd = VmdClient::connect(self.layout.vmd_socket()).await?;
        let machine = app_key(PLATFORM_NAMESPACE, app(backend));
        let environment = match backend {
            Backend::Postgres => vec![
                postgres::MACHINE_PATH.into(),
                postgres::MACHINE_TMPDIR.into(),
            ],
            Backend::Valkey => vec![valkey::MACHINE_PATH.into()],
        };
        exec(&vmd, &machine, args, &environment, stdin, stdout).await
    }
}

impl BackendShell for Shell<'_> {
    fn ready_instance(&self, backend: Backend) -> Result<Option<String>> {
        Ok(self
            .is_ready(backend)?
            .then(|| app_key(PLATFORM_NAMESPACE, app(backend))))
    }

    fn local_port(&self, backend: Backend, port: u16) -> Result<u16> {
        match self.place(backend)? {
            Some(place) if self.is_ready(backend)? => place.port(),
            _ => Ok(port),
        }
    }

    fn run(
        &self,
        backend: Backend,
        _instance: &str,
        command: &[String],
        script: &str,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let mut stdout = Vec::new();
        let (code, stderr) = self.runtime.block_on(async {
            let run = self.exec_async(backend, command, script.as_bytes(), &mut stdout);
            tokio::time::timeout(timeout, run)
                .await
                .with_context(|| format!("pas de réponse en {} s", timeout.as_secs()))?
        })?;
        Ok(ExecOutput {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr,
            failure: (code != 0).then(|| format!("code de sortie {code}")),
        })
    }
}
