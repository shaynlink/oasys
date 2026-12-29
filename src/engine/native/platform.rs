//! The reserved environment of the services shared by every project, and how to talk to them.

use super::exec::exec;
use super::process::Place;
use super::spec::{AppSpec, EnvironmentSpec};
use super::store::{Layout, Phase, app_key};
use super::{NativeEngine, Until, postgres, sso, valkey};
use crate::config::EgressPolicy;
use crate::kube_client::ExecOutput;
use crate::platform::PLATFORM_NAMESPACE;
use crate::provision::{Backend, BackendShell};
use anyhow::{Context, Result};
use oasys_vmd_client::VmdClient;
use std::collections::BTreeMap;
use std::fs::File;
use std::time::Duration;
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
    /// changes the shared environment between the call to `services` and the end.
    pub(super) fn start_services(
        &self,
        services: impl FnOnce() -> Result<BTreeMap<String, AppSpec>>,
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
        let services = services()?;
        let on_mac = |spec: Option<&AppSpec>| spec.is_some_and(|spec| spec.service.is_some());
        if let Some(server) = services.get(postgres::APP)
            && on_mac(Some(server))
            && !on_mac(platform.apps.get(postgres::APP))
        {
            self.leave_machine(&platform, server)?;
        }
        let names = services.keys().cloned().collect();
        platform.apps.extend(services);
        platform.routes = sso::routes(&platform.apps);
        self.converge(PLATFORM_NAMESPACE, &platform, &names, Until::Ready)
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
            Backend::Valkey => vec![valkey::PATH.into()],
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
