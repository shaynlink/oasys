//! Implémentation gRPC de `oasys.guest.v1.GuestAgent`.

use crate::firewall::Firewall;
use crate::process::{Input, ProcessTable};
use crate::stats::Stats;
use crate::{AgentError, network};
use futures::StreamExt;
use oasys_cri_proto::guest::v1 as agent;
use std::pin::Pin;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

type EventStream = Pin<Box<dyn futures::Stream<Item = Result<agent::ProcessEvent, Status>> + Send>>;

pub struct AgentService {
    /// Interface du pod (macOS : périphérique `en0` ; Windows : nom `Ethernet`).
    interface: String,
    processes: ProcessTable,
    firewall: Firewall,
    stats: Stats,
    /// Runtime Darwin : l'agent partage le réseau de l'hôte et ne doit jamais le modifier.
    host_network: bool,
}

impl AgentService {
    /// Agent d'une VM : il configure le réseau et le pare-feu de l'invité.
    pub fn new(interface: impl Into<String>, stats: Stats) -> Self {
        let interface = interface.into();
        Self {
            firewall: Firewall::new(interface.clone()),
            interface,
            processes: ProcessTable::new(),
            stats,
            host_network: false,
        }
    }

    /// Agent du runtime Darwin sur l'hôte : processus confinés, réseau de l'hôte intouché.
    pub fn host(processes: ProcessTable, stats: Stats) -> Self {
        Self {
            firewall: Firewall::new(String::new()),
            interface: String::new(),
            processes,
            stats,
            host_network: true,
        }
    }

    fn guest_network(&self) -> Result<(), Status> {
        if self.host_network {
            return Err(
                AgentError::Unsupported("réseau sur le runtime Darwin (réseau de l'hôte)").into(),
            );
        }
        Ok(())
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AgentError> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(Status::from)
}

#[tonic::async_trait]
impl agent::guest_agent_server::GuestAgent for AgentService {
    type RunStream = EventStream;
    type ExecStream = EventStream;

    async fn info(&self, _: Request<agent::Empty>) -> Result<Response<agent::AgentInfo>, Status> {
        Ok(Response::new(agent::AgentInfo {
            os: std::env::consts::OS.into(),
            os_version: sysinfo::System::long_os_version().unwrap_or_default(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            hostname: sysinfo::System::host_name().unwrap_or_default(),
        }))
    }

    async fn configure_network(
        &self,
        request: Request<agent::NetworkConfig>,
    ) -> Result<Response<agent::Empty>, Status> {
        self.guest_network()?;
        let (interface, config) = (self.interface.clone(), request.into_inner());
        blocking(move || network::configure(&interface, &config)).await?;
        Ok(Response::new(agent::Empty {}))
    }

    async fn apply_firewall(
        &self,
        request: Request<agent::FirewallRules>,
    ) -> Result<Response<agent::Empty>, Status> {
        self.guest_network()?;
        self.firewall.apply(&request.into_inner())?;
        Ok(Response::new(agent::Empty {}))
    }

    async fn mkdir(
        &self,
        request: Request<agent::MkdirRequest>,
    ) -> Result<Response<agent::Empty>, Status> {
        let path = request.into_inner().path;
        if path.is_empty() {
            return Err(AgentError::InvalidArgument("chemin vide".into()).into());
        }
        tokio::fs::create_dir_all(&path)
            .await
            .map_err(AgentError::from)?;
        Ok(Response::new(agent::Empty {}))
    }

    async fn run(
        &self,
        request: Request<agent::RunRequest>,
    ) -> Result<Response<Self::RunStream>, Status> {
        let spec = request
            .into_inner()
            .spec
            .ok_or_else(|| Status::invalid_argument("spec requis"))?;
        let (events, stream) = mpsc::channel(64);
        self.processes.launch(spec, events, None)?;
        Ok(Response::new(Box::pin(ReceiverStream::new(stream))))
    }

    async fn signal(
        &self,
        request: Request<agent::SignalRequest>,
    ) -> Result<Response<agent::Empty>, Status> {
        let request = request.into_inner();
        self.processes.signal(&request.process_id, request.signal)?;
        Ok(Response::new(agent::Empty {}))
    }

    async fn exec(
        &self,
        request: Request<Streaming<agent::ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        use agent::exec_input::Kind;
        let mut inbound = request.into_inner();
        let Some(Kind::Start(spec)) = inbound.next().await.transpose()?.and_then(|m| m.kind) else {
            return Err(Status::invalid_argument(
                "le premier message d'Exec doit être start",
            ));
        };
        let (events, stream) = mpsc::channel(64);
        let (input, input_rx) = mpsc::channel(64);
        self.processes.launch(spec, events, Some(input_rx))?;
        tokio::spawn(async move {
            while let Some(Ok(message)) = inbound.next().await {
                let forwarded = match message.kind {
                    Some(Kind::Stdin(bytes)) => Input::Stdin(bytes),
                    Some(Kind::Resize(size)) => Input::Resize {
                        width: u16::try_from(size.width).unwrap_or(u16::MAX),
                        height: u16::try_from(size.height).unwrap_or(u16::MAX),
                    },
                    Some(Kind::CloseStdin(true)) => Input::CloseStdin,
                    _ => continue,
                };
                if input.send(forwarded).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(stream))))
    }

    async fn stats(&self, _: Request<agent::Empty>) -> Result<Response<agent::GuestStats>, Status> {
        Ok(Response::new(self.stats.snapshot()))
    }
}
