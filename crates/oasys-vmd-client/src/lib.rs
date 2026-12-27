//! Client typé d'`oasys-vmd` (socket Unix, gRPC). Méthodes 1:1 avec `proto/vmd/v1/vmd.proto`,
//! plus deux aides : `exec_sync` (exec non interactif avec délai) et `wait` (attente de sortie).

mod error;

pub use error::{Result, VmdError};
pub use oasys_cri_proto::vmd::v1 as proto;

use hyper_util::rt::TokioIo;
use proto::vmd_client::VmdClient as RawClient;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};

/// Socket par défaut du démon.
pub const DEFAULT_SOCKET: &str = "/var/run/oasys/vmd.sock";

/// Part fixe du surcoût mémoire d'une pod-vm, déclarée dans la `RuntimeClass oasys`
/// (`overhead.podFixed`). Mesurée dans l'invité (ADR-004) : ~45 MiB que le noyau ne rend pas
/// disponibles (`MemTotal`) et ~50 MiB occupés par le noyau, vminitd et l'initfs au repos.
pub const POD_VM_FIXED_OVERHEAD_MIB: u64 = 112;

/// Surcoût mémoire d'une pod-vm pour `pod_mib` MiB demandés par le pod : la part fixe, plus un
/// huitième pour ce qui croît avec la taille de la VM (tables de pages, structures du noyau, cache
/// de l'initfs). Sans lui, le conteneur n'a pas sa limite à disposition et, sans swap, le noyau
/// évince en boucle les pages de son exécutable (blocage silencieux, sans OOM).
pub fn pod_vm_overhead_mib(pod_mib: u64) -> u64 {
    POD_VM_FIXED_OVERHEAD_MIB + pod_mib.div_ceil(8)
}

/// Sorties d'un exec non interactif.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Canaux d'un exec interactif : envoyer des `ExecChunk` (stdin/resize/close_stdin),
/// recevoir stdout/stderr puis `exit`.
pub struct ExecStream {
    pub input: mpsc::Sender<proto::ExecChunk>,
    pub output: tonic::Streaming<proto::ExecChunk>,
}

/// Canaux d'un port-forward : octets dans les deux sens.
pub struct PortForwardStream {
    pub input: mpsc::Sender<proto::PortForwardChunk>,
    pub output: tonic::Streaming<proto::PortForwardChunk>,
}

/// Client clonable (le canal tonic est multiplexé).
#[derive(Clone)]
pub struct VmdClient {
    inner: RawClient<Channel>,
    socket: PathBuf,
}

impl VmdClient {
    /// Connexion au socket Unix `path` (le schéma HTTP de l'URI est ignoré par le connecteur).
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self> {
        let socket = path.as_ref().to_path_buf();
        let connector_path = socket.clone();
        let channel = Endpoint::from_static("http://oasys-vmd.local")
            .connect_timeout(Duration::from_secs(5))
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let path = connector_path.clone();
                async move { UnixStream::connect(path).await.map(TokioIo::new) }
            }))
            .await
            .map_err(|source| VmdError::Connect {
                path: socket.display().to_string(),
                source,
            })?;
        Ok(Self {
            inner: RawClient::new(channel),
            socket,
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub async fn version(&self) -> Result<proto::VersionResponse> {
        Ok(self
            .inner
            .clone()
            .version(proto::VersionRequest {})
            .await?
            .into_inner())
    }

    pub async fn create_vm(&self, spec: proto::VmSpec) -> Result<proto::VmInfo> {
        Ok(self.inner.clone().create_vm(spec).await?.into_inner())
    }

    pub async fn start_vm(&self, id: &str) -> Result<proto::VmInfo> {
        Ok(self
            .inner
            .clone()
            .start_vm(proto::VmRef { id: id.into() })
            .await?
            .into_inner())
    }

    pub async fn stop_vm(&self, id: &str, timeout_s: u32) -> Result<proto::VmInfo> {
        let request = proto::StopVmRequest {
            id: id.into(),
            timeout_s,
        };
        Ok(self.inner.clone().stop_vm(request).await?.into_inner())
    }

    pub async fn delete_vm(&self, id: &str) -> Result<proto::VmInfo> {
        Ok(self
            .inner
            .clone()
            .delete_vm(proto::VmRef { id: id.into() })
            .await?
            .into_inner())
    }

    pub async fn list_vms(
        &self,
        label_selector: std::collections::HashMap<String, String>,
    ) -> Result<Vec<proto::VmInfo>> {
        let request = proto::ListVmsRequest { label_selector };
        Ok(self.inner.clone().list_vms(request).await?.into_inner().vms)
    }

    pub async fn vm_stats(&self, id: &str) -> Result<proto::VmStats> {
        Ok(self
            .inner
            .clone()
            .get_vm_stats(proto::VmRef { id: id.into() })
            .await?
            .into_inner())
    }

    pub async fn build_rootfs(
        &self,
        request: proto::BuildRootfsRequest,
    ) -> Result<proto::BuildRootfsResponse> {
        Ok(self.inner.clone().build_rootfs(request).await?.into_inner())
    }

    pub async fn mount_rootfs(&self, request: proto::MountRootfsRequest) -> Result<()> {
        self.inner.clone().mount_rootfs(request).await?;
        Ok(())
    }

    pub async fn spawn(&self, spec: proto::ProcessSpec) -> Result<u32> {
        Ok(self.inner.clone().spawn(spec).await?.into_inner().pid)
    }

    pub async fn signal(&self, request: proto::SignalRequest) -> Result<()> {
        self.inner.clone().signal(request).await?;
        Ok(())
    }

    /// Attend la fin d'un processus lancé par `spawn`.
    pub async fn wait(&self, process: proto::ProcessRef) -> Result<proto::WaitEvent> {
        let mut stream = self.inner.clone().wait(process).await?.into_inner();
        match stream.next().await {
            Some(event) => Ok(event?),
            None => Err(VmdError::StreamClosed { stream: "Wait" }),
        }
    }

    pub async fn reopen_log(&self, process: proto::ProcessRef) -> Result<()> {
        self.inner.clone().reopen_log(process).await?;
        Ok(())
    }

    /// Ouvre un exec (interactif ou non). Le premier message `start` est envoyé ici.
    pub async fn exec(&self, process: proto::ProcessSpec, stdin: bool) -> Result<ExecStream> {
        let (input, receiver) = mpsc::channel(64);
        let start = proto::ExecChunk {
            kind: Some(proto::exec_chunk::Kind::Start(proto::ExecStart {
                process: Some(process),
                stdin,
            })),
        };
        input
            .send(start)
            .await
            .map_err(|_| VmdError::StreamClosed { stream: "Exec" })?;
        let output = self
            .inner
            .clone()
            .exec(ReceiverStream::new(receiver))
            .await?
            .into_inner();
        Ok(ExecStream { input, output })
    }

    /// Exec non interactif : collecte stdout/stderr jusqu'à la sortie, ou `Timeout`.
    pub async fn exec_sync(
        &self,
        process: proto::ProcessSpec,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let ExecStream { input, mut output } = self.exec(process, false).await?;
        let collect = async move {
            let mut result = ExecOutput::default();
            while let Some(chunk) = output.next().await {
                match chunk?.kind {
                    Some(proto::exec_chunk::Kind::Stdout(data)) => result.stdout.extend(data),
                    Some(proto::exec_chunk::Kind::Stderr(data)) => result.stderr.extend(data),
                    Some(proto::exec_chunk::Kind::Exit(exit)) => {
                        result.exit_code = exit.exit_code;
                        return Ok(result);
                    }
                    _ => {}
                }
            }
            Err(VmdError::StreamClosed { stream: "Exec" })
        };
        let outcome = if timeout.is_zero() {
            collect.await
        } else {
            tokio::time::timeout(timeout, collect)
                .await
                .map_err(|_| VmdError::Timeout {
                    operation: "ExecSync",
                    seconds: timeout.as_secs(),
                })?
        };
        drop(input);
        outcome
    }

    pub async fn port_forward(&self, vm_id: &str, port: u32) -> Result<PortForwardStream> {
        let (input, receiver) = mpsc::channel(64);
        let open = proto::PortForwardChunk {
            kind: Some(proto::port_forward_chunk::Kind::Open(
                proto::PortForwardOpen {
                    vm_id: vm_id.into(),
                    port,
                },
            )),
        };
        input.send(open).await.map_err(|_| VmdError::StreamClosed {
            stream: "PortForward",
        })?;
        let output = self
            .inner
            .clone()
            .port_forward(ReceiverStream::new(receiver))
            .await?
            .into_inner();
        Ok(PortForwardStream { input, output })
    }

    pub async fn configure_network(&self, request: proto::ConfigureNetworkRequest) -> Result<()> {
        self.inner.clone().configure_network(request).await?;
        Ok(())
    }

    pub async fn relay_vsock(&self, request: proto::RelayVsockRequest) -> Result<()> {
        self.inner.clone().relay_vsock(request).await?;
        Ok(())
    }
}
