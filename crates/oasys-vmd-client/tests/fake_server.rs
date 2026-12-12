//! Faux oasys-vmd en mémoire servi sur un socket Unix : valide le transport, les flux
//! (Wait, Exec) et la conversion des erreurs du client sans VM.

use oasys_vmd_client::{VmdClient, proto};
use proto::vmd_server::{Vmd, VmdServer};
use std::pin::Pin;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

struct Fake;

#[tonic::async_trait]
impl Vmd for Fake {
    type WaitStream = BoxStream<proto::WaitEvent>;
    type ExecStream = BoxStream<proto::ExecChunk>;
    type PortForwardStream = BoxStream<proto::PortForwardChunk>;

    async fn version(
        &self,
        _: Request<proto::VersionRequest>,
    ) -> Result<Response<proto::VersionResponse>, Status> {
        Ok(Response::new(proto::VersionResponse {
            vmd_version: "0.1.0".into(),
            containerization_version: "0.59.0".into(),
            macos_version: "test".into(),
        }))
    }
    async fn create_vm(
        &self,
        r: Request<proto::VmSpec>,
    ) -> Result<Response<proto::VmInfo>, Status> {
        Ok(Response::new(proto::VmInfo {
            spec: Some(r.into_inner()),
            state: proto::VmState::Created as i32,
            ..Default::default()
        }))
    }
    async fn start_vm(&self, _: Request<proto::VmRef>) -> Result<Response<proto::VmInfo>, Status> {
        Err(Status::not_found("vm ghost introuvable"))
    }
    async fn stop_vm(
        &self,
        _: Request<proto::StopVmRequest>,
    ) -> Result<Response<proto::VmInfo>, Status> {
        Err(Status::unimplemented("StopVm"))
    }
    async fn delete_vm(&self, _: Request<proto::VmRef>) -> Result<Response<proto::VmInfo>, Status> {
        Err(Status::unimplemented("DeleteVm"))
    }
    async fn list_vms(
        &self,
        _: Request<proto::ListVmsRequest>,
    ) -> Result<Response<proto::ListVmsResponse>, Status> {
        Ok(Response::new(proto::ListVmsResponse::default()))
    }
    async fn get_vm_stats(
        &self,
        _: Request<proto::VmRef>,
    ) -> Result<Response<proto::VmStats>, Status> {
        Err(Status::unimplemented("GetVmStats"))
    }
    async fn build_rootfs(
        &self,
        _: Request<proto::BuildRootfsRequest>,
    ) -> Result<Response<proto::BuildRootfsResponse>, Status> {
        Err(Status::unimplemented("BuildRootfs"))
    }
    async fn mount_rootfs(
        &self,
        _: Request<proto::MountRootfsRequest>,
    ) -> Result<Response<proto::Empty>, Status> {
        Err(Status::unimplemented("MountRootfs"))
    }
    async fn spawn(
        &self,
        _: Request<proto::ProcessSpec>,
    ) -> Result<Response<proto::SpawnResponse>, Status> {
        Ok(Response::new(proto::SpawnResponse { pid: 42 }))
    }
    async fn signal(
        &self,
        _: Request<proto::SignalRequest>,
    ) -> Result<Response<proto::Empty>, Status> {
        Ok(Response::new(proto::Empty {}))
    }
    async fn wait(
        &self,
        _: Request<proto::ProcessRef>,
    ) -> Result<Response<Self::WaitStream>, Status> {
        let event = proto::WaitEvent {
            exit_code: 3,
            finished_at_ns: 1,
        };
        Ok(Response::new(Box::pin(tokio_stream::once(Ok(event)))))
    }
    async fn reopen_log(
        &self,
        _: Request<proto::ProcessRef>,
    ) -> Result<Response<proto::Empty>, Status> {
        Ok(Response::new(proto::Empty {}))
    }
    async fn exec(
        &self,
        request: Request<Streaming<proto::ExecChunk>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        use proto::exec_chunk::Kind;
        let mut input = request.into_inner();
        let Some(Ok(proto::ExecChunk {
            kind: Some(Kind::Start(start)),
        })) = input.next().await
        else {
            return Err(Status::invalid_argument("start attendu"));
        };
        let args = start.process.map(|p| p.args).unwrap_or_default();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            if args.first().map(String::as_str) == Some("sleep") {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            let chunks = [
                Kind::Stdout(b"out".to_vec()),
                Kind::Stderr(b"err".to_vec()),
                Kind::Stdout(b"put".to_vec()),
                Kind::Exit(proto::WaitEvent {
                    exit_code: 7,
                    finished_at_ns: 2,
                }),
            ];
            for kind in chunks {
                if tx
                    .send(Ok(proto::ExecChunk { kind: Some(kind) }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
    async fn port_forward(
        &self,
        _: Request<Streaming<proto::PortForwardChunk>>,
    ) -> Result<Response<Self::PortForwardStream>, Status> {
        Err(Status::unimplemented("PortForward"))
    }
    async fn configure_network(
        &self,
        _: Request<proto::ConfigureNetworkRequest>,
    ) -> Result<Response<proto::Empty>, Status> {
        Err(Status::unimplemented("ConfigureNetwork"))
    }
    async fn relay_vsock(
        &self,
        _: Request<proto::RelayVsockRequest>,
    ) -> Result<Response<proto::Empty>, Status> {
        Err(Status::unimplemented("RelayVsock"))
    }
}

async fn serve() -> (tempfile::TempDir, VmdClient) {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("vmd.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(VmdServer::new(Fake))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let client = VmdClient::connect(&socket).await.expect("connect");
    (dir, client)
}

#[tokio::test]
async fn unary_calls_and_errors_round_trip() {
    let (_dir, client) = serve().await;
    assert_eq!(
        client
            .version()
            .await
            .expect("version")
            .containerization_version,
        "0.59.0"
    );
    let info = client
        .create_vm(proto::VmSpec {
            id: "pod-1".into(),
            ..Default::default()
        })
        .await
        .expect("create");
    assert_eq!(info.state, proto::VmState::Created as i32);
    let error = client.start_vm("ghost").await.expect_err("not found");
    assert!(error.is_not_found());
    assert_eq!(
        client
            .spawn(proto::ProcessSpec::default())
            .await
            .expect("spawn"),
        42
    );
}

#[tokio::test]
async fn wait_returns_the_exit_event() {
    let (_dir, client) = serve().await;
    let event = client
        .wait(proto::ProcessRef::default())
        .await
        .expect("wait");
    assert_eq!(event.exit_code, 3);
}

#[tokio::test]
async fn exec_sync_collects_streams_until_exit() {
    let (_dir, client) = serve().await;
    let output = client
        .exec_sync(
            proto::ProcessSpec {
                args: vec!["cat".into()],
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .await
        .expect("exec");
    assert_eq!(output.stdout, b"output");
    assert_eq!(output.stderr, b"err");
    assert_eq!(output.exit_code, 7);
}

#[tokio::test]
async fn exec_sync_times_out() {
    let (_dir, client) = serve().await;
    let error = client
        .exec_sync(
            proto::ProcessSpec {
                args: vec!["sleep".into()],
                ..Default::default()
            },
            Duration::from_millis(100),
        )
        .await
        .expect_err("timeout");
    assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
}

#[tokio::test]
async fn connect_to_missing_socket_fails_cleanly() {
    let error = VmdClient::connect("/nonexistent/oasys/vmd.sock")
        .await
        .err()
        .expect("error");
    assert_eq!(error.code(), tonic::Code::Unavailable);
}
