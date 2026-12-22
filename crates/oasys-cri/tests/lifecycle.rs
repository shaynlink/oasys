//! Cycle de vie CRI complet (gRPC kubelet → oasys-cri → oasys-vmd) contre un faux oasys-vmd
//! en mémoire : sandbox, conteneur, exec, stats, arrêt, suppression, démarrage différé.

use oasys_cri::{CriConfig, CriService, Runtime};
use oasys_cri_proto::runtime::v1 as cri;
use oasys_cri_proto::runtime::v1::image_service_server::ImageServiceServer;
use oasys_cri_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use oasys_cri_proto::runtime::v1::runtime_service_server::RuntimeServiceServer;
use oasys_image::{ImageRecord, RuntimeConfig};
use oasys_vmd_client::{VmdClient, proto};
use proto::vmd_server::{Vmd, VmdServer};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Request, Response, Status, Streaming};

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;
type Reply<T> = Result<Response<T>, Status>;

#[derive(Default)]
struct FakeState {
    vms: HashMap<String, (proto::VmSpec, i32)>,
    mounted: HashSet<String>,
    /// Processus vivants : clé `vm/processus` → code de sortie publié à l'arrêt.
    processes: HashMap<String, watch::Sender<Option<i32>>>,
    /// Montages demandés pour chaque conteneur, par VM.
    mounts: HashMap<String, Vec<proto::ProcessMount>>,
}

#[derive(Clone, Default)]
struct FakeVmd(Arc<Mutex<FakeState>>);

impl FakeVmd {
    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.0.lock().expect("fake state")
    }
    fn running(&self, id: &str) -> Result<(), Status> {
        match self.state().vms.get(id) {
            Some((_, state)) if *state == proto::VmState::Running as i32 => Ok(()),
            Some(_) => Err(Status::failed_precondition(format!("vm {id} arrêtée"))),
            None => Err(Status::not_found(format!("vm {id} introuvable"))),
        }
    }
    fn info(&self, id: &str) -> Result<proto::VmInfo, Status> {
        let state = self.state();
        let (spec, vm_state) = state
            .vms
            .get(id)
            .ok_or_else(|| Status::not_found(format!("vm {id} introuvable")))?;
        Ok(proto::VmInfo {
            spec: Some(spec.clone()),
            state: *vm_state,
            ..Default::default()
        })
    }
}

#[tonic::async_trait]
impl Vmd for FakeVmd {
    type WaitStream = BoxStream<proto::WaitEvent>;
    type ExecStream = BoxStream<proto::ExecChunk>;
    type PortForwardStream = BoxStream<proto::PortForwardChunk>;

    async fn version(&self, _: Request<proto::VersionRequest>) -> Reply<proto::VersionResponse> {
        Ok(Response::new(proto::VersionResponse {
            vmd_version: "fake".into(),
            containerization_version: "0.59.0".into(),
            macos_version: "test".into(),
        }))
    }
    async fn create_vm(&self, r: Request<proto::VmSpec>) -> Reply<proto::VmInfo> {
        let spec = r.into_inner();
        for disk in &spec.disks {
            if !Path::new(&disk.host_path).is_file() {
                return Err(Status::not_found(format!(
                    "disque {} absent",
                    disk.host_path
                )));
            }
        }
        let id = spec.id.clone();
        self.state()
            .vms
            .insert(id.clone(), (spec, proto::VmState::Created as i32));
        Ok(Response::new(self.info(&id)?))
    }
    async fn start_vm(&self, r: Request<proto::VmRef>) -> Reply<proto::VmInfo> {
        let id = r.into_inner().id;
        if let Some(vm) = self.state().vms.get_mut(&id) {
            vm.1 = proto::VmState::Running as i32;
        }
        Ok(Response::new(self.info(&id)?))
    }
    async fn stop_vm(&self, r: Request<proto::StopVmRequest>) -> Reply<proto::VmInfo> {
        let id = r.into_inner().id;
        let mut state = self.state();
        state.processes.retain(|key, tx| {
            let keep = !key.starts_with(&format!("{id}/"));
            if !keep {
                tx.send_replace(Some(137));
            }
            keep
        });
        if let Some(vm) = state.vms.get_mut(&id) {
            vm.1 = proto::VmState::Stopped as i32;
        }
        drop(state);
        Ok(Response::new(self.info(&id)?))
    }
    async fn delete_vm(&self, r: Request<proto::VmRef>) -> Reply<proto::VmInfo> {
        let id = r.into_inner().id;
        let info = self.info(&id)?;
        self.state().vms.remove(&id);
        Ok(Response::new(info))
    }
    async fn list_vms(&self, r: Request<proto::ListVmsRequest>) -> Reply<proto::ListVmsResponse> {
        let selector = r.into_inner().label_selector;
        let ids: Vec<String> = self
            .state()
            .vms
            .iter()
            .filter(|(_, (spec, _))| selector.iter().all(|(k, v)| spec.labels.get(k) == Some(v)))
            .map(|(id, _)| id.clone())
            .collect();
        let vms = ids
            .iter()
            .map(|id| self.info(id))
            .collect::<Result<_, _>>()?;
        Ok(Response::new(proto::ListVmsResponse { vms }))
    }
    async fn get_vm_stats(&self, r: Request<proto::VmRef>) -> Reply<proto::VmStats> {
        let id = r.into_inner().id;
        self.running(&id)?;
        let containers = self
            .state()
            .processes
            .keys()
            .filter_map(|key| key.strip_prefix(&format!("{id}/")))
            .map(|container_id| proto::ContainerUsage {
                container_id: container_id.into(),
                cpu_ns: 5_000_000,
                mem_used_bytes: 8 << 20,
                mem_working_set_bytes: 6 << 20,
            })
            .collect();
        Ok(Response::new(proto::VmStats {
            id,
            cpu_ns: 9_000_000,
            mem_used_bytes: 40 << 20,
            host_footprint_bytes: 90 << 20,
            energy_mj: Some(1500),
            timestamp_ns: 1,
            containers,
            ..Default::default()
        }))
    }
    async fn build_rootfs(
        &self,
        r: Request<proto::BuildRootfsRequest>,
    ) -> Reply<proto::BuildRootfsResponse> {
        let request = r.into_inner();
        std::fs::write(&request.output_path, b"ext4")
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(proto::BuildRootfsResponse {
            output_path: request.output_path,
            size_bytes: 4,
        }))
    }
    async fn mount_rootfs(&self, r: Request<proto::MountRootfsRequest>) -> Reply<proto::Empty> {
        let request = r.into_inner();
        self.running(&request.vm_id)?;
        let attached = self.state().vms[&request.vm_id]
            .0
            .disks
            .iter()
            .any(|d| d.id == request.disk_id);
        if !attached {
            return Err(Status::not_found(format!(
                "disque {} non attaché",
                request.disk_id
            )));
        }
        self.state().mounted.insert(request.target);
        Ok(Response::new(proto::Empty {}))
    }
    async fn spawn(&self, r: Request<proto::ProcessSpec>) -> Reply<proto::SpawnResponse> {
        let spec = r.into_inner();
        self.running(&spec.vm_id)?;
        let foreign = self.state().vms[&spec.vm_id].0.guest_os != proto::GuestOs::Linux as i32;
        if foreign != spec.rootfs_target.is_empty() {
            return Err(Status::invalid_argument(
                "rootfs_target incohérent avec l'invité",
            ));
        }
        if !foreign && !self.state().mounted.contains(&spec.rootfs_target) {
            return Err(Status::failed_precondition("rootfs non monté"));
        }
        let (tx, _) = watch::channel(None);
        if spec.args.first().map(String::as_str) == Some("true") {
            tx.send_replace(Some(0));
        }
        let mut state = self.state();
        state
            .processes
            .insert(format!("{}/{}", spec.vm_id, spec.process_id), tx);
        state
            .mounts
            .entry(spec.vm_id)
            .or_default()
            .extend(spec.mounts);
        Ok(Response::new(proto::SpawnResponse { pid: 1 }))
    }
    async fn signal(&self, r: Request<proto::SignalRequest>) -> Reply<proto::Empty> {
        let request = r.into_inner();
        let key = format!("{}/{}", request.vm_id, request.process_id);
        let state = self.state();
        let tx = state
            .processes
            .get(&key)
            .ok_or_else(|| Status::not_found(key.clone()))?;
        tx.send_replace(Some(128 + request.signal));
        Ok(Response::new(proto::Empty {}))
    }
    async fn wait(&self, r: Request<proto::ProcessRef>) -> Reply<Self::WaitStream> {
        let request = r.into_inner();
        let key = format!("{}/{}", request.vm_id, request.process_id);
        let mut rx = self
            .state()
            .processes
            .get(&key)
            .map(|tx| tx.subscribe())
            .ok_or_else(|| Status::not_found(key.clone()))?;
        let fake = self.clone();
        let stream = async_stream_once(async move {
            let code = loop {
                if let Some(code) = *rx.borrow_and_update() {
                    break code;
                }
                if rx.changed().await.is_err() {
                    break 255;
                }
            };
            fake.state().processes.remove(&key);
            Ok(proto::WaitEvent {
                exit_code: code,
                finished_at_ns: 42,
            })
        });
        Ok(Response::new(stream))
    }
    async fn reopen_log(&self, _: Request<proto::ProcessRef>) -> Reply<proto::Empty> {
        Ok(Response::new(proto::Empty {}))
    }
    async fn exec(&self, r: Request<Streaming<proto::ExecChunk>>) -> Reply<Self::ExecStream> {
        use proto::exec_chunk::Kind;
        let mut input = r.into_inner();
        let Some(Ok(proto::ExecChunk {
            kind: Some(Kind::Start(start)),
        })) = input.next().await
        else {
            return Err(Status::invalid_argument("start attendu"));
        };
        let args = start.process.map(|p| p.args).unwrap_or_default();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let output = format!("{}\n", args[1..].join(" "));
            let _ = tx
                .send(Ok(proto::ExecChunk {
                    kind: Some(Kind::Stdout(output.into_bytes())),
                }))
                .await;
            let exit = proto::WaitEvent {
                exit_code: 0,
                finished_at_ns: 1,
            };
            let _ = tx
                .send(Ok(proto::ExecChunk {
                    kind: Some(Kind::Exit(exit)),
                }))
                .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
    async fn port_forward(
        &self,
        _: Request<Streaming<proto::PortForwardChunk>>,
    ) -> Reply<Self::PortForwardStream> {
        Err(Status::unimplemented("PortForward"))
    }
    async fn configure_network(
        &self,
        _: Request<proto::ConfigureNetworkRequest>,
    ) -> Reply<proto::Empty> {
        Ok(Response::new(proto::Empty {}))
    }
    async fn relay_vsock(&self, _: Request<proto::RelayVsockRequest>) -> Reply<proto::Empty> {
        Ok(Response::new(proto::Empty {}))
    }
}

fn async_stream_once<T: Send + 'static>(
    future: impl std::future::Future<Output = Result<T, Status>> + Send + 'static,
) -> BoxStream<T> {
    Box::pin(futures::stream::once(future))
}

async fn unix_channel(path: &Path) -> Channel {
    let path = path.to_path_buf();
    Endpoint::from_static("http://oasys-cri.local")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                UnixStream::connect(path)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await
        .expect("connexion au socket")
}

struct Harness {
    _dir: tempfile::TempDir,
    fake: FakeVmd,
    runtime: Arc<Runtime>,
    client: RuntimeServiceClient<Channel>,
    image_id: String,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let fake = FakeVmd::default();
    let vmd_socket = dir.path().join("vmd.sock");
    let listener = UnixListener::bind(&vmd_socket).expect("bind vmd");
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(VmdServer::new(fake.clone()))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let config = CriConfig {
        cri_socket: dir.path().join("cri.sock"),
        vmd_socket: vmd_socket.clone(),
        state_dir: dir.path().join("state"),
        guest_kernel: "/k".into(),
        guest_initfs: "/i".into(),
        guest_tools: None,
        pod_subnet: "10.244.0.0/16".parse().expect("cidr"),
        cluster_dns: vec!["10.96.0.10".into()],
        registry_mirror: None,
        streaming_addr: "127.0.0.1:0".parse().expect("addr"),
        metrics_addr: "127.0.0.1:0".parse().expect("addr"),
        kubeconfig_context: None,
        darwin_runtime: Some(oasys_cri::guest::DarwinRuntime { run_as: None }),
        node_name: "oasys-node".into(),
        windows_vms: 2,
    };
    let vmd = VmdClient::connect(&vmd_socket).await.expect("vmd");
    let runtime = Runtime::new(config.clone(), vmd, None).expect("runtime");
    let image_id = format!("sha256:{}", "b".repeat(64));
    runtime
        .images
        .put(&ImageRecord {
            id: image_id.clone(),
            repo_tags: vec!["docker.io/library/busybox:1.37".into()],
            repo_digests: vec![],
            manifest_digest: format!("sha256:{}", "c".repeat(64)),
            layers: vec![],
            config: RuntimeConfig {
                cmd: vec!["sh".into()],
                ..Default::default()
            },
            architecture: "arm64".into(),
            os: "linux".into(),
            vm: None,
            size_bytes: 0,
            pulled_at_ms: 0,
        })
        .expect("image");
    let listener = UnixListener::bind(&config.cri_socket).expect("bind cri");
    let service = CriService {
        runtime: runtime.clone(),
    };
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(RuntimeServiceServer::new(service.clone()))
            .add_service(ImageServiceServer::new(service))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let client = RuntimeServiceClient::new(unix_channel(&config.cri_socket).await);
    Harness {
        _dir: dir,
        fake,
        runtime,
        client,
        image_id,
    }
}

fn sandbox_config(name: &str, annotations: &[(&str, &str)]) -> cri::PodSandboxConfig {
    cri::PodSandboxConfig {
        metadata: Some(cri::PodSandboxMetadata {
            name: name.into(),
            uid: format!("uid-{name}"),
            namespace: "default".into(),
            attempt: 0,
        }),
        hostname: name.into(),
        log_directory: format!("/var/log/pods/default_{name}_uid-{name}"),
        annotations: annotations
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..Default::default()
    }
}

fn container_config(
    name: &str,
    image: &str,
    command: &[&str],
    mounts: Vec<cri::Mount>,
) -> cri::ContainerConfig {
    cri::ContainerConfig {
        metadata: Some(cri::ContainerMetadata {
            name: name.into(),
            attempt: 0,
        }),
        image: Some(cri::ImageSpec {
            image: image.into(),
            ..Default::default()
        }),
        command: command.iter().map(|s| s.to_string()).collect(),
        log_path: format!("{name}/0.log"),
        mounts,
        ..Default::default()
    }
}

#[tokio::test]
async fn sandbox_whose_vm_died_becomes_not_ready() {
    let mut h = harness().await;
    let plan = format!("app={}", h.image_id);
    let mut ids = Vec::new();
    for name in ["dead", "alive"] {
        let config = sandbox_config(name, &[("oasys.dev/images", plan.as_str())]);
        let sandbox_id = h
            .client
            .run_pod_sandbox(cri::RunPodSandboxRequest {
                config: Some(config.clone()),
                runtime_handler: "oasys".into(),
            })
            .await
            .expect("runp")
            .into_inner()
            .pod_sandbox_id;
        h.client
            .create_container(cri::CreateContainerRequest {
                pod_sandbox_id: sandbox_id.clone(),
                config: Some(container_config(
                    "app",
                    &h.image_id,
                    &["sleep", "3600"],
                    vec![],
                )),
                sandbox_config: Some(config),
            })
            .await
            .expect("create");
        ids.push(sandbox_id);
    }
    assert!(
        h.runtime
            .retire_lost_sandboxes()
            .await
            .expect("VM vivantes")
            .is_empty()
    );

    h.fake.state().vms.get_mut(&ids[0]).expect("vm").1 = proto::VmState::Stopped as i32;
    let lost = h.runtime.retire_lost_sandboxes().await.expect("VM morte");
    assert_eq!(lost, [ids[0].clone()]);

    let sandboxes = h
        .client
        .list_pod_sandbox(cri::ListPodSandboxRequest::default())
        .await
        .expect("pods")
        .into_inner()
        .items;
    let state = |id: &str| sandboxes.iter().find(|s| s.id == id).expect("pod").state;
    assert_eq!(state(&ids[0]), cri::PodSandboxState::SandboxNotready as i32);
    assert_eq!(state(&ids[1]), cri::PodSandboxState::SandboxReady as i32);
    let containers = h
        .client
        .list_containers(cri::ListContainersRequest::default())
        .await
        .expect("conteneurs")
        .into_inner()
        .containers;
    let container = containers
        .iter()
        .find(|c| c.pod_sandbox_id == ids[0])
        .expect("conteneur");
    assert_eq!(container.state, cri::ContainerState::ContainerExited as i32);

    // Le kubelet arrête puis supprime ensuite le sandbox perdu : les deux doivent réussir.
    h.client
        .stop_pod_sandbox(cri::StopPodSandboxRequest {
            pod_sandbox_id: ids[0].clone(),
        })
        .await
        .expect("stop");
    h.client
        .remove_pod_sandbox(cri::RemovePodSandboxRequest {
            pod_sandbox_id: ids[0].clone(),
        })
        .await
        .expect("remove");
    assert!(!h.fake.state().vms.contains_key(&ids[0]));
}

#[tokio::test]
async fn kubelet_lifecycle_end_to_end() {
    let mut h = harness().await;
    let version = h
        .client
        .version(cri::VersionRequest::default())
        .await
        .expect("version")
        .into_inner();
    assert_eq!(
        (
            version.runtime_name.as_str(),
            version.runtime_api_version.as_str()
        ),
        ("oasys", "v1")
    );
    let status = h
        .client
        .status(cri::StatusRequest { verbose: true })
        .await
        .expect("status")
        .into_inner();
    assert!(
        status
            .status
            .expect("status")
            .conditions
            .iter()
            .all(|c| c.status)
    );

    let plan = format!("app={}", h.image_id);
    let config = sandbox_config("web", &[("oasys.dev/images", plan.as_str())]);
    let sandbox_id = h
        .client
        .run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(config.clone()),
            runtime_handler: "oasys".into(),
        })
        .await
        .expect("runp")
        .into_inner()
        .pod_sandbox_id;
    assert_eq!(sandbox_id.len(), 64);
    let sandbox = h
        .client
        .pod_sandbox_status(cri::PodSandboxStatusRequest {
            pod_sandbox_id: sandbox_id.clone(),
            verbose: false,
        })
        .await
        .expect("status")
        .into_inner()
        .status
        .expect("sandbox");
    assert_eq!(sandbox.state, cri::PodSandboxState::SandboxReady as i32);
    assert_eq!(sandbox.network.expect("network").ip, "10.244.0.2");
    let vm_spec = h.fake.state().vms[&sandbox_id].0.clone();
    assert_eq!(
        vm_spec
            .disks
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        ["c-app", "oasys-scratch"]
    );
    assert!(h.fake.state().mounted.contains("/run/oasys/scratch"));
    assert_eq!(
        vm_spec.memory_mib,
        128 + oasys_cri::config::pod_vm_overhead_mib(128)
    );

    let refused = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.clone(),
            config: Some(container_config(
                "app",
                &h.image_id,
                &["sleep", "3600"],
                vec![cri::Mount {
                    container_path: "/host".into(),
                    host_path: "/etc".into(),
                    ..Default::default()
                }],
            )),
            sandbox_config: Some(config.clone()),
        })
        .await
        .expect_err("hostPath hors liste blanche");
    assert_eq!(refused.code(), Code::InvalidArgument);

    let unplanned = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.clone(),
            config: Some(container_config(
                "extra",
                &h.image_id,
                &["sleep", "1"],
                vec![],
            )),
            sandbox_config: Some(config.clone()),
        })
        .await
        .expect_err("conteneur absent du plan");
    assert_eq!(unplanned.code(), Code::FailedPrecondition);

    let kubelet_volume = cri::Mount {
        container_path: "/etc/hosts".into(),
        host_path: "/var/lib/kubelet/pods/uid-web/etc-hosts".into(),
        ..Default::default()
    };
    // Ressources telles que le kubelet les calcule (requête 250m → 256 parts, limite 500m).
    let app_resources = cri::LinuxContainerResources {
        memory_limit_in_bytes: 128 << 20,
        cpu_quota: 50_000,
        cpu_period: 100_000,
        cpu_shares: 256,
        ..Default::default()
    };
    let container_id = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.clone(),
            config: Some(cri::ContainerConfig {
                linux: Some(cri::LinuxContainerConfig {
                    resources: Some(app_resources.clone()),
                    ..Default::default()
                }),
                ..container_config(
                    "app",
                    "busybox:1.37",
                    &["sleep", "3600"],
                    vec![kubelet_volume],
                )
            }),
            sandbox_config: Some(config.clone()),
        })
        .await
        .expect("create")
        .into_inner()
        .container_id;
    h.client
        .start_container(cri::StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .expect("start");
    let running = h
        .client
        .container_status(cri::ContainerStatusRequest {
            container_id: container_id.clone(),
            verbose: false,
        })
        .await
        .expect("status")
        .into_inner()
        .status
        .expect("container");
    assert_eq!(running.state, cri::ContainerState::ContainerRunning as i32);
    // Le kubelet compare ces valeurs au Pod : un écart déclenche un redimensionnement.
    assert_eq!(running.resources.and_then(|r| r.linux), Some(app_resources));
    assert_eq!(
        running.log_path,
        "/var/log/pods/default_web_uid-web/app/0.log"
    );

    let exec = h
        .client
        .exec_sync(cri::ExecSyncRequest {
            container_id: container_id.clone(),
            cmd: vec!["echo".into(), "bonjour".into()],
            timeout: 5,
        })
        .await
        .expect("exec")
        .into_inner();
    assert_eq!(
        (exec.stdout.as_slice(), exec.exit_code),
        (&b"bonjour\n"[..], 0)
    );

    let stats = h
        .client
        .list_container_stats(cri::ListContainerStatsRequest::default())
        .await
        .expect("stats")
        .into_inner()
        .stats;
    assert_eq!(stats.len(), 1);
    assert_eq!(
        stats[0]
            .memory
            .as_ref()
            .and_then(|m| m.working_set_bytes)
            .map(|v| v.value),
        Some(6 << 20)
    );
    let metrics = oasys_cri::metrics::render(&h.runtime, &oasys_cri::Metrics::default()).await;
    assert!(metrics.contains("oasys_pod_energy_joules_total{namespace=\"default\",pod=\"web\""));
    assert!(metrics.contains("} 1.5\n"));

    let url = h
        .client
        .exec(cri::ExecRequest {
            container_id: container_id.clone(),
            cmd: vec!["sh".into()],
            tty: true,
            stdin: true,
            stdout: true,
            stderr: false,
        })
        .await
        .expect("exec url")
        .into_inner()
        .url;
    assert!(url.contains("/exec/"));

    h.client
        .stop_container(cri::StopContainerRequest {
            container_id: container_id.clone(),
            timeout: 2,
        })
        .await
        .expect("stop");
    let exited = h
        .client
        .container_status(cri::ContainerStatusRequest {
            container_id: container_id.clone(),
            verbose: false,
        })
        .await
        .expect("status")
        .into_inner()
        .status
        .expect("container");
    assert_eq!(exited.state, cri::ContainerState::ContainerExited as i32);
    assert_eq!(exited.exit_code, 128 + 15, "SIGTERM par défaut");
    assert_eq!(exited.reason, "Error");

    h.client
        .stop_pod_sandbox(cri::StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .expect("stopp");
    h.client
        .remove_pod_sandbox(cri::RemovePodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .expect("rmp");
    h.client
        .remove_pod_sandbox(cri::RemovePodSandboxRequest {
            pod_sandbox_id: sandbox_id.clone(),
        })
        .await
        .expect("rmp idempotent");
    assert!(h.fake.state().vms.is_empty(), "plus aucune VM");
    let sandboxes = h
        .client
        .list_pod_sandbox(cri::ListPodSandboxRequest::default())
        .await
        .expect("list")
        .into_inner()
        .items;
    assert!(sandboxes.is_empty());
    assert_eq!(h.runtime.ipam.lookup(&sandbox_id).expect("ipam"), None);
}

/// Deux worktrees de Disblock ont le même pod `api`, dans deux namespaces. Chacun obtient sa VM,
/// ses sources (`oasys dev`) et son cache de compilation, et arrêter l'un laisse l'autre en marche.
#[tokio::test]
async fn worktrees_of_a_project_run_side_by_side() {
    let mut h = harness().await;
    let plan = format!("api={}", h.image_id);
    let mut sandboxes = Vec::new();
    for namespace in ["disblock-dev", "disblock-dev-0f2c14af"] {
        let uid = format!("uid-{namespace}");
        let sources = format!("/var/lib/oasys/hostpaths/{namespace}");
        let mut config = sandbox_config("api-0", &[("oasys.dev/images", plan.as_str())]);
        config.log_directory = format!("/var/log/pods/{namespace}_api-0_{uid}");
        let metadata = config.metadata.as_mut().expect("métadonnées");
        metadata.namespace = namespace.into();
        metadata.uid = uid.clone();
        let sandbox_id = h
            .client
            .run_pod_sandbox(cri::RunPodSandboxRequest {
                config: Some(config.clone()),
                runtime_handler: "oasys".into(),
            })
            .await
            .expect("runp")
            .into_inner()
            .pod_sandbox_id;
        let mounts = vec![
            cri::Mount {
                container_path: "/workspace".into(),
                host_path: sources.clone(),
                readonly: true,
                ..Default::default()
            },
            cri::Mount {
                container_path: "/cache".into(),
                host_path: format!(
                    "/var/lib/kubelet/pods/{uid}/volumes/kubernetes.io~empty-dir/oasys-cache-build"
                ),
                ..Default::default()
            },
        ];
        let container_id = h
            .client
            .create_container(cri::CreateContainerRequest {
                pod_sandbox_id: sandbox_id.clone(),
                config: Some(container_config(
                    "api",
                    &h.image_id,
                    &["/bin/sh", "/oasys-dev/entrypoint.sh"],
                    mounts,
                )),
                sandbox_config: Some(config),
            })
            .await
            .expect("create")
            .into_inner()
            .container_id;
        h.client
            .start_container(cri::StartContainerRequest { container_id })
            .await
            .expect("start");
        sandboxes.push((sandbox_id, sources));
    }

    assert_ne!(sandboxes[0].0, sandboxes[1].0);
    let mut addresses = HashSet::new();
    for (sandbox_id, sources) in &sandboxes {
        let status = h
            .client
            .pod_sandbox_status(cri::PodSandboxStatusRequest {
                pod_sandbox_id: sandbox_id.clone(),
                verbose: false,
            })
            .await
            .expect("status")
            .into_inner()
            .status
            .expect("sandbox");
        addresses.insert(status.network.expect("réseau").ip);
        let state = h.fake.state();
        let mount = |destination: &str| {
            state.mounts[sandbox_id]
                .iter()
                .find(|mount| mount.destination == destination)
                .expect("montage")
        };
        assert_eq!(&mount("/workspace").source, sources);
        assert!(mount("/workspace").read_only);
        assert!(
            mount("/cache").source.starts_with("/run/oasys/scratch"),
            "cache sur le disque de la VM, pas sur l'hôte"
        );
    }
    assert_eq!(addresses.len(), 2);

    h.client
        .stop_pod_sandbox(cri::StopPodSandboxRequest {
            pod_sandbox_id: sandboxes[1].0.clone(),
        })
        .await
        .expect("stopp");
    let state = h.fake.state();
    let vm_state = |id: &str| state.vms.get(id).map(|vm| vm.1);
    assert_eq!(
        vm_state(&sandboxes[0].0),
        Some(proto::VmState::Running as i32)
    );
    assert_ne!(
        vm_state(&sandboxes[1].0),
        Some(proto::VmState::Running as i32)
    );
}

#[tokio::test]
async fn sandbox_without_plan_boots_on_first_container() {
    let mut h = harness().await;
    let config = sandbox_config("solo", &[]);
    let sandbox_id = h
        .client
        .run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(config.clone()),
            runtime_handler: String::new(),
        })
        .await
        .expect("runp")
        .into_inner()
        .pod_sandbox_id;
    assert!(h.fake.state().vms.is_empty(), "démarrage différé");
    let container_id = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.clone(),
            config: Some(container_config("job", &h.image_id, &["true"], vec![])),
            sandbox_config: Some(config),
        })
        .await
        .expect("create")
        .into_inner()
        .container_id;
    assert!(h.fake.state().vms.contains_key(&sandbox_id));
    h.client
        .start_container(cri::StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .expect("start");
    let mut state = cri::ContainerState::ContainerRunning as i32;
    for _ in 0..50 {
        let status = h
            .client
            .container_status(cri::ContainerStatusRequest {
                container_id: container_id.clone(),
                verbose: false,
            })
            .await
            .expect("status")
            .into_inner()
            .status
            .expect("container");
        state = status.state;
        if state == cri::ContainerState::ContainerExited as i32 {
            assert_eq!((status.exit_code, status.reason.as_str()), (0, "Completed"));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(state, cri::ContainerState::ContainerExited as i32);
}

#[tokio::test]
async fn recovery_removes_orphans_and_marks_lost_sandboxes() {
    let mut h = harness().await;
    let plan = format!("app={}", h.image_id);
    let sandbox_id = h
        .client
        .run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(sandbox_config(
                "lost",
                &[("oasys.dev/images", plan.as_str())],
            )),
            runtime_handler: String::new(),
        })
        .await
        .expect("runp")
        .into_inner()
        .pod_sandbox_id;
    h.fake.state().vms.remove(&sandbox_id);
    let stray = proto::VmSpec {
        id: "stray".into(),
        labels: HashMap::from([("oasys.dev/cri".to_string(), "true".to_string())]),
        ..Default::default()
    };
    h.fake
        .state()
        .vms
        .insert("stray".into(), (stray, proto::VmState::Running as i32));
    h.runtime.recover().await.expect("recover");
    assert!(!h.fake.state().vms.contains_key("stray"));
    let sandbox = h
        .runtime
        .sandbox_status(&sandbox_id, false)
        .expect("status")
        .status
        .expect("sandbox");
    assert_eq!(sandbox.state, cri::PodSandboxState::SandboxNotready as i32);
}

/// Sandbox + conteneur démarrés et serveur de streaming local : renvoie (adresse, id conteneur).
async fn running_container(h: &mut Harness) -> (std::net::SocketAddr, String) {
    let plan = format!("app={}", h.image_id);
    let config = sandbox_config("shell", &[("oasys.dev/images", plan.as_str())]);
    let sandbox_id = h
        .client
        .run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(config.clone()),
            runtime_handler: String::new(),
        })
        .await
        .expect("runp")
        .into_inner()
        .pod_sandbox_id;
    let container_id = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox_id,
            config: Some(container_config(
                "app",
                &h.image_id,
                &["sleep", "3600"],
                vec![],
            )),
            sandbox_config: Some(config),
        })
        .await
        .expect("create")
        .into_inner()
        .container_id;
    h.client
        .start_container(cri::StartContainerRequest {
            container_id: container_id.clone(),
        })
        .await
        .expect("start");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind streaming");
    let addr = listener.local_addr().expect("addr");
    let router = oasys_cri::streaming::router(h.runtime.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (addr, container_id)
}

async fn exec_path(h: &mut Harness, container_id: &str, cmd: &[&str]) -> String {
    let url = h
        .client
        .exec(cri::ExecRequest {
            container_id: container_id.into(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
        })
        .await
        .expect("exec")
        .into_inner()
        .url;
    url.split_once("/exec/")
        .map(|(_, token)| format!("/exec/{token}"))
        .expect("chemin")
}

#[tokio::test]
async fn exec_over_spdy_like_the_kubelet() {
    use oasys_cri::streaming::spdy::{
        Frame, HeaderDecoder, HeaderEncoder, encode_frame, read_frame,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut h = harness().await;
    let (addr, container_id) = running_container(&mut h).await;
    let path = exec_path(&mut h, &container_id, &["echo", "via", "spdy"]).await;

    let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
    let upgrade = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nX-Stream-Protocol-Version: v3.channel.k8s.io\r\nContent-Length: 0\r\n\r\n"
    );
    tcp.write_all(upgrade.as_bytes()).await.expect("upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tcp.read_exact(&mut byte).await.expect("réponse");
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("x-stream-protocol-version: v4.channel.k8s.io"));

    let mut encoder = HeaderEncoder::new().expect("encoder");
    for (id, kind) in [(1u32, "error"), (3, "stdout"), (5, "stderr")] {
        let syn = Frame::SynStream {
            stream_id: id,
            fin: false,
            headers: vec![("streamType".into(), kind.into())],
        };
        tcp.write_all(&encode_frame(&syn, &mut encoder).expect("syn"))
            .await
            .expect("write");
    }
    let mut decoder = HeaderDecoder::default();
    let (mut stdout, mut error, mut finished) = (Vec::new(), Vec::new(), HashSet::new());
    while let Some(frame) = read_frame(&mut tcp, &mut decoder).await.expect("frame") {
        if let Frame::Data {
            stream_id,
            fin,
            data,
        } = frame
        {
            match stream_id {
                1 => error.extend(data),
                3 => stdout.extend(data),
                _ => {}
            }
            if fin {
                finished.insert(stream_id);
            }
        }
    }
    assert_eq!(String::from_utf8_lossy(&stdout), "via spdy\n");
    assert_eq!(
        String::from_utf8_lossy(&error),
        r#"{"metadata":{},"status":"Success"}"#
    );
    assert!(
        finished.contains(&1) && finished.contains(&3),
        "FIN sur error et stdout"
    );
}

#[tokio::test]
async fn exec_over_websocket_v5() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::{Message, http::HeaderValue};
    let mut h = harness().await;
    let (addr, container_id) = running_container(&mut h).await;
    let path = exec_path(&mut h, &container_id, &["echo", "via", "websocket"]).await;
    let mut request = format!("ws://{addr}{path}")
        .into_client_request()
        .expect("requête");
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static("v5.channel.k8s.io"),
    );
    let (mut socket, response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("websocket");
    assert_eq!(
        response.headers()["sec-websocket-protocol"],
        "v5.channel.k8s.io"
    );
    let (mut stdout, mut status) = (Vec::new(), Vec::new());
    while let Some(Ok(message)) = socket.next().await {
        if let Message::Binary(data) = message {
            match data.split_first() {
                Some((1, rest)) => stdout.extend_from_slice(rest),
                Some((3, rest)) => status.extend_from_slice(rest),
                _ => {}
            }
        }
    }
    let _ = socket.close(None).await;
    assert_eq!(String::from_utf8_lossy(&stdout), "via websocket\n");
    assert_eq!(
        String::from_utf8_lossy(&status),
        r#"{"metadata":{},"status":"Success"}"#
    );
}

#[tokio::test]
async fn foreign_guests_route_by_runtime_handler() {
    let mut h = harness().await;
    h.runtime
        .images
        .put(&ImageRecord {
            id: format!("sha256:{}", "d".repeat(64)),
            repo_tags: vec!["ghcr.io/acme/runner-darwin:1".into()],
            repo_digests: vec![],
            manifest_digest: format!("sha256:{}", "e".repeat(64)),
            layers: vec![],
            config: RuntimeConfig {
                cmd: vec!["/bin/echo".into(), "hi".into()],
                ..Default::default()
            },
            architecture: "arm64".into(),
            os: "darwin".into(),
            vm: None,
            size_bytes: 0,
            pulled_at_ms: 0,
        })
        .expect("image darwin");
    let run = |name: &str, handler: &str, image: &str| cri::RunPodSandboxRequest {
        config: Some(sandbox_config(
            name,
            &[("oasys.dev/images", &format!("runner={image}"))],
        )),
        runtime_handler: handler.into(),
    };

    let unknown = h
        .client
        .run_pod_sandbox(run("k", "kata", "ghcr.io/acme/runner-darwin:1"))
        .await
        .expect_err("handler inconnu");
    assert_eq!(unknown.code(), Code::InvalidArgument);
    let wrong_image = h
        .client
        .run_pod_sandbox(run("m", "macos", "docker.io/library/busybox:1.37"))
        .await
        .expect_err("image Linux pour une VM macOS");
    assert_eq!(wrong_image.code(), Code::InvalidArgument);
    assert!(
        h.fake.state().vms.is_empty(),
        "aucune VM laissée par les échecs"
    );

    let sandbox = h
        .client
        .run_pod_sandbox(run("dw", "darwin", "ghcr.io/acme/runner-darwin:1"))
        .await
        .expect("sandbox darwin")
        .into_inner()
        .pod_sandbox_id;
    let spec = h.fake.state().vms[&sandbox].0.clone();
    assert_eq!(spec.guest_os, proto::GuestOs::Darwin as i32);
    assert!(spec.nics.is_empty() && spec.disks.is_empty() && spec.kernel.is_empty());
    let Some(proto::vm_spec::Boot::Darwin(host)) = &spec.boot else {
        panic!("boot darwin attendu : {:?}", spec.boot);
    };
    assert!(host.sandbox && Path::new(&host.root).is_dir());
    let status = h
        .client
        .pod_sandbox_status(cri::PodSandboxStatusRequest {
            pod_sandbox_id: sandbox.clone(),
            verbose: false,
        })
        .await
        .expect("status")
        .into_inner()
        .status
        .expect("status");
    assert_eq!(
        status.network.expect("network").ip,
        "10.244.0.1",
        "réseau de l'hôte"
    );

    let mount = cri::Mount {
        container_path: "/var/run/secrets/kubernetes.io/serviceaccount".into(),
        host_path: "/var/lib/kubelet/pods/uid-dw/volumes/kubernetes.io~projected/token".into(),
        readonly: true,
        ..Default::default()
    };
    let container = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox.clone(),
            config: Some(container_config(
                "runner",
                "ghcr.io/acme/runner-darwin:1",
                &[],
                vec![mount],
            )),
            sandbox_config: Some(sandbox_config("dw", &[])),
        })
        .await
        .expect("conteneur darwin")
        .into_inner()
        .container_id;
    h.client
        .start_container(cri::StartContainerRequest {
            container_id: container.clone(),
        })
        .await
        .expect("démarrage");
    let second = h
        .client
        .create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sandbox.clone(),
            config: Some(container_config(
                "sidecar",
                "ghcr.io/acme/runner-darwin:1",
                &[],
                vec![],
            )),
            sandbox_config: Some(sandbox_config("dw", &[])),
        })
        .await
        .expect_err("un seul conteneur hors Linux");
    assert_eq!(second.code(), Code::FailedPrecondition);
    let handlers = h
        .client
        .status(cri::StatusRequest { verbose: false })
        .await
        .expect("status")
        .into_inner()
        .runtime_handlers;
    assert!(handlers.iter().any(|r| r.name == "darwin"));
    assert!(handlers.iter().any(|r| r.name == "macos"));
}
