use crate::error::CriError;
use crate::runtime::Runtime;
use crate::streaming::{ExecRequest, StreamRequest};
use futures::Stream;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_cri_proto::runtime::v1::image_service_server::ImageService;
use oasys_cri_proto::runtime::v1::runtime_service_server::RuntimeService;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tonic::{Request, Response, Status};

pub const RUNTIME_NAME: &str = "oasys";
pub const RUNTIME_API_VERSION: &str = "v1";

type Reply<T> = Result<Response<T>, Status>;
type ReplyStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

fn ok<T>(value: T) -> Reply<T> {
    Ok(Response::new(value))
}

fn once<T: Send + 'static>(value: T) -> Reply<ReplyStream<T>> {
    ok(Box::pin(tokio_stream::once(Ok(value))))
}

fn unimplemented(method: &'static str, reason: &'static str) -> Status {
    CriError::Unimplemented { method, reason }.into()
}

/// Service CRI exposé au kubelet (RuntimeService + ImageService).
#[derive(Clone)]
pub struct CriService {
    pub runtime: Arc<Runtime>,
}

#[tonic::async_trait]
impl RuntimeService for CriService {
    async fn version(&self, _: Request<cri::VersionRequest>) -> Reply<cri::VersionResponse> {
        ok(cri::VersionResponse {
            version: "0.1.0".into(),
            runtime_name: RUNTIME_NAME.into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
            runtime_api_version: RUNTIME_API_VERSION.into(),
        })
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<cri::RunPodSandboxRequest>,
    ) -> Reply<cri::RunPodSandboxResponse> {
        let request = request.into_inner();
        let config = request
            .config
            .ok_or_else(|| Status::invalid_argument("config du sandbox manquante"))?;
        let id = self
            .runtime
            .run_sandbox(config, request.runtime_handler)
            .await?;
        ok(cri::RunPodSandboxResponse { pod_sandbox_id: id })
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<cri::StopPodSandboxRequest>,
    ) -> Reply<cri::StopPodSandboxResponse> {
        self.runtime
            .stop_sandbox(&request.into_inner().pod_sandbox_id)
            .await?;
        ok(cri::StopPodSandboxResponse {})
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<cri::RemovePodSandboxRequest>,
    ) -> Reply<cri::RemovePodSandboxResponse> {
        self.runtime
            .remove_sandbox(&request.into_inner().pod_sandbox_id)
            .await?;
        ok(cri::RemovePodSandboxResponse {})
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<cri::PodSandboxStatusRequest>,
    ) -> Reply<cri::PodSandboxStatusResponse> {
        let request = request.into_inner();
        ok(self
            .runtime
            .sandbox_status(&request.pod_sandbox_id, request.verbose)?)
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<cri::ListPodSandboxRequest>,
    ) -> Reply<cri::ListPodSandboxResponse> {
        ok(cri::ListPodSandboxResponse {
            items: self.runtime.list_sandboxes(request.into_inner().filter)?,
        })
    }

    type StreamPodSandboxesStream = ReplyStream<cri::StreamPodSandboxesResponse>;

    async fn stream_pod_sandboxes(
        &self,
        request: Request<cri::StreamPodSandboxesRequest>,
    ) -> Reply<Self::StreamPodSandboxesStream> {
        once(cri::StreamPodSandboxesResponse {
            pod_sandboxes: self.runtime.list_sandboxes(request.into_inner().filter)?,
        })
    }

    async fn create_container(
        &self,
        request: Request<cri::CreateContainerRequest>,
    ) -> Reply<cri::CreateContainerResponse> {
        let id = self.runtime.create_container(request.into_inner()).await?;
        ok(cri::CreateContainerResponse { container_id: id })
    }

    async fn start_container(
        &self,
        request: Request<cri::StartContainerRequest>,
    ) -> Reply<cri::StartContainerResponse> {
        self.runtime
            .start_container(&request.into_inner().container_id)
            .await?;
        ok(cri::StartContainerResponse {})
    }

    async fn stop_container(
        &self,
        request: Request<cri::StopContainerRequest>,
    ) -> Reply<cri::StopContainerResponse> {
        let request = request.into_inner();
        self.runtime
            .stop_container(&request.container_id, request.timeout)
            .await?;
        ok(cri::StopContainerResponse {})
    }

    async fn remove_container(
        &self,
        request: Request<cri::RemoveContainerRequest>,
    ) -> Reply<cri::RemoveContainerResponse> {
        self.runtime
            .remove_container(&request.into_inner().container_id)
            .await?;
        ok(cri::RemoveContainerResponse {})
    }

    async fn list_containers(
        &self,
        request: Request<cri::ListContainersRequest>,
    ) -> Reply<cri::ListContainersResponse> {
        ok(cri::ListContainersResponse {
            containers: self.runtime.list_containers(request.into_inner().filter)?,
        })
    }

    type StreamContainersStream = ReplyStream<cri::StreamContainersResponse>;

    async fn stream_containers(
        &self,
        request: Request<cri::StreamContainersRequest>,
    ) -> Reply<Self::StreamContainersStream> {
        once(cri::StreamContainersResponse {
            containers: self.runtime.list_containers(request.into_inner().filter)?,
        })
    }

    async fn container_status(
        &self,
        request: Request<cri::ContainerStatusRequest>,
    ) -> Reply<cri::ContainerStatusResponse> {
        let request = request.into_inner();
        ok(cri::ContainerStatusResponse {
            status: Some(self.runtime.container_status(&request.container_id)?),
            info: HashMap::new(),
        })
    }

    async fn update_container_resources(
        &self,
        _: Request<cri::UpdateContainerResourcesRequest>,
    ) -> Reply<cri::UpdateContainerResourcesResponse> {
        Err(unimplemented(
            "UpdateContainerResources",
            "la taille d'une pod-vm est fixée à son démarrage ; redimensionner = recréer le pod (ADR-005)",
        ))
    }

    async fn reopen_container_log(
        &self,
        request: Request<cri::ReopenContainerLogRequest>,
    ) -> Reply<cri::ReopenContainerLogResponse> {
        self.runtime
            .reopen_container_log(&request.into_inner().container_id)
            .await?;
        ok(cri::ReopenContainerLogResponse {})
    }

    async fn exec_sync(
        &self,
        request: Request<cri::ExecSyncRequest>,
    ) -> Reply<cri::ExecSyncResponse> {
        let request = request.into_inner();
        ok(self
            .runtime
            .exec_sync(&request.container_id, request.cmd, request.timeout)
            .await?)
    }

    async fn exec(&self, request: Request<cri::ExecRequest>) -> Reply<cri::ExecResponse> {
        let request = request.into_inner();
        if request.cmd.is_empty() {
            return Err(Status::invalid_argument("commande vide"));
        }
        if !(request.stdin || request.stdout || request.stderr) {
            return Err(Status::invalid_argument(
                "au moins un de stdin, stdout ou stderr est requis",
            ));
        }
        self.runtime.container_status(&request.container_id)?;
        let url = self
            .runtime
            .sessions
            .issue(StreamRequest::Exec(ExecRequest {
                container_id: request.container_id,
                cmd: request.cmd,
                tty: request.tty,
                stdin: request.stdin,
                stdout: request.stdout,
                stderr: request.stderr,
            }));
        ok(cri::ExecResponse { url })
    }

    async fn attach(&self, _: Request<cri::AttachRequest>) -> Reply<cri::AttachResponse> {
        Err(unimplemented(
            "Attach",
            "vminitd n'expose pas les entrées/sorties du processus principal après son démarrage ; utiliser les journaux ou exec (ADR-005)",
        ))
    }

    async fn port_forward(
        &self,
        request: Request<cri::PortForwardRequest>,
    ) -> Reply<cri::PortForwardResponse> {
        let request = request.into_inner();
        self.runtime
            .sandbox_status(&request.pod_sandbox_id, false)?;
        let ports = request
            .port
            .iter()
            .map(|p| {
                u16::try_from(*p)
                    .map_err(|_| Status::invalid_argument(format!("port {p} invalide")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let url = self.runtime.sessions.issue(StreamRequest::PortForward {
            sandbox_id: request.pod_sandbox_id,
            ports,
        });
        ok(cri::PortForwardResponse { url })
    }

    async fn container_stats(
        &self,
        request: Request<cri::ContainerStatsRequest>,
    ) -> Reply<cri::ContainerStatsResponse> {
        ok(cri::ContainerStatsResponse {
            stats: Some(
                self.runtime
                    .container_stats(&request.into_inner().container_id)
                    .await?,
            ),
        })
    }

    async fn list_container_stats(
        &self,
        request: Request<cri::ListContainerStatsRequest>,
    ) -> Reply<cri::ListContainerStatsResponse> {
        ok(cri::ListContainerStatsResponse {
            stats: self
                .runtime
                .list_container_stats(request.into_inner().filter)
                .await?,
        })
    }

    type StreamContainerStatsStream = ReplyStream<cri::StreamContainerStatsResponse>;

    async fn stream_container_stats(
        &self,
        request: Request<cri::StreamContainerStatsRequest>,
    ) -> Reply<Self::StreamContainerStatsStream> {
        once(cri::StreamContainerStatsResponse {
            container_stats: self
                .runtime
                .list_container_stats(request.into_inner().filter)
                .await?,
        })
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<cri::PodSandboxStatsRequest>,
    ) -> Reply<cri::PodSandboxStatsResponse> {
        ok(cri::PodSandboxStatsResponse {
            stats: Some(
                self.runtime
                    .pod_sandbox_stats(&request.into_inner().pod_sandbox_id)
                    .await?,
            ),
        })
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<cri::ListPodSandboxStatsRequest>,
    ) -> Reply<cri::ListPodSandboxStatsResponse> {
        ok(cri::ListPodSandboxStatsResponse {
            stats: self
                .runtime
                .list_pod_sandbox_stats(request.into_inner().filter)
                .await?,
        })
    }

    type StreamPodSandboxStatsStream = ReplyStream<cri::StreamPodSandboxStatsResponse>;

    async fn stream_pod_sandbox_stats(
        &self,
        request: Request<cri::StreamPodSandboxStatsRequest>,
    ) -> Reply<Self::StreamPodSandboxStatsStream> {
        once(cri::StreamPodSandboxStatsResponse {
            pod_sandbox_stats: self
                .runtime
                .list_pod_sandbox_stats(request.into_inner().filter)
                .await?,
        })
    }

    async fn update_runtime_config(
        &self,
        request: Request<cri::UpdateRuntimeConfigRequest>,
    ) -> Reply<cri::UpdateRuntimeConfigResponse> {
        let cidr = request
            .into_inner()
            .runtime_config
            .and_then(|c| c.network_config)
            .map(|n| n.pod_cidr)
            .unwrap_or_default();
        if !cidr.is_empty() && cidr != self.runtime.config.pod_subnet.to_string() {
            tracing::warn!(kubelet = %cidr, oasys = %self.runtime.config.pod_subnet, "pod CIDR du kubelet différent de celui d'oasys-net");
        }
        ok(cri::UpdateRuntimeConfigResponse {})
    }

    async fn status(&self, request: Request<cri::StatusRequest>) -> Reply<cri::StatusResponse> {
        let vmd = self.runtime.vmd.version().await;
        let condition =
            |kind: &str, ready: bool, reason: &str, message: String| cri::RuntimeCondition {
                r#type: kind.into(),
                status: ready,
                reason: if ready { String::new() } else { reason.into() },
                message: if ready { String::new() } else { message },
            };
        let (ready, message) = match &vmd {
            Ok(_) => (true, String::new()),
            Err(error) => (false, error.to_string()),
        };
        let mut info = HashMap::new();
        if request.into_inner().verbose
            && let Ok(version) = &vmd
        {
            let detail = serde_json::json!({
                "vmd": version.vmd_version,
                "containerization": version.containerization_version,
                "macos": version.macos_version,
                "podSubnet": self.runtime.config.pod_subnet.to_string(),
            });
            info.insert("info".to_string(), detail.to_string());
        }
        let handler = |name: &str| cri::RuntimeHandler {
            name: name.into(),
            features: Some(cri::RuntimeHandlerFeatures {
                recursive_read_only_mounts: false,
                user_namespaces: false,
            }),
        };
        ok(cri::StatusResponse {
            status: Some(cri::RuntimeStatus {
                conditions: vec![
                    condition(
                        "RuntimeReady",
                        ready,
                        "OasysVmdUnreachable",
                        message.clone(),
                    ),
                    condition("NetworkReady", ready, "OasysVmdUnreachable", message),
                ],
            }),
            info,
            runtime_handlers: crate::guest::GuestKind::handlers(&self.runtime.config)
                .into_iter()
                .map(handler)
                .collect(),
            features: Some(cri::RuntimeFeatures::default()),
        })
    }

    async fn checkpoint_container(
        &self,
        _: Request<cri::CheckpointContainerRequest>,
    ) -> Reply<cri::CheckpointContainerResponse> {
        Err(unimplemented(
            "CheckpointContainer",
            "checkpoint CRIU non disponible dans les pod-vm (ADR-005)",
        ))
    }

    type GetContainerEventsStream = ReplyStream<cri::ContainerEventResponse>;

    async fn get_container_events(
        &self,
        _: Request<cri::GetEventsRequest>,
    ) -> Reply<Self::GetContainerEventsStream> {
        let stream = futures::StreamExt::filter_map(
            BroadcastStream::new(self.runtime.events.subscribe()),
            |event| async move { event.ok().map(Ok) },
        );
        ok(Box::pin(stream))
    }

    async fn list_metric_descriptors(
        &self,
        _: Request<cri::ListMetricDescriptorsRequest>,
    ) -> Reply<cri::ListMetricDescriptorsResponse> {
        ok(cri::ListMetricDescriptorsResponse {
            descriptors: crate::stats::metric_descriptors(),
        })
    }

    async fn list_pod_sandbox_metrics(
        &self,
        _: Request<cri::ListPodSandboxMetricsRequest>,
    ) -> Reply<cri::ListPodSandboxMetricsResponse> {
        ok(cri::ListPodSandboxMetricsResponse {
            pod_metrics: self.runtime.list_pod_sandbox_metrics().await?,
        })
    }

    type StreamPodSandboxMetricsStream = ReplyStream<cri::StreamPodSandboxMetricsResponse>;

    async fn stream_pod_sandbox_metrics(
        &self,
        _: Request<cri::StreamPodSandboxMetricsRequest>,
    ) -> Reply<Self::StreamPodSandboxMetricsStream> {
        once(cri::StreamPodSandboxMetricsResponse {
            pod_sandbox_metrics: self.runtime.list_pod_sandbox_metrics().await?,
        })
    }

    async fn runtime_config(
        &self,
        _: Request<cri::RuntimeConfigRequest>,
    ) -> Reply<cri::RuntimeConfigResponse> {
        ok(cri::RuntimeConfigResponse {
            linux: Some(cri::LinuxRuntimeConfiguration {
                cgroup_driver: cri::CgroupDriver::Cgroupfs as i32,
            }),
        })
    }

    async fn update_pod_sandbox_resources(
        &self,
        _: Request<cri::UpdatePodSandboxResourcesRequest>,
    ) -> Reply<cri::UpdatePodSandboxResourcesResponse> {
        Err(unimplemented(
            "UpdatePodSandboxResources",
            "la taille d'une pod-vm est fixée à son démarrage ; redimensionner = recréer le pod (ADR-005)",
        ))
    }
}

#[tonic::async_trait]
impl ImageService for CriService {
    async fn list_images(
        &self,
        request: Request<cri::ListImagesRequest>,
    ) -> Reply<cri::ListImagesResponse> {
        ok(cri::ListImagesResponse {
            images: self.runtime.list_images(request.into_inner().filter)?,
        })
    }

    type StreamImagesStream = ReplyStream<cri::StreamImagesResponse>;

    async fn stream_images(
        &self,
        request: Request<cri::StreamImagesRequest>,
    ) -> Reply<Self::StreamImagesStream> {
        once(cri::StreamImagesResponse {
            images: self.runtime.list_images(request.into_inner().filter)?,
        })
    }

    async fn image_status(
        &self,
        request: Request<cri::ImageStatusRequest>,
    ) -> Reply<cri::ImageStatusResponse> {
        let request = request.into_inner();
        ok(self.runtime.image_status(request.image, request.verbose)?)
    }

    async fn pull_image(
        &self,
        request: Request<cri::PullImageRequest>,
    ) -> Reply<cri::PullImageResponse> {
        let request = request.into_inner();
        ok(cri::PullImageResponse {
            image_ref: self.runtime.pull_image(request.image, request.auth).await?,
        })
    }

    async fn remove_image(
        &self,
        request: Request<cri::RemoveImageRequest>,
    ) -> Reply<cri::RemoveImageResponse> {
        self.runtime.remove_image(request.into_inner().image)?;
        ok(cri::RemoveImageResponse {})
    }

    async fn image_fs_info(
        &self,
        _: Request<cri::ImageFsInfoRequest>,
    ) -> Reply<cri::ImageFsInfoResponse> {
        ok(self.runtime.image_fs_info()?)
    }
}
