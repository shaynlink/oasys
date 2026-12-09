//! Types et services gRPC générés depuis `proto/` :
//! - `runtime::v1` : CRI v1 parlé par le kubelet (cri-api v0.36.7) ;
//! - `vmd::v1` : API du démon de VM `oasys-vmd` ;
//! - `csi::v1` : Container Storage Interface v1.12 (oasys-csi) ;
//! - `pluginregistration` : enregistrement des plugins auprès du kubelet ;
//! - `guest::v1` : agent des invités macOS et Windows (`oasys-guest-agent`).

pub mod runtime {
    #[allow(
        clippy::doc_lazy_continuation,
        reason = "commentaires recopiés tels quels de cri-api dans le code généré par prost"
    )]
    pub mod v1 {
        tonic::include_proto!("runtime.v1");
    }
}

pub mod vmd {
    pub mod v1 {
        tonic::include_proto!("oasys.vmd.v1");
    }
}

pub mod csi {
    #[allow(
        clippy::doc_lazy_continuation,
        reason = "commentaires et messages recopiés tels quels de la spécification CSI dans le code généré"
    )]
    pub mod v1 {
        tonic::include_proto!("csi.v1");
    }
}

pub mod pluginregistration {
    tonic::include_proto!("pluginregistration");
}

pub mod guest {
    pub mod v1 {
        tonic::include_proto!("oasys.guest.v1");
    }
}

#[cfg(test)]
mod tests {
    use super::runtime::v1 as cri;
    use super::vmd::v1 as vmd;
    use std::collections::HashMap;

    struct NoopRuntime;

    #[tonic::async_trait]
    impl cri::image_service_server::ImageService for NoopRuntime {
        type StreamImagesStream = std::pin::Pin<
            Box<
                dyn tonic::codegen::tokio_stream::Stream<
                        Item = Result<cri::StreamImagesResponse, tonic::Status>,
                    > + Send,
            >,
        >;

        async fn list_images(
            &self,
            _: tonic::Request<cri::ListImagesRequest>,
        ) -> Result<tonic::Response<cri::ListImagesResponse>, tonic::Status> {
            Ok(tonic::Response::new(cri::ListImagesResponse::default()))
        }
        async fn stream_images(
            &self,
            _: tonic::Request<cri::StreamImagesRequest>,
        ) -> Result<tonic::Response<Self::StreamImagesStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("StreamImages"))
        }
        async fn image_status(
            &self,
            _: tonic::Request<cri::ImageStatusRequest>,
        ) -> Result<tonic::Response<cri::ImageStatusResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("ImageStatus"))
        }
        async fn pull_image(
            &self,
            _: tonic::Request<cri::PullImageRequest>,
        ) -> Result<tonic::Response<cri::PullImageResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("PullImage"))
        }
        async fn remove_image(
            &self,
            _: tonic::Request<cri::RemoveImageRequest>,
        ) -> Result<tonic::Response<cri::RemoveImageResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("RemoveImage"))
        }
        async fn image_fs_info(
            &self,
            _: tonic::Request<cri::ImageFsInfoRequest>,
        ) -> Result<tonic::Response<cri::ImageFsInfoResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("ImageFsInfo"))
        }
    }

    #[test]
    fn cri_messages_and_services_are_generated() {
        let request = cri::VersionRequest {
            version: "v1".into(),
        };
        assert_eq!(request.version, "v1");
        let _server = cri::image_service_server::ImageServiceServer::new(NoopRuntime);
        assert_eq!(
            <cri::runtime_service_server::RuntimeServiceServer<()> as tonic::server::NamedService>::NAME,
            "runtime.v1.RuntimeService"
        );
    }

    #[test]
    fn vmd_spec_round_trips_through_protobuf() {
        use prost::Message;
        let spec = vmd::VmSpec {
            id: "sandbox-1".into(),
            cpus: 2,
            memory_mib: 304,
            kernel: "/Users/me/.oasys/cri/guest/vmlinux".into(),
            initfs: "/Users/me/.oasys/cri/guest/init.ext4".into(),
            mounts: vec![vmd::Mount {
                host_path: "/Users/me/.oasys/cri/kubelet".into(),
                guest_path: "/var/lib/kubelet".into(),
                read_only: false,
            }],
            nics: vec![vmd::Nic {
                name: "eth0".into(),
                network: "oasys-pods".into(),
                mac_address: String::new(),
                address_cidr: "10.244.0.7/16".into(),
                gateway: "10.244.0.1".into(),
            }],
            vsock_ports: vec![1024],
            labels: HashMap::from([("oasys.dev/cri".to_string(), "true".to_string())]),
            rosetta: false,
            disks: vec![vmd::Disk {
                id: "app".into(),
                host_path: "/Users/me/.oasys/cri/containers/sandbox-1/app.ext4".into(),
                read_only: false,
            }],
            dns_servers: vec!["10.244.0.1".into()],
            dns_search: vec!["default.svc.cluster.local".into()],
            hostname: "web-0".into(),
            ..Default::default()
        };
        let decoded = vmd::VmSpec::decode(spec.encode_to_vec().as_slice()).expect("decode");
        assert_eq!(decoded, spec);
        assert_eq!(
            <vmd::vmd_server::VmdServer<()> as tonic::server::NamedService>::NAME,
            "oasys.vmd.v1.Vmd"
        );
    }
}
