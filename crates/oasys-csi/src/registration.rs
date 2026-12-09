//! Service d'enregistrement du plugin auprès du kubelet (`plugins_registry`).

use crate::{DRIVER_NAME, GUEST_CSI_ENDPOINT};
use oasys_cri_proto::pluginregistration as reg;
use tonic::{Request, Response, Status};

#[derive(Debug, Default, Clone, Copy)]
pub struct Registration;

#[tonic::async_trait]
impl reg::registration_server::Registration for Registration {
    async fn get_info(
        &self,
        _: Request<reg::InfoRequest>,
    ) -> Result<Response<reg::PluginInfo>, Status> {
        Ok(Response::new(reg::PluginInfo {
            r#type: "CSIPlugin".into(),
            name: DRIVER_NAME.into(),
            endpoint: GUEST_CSI_ENDPOINT.into(),
            supported_versions: vec!["1.0.0".into()],
        }))
    }

    async fn notify_registration_status(
        &self,
        request: Request<reg::RegistrationStatus>,
    ) -> Result<Response<reg::RegistrationStatusResponse>, Status> {
        let status = request.into_inner();
        if status.plugin_registered {
            tracing::info!("pilote {DRIVER_NAME} enregistré auprès du kubelet");
        } else {
            tracing::error!(error = %status.error, "le kubelet a refusé l'enregistrement de {DRIVER_NAME}");
        }
        Ok(Response::new(reg::RegistrationStatusResponse {}))
    }
}
