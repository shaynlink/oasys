//! Services gRPC CSI v1 : Identity, Controller, Node.

use crate::volumes::{Snapshot, Volume, VolumeSource, VolumeStore, used_bytes};
use crate::{CsiError, DRIVER_NAME, GUEST_KUBELET_ROOT, GUEST_VOLUMES, NODE_ID};
use oasys_cri_proto::csi::v1 as csi;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use tonic::{Request, Response, Status};

type Reply<T> = Result<Response<T>, Status>;

/// Capacité par défaut quand le CO n'en demande aucune.
pub const DEFAULT_CAPACITY_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone)]
pub struct CsiService {
    store: VolumeStore,
    /// Dossier hôte partagé en `/var/lib/kubelet` dans la node-vm.
    kubelet_root: PathBuf,
}

impl CsiService {
    pub fn new(store: VolumeStore, kubelet_root: impl Into<PathBuf>) -> Self {
        Self {
            store,
            kubelet_root: kubelet_root.into(),
        }
    }

    pub fn store(&self) -> &VolumeStore {
        &self.store
    }

    /// Cible du kubelet (chemin node-vm) → chemin hôte, uniquement sous `/var/lib/kubelet`.
    fn host_target(&self, guest: &str) -> Result<PathBuf, CsiError> {
        let path = Path::new(guest);
        let rest = path.strip_prefix(GUEST_KUBELET_ROOT).map_err(|_| {
            CsiError::InvalidArgument(format!("cible hors de {GUEST_KUBELET_ROOT} : {guest}"))
        })?;
        if rest.as_os_str().is_empty()
            || rest
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(CsiError::InvalidArgument(format!(
                "cible invalide : {guest}"
            )));
        }
        Ok(self.kubelet_root.join(rest))
    }

    fn existing_volume(&self, id: &str) -> Result<Volume, CsiError> {
        self.store.volume(id)?.ok_or_else(|| CsiError::NotFound {
            kind: "volume",
            id: id.to_string(),
        })
    }
}

fn capacity(range: Option<&csi::CapacityRange>) -> Result<u64, CsiError> {
    let Some(range) = range else {
        return Ok(DEFAULT_CAPACITY_BYTES);
    };
    let (required, limit) = (
        range.required_bytes.max(0) as u64,
        range.limit_bytes.max(0) as u64,
    );
    if limit != 0 && required > limit {
        return Err(CsiError::InvalidArgument(
            "required_bytes > limit_bytes".into(),
        ));
    }
    Ok(match (required, limit) {
        (0, 0) => DEFAULT_CAPACITY_BYTES,
        (0, limit) => limit.min(DEFAULT_CAPACITY_BYTES),
        (required, _) => required,
    })
}

/// Seuls les volumes en mode fichier sont servis (pas de périphérique bloc dans une pod-vm).
fn check_capabilities(capabilities: &[csi::VolumeCapability]) -> Result<(), CsiError> {
    if capabilities.is_empty() {
        return Err(CsiError::InvalidArgument(
            "volume_capabilities requis".into(),
        ));
    }
    for capability in capabilities {
        match capability.access_type {
            Some(csi::volume_capability::AccessType::Mount(_)) => {}
            _ => {
                return Err(CsiError::InvalidArgument(
                    "seul l'accès Mount est pris en charge".into(),
                ));
            }
        }
    }
    Ok(())
}

fn to_csi_volume(volume: &Volume) -> csi::Volume {
    use csi::volume_content_source::Type;
    csi::Volume {
        capacity_bytes: volume.capacity_bytes as i64,
        volume_id: volume.id.clone(),
        volume_context: HashMap::from([(
            "path".to_string(),
            format!("{GUEST_VOLUMES}/{}", volume.id),
        )]),
        content_source: volume
            .source
            .as_ref()
            .map(|source| csi::VolumeContentSource {
                r#type: Some(match source {
                    VolumeSource::Snapshot(id) => {
                        Type::Snapshot(csi::volume_content_source::SnapshotSource {
                            snapshot_id: id.clone(),
                        })
                    }
                    VolumeSource::Volume(id) => {
                        Type::Volume(csi::volume_content_source::VolumeSource {
                            volume_id: id.clone(),
                        })
                    }
                }),
            }),
        accessible_topology: vec![],
    }
}

fn to_csi_snapshot(snapshot: &Snapshot) -> csi::Snapshot {
    csi::Snapshot {
        size_bytes: snapshot.size_bytes as i64,
        snapshot_id: snapshot.id.clone(),
        source_volume_id: snapshot.source_volume.clone(),
        creation_time: Some(prost_types::Timestamp {
            seconds: (snapshot.created_ms / 1000) as i64,
            nanos: ((snapshot.created_ms % 1000) * 1_000_000) as i32,
        }),
        ready_to_use: true,
        group_snapshot_id: String::new(),
    }
}

/// Pagination CSI : jeton = index de départ.
fn page<T: Clone>(
    items: &[T],
    starting_token: &str,
    max_entries: i32,
) -> Result<(Vec<T>, String), CsiError> {
    let start: usize = if starting_token.is_empty() {
        0
    } else {
        starting_token
            .parse()
            .map_err(|_| CsiError::InvalidArgument(format!("jeton invalide {starting_token}")))?
    };
    if start > items.len() {
        return Err(CsiError::InvalidArgument(format!(
            "jeton hors limites {starting_token}"
        )));
    }
    let end = if max_entries > 0 {
        (start + max_entries as usize).min(items.len())
    } else {
        items.len()
    };
    let next = if end < items.len() {
        end.to_string()
    } else {
        String::new()
    };
    Ok((items[start..end].to_vec(), next))
}

fn controller_capability(
    rpc: csi::controller_service_capability::rpc::Type,
) -> csi::ControllerServiceCapability {
    csi::ControllerServiceCapability {
        r#type: Some(csi::controller_service_capability::Type::Rpc(
            csi::controller_service_capability::Rpc { r#type: rpc as i32 },
        )),
    }
}

#[tonic::async_trait]
impl csi::identity_server::Identity for CsiService {
    async fn get_plugin_info(
        &self,
        _: Request<csi::GetPluginInfoRequest>,
    ) -> Reply<csi::GetPluginInfoResponse> {
        Ok(Response::new(csi::GetPluginInfoResponse {
            name: DRIVER_NAME.into(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: HashMap::new(),
        }))
    }

    async fn get_plugin_capabilities(
        &self,
        _: Request<csi::GetPluginCapabilitiesRequest>,
    ) -> Reply<csi::GetPluginCapabilitiesResponse> {
        use csi::plugin_capability::{Service, Type, VolumeExpansion, service, volume_expansion};
        Ok(Response::new(csi::GetPluginCapabilitiesResponse {
            capabilities: vec![
                csi::PluginCapability {
                    r#type: Some(Type::Service(Service {
                        r#type: service::Type::ControllerService as i32,
                    })),
                },
                csi::PluginCapability {
                    r#type: Some(Type::VolumeExpansion(VolumeExpansion {
                        r#type: volume_expansion::Type::Online as i32,
                    })),
                },
            ],
        }))
    }

    async fn probe(&self, _: Request<csi::ProbeRequest>) -> Reply<csi::ProbeResponse> {
        self.store.available_bytes()?;
        Ok(Response::new(csi::ProbeResponse { ready: Some(true) }))
    }
}

#[tonic::async_trait]
impl csi::controller_server::Controller for CsiService {
    async fn create_volume(
        &self,
        request: Request<csi::CreateVolumeRequest>,
    ) -> Reply<csi::CreateVolumeResponse> {
        use csi::volume_content_source::Type;
        let request = request.into_inner();
        if request.name.is_empty() {
            return Err(CsiError::InvalidArgument("name requis".into()).into());
        }
        check_capabilities(&request.volume_capabilities)?;
        let source = match request.volume_content_source.and_then(|s| s.r#type) {
            Some(Type::Snapshot(s)) => Some(VolumeSource::Snapshot(s.snapshot_id)),
            Some(Type::Volume(v)) => Some(VolumeSource::Volume(v.volume_id)),
            None => None,
        };
        let volume = self.store.create_volume(
            &request.name,
            capacity(request.capacity_range.as_ref())?,
            source,
        )?;
        Ok(Response::new(csi::CreateVolumeResponse {
            volume: Some(to_csi_volume(&volume)),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<csi::DeleteVolumeRequest>,
    ) -> Reply<csi::DeleteVolumeResponse> {
        self.store.delete_volume(&request.into_inner().volume_id)?;
        Ok(Response::new(csi::DeleteVolumeResponse {}))
    }

    async fn controller_publish_volume(
        &self,
        _: Request<csi::ControllerPublishVolumeRequest>,
    ) -> Reply<csi::ControllerPublishVolumeResponse> {
        Err(Status::unimplemented(
            "ControllerPublishVolume : attachRequired=false",
        ))
    }

    async fn controller_unpublish_volume(
        &self,
        _: Request<csi::ControllerUnpublishVolumeRequest>,
    ) -> Reply<csi::ControllerUnpublishVolumeResponse> {
        Err(Status::unimplemented(
            "ControllerUnpublishVolume : attachRequired=false",
        ))
    }

    async fn validate_volume_capabilities(
        &self,
        request: Request<csi::ValidateVolumeCapabilitiesRequest>,
    ) -> Reply<csi::ValidateVolumeCapabilitiesResponse> {
        let request = request.into_inner();
        self.existing_volume(&request.volume_id)?;
        let response = match check_capabilities(&request.volume_capabilities) {
            Ok(()) => csi::ValidateVolumeCapabilitiesResponse {
                confirmed: Some(csi::validate_volume_capabilities_response::Confirmed {
                    volume_context: request.volume_context,
                    volume_capabilities: request.volume_capabilities,
                    parameters: request.parameters,
                    mutable_parameters: request.mutable_parameters,
                }),
                message: String::new(),
            },
            Err(error) => csi::ValidateVolumeCapabilitiesResponse {
                confirmed: None,
                message: error.to_string(),
            },
        };
        Ok(Response::new(response))
    }

    async fn list_volumes(
        &self,
        request: Request<csi::ListVolumesRequest>,
    ) -> Reply<csi::ListVolumesResponse> {
        let request = request.into_inner();
        let mut volumes = self.store.volumes()?;
        volumes.sort_by(|a, b| a.id.cmp(&b.id));
        let (items, next_token) = page(&volumes, &request.starting_token, request.max_entries)?;
        Ok(Response::new(csi::ListVolumesResponse {
            entries: items
                .iter()
                .map(|v| csi::list_volumes_response::Entry {
                    volume: Some(to_csi_volume(v)),
                    status: None,
                })
                .collect(),
            next_token,
        }))
    }

    async fn get_capacity(
        &self,
        _: Request<csi::GetCapacityRequest>,
    ) -> Reply<csi::GetCapacityResponse> {
        Ok(Response::new(csi::GetCapacityResponse {
            available_capacity: self.store.available_bytes()? as i64,
            maximum_volume_size: None,
            minimum_volume_size: None,
        }))
    }

    async fn controller_get_capabilities(
        &self,
        _: Request<csi::ControllerGetCapabilitiesRequest>,
    ) -> Reply<csi::ControllerGetCapabilitiesResponse> {
        use csi::controller_service_capability::rpc::Type;
        Ok(Response::new(csi::ControllerGetCapabilitiesResponse {
            capabilities: [
                Type::CreateDeleteVolume,
                Type::ListVolumes,
                Type::GetCapacity,
                Type::CreateDeleteSnapshot,
                Type::ListSnapshots,
                Type::CloneVolume,
                Type::ExpandVolume,
            ]
            .into_iter()
            .map(controller_capability)
            .collect(),
        }))
    }

    async fn create_snapshot(
        &self,
        request: Request<csi::CreateSnapshotRequest>,
    ) -> Reply<csi::CreateSnapshotResponse> {
        let request = request.into_inner();
        if request.name.is_empty() || request.source_volume_id.is_empty() {
            return Err(CsiError::InvalidArgument("name et source_volume_id requis".into()).into());
        }
        let snapshot = self
            .store
            .create_snapshot(&request.name, &request.source_volume_id)?;
        Ok(Response::new(csi::CreateSnapshotResponse {
            snapshot: Some(to_csi_snapshot(&snapshot)),
        }))
    }

    async fn delete_snapshot(
        &self,
        request: Request<csi::DeleteSnapshotRequest>,
    ) -> Reply<csi::DeleteSnapshotResponse> {
        self.store
            .delete_snapshot(&request.into_inner().snapshot_id)?;
        Ok(Response::new(csi::DeleteSnapshotResponse {}))
    }

    async fn list_snapshots(
        &self,
        request: Request<csi::ListSnapshotsRequest>,
    ) -> Reply<csi::ListSnapshotsResponse> {
        let request = request.into_inner();
        let mut snapshots: Vec<Snapshot> = self
            .store
            .snapshots()?
            .into_iter()
            .filter(|s| request.snapshot_id.is_empty() || s.id == request.snapshot_id)
            .filter(|s| {
                request.source_volume_id.is_empty() || s.source_volume == request.source_volume_id
            })
            .collect();
        snapshots.sort_by(|a, b| a.id.cmp(&b.id));
        let (items, next_token) = page(&snapshots, &request.starting_token, request.max_entries)?;
        Ok(Response::new(csi::ListSnapshotsResponse {
            entries: items
                .iter()
                .map(|s| csi::list_snapshots_response::Entry {
                    snapshot: Some(to_csi_snapshot(s)),
                })
                .collect(),
            next_token,
        }))
    }

    async fn get_snapshot(
        &self,
        request: Request<csi::GetSnapshotRequest>,
    ) -> Reply<csi::GetSnapshotResponse> {
        let id = request.into_inner().snapshot_id;
        let snapshot = self.store.snapshot(&id)?.ok_or(CsiError::NotFound {
            kind: "snapshot",
            id,
        })?;
        Ok(Response::new(csi::GetSnapshotResponse {
            snapshot: Some(to_csi_snapshot(&snapshot)),
        }))
    }

    async fn controller_expand_volume(
        &self,
        request: Request<csi::ControllerExpandVolumeRequest>,
    ) -> Reply<csi::ControllerExpandVolumeResponse> {
        let request = request.into_inner();
        let volume = self.store.expand_volume(
            &request.volume_id,
            capacity(request.capacity_range.as_ref())?,
        )?;
        Ok(Response::new(csi::ControllerExpandVolumeResponse {
            capacity_bytes: volume.capacity_bytes as i64,
            node_expansion_required: false,
        }))
    }

    async fn controller_get_volume(
        &self,
        _: Request<csi::ControllerGetVolumeRequest>,
    ) -> Reply<csi::ControllerGetVolumeResponse> {
        Err(Status::unimplemented(
            "ControllerGetVolume : capacité GET_VOLUME non annoncée",
        ))
    }

    async fn controller_modify_volume(
        &self,
        _: Request<csi::ControllerModifyVolumeRequest>,
    ) -> Reply<csi::ControllerModifyVolumeResponse> {
        Err(Status::unimplemented(
            "ControllerModifyVolume : aucun paramètre modifiable",
        ))
    }
}

#[tonic::async_trait]
impl csi::node_server::Node for CsiService {
    async fn node_stage_volume(
        &self,
        _: Request<csi::NodeStageVolumeRequest>,
    ) -> Reply<csi::NodeStageVolumeResponse> {
        Err(Status::unimplemented(
            "NodeStageVolume : STAGE_UNSTAGE_VOLUME non annoncé",
        ))
    }

    async fn node_unstage_volume(
        &self,
        _: Request<csi::NodeUnstageVolumeRequest>,
    ) -> Reply<csi::NodeUnstageVolumeResponse> {
        Err(Status::unimplemented(
            "NodeUnstageVolume : STAGE_UNSTAGE_VOLUME non annoncé",
        ))
    }

    /// Lien symbolique `cible → /var/lib/oasys/volumes/<id>`, résolu dans chaque VM
    /// (le dossier des volumes y est partagé au même chemin).
    async fn node_publish_volume(
        &self,
        request: Request<csi::NodePublishVolumeRequest>,
    ) -> Reply<csi::NodePublishVolumeResponse> {
        let request = request.into_inner();
        let capability = request
            .volume_capability
            .ok_or_else(|| CsiError::InvalidArgument("volume_capability requis".into()))?;
        check_capabilities(std::slice::from_ref(&capability))?;
        self.existing_volume(&request.volume_id)?;
        let target = self.host_target(&request.target_path)?;
        let link = PathBuf::from(format!("{GUEST_VOLUMES}/{}", request.volume_id));
        match std::fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let current = std::fs::read_link(&target).map_err(CsiError::io(&target))?;
                if current == link {
                    return Ok(Response::new(csi::NodePublishVolumeResponse {}));
                }
                return Err(CsiError::AlreadyExists(format!(
                    "{} publié pour un autre volume",
                    request.target_path
                ))
                .into());
            }
            Ok(meta) if meta.is_dir() => {
                std::fs::remove_dir(&target).map_err(CsiError::io(&target))?
            }
            Ok(_) => {
                return Err(CsiError::FailedPrecondition(format!(
                    "{} n'est pas un dossier",
                    request.target_path
                ))
                .into());
            }
            Err(_) => {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(CsiError::io(parent))?;
                }
            }
        }
        std::os::unix::fs::symlink(&link, &target).map_err(CsiError::io(&target))?;
        Ok(Response::new(csi::NodePublishVolumeResponse {}))
    }

    async fn node_unpublish_volume(
        &self,
        request: Request<csi::NodeUnpublishVolumeRequest>,
    ) -> Reply<csi::NodeUnpublishVolumeResponse> {
        let request = request.into_inner();
        let target = self.host_target(&request.target_path)?;
        match std::fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                std::fs::remove_file(&target).map_err(CsiError::io(&target))?
            }
            Ok(meta) if meta.is_dir() => {
                std::fs::remove_dir(&target).map_err(CsiError::io(&target))?
            }
            _ => {}
        }
        Ok(Response::new(csi::NodeUnpublishVolumeResponse {}))
    }

    async fn node_get_volume_stats(
        &self,
        request: Request<csi::NodeGetVolumeStatsRequest>,
    ) -> Reply<csi::NodeGetVolumeStatsResponse> {
        let volume = self.existing_volume(&request.into_inner().volume_id)?;
        let used = used_bytes(&self.store.volume_path(&volume.id));
        let available = volume
            .capacity_bytes
            .saturating_sub(used)
            .min(self.store.available_bytes()?);
        Ok(Response::new(csi::NodeGetVolumeStatsResponse {
            usage: vec![csi::VolumeUsage {
                available: available as i64,
                total: volume.capacity_bytes as i64,
                used: used as i64,
                unit: csi::volume_usage::Unit::Bytes as i32,
            }],
            volume_condition: None,
        }))
    }

    async fn node_expand_volume(
        &self,
        _: Request<csi::NodeExpandVolumeRequest>,
    ) -> Reply<csi::NodeExpandVolumeResponse> {
        Err(Status::unimplemented(
            "NodeExpandVolume : l'expansion est entièrement côté contrôleur",
        ))
    }

    async fn node_get_capabilities(
        &self,
        _: Request<csi::NodeGetCapabilitiesRequest>,
    ) -> Reply<csi::NodeGetCapabilitiesResponse> {
        use csi::node_service_capability::{Rpc, Type, rpc};
        Ok(Response::new(csi::NodeGetCapabilitiesResponse {
            capabilities: vec![csi::NodeServiceCapability {
                r#type: Some(Type::Rpc(Rpc {
                    r#type: rpc::Type::GetVolumeStats as i32,
                })),
            }],
        }))
    }

    async fn node_get_info(
        &self,
        _: Request<csi::NodeGetInfoRequest>,
    ) -> Reply<csi::NodeGetInfoResponse> {
        Ok(Response::new(csi::NodeGetInfoResponse {
            node_id: NODE_ID.into(),
            max_volumes_per_node: 0,
            accessible_topology: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use csi::controller_server::Controller;
    use csi::node_server::Node;

    fn mount_capability() -> csi::VolumeCapability {
        csi::VolumeCapability {
            access_type: Some(csi::volume_capability::AccessType::Mount(
                csi::volume_capability::MountVolume::default(),
            )),
            access_mode: Some(csi::volume_capability::AccessMode {
                mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
            }),
        }
    }

    #[tokio::test]
    async fn create_publish_stats_unpublish_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let service = CsiService::new(
            VolumeStore::new(dir.path()).expect("store"),
            dir.path().join("kubelet"),
        );
        let created = service
            .create_volume(Request::new(csi::CreateVolumeRequest {
                name: "pvc-1".into(),
                capacity_range: Some(csi::CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![mount_capability()],
                ..Default::default()
            }))
            .await
            .expect("create")
            .into_inner();
        assert_eq!(created.volume.expect("volume").capacity_bytes, 1 << 20);

        let target = "/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/pvc-1/mount";
        let publish = csi::NodePublishVolumeRequest {
            volume_id: "pvc-1".into(),
            target_path: target.into(),
            volume_capability: Some(mount_capability()),
            ..Default::default()
        };
        let host = dir
            .path()
            .join("kubelet/pods/uid/volumes/kubernetes.io~csi/pvc-1/mount");
        std::fs::create_dir_all(&host).expect("kubelet dir");
        service
            .node_publish_volume(Request::new(publish.clone()))
            .await
            .expect("publish");
        service
            .node_publish_volume(Request::new(publish))
            .await
            .expect("idempotent publish");
        assert_eq!(
            std::fs::read_link(&host).expect("link"),
            PathBuf::from("/var/lib/oasys/volumes/pvc-1")
        );

        std::fs::write(service.store().volume_path("pvc-1").join("f"), [0u8; 1000]).expect("data");
        let stats = service
            .node_get_volume_stats(Request::new(csi::NodeGetVolumeStatsRequest {
                volume_id: "pvc-1".into(),
                ..Default::default()
            }))
            .await
            .expect("stats")
            .into_inner();
        assert_eq!((stats.usage[0].used, stats.usage[0].total), (1000, 1 << 20));

        let escape = csi::NodePublishVolumeRequest {
            volume_id: "pvc-1".into(),
            target_path: "/var/lib/kubelet/../../etc".into(),
            volume_capability: Some(mount_capability()),
            ..Default::default()
        };
        assert_eq!(
            service
                .node_publish_volume(Request::new(escape))
                .await
                .expect_err("escape")
                .code(),
            tonic::Code::InvalidArgument
        );

        let unpublish = csi::NodeUnpublishVolumeRequest {
            volume_id: "pvc-1".into(),
            target_path: target.into(),
        };
        service
            .node_unpublish_volume(Request::new(unpublish.clone()))
            .await
            .expect("unpublish");
        service
            .node_unpublish_volume(Request::new(unpublish))
            .await
            .expect("idempotent unpublish");
        assert!(std::fs::symlink_metadata(&host).is_err());

        service
            .delete_volume(Request::new(csi::DeleteVolumeRequest {
                volume_id: "pvc-1".into(),
                ..Default::default()
            }))
            .await
            .expect("delete");
        let listed = service
            .list_volumes(Request::new(csi::ListVolumesRequest::default()))
            .await
            .expect("list")
            .into_inner();
        assert!(listed.entries.is_empty());
    }

    #[test]
    fn capacity_and_pagination_rules() {
        assert_eq!(capacity(None).expect("default"), DEFAULT_CAPACITY_BYTES);
        assert_eq!(
            capacity(Some(&csi::CapacityRange {
                required_bytes: 0,
                limit_bytes: 1 << 20
            }))
            .expect("limit"),
            1 << 20
        );
        assert!(
            capacity(Some(&csi::CapacityRange {
                required_bytes: 2,
                limit_bytes: 1
            }))
            .is_err()
        );
        let (first, next) = page(&[1, 2, 3], "", 2).expect("page");
        assert_eq!((first, next.as_str()), (vec![1, 2], "2"));
        let (rest, next) = page(&[1, 2, 3], "2", 2).expect("page");
        assert_eq!((rest, next.as_str()), (vec![3], ""));
        assert!(page(&[1], "9", 0).is_err());
        let block = csi::VolumeCapability {
            access_type: Some(csi::volume_capability::AccessType::Block(
                csi::volume_capability::BlockVolume {},
            )),
            access_mode: None,
        };
        assert!(check_capabilities(&[block]).is_err());
    }
}
