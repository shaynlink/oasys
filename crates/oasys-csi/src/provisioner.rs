//! Provisioner intégré (ADR-007) : remplace external-provisioner, external-snapshotter,
//! snapshot-controller et external-resizer pour la classe `oasys-apfs`.
//! Boucle de réconciliation par sondage, idempotente : chaque passe relit tout l'état.

use crate::quantity::{from_bytes, to_bytes};
use crate::volumes::{VolumeSource, VolumeStore};
use crate::{CsiError, DRIVER_NAME, STORAGE_CLASS, error::Result};
use k8s_openapi::api::core::v1::{
    CSIPersistentVolumeSource, ObjectReference, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeSpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use kube::api::{Api, DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams};
use kube::core::{ApiResource, GroupVersionKind, ObjectMeta};
use kube::{Client, ResourceExt};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

const SNAPSHOT_GROUP: &str = "snapshot.storage.k8s.io";

fn volume_snapshot_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk(SNAPSHOT_GROUP, "v1", "VolumeSnapshot"),
        "volumesnapshots",
    )
}

/// Identifiant du volume d'une PVC (convention external-provisioner : `pvc-<uid>`).
pub fn volume_id(claim: &PersistentVolumeClaim) -> Option<String> {
    claim.metadata.uid.as_ref().map(|uid| format!("pvc-{uid}"))
}

/// Identifiant du snapshot d'un VolumeSnapshot : `snapshot-<uid>`.
pub fn snapshot_id(uid: &str) -> String {
    format!("snapshot-{uid}")
}

fn requested_bytes(claim: &PersistentVolumeClaim) -> Result<u64> {
    let storage = claim
        .spec
        .as_ref()
        .and_then(|s| s.resources.as_ref())
        .and_then(|r| r.requests.as_ref())
        .and_then(|r| r.get("storage"))
        .ok_or_else(|| CsiError::InvalidArgument("requests.storage manquant".into()))?;
    to_bytes(&storage.0)
}

fn is_ours(claim: &PersistentVolumeClaim) -> bool {
    claim
        .spec
        .as_ref()
        .and_then(|s| s.storage_class_name.as_deref())
        == Some(STORAGE_CLASS)
}

/// PV à créer pour une PVC en attente.
pub fn persistent_volume(
    claim: &PersistentVolumeClaim,
    id: &str,
    capacity_bytes: u64,
) -> PersistentVolume {
    let spec = claim.spec.clone().unwrap_or_default();
    PersistentVolume {
        metadata: ObjectMeta {
            name: Some(id.to_string()),
            annotations: Some(BTreeMap::from([(
                "pv.kubernetes.io/provisioned-by".to_string(),
                DRIVER_NAME.to_string(),
            )])),
            ..Default::default()
        },
        spec: Some(PersistentVolumeSpec {
            capacity: Some(BTreeMap::from([(
                "storage".to_string(),
                Quantity(from_bytes(capacity_bytes)),
            )])),
            access_modes: spec.access_modes,
            persistent_volume_reclaim_policy: Some("Delete".into()),
            storage_class_name: Some(STORAGE_CLASS.into()),
            volume_mode: Some("Filesystem".into()),
            claim_ref: Some(ObjectReference {
                api_version: Some("v1".into()),
                kind: Some("PersistentVolumeClaim".into()),
                namespace: claim.metadata.namespace.clone(),
                name: claim.metadata.name.clone(),
                uid: claim.metadata.uid.clone(),
                ..Default::default()
            }),
            csi: Some(CSIPersistentVolumeSource {
                driver: DRIVER_NAME.into(),
                volume_handle: id.to_string(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        status: None,
    }
}

pub struct Provisioner {
    client: Client,
    store: VolumeStore,
}

impl Provisioner {
    pub fn new(client: Client, store: VolumeStore) -> Self {
        Self { client, store }
    }

    pub async fn run(self, interval: Duration) {
        loop {
            if let Err(error) = self.reconcile().await {
                tracing::warn!(%error, "réconciliation du stockage");
            }
            tokio::time::sleep(interval).await;
        }
    }

    pub async fn reconcile(&self) -> Result<()> {
        let claims: Vec<PersistentVolumeClaim> = Api::all(self.client.clone())
            .list(&ListParams::default())
            .await?
            .items;
        let volumes: Vec<PersistentVolume> = Api::all(self.client.clone())
            .list(&ListParams::default())
            .await?
            .items;
        for claim in claims.iter().filter(|c| is_ours(c)) {
            if let Err(error) = self.reconcile_claim(claim, &volumes).await {
                tracing::warn!(claim = %claim.name_any(), %error, "PVC");
            }
        }
        self.release_volumes(&volumes).await?;
        self.reconcile_snapshots(&claims, &volumes).await
    }

    async fn source_of(
        &self,
        claim: &PersistentVolumeClaim,
        volumes: &[PersistentVolume],
    ) -> Result<Option<VolumeSource>> {
        let Some(source) = claim.spec.as_ref().and_then(|s| {
            s.data_source_ref
                .clone()
                .map(|r| (r.api_group, r.kind, r.name))
                .or_else(|| s.data_source.clone().map(|r| (r.api_group, r.kind, r.name)))
        }) else {
            return Ok(None);
        };
        let namespace = claim.namespace().unwrap_or_default();
        match (source.0.as_deref(), source.1.as_str()) {
            (Some(SNAPSHOT_GROUP), "VolumeSnapshot") => {
                let api: Api<DynamicObject> = Api::namespaced_with(
                    self.client.clone(),
                    &namespace,
                    &volume_snapshot_resource(),
                );
                let snapshot = api.get(&source.2).await?;
                let uid = snapshot.metadata.uid.unwrap_or_default();
                Ok(Some(VolumeSource::Snapshot(snapshot_id(&uid))))
            }
            (None | Some(""), "PersistentVolumeClaim") => {
                let origin: PersistentVolumeClaim =
                    Api::namespaced(self.client.clone(), &namespace)
                        .get(&source.2)
                        .await?;
                let pv = origin.spec.and_then(|s| s.volume_name).unwrap_or_default();
                let handle = volumes
                    .iter()
                    .find(|v| v.metadata.name.as_deref() == Some(pv.as_str()))
                    .and_then(|v| {
                        v.spec
                            .as_ref()?
                            .csi
                            .as_ref()
                            .map(|c| c.volume_handle.clone())
                    })
                    .ok_or_else(|| {
                        CsiError::FailedPrecondition(format!("PVC source {} non liée", source.2))
                    })?;
                Ok(Some(VolumeSource::Volume(handle)))
            }
            (group, kind) => Err(CsiError::InvalidArgument(format!(
                "dataSource non pris en charge : {kind}.{}",
                group.unwrap_or("")
            ))),
        }
    }

    async fn reconcile_claim(
        &self,
        claim: &PersistentVolumeClaim,
        volumes: &[PersistentVolume],
    ) -> Result<()> {
        let Some(id) = volume_id(claim) else {
            return Ok(());
        };
        let requested = requested_bytes(claim)?;
        let bound_to = claim.spec.as_ref().and_then(|s| s.volume_name.clone());
        match bound_to {
            None => {
                if volumes
                    .iter()
                    .any(|v| v.metadata.name.as_deref() == Some(id.as_str()))
                {
                    return Ok(());
                }
                let source = self.source_of(claim, volumes).await?;
                let volume = self.store.create_volume(&id, requested, source)?;
                let pv = persistent_volume(claim, &id, volume.capacity_bytes);
                match Api::<PersistentVolume>::all(self.client.clone())
                    .create(&PostParams::default(), &pv)
                    .await
                {
                    Ok(_) => {
                        tracing::info!(claim = %claim.name_any(), volume = %id, "volume provisionné")
                    }
                    Err(kube::Error::Api(status)) if status.code == 409 => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Some(pv_name) => {
                let Some(volume) = self.store.volume(&id)? else {
                    return Ok(());
                };
                let current = claim
                    .status
                    .as_ref()
                    .and_then(|s| s.capacity.as_ref())
                    .and_then(|c| c.get("storage"))
                    .map(|q| to_bytes(&q.0))
                    .transpose()?
                    .unwrap_or(volume.capacity_bytes);
                if requested <= current {
                    return Ok(());
                }
                let expanded = self.store.expand_volume(&id, requested)?;
                let quantity = from_bytes(expanded.capacity_bytes);
                let params = PatchParams::default();
                Api::<PersistentVolume>::all(self.client.clone())
                    .patch(
                        &pv_name,
                        &params,
                        &Patch::Merge(json!({"spec": {"capacity": {"storage": quantity}}})),
                    )
                    .await?;
                Api::<PersistentVolumeClaim>::namespaced(
                    self.client.clone(),
                    &claim.namespace().unwrap_or_default(),
                )
                .patch_status(
                    &claim.name_any(),
                    &params,
                    &Patch::Merge(json!({"status": {"capacity": {"storage": quantity}}})),
                )
                .await?;
                tracing::info!(claim = %claim.name_any(), %quantity, "volume agrandi");
            }
        }
        Ok(())
    }

    /// PV libérés (PVC supprimée, politique Delete) : suppression du dossier puis du PV.
    async fn release_volumes(&self, volumes: &[PersistentVolume]) -> Result<()> {
        let api: Api<PersistentVolume> = Api::all(self.client.clone());
        for pv in volumes {
            let Some(spec) = &pv.spec else { continue };
            let Some(csi) = spec.csi.as_ref().filter(|c| c.driver == DRIVER_NAME) else {
                continue;
            };
            let released = pv.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Released");
            if released && spec.persistent_volume_reclaim_policy.as_deref() == Some("Delete") {
                self.store.delete_volume(&csi.volume_handle)?;
                match api.delete(&pv.name_any(), &DeleteParams::default()).await {
                    Ok(_) | Err(kube::Error::Api(_)) => {
                        tracing::info!(volume = %csi.volume_handle, "volume supprimé")
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    /// VolumeSnapshots : création et statut ; snapshots orphelins supprimés.
    async fn reconcile_snapshots(
        &self,
        claims: &[PersistentVolumeClaim],
        volumes: &[PersistentVolume],
    ) -> Result<()> {
        let api: Api<DynamicObject> =
            Api::all_with(self.client.clone(), &volume_snapshot_resource());
        let snapshots = match api.list(&ListParams::default()).await {
            Ok(list) => list.items,
            Err(kube::Error::Api(status)) if status.code == 404 => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let mut live = HashSet::new();
        for snapshot in &snapshots {
            let (Some(uid), Some(namespace)) = (
                snapshot.metadata.uid.clone(),
                snapshot.metadata.namespace.clone(),
            ) else {
                continue;
            };
            let id = snapshot_id(&uid);
            live.insert(id.clone());
            if snapshot
                .data
                .pointer("/status/readyToUse")
                .and_then(|v| v.as_bool())
                == Some(true)
            {
                continue;
            }
            let Some(claim_name) = snapshot
                .data
                .pointer("/spec/source/persistentVolumeClaimName")
                .and_then(|v| v.as_str())
            else {
                continue;
            };
            let handle = claims
                .iter()
                .find(|c| {
                    c.metadata.namespace.as_deref() == Some(namespace.as_str())
                        && c.metadata.name.as_deref() == Some(claim_name)
                })
                .and_then(|c| c.spec.as_ref()?.volume_name.clone())
                .and_then(|pv| {
                    volumes
                        .iter()
                        .find(|v| v.metadata.name.as_deref() == Some(pv.as_str()))
                })
                .and_then(|v| {
                    v.spec
                        .as_ref()?
                        .csi
                        .as_ref()
                        .filter(|c| c.driver == DRIVER_NAME)
                        .map(|c| c.volume_handle.clone())
                });
            let Some(handle) = handle else { continue };
            let created = self.store.create_snapshot(&id, &handle)?;
            let status = json!({"status": {
                "readyToUse": true,
                "restoreSize": from_bytes(created.size_bytes),
                "creationTime": k8s_openapi::jiff::Timestamp::from_millisecond(created.created_ms as i64)
                    .map(|t| t.to_string())
                    .unwrap_or_default(),
            }});
            Api::<DynamicObject>::namespaced_with(
                self.client.clone(),
                &namespace,
                &volume_snapshot_resource(),
            )
            .patch_status(
                &snapshot.name_any(),
                &PatchParams::default(),
                &Patch::Merge(status),
            )
            .await?;
            tracing::info!(snapshot = %snapshot.name_any(), %id, "snapshot prêt");
        }
        for orphan in self
            .store
            .snapshots()?
            .into_iter()
            .filter(|s| !live.contains(&s.id))
        {
            self.store.delete_snapshot(&orphan.id)?;
            tracing::info!(snapshot = %orphan.id, "snapshot orphelin supprimé");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::{PersistentVolumeClaimSpec, VolumeResourceRequirements};

    fn claim() -> PersistentVolumeClaim {
        PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: Some("data".into()),
                namespace: Some("app".into()),
                uid: Some("1234".into()),
                ..Default::default()
            },
            spec: Some(PersistentVolumeClaimSpec {
                storage_class_name: Some(STORAGE_CLASS.into()),
                access_modes: Some(vec!["ReadWriteOnce".into()]),
                resources: Some(VolumeResourceRequirements {
                    requests: Some(BTreeMap::from([(
                        "storage".to_string(),
                        Quantity("2Gi".into()),
                    )])),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            status: None,
        }
    }

    #[test]
    fn pv_is_bound_to_its_claim_and_driver() {
        let claim = claim();
        assert!(is_ours(&claim));
        let id = volume_id(&claim).expect("uid");
        assert_eq!(id, "pvc-1234");
        assert_eq!(requested_bytes(&claim).expect("bytes"), 2 << 30);
        let pv = persistent_volume(&claim, &id, 2 << 30);
        let spec = pv.spec.expect("spec");
        assert_eq!(
            spec.claim_ref.as_ref().and_then(|r| r.uid.as_deref()),
            Some("1234")
        );
        assert_eq!(
            spec.csi.as_ref().map(|c| c.volume_handle.as_str()),
            Some("pvc-1234")
        );
        assert_eq!(
            spec.capacity.and_then(|c| c.get("storage").cloned()),
            Some(Quantity("2Gi".into()))
        );
        assert_eq!(
            spec.persistent_volume_reclaim_policy.as_deref(),
            Some("Delete")
        );
        assert_eq!(snapshot_id("abc"), "snapshot-abc");
    }
}
