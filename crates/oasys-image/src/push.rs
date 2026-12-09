//! Publication d'une image de VM au format OCI de Tart (`oasys vm image build windows`) :
//! couche config, morceaux `disk.v2` (LZ4 d'Apple, 512 Mio), NVRAM / variables UEFI.

use crate::error::{ImageError, Result, io};
use crate::reference::ImageReference;
use crate::vm_image::{
    EncodedLayer, TART_CONFIG, TART_NVRAM, UNCOMPRESSED_DISK_SIZE, VmConfigJson, encode_disk,
};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::manifest::{
    IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciImageManifest, OciManifest,
};
use oci_client::secrets::RegistryAuth;
use oci_client::{Reference, RegistryOperation};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// Image de VM à publier.
pub struct VmImagePush<'a> {
    pub reference: &'a ImageReference,
    pub auth: &'a RegistryAuth,
    /// Registre servi en HTTP (registre local d'Oasys, ex. `127.0.0.1:5050`).
    pub insecure: bool,
    pub config: &'a VmConfigJson,
    pub disk: &'a Path,
    pub nvram: &'a Path,
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

async fn push_layer(
    client: &oci_client::Client,
    reference: &Reference,
    layer: EncodedLayer,
) -> Result<OciDescriptor> {
    let digest = layer.digest();
    let size = layer.data.len() as i64;
    client.push_blob(reference, layer.data, &digest).await?;
    Ok(OciDescriptor {
        media_type: layer.media_type.into(),
        digest,
        size,
        annotations: (!layer.annotations.is_empty()).then_some(layer.annotations),
        ..Default::default()
    })
}

/// Pousse l'image et renvoie l'URL du manifest publié.
pub async fn push_vm_image(push: VmImagePush<'_>) -> Result<String> {
    let host = push.reference.registry.clone();
    let client = oci_client::Client::new(ClientConfig {
        protocol: if push.insecure {
            ClientProtocol::HttpsExcept(vec![host])
        } else {
            ClientProtocol::Https
        },
        ..Default::default()
    });
    let reference = push.reference.to_oci();
    client
        .auth(&reference, push.auth, RegistryOperation::Push)
        .await?;

    let mut layers = vec![
        push_layer(
            &client,
            &reference,
            EncodedLayer {
                media_type: TART_CONFIG,
                data: serde_json::to_vec(push.config)?,
                annotations: BTreeMap::new(),
            },
        )
        .await?,
    ];

    // Encodage (CPU, E/S) hors du runtime async, publication au fil de l'eau : un seul
    // morceau de 512 Mio en mémoire à la fois.
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<EncodedLayer>(1);
    let disk = push.disk.to_path_buf();
    let encoder = tokio::task::spawn_blocking(move || {
        encode_disk(&disk, |layer| {
            sender.blocking_send(layer).map_err(|_| {
                ImageError::VmImage("publication interrompue pendant l'encodage du disque".into())
            })
        })
    });
    while let Some(layer) = receiver.recv().await {
        layers.push(push_layer(&client, &reference, layer).await?);
    }
    let disk_bytes = encoder
        .await
        .map_err(|e| ImageError::VmImage(format!("encodage du disque : {e}")))??;

    let nvram = tokio::fs::read(push.nvram).await.map_err(io(push.nvram))?;
    layers.push(
        push_layer(
            &client,
            &reference,
            EncodedLayer {
                media_type: TART_NVRAM,
                data: nvram,
                annotations: BTreeMap::new(),
            },
        )
        .await?,
    );

    let oci_config = serde_json::to_vec(&serde_json::json!({
        "architecture": push.config.arch,
        "os": push.config.os,
    }))?;
    let config_digest = digest(&oci_config);
    let config_size = oci_config.len() as i64;
    client
        .push_blob(&reference, oci_config, &config_digest)
        .await?;
    let manifest = OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MEDIA_TYPE.into()),
        config: OciDescriptor {
            media_type: IMAGE_CONFIG_MEDIA_TYPE.into(),
            digest: config_digest,
            size: config_size,
            ..Default::default()
        },
        layers,
        annotations: Some(BTreeMap::from([(
            UNCOMPRESSED_DISK_SIZE.to_string(),
            disk_bytes.to_string(),
        )])),
        ..Default::default()
    };
    Ok(client
        .push_manifest(&reference, &OciManifest::Image(manifest))
        .await?)
}
