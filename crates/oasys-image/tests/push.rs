//! Publication puis relecture d'une image de VM Windows contre un registre OCI en mémoire :
//! `push_vm_image` → `Puller::pull` → `ImageStore::clone_vm` restitue le disque et la NVRAM.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use oasys_cri_state::CriStore;
use oasys_image::vm_image::VmConfigJson;
use oasys_image::{
    DarwinImagePush, ImageReference, ImageStore, Puller, RegistryAuth, VmImagePush,
    push_darwin_image, push_vm_image,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Registry {
    uploads: HashMap<String, Vec<u8>>,
    blobs: HashMap<String, Vec<u8>>,
    /// Référence (tag ou digest) → (type de média, contenu).
    manifests: HashMap<String, (String, Vec<u8>)>,
    next_upload: usize,
}

type Shared = Arc<Mutex<Registry>>;

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

fn located(status: StatusCode, location: String) -> Response {
    let mut response = status.into_response();
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&location).expect("location"),
    );
    response
}

/// Sous-ensemble de l'API OCI Distribution utilisé par oci-client (push par morceaux, pull).
async fn handle(
    State(registry): State<Shared>,
    method: Method,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    if path == "/v2/" {
        return StatusCode::OK.into_response();
    }
    let mut registry = registry.lock().expect("registre");
    if let Some((repo, upload)) = path
        .strip_prefix("/v2/")
        .and_then(|p| p.split_once("/blobs/uploads/"))
    {
        let (repo, upload) = (repo.to_string(), upload.to_string());
        return match method {
            Method::POST => {
                registry.next_upload += 1;
                let id = registry.next_upload.to_string();
                registry.uploads.insert(id.clone(), Vec::new());
                located(
                    StatusCode::ACCEPTED,
                    format!("/v2/{repo}/blobs/uploads/{id}"),
                )
            }
            Method::PATCH => {
                let data = registry.uploads.entry(upload.clone()).or_default();
                data.extend_from_slice(&body);
                let end = data.len().saturating_sub(1);
                let mut response = located(
                    StatusCode::ACCEPTED,
                    format!("/v2/{repo}/blobs/uploads/{upload}"),
                );
                response.headers_mut().insert(
                    header::RANGE,
                    HeaderValue::from_str(&format!("0-{end}")).expect("range"),
                );
                response
            }
            Method::PUT => {
                let mut data = registry.uploads.remove(&upload).unwrap_or_default();
                data.extend_from_slice(&body);
                let expected = query.get("digest").cloned().unwrap_or_default();
                if digest(&data) != expected {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                registry.blobs.insert(expected.clone(), data);
                located(StatusCode::CREATED, format!("/v2/{repo}/blobs/{expected}"))
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        };
    }
    if let Some((_, blob)) = path
        .strip_prefix("/v2/")
        .and_then(|p| p.split_once("/blobs/"))
    {
        return match registry.blobs.get(blob) {
            Some(data) if method == Method::HEAD => {
                ([(header::CONTENT_LENGTH, data.len().to_string())], ()).into_response()
            }
            Some(data) => data.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if let Some((repo, reference)) = path
        .strip_prefix("/v2/")
        .and_then(|p| p.split_once("/manifests/"))
    {
        if method == Method::PUT {
            let media_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let manifest_digest = digest(&body);
            registry
                .manifests
                .insert(reference.to_string(), (media_type.clone(), body.to_vec()));
            registry
                .manifests
                .insert(manifest_digest.clone(), (media_type, body.to_vec()));
            let mut response = located(
                StatusCode::CREATED,
                format!("/v2/{repo}/manifests/{manifest_digest}"),
            );
            response.headers_mut().insert(
                "Docker-Content-Digest",
                HeaderValue::from_str(&manifest_digest).expect("digest"),
            );
            return response;
        }
        return match registry.manifests.get(reference) {
            Some((media_type, data)) => (
                [
                    (header::CONTENT_TYPE, media_type.clone()),
                    ("Docker-Content-Digest".parse().expect("nom"), digest(data)),
                ],
                if method == Method::HEAD {
                    Vec::new()
                } else {
                    data.clone()
                },
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn windows_vm_image_round_trips_through_a_registry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let host = listener.local_addr().expect("addr").to_string();
    let app = axum::Router::new()
        .fallback(handle)
        .with_state(Shared::default());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let dir = tempfile::tempdir().expect("tmp");
    let disk = dir.path().join("disk.img");
    let mut content: Vec<u8> = (0..3 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    content[1_000_000..2_000_000].fill(0);
    std::fs::write(&disk, &content).expect("disque");
    let nvram = dir.path().join("vars.fd");
    std::fs::write(&nvram, vec![0xa5u8; 64 * 1024]).expect("nvram");
    let config: VmConfigJson = serde_json::from_value(serde_json::json!({
        "version": 1, "os": "windows", "arch": "arm64",
        "cpuCount": 4, "memorySize": 8u64 << 30,
    }))
    .expect("config");
    let reference = ImageReference::parse(&format!("{host}/acme/windows-11:arm64")).expect("ref");
    push_vm_image(VmImagePush {
        reference: &reference,
        auth: &RegistryAuth::Anonymous,
        insecure: true,
        config: &config,
        disk: &disk,
        nvram: &nvram,
    })
    .await
    .expect("push");

    let state = Arc::new(CriStore::open(&dir.path().join("state.lilia")).expect("state"));
    let store = ImageStore::new(dir.path().join("images"), state).expect("store");
    let record = Puller::new(store.clone(), Some(host))
        .pull(&reference, &RegistryAuth::Anonymous)
        .await
        .expect("pull");
    let vm = record.vm.clone().expect("image de VM");
    assert_eq!((record.os.as_str(), vm.os.as_str()), ("windows", "windows"));
    assert_eq!(vm.disk_bytes, content.len() as u64);
    assert_eq!(vm.cpu_count, 4);
    let files = store.clone_vm(&record, "sandbox-1").expect("clone");
    assert_eq!(std::fs::read(&files.disk).expect("disque cloné"), content);
    assert_eq!(
        std::fs::read(&files.nvram).expect("nvram clonée"),
        vec![0xa5u8; 64 * 1024]
    );
}

#[tokio::test]
async fn darwin_image_round_trips_through_a_registry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let host = listener.local_addr().expect("addr").to_string();
    let app = axum::Router::new()
        .fallback(handle)
        .with_state(Shared::default());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let mut builder = tar::Builder::new(Vec::new());
    let script = b"#!/bin/sh\necho runner\n";
    let mut header = tar::Header::new_gnu();
    header.set_size(script.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(&mut header, "actions-runner/run.sh", &script[..])
        .expect("entrée");
    let layer_tar = builder.into_inner().expect("tar");
    let reference =
        ImageReference::parse(&format!("{host}/oasys/darwin-runner:test")).expect("ref");
    push_darwin_image(DarwinImagePush {
        reference: &reference,
        auth: &RegistryAuth::Anonymous,
        insecure: true,
        layer_tar,
    })
    .await
    .expect("push");

    let dir = tempfile::tempdir().expect("tmp");
    let state = Arc::new(CriStore::open(&dir.path().join("state.lilia")).expect("state"));
    let store = ImageStore::new(dir.path().join("images"), state).expect("store");
    let record = Puller::new(store.clone(), Some(host))
        .pull(&reference, &RegistryAuth::Anonymous)
        .await
        .expect("pull");
    assert_eq!((record.os.as_str(), record.vm.is_none()), ("darwin", true));
    let root = store
        .clone_darwin_root(&record, "sandbox-1", "runner")
        .expect("racine");
    let run = root.join("actions-runner/run.sh");
    assert_eq!(std::fs::read(&run).expect("run.sh"), script);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&run).expect("meta").permissions().mode() & 0o777,
        0o755
    );
}
