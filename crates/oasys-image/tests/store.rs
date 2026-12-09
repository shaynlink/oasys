use oasys_cri_state::CriStore;
use oasys_image::{Ext4Builder, ImageRecord, ImageStore, LayerRecord, RuntimeConfig, clone_file};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

fn store() -> (tempfile::TempDir, ImageStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = Arc::new(CriStore::open(&dir.path().join("state.lilia")).expect("state"));
    let store = ImageStore::new(dir.path().join("images"), state).expect("store");
    (dir, store)
}

fn record(id: &str, tags: &[&str], layers: &[&str]) -> ImageRecord {
    ImageRecord {
        id: id.into(),
        repo_tags: tags.iter().map(|t| t.to_string()).collect(),
        repo_digests: vec![format!("docker.io/library/app@{}", digest(id.as_bytes()))],
        manifest_digest: digest(id.as_bytes()),
        layers: layers
            .iter()
            .map(|d| LayerRecord {
                digest: d.to_string(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                size: 3,
                annotations: Default::default(),
            })
            .collect(),
        config: RuntimeConfig::default(),
        architecture: "arm64".into(),
        os: "linux".into(),
        vm: None,
        size_bytes: 3,
        pulled_at_ms: 0,
    }
}

#[test]
fn resolve_by_tag_id_prefix_and_digest() {
    let (_dir, store) = store();
    let id = digest(b"config-a");
    let image = record(&id, &["docker.io/library/app:1.0"], &[]);
    store.put(&image).expect("put");
    assert_eq!(
        store.resolve("app:1.0").expect("tag").map(|r| r.id),
        Some(id.clone())
    );
    assert_eq!(
        store.resolve(&id).expect("id").map(|r| r.id),
        Some(id.clone())
    );
    assert_eq!(
        store.resolve(&id[7..19]).expect("prefix").map(|r| r.id),
        Some(id.clone())
    );
    let by_digest = format!("app@{}", digest(id.as_bytes()));
    assert_eq!(
        store.resolve(&by_digest).expect("digest").map(|r| r.id),
        Some(id)
    );
    assert!(store.resolve("app:2.0").expect("missing").is_none());
}

#[test]
fn retag_moves_the_tag_to_the_newest_image() {
    let (_dir, store) = store();
    let old = record(&digest(b"old"), &["docker.io/library/app:latest"], &[]);
    let new = record(&digest(b"new"), &["docker.io/library/app:latest"], &[]);
    store.retag(&old).expect("old");
    store.retag(&new).expect("new");
    let old_now = store.resolve(&old.id).expect("old").expect("present");
    assert!(old_now.repo_tags.is_empty());
    assert_eq!(
        store.resolve("app").expect("latest").map(|r| r.id),
        Some(new.id)
    );
}

#[tokio::test]
async fn remove_collects_unshared_blobs_only() {
    let (_dir, store) = store();
    let shared = digest(b"shared-layer");
    let own = digest(b"own-layer");
    for d in [&shared, &own] {
        std::fs::write(store.blob_path(d).expect("path"), b"x").expect("blob");
    }
    let a = record(&digest(b"a"), &["docker.io/library/a:1"], &[&shared, &own]);
    let b = record(&digest(b"b"), &["docker.io/library/b:1"], &[&shared]);
    store.put(&a).expect("a");
    store.put(&b).expect("b");
    assert!(store.remove(&a.id).expect("remove"));
    assert!(store.has_blob(&shared).expect("shared"));
    assert!(!store.has_blob(&own).expect("own"));
    assert!(!store.remove(&a.id).expect("again"));
}

struct FakeBuilder {
    calls: AtomicUsize,
}

impl Ext4Builder for FakeBuilder {
    async fn build(
        &self,
        layers: Vec<(PathBuf, String)>,
        output: PathBuf,
        _capacity: u64,
    ) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let content = layers
            .iter()
            .map(|(p, _)| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(output, content).map_err(|e| e.to_string())
    }
}

#[tokio::test]
async fn rootfs_is_built_once_and_cloned_copy_on_write() {
    let (_dir, store) = store();
    let image = record(
        &digest(b"img"),
        &["docker.io/library/img:1"],
        &[&digest(b"l1"), &digest(b"l2")],
    );
    let builder = FakeBuilder {
        calls: AtomicUsize::new(0),
    };
    let rootfs = store.ensure_rootfs(&image, &builder).await.expect("build");
    store.ensure_rootfs(&image, &builder).await.expect("reuse");
    assert_eq!(builder.calls.load(Ordering::SeqCst), 1);
    let original = std::fs::read_to_string(&rootfs).expect("read");
    assert_eq!(original.lines().count(), 2);

    let first = store
        .clone_rootfs(&image, "sandbox-1", "app")
        .expect("clone 1");
    let second = store
        .clone_rootfs(&image, "sandbox-1", "sidecar")
        .expect("clone 2");
    std::fs::write(&first, "modifié").expect("write clone");
    assert_eq!(std::fs::read_to_string(&rootfs).expect("orig"), original);
    assert_eq!(std::fs::read_to_string(&second).expect("other"), original);
    store.remove_sandbox("sandbox-1").expect("cleanup");
    assert!(!first.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn clonefile_shares_blocks_on_apfs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = dir.path().join("big.ext4");
    std::fs::write(&source, vec![7u8; 32 * 1024 * 1024]).expect("write");
    let free = || {
        // SAFETY: statfs reçoit un chemin C valide et une structure zéro-initialisée.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        let path = std::ffi::CString::new(dir.path().to_str().expect("utf8")).expect("cstr");
        assert_eq!(unsafe { libc::statfs(path.as_ptr(), &mut stat) }, 0);
        stat.f_bavail * u64::from(stat.f_bsize)
    };
    let before = free();
    for i in 0..4 {
        clone_file(&source, &dir.path().join(format!("clone-{i}.ext4"))).expect("clone");
    }
    let consumed = before.saturating_sub(free());
    assert!(
        consumed < 16 * 1024 * 1024,
        "4 clones ont consommé {consumed} octets"
    );
}

#[tokio::test]
#[ignore] // requiert l'accès réseau à docker.io
async fn pulls_busybox_from_docker_hub() {
    let (_dir, store) = store();
    let puller = oasys_image::Puller::new(store.clone(), None);
    let reference = oasys_image::ImageReference::parse("busybox:1.37").expect("ref");
    let image = puller
        .pull(&reference, &oasys_image::RegistryAuth::Anonymous)
        .await
        .expect("pull");
    assert_eq!(image.architecture, "arm64");
    assert!(
        image
            .repo_tags
            .contains(&"docker.io/library/busybox:1.37".to_string())
    );
    for layer in &image.layers {
        assert!(store.has_blob(&layer.digest).expect("blob"));
    }
}
