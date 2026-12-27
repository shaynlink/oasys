//! Store d'images OCI d'oasys-cri sur APFS.
//!
//! - `reference` : normalisation des références (`nginx` → `docker.io/library/nginx:latest`) ;
//! - `pull` : manifest arm64 (sinon amd64 + Rosetta), blobs vérifiés, via le miroir zot si présent ;
//! - `store` : blobs adressés par contenu + index LiliaDB (`cri_images`) ;
//! - `rootfs` : un ext4 par image, cloné (`clonefile`) pour chaque conteneur (ADR-003) ;
//! - `push` : publication des images de VM construites par Oasys (Windows) ;
//! - `darwin` : racines des conteneurs du runtime Darwin sans VM (ADR-012) ;
//! - `vm_image` : images de VM macOS/Windows au format OCI de Tart (ADR-010, ADR-012).

mod darwin;
mod error;
mod pull;
mod push;
mod reference;
mod rootfs;
mod store;
pub mod vm_image;

pub use error::{ImageError, Result};
pub use oci_client::secrets::RegistryAuth;
pub use pull::{Puller, arm64_then_amd64};
pub use push::{DarwinImagePush, VmImagePush, push_darwin_image, push_vm_image};
pub use reference::{DEFAULT_REGISTRY, ImageReference, MIRRORED_REGISTRIES};
pub use rootfs::{DEFAULT_ROOTFS_CAPACITY, Ext4Builder, clone_file};
pub use store::{ImageRecord, ImageStore, ImageUser, LayerRecord, RuntimeConfig};
pub use vm_image::{VmFiles, VmImageInfo};
