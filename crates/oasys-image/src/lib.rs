//! Store d'images OCI d'oasys-cri sur APFS.
//!
//! - `reference` : normalisation des références (`nginx` → `docker.io/library/nginx:latest`) ;
//! - `pull` : manifest arm64 (sinon amd64 + Rosetta), blobs vérifiés, via le miroir zot si présent ;
//! - `store` : blobs adressés par contenu + index LiliaDB (`cri_images`) ;
//! - `rootfs` : un ext4 par image, cloné (`clonefile`) pour chaque conteneur (ADR-003).

mod error;
mod pull;
mod reference;
mod rootfs;
mod store;

pub use error::{ImageError, Result};
pub use oci_client::secrets::RegistryAuth;
pub use pull::{Puller, arm64_then_amd64};
pub use reference::{DEFAULT_REGISTRY, ImageReference, MIRRORED_REGISTRIES};
pub use rootfs::{DEFAULT_ROOTFS_CAPACITY, Ext4Builder, clone_file};
pub use store::{ImageRecord, ImageStore, LayerRecord, RuntimeConfig};
