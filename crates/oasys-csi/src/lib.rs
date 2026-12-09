//! oasys-csi : volumes persistants pour `oasys cri`.
//!
//! Un volume est un dossier APFS `<root>/volumes/<id>`, partagé en virtiofs avec la node-vm et
//! chaque pod-vm sous `/var/lib/oasys/volumes`. `NodePublishVolume` pose un lien symbolique à la
//! cible du kubelet ; snapshots, restaurations et clones sont des `clonefile` (copie sur écriture).
//! Faute de sidecars CSI dans le cluster, le provisioner (PVC → PV, snapshots, expansion) est
//! intégré au démon (ADR-007).

pub mod error;
pub mod provisioner;
pub mod quantity;
pub mod registration;
pub mod service;
pub mod volumes;

pub use error::CsiError;

/// Nom du pilote (CSIDriver, StorageClass `oasys-apfs`).
pub const DRIVER_NAME: &str = "oasys.dev";
/// Classe de stockage gérée par le provisioner intégré.
pub const STORAGE_CLASS: &str = "oasys-apfs";
/// Identifiant du nœud unique du cluster.
pub const NODE_ID: &str = "oasys-node";
/// Racine des volumes vue depuis les VM.
pub const GUEST_VOLUMES: &str = "/var/lib/oasys/volumes";
/// Racine du kubelet vue depuis la node-vm.
pub const GUEST_KUBELET_ROOT: &str = "/var/lib/kubelet";
/// Socket CSI vu par le kubelet (relais vsock vers le socket hôte).
pub const GUEST_CSI_ENDPOINT: &str = "/var/lib/kubelet/plugins/oasys.dev/csi.sock";
