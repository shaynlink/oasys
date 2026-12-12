//! oasys-cri : runtime CRI v1 où chaque pod est une micro-VM Apple (Virtualization.framework)
//! pilotée par `oasys-vmd`. Voir `docs/oasys-cri/BLUEPRINT.md` et `DECISIONS.md`.

pub mod config;
mod containers;
pub mod error;
pub mod guest;
mod images;
pub mod kube_pods;
pub mod metrics;
pub mod plan;
pub mod process;
pub mod reconcile;
pub mod runtime;
pub mod server;
pub mod state;
mod stats;
pub mod streaming;
mod views;

pub use config::CriConfig;
pub use error::{CriError, Result};
pub use metrics::Metrics;
pub use runtime::Runtime;
pub use server::CriService;
