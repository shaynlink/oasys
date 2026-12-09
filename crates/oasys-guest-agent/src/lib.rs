//! oasys-guest-agent : agent des VM macOS (Virtualization.framework) et Windows (QEMU)
//! pilotées par oasys-vmd. Les invités Linux utilisent vminitd (Containerization).
//!
//! Contrat : `proto/guest/v1/agent.proto`. Transport : vsock sur macOS, TCP + mTLS sur Windows.

pub mod bootstrap;
pub mod confine;
pub mod error;
pub mod firewall;
pub mod network;
pub mod process;
pub mod service;
pub mod stats;
pub mod transport;

pub use error::AgentError;

/// Port vsock de l'agent (« OG »).
pub const VSOCK_PORT: u32 = 0x4f47;
/// Port TCP de l'agent sur l'IP de la VM (Windows).
pub const TCP_PORT: u16 = 7447;
