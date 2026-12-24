//! Réseau des pod-vm d'oasys-cri.
//!
//! - `ipam` : adresses du pod CIDR (LiliaDB `cri_ipam`), la passerelle est l'hôte ;
//! - `services` : DNAT ClusterIP → endpoints en nftables (équivalent kube-proxy) ;
//! - `policy` : NetworkPolicy (entrée) traduites en règles nftables par pod-vm ;
//! - `ruleset` : ruleset complet appliqué atomiquement dans chaque VM ;
//! - `guest` : pf (macOS) et portproxy + DNS (Windows) pour les pods non Linux ;
//! - `watcher` : observation kube-rs et reprogrammation des VM.
//!
//! Depuis le Mac, les IP de pods sont joignables directement : vmnet (mode partagé) place
//! l'hôte sur la passerelle du sous-réseau, sans route supplémentaire.

pub mod guest;
pub mod ipam;
pub mod policy;
pub mod ruleset;
pub mod services;
pub mod watcher;

pub use guest::{GuestNetwork, PodRules, PortProxyView, render_pf_ruleset, windows_rules};
pub use ipam::{InfraAddresses, Ipam, IpamError, infra_addresses};
pub use policy::{
    IngressPort, IngressRule, IngressSource, NamespaceView, PodView, ingress_rules,
    render_policy_rules, selector_matches,
};
pub use ruleset::{render_loopback_table, render_pod_ruleset};
pub use services::{ServicePortView, ServiceView, render_service_rules, service_views};
pub use watcher::{LocalPod, PodVmTarget, pod_view};
