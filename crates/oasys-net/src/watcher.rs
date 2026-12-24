use crate::guest::{GuestNetwork, PodRules, render_pf_ruleset, windows_rules};
use crate::policy::{NamespaceView, PodView};
use crate::ruleset::render_pod_ruleset;
use crate::services::service_views;
use futures::StreamExt;
use k8s_openapi::api::core::v1::{Namespace, Pod, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::runtime::reflector::{self, Store};
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Api, Client, Resource};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Pod-vm locale à programmer : identifiant de sandbox + identité Kubernetes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPod {
    pub sandbox_id: String,
    pub namespace: String,
    pub name: String,
    pub ip: Ipv4Addr,
    pub guest: GuestNetwork,
}

/// Fournit les sandboxes prêtes et applique les règles d'un pod (via oasys-vmd).
pub trait PodVmTarget: Send + Sync + 'static {
    fn local_pods(&self) -> Vec<LocalPod>;
    fn apply_rules(
        &self,
        sandbox_id: &str,
        rules: PodRules,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// Convertit un Pod de l'API en vue (IP, labels, ports nommés).
pub fn pod_view(pod: &Pod) -> Option<PodView> {
    let ip = pod.status.as_ref()?.pod_ip.as_deref()?.parse().ok()?;
    let named_ports = pod
        .spec
        .iter()
        .flat_map(|s| s.containers.iter())
        .flat_map(|c| c.ports.iter().flatten())
        .filter_map(|p| {
            let port = u16::try_from(p.container_port).ok()?;
            Some((
                p.name.clone()?,
                (p.protocol.clone().unwrap_or_else(|| "TCP".into()), port),
            ))
        })
        .collect();
    Some(PodView {
        namespace: pod.metadata.namespace.clone().unwrap_or_default(),
        name: pod.metadata.name.clone().unwrap_or_default(),
        ip,
        labels: pod.metadata.labels.clone().unwrap_or_default(),
        named_ports,
    })
}

fn spawn_reflector<K>(api: Api<K>, generation: Arc<AtomicU64>) -> Store<K>
where
    K: Resource + Clone + std::fmt::Debug + serde::de::DeserializeOwned + Send + Sync + 'static,
    K::DynamicType: Default + Eq + std::hash::Hash + Clone,
{
    let (reader, writer) = reflector::store();
    let stream = watcher(api, watcher::Config::default())
        .default_backoff()
        .reflect(writer)
        .applied_objects();
    tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(event) = stream.next().await {
            if event.is_ok() {
                generation.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    reader
}

/// Boucle de programmation réseau : observe Services, EndpointSlices, NetworkPolicies, Pods et
/// Namespaces, puis pousse dans chaque pod-vm le ruleset recalculé quand il a changé.
/// `gateway` : le Mac. `node_hosts` : adresses du nœud toujours autorisées en entrée (passerelle, node-vm).
/// `cluster_dns` : ClusterIP du DNS du cluster (DNS des VM Windows, voir `windows_rules`).
pub async fn run(
    client: Client,
    gateway: Ipv4Addr,
    node_hosts: Vec<Ipv4Addr>,
    cluster_dns: Vec<Ipv4Addr>,
    target: Arc<impl PodVmTarget>,
) {
    let generation = Arc::new(AtomicU64::new(0));
    let services = spawn_reflector(Api::<Service>::all(client.clone()), generation.clone());
    let slices = spawn_reflector(
        Api::<EndpointSlice>::all(client.clone()),
        generation.clone(),
    );
    let policies = spawn_reflector(
        Api::<NetworkPolicy>::all(client.clone()),
        generation.clone(),
    );
    let pods = spawn_reflector(Api::<Pod>::all(client.clone()), generation.clone());
    let namespaces = spawn_reflector(Api::<Namespace>::all(client), generation.clone());

    let mut applied: HashMap<String, PodRules> = HashMap::new();
    let mut seen_generation = u64::MAX;
    let mut seen_locals = Vec::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    loop {
        ticker.tick().await;
        let current = generation.load(Ordering::Relaxed);
        let locals = target.local_pods();
        if current == seen_generation && locals == seen_locals {
            continue;
        }
        let service_list: Vec<Service> = services.state().iter().map(|s| (**s).clone()).collect();
        let slice_list: Vec<EndpointSlice> = slices.state().iter().map(|s| (**s).clone()).collect();
        let views = service_views(&service_list, &slice_list);
        let policy_list: Vec<NetworkPolicy> =
            policies.state().iter().map(|p| (**p).clone()).collect();
        let pod_views: Vec<PodView> = pods.state().iter().filter_map(|p| pod_view(p)).collect();
        let namespace_views: Vec<NamespaceView> = namespaces
            .state()
            .iter()
            .map(|n| NamespaceView {
                name: n.metadata.name.clone().unwrap_or_default(),
                labels: n.metadata.labels.clone().unwrap_or_default(),
            })
            .collect();
        let mut all_applied = true;
        for local in &locals {
            let view = pod_views
                .iter()
                .find(|p| p.namespace == local.namespace && p.name == local.name)
                .cloned()
                .unwrap_or_else(|| PodView {
                    namespace: local.namespace.clone(),
                    name: local.name.clone(),
                    ip: local.ip,
                    labels: BTreeMap::new(),
                    named_ports: BTreeMap::new(),
                });
            let rules = match local.guest {
                GuestNetwork::Host => continue,
                GuestNetwork::Linux => PodRules::Nftables(render_pod_ruleset(
                    &view,
                    gateway,
                    &node_hosts,
                    &views,
                    &policy_list,
                    &pod_views,
                    &namespace_views,
                )),
                GuestNetwork::MacOs => PodRules::Pf(render_pf_ruleset(
                    &view,
                    &node_hosts,
                    &views,
                    &policy_list,
                    &pod_views,
                    &namespace_views,
                )),
                GuestNetwork::Windows => windows_rules(&views, &cluster_dns),
            };
            if applied.get(&local.sandbox_id) == Some(&rules) {
                continue;
            }
            match target.apply_rules(&local.sandbox_id, rules.clone()).await {
                Ok(()) => {
                    applied.insert(local.sandbox_id.clone(), rules);
                }
                Err(_) => all_applied = false,
            }
        }
        applied.retain(|id, _| locals.iter().any(|l| &l.sandbox_id == id));
        if all_applied {
            seen_generation = current;
            seen_locals = locals;
        }
    }
}
