use anyhow::{Context, Result, bail};
use base64::Engine;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Node, Pod, Secret, Service};
use k8s_openapi::api::networking::v1::{Ingress, IngressBackend};
use k8s_openapi::api::storage::v1::StorageClass;
use kube::api::{
    Api, AttachParams, DeleteParams, DynamicObject, GroupVersionKind, ListParams, Patch,
    PatchParams,
};
use kube::config::{Config, KubeConfigOptions};
use kube::discovery::{ApiCapabilities, ApiResource, Discovery, Scope};
use kube::{Client, ResourceExt};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

/// Owner of the fields Oasys applies.
const FIELD_MANAGER: &str = "oasys";

/// API endpoint and identity of the object a document describes.
struct ObjectTarget {
    api: Api<DynamicObject>,
    name: String,
    label: String,
}

/// Helm release as recorded in the cluster.
#[derive(Debug, Clone, PartialEq)]
pub struct HelmRelease {
    pub name: String,
    pub chart_version: String,
    /// Values supplied at install time, without the chart's defaults.
    pub values: Value,
}

/// Lightweight summary of a Kubernetes Pod fetched natively via `kube-rs`.
#[derive(Debug, Clone)]
pub struct PodSummary {
    pub name: String,
    pub ready_containers: usize,
    pub total_containers: usize,
    pub phase: String,
    pub restarts: i32,
}

/// Lightweight summary of a Kubernetes Service fetched natively via `kube-rs`.
#[derive(Debug, Clone)]
pub struct ServiceSummary {
    pub name: String,
    pub service_type: String,
    pub cluster_ip: String,
    pub ports: Vec<String>,
}

/// Container a command is executed in.
#[derive(Debug, Clone, Copy)]
pub struct ExecTarget<'a> {
    pub namespace: &'a str,
    pub pod: &'a str,
    pub container: &'a str,
}

/// Result of a command executed in a pod.
#[derive(Debug)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    /// Reason reported by the kubelet when the command did not exit with status 0.
    pub failure: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KubeletSummary {
    node: KubeletNodeStats,
}

#[derive(Debug, Deserialize)]
struct KubeletNodeStats {
    memory: KubeletMemoryStats,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KubeletMemoryStats {
    available_bytes: Option<u64>,
}

/// Native Kubernetes client powered by `kube-rs` (`client` + `rustls-tls`/`ring`),
/// replacing `kubectl` invocations for YAML Server-Side Apply, Discovery, and Status.
pub struct OasysKubeClient {
    rt: Runtime,
    client: Client,
    discovery: Mutex<Option<Discovery>>,
}

impl OasysKubeClient {
    /// Connects to the current kubeconfig context or a named `--kube-context`.
    pub fn connect(context: Option<&str>) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("Initialisation runtime Tokio pour kube-rs impossible")?;

        let ctx_owned = context.map(str::to_string);
        let client = rt.block_on(async move {
            let config = match ctx_owned {
                Some(ctx) => Config::from_kubeconfig(&KubeConfigOptions {
                    context: Some(ctx),
                    ..Default::default()
                })
                .await
                .context("Chargement kubeconfig impossible pour le contexte demandé")?,
                None => Config::infer()
                    .await
                    .context("Détection de configuration kubeconfig impossible")?,
            };
            Client::try_from(config).context("Création du client Kubernetes kube-rs impossible")
        })?;

        Ok(Self {
            rt,
            client,
            discovery: Mutex::new(None),
        })
    }

    /// Connects with an explicit kubeconfig file (cluster `oasys cri`, context `oasys-cri`).
    pub fn connect_kubeconfig(path: &Path, context: &str) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("Initialisation runtime Tokio pour kube-rs impossible")?;
        let kubeconfig = kube::config::Kubeconfig::read_from(path)
            .with_context(|| format!("Lecture du kubeconfig {} impossible", path.display()))?;
        let options = KubeConfigOptions {
            context: Some(context.to_string()),
            ..Default::default()
        };
        let client = rt.block_on(async move {
            let config = Config::from_custom_kubeconfig(kubeconfig, &options)
                .await
                .context("Kubeconfig oasys-cri invalide")?;
            Client::try_from(config).context("Création du client Kubernetes kube-rs impossible")
        })?;
        Ok(Self {
            rt,
            client,
            discovery: Mutex::new(None),
        })
    }

    fn resolve_gvk(&self, gvk: &GroupVersionKind) -> Result<(ApiResource, ApiCapabilities)> {
        let cached = self
            .discovery
            .lock()
            .map_err(|_| anyhow::anyhow!("Lock discovery corrompu"))?
            .as_ref()
            .and_then(|d| d.resolve_gvk(gvk));
        if let Some(found) = cached {
            return Ok(found);
        }

        // Refresh discovery when cold or when a newly installed Helm chart added CRDs.
        let client = self.client.clone();
        let fresh = self
            .rt
            .block_on(async move { Discovery::new(client).run().await })
            .context("Échec Discovery Kubernetes via kube-rs")?;
        let resolved = fresh.resolve_gvk(gvk).with_context(|| {
            format!(
                "Ressource Kubernetes introuvable via Discovery: {}/{} {}",
                gvk.group, gvk.version, gvk.kind
            )
        })?;

        if let Ok(mut guard) = self.discovery.lock() {
            *guard = Some(fresh);
        }
        Ok(resolved)
    }

    /// Whether the cluster serves an API group. A failed lookup is an error, never an absence.
    pub fn serves_api_group(&self, group: &str) -> Result<bool> {
        let groups = self
            .rt
            .block_on(self.client.list_api_groups())
            .context("Lecture des groupes d'API du cluster impossible")?;
        Ok(groups.groups.iter().any(|served| served.name == group))
    }

    /// Parses and Server-Side Applies every Kubernetes document in a YAML file (`fieldManager=oasys`, `force=true`).
    pub fn apply_yaml_file(&self, path: &Path) -> Result<Vec<String>> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Lecture manifeste YAML impossible: {}", path.display()))?;
        self.apply_yaml_str(&raw)
            .with_context(|| format!("Application kube-rs SSA impossible sur {}", path.display()))
    }

    /// Downloads a remote YAML manifest via HTTPS (`SSL_CERT_FILE` aware) and Server-Side Applies it.
    pub fn apply_yaml_url(&self, url: &str) -> Result<Vec<String>> {
        let raw = self
            .rt
            .block_on(async {
                let mut builder = reqwest::Client::builder();
                if let Ok(ca_path) = std::env::var("SSL_CERT_FILE")
                    && !ca_path.is_empty()
                    && let Ok(pem_bytes) = tokio::fs::read(&ca_path).await
                    && let Ok(cert) = reqwest::Certificate::from_pem(&pem_bytes)
                {
                    builder = builder.add_root_certificate(cert);
                }
                let http = builder.build()?;
                let resp = http.get(url).send().await?.error_for_status()?;
                resp.text().await.map_err(anyhow::Error::from)
            })
            .with_context(|| format!("Téléchargement manifeste YAML impossible: {url}"))?;
        self.apply_yaml_str(&raw)
            .with_context(|| format!("Application kube-rs SSA impossible depuis {url}"))
    }

    /// Parses and Server-Side Applies multi-document YAML content.
    pub fn apply_yaml_str(&self, raw: &str) -> Result<Vec<String>> {
        parse_yaml_documents(raw)?
            .iter()
            .map(|doc| self.apply_object(doc))
            .collect()
    }

    /// Server-Side Applies one object (`fieldManager=oasys`, `force=true`) and returns its label.
    pub fn apply_object(&self, doc: &Value) -> Result<String> {
        let target = self.target(doc)?;
        let params = PatchParams::apply(FIELD_MANAGER).force();
        self.rt
            .block_on(target.api.patch(&target.name, &params, &Patch::Apply(doc)))
            .with_context(|| format!("SSA échoué pour {}", target.label))?;
        Ok(target.label)
    }

    /// The object the cluster would hold after `apply_object`. The API server admits, defaults and
    /// validates it without persisting anything (`dryRun=All`).
    pub fn preview_object(&self, doc: &Value) -> Result<Value> {
        let target = self.target(doc)?;
        let params = PatchParams::apply(FIELD_MANAGER).force().dry_run();
        let preview = self
            .rt
            .block_on(target.api.patch(&target.name, &params, &Patch::Apply(doc)))
            .with_context(|| format!("Essai à blanc refusé pour {}", target.label))?;
        serde_json::to_value(preview).context("Objet Kubernetes illisible")
    }

    /// Current state of the object a document describes, `None` while it does not exist.
    pub fn live_object(&self, doc: &Value) -> Result<Option<Value>> {
        let target = self.target(doc)?;
        self.rt
            .block_on(target.api.get_opt(&target.name))
            .with_context(|| format!("Lecture de {} impossible", target.label))?
            .map(|live| serde_json::to_value(live).context("Objet Kubernetes illisible"))
            .transpose()
    }

    /// Names of the namespace's objects of one kind matching a label selector.
    pub fn labelled_names(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        selector: &str,
    ) -> Result<Vec<String>> {
        let (resource, _) = self.resolve_gvk(&parse_gvk(api_version, kind)?)?;
        let api: Api<DynamicObject> =
            Api::namespaced_with(self.client.clone(), namespace, &resource);
        let list = self
            .rt
            .block_on(api.list_metadata(&ListParams::default().labels(selector)))
            .with_context(|| format!("Listage {kind} impossible (ns={namespace})"))?;
        Ok(list.items.iter().map(|object| object.name_any()).collect())
    }

    /// Deletes one namespaced object; an object already gone is not an error.
    pub fn delete_object(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<()> {
        let (resource, _) = self.resolve_gvk(&parse_gvk(api_version, kind)?)?;
        let api: Api<DynamicObject> =
            Api::namespaced_with(self.client.clone(), namespace, &resource);
        match self
            .rt
            .block_on(api.delete(name, &DeleteParams::background()))
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
            Err(error) => Err(error).with_context(|| {
                format!("Suppression de {kind}/{name} impossible (ns={namespace})")
            }),
        }
    }

    /// Helm releases currently deployed in a namespace, read from Helm's own Secrets.
    pub fn helm_releases(&self, namespace: &str) -> Result<Vec<HelmRelease>> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
        let params = ListParams::default().labels("owner=helm,status=deployed");
        self.rt
            .block_on(api.list(&params))
            .with_context(|| format!("Lecture des releases Helm impossible (ns={namespace})"))?
            .items
            .iter()
            .map(|secret| {
                decode_helm_release(secret)
                    .with_context(|| format!("Release Helm {} illisible", secret.name_any()))
            })
            .collect()
    }

    fn target(&self, doc: &Value) -> Result<ObjectTarget> {
        let field = |pointer: &str| doc.pointer(pointer).and_then(Value::as_str);
        let api_version = field("/apiVersion").context("Manifeste YAML sans `apiVersion`")?;
        let kind = field("/kind").context("Manifeste YAML sans `kind`")?;
        let name = field("/metadata/name")
            .with_context(|| format!("Manifeste {kind} sans `metadata.name`"))?
            .to_string();
        let (resource, caps) = self.resolve_gvk(&parse_gvk(api_version, kind)?)?;
        let client = self.client.clone();
        let short = format!("{}/{name}", kind.to_ascii_lowercase());
        let (api, label) = match caps.scope {
            Scope::Namespaced => {
                let ns = field("/metadata/namespace").unwrap_or("default");
                (
                    Api::namespaced_with(client, ns, &resource),
                    format!("{short} (ns={ns})"),
                )
            }
            Scope::Cluster => (Api::all_with(client, &resource), short),
        };
        Ok(ObjectTarget { api, name, label })
    }

    /// Returns the UID of the `kube-system` namespace (stable cluster identity).
    pub fn kube_system_uid(&self) -> Result<String> {
        let api: Api<Namespace> = Api::all(self.client.clone());
        let ns = self
            .rt
            .block_on(api.get("kube-system"))
            .context("Lecture namespace kube-system via kube-rs impossible")?;
        ns.metadata
            .uid
            .filter(|u| !u.trim().is_empty())
            .context("UID kube-system absent")
    }

    /// Checks whether a namespace exists natively via `kube-rs`.
    pub fn namespace_exists(&self, name: &str) -> Result<bool> {
        let api: Api<Namespace> = Api::all(self.client.clone());
        Ok(self.rt.block_on(api.get_opt(name))?.is_some())
    }

    /// Nom d'une StorageClass servie par `provisioner`, la classe par défaut en priorité.
    pub fn storage_class_for(&self, provisioner: &str) -> Result<Option<String>> {
        let api: Api<StorageClass> = Api::all(self.client.clone());
        let classes = self
            .rt
            .block_on(api.list(&ListParams::default()))
            .context("Listage des StorageClass impossible")?;
        let is_default = |class: &StorageClass| {
            class
                .annotations()
                .get("storageclass.kubernetes.io/is-default-class")
                .is_some_and(|value| value == "true")
        };
        let mut served = classes
            .items
            .iter()
            .filter(|class| class.provisioner == provisioner)
            .collect::<Vec<_>>();
        served.sort_by_key(|class| !is_default(class));
        Ok(served.first().map(|class| class.name_any()))
    }

    /// Lists pods in a namespace with container readiness and restart counts.
    pub fn list_pods(&self, namespace: &str) -> Result<Vec<PodSummary>> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let list = self
            .rt
            .block_on(api.list(&ListParams::default()))
            .with_context(|| format!("Listage pods impossible (ns={namespace})"))?;

        let mut out = Vec::with_capacity(list.items.len());
        for pod in list.items {
            let name = pod.name_any();
            let status = pod.status.as_ref();
            let phase = status
                .and_then(|s| s.phase.clone())
                .unwrap_or_else(|| "Unknown".to_string());
            let statuses = status
                .and_then(|s| s.container_statuses.as_ref())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let total_containers = pod
                .spec
                .as_ref()
                .map(|sp| sp.containers.len())
                .unwrap_or(statuses.len());
            let ready_containers = statuses.iter().filter(|c| c.ready).count();
            let restarts = statuses.iter().map(|c| c.restart_count).sum();
            out.push(PodSummary {
                name,
                ready_containers,
                total_containers,
                phase,
                restarts,
            });
        }
        Ok(out)
    }

    /// Triggers a rolling restart without changing a workload's desired spec.
    pub fn restart_deployment(&self, namespace: &str, name: &str, marker: &str) -> Result<()> {
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), namespace);
        let patch = serde_json::json!({
            "spec": { "template": { "metadata": { "annotations": {
                "oasys.dev/secrets-reloaded-at": marker
            }}}}
        });
        self.rt
            .block_on(api.patch(name, &PatchParams::default(), &Patch::Merge(&patch)))
            .with_context(|| format!("Redémarrage du Deployment {namespace}/{name} impossible"))?;
        Ok(())
    }

    /// Name of a Ready pod matching a label selector (`None` while there is none).
    pub fn ready_pod(&self, namespace: &str, selector: &str) -> Result<Option<String>> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let pods = self
            .rt
            .block_on(api.list(&ListParams::default().labels(selector)))
            .with_context(|| format!("Listage pods {selector} impossible (ns={namespace})"))?;
        Ok(pods
            .items
            .iter()
            .find(|pod| pod_is_ready(pod))
            .map(|pod| pod.name_any()))
    }

    /// Executes a command in a container and feeds it `script` on stdin, the only channel where
    /// secrets may travel: arguments are visible in process lists and API audit logs.
    ///
    /// Stdin is never closed, because before `v5.channel.k8s.io` closing it drops the connection
    /// along with the pending output: the script must end its interpreter itself (`\q`, `QUIT`).
    pub fn exec_script(
        &self,
        target: &ExecTarget<'_>,
        command: &[String],
        script: &str,
        timeout: Duration,
    ) -> Result<ExecOutput> {
        let ExecTarget {
            namespace,
            pod,
            container,
        } = *target;
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        // The buffer holds the whole script: writing never blocks on a process that exited early.
        let params = AttachParams::default()
            .container(container)
            .stdin(true)
            .stdout(true)
            .stderr(true)
            .max_stdin_buf_size(script.len().max(1));
        let run = async {
            let mut process = api.exec(pod, command, &params).await?;
            let status = process.take_status().context("statut indisponible")?;
            let mut stdin = process.stdin().context("stdin indisponible")?;
            let mut stdout = process.stdout().context("stdout indisponible")?;
            let mut stderr = process.stderr().context("stderr indisponible")?;
            stdin.write_all(script.as_bytes()).await?;
            let (mut out, mut err) = (Vec::new(), Vec::new());
            tokio::try_join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err))?;
            let status = status.await.context("connexion fermée avant le statut")?;
            let failure = (status.status.as_deref() != Some("Success")).then(|| {
                status
                    .message
                    .unwrap_or_else(|| "échec sans message du kubelet".to_string())
            });
            anyhow::Ok(ExecOutput {
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::from_utf8_lossy(&err).into_owned(),
                failure,
            })
        };
        self.rt
            .block_on(async { tokio::time::timeout(timeout, run).await })
            .with_context(|| format!("Délai de {} s dépassé", timeout.as_secs()))
            .and_then(|result| result)
            .with_context(|| format!("Exécution dans {namespace}/{pod} ({container}) impossible"))
    }

    /// Lists Services in a namespace.
    pub fn list_services(&self, namespace: &str) -> Result<Vec<ServiceSummary>> {
        let api: Api<Service> = Api::namespaced(self.client.clone(), namespace);
        let list = self
            .rt
            .block_on(api.list(&ListParams::default()))
            .with_context(|| format!("Listage services impossible (ns={namespace})"))?;

        let mut out = Vec::with_capacity(list.items.len());
        for svc in list.items {
            let name = svc.name_any();
            let spec = svc.spec.as_ref();
            let service_type = spec
                .and_then(|s| s.type_.clone())
                .unwrap_or_else(|| "ClusterIP".to_string());
            let cluster_ip = spec
                .and_then(|s| s.cluster_ip.clone())
                .unwrap_or_else(|| "<none>".to_string());
            let ports = spec
                .and_then(|s| s.ports.as_ref())
                .map(|ps| {
                    ps.iter()
                        .map(|p| format!("{}/{}", p.port, p.protocol.as_deref().unwrap_or("TCP")))
                        .collect()
                })
                .unwrap_or_default();
            out.push(ServiceSummary {
                name,
                service_type,
                cluster_ip,
                ports,
            });
        }
        Ok(out)
    }

    /// Lists names of custom/dynamic resources in a namespace via `Discovery` + `DynamicObject`.
    pub fn list_dynamic_names(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
    ) -> Result<Vec<String>> {
        let gvk = parse_gvk(api_version, kind)?;
        let (ar, caps) = self.resolve_gvk(&gvk)?;
        let client = self.client.clone();
        let list = match caps.scope {
            Scope::Namespaced => {
                let api: Api<DynamicObject> = Api::namespaced_with(client, namespace, &ar);
                self.rt.block_on(api.list(&ListParams::default()))?
            }
            Scope::Cluster => {
                let api: Api<DynamicObject> = Api::all_with(client, &ar);
                self.rt.block_on(api.list(&ListParams::default()))?
            }
        };
        Ok(list.items.into_iter().map(|obj| obj.name_any()).collect())
    }

    /// Checks whether a StorageClass / CRD / cluster-scoped or namespaced object already exists.
    pub fn resource_exists(
        &self,
        api_version: &str,
        kind: &str,
        name: &str,
        namespace: Option<&str>,
    ) -> Result<bool> {
        let gvk = parse_gvk(api_version, kind)?;
        let Ok((ar, caps)) = self.resolve_gvk(&gvk) else {
            return Ok(false);
        };
        let client = self.client.clone();
        let found = match caps.scope {
            Scope::Namespaced => {
                let ns = namespace.unwrap_or("default");
                let api: Api<DynamicObject> = Api::namespaced_with(client, ns, &ar);
                self.rt.block_on(api.get_opt(name))?.is_some()
            }
            Scope::Cluster => {
                let api: Api<DynamicObject> = Api::all_with(client, &ar);
                self.rt.block_on(api.get_opt(name))?.is_some()
            }
        };
        Ok(found)
    }

    /// Reads one key of a ConfigMap (`None` when the ConfigMap or the key is absent).
    pub fn configmap_value(
        &self,
        namespace: &str,
        name: &str,
        key: &str,
    ) -> Result<Option<String>> {
        let api: Api<ConfigMap> = Api::namespaced(self.client.clone(), namespace);
        let cm = self
            .rt
            .block_on(api.get_opt(name))
            .with_context(|| format!("Lecture ConfigMap {namespace}/{name} impossible"))?;
        Ok(cm
            .and_then(|cm| cm.data)
            .and_then(|mut data| data.remove(key)))
    }

    /// Updates one key of an existing ConfigMap with a JSON merge patch (other keys untouched).
    pub fn patch_configmap_value(
        &self,
        namespace: &str,
        name: &str,
        key: &str,
        value: &str,
    ) -> Result<()> {
        let api: Api<ConfigMap> = Api::namespaced(self.client.clone(), namespace);
        let patch = serde_json::json!({ "data": { key: value } });
        self.rt
            .block_on(api.patch(name, &PatchParams::default(), &Patch::Merge(&patch)))
            .with_context(|| format!("Patch ConfigMap {namespace}/{name} impossible"))?;
        Ok(())
    }

    /// Requête HTTP vers un Service par le proxy de l'apiserver
    /// (`/api/v1/namespaces/<ns>/services/<scheme>:<nom>:<port>/proxy<path>`) : pas de
    /// port-forward, et l'apiserver joint le pod même quand le Mac ne voit pas le réseau des pods.
    /// Renvoie le code HTTP et le corps, sans traiter un code d'erreur comme un échec.
    pub fn service_proxy(
        &self,
        namespace: &str,
        service: &str,
        request: http::Request<Vec<u8>>,
    ) -> Result<(http::StatusCode, String)> {
        let (mut parts, body) = request.into_parts();
        let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        parts.uri = format!("/api/v1/namespaces/{namespace}/services/{service}/proxy{path}")
            .parse()
            .context("URI du proxy de service invalide")?;
        let request = http::Request::from_parts(parts, kube::client::Body::from(body));
        self.rt.block_on(async {
            let response = self
                .client
                .send(request)
                .await
                .with_context(|| format!("Proxy vers {namespace}/{service} impossible"))?;
            let status = response.status();
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .context("Lecture de la réponse du proxy impossible")?
                .to_bytes();
            Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
        })
    }

    /// Checks whether a Helm release is deployed (Helm stores releases as labelled Secrets).
    pub fn helm_release_deployed(&self, namespace: &str, release: &str) -> Result<bool> {
        let api: Api<Secret> = Api::namespaced(self.client.clone(), namespace);
        let params =
            ListParams::default().labels(&format!("owner=helm,name={release},status=deployed"));
        let list = self
            .rt
            .block_on(api.list_metadata(&params))
            .with_context(|| format!("Lecture des releases Helm impossible (ns={namespace})"))?;
        Ok(!list.items.is_empty())
    }

    /// Returns the memory still available on the cluster nodes (kubelet `stats/summary`,
    /// i.e. real working sets rather than declared requests), in MiB.
    pub fn nodes_available_memory_mib(&self) -> Result<u64> {
        let api: Api<Node> = Api::all(self.client.clone());
        let nodes = self
            .rt
            .block_on(api.list_metadata(&ListParams::default()))
            .context("Listage des nœuds impossible")?;
        let mut total_bytes = 0u64;
        for node in nodes.items {
            let name = node.name_any();
            let request = http::Request::get(format!("/api/v1/nodes/{name}/proxy/stats/summary"))
                .body(Vec::new())
                .context("Construction requête kubelet stats/summary impossible")?;
            let summary: KubeletSummary = self
                .rt
                .block_on(self.client.request(request))
                .with_context(|| format!("Lecture kubelet stats/summary impossible ({name})"))?;
            total_bytes += summary.node.memory.available_bytes.with_context(|| {
                format!("Mémoire disponible non rapportée par le kubelet ({name})")
            })?;
        }
        Ok(total_bytes / (1024 * 1024))
    }

    /// Discovers `(host, namespace, service, port)` routes from all Ingresses & Services natively.
    pub fn discover_ingress_routes_raw(&self) -> Result<Vec<(String, String, String, u16)>> {
        let ing_api: Api<Ingress> = Api::all(self.client.clone());
        let svc_api: Api<Service> = Api::all(self.client.clone());

        let lp = ListParams::default();
        let (ings, svcs) = self.rt.block_on(async {
            let ing_fut = ing_api.list(&lp);
            let svc_fut = svc_api.list(&lp);
            tokio::try_join!(ing_fut, svc_fut)
        })?;

        let mut named_ports: HashMap<(String, String, String), u16> = HashMap::new();
        for svc in svcs.items {
            let ns = svc.namespace().unwrap_or_else(|| "default".to_string());
            let name = svc.name_any();
            if let Some(ports) = svc.spec.and_then(|s| s.ports) {
                for p in ports {
                    if let (Some(pname), Ok(port_u16)) = (p.name, u16::try_from(p.port)) {
                        named_ports.insert((ns.clone(), name.clone(), pname), port_u16);
                    }
                }
            }
        }

        let mut routes = Vec::new();
        for ing in ings.items {
            let ns = ing.namespace().unwrap_or_else(|| "default".to_string());
            let Some(rules) = ing.spec.and_then(|s| s.rules) else {
                continue;
            };
            for rule in rules {
                let Some(host) = rule.host.map(|h| h.trim().to_ascii_lowercase()) else {
                    continue;
                };
                if host.is_empty() {
                    continue;
                }
                let Some(http) = rule.http else {
                    continue;
                };
                for path in http.paths {
                    if let Some((svc_name, port)) =
                        resolve_ingress_backend(&ns, &path.backend, &named_ports)
                    {
                        routes.push((host.clone(), ns.clone(), svc_name, port));
                        break;
                    }
                }
            }
        }
        routes.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(routes)
    }
}

/// Ready and not being deleted: the only state in which a command can be executed safely.
fn pod_is_ready(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_none()
        && pod
            .status
            .as_ref()
            .and_then(|status| status.conditions.as_ref())
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "True")
            })
}

fn resolve_ingress_backend(
    namespace: &str,
    backend: &IngressBackend,
    named_ports: &HashMap<(String, String, String), u16>,
) -> Option<(String, u16)> {
    let svc = backend.service.as_ref()?;
    let port_spec = svc.port.as_ref()?;
    let port = if let Some(num) = port_spec.number {
        u16::try_from(num).ok()?
    } else {
        let pname = port_spec.name.as_deref()?;
        *named_ports.get(&(namespace.to_string(), svc.name.clone(), pname.to_string()))?
    };
    Some((svc.name.clone(), port))
}

/// Helm stores a release as base64(gzip(JSON)) in the `release` key of a Secret.
fn decode_helm_release(secret: &Secret) -> Result<HelmRelease> {
    let encoded = secret
        .data
        .as_ref()
        .and_then(|data| data.get("release"))
        .context("clé `release` absente")?;
    let compressed = base64::engine::general_purpose::STANDARD.decode(&encoded.0)?;
    let release: Value = serde_json::from_reader(flate2::read::GzDecoder::new(&compressed[..]))?;
    let text = |pointer: &str| {
        release
            .pointer(pointer)
            .and_then(Value::as_str)
            .map(str::to_string)
            .with_context(|| format!("champ {pointer} absent"))
    };
    Ok(HelmRelease {
        name: text("/name")?,
        chart_version: text("/chart/metadata/version")?,
        values: release.get("config").cloned().unwrap_or(Value::Null),
    })
}

/// Parses Kubernetes `apiVersion` + `kind` into a `GroupVersionKind`.
pub fn parse_gvk(api_version: &str, kind: &str) -> Result<GroupVersionKind> {
    let trimmed_ver = api_version.trim();
    let trimmed_kind = kind.trim();
    if trimmed_ver.is_empty() || trimmed_kind.is_empty() {
        bail!("apiVersion/kind invalide: '{api_version}' / '{kind}'");
    }
    let (group, version) = match trimmed_ver.split_once('/') {
        Some((g, v)) => (g.to_string(), v.to_string()),
        None => (String::new(), trimmed_ver.to_string()),
    };
    Ok(GroupVersionKind::gvk(&group, &version, trimmed_kind))
}

/// Splits multi-document YAML into non-null JSON values ready for Server-Side Apply.
pub fn parse_yaml_documents(raw: &str) -> Result<Vec<Value>> {
    let mut docs = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(raw) {
        let val = Value::deserialize(doc).context("Décodage document YAML invalide")?;
        if !val.is_null() {
            docs.push(val);
        }
    }
    Ok(docs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pod_is_usable_only_when_ready_and_not_terminating() {
        let pod = |ready: &str, deleted: bool| -> Pod {
            let mut metadata = serde_json::json!({ "name": "oasys-postgres-1" });
            if deleted {
                metadata["deletionTimestamp"] = "2026-12-15T10:00:00Z".into();
            }
            serde_json::from_value(serde_json::json!({
                "metadata": metadata,
                "status": { "conditions": [
                    { "type": "PodScheduled", "status": "True" },
                    { "type": "Ready", "status": ready },
                ]},
            }))
            .unwrap()
        };
        assert!(pod_is_ready(&pod("True", false)));
        assert!(!pod_is_ready(&pod("False", false)));
        assert!(!pod_is_ready(&pod("True", true)));
        assert!(!pod_is_ready(&Pod::default()));
    }

    #[test]
    fn helm_releases_are_read_from_their_secret() {
        let release = serde_json::json!({
            "name": "ci-linux",
            "config": { "maxRunners": 2 },
            "chart": { "metadata": { "version": "0.15.1" } },
        });
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gzip, release.to_string().as_bytes()).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(gzip.finish().unwrap());
        let mut secret = Secret::default();
        assert!(decode_helm_release(&secret).is_err());
        secret.data = Some(
            [(
                "release".to_string(),
                k8s_openapi::ByteString(encoded.into_bytes()),
            )]
            .into(),
        );
        let decoded = decode_helm_release(&secret).unwrap();
        assert_eq!(decoded.name, "ci-linux");
        assert_eq!(decoded.chart_version, "0.15.1");
        assert_eq!(decoded.values["maxRunners"], 2);
    }

    #[test]
    fn parses_core_and_grouped_gvks() {
        let core = parse_gvk("v1", "Namespace").unwrap();
        assert_eq!(core.group, "");
        assert_eq!(core.version, "v1");
        assert_eq!(core.kind, "Namespace");

        let grouped = parse_gvk("postgresql.cnpg.io/v1", "Cluster").unwrap();
        assert_eq!(grouped.group, "postgresql.cnpg.io");
        assert_eq!(grouped.version, "v1");
        assert_eq!(grouped.kind, "Cluster");
    }

    #[test]
    fn parses_multidoc_yaml_ignoring_empty_separators() {
        let raw = r#"
---
# leading comment only
---
apiVersion: v1
kind: Namespace
metadata:
  name: oasys-platform
---
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: sample
  namespace: oasys-platform
data:
  key: val
---
"#;
        let docs = parse_yaml_documents(raw).unwrap();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0]["kind"], "Namespace");
        assert_eq!(docs[1]["kind"], "ConfigMap");
    }
}
