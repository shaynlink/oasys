use crate::config::{EgressPolicy, InterNamespaceRule, Manifest, NetworkMode, TrafficDirection};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Renders Kubernetes Namespace + NetworkPolicy + CiliumNetworkPolicy YAML for all 3 isolation modes.
pub fn render_network_manifests(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let mode_label = match manifest.network.mode {
        NetworkMode::Strict => "strict",
        NetworkMode::InterNamespaces => "inter-namespaces",
        NetworkMode::Local => "local",
    };

    let docs = [
        render_namespace_yaml(&ns, &manifest.project, &manifest.environment, mode_label),
        render_k8s_network_policy(&ns, manifest),
        render_cilium_network_policy(&ns, manifest),
    ];

    let mut body = docs.join("\n---\n");

    if let Some(local) = &manifest.network.local
        && local.enabled
        && !local.expose_ports.is_empty()
    {
        body.push('\n');
        body.push_str(&render_local_bridge_script(manifest));
    }

    body
}

fn render_namespace_yaml(ns: &str, project: &str, env: &str, mode: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Namespace
metadata:
  name: {ns}
  labels:
    kubernetes.io/metadata.name: {ns}
    oasys.dev/managed: "true"
    oasys.dev/project: {project}
    oasys.dev/environment: {env}
    oasys.dev/network-mode: {mode}"#
    )
}

fn upsert_egress_rule(
    rules: &mut Vec<InterNamespaceRule>,
    namespace: &str,
    ports: impl IntoIterator<Item = u16>,
) {
    if let Some(existing) = rules.iter_mut().find(|r| r.namespace == namespace) {
        for port in ports {
            if !existing.ports.contains(&port) {
                existing.ports.push(port);
            }
        }
        return;
    }
    rules.push(InterNamespaceRule {
        namespace: namespace.to_string(),
        direction: TrafficDirection::Egress,
        ports: ports.into_iter().collect(),
    });
}

fn collect_egress_rules(manifest: &Manifest) -> Vec<InterNamespaceRule> {
    let mut rules: Vec<InterNamespaceRule> = manifest
        .network
        .inter_namespaces
        .iter()
        .filter(|r| {
            matches!(
                r.direction,
                TrafficDirection::Egress | TrafficDirection::Both
            )
        })
        .cloned()
        .collect();

    // Automatically bind the shared platform services enabled in oasys.yaml.
    let mut platform_ports = BTreeSet::new();
    if manifest
        .services
        .postgres
        .as_ref()
        .is_some_and(|p| p.enabled)
    {
        platform_ports.insert(5432);
    }
    if manifest.services.redis.as_ref().is_some_and(|r| r.enabled) {
        platform_ports.insert(6379);
    }
    if manifest.services.nats.as_ref().is_some_and(|n| n.enabled) {
        platform_ports.insert(4222);
        platform_ports.insert(8222);
    }
    if manifest.services.kafka.as_ref().is_some_and(|k| k.enabled) {
        platform_ports.insert(9092);
    }
    if manifest
        .services
        .openfeature
        .as_ref()
        .is_some_and(|f| f.enabled)
    {
        platform_ports.insert(8013);
    }
    if !platform_ports.is_empty() {
        upsert_egress_rule(&mut rules, "oasys-platform", platform_ports);
    }

    // Dapr sidecars talk to the control plane (sentry/placement) in `dapr-system`
    // and to NATS JetStream for the Oasys pub/sub and state components.
    if manifest.services.dapr.as_ref().is_some_and(|d| d.enabled) {
        upsert_egress_rule(&mut rules, "dapr-system", [443, 50005]);
        upsert_egress_rule(&mut rules, "oasys-platform", [4222]);
    }

    if manifest.network.egress != EgressPolicy::Deny {
        upsert_egress_rule(
            &mut rules,
            "oasys-observability",
            [3100u16, 3200, 4040, 4317, 4318, 8080, 9090, 12347],
        );
    }

    rules
}

fn render_k8s_network_policy(ns: &str, manifest: &Manifest) -> String {
    let mut ingress_blocks = vec![
        format!(
            "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {ns}"
        ),
        "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: oasys-observability"
            .to_string(),
    ];

    for rule in manifest.network.inter_namespaces.iter().filter(|r| {
        matches!(
            r.direction,
            TrafficDirection::Ingress | TrafficDirection::Both
        )
    }) {
        let ports_yaml = render_k8s_ports(&rule.ports);
        ingress_blocks.push(format!(
            "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {}\n      ports:\n{}",
            rule.namespace, ports_yaml
        ));
    }

    // In local mode, allow ingress on explicitly exposed target ports (e.g., from gateway/host port-forward).
    if let Some(local) = &manifest.network.local
        && local.enabled
        && !local.expose_ports.is_empty()
    {
        let ports: Vec<u16> = local.expose_ports.iter().map(|p| p.target_port).collect();
        ingress_blocks.push(format!("    - ports:\n{}", render_k8s_ports(&ports)));
    }

    let mut egress_blocks = vec![format!(
        "    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {ns}"
    )];

    if manifest.network.egress != EgressPolicy::Deny {
        egress_blocks.push(
            "    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: kube-system\n      ports:\n        - protocol: UDP\n          port: 53\n        - protocol: TCP\n          port: 53"
                .to_string(),
        );
    }

    for rule in collect_egress_rules(manifest) {
        let ports_yaml = render_k8s_ports(&rule.ports);
        egress_blocks.push(format!(
            "    - to:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {}\n      ports:\n{}",
            rule.namespace, ports_yaml
        ));
    }

    if manifest.network.egress == EgressPolicy::AllowAll
        && manifest.network.mode != NetworkMode::Strict
    {
        egress_blocks.push("    - {}".to_string());
    }

    format!(
        r#"apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: oasys-isolation
  namespace: {ns}
spec:
  podSelector: {{}}
  policyTypes:
    - Ingress
    - Egress
  ingress:
{}
  egress:
{}"#,
        ingress_blocks.join("\n"),
        egress_blocks.join("\n")
    )
}

fn render_cilium_network_policy(ns: &str, manifest: &Manifest) -> String {
    let mut egress_rules = vec![format!(
        "    - toEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {ns}"
    )];

    if manifest.network.egress != EgressPolicy::Deny {
        egress_rules.push(
            "    - toEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: kube-system\n            k8s-app: kube-dns\n      toPorts:\n        - ports:\n            - port: \"53\"\n              protocol: ANY"
                .to_string(),
        );
    }

    for rule in collect_egress_rules(manifest) {
        egress_rules.push(format!(
            "    - toEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {}\n      toPorts:\n        - ports:\n{}",
            rule.namespace,
            render_cilium_ports(&rule.ports)
        ));
    }

    // Dapr and flagd sidecars need the Kubernetes API to watch CRDs/configuration.
    let needs_kube_api = manifest.services.dapr.as_ref().is_some_and(|d| d.enabled)
        || manifest
            .services
            .openfeature
            .as_ref()
            .is_some_and(|f| f.enabled);
    if needs_kube_api {
        egress_rules.push(
            "    - toEntities:\n        - kube-apiserver\n      toPorts:\n        - ports:\n            - port: \"443\"\n              protocol: TCP"
                .to_string(),
        );
    }

    if manifest.network.egress == EgressPolicy::AllowAll
        && manifest.network.mode != NetworkMode::Strict
    {
        egress_rules.push("    - toEntities:\n        - world".to_string());
    }

    let mut ingress_rules = vec![
        format!(
            "    - fromEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {ns}"
        ),
        "    - fromEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: oasys-observability"
            .to_string(),
    ];
    if manifest
        .network
        .local
        .as_ref()
        .is_some_and(|l| l.enabled && !l.expose_ports.is_empty())
    {
        ingress_rules
            .push("    - fromEntities:\n        - host\n        - remote-node".to_string());
    }
    for rule in manifest.network.inter_namespaces.iter().filter(|r| {
        matches!(
            r.direction,
            TrafficDirection::Ingress | TrafficDirection::Both
        )
    }) {
        ingress_rules.push(format!(
            "    - fromEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {}\n      toPorts:\n        - ports:\n{}",
            rule.namespace,
            render_cilium_ports(&rule.ports)
        ));
    }

    format!(
        r#"apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: oasys-cilium-isolation
  namespace: {ns}
spec:
  endpointSelector: {{}}
  ingress:
{}
  egress:
{}"#,
        ingress_rules.join("\n"),
        egress_rules.join("\n")
    )
}

fn render_k8s_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| format!("        - protocol: TCP\n          port: {p}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_cilium_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| format!("            - port: \"{p}\"\n              protocol: TCP"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_local_bridge_script(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    manifest
        .network
        .local
        .as_ref()
        .map(|l| {
            l.expose_ports
                .iter()
                .map(|p| {
                    format!(
                        "# Local host-bridge: 127.0.0.1:{} -> svc/{}:{} (kubectl -n {ns} port-forward --address 127.0.0.1 svc/{} {}:{})",
                        p.host_port, p.service, p.target_port, p.service, p.host_port, p.target_port
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Builds or executes `container network create` (`vmnet`) for standalone isolated micro-VMs.
pub fn create_vmnet_network(
    name: &str,
    subnet: Option<&str>,
    internal: bool,
    dry_run: bool,
) -> Result<()> {
    let mut args = vec!["network".to_string(), "create".to_string()];
    if internal {
        args.push("--internal".to_string());
    }
    if let Some(cidr) = subnet {
        args.push("--subnet".to_string());
        args.push(cidr.to_string());
    }
    args.push(name.to_string());

    if dry_run {
        println!("container {}", args.join(" "));
        return Ok(());
    }

    let status = Command::new("container")
        .args(&args)
        .status()
        .context("Exécution de `container network create` impossible")?;
    if !status.success() {
        bail!("Création du réseau vmnet '{name}' échouée");
    }
    Ok(())
}

/// Lists `apple/container` networks.
pub fn list_vmnet_networks() -> Result<()> {
    let status = Command::new("container")
        .args(["network", "list"])
        .status()
        .context("Exécution de `container network list` impossible")?;
    if !status.success() {
        bail!("Impossible de lister les réseaux (lance `container system start`)");
    }
    Ok(())
}

/// Le cluster courant sert l'API `cilium.io` (lu une fois par processus).
fn cilium_installed() -> Result<bool> {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    if let Some(installed) = INSTALLED.get() {
        return Ok(*installed);
    }
    let output = Command::new("kubectl")
        .args(["api-resources", "--api-group=cilium.io", "-o", "name"])
        .output()
        .context("`kubectl api-resources` impossible")?;
    if !output.status.success() {
        bail!(
            "`kubectl api-resources` a échoué : {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(*INSTALLED.get_or_init(|| !output.stdout.trim_ascii().is_empty()))
}

/// Documents YAML sans les `CiliumNetworkPolicy` (cluster sans Cilium, comme `oasys cri` dont
/// oasys-net applique les NetworkPolicy standard).
pub fn without_cilium_policies(yaml: &str) -> String {
    let mut docs = Vec::new();
    let mut current = Vec::new();
    for line in yaml.lines().chain(std::iter::once("---")) {
        if line.trim_end() == "---" {
            let doc = current.join("\n");
            let cilium = current
                .iter()
                .any(|l: &&str| l.trim_end() == "kind: CiliumNetworkPolicy");
            if !cilium && !doc.trim().is_empty() {
                docs.push(doc);
            }
            current.clear();
        } else {
            current.push(line);
        }
    }
    docs.join("\n---\n") + "\n"
}

/// `kubectl apply -f <file>` ; les `CiliumNetworkPolicy` sont écartées si Cilium est absent.
pub fn kubectl_apply_file(file: &Path) -> Result<()> {
    let status = if cilium_installed()? {
        Command::new("kubectl")
            .args(["apply", "-f"])
            .arg(file)
            .status()
            .with_context(|| format!("`kubectl apply -f {}` impossible", file.display()))?
    } else {
        let yaml = std::fs::read_to_string(file)
            .with_context(|| format!("lecture de {}", file.display()))?;
        let mut child = Command::new("kubectl")
            .args(["apply", "-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .context("`kubectl apply -f -` impossible")?;
        child
            .stdin
            .take()
            .context("entrée de kubectl indisponible")?
            .write_all(without_cilium_policies(&yaml).as_bytes())?;
        child.wait()?
    };
    if !status.success() {
        bail!("Échec de `kubectl apply` sur {}", file.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cilium_policies_are_dropped_and_other_documents_kept() {
        let yaml = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: obs\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: n\n";
        let kept = without_cilium_policies(yaml);
        assert!(!kept.contains("CiliumNetworkPolicy"));
        assert!(kept.contains("kind: Namespace") && kept.contains("kind: NetworkPolicy"));
        assert_eq!(kept.matches("\n---\n").count(), 1);
    }

    #[test]
    fn a_project_keeps_its_standard_isolation_without_cilium() {
        let mut manifest: Manifest = serde_yaml_ng::from_str(
            "version: v1\nproject: demo\nenvironment: dev\ndomain:\n  host: demo\n  tld: oasys\nnetwork:\n  mode: strict\n",
        )
        .unwrap();
        for mode in [
            NetworkMode::Strict,
            NetworkMode::InterNamespaces,
            NetworkMode::Local,
        ] {
            manifest.network.mode = mode;
            let kept = without_cilium_policies(&render_network_manifests(&manifest));
            let kinds: Vec<String> = crate::kube_client::parse_yaml_documents(&kept)
                .unwrap()
                .iter()
                .map(|doc| doc["kind"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(kinds, ["Namespace", "NetworkPolicy"]);
        }
    }

    #[test]
    fn renders_strict_with_platform_binding_and_local_host_bridge() {
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: strict
  egress: dns-only
  local:
    enabled: true
    expose_ports:
      - service: api
        host_port: 8443
        target_port: 8080
services:
  postgres:
    enabled: true
  redis:
    enabled: true
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let out = render_network_manifests(&m);
        assert!(out.contains("kind: NetworkPolicy"));
        assert!(out.contains("kind: CiliumNetworkPolicy"));
        assert!(out.contains("oasys-platform"));
        assert!(out.contains("port: 5432"));
        assert!(out.contains("port: 6379"));
        assert!(out.contains("127.0.0.1:8443"));
        assert!(!out.contains("toEntities:\n        - world"));
    }

    #[test]
    fn opens_egress_to_messaging_dapr_and_feature_flags() {
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: strict
  egress: dns-only
services:
  nats:
    enabled: true
  kafka:
    enabled: true
  dapr:
    enabled: true
  openfeature:
    enabled: true
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let out = render_network_manifests(&m);
        assert!(out.contains("port: 4222"));
        assert!(out.contains("port: 9092"));
        assert!(out.contains("port: 8013"));
        assert!(out.contains("io.kubernetes.pod.namespace: dapr-system"));
        assert!(out.contains("port: \"50005\""));
        assert!(out.contains("- kube-apiserver"));
    }

    #[test]
    fn dapr_implies_nats_egress_even_without_explicit_nats_service() {
        let yaml = r#"
version: v1
project: disblock
environment: dev
domain:
  host: disblock
  tld: oasys
network:
  mode: strict
  egress: dns-only
services:
  dapr:
    enabled: true
"#;
        let m: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let out = render_network_manifests(&m);
        assert!(out.contains("io.kubernetes.pod.namespace: oasys-platform"));
        assert!(out.contains("port: 4222"));
    }
}
