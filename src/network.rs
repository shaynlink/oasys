use crate::config::{
    EgressPolicy, InterNamespaceRule, Manifest, NetworkMode, TrafficDirection,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::process::Command;

/// Renders Kubernetes Namespace + NetworkPolicy + CiliumNetworkPolicy YAML for all 3 isolation modes.
pub fn render_network_manifests(manifest: &Manifest) -> String {
    let ns = manifest.namespace();
    let mode_label = match manifest.network.mode {
        NetworkMode::Strict => "strict",
        NetworkMode::InterNamespaces => "inter-namespaces",
        NetworkMode::Local => "local",
    };

    let mut docs = Vec::new();
    docs.push(render_namespace_yaml(&ns, &manifest.project, &manifest.environment, mode_label));
    docs.push(render_k8s_network_policy(&ns, manifest));
    docs.push(render_cilium_network_policy(&ns, manifest));

    if let Some(local) = &manifest.network.local
        && local.enabled
        && !local.expose_ports.is_empty()
    {
        docs.push(render_local_bridge_script(manifest));
    }

    docs.join("\n---\n")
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

fn collect_egress_rules(manifest: &Manifest) -> Vec<InterNamespaceRule> {
    let mut rules: Vec<InterNamespaceRule> = manifest
        .network
        .inter_namespaces
        .iter()
        .filter(|r| matches!(r.direction, TrafficDirection::Egress | TrafficDirection::Both))
        .cloned()
        .collect();

    // Automatically bind oasys-platform Postgres/Redis ports if enabled, avoiding duplicates.
    let mut platform_ports = BTreeSet::new();
    if manifest.services.postgres.as_ref().is_some_and(|p| p.enabled) {
        platform_ports.insert(5432);
    }
    if manifest.services.redis.as_ref().is_some_and(|r| r.enabled) {
        platform_ports.insert(6379);
    }

    if !platform_ports.is_empty() {
        if let Some(existing) = rules.iter_mut().find(|r| r.namespace == "oasys-platform") {
            for p in platform_ports {
                if !existing.ports.contains(&p) {
                    existing.ports.push(p);
                }
            }
        } else {
            rules.push(InterNamespaceRule {
                namespace: "oasys-platform".to_string(),
                direction: TrafficDirection::Egress,
                ports: platform_ports.into_iter().collect(),
            });
        }
    }

    rules
}

fn render_k8s_network_policy(ns: &str, manifest: &Manifest) -> String {
    let mut ingress_blocks = vec![format!(
        "    - from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: {ns}"
    )];

    for rule in manifest
        .network
        .inter_namespaces
        .iter()
        .filter(|r| matches!(r.direction, TrafficDirection::Ingress | TrafficDirection::Both))
    {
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
    let mut egress_rules = vec![
        format!(
            "    - toEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {ns}"
        ),
    ];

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

    if manifest.network.egress == EgressPolicy::AllowAll
        && manifest.network.mode != NetworkMode::Strict
    {
        egress_rules.push("    - toEntities:\n        - world".to_string());
    }

    let mut ingress_rules = vec![format!(
        "    - fromEndpoints:\n        - matchLabels:\n            io.kubernetes.pod.namespace: {ns}"
    )];
    if manifest
        .network
        .local
        .as_ref()
        .is_some_and(|l| l.enabled && !l.expose_ports.is_empty())
    {
        ingress_rules.push(
            "    - fromEntities:\n        - host\n        - remote-node".to_string(),
        );
    }
    for rule in manifest
        .network
        .inter_namespaces
        .iter()
        .filter(|r| matches!(r.direction, TrafficDirection::Ingress | TrafficDirection::Both))
    {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
