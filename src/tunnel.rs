//! Opt-in, temporary public tunnels for signed webhooks and interactions.
//!
//! A Quick Tunnel has a random URL and ends with `cloudflared`. It is therefore
//! suitable only for local development: Oasys deliberately does not create DNS
//! records, store Cloudflare credentials, or expose a `web` router through it.

use crate::config::{Manifest, RouterConfig, TunnelProvider};
use anyhow::{Context, Result, bail};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickTunnelPlan {
    pub tunnel: String,
    pub origin: String,
    pub routes: Vec<QuickTunnelRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickTunnelRoute {
    pub kind: String,
    pub path: String,
}

/// Computes the local origin accepted by Cloudflare without starting a process.
pub fn quick_plan(manifest: &Manifest, name: &str) -> Result<QuickTunnelPlan> {
    let tunnel = manifest
        .tunnels
        .iter()
        .find(|tunnel| tunnel.name == name)
        .with_context(|| format!("tunnel inconnu: {name:?}"))?;
    if tunnel.provider != TunnelProvider::Cloudflare {
        bail!("seul le fournisseur cloudflare est actuellement pris en charge");
    }
    let local = manifest
        .network
        .local
        .as_ref()
        .with_context(|| "un Quick Tunnel requiert network.local.expose_ports")?;
    let routers = tunnel
        .routers
        .iter()
        .map(|router_name| {
            manifest
                .routers
                .iter()
                .find(|router| router.name == *router_name)
                .with_context(|| format!("router inconnu: {router_name:?}"))
        })
        .collect::<Result<Vec<&RouterConfig>>>()?;
    let service = routers
        .first()
        .with_context(|| format!("tunnel {name:?} ne déclare aucun router"))?
        .service
        .as_str();
    if routers.iter().any(|router| router.service != service) {
        bail!("un Quick Tunnel ne peut exposer qu'un seul service");
    }
    let host_port = local
        .expose_ports
        .iter()
        .find(|port| port.service == service)
        .map(|port| port.host_port)
        .with_context(|| {
            format!("le service {service:?} doit être déclaré dans network.local.expose_ports")
        })?;
    Ok(QuickTunnelPlan {
        tunnel: tunnel.name.clone(),
        origin: format!("http://127.0.0.1:{host_port}"),
        routes: routers
            .into_iter()
            .map(|router| QuickTunnelRoute {
                kind: router.kind.as_str().to_string(),
                path: router.path.clone(),
            })
            .collect(),
    })
}

/// Runs `cloudflared` in the foreground. Its output contains the temporary
/// `trycloudflare.com` URL; keeping it in the foreground makes the exposure
/// visible and ensures Ctrl-C closes it.
pub fn run_quick(manifest: &Manifest, name: &str) -> Result<()> {
    let plan = quick_plan(manifest, name)?;
    println!(
        "Quick Tunnel Cloudflare vers {}. Il est public, temporaire et ferme avec Ctrl-C.",
        plan.origin
    );
    for route in &plan.routes {
        println!(
            "  - {}: ajoute {} à l'URL trycloudflare affichée",
            route.kind, route.path
        );
    }
    let status = Command::new("cloudflared")
        .args(["tunnel", "--url", &plan.origin])
        .status()
        .context("cloudflared est requis: installe-le puis relance `oasys tunnel quick`")?;
    if !status.success() {
        bail!("cloudflared s'est arrêté avec le statut {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Manifest;

    #[test]
    fn quick_tunnel_uses_only_the_locally_exposed_webhook_service() {
        let manifest: Manifest = serde_yaml_ng::from_str(
            r#"
version: v1
project: demo
environment: dev
domain: { host: demo, tld: test }
network:
  mode: local
  local:
    enabled: true
    expose_ports:
      - { service: api, host_port: 18080, target_port: 8080 }
workloads:
  - { name: api, image: example/api, port: 8080 }
routers:
  - { name: discord, kind: interaction, host: interactions.demo.test, service: api, path: /interactions }
tunnels:
  - { name: discord, provider: cloudflare, routers: [discord] }
"#,
        )
        .unwrap();
        manifest.validate().unwrap();
        assert_eq!(
            quick_plan(&manifest, "discord").unwrap().origin,
            "http://127.0.0.1:18080"
        );
    }
}
