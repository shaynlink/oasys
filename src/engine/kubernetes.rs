//! Environments run by the Kubernetes cluster of the current context, which must be Oasys's own.

use super::{Engine, ObserveRequest, Observers, PortForwards, ProjectPlan};
use crate::config::Manifest;
use crate::cri_infra::CriLayout;
use crate::kube_client::OasysKubeClient;
use crate::kube_target::project_context;
use crate::reconcile;
use crate::render::render_project_secrets;
use crate::state::OasysPaths;
use crate::watch_logs::LogFollower;
use crate::watch_state::Poller;
use anyhow::{Context, Result, bail};
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct KubernetesEngine<'a> {
    paths: &'a OasysPaths,
    /// Checked once: a context switched meanwhile does not divert a running command.
    context: OnceCell<String>,
}

impl<'a> KubernetesEngine<'a> {
    pub fn new(paths: &'a OasysPaths) -> Self {
        Self {
            paths,
            context: OnceCell::new(),
        }
    }

    fn context(&self) -> Result<&str> {
        if let Some(context) = self.context.get() {
            return Ok(context);
        }
        let context = project_context(self.paths)?;
        Ok(self.context.get_or_init(|| context))
    }
}

impl Engine for KubernetesEngine<'_> {
    fn plan(&self, manifest: &Manifest) -> Result<ProjectPlan> {
        reconcile::plan(self.paths, self.context()?, manifest)
    }

    fn apply(&self, manifest: &Manifest, prune: bool) -> Result<()> {
        reconcile::apply(self.paths, self.context()?, manifest, prune)
    }

    /// The only host directory pods may mount.
    fn workspace(&self, manifest: &Manifest) -> PathBuf {
        self.paths
            .root
            .join("cri/hostpaths")
            .join(manifest.namespace())
    }

    /// Bindings are explicit in the manifest and never become ingress routes or tunnel candidates
    /// by themselves.
    fn forward_ports(&self, manifest: &Manifest) -> Result<PortForwards> {
        let mut forwards = PortForwards::default();
        let Some(local) = manifest
            .network
            .local
            .as_ref()
            .filter(|local| local.enabled)
        else {
            return Ok(forwards);
        };
        let context = self.context()?;
        for port in &local.expose_ports {
            let child = Command::new("kubectl")
                .args([
                    "--context",
                    context,
                    "-n",
                    &manifest.namespace(),
                    "port-forward",
                    "--address",
                    "127.0.0.1",
                    &format!("svc/{}", port.service),
                    &format!("{}:{}", port.host_port, port.target_port),
                ])
                .spawn()
                .with_context(|| {
                    format!(
                        "impossible d'ouvrir le port local 127.0.0.1:{} vers {}/{}",
                        port.host_port, port.service, port.target_port
                    )
                })?;
            forwards.processes.push(child);
            println!(
                "[dev] local uniquement: http://127.0.0.1:{} -> {}/{}",
                port.host_port, port.service, port.target_port
            );
        }
        Ok(forwards)
    }

    fn reload_secrets(&self, manifest: &Manifest, changed: &BTreeSet<&str>) -> Result<()> {
        let client = OasysKubeClient::connect(Some(self.context()?))?;
        for (name, yaml) in render_project_secrets(self.paths, manifest)? {
            if changed.contains(name.as_str()) {
                client.apply_yaml_str(&yaml)?;
            }
        }
        let marker = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string();
        for workload in &manifest.workloads {
            if workload.env_from.iter().any(|reference| {
                changed.contains(reference.strip_prefix("secret.").unwrap_or(reference))
            }) {
                client.restart_deployment(&manifest.namespace(), &workload.name, &marker)?;
            }
        }
        Ok(())
    }

    fn observe(&self, request: ObserveRequest, observers: Observers) -> Result<()> {
        let layout = CriLayout::new(self.paths);
        if !layout.root.is_dir() {
            bail!(
                "aucun cluster dans {} : lancer d'abord `oasys cri up`",
                layout.root.display()
            );
        }
        let poller = Poller::new(self.paths)?;
        let follower = LogFollower::cluster(self.paths, request.filter, request.history);
        std::thread::Builder::new()
            .name("oasys-watch-logs".into())
            .spawn(move || follower.run(&observers.logs))
            .context("thread de lecture des journaux")?;
        tokio::spawn(poller.run(request.interval, observers.snapshots));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_are_synced_where_pods_may_mount_them() {
        let paths = OasysPaths {
            root: PathBuf::from("/oasys"),
        };
        let manifest = Manifest::from_hcl(
            "project \"demo\" {\n  environment = \"dev\"\n  domain = \"demo.test\"\n}\n",
        )
        .unwrap();
        assert_eq!(
            KubernetesEngine::new(&paths).workspace(&manifest),
            PathBuf::from("/oasys/cri/hostpaths/demo-dev")
        );
    }
}
