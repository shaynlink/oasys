use crate::state::{ContainerRecord, ContainerState, SandboxRecord, SandboxState};
use std::collections::HashSet;

/// État d'une VM tel que rapporté par `ListVms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmObservation {
    pub id: String,
    pub running: bool,
}

/// Actions à appliquer au démarrage d'oasys-cri pour réaligner l'état persisté sur les VM réelles.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// VM portant le label oasys-cri sans sandbox connue : à supprimer.
    pub delete_vms: Vec<String>,
    /// Sandboxes dont la VM a disparu ou est arrêtée : à marquer NOTREADY.
    pub mark_not_ready: Vec<String>,
    /// Conteneurs RUNNING/CREATED dans une sandbox sans VM : à marquer EXITED (inconnus).
    pub mark_exited: Vec<String>,
    /// Conteneurs RUNNING dont la VM tourne : réattacher l'attente de sortie.
    pub rewatch: Vec<String>,
}

/// Fonction pure : croise les enregistrements et les VM observées.
pub fn reconcile(
    sandboxes: &[SandboxRecord],
    containers: &[ContainerRecord],
    vms: &[VmObservation],
) -> ReconcilePlan {
    let known: HashSet<&str> = sandboxes.iter().map(|s| s.id.as_str()).collect();
    let running: HashSet<&str> = vms
        .iter()
        .filter(|v| v.running)
        .map(|v| v.id.as_str())
        .collect();
    let mut plan = ReconcilePlan {
        delete_vms: vms
            .iter()
            .filter(|v| !known.contains(v.id.as_str()))
            .map(|v| v.id.clone())
            .collect(),
        ..Default::default()
    };
    for sandbox in sandboxes {
        if sandbox.state == SandboxState::Ready
            && sandbox.booted
            && !running.contains(sandbox.id.as_str())
        {
            plan.mark_not_ready.push(sandbox.id.clone());
        }
    }
    for container in containers {
        let alive = running.contains(container.sandbox_id.as_str());
        match container.state {
            ContainerState::Running if alive => plan.rewatch.push(container.id.clone()),
            ContainerState::Running | ContainerState::Created if !alive => {
                plan.mark_exited.push(container.id.clone())
            }
            _ => {}
        }
    }
    plan.delete_vms.sort();
    plan.mark_not_ready.sort();
    plan.mark_exited.sort();
    plan.rewatch.sort();
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sandbox(id: &str, state: SandboxState) -> SandboxRecord {
        SandboxRecord {
            id: id.into(),
            name: id.into(),
            namespace: "default".into(),
            uid: "u".into(),
            attempt: 0,
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            runtime_handler: String::new(),
            log_directory: String::new(),
            hostname: id.into(),
            ip: "10.244.0.2".into(),
            state,
            created_at_ns: 0,
            disks: BTreeMap::new(),
            planned_images: BTreeMap::new(),
            booted: true,
            rosetta: false,
            cpus: 1,
            memory_mib: 176,
            guest: crate::guest::GuestKind::Linux,
        }
    }

    fn container(id: &str, sandbox: &str, state: ContainerState) -> ContainerRecord {
        ContainerRecord {
            id: id.into(),
            sandbox_id: sandbox.into(),
            name: id.into(),
            attempt: 0,
            image: String::new(),
            image_ref: String::new(),
            image_id: String::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            log_path: String::new(),
            mounts: vec![],
            state,
            created_at_ns: 0,
            started_at_ns: 0,
            finished_at_ns: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            stop_signal: 15,
            memory_limit_bytes: 0,
            cpu_quota: 0,
            cpu_period: 0,
            cpu_shares: 0,
            process: String::new(),
        }
    }

    #[test]
    fn orphans_missing_vms_and_live_containers_are_classified() {
        let sandboxes = [
            sandbox("alive", SandboxState::Ready),
            sandbox("lost", SandboxState::Ready),
            sandbox("old", SandboxState::NotReady),
        ];
        let containers = [
            container("c-alive", "alive", ContainerState::Running),
            container("c-lost", "lost", ContainerState::Running),
            container("c-created", "lost", ContainerState::Created),
            container("c-done", "alive", ContainerState::Exited),
        ];
        let vms = [
            VmObservation {
                id: "alive".into(),
                running: true,
            },
            VmObservation {
                id: "stray".into(),
                running: true,
            },
        ];
        let plan = reconcile(&sandboxes, &containers, &vms);
        assert_eq!(plan.delete_vms, ["stray"]);
        assert_eq!(plan.mark_not_ready, ["lost"]);
        assert_eq!(plan.mark_exited, ["c-created", "c-lost"]);
        assert_eq!(plan.rewatch, ["c-alive"]);
    }

    #[test]
    fn deferred_sandboxes_without_vm_stay_ready() {
        let mut pending = sandbox("pending", SandboxState::Ready);
        pending.booted = false;
        assert_eq!(reconcile(&[pending], &[], &[]), ReconcilePlan::default());
    }

    #[test]
    fn empty_world_needs_nothing() {
        assert_eq!(reconcile(&[], &[], &[]), ReconcilePlan::default());
    }
}
