//! Logs and periodic snapshots of the native engine, for `oasys watch`.

use super::mac;
use super::process::{self, Place, Service};
use super::store::{AppStatus, Layout, Phase, SUPERVISOR, Status, VMD, app_key};
use crate::cri_infra::daemon_pid;
use crate::engine::{ApiState, ObserveRequest, Observers, PodHealth, PodState, PodUsage, Snapshot};
use crate::platform::PLATFORM_NAMESPACE;
use crate::watch_logs::LogFollower;
use anyhow::{Context, Result};
use oasys_vmd_client::VmdClient;
use oasys_vmd_client::proto::VmStats;
use std::collections::HashMap;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc::Sender;

pub fn observe(layout: &Layout, request: ObserveRequest, observers: Observers) -> Result<()> {
    let files = [SUPERVISOR, VMD].map(|name| (layout.daemons.log_file(name), name.to_string()));
    let follower = LogFollower::new(files, layout.pod_logs(), request.filter, request.history);
    std::thread::Builder::new()
        .name("oasys-watch-logs".into())
        .spawn(move || follower.run(&observers.logs))
        .context("thread de lecture des journaux")?;
    tokio::spawn(poll(layout.clone(), request.interval, observers.snapshots));
    Ok(())
}

/// Cumulative counters of a machine, to compute rates from one snapshot to the next.
#[derive(Clone, Copy)]
struct Counters {
    timestamp_ns: i64,
    cpu_ns: u64,
    energy_mj: Option<u64>,
}

async fn poll(layout: Layout, interval: Duration, snapshots: Sender<Snapshot>) {
    let mut counters = HashMap::new();
    let mut pods = Vec::new();
    loop {
        let (api, processes) = read(&layout, &mut pods).await;
        let usage = usage(&layout, &mut counters).await.ok();
        let snapshot = Snapshot {
            processes,
            api,
            nodes: Vec::new(),
            pods: pods.clone(),
            usage,
            warnings: Vec::new(),
        };
        if snapshots.send(snapshot).await.is_err() {
            return;
        }
        tokio::time::sleep(interval).await;
    }
}

/// Refreshes `pods`, which keep their last known state when the supervisor does not answer.
async fn read(layout: &Layout, pods: &mut Vec<PodState>) -> (ApiState, Vec<(String, bool)>) {
    let layout = layout.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let processes = [SUPERVISOR, VMD].map(|name| {
            (
                name.to_string(),
                daemon_pid(&layout.daemons, name).is_some(),
            )
        });
        (layout.status(), processes.to_vec())
    })
    .await;
    let (status, processes) = match answer {
        Ok(answer) => answer,
        Err(error) => return (ApiState::Down(error.to_string()), Vec::new()),
    };
    let api = match status {
        Ok(Some(Status { problem, apps, .. })) => {
            *pods = apps.values().map(pod_state).collect();
            problem.map_or(ApiState::Up, ApiState::Down)
        }
        Ok(None) => ApiState::Down("superviseur arrêté (oasys native up)".into()),
        Err(error) => ApiState::Down(format!("{error:#}")),
    };
    (api, processes)
}

fn pod_state(app: &AppStatus) -> PodState {
    PodState {
        name: format!("{}/{}", app.namespace, app.app),
        health: match app.phase {
            Phase::Ready => PodHealth::Ready,
            Phase::Starting | Phase::Running | Phase::Stopping => PodHealth::Pending,
            Phase::Failing => PodHealth::Failing,
        },
        reason: super::describe(app),
        restarts: app.restarts,
    }
}

/// What a machine, or a program of the Mac, has used so far.
pub struct Machine {
    /// `app_key` of its application.
    pub key: String,
    /// Zero for a program of the Mac, which has no size of its own.
    pub configured_memory: u64,
    pub stats: VmStats,
}

impl Machine {
    /// Memory it takes on the Mac, unknown right after it starts.
    pub fn footprint(&self) -> Option<u64> {
        let bytes = self.stats.host_footprint_bytes;
        (bytes > 0).then_some(bytes)
    }
}

pub async fn machines(layout: &Layout, vmd: &VmdClient) -> Result<Vec<Machine>> {
    let mut machines = programs(layout)?;
    for vm in vmd.list_vms(HashMap::new()).await? {
        let Some(spec) = vm.spec else { continue };
        // Being created or deleted: nothing to measure.
        let Ok(stats) = vmd.vm_stats(&spec.id).await else {
            continue;
        };
        machines.push(Machine {
            key: spec.id,
            configured_memory: spec.memory_mib << 20,
            stats,
        });
    }
    Ok(machines)
}

/// Those that run on the Mac.
fn programs(layout: &Layout) -> Result<Vec<Machine>> {
    let services = Service::ALL.into_iter().filter_map(|service| {
        let pid = Place::new(layout, service).running()?;
        Some((app_key(PLATFORM_NAMESPACE, service.app()), pid))
    });
    let programs = services.chain(mac::running(layout)?);
    let measured = programs.filter_map(|(key, pid)| {
        let used = process::usage(pid)?;
        Some(Machine {
            key,
            configured_memory: 0,
            stats: VmStats {
                timestamp_ns: i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos())
                    .ok()?,
                cpu_ns: used.cpu_ns,
                host_footprint_bytes: used.footprint_bytes,
                ..Default::default()
            },
        })
    });
    Ok(measured.collect())
}

async fn usage(layout: &Layout, counters: &mut HashMap<String, Counters>) -> Result<Vec<PodUsage>> {
    let vmd = VmdClient::connect(layout.vmd_socket()).await?;
    let mut usage = Vec::new();
    for machine in machines(layout, &vmd).await? {
        let stats = &machine.stats;
        let now = Counters {
            timestamp_ns: stats.timestamp_ns,
            cpu_ns: stats.cpu_ns,
            energy_mj: stats.energy_mj,
        };
        let before = counters.insert(machine.key.clone(), now);
        usage.push(PodUsage {
            name: machine.key.replacen('.', "/", 1),
            cpu: before.and_then(|before| cores(before, now)),
            watts: before.and_then(|before| watts(before, now)),
            memory: machine.footprint(),
            configured_memory: machine.configured_memory,
        });
    }
    Ok(usage)
}

fn elapsed_ns(before: Counters, now: Counters) -> Option<f64> {
    let elapsed = now.timestamp_ns - before.timestamp_ns;
    (elapsed > 0).then_some(elapsed as f64)
}

/// `None` after a restart, when the counter starts over.
fn cores(before: Counters, now: Counters) -> Option<f64> {
    let used = now.cpu_ns.checked_sub(before.cpu_ns)?;
    Some(used as f64 / elapsed_ns(before, now)?)
}

fn watts(before: Counters, now: Counters) -> Option<f64> {
    let used = now.energy_mj?.checked_sub(before.energy_mj?)?;
    Some(used as f64 * 1e6 / elapsed_ns(before, now)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_need_two_growing_counters() {
        let at = |seconds: i64, cpu_ns, energy_mj| Counters {
            timestamp_ns: seconds * 1_000_000_000,
            cpu_ns,
            energy_mj,
        };
        let before = at(1, 1_000_000_000, Some(500));
        let after = at(3, 2_000_000_000, Some(4_500));
        assert_eq!(cores(before, after), Some(0.5));
        assert_eq!(watts(before, after), Some(2.0));
        assert_eq!(cores(after, at(5, 0, None)), None);
        assert_eq!(watts(before, at(3, 2_000_000_000, None)), None);
        assert_eq!(cores(before, before), None);
    }
}
