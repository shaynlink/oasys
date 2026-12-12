//! Statistiques de l'invité. Le temps CPU cumulé (nanosecondes, comme cgroup `usage_usec`) est
//! intégré à partir du taux d'occupation échantillonné chaque seconde : les invités macOS et
//! Windows n'exposent pas de compteur cumulé portable.

use oasys_cri_proto::guest::v1 as agent;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use sysinfo::{MemoryRefreshKind, Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};

pub const SAMPLE_PERIOD: Duration = Duration::from_secs(1);

#[derive(Clone, Default)]
pub struct Stats {
    cpu_ns: Arc<AtomicU64>,
    used: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
}

/// Nanosecondes CPU consommées pendant `period` à `usage_percent` (moyenne sur `cpus` cœurs).
pub fn integrate(usage_percent: f32, cpus: usize, period: Duration) -> u64 {
    let busy = f64::from(usage_percent.clamp(0.0, 100.0)) / 100.0 * cpus as f64;
    (busy * period.as_nanos() as f64) as u64
}

/// Processus descendants de `root` (exclu) d'après la table enfant → parent.
pub fn descendants(parents: &HashMap<u32, u32>, root: u32) -> HashSet<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&child, &parent) in parents {
        if child != parent {
            children.entry(parent).or_default().push(child);
        }
    }
    let mut found = HashSet::new();
    let mut pending = vec![root];
    while let Some(pid) = pending.pop() {
        for &child in children.get(&pid).into_iter().flatten() {
            if found.insert(child) {
                pending.push(child);
            }
        }
    }
    found.remove(&root);
    found
}

/// Nanosecondes CPU d'un processus pendant `period` (`usage_percent` d'un cœur, peut dépasser 100).
pub fn integrate_process(usage_percent: f32, period: Duration) -> u64 {
    (f64::from(usage_percent.max(0.0)) / 100.0 * period.as_nanos() as f64) as u64
}

impl Stats {
    /// Runtime Darwin : CPU et mémoire des seuls processus lancés par l'agent (ses descendants),
    /// la mémoire totale restant celle de l'hôte.
    pub fn start_descendants() -> Self {
        let stats = Self::default();
        let sampler = stats.clone();
        let root = std::process::id();
        tokio::spawn(async move {
            let mut system = System::new_with_specifics(
                RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
            );
            let kind = ProcessRefreshKind::nothing().with_cpu().with_memory();
            system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
            let mut interval = tokio::time::interval(SAMPLE_PERIOD);
            loop {
                interval.tick().await;
                system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
                system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
                let parents: HashMap<u32, u32> = system
                    .processes()
                    .iter()
                    .filter_map(|(pid, p)| p.parent().map(|parent| (pid.as_u32(), parent.as_u32())))
                    .collect();
                let (mut cpu, mut memory) = (0u64, 0u64);
                for pid in descendants(&parents, root) {
                    if let Some(process) = system.process(Pid::from_u32(pid)) {
                        cpu += integrate_process(process.cpu_usage(), SAMPLE_PERIOD);
                        memory += process.memory();
                    }
                }
                sampler.cpu_ns.fetch_add(cpu, Ordering::Relaxed);
                sampler.used.store(memory, Ordering::Relaxed);
                sampler
                    .total
                    .store(system.total_memory(), Ordering::Relaxed);
            }
        });
        stats
    }

    /// Démarre l'échantillonnage en tâche de fond.
    pub fn start() -> Self {
        let stats = Self::default();
        let sampler = stats.clone();
        tokio::spawn(async move {
            let mut system = System::new_with_specifics(
                RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
            );
            system.refresh_cpu_usage();
            let mut interval = tokio::time::interval(SAMPLE_PERIOD);
            loop {
                interval.tick().await;
                system.refresh_cpu_usage();
                system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
                let delta = integrate(
                    system.global_cpu_usage(),
                    system.cpus().len(),
                    SAMPLE_PERIOD,
                );
                sampler.cpu_ns.fetch_add(delta, Ordering::Relaxed);
                sampler.used.store(system.used_memory(), Ordering::Relaxed);
                sampler
                    .total
                    .store(system.total_memory(), Ordering::Relaxed);
            }
        });
        stats
    }

    pub fn snapshot(&self) -> agent::GuestStats {
        agent::GuestStats {
            cpu_ns: self.cpu_ns.load(Ordering::Relaxed),
            memory_used_bytes: self.used.load(Ordering::Relaxed),
            memory_total_bytes: self.total.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integration_scales_with_cores_and_clamps() {
        assert_eq!(integrate(50.0, 4, Duration::from_secs(1)), 2_000_000_000);
        assert_eq!(integrate(150.0, 1, Duration::from_secs(1)), 1_000_000_000);
        assert_eq!(integrate(-3.0, 8, Duration::from_secs(1)), 0);
    }

    #[test]
    fn descendants_follow_the_process_tree() {
        let parents = HashMap::from([(10, 1), (20, 10), (30, 20), (40, 1), (50, 40), (60, 60)]);
        assert_eq!(descendants(&parents, 10), HashSet::from([20, 30]));
        assert_eq!(
            descendants(&parents, 1),
            HashSet::from([10, 20, 30, 40, 50])
        );
        assert!(descendants(&parents, 99).is_empty());
        assert_eq!(
            integrate_process(250.0, Duration::from_secs(1)),
            2_500_000_000
        );
    }

    #[tokio::test]
    async fn sampler_reports_memory() {
        let stats = Stats::start();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let snapshot = stats.snapshot();
        assert!(
            snapshot.memory_total_bytes > 0
                && snapshot.memory_used_bytes <= snapshot.memory_total_bytes
        );
    }
}
