//! Tests de bout en bout contre un vrai oasys-vmd : `cargo test -p oasys-vmd-client -- --ignored`.
//! Variables : `OASYS_VMD_SOCKET` (défaut /var/run/oasys/vmd.sock), `OASYS_GUEST_KERNEL`,
//! `OASYS_GUEST_INITFS` (noyau et initfs vminitd).

use oasys_vmd_client::{DEFAULT_SOCKET, VmdClient, proto};
use std::collections::HashMap;
use std::time::Duration;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("variable {name} requise pour les tests e2e"))
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn boots_an_empty_vm_and_reports_its_memory_overhead() {
    let socket = std::env::var("OASYS_VMD_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into());
    let client = VmdClient::connect(&socket).await.expect("connect");
    let id = format!("overhead-{}", std::process::id());
    client
        .create_vm(proto::VmSpec {
            id: id.clone(),
            cpus: 1,
            memory_mib: 256,
            kernel: env("OASYS_GUEST_KERNEL"),
            initfs: env("OASYS_GUEST_INITFS"),
            labels: HashMap::from([("oasys.dev/test".into(), "overhead".into())]),
            ..Default::default()
        })
        .await
        .expect("create");
    client.start_vm(&id).await.expect("start");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let stats = client.vm_stats(&id).await.expect("stats");
    let footprint_mib = stats.host_footprint_bytes / (1024 * 1024);
    println!("POD_VM_OVERHEAD mesuré (empreinte hôte d'une VM vide) : {footprint_mib} MiB");
    client.delete_vm(&id).await.expect("delete");
    assert!(footprint_mib > 0, "empreinte hôte non mesurée");
}

/// Une VM inactive rend la mémoire libérée par ses conteneurs, puis peut l'utiliser de nouveau
/// (ADR-018). `OASYS_GUEST_ROOTFS` : image ext4 jetable contenant `sh` et `dd` ; le démon doit
/// tourner avec `--memory-reclaim-interval 2`.
#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn an_idle_vm_returns_its_unused_memory_to_the_host() {
    const FILL: &str = "dd if=/dev/zero of=/fill bs=1M count=900 && sync && rm /fill";
    let socket = std::env::var("OASYS_VMD_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into());
    let client = VmdClient::connect(&socket).await.expect("connect");
    let id = format!("reclaim-{}", std::process::id());
    client
        .create_vm(proto::VmSpec {
            id: id.clone(),
            cpus: 2,
            memory_mib: 1536,
            kernel: env("OASYS_GUEST_KERNEL"),
            initfs: env("OASYS_GUEST_INITFS"),
            disks: vec![proto::Disk {
                id: "app".into(),
                host_path: env("OASYS_GUEST_ROOTFS"),
                read_only: false,
            }],
            labels: HashMap::from([("oasys.dev/test".into(), "reclaim".into())]),
            ..Default::default()
        })
        .await
        .expect("create");
    let outcome = fill_then_wait_for_reclaim(&client, &id, FILL).await;
    client.delete_vm(&id).await.expect("delete");
    let (peak, reclaimed) = outcome.expect("scénario");
    println!("empreinte : {peak} MiB après usage, {reclaimed} MiB après récupération");
    assert!(
        reclaimed + 512 <= peak,
        "mémoire non rendue : {peak} → {reclaimed} MiB"
    );
}

/// Empreintes hôte (MiB) après le remplissage puis après la récupération.
async fn fill_then_wait_for_reclaim(
    client: &VmdClient,
    id: &str,
    fill: &str,
) -> oasys_vmd_client::Result<(u64, u64)> {
    const TARGET: &str = "/run/oasys/containers/app/rootfs";
    let process = |process_id: &str, script: &str| proto::ProcessSpec {
        vm_id: id.into(),
        process_id: process_id.into(),
        container_id: "app".into(),
        args: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        cwd: "/".into(),
        rootfs_target: TARGET.into(),
        ..Default::default()
    };
    client.start_vm(id).await?;
    client
        .mount_rootfs(proto::MountRootfsRequest {
            vm_id: id.into(),
            container_id: "app".into(),
            disk_id: "app".into(),
            target: TARGET.into(),
            ..Default::default()
        })
        .await?;
    client.spawn(process("app", "exec sleep 600")).await?;
    let footprint = async || -> oasys_vmd_client::Result<u64> {
        Ok(client.vm_stats(id).await?.host_footprint_bytes >> 20)
    };
    let first = client
        .exec_sync(process("fill", fill), Duration::from_secs(60))
        .await?;
    assert_eq!(first.exit_code, 0, "premier remplissage : {first:?}");
    let peak = footprint().await?;
    let mut lowest = peak;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        lowest = lowest.min(footprint().await?);
        if lowest + 512 <= peak {
            break;
        }
    }
    let again = client
        .exec_sync(process("refill", fill), Duration::from_secs(60))
        .await?;
    assert_eq!(
        again.exit_code, 0,
        "mémoire indisponible après récupération : {again:?}"
    );
    Ok((peak, lowest))
}
