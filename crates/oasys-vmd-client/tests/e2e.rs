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
