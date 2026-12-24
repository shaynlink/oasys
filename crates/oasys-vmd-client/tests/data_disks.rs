//! Cohérence des disques de données des VM d'infrastructure (ADR-019), contre un vrai oasys-vmd :
//! `cargo test -p oasys-vmd-client --test data_disks -- --ignored --test-threads 1`.
//!
//! Le test lance son propre démon (état et socket temporaires, `--no-network`) : un cluster
//! installé peut tourner à côté. Variables :
//! - `OASYS_VMD_BIN` : oasys-vmd signé avec l'entitlement de virtualisation ;
//! - `OASYS_GUEST_KERNEL`, `OASYS_GUEST_INITFS` : noyau et initfs vminitd ;
//! - `OASYS_GUEST_TOOLS` : ext4 de l'image `oasys/tools` ;
//! - `OASYS_GUEST_ROOTFS` : ext4 d'une image Linux avec `/bin/sh` (ex. `oasys/cp-vm`).

use oasys_vmd_client::{VmdClient, proto};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const DATA: &str = "/run/oasys/data/test";
const ROOT: &str = "/run/oasys/rootfs/main";
/// Crée, complète, renomme et supprime des fichiers sans jamais s'arrêter ni synchroniser.
const WRITER: &str = r#"
for w in 1 2 3 4; do
  (
    i=0
    while :; do
      i=$((i + 1))
      d=/data/w$w/$((i % 40))
      mkdir -p $d
      dd if=/dev/urandom of=$d/new bs=4k count=$((i % 60 + 1)) 2>/dev/null
      mv $d/new $d/f$((i % 7))
      echo "$i" >> /data/w$w/log
      [ $((i % 11)) -eq 0 ] && rm -rf /data/w$w/$(((i + 20) % 40))
    done
  ) &
done
wait
"#;
/// Comme le kubelet : montages partagés superposés au disque et fichiers ouverts ; ignore SIGTERM.
const STUBBORN: &str = r#"
trap '' TERM
mount --make-rshared /data
mkdir -p /data/plugins
mount --bind /data /data
mount --bind /tmp /data/plugins
exec 3>/data/open
while :; do echo line >&3; done
"#;

fn env(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("variable {name} requise pour les tests e2e"))
        .into()
}

fn text(path: &Path) -> String {
    path.display().to_string()
}

struct Daemon {
    child: Child,
    client: VmdClient,
    dir: PathBuf,
}

impl Daemon {
    async fn start(dir: &Path) -> Self {
        let socket = dir.join("vmd.sock");
        let _ = std::fs::remove_file(&socket);
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("vmd.log"))
            .expect("journal");
        let mut child = Command::new(env("OASYS_VMD_BIN"))
            .args(["--no-network", "--socket", &text(&socket), "--state-dir"])
            .arg(dir.join("state"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("journal"))
            .stderr(log)
            .spawn()
            .expect("lancement d'oasys-vmd");
        for _ in 0..100 {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                let client = VmdClient::connect(&socket).await.expect("connexion");
                return Self {
                    child,
                    client,
                    dir: dir.to_path_buf(),
                };
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        child.kill().expect("kill");
        child.wait().expect("fin d'oasys-vmd");
        panic!("oasys-vmd n'a pas ouvert {}", socket.display());
    }

    fn signal(&mut self, signal: &str) {
        let status = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success());
        self.child.wait().expect("fin d'oasys-vmd");
    }

    async fn empty_disk(&self, name: &str) -> PathBuf {
        let disk = self.dir.join(name);
        self.client
            .build_rootfs(proto::BuildRootfsRequest {
                output_path: text(&disk),
                capacity_bytes: 1 << 30,
                ..Default::default()
            })
            .await
            .expect("disque de données");
        disk
    }

    /// Démarre une VM avec le disque d'outils et `data`, sans monter ce dernier.
    async fn boot(&self, id: &str, data: &Path) {
        let root = self.dir.join(format!("{id}-root.ext4"));
        std::fs::copy(env("OASYS_GUEST_ROOTFS"), &root).expect("copie du rootfs");
        let disk = |id: &str, path: &Path, read_only| proto::Disk {
            id: id.into(),
            host_path: text(path),
            read_only,
        };
        self.client
            .create_vm(proto::VmSpec {
                id: id.into(),
                cpus: 2,
                memory_mib: 512,
                kernel: text(&env("OASYS_GUEST_KERNEL")),
                initfs: text(&env("OASYS_GUEST_INITFS")),
                disks: vec![
                    disk("oasys-tools", &env("OASYS_GUEST_TOOLS"), true),
                    disk("d-test", data, false),
                    disk("c-main", &root, false),
                ],
                ..Default::default()
            })
            .await
            .expect("création");
        self.client.start_vm(id).await.expect("démarrage");
    }

    async fn mount_data(&self, id: &str) -> oasys_vmd_client::Result<()> {
        self.client
            .mount_rootfs(proto::MountRootfsRequest {
                vm_id: id.into(),
                container_id: "oasys-data-test".into(),
                disk_id: "d-test".into(),
                target: DATA.into(),
                tmpfs: vec![],
            })
            .await
    }

    /// VM d'infrastructure type : disque de données monté et conteneur qui y écrit sans arrêt.
    async fn boot_writer(&self, id: &str, data: &Path) {
        self.boot_with(id, data, WRITER, false).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    async fn boot_with(&self, id: &str, data: &Path, script: &str, privileged: bool) {
        self.boot(id, data).await;
        self.mount_data(id).await.expect("montage des données");
        self.client
            .mount_rootfs(proto::MountRootfsRequest {
                vm_id: id.into(),
                container_id: "main".into(),
                disk_id: "c-main".into(),
                target: ROOT.into(),
                tmpfs: vec![],
            })
            .await
            .expect("montage du rootfs");
        self.client
            .spawn(proto::ProcessSpec {
                vm_id: id.into(),
                process_id: "main".into(),
                container_id: "main".into(),
                args: ["/bin/sh", "-c", script].map(String::from).to_vec(),
                cwd: "/".into(),
                rootfs_target: ROOT.into(),
                mounts: vec![proto::ProcessMount {
                    source: DATA.into(),
                    destination: "/data".into(),
                    read_only: false,
                    ensure_source: true,
                }],
                log_path: text(&self.dir.join(format!("{id}.log"))),
                privileged,
                ..Default::default()
            })
            .await
            .expect("processus");
    }

    /// `e2fsck -fn` de tous les disques non montés de la VM `id` (le disque de données, et le
    /// rootfs neuf) : code de sortie le plus élevé et sorties.
    async fn fsck(&self, id: &str, data: &Path) -> (i32, String) {
        self.boot(id, data).await;
        let mut worst = 0;
        let mut report = String::new();
        for device in ["/dev/vdb", "/dev/vdc", "/dev/vdd"] {
            let output = self
                .client
                .exec_sync(
                    proto::ProcessSpec {
                        vm_id: id.into(),
                        process_id: format!("fsck-{}", &device[5..]),
                        args: ["/run/oasys/tools/e2fsck", "-fn", device]
                            .map(String::from)
                            .to_vec(),
                        cwd: "/".into(),
                        ..Default::default()
                    },
                    Duration::from_secs(60),
                )
                .await
                .expect("e2fsck");
            worst = worst.max(output.exit_code);
            report += &format!(
                "{device} → {}\n{}{}",
                output.exit_code,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        self.client.delete_vm(id).await.expect("suppression");
        (worst, report)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Superbloc ext4 d'une image, lu sur l'hôte.
struct Superblock {
    bytes: [u8; 1024],
}

impl Superblock {
    const OFFSET: u64 = 1024;
    const STATE: usize = 0x3A;

    fn read(image: &Path) -> Self {
        let mut bytes = [0; 1024];
        std::fs::File::open(image)
            .and_then(|file| file.read_exact_at(&mut bytes, Self::OFFSET))
            .expect("superbloc");
        Self { bytes }
    }

    fn u16(&self, offset: usize) -> u16 {
        u16::from_le_bytes([self.bytes[offset], self.bytes[offset + 1]])
    }

    /// Démonté proprement : EXT4_VALID_FS, sans erreur ni journal à rejouer.
    fn is_clean(&self) -> bool {
        self.u16(Self::STATE) & 0x3 == 0x1 && self.u16(0x60) & 0x4 == 0
    }

    fn has_journal(&self) -> bool {
        self.u16(0x5C) & 0x4 != 0
    }
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn stopping_during_writes_leaves_a_consistent_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::start(dir.path()).await;
    let data = daemon.empty_disk("data.ext4").await;
    for round in 0..3 {
        let id = format!("writer-{round}");
        daemon.boot_writer(&id, &data).await;
        assert!(!Superblock::read(&data).is_clean(), "disque monté");
        daemon.client.stop_vm(&id, 10).await.expect("arrêt");
        let superblock = Superblock::read(&data);
        assert!(superblock.is_clean(), "tour {round} : disque non démonté");
        assert!(superblock.has_journal());
        daemon.client.delete_vm(&id).await.expect("suppression");
        let (code, report) = daemon.fsck(&format!("check-{round}"), &data).await;
        assert_eq!(code, 0, "tour {round} :\n{report}");
    }
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn a_container_ignoring_sigterm_does_not_keep_the_disk_mounted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::start(dir.path()).await;
    let data = daemon.empty_disk("data.ext4").await;
    daemon.boot_with("stubborn", &data, STUBBORN, true).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!Superblock::read(&data).is_clean(), "disque monté");
    let started = std::time::Instant::now();
    daemon.client.stop_vm("stubborn", 10).await.expect("arrêt");
    assert!(Superblock::read(&data).is_clean());
    assert!(started.elapsed() < Duration::from_secs(10));
    let log = std::fs::read_to_string(dir.path().join("stubborn.log")).expect("journal");
    assert_eq!(log, "", "le script doit avoir réussi ses montages");
    let (code, report) = daemon.fsck("check", &data).await;
    assert_eq!(code, 0, "{report}");
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn terminating_the_daemon_unmounts_the_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut daemon = Daemon::start(dir.path()).await;
    let data = daemon.empty_disk("data.ext4").await;
    daemon.boot_writer("writer", &data).await;
    daemon.signal("-TERM");
    assert!(Superblock::read(&data).is_clean());
    let (code, report) = Daemon::start(dir.path()).await.fsck("check", &data).await;
    assert_eq!(code, 0, "{report}");
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn a_crash_during_writes_is_repaired_by_the_next_mount() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut daemon = Daemon::start(dir.path()).await;
    let data = daemon.empty_disk("data.ext4").await;
    for round in 0..3 {
        daemon.boot_writer("writer", &data).await;
        // La VM tombe avec son démon, comme lors d'une coupure de courant.
        daemon.signal("-KILL");
        assert!(!Superblock::read(&data).is_clean());
        daemon = Daemon::start(dir.path()).await;
        daemon.boot("repair", &data).await;
        daemon.mount_data("repair").await.expect("réparation");
        daemon.client.delete_vm("repair").await.expect("arrêt");
        let (code, report) = daemon.fsck("check", &data).await;
        assert_eq!(code, 0, "tour {round} :\n{report}");
    }
}

#[tokio::test]
#[ignore] // requiert macOS 26 + VM
async fn a_disk_beyond_automatic_repair_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let daemon = Daemon::start(dir.path()).await;
    let data = daemon.empty_disk("data.ext4").await;
    // Inode de la racine effacé, système de fichiers marqué en erreur.
    let superblock = Superblock::read(&data);
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&data)
        .expect("disque");
    let mut table = [0; 4];
    file.read_exact_at(&mut table, 4096 + 8)
        .expect("descripteur du groupe 0");
    let inode_size = u64::from(superblock.u16(0x58));
    let root = u64::from(u32::from_le_bytes(table)) * 4096 + inode_size;
    file.write_all_at(&vec![0; inode_size as usize], root)
        .expect("inode 2");
    let state = superblock.u16(Superblock::STATE) | 0x2;
    file.write_all_at(
        &state.to_le_bytes(),
        Superblock::OFFSET + Superblock::STATE as u64,
    )
    .expect("état");
    drop(file);

    daemon.boot("broken", &data).await;
    let error = daemon.mount_data("broken").await.expect_err("refus");
    let message = error.to_string();
    println!("{message}");
    assert!(message.contains(&text(&data)), "{message}");
    assert!(message.contains("RUNBOOK"), "{message}");
}
