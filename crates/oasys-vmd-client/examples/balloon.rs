//! Isolated Linux balloon experiment. See tools/balloon-repro/README.md.
use oasys_vmd_client::{VmdClient, proto};
use std::io::{Error, ErrorKind};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const ROOT: &str = "/run/oasys/containers/app/rootfs";

// Keep the input and optimization level constant across both compilers.
const RUST_SETUP: &str = r#"
set -eu
set -- /usr/local/rustup/toolchains/*/bin/rustc
compiler=$1
test -x "$compiler"
awk 'BEGIN { for (i=0; i<1600; i++) print "pub fn sum" i "(v:&[u32])->u32 { v.iter().fold(" i ", |a,x| a.wrapping_add(*x).rotate_left(5)) }" }' > /work.rs
compile() {
    "$compiler" --crate-type=lib --emit=obj -O -C codegen-units=1 /work.rs -o "/tmp/out-$1.o"
}
"#;

const RUST_WORK: &str = r#"
while :; do compile 1 || exit 1; done &
while :; do compile 2 || exit 1; done
"#;

// Exercise both the cache limit and the guest's ability to allocate again.
// Two reads keep each individual read below Linux's single-read size limit.
const MIXED_WORK: &str = r#"
mark() { echo "$1 $(date +%s.%N)"; }
build() {
    for n in 1 2 3 4 5 6 7 8 9 10 11; do compile "$1" || exit 1; done
}
mark start
dd if=/dev/zero of=/fill bs=1M count=1350 status=none
sync
mark compile
build a & a=$!
build b & b=$!
sleep 10
mark stream
dd if=/dev/zero of=/stream bs=1M count=2600 status=none
sync
mark streamed
wait "$a"
wait "$b"
mark done
sleep 1
mark refill
dd if=/dev/zero of=/dev/null bs=1430M count=1 status=none & a=$!
dd if=/dev/zero of=/dev/null bs=1430M count=1 status=none & b=$!
wait "$a"
wait "$b"
mark refilled
"#;

const FILL: &str = "dd if=/dev/zero of=/dev/null bs=1900M count=1 && \
                    dd if=/dev/zero of=/fill bs=1M count=1000 && sync";

#[tokio::main]
async fn main() -> Result<()> {
    let [daemon, kernel, initfs, rootfs, mode]: [String; 5] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "expected: VMD KERNEL INITFS ROOTFS idle|busy|rust|mixed")?;
    let rust = format!("{RUST_SETUP}{RUST_WORK}");
    let work = match mode.as_str() {
        "idle" | "mixed" => "exec sleep 120",
        "busy" => "for i in 1 2; do (while :; do :; done) & done; wait",
        "rust" => &rust,
        _ => return Err("expected idle, busy, rust or mixed".into()),
    };
    let dir = tempfile::Builder::new()
        .prefix("balloon-")
        .tempdir_in("/tmp")?;
    let path = |name| dir.path().join(name).display().to_string();
    for (source, name) in [(initfs, "init.ext4"), (rootfs, "app.ext4")] {
        if !Command::new("/bin/cp")
            .arg("-c")
            .arg(source)
            .arg(path(name))
            .status()
            .await?
            .success()
        {
            return Err("could not clone guest disk".into());
        }
    }

    let socket = path("vmd.sock");
    let mut child = Command::new(daemon)
        .args([
            "--no-network",
            "--socket",
            &socket,
            "--state-dir",
            &path("state"),
            "--memory-reclaim-interval",
            "5",
        ])
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let result = timeout(Duration::from_secs(60), async {
        let client = loop {
            if let Some(status) = child.try_wait()? {
                return Err(format!("vmd exited: {status}").into());
            }
            if let Ok(client) = VmdClient::connect(&socket).await {
                break client;
            }
            sleep(Duration::from_millis(100)).await;
        };
        let id = "balloon";
        client
            .create_vm(proto::VmSpec {
                id: id.into(),
                cpus: 2,
                memory_mib: 4096,
                kernel,
                initfs: path("init.ext4"),
                disks: vec![proto::Disk {
                    id: "app".into(),
                    host_path: path("app.ext4"),
                    read_only: false,
                }],
                ..Default::default()
            })
            .await?;
        let outcome = measure(&client, id, work, mode == "mixed").await;
        client.delete_vm(id).await?;
        outcome
    })
    .await;
    if child.try_wait()?.is_none() {
        child.kill().await?;
    }
    result?
}

async fn measure(client: &VmdClient, id: &str, work: &str, mixed: bool) -> Result<()> {
    client.start_vm(id).await?;
    client
        .mount_rootfs(proto::MountRootfsRequest {
            vm_id: id.into(),
            container_id: "app".into(),
            disk_id: "app".into(),
            target: ROOT.into(),
            ..Default::default()
        })
        .await?;
    let shell = |name: &str, script: &str| proto::ProcessSpec {
        vm_id: id.into(),
        process_id: name.into(),
        container_id: "app".into(),
        args: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec!["PATH=/usr/bin:/bin".into()],
        cwd: "/".into(),
        rootfs_target: ROOT.into(),
        ..Default::default()
    };
    client.spawn(shell("app", work)).await?;
    if mixed {
        let run = async {
            let script = format!("{RUST_SETUP}{MIXED_WORK}");
            let output = client
                .exec_sync(shell("work", &script), Duration::from_secs(45))
                .await?;
            eprint!("{}", String::from_utf8_lossy(&output.stdout));
            if output.exit_code != 0 {
                return Err(format!(
                    "workload failed ({}): {}",
                    output.exit_code,
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        tokio::try_join!(run, trace(client, id, shell, 48))?;
        return Ok(());
    }
    let fill = client
        .exec_sync(shell("fill", FILL), Duration::from_secs(15))
        .await?;
    if fill.exit_code != 0 {
        return Err(format!("fill failed: {fill:?}").into());
    }
    trace(client, id, shell, 40).await
}

async fn trace(
    client: &VmdClient,
    id: &str,
    shell: impl Fn(&str, &str) -> proto::ProcessSpec,
    samples: u32,
) -> Result<()> {
    let start = Instant::now();
    println!("elapsed_ms,footprint_mib,cpu_ms,working_set_mib,inflated_pages,deflated_pages");
    for n in 0..samples {
        let stats = client.vm_stats(id).await?;
        if stats.host_footprint_bytes == 0 {
            return Err("host footprint unavailable".into());
        }
        let elapsed_ms = start.elapsed().as_millis();
        let app = stats
            .containers
            .iter()
            .find(|c| c.container_id == "app")
            .ok_or("app stopped")?;
        let probe = client
            .exec_sync(
                shell(&format!("sample-{n}"), "cat /proc/vmstat"),
                Duration::from_secs(3),
            )
            .await?;
        if probe.exit_code != 0 {
            return Err(format!("vmstat failed: {probe:?}").into());
        }
        let vmstat = std::str::from_utf8(&probe.stdout)?;
        let pages = |key| {
            vmstat
                .lines()
                .filter_map(|line| line.split_once(' '))
                .find(|(k, _)| *k == key)
                .and_then(|(_, value)| value.parse::<u64>().ok())
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, format!("missing counter: {key}"))
                })
        };
        println!(
            "{},{},{},{},{},{}",
            elapsed_ms,
            stats.host_footprint_bytes >> 20,
            app.cpu_ns / 1_000_000,
            app.mem_working_set_bytes >> 20,
            pages("balloon_inflate")?,
            pages("balloon_deflate")?
        );
        sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}
