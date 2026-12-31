# Measuring memory returned by a Linux VM on macOS

A completed virtio balloon cycle can leave the host process footprint unchanged.
The two experiments below separate the guest counters, the page state and the
process footprint used by [ADR-018](../../docs/oasys-cri/DECISIONS.md#adr-018--mémoire-inutilisée-des-vm-linux-rendue-à-macos).

## Host accounting without a VM

On Apple silicon with the macOS SDK, run the following from the repository root.
The process touches one GiB at a time. It does not create a VM or need an entitlement.

```sh
dir=$(mktemp -d)
xcrun clang -O2 -Wall -Wextra -Werror -framework Hypervisor \
  tools/balloon-repro/accounting.c -o "$dir/accounting"
"$dir/accounting"
```

The same process writes to each host page, calls `MADV_FREE_REUSABLE`, then
`MADV_FREE_REUSE` without writing the pages again. It queries the tested range
with `mach_vm_page_range_query` and the whole process with `proc_pid_rusage`.
Results on an M3 Max running macOS 27.3.1 (26C91), with both 16 and 32 KiB calls,
in MiB, in the order touched → reusable → reuse.

| Allocation | Process footprint | Resident in range | Reusable in range |
| --- | --- | --- | --- |
| `mmap` | 1026 → 2 → 1026 | 1024 → 1024 → 1024 | 0 → 1024 → 0 |
| `hv_vm_allocate` | 1026 → 1026 → 1026 | 1024 → 1024 → 1024 | 0 → 1024 → 0 |

A page can be both resident and reusable. The drop in the first row reversed
without another write. The second row shows why a flat footprint alone cannot
establish that a balloon request failed. This probe does not establish which
allocator Virtualization.framework uses internally or how many pages macOS
would evict under pressure.

## Linux balloon and XPC footprint

Use an executable, virtualization-entitled `oasys-vmd`, an Oasys arm64 kernel
and initfs, and an **offline** ext4 container image with a shell, GNU dd, cat,
sleep, sync and at least 1 GiB of free space. Use absolute paths. The example
clones both disks to a temporary directory, starts a separate daemon with its
own socket, state and no networking, and boots one 4 GiB VM with two vCPUs.
It writes only to the clones. Each run takes about 25 seconds.

```sh
cargo run -q -p oasys-vmd-client --example balloon -- \
  "$VMD" "$KERNEL" "$INITFS" "$ROOTFS" idle > idle.csv
```

Replace `idle` with `busy` for two shell loops or `rust` for two repeated
optimizing compilations of generated Rust code. The latter requires awk and
a Rust toolchain under `/usr/local/rustup/toolchains`. These three modes run the same
memory fill. Change just the kernel path between runs to compare kernels.

The example samples about twice per second. CPU time is cumulative. Compare
its change to elapsed time to verify the load. The last two columns come from
Linux `/proc/vmstat` and count cumulative pages (4 KiB in the tested kernel).
They are read just after each host sample, so transitions can differ by one
sample. A successful command means that the trace was collected.

* Both counters stay at zero when the policy skips the VM. A busy VM needs
  sufficient cold file cache and headroom. The example uses a five-second
  interval for every daemon, including the previous idle-only policy.
* Rising inflation followed by matching deflation demonstrates a guest cycle.
  Compare the footprint before inflation, during the cycle and several samples
  after deflation. A transient minimum does not demonstrate a lasting gain.
* On the same Mac, the original policy inflated and deflated 858112 pages in
  the idle VM. The footprint was 2366 MiB before inflation and 2371 MiB at
  the end. In separate runs with a daemon allowing busy reclaim, the guest
  completed cycles under two concurrent rustc processes with both Linux 6.18.5
  and an experimental build splitting even and odd 16 KiB groups into separate
  virtio messages. Neither showed a sustained footprint drop. The experimental
  kernel change is excluded from the daemon optimization.

## Mixed workload regression check

The `mixed` mode requires at least 4 GiB free in the guest image, GNU date,
awk and rustc. It writes and syncs 1350 MiB, runs two parallel builds of
11 Rust objects each and streams another 2600 MiB to disk during the builds.
One second after both builds and the sync finish, two processes request
1430 MiB each. The shell checks both exit codes for each parallel phase.
Guest phase timestamps go to stderr alongside the daemon log. The host trace
starts just before the workload and includes 48 samples at roughly 0.5 s
intervals. A run takes around 30 seconds.

Compare two entitled daemon binaries on the same host with the same guest
files. Run them sequentially. The example uses one VM at a time and deletes
its private disks on exit. Keep each CSV and its corresponding log together.

```sh
cargo build -p oasys-vmd-client --example balloon
dir=$(mktemp -d)
for n in 1 2 3; do
  for variant in before after; do
    case "$variant" in
      before) daemon="$BASELINE_VMD" ;;
      after)  daemon="$VMD" ;;
    esac
    target/debug/examples/balloon "$daemon" "$KERNEL" "$INITFS" "$ROOTFS" mixed \
      > "$dir/$variant-$n.csv" 2> "$dir/$variant-$n.log" || exit 1
  done
done
python3 tools/balloon-repro/compare.py \
  --baseline "$dir"/before-*.csv --candidate "$dir"/after-*.csv
```

The check requires a complete trace covering the allocation, inflation during
the build and matching cumulative inflation and deflation at the end of each
candidate run. It fails if the median peak improves by less than 512 MiB or
the median total time regresses by more than 10%. These limits apply to this
fixture. The build duration includes the concurrent write and sync. The
stream duration is part of the build duration.

On the M3 Max with the installed Oasys kernel, three runs per policy gave
the following medians. These are local observations from an isolated
two-vCPU, 4 GiB VM.

| Policy | Peak XPC MiB | Build s | Write + sync s | Allocation s | Total s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original, idle only | 4148 | 13.857 | 1.122 | 0.389 | 15.703 |
| Adaptive balloon | 3236 | 14.458 | 1.997 | 0.536 | 16.366 |

The peak fell by 912 MiB while total time increased by 4.2%. The additional
write latency matters for I/O-bound services. Use `--memory-reclaim-idle-only`
for those services. A smaller peak measures avoided growth. In the separate
`an_idle_vm_returns_its_unused_memory_to_the_host` test the footprint stayed
at 1268 MiB after the request. The test still requires a drop of 512 MiB.
The reason for the large drops in earlier runs remains open.
