#!/bin/sh
# Reproduction of a vmnet subnet staying reserved after its owner dies.
#
# Each scenario creates a network on its own unused subnet, kills the owner,
# then tries to create the same network again. A subnet left reserved needs
# `sudo killall InternetSharing` (or a reboot) to be usable again: run
# `./repro.sh collect` first, so the state is recorded before it is reset.
#
# usage: ./repro.sh [scenario] [kernel]
#   net        network only, SIGKILL                         (10.250.0.0/16)
#   vm         network + 2 running VMs, SIGKILL              (10.251.0.0/16)
#   vm-stop    network + 2 running VMs, SIGSTOP then SIGKILL (10.252.0.0/16)
#   early      SIGKILL while the VMs are still starting      (10.253.0.0/16)
#   all        every scenario above (default)
#   collect    record the vmnet state into ./diag-<time>/
#   kernel     Linux kernel for the VMs (default ~/.oasys/cri/guest/vmlinux)
set -eu
cd "$(dirname "$0")"
scenario=${1:-all}
kernel=${2:-$HOME/.oasys/cri/guest/vmlinux}
mask=255.255.0.0

collect() {
    dir="diag-$(date +%Y%m%d-%H%M%S)"
    mkdir "$dir"
    ifconfig -a > "$dir/ifconfig.txt"
    netstat -rn -f inet > "$dir/routes.txt"
    pgrep -lf 'Virtualization|InternetSharing|vmnet' > "$dir/processes.txt" || true
    log show --last 1h --predicate 'subsystem CONTAINS "vmnet" OR process == "InternetSharing"' > "$dir/log.txt"
    echo "recorded in $(pwd)/$dir"
    echo "also run, as root (the plist is readable by root only):"
    echo "  sudo plutil -p /Library/Preferences/SystemConfiguration/com.apple.vmnet.plist > $(pwd)/$dir/vmnet-plist.txt"
    echo "  sudo sysdiagnose"
}

build() {
    swiftc -O main.swift -o vmnet-leak
    codesign -f -s - --entitlements ent.plist vmnet-leak 2>/dev/null
}

# run <name> <gateway> <vms> <signal-sequence> <delay-before-kill>
run() {
    name=$1 gw=$2 vms=$3 signals=$4 delay=$5
    echo "== $name ($gw/16, $vms VM)"
    ./vmnet-leak "$gw" "$mask" "$vms" "$kernel" &
    pid=$!
    sleep "$delay"
    for sig in $signals; do kill -s "$sig" "$pid"; sleep 1; done
    wait "$pid" 2>/dev/null || true
    sleep 3
    ./vmnet-leak "$gw" "$mask" > "second-run.txt" 2>&1 &
    pid=$!
    sleep 3
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid"
        echo "RESULT $name: not reproduced (network recreated)"
    else
        echo "RESULT $name: REPRODUCED — $(cat second-run.txt)"
        echo "run './repro.sh collect' before resetting InternetSharing"
    fi
    rm -f second-run.txt
}

case $scenario in
    collect) collect; exit 0 ;;
    net|vm|vm-stop|early|all) ;;
    *) echo "unknown scenario: $scenario" >&2; exit 2 ;;
esac
build
case $scenario in net|all) run net 10.250.0.1 0 KILL 3 ;; esac
case $scenario in vm|all) run vm 10.251.0.1 2 KILL 8 ;; esac
case $scenario in vm-stop|all) run vm-stop 10.252.0.1 2 "STOP KILL" 8 ;; esac
case $scenario in early|all) run early 10.253.0.1 2 KILL 0.3 ;; esac
