# Feedback Assistant report (macOS → Virtualization)

**Title:** vmnet subnet stays reserved forever when the process owning a `vmnet_network_ref` with attached VMs exits abnormally (`vmnet_network_create` → 1001 until InternetSharing is restarted)

**Environment:** macOS 27.2.1 (26B131), Apple M3 Max.

## Summary
A process creates a shared-mode network with `vmnet_network_create` (custom IPv4 subnet,
DHCP disabled) and attaches running `VZVirtualMachine`s to it with
`VZVmnetNetworkDeviceAttachment`. If that process is killed (SIGKILL, crash), the subnet
is never released: every later `vmnet_network_create` for the same subnet fails with
`VMNET_FAILURE` (1001), from any process, until `InternetSharing` is restarted
(`sudo killall InternetSharing`) or the Mac reboots. Other subnets keep working. No
bridge interface, route or process holds the subnet any more.

## Steps to reproduce
Attached: `main.swift`, `ent.plist` (`com.apple.security.virtualization`), `repro.sh`.

1. `./repro.sh vm <path-to-a-linux-arm64-kernel>`
   - creates 10.251.0.0/16, starts 2 Linux VMs attached to it, SIGKILLs the process,
     then creates 10.251.0.0/16 again from a new process.
2. Observe: `vmnet_network_create failed: 1001`.
3. `./repro.sh net` (same steps, no VM attached) does **not** reproduce: the network is
   recreated fine.

## Expected
When the owning process dies, its networks and interfaces are torn down and the
subnet can be created again.

## Actual
The subnet stays reserved indefinitely. InternetSharing logs, at the moment the owner dies:

```
InternetSharing: mis_network_stop: network <private> reset to idle
InternetSharing: (Security) UNIX error exception: 3
InternetSharing: mis_network_get_security_domain: failed to get xpc client attributes
InternetSharing: netrbRemoveInterface: client and network are in different security domains
```
(repeated once per attached interface)

It looks like the cleanup path resolves the security domain of the XPC client, which is
already gone (ESRCH), so the interface removal is refused and the network reservation is
never released.

The block can also appear later: in a variant that only starts a vmnet interface
(`vmnet_interface_start_with_network`, no VM), the subnet could be created again right
after the SIGKILL, yet was found blocked a few minutes later.

`/Library/Preferences/SystemConfiguration/com.apple.vmnet.plist` holds only MAC address
leases (all `MAC_USED = false`) while the subnets are blocked: the reservation lives in
InternetSharing's memory.

## Workaround validation
On the affected system, after reproducing the failure on `10.251.0.0/16`, running
`sudo killall InternetSharing` released the subnet: a separate process immediately
created the same network successfully. A full Mac reboot was then tested from the same
blocked state; after boot, a separate process immediately created the same network
successfully. Both reset paths release the reservation.

## Impact
A long-running VM host (Kubernetes runtime running one VM per pod) cannot restart after a
crash without root intervention or a reboot.

## Attachments
- `main.swift`, `ent.plist`, and `repro.sh`
- `diag-20261211-012938/` (ifconfig, routes, processes, InternetSharing/vmnet log
  of the last hour, and `vmnet-plist.txt`)
- `/private/var/tmp/sysdiagnose_2026.12.11_01-31-16+0100_macOS_Mac_26B131.tar.gz`
  (taken while the subnets were blocked)
