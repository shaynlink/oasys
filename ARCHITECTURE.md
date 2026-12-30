# Oasys — Technical Architecture

> A Docker-free local development environment for Apple Silicon macOS.
> Oasys can operate an `apple/container` + Cilium cluster or its own Kubernetes
> CRI runtime, where the execution boundary is the pod micro-VM.

## 1. Design principles

1. **No Docker daemon.** Oasys uses `apple/container`,
   `Virtualization.framework`, APFS, and macOS processes. Images, caches, and
   root filesystems use `clonefile` to avoid unnecessary physical copies.
2. **Two explicit Kubernetes paths.** `cluster up` operates the Kubernetes
   distribution provided by `apple/container` with Cilium. `cri up` starts the
   Oasys runtime, which serves the CRI v1 API to kubelet and creates a micro-VM
   for each `PodSandbox`. The two paths must not be conflated in an operations
   guide.
3. **Default isolation.** Project environments have separate namespaces,
   NetworkPolicies, credentials, and messaging prefixes. Openings to another
   namespace or to the host are declarative, never implicit.
4. **A local domain, not `.local`.** A dedicated TLD (`.oasys` by default) is
   served by the macOS resolver, Oasys DNS, and CoreDNS rewrites. `.local` is
   rejected to avoid interfering with mDNS/Bonjour.
5. **Local HTTPS and identity.** A local ECDSA CA is trusted by macOS,
   distributed to workloads, and used by the gateway. Dex, Pocket ID, device
   certificates, and oauth2-proxy provide optional SSO.
6. **Single backends, separate consumers.** PostgreSQL, Valkey, the OCI
   registry, observability, and other platform components are installed once.
   Each project receives its own role, secret, prefix, and network rules.
7. **Auditable local state.** LiliaDB is only used for the Oasys control plane
   (DNS, bindings, audit, and metadata) in `~/.oasys/state/oasys.lilia`.
   Application data remains in project services.

## 2. Execution topologies

### 2.1 `apple/container` Kubernetes

This path supports conventional Kubernetes development and environments rendered
from `oasys.yaml`.

```text
macOS
├── oasys CLI: manifests, CA, DNS, gateway, cache, and LiliaDB control plane
├── apple/container → Virtualization.framework
│   └── container k8s + Cilium
│       ├── kube-system
│       ├── oasys-platform       (shared backends)
│       ├── oasys-observability  (metrics, logs, traces)
│       └── <project>-<environment>
└── gateway: local HTTPS, DNS, and port-forwards to Ingress routes
```

`cluster up` can install the internal stack and the platform `core` profile.
`--skip-internal-stack` and `--skip-platform` keep these stages separate when
they must be operated independently.

### 2.2 Oasys CRI

The CRI runtime is another local Kubernetes implementation. Kubelet remains the
official, unmodified kubelet; Oasys implements the CRI layer.

```text
macOS
├── oasys-vmd (Swift)       : owns VMs and vmnet networking
├── oasys-cri (Rust)        : CRI v1 RuntimeService and ImageService
├── oasys-csi (Rust)        : APFS volumes, clones, and snapshots
├── control-plane-vm        : API server, scheduler, controller-manager, kine
├── node-vm                 : kubelet and relay to the CRI socket
└── pod-vm × N              : one VM per PodSandbox
```

A Linux pod can contain several containers that share its VM, network, and
volumes. The macOS and Windows runtimes accept one container per pod and have
additional restrictions. The Darwin runtime executes on the host, so it is only
for trusted code. The invariants, CRI limitations, and security decisions are
in the [CRI documentation](docs/oasys-cri/DECISIONS.md).

### 2.3 The engine interface

`plan`, `apply`, `dev` and `watch` reach the environment only through the
`Engine` trait ([src/engine.rs](src/engine.rs)): compare, apply, locate the
synced workspace, open loopback ports, reload secrets, and observe. They handle
manifests, plans and snapshots, never Kubernetes objects.
The manifest chooses the implementation: [`NativeEngine`](src/engine/native.rs), or
[`KubernetesEngine`](src/engine/kubernetes.rs), which serves both topologies above. Without
a choice the engine is the native one, unless the internal database has an environment of the
same project rendered for Kubernetes: its data is there, and a native environment would start
empty. `branch` needs no engine, since it only derives another manifest. `env render`, `platform`,
`stack`, `gateway`, `cluster` and `cri` are Kubernetes commands and stay outside
the interface.

### 2.4 Native engine

Without Kubernetes, an application is one micro-VM and nothing else runs besides
two processes on macOS:

```text
macOS
├── oasys native serve (Rust) : supervisor, one task per application
├── oasys-vmd (Swift)         : second instance, own socket and network
└── <namespace>.<app> × N     : one VM per application
```

`apply` compiles the manifest into `~/.oasys/native/environments/<namespace>.json`
(mode 0600: it holds secret values), starts the supervisor if needed, and waits
for the applications to run. The file is the whole contract: the supervisor reads
it twice a second and brings the machines closer to it. An application whose
compiled specification changes gets a new machine; one that ends or cannot start
is retried after 1 to 30 seconds.

- **Restarts.** Stopping or upgrading the supervisor leaves the machines running;
  the next one recognises them by the fingerprint in their labels. Only
  `oasys native down` stops them, before oasys-vmd.
- **Sign-in.** The `dev.oasys.native` agent runs `oasys native up` once: after a reboot, and
  after an upgrade, whose supervisor then replaces the previous one. launchd does not watch the
  supervisor itself, which `oasys native down` has to be able to stop.
- **Network.** 10.245.0.0/16. macOS sometimes keeps the network of a daemon that is
  gone (`vmnet_network_create: 1001`); the engine then moves to the next subnet, up
  to 10.254.0.0/16, and gives the applications new addresses.
- **Names.** Every machine mounts the environment's `hosts` file, so `api`,
  `api.<namespace>` and `api.<namespace>.svc.cluster.local` resolve as they do on
  Kubernetes. A name leads to the machine itself, unless several may answer for it.
- **Copies of a database.** `clone_from` names another environment of the project. `apply` fills
  a database under a temporary name with `pg_dump` and `pg_restore`, then renames it: the target exists complete or not at all, and the source is never locked. A
  `CREATE DATABASE … TEMPLATE` would be faster but refuses a source with open connections.
- **Replicas and updates.** [`rollout.rs`](src/engine/native/rollout.rs) compares the
  machines of an application with the wanted version, and says which ones to start and stop
  next: one that answers only stops if enough others do. An application with several replicas,
  or a `strategy`, gets an address of its own. The nftables ruleset of each client spreads
  the connections to it over the machines that are ready, so nothing stands in between; the
  relays of the gateway and of `network.local` take each ready machine in turn, and the
  gateway keeps no connection to such an application from one request to the next. A machine
  that goes away gets no new connection for two seconds, then the usual stop signal. A ready
  machine is set aside after three failed checks in a row, or at once if it stops. If another
  supervisor takes over in the middle of an update, the machines still on the previous
  version are replaced together: the application may stop answering for a few seconds.
- **Firewall.** The nftables ruleset is applied before the application starts.
  Only the Mac and the machines of the same environment get in; a shared service also
  opens its port to the environments that enable it. Egress is enforced
  too, unlike on the Oasys CRI: `dns-only` (the default) and `deny` reject the
  Internet at once, and `allow-all` needs a `network.mode` other than `strict`.
- **Loopback ports.** An application may listen on `127.0.0.1` inside its machine, and
  still be opened on the Mac by `network.local`. oasys-vmd tries the machine's address,
  then tries again with a DSCP mark that the guest's ruleset leads to the loopback
  interface, for the Mac's address only. The Oasys CRI does the same.
- **State.** `state.lilia` holds addresses and images, and belongs to the
  supervisor alone. Development caches are sparse disks that outlive the machine
  and go away with the application.
- **Shared services.** They are the applications of the reserved `oasys-platform`
  environment, which no manifest can name. Those with a `service` in their specification run
  on the Mac, without a machine ([`process.rs`](src/engine/native/process.rs)): the supervisor
  starts the program in a [sandbox](src/engine/native/sandbox.sb) that leaves it its own files
  and the loopback. It then opens the usual port on the Mac's address of the machines' network,
  and relays the connections of the machines allowed to use the service, as their firewall would
  have. That address only exists while a machine runs, and the relay waits for it. The process
  outlives the supervisor, whose successor replaces it; a process identifier and its start time
  tell it from any other. A service that still has a machine is moved by `apply`: its data is
  copied to a new directory, opened there by a new server, then takes its place at once. Until
  then a failure leaves the machine in charge.
- **Applications on the Mac.** `runtime = "mac"` runs the `dev` block of an application as processes
  of the Mac ([`mac.rs`](src/engine/native/mac.rs)). Its manifest still describes a machine: the
  supervisor translates the directories, ports and addresses found in its commands and variables
  ([`wording.rs`](src/engine/native/wording.rs)), a rewriting of text that leaves alone what only
  looks alike. In secrets, only addresses change. Each start takes free ports of the loopback,
  published in the status, from which relays and firewalls follow them. The application keeps an
  address on the machines' network that no machine has: the ruleset of each client leads it to a
  port of the Mac, where the supervisor lets in the machines of the environment. The other way, the
  supervisor opens a port of the loopback for each application mentioned; PostgreSQL and Valkey are
  reached directly. The [sandbox](src/engine/native/app.sb) is looser than the one of the services,
  since compilers and package managers run in it: it opens macOS, except the files of the person,
  the writing outside its directories, the keychain, and the network, port by port. It cannot tell
  who connects to an application that listens on every address: the supervisor listens on each of
  them but the loopback, which wins over the application, and hangs up
  ([`shield.rs`](src/engine/native/shield.rs)). All the processes form one session, stopped and
  measured as a whole: a group would lose those that pnpm starts, which get one of their own. Its
  files are in `~/.oasys/native/mac`.
- **PostgreSQL.** One server for every project, compiled from the official
  sources with OpenSSL linked in ([`build.sh`](services/postgres/build.sh)). It keeps its
  Kubernetes name, so `DATABASE_URL` is the same on both engines. TLS is mandatory, the superuser
  only connects through a socket that the owner of the Mac's session alone can open, and the
  same idempotent script as on Kubernetes creates one role and one database per environment
  ([`provision.rs`](src/provision.rs)). Its data is in `~/.oasys/native/data/postgres`. Leaving
  a machine locks the projects out while every database is dumped, then restored.
- **Backups.** `pg_dump` and `pg_restore` run next to the server, on the Mac. A restore fills a
  second database, locks the project out, saves the current database, then swaps both names in
  one transaction. A failure before the swap leaves the project's database as it was.
- **Valkey.** Compiled from the official sources ([`build.sh`](services/valkey/build.sh)), with
  the settings and accounts it has on Kubernetes. The accounts live next to the data, in
  `~/.oasys/native/data/valkey`; the file is replaced in one step, then flushed, so that a power
  cut during a start loses none. Leaving a machine pauses the writes of the projects, takes a
  snapshot, and checks that the new server reads as many keys.
- **Routes.** The specification lists the hosts of the environment. `oasys gateway serve`
  reads it every two seconds, apart from the cluster's Ingress, and opens one loopback
  relay per application port. The relay goes through oasys-vmd: the gateway needs no
  access to the machines' network. TLS and headers are handled as for an Ingress.
- **Logs.** oasys-vmd writes what each application prints to a file of the Mac, set aside
  at 10 MiB with one predecessor kept. `oasys native logs` merges and filters these files,
  without a log server; `native remove` deletes those of its environment.
- **Sign-in.** A route with `sso = true` is only served to signed-in people. Pocket ID holds the
  accounts and passkeys ([`sso.rs`](src/engine/native/sso.rs)); it is a service of the Mac, whose
  sandbox also lets it reach PostgreSQL. The gateway holds the sessions, in place of the Dex and
  oauth2-proxy of Kubernetes ([`portal.rs`](src/engine/native/portal.rs)): a protected site sends
  the browser to `sso.oasys`, which asks Pocket ID or reads the device certificate, then sends it
  back with a code that only this browser can use, once, on this site. Sessions are in
  `~/.oasys/native/sessions.json`, with fingerprints in place of the cookies. They close within
  five seconds of the account being disabled or the device revoked, but stay open while Pocket ID
  is down. The application never sees these cookies. `passkey.oasys` and `sso.oasys` differ from
  the hosts of a cluster on the same Mac, which `kubectl` depends on. The gateway also gives each
  Pocket ID account its verified `@mail.oasys` address, the task of a CronJob on Kubernetes.
  Pocket ID is compiled with [two changes](services/pocket-id/oasys.patch): it forgets the
  registration of the process before it, which would otherwise block it for 90 seconds after a
  crash, and goes on without the supervisor, which reads its output. It stops before PostgreSQL, and starts again if PostgreSQL changes port.
- **Runners.** The supervisor listens to GitHub's scale sets itself, in place of ARC
  ([`github.rs`](src/engine/native/github.rs), [`runners.rs`](src/engine/native/runners.rs)):
  the connection goes out, so no port is open. Each job gets a machine of its own, where the
  official image runs its own dockerd. The machines are recorded in `~/.oasys/native/runners`:
  a job goes on while another supervisor replaces this one. A machine is only withdrawn once
  GitHub confirms that it has no job. After a crash, GitHub refuses a new listener for a few
  minutes, and the engine tries again until then.
- **Metrics.** The supervisor rewrites the list of applications to scrape in a file that the
  shared Prometheus reads again by itself, so another project restarts nothing
  ([`metrics.rs`](src/engine/native/metrics.rs)). The sandbox of Prometheus cannot reach the
  machines: it asks the supervisor, which reads the declared ports and paths, and nothing else,
  through oasys-vmd ([`scrape.rs`](src/engine/native/scrape.rs)). The supervisor also sends it the
  consumption of the machines every 15 seconds. Perses draws the figures, and its sandbox reaches
  Prometheus alone ([`perses.rs`](src/engine/native/perses.rs)). Neither asks who is there: they
  only listen on the loopback, and web pages of other origins cannot read them. Prometheus is
  compiled with [one addition](services/prometheus/oasys.go), which lets it close its data when
  Oasys has gone; Perses is the program its project publishes.
- **Missing.** Other shared services and profiles are refused by name, never ignored.

## 3. Network and environment isolation

Every project declares its policy in `oasys.yaml`:

| Element | Rule |
| --- | --- |
| `network.mode: strict` | deny ingress/egress except DNS and explicitly declared dependencies |
| `inter_namespaces` | targeted access to a namespace, labels, and specified ports |
| `local` | explicit exposure to `127.0.0.1` for macOS development |
| project/environment | separate namespace, PostgreSQL database and role, Valkey user, and NATS/Kafka prefixes |

On the `apple/container` path, Cilium applies Kubernetes/Cilium rules. On the
CRI path, `oasys-net` manages pod-CIDR addresses and nftables rules, which are
applied to the pod VM. A policy is a boundary between Linux pods; it does not
turn the Darwin runtime into a sandbox.

## 4. DNS, certificates, and gateway

1. `oasys dns setup <tld>` creates `/etc/resolver/<tld>` to direct the TLD to
   the local resolver, which normally listens on `127.0.0.1:15353`.
2. `oasys ca init` creates the local ECDSA P-256 CA. `oasys ca trust` installs
   it in the macOS system keychain and manifests inject it in the form expected
   by workloads.
3. `oasys gateway serve` terminates TLS, resolves Ingress routes, and maintains
   the required port-forwards. HTTPS is served on port 8443 by default;
   `gateway pf-setup` can configure the local 80/443 redirect.
4. Dex is exposed at `https://dex.<tld>/dex`. When its module is installed,
   pods use a CoreDNS rewrite to the Dex service so the issuer remains the same
   from both the browser and the cluster.

The resolver and gateway record their operations in the internal store, but a
private certificate or SSO session must never be copied into a project manifest.

## 5. Shared platform

The platform resolves component dependencies as a topological graph and avoids
reinstalling an existing backend. Helm values are generated locally and Oasys
manifests are applied with Server-Side Apply.

| Backend | Consumer isolation |
| --- | --- |
| CloudNativePG PostgreSQL | database and role per project/environment; restricted schema rights |
| Valkey | ACL user and key prefix per project/environment |
| NATS / Kafka | validated subject or topic prefixes per project/environment |
| zot | shared OCI registry, pull-through cache, and local push |
| Dex / oauth2-proxy | SSO clients and sessions; routes protected by annotation |
| Observability | shared Prometheus, Loki, and OTLP; workloads receive their variables and annotations |

Before installing, `platform install` compares the estimated footprint of new
modules with available node memory and preserves a 768 MiB margin, unless
`--ignore-budget` is passed.

## 6. State, persistence, and operations

LiliaDB prevents the circular dependency of having to start PostgreSQL before
the CLI. It stores the following internal collections:

- `dns_records`: local records;
- `service_bindings`, `platform_meta`, and `platform_secrets`: generated
  platform metadata and credentials;
- `environments`: rendered or applied environments;
- `audit_log`: control-plane operations.

`state status`, `state audit`, and `state backup` verify and back up this state.
A persistent installation runs the registry, CRI cluster, and gateway under
per-session `launchd` agents, and a fourth one brings the native applications back at sign-in. The [runbook](docs/oasys-cri/RUNBOOK.md#infra-permanente-launchd)
covers hibernation recovery, macOS signing, and upgrades.

## 7. CLI surface

| Area | Main commands |
| --- | --- |
| Diagnosis and configuration | `doctor`, `init`, `validate`, `ca`, `dns`, `state` |
| `apple/container` cluster | `cluster`, `network`, `env`, `cache` |
| Platform and exposure | `platform`, `stack`, `grafana`, `gateway` |
| Identity | `login`, `auth`, `device` |
| Micro-VM runtime | `cri`, `service`, `upgrade`, `vm image` |
| Native engine | `native` |

Run `oasys <command> --help` for the exact contract of a given version. The
[README](README.md) provides entry paths, while the
[CRI runbook](docs/oasys-cri/RUNBOOK.md) contains operational procedures.
