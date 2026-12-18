# Oasys

Oasys is a **Docker-free** local development environment for Apple Silicon
macOS. It creates a Kubernetes platform, development services, and local HTTPS
routes using `apple/container`, `Virtualization.framework`, and APFS.

It provides two complementary execution paths:

- **`apple/container` Kubernetes + Cilium** for a conventional development
  cluster, isolated project namespaces, and the shared platform;
- **Oasys CRI** for a local cluster in which every `PodSandbox` is an Apple
  micro-VM. This runtime supports Linux, macOS, Windows, and explicitly opt-in
  native Darwin pods.

This repository is intended for local macOS use. It is neither a production
cluster nor a generic Linux build image.

## Prerequisites

- An Apple Silicon Mac running macOS 26 or later.
- Rust `1.100.0` (selected by `rust-toolchain.toml`).
- `apple/container`, `kubectl`, `helm`, and `protoc`. Xcode and Swift 6.2+ are
  required to build the CRI runtime.
- A sibling checkout of [LiliaDB](https://github.com/shaynlink/liliadb), used
  only by the internal control plane:

  ```text
  development/
  ├── liliadb/
  └── oasys/
  ```

Always start by checking the machine:

```bash
cargo run -- doctor
```

`doctor --json` emits the same report in a script-friendly format. No command
may use the `.local` TLD: it is reserved for mDNS/Bonjour.

## Quick start: a project environment

These commands prepare configuration and manifests without requiring a running
cluster:

```bash
# Create and validate a manifest. The example covers networking, services, and workloads.
cargo run -- init --project disblock --tld oasys
cargo run -- validate --file examples/oasys.yaml

# Prepare local HTTPS and DNS. "trust" needs sudo unless --dry-run is used.
cargo run -- ca init
cargo run -- ca issue disblock.oasys --san api.disblock.oasys
cargo run -- ca trust --dry-run
cargo run -- dns setup oasys --dry-run

# Render manifests and service variables for native development.
cargo run -- env render --file examples/oasys.yaml
cargo run -- env plan-services --file examples/oasys.yaml --write-env .env.oasys
```

By default, `oasys.yaml` isolates the namespace, PostgreSQL role, and Valkey
keys for each project/environment. `env apply` installs the shared backends the
manifest needs, updates the DNS routes, waits for PostgreSQL and Valkey to be
ready, then provisions the project on them before applying its manifests:

- PostgreSQL: role `u_<project>_<environment>`, database
  `db_<project>_<environment>`, connection limit, and extensions;
- Valkey: ACL user `u_<project>_<environment>` restricted to
  `<project>:<environment>:*`, persisted with `ACL SAVE`.

This step is idempotent and runs again on every `env apply`. Scripts and
passwords are sent to the backend pod over stdin, never as command arguments.
`env apply --dry-run` only announces the step, and `env plan-services` prints
the scripts, passwords included. Disabling a service or deleting a project does
not drop its role, database, or ACL user.

On a cluster without Cilium, such as Oasys CRI, `env apply` leaves out the
`CiliumNetworkPolicy` and applies the standard `NetworkPolicy`.

## Choose and start a runtime

### `apple/container` Kubernetes

This path is for a conventional development Kubernetes cluster. It installs
Cilium and, unless disabled, the internal stack and the `core` platform profile:
local storage, cert-manager, PostgreSQL, Valkey, NATS, Dapr, and OpenFeature.

```bash
cargo run -- cluster plan --name oasys-dev --cpus 6 --memory 12G
cargo run -- cluster up --name oasys-dev --tld oasys
cargo run -- platform status
```

To inspect changes without creating anything, add `--dry-run` to `cluster up`,
`env apply`, `platform install`, or `gateway pf-setup`.

### Oasys CRI: one pod, one micro-VM

Use the CRI runtime when the pod VM must be the isolation boundary or when
running multi-OS runners. Its setup builds host binaries and guest artifacts, so
it is deliberately separate from the quick start above.

```bash
swift/oasys-vmd/build.sh
cargo install --path crates/oasys-cri --root ~/.oasys
cargo install --path crates/oasys-csi --root ~/.oasys
guest/kernel/build.sh
guest/initfs/build.sh
guest/build-images.sh
oasys cri up
export KUBECONFIG=~/.oasys/cri/kubeconfig
kubectl get nodes
```

The [CRI runbook](docs/oasys-cri/RUNBOOK.md) covers full prerequisites,
debugging, macOS/Windows/Darwin pod limitations, and reset procedures. Only run
the VM-less Darwin runtime with trusted code: it shares the host network.

## Platform, routes, and local services

Platform modules are deduplicated: a backend is installed once, and every
project receives its own credentials and permissions.

```bash
# Discover components and plan without installing.
oasys platform list
oasys platform plan --profile auth --profile gitops

# Install components and publish their local Ingress routes.
oasys platform install headlamp perses --tld oasys
oasys gateway routes
oasys gateway serve
```

`gateway serve` exposes routes over HTTPS on its configured port (8443 by
default). `gateway pf-setup` can redirect ports 80/443 to the gateway to use
URLs without a port number; it changes `pfctl` and should first be reviewed with
`--dry-run`.

For native development, NATS, Kafka, and OpenFeature remain available through
`kubectl` tunnels:

```bash
kubectl -n oasys-platform port-forward svc/oasys-nats 4222:4222 8222:8222
kubectl -n oasys-platform port-forward svc/oasys-kafka-kafka-bootstrap 9092:9092
kubectl -n oasys-platform port-forward svc/oasys-flagd 8013:8013
```

## Install persistent local infrastructure

To have the registry, CRI cluster, and gateway restarted at sign-in, install a
release and then the `launchd` agents:

```bash
cargo run --release -- upgrade --ref main
export PATH="$HOME/.oasys/bin:$PATH"
oasys service install
oasys service status
```

`oasys upgrade` keeps the previous three releases, while `oasys upgrade
--rollback` returns to the preceding release. An upgrade restarts the cluster,
and therefore all of its pods. The [runbook](docs/oasys-cri/RUNBOOK.md#infra-permanente-launchd)
also explains the recommended stable signing setup that prevents macOS from
asking for the Local Network permission after every upgrade.

## SSO sign-in

Dex, Pocket ID, and oauth2-proxy provide one session for Oasys sites, the CLI,
and `kubectl`. After installing the authentication modules:

```bash
oasys login
oasys auth whoami
export KUBECONFIG=~/.oasys/auth/kubeconfig
```

The “This device” flow uses a client certificate: `oasys device enroll --email
<address>`. An administrator then associates the identity with a role using
`oasys auth grant <address>`. The flow, session duration, and revocation
semantics are described in the [SSO section of the runbook](docs/oasys-cri/RUNBOOK.md#connexion-sso).

## Documentation map

| Document | Contents |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | components, network isolation, platform, CA, and the two runtimes |
| [CRI runbook](docs/oasys-cri/RUNBOOK.md) | installation, operations, SSO, runners, and multi-OS pods |
| [CRI decisions](docs/oasys-cri/DECISIONS.md) | architectural invariants and trade-offs |
| [CRI blueprint](docs/oasys-cri/BLUEPRINT.md) | historical implementation plan and acceptance criteria |
| [Example manifest](examples/oasys.yaml) | complete project configuration |

The internal control-plane state is stored in `~/.oasys/state/oasys.lilia`. It
does not contain application data; that data remains in the backends provisioned
for the project. Use `oasys state status`, `oasys state audit`, and `oasys state
backup <destination>` to inspect and back it up.
