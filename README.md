# Oasys

Oasys is a **Docker-free** local development environment for Apple Silicon
macOS. It runs applications, development services, and local HTTPS
routes using `Virtualization.framework`, `apple/container`, and APFS.

New projects use the [native engine](#native-engine-without-kubernetes): each
application gets its own micro-VM, without any Kubernetes. A project may ask for a
Kubernetes cluster instead, with `engine = "kubernetes"`, for what the native engine does
not do: NATS, Kafka, Dapr, OpenFeature, dashboards, macOS and Windows machines. Two
kinds of cluster exist:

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
- `apple/container` and `protoc`, plus `kubectl` and `helm` for Kubernetes. Xcode and Swift 6.2+ are
  required to build the CRI runtime.
- A sibling checkout of [LiliaDB](https://github.com/shaynlink/liliadb), used
  only by the internal control plane:

  ```text
  development/
  ├── liliadb/
  └── oasys/
  ```

Clone both repositories next to one another, then check the machine before
building or changing its network configuration:

```bash
mkdir -p ~/Development && cd ~/Development
git clone https://github.com/shaynlink/liliadb.git
git clone https://github.com/shaynlink/oasys.git
cd oasys
cargo run -- doctor
```

`doctor --json` emits the same report in a script-friendly format. No command
may use the `.local` TLD: it is reserved for mDNS/Bonjour. Run Oasys from your
regular macOS account, never as `root`; privileged operations are deliberately
scoped to the individual command that needs them.

## Recommended first-time setup

The following order creates the persistent local installation, configures
trusted local HTTPS/DNS, and verifies the result. It is
safe to stop after any numbered step and resume later.

```bash
# 1. Build and install the current main Oasys release.
#    The first run also builds its guest artifacts.
cargo run --release -- upgrade --ref main
export PATH="$HOME/.oasys/bin:$PATH" # add this line to ~/.zshrc

# 2. Keep the registry, gateway, and native applications running for this
#    login session and future sign-ins.
oasys service install

# 3. Create and trust the local CA, then enable the .oasys DNS suffix.
oasys ca init
oasys ca trust                            # asks for the macOS administrator password
oasys dns setup oasys

# 4. Verify the installed services and follow startup logs.
oasys service status
oasys watch
```

Projects with `engine = "kubernetes"` also need a cluster, which `launchd` then keeps
running:

```bash
oasys service install --cluster
export KUBECONFIG="$HOME/.oasys/cri/kubeconfig"
kubectl get nodes                         # oasys-node must be Ready after a few minutes
oasys service install --no-cluster        # stops it later, and keeps its data
```

Without either option, `service install` keeps the previous choice. A Mac set up
before the cluster became optional keeps its cluster.

`oasys upgrade` restarts the cluster, if there is one, and all its pods. It retains the previous
three releases; use `oasys upgrade --rollback` if an upgrade itself is the
regression. A local build needs a working Internet connection to build or
refresh guest artifacts. To rebuild only host code when the guest artifacts
are already compatible, use `oasys upgrade --skip-guest`.

### Stable macOS permissions

macOS records Local Network consent against the signed executable. Ad-hoc
builds can therefore prompt again after every upgrade. Create a local code
signing identity once, then install with it:

```bash
# Create a self-signed Code Signing identity named "oasys local" in Keychain Access.
oasys upgrade --codesign-identity "oasys local"
```

Accept the Local Network prompt for `oasys`. If it was denied, enable it in
**System Settings → Privacy & Security → Local Network**, then run
`oasys service reload`. Do not sign `oasys-vmd` with that identity:
InternetSharing requires its existing signing arrangement to create vmnet.

## Quick start: a project environment

These commands prepare configuration and manifests without requiring a running
cluster:

```bash
# Create and validate a manifest. HCL is the recommended format; YAML remains supported.
cargo run -- init --project disblock --tld oasys --file oasys.hcl
cargo run -- validate --file examples/hcl/oasys.hcl

# Prepare local HTTPS and DNS. "trust" asks for sudo unless --dry-run is used.
cargo run -- ca init
cargo run -- ca issue disblock.oasys --san api.disblock.oasys
cargo run -- ca trust --dry-run
cargo run -- dns setup oasys --dry-run

# Service variables for development on the Mac, and Kubernetes manifests.
cargo run -- env render --file examples/hcl/oasys.hcl
cargo run -- env plan-services --file examples/hcl/oasys.hcl --write-env .env.oasys
```

`oasys.hcl` is the recommended project format; `oasys.yaml` remains supported
for existing projects. Both isolate the namespace, PostgreSQL role, and Valkey
keys for each project/environment.

### HCL blocks

| Block | Label | Describes |
| --- | --- | --- |
| `project` | project name, required | environment, domain, TLS, engine |
| `network`, `cache` | none | isolation and local ports; registry and package caches |
| `postgres`, `valkey` (or `redis`), `nats`, `kafka`, `dapr`, `openfeature` | any, one block each | shared services, used only with `enabled = true` |
| `app`, `secret`, `router`, `tunnel` | name | workloads, application secrets, webhook routes, public tunnels |
| `runner` | `runs-on` name | auto-scaled GitHub Actions runners |

An unknown block or attribute, a missing label, or a block declared twice is an
error that names the culprit, so a typo cannot silently drop part of an
environment. The [example](examples/hcl/oasys.hcl) shows every service, the cache,
and runners.

### Plan, then apply

```bash
oasys plan --file oasys.hcl          # what would change, field by field
oasys apply --file oasys.hcl         # make those changes, and only those
oasys plan --file oasys.hcl --check  # exit status 2 while something is pending
```

`oasys plan` writes neither to the cluster nor to `~/.oasys`. The API server
evaluates each object with a server-side dry run, PostgreSQL and Valkey are
asked read-only questions, and local state is read from a temporary copy. It
never prints secret values: a changed Secret or environment variable is listed
by name only. `--json` produces the same content for scripts.

`oasys apply` installs the shared backends the manifest needs, updates the DNS
routes, waits for PostgreSQL and Valkey to be ready, provisions the project on
them, then applies its manifests. Whatever is already up to date is left alone,
so a second run changes nothing; credentials and certificates are reused.
Objects that carry the project's labels but left the manifest are listed, and
deleted only with `oasys apply --prune`. A database is never deleted. `oasys env
apply` and `oasys env apply --dry-run` remain as aliases of `apply` and `plan`.

### Which cluster receives an environment

`plan`, `apply`, `dev`, and `watch secrets` use the current kubeconfig context,
and refuse to send anything unless it leads to a cluster Oasys knows: the one of
`oasys cri`, or one created by `oasys cluster up`. Clusters are recognised by
their address and certificate authority, so a production context can never be
used by accident, whatever its name. Clusters created by an older version of
`oasys cluster up` must be recorded once:

```bash
oasys cluster trust oasys-dev
```

### Application secrets

```hcl
secret "app" {
  from_env_file = ".env"
  keys          = ["DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET"]
  generate      = ["ENCRYPTION_KEY"]
}

app "api" {
  image    = "example/api:dev"
  port     = 8080
  env_from = ["secret.app"]
}
```

Oasys imports only the named keys. Generated values are 32 random bytes in
base64 (as `openssl rand -base64 32`), retained in dedicated `~/.oasys/secrets` files with mode `0600`; they are not printed in plans, logs,
or command output.

### Temporary public webhook tunnel

Declare only `webhook` or `interaction` routers in a Cloudflare tunnel block,
then start it explicitly after `oasys dev` has exposed the target service on a
local port:

```hcl
tunnel "discord" {
  provider = "cloudflare"
  routers  = ["discord-webhooks", "discord-interactions"]
}
```

```bash
oasys tunnel quick discord --file oasys.hcl
```

This runs `cloudflared tunnel --url` in the foreground and prints a temporary
public `trycloudflare.com` URL. It stores neither a Cloudflare token nor DNS
state, closes on Ctrl-C, and rejects `web` routes so an app UI or local admin
cannot accidentally become public. Configure the resulting interaction URL in
the Discord Developer Portal for that development session.

### Local-only administration port

An extra app port is not public by itself. Declare it and bind it only on
loopback; while `oasys dev` runs, Oasys maintains the corresponding
`kubectl port-forward` child process:

```hcl
network {
  mode = "local"
  local {
    enabled = true
    expose_ports = [{ service = "api", host_port = 18081, target_port = 8081 }]
  }
}

app "api" {
  image = "example/api:dev"
  port  = 8080
  ports = [8081] # private admin listener
}
```

The listener is reachable only at `http://127.0.0.1:18081`; it produces no
Ingress, DNS record, or tunnel route. Keep application-specific administrator
token provisioning outside Oasys.

### Watching imported secrets

Use a separate foreground watcher when values in a declared `from_env_file`
change:

```bash
oasys watch secrets --file oasys.hcl
```

It hashes only declared source files, server-side applies only the affected
Kubernetes Secrets, and rolls only deployments that use them through
`env_from`. Generated secret values never rotate during this operation.

### Concurrent Git worktrees

Before starting a second branch of the same project, generate its local-only
manifest from that worktree:

```bash
oasys branch split --file oasys.hcl
oasys dev --file oasys.branch.yaml
```

`branch split` detects the current Git branch and derives an environment that
shares nothing with the source one:

| | Source (`disblock-dev`) | Branch `feat/v1-blog` |
| --- | --- | --- |
| Namespace | `disblock-dev` | `disblock-dev-<hash>` |
| Domain | `hooks.disblock.oasys` | `hooks.feat-v1-blog.disblock.oasys` |
| PostgreSQL | its own role and database | another role, an **empty** database, or a copy with `--clone-data` |
| Valkey | keys `disblock:dev:*` | another user, keys `disblock:dev-<hash>:*` |
| Generated secrets | retained | generated anew |
| Build caches, synced sources | per pod, per namespace | per pod, per namespace |
| Host ports | as declared | free loopback ports |

Project hosts found in `env` values (`PUBLIC_URL`, allowed hosts) follow the
branch's domain. The domain label gets a hash when it would clash with another
branch or an existing project route.

By default a branch reaches neither the outside world nor existing data. The
command removes tunnels, CI runners, routes outside the project's domain,
network access to other projects' namespaces, and every variable or secret key
that locates a data store (`DATABASE_URL`, a `postgres://` or `redis://` URL…),
and lists what it removed. The outbound `egress` policy is kept as declared: with
`allow-all`, a branch still reaches the application ports other projects expose,
but never their admin ports.

Imported secrets are not copied silently either. The branch reads them from
`~/.oasys/secrets/<namespace>/<name>.env` (mode `0600`): fill that file in, or
copy the declared keys from the project's `.env`, from the main checkout when the
worktree has none:

```bash
oasys branch split --file oasys.hcl --force --import-secrets
```

Values already set for the branch win, and data store URLs are refused. The
generated `oasys.branch.yaml` does not replace the HCL source: keep it in
`.gitignore`. Regenerate it with `--force` after editing the source; use `--name`
for a detached `HEAD` or a directory outside Git.

On the native engine, a branch can start from the project's data instead of an empty
database:

```bash
oasys branch split --file oasys.hcl --clone-data --import-secrets
```

The generated manifest then holds `clone_from: dev`. The first `apply` copies the database
of that environment before it starts the applications; the source keeps running and is only
read, and what the branch writes or migrates stays in the copy. Later applies leave the
database alone. To start over from the current data:

```bash
oasys native postgres clone shop-dev shop-dev-1a2b3c4d   # source, then the one replaced
```

Data is often encrypted with a generated secret. `--clone-data` with `--import-secrets`
copies those too, unless the branch already has its own; without it, such data stays
unreadable in the branch. Think about what the copy makes the branch do: with readable
tokens, two environments may run the same bot or send the same e-mails. Keys kept in Valkey
are never copied.

Nothing removes a branch environment automatically. Once the branch is finished:

```bash
oasys native remove shop-dev-1a2b3c4d
oasys native postgres drop shop-dev-1a2b3c4d     # keeps a last backup
```

On Kubernetes, delete its namespace, then its database and role.

### Shared backends

Each project environment receives, on the shared backends:

- PostgreSQL: role `u_<project>_<environment>`, database
  `db_<project>_<environment>`, connection limit, and extensions;
- Valkey: ACL user `u_<project>_<environment>` restricted to
  `<project>:<environment>:*`, persisted with `ACL SAVE`.

`oasys apply` first checks this access and only runs the scripts when something
differs. Scripts and passwords are sent to the backend pod over stdin, never as
command arguments. `env plan-services` prints the scripts, passwords included. Disabling a service or deleting a project does
not drop its role, database, or ACL user.

On a cluster without Cilium, such as Oasys CRI, `oasys apply` leaves out the
`CiliumNetworkPolicy` and applies the standard `NetworkPolicy`.

Declare metrics only for workloads which really serve a Prometheus endpoint.
This prevents a development server such as Vite from being scraped as if its
HTML response were metrics:

```yaml
workloads:
  - name: api
    image: 127.0.0.1:5050/example/api:dev
    port: 8080
    metrics:
      path: /metrics       # defaults to /metrics
      # port: 9090         # defaults to the workload port
      profiles: true       # opt-in CPU and memory profiling discovery
```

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
`platform install`, or `gateway pf-setup`, and run `oasys plan` for a project.

### Internal identity mail

The Oasys identity plane assigns every Pocket ID account a verified
`<username>@mail.oasys` address and persists the directory in the shared
PostgreSQL identity database. Dex, Grafana and SSO therefore receive a single
verified email claim rather than an unverified external address. See
[the identity-mail contract](docs/identity-mail.md) for the data model,
installation and the deliberate boundary between identity mail and SMTP/IMAP
transport.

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
services/perses/build.sh
services/pocket-id/build.sh   # needs `brew install go pnpm`
services/postgres/build.sh
services/prometheus/build.sh  # needs `brew install go`
services/valkey/build.sh
export PATH="$HOME/.oasys/bin:$PATH"
oasys cri up
export KUBECONFIG=~/.oasys/cri/kubeconfig
kubectl get nodes
```

Follow the cluster live (state, per-pod CPU/memory, every log) and get a macOS
notification on errors with:

```bash
oasys watch
oasys watch --level error -n my-namespace
oasys watch --file oasys.hcl   # only this project's namespace
```

The [CRI runbook](docs/oasys-cri/RUNBOOK.md) covers full prerequisites,
debugging, macOS/Windows/Darwin pod limitations, and reset procedures. Only run
the VM-less Darwin runtime with trusted code: it shares the host network.

### Native engine, without Kubernetes

Each application of the manifest runs in a micro-VM managed by Oasys itself; the shared
PostgreSQL, Valkey, Pocket ID, Prometheus and Perses run directly on the Mac. This is the default. It covers
applications, routes, tunnels, metrics, Linux runners, PostgreSQL and Valkey for now: a
manifest that enables another shared service is refused with the list of what is missing.

```hcl
project "shop" {
  environment = "dev"
  domain      = "shop.oasys"
  engine      = "native"
}
```

`plan`, `apply`, `dev`, `watch --file` and `watch secrets` work as usual;
applications reach each other by name (`http://api:8080`), and `network.local`
opens them on `127.0.0.1`. The engine needs the guest files and binaries installed by
`oasys upgrade`, and the local registry, but no cluster. It can run next to one.

By default an update stops the previous machine before it starts the next one, so that
an application never takes twice its memory. `replicas` and `strategy` choose otherwise:

```hcl
app "api" {
  replicas = 2
  strategy {
    max_unavailable = 0          # never fewer than 2 machines that answer
    max_surge       = 1          # one more during an update
  }
  readiness { path = "/health" } # says when a new machine can take over
}
```

The machines are named `api`, `api.2`, and so on; `oasys native logs shop-dev/api`
merges their logs, `shop-dev/api.2` shows one. If a new version never gets ready, the
update stops there and the machines left keep serving the previous one.

An application runs what its image says, unless the manifest chooses otherwise. It can keep
one directory, and needs no port if nobody calls it:

```hcl
app "cache" {
  image = "redis:7"
  port  = 6379
  args  = ["redis-server", "--appendonly", "yes"] # replaces the CMD of the image
  data  = "/data"                                 # kept across updates and restarts
}

app "worker" {
  image   = "127.0.0.1:5050/shop/worker:dev"
  command = ["/bin/worker"]                       # replaces its ENTRYPOINT, and its CMD
}
```

A `data` directory is a disk of its own, for a single machine: `replicas` must stay at 1 and
`max_surge` at 0. Neither `apply` nor `native remove` deletes it; the latter prints where it is.
Prefer the `postgres` and `valkey` blocks below to a server of your own when they are enough.

An application under development can also run directly on the Mac, without a VM:

```hcl
app "api" {
  runtime = "mac"                # "linux", the default, runs the image in a VM
  image   = "rust:1.98-slim"     # only used by "linux"
  port    = 8080
  env     = { PORT = "8080", CARGO_TARGET_DIR = "/cache/target", WEB = "http://web:5173" }

  dev {
    sync   = "."
    caches = [{ name = "build", mount_path = "/cache" }]
    build  = ["cargo", "build"]
    run    = ["/cache/target/debug/api"]
  }
}
```

It needs a `dev` block: Oasys runs its commands with the programs installed on your Mac (Rust,
Node.js…), whose versions may differ from those of the image. The rest of the manifest stays the
same. In the commands and variables, Oasys replaces `/workspace` and the caches with directories of
the Mac, the ports of the application with free ones, and the addresses of the other applications,
PostgreSQL and Valkey with those that lead there. An application must therefore take its ports from
the manifest: one that is only written in its code is refused. `oasys native status` shows the
ports in use, and routes, `network.local` and the other applications keep working, whichever side
each one is on.

Nobody else on your network reaches the application, even if it listens on `0.0.0.0`: Oasys holds
its ports on the other addresses of the Mac, and hangs up. A sandbox lets it write only to its own
directories, hides your home directory from it, and opens nothing of the loopback but the ports
above. It is still weaker than a VM: use `runtime = "mac"` for code you trust. The size in
`resources` does not apply, other programs of your session can read its variables, and with `egress
= "allow-all"` it reaches your local network.

A project that already ran on Kubernetes stays there, and `apply` says so, until its
manifest names an engine. [Moving a project](#moving-a-project-from-kubernetes) takes its
database along.

```bash
oasys native status              # state, address and restarts of each application
oasys native logs                # what every application wrote, in one timeline
oasys native logs shop-dev/api --since 10m --grep error -f
oasys native down                # stop every VM and service until `up`, or the next sign-in
oasys native up                  # start them again
oasys native remove shop-dev     # stop one environment and delete its caches and logs
```

#### From a Compose file

```bash
oasys import --dry-run           # prints the manifest and the report, writes nothing
oasys import                     # reads compose.yaml or docker-compose.yml, writes oasys.hcl
oasys import infra/compose.yaml --project shop --profile backend   # --profile '*' takes them all
```

It starts nothing, and never replaces a manifest without `--force`. The report says what to do
before `oasys apply`, what was left out and why, and what will behave differently:

- a PostgreSQL that the applications find through `DATABASE_URL` alone becomes the shared
  `postgres` block; any other one stays an application with its own `data`;
- values set in `.env` stay there: the manifest names them in `secret` blocks, never their value.
  Variables of your shell are ignored;
- a service that runs an image on sources mounted in its `working_dir` gets a `dev` block, for
  `oasys dev`;
- images with a `build` are not built yet: the report gives the `docker build` command to run;
- commands that end, files mounted from the Mac, a second volume, `privileged` and
  `network_mode` have no equivalent. The data of Docker volumes is not copied.

A `postgres` block starts a PostgreSQL 17 server shared by all projects, with a role
and a database for each environment, and gives `DATABASE_URL` to the applications.
Databases are never deleted by `apply` or `native remove`.

The server is a process of the Mac, without a VM, that `oasys upgrade` compiles from the
official sources into `~/.oasys/services/postgres`. If yours still runs in a VM, the next
`apply` of a project using it moves every database: their applications wait a few seconds,
and a failure leaves the VM in charge. The dumps are kept in
`~/.oasys/backups/native/oasys-platform/`, and the former disk stays where it is.
Databases now sort text by Unicode code point (`C.UTF-8`), so `Zoé` comes before `abc`;
ask for another order with `COLLATE`.

```bash
oasys native postgres list                      # databases and their size
oasys native postgres backup shop-dev           # to ~/.oasys/backups/native/shop-dev/
oasys native postgres restore shop-dev a.dump   # saves the current database, then replaces it
oasys native postgres clone shop-dev shop-test  # replaces the second one with a copy of the first
oasys native postgres forward shop-dev          # prints a URL for psql or a GUI on the Mac
oasys native postgres drop shop-dev             # after `native remove`, with a last backup
```

A backup is a `pg_dump` file and is not encrypted. Extensions are those that come
with PostgreSQL (`pgcrypto`, `citext`, `pg_trgm`…): `pgvector`, present on Kubernetes, is not.

A `valkey` block starts a Valkey server shared the same way, and gives `REDIS_URL` and
`REDIS_KEY_PREFIX`. An environment reaches the keys under its prefix and no others.
They survive restarts, but Oasys does not back them up. This server is a process of the Mac
too, and `apply` moves the keys of one that still runs in a VM the same way. `oasys plan`
announces such a move, and any project with a database or a sign-in brings along the servers
still in a VM, even those no project uses any more.

`route`, `routes` and `router` hosts are served by `oasys gateway serve`, next to those
of a cluster if there is one. The gateway finds them within two seconds of `apply`. A
host declared on both engines leads to the native one, and two native environments
cannot share a host. `oasys tunnel quick` works while `oasys dev` runs.

Routes are open unless the application, or a `web` router, asks for a sign-in:

```hcl
app "admin" {
  image = "example/admin"
  port  = 8080
  route = "admin.shop.oasys"
  sso   = true
}
```

The first `apply` that needs it starts Pocket ID, a process of the Mac that `oasys upgrade`
compiles (`brew install go pnpm` first) and that keeps its accounts in the shared PostgreSQL.
Create the first account on `https://passkey.oasys/signup/setup`, with a passkey; one sign-in
then opens every protected site for seven days. The form asks for no email: Oasys gives each account
its own `<username>@mail.oasys` address, and puts it back if someone changes it. `oasys device
enroll` works too. Open
`/oauth2/sign_out` on any of these sites to sign out of all of them. The application receives
`X-Forwarded-User` (the identifier of the account in Pocket ID), `X-Forwarded-Email` and
`X-Forwarded-Preferred-Username`, which a visitor cannot forge through the gateway. If your
sign-in still runs in VMs, with Dex and oauth2-proxy, the next `apply` of a protected project
replaces them: accounts and passkeys stay, and everyone signs in again once. A port opened by
`network.local` bypasses the sign-in. Accounts are separate from those of a cluster, and
Oasys does not back them up. The Kubernetes engine refuses `sso = true`.

A `runner` takes the jobs of GitHub Actions that ask for `runs-on: <name>`:

```hcl
network {
  mode   = "local"
  egress = "allow-all"
}

secret "github" {
  from_env_file = ".env"
  keys          = ["github_token"]
}

runner "my-mac" {
  github_url = "https://github.com/acme/app"
  secret     = "github"
  mode       = "linux-dind"
  max        = 2
}
```

GitHub announces a job, Oasys starts a VM for it, with Docker inside, and deletes the VM
afterwards; between jobs nothing runs, unless `min` says so. A job gets up to 4 CPUs and 8 GiB
of memory, or the `cpu` and `memory` of its `runner` block, such as `"2"` and `"3Gi"`; it
reaches the Internet, and none of your applications. It can reach the Mac itself: on a public
repository, require approval for workflows from forks. The token needs the right to administer
the repository; the keys of a GitHub App work too (`github_app_id`,
`github_app_installation_id`, `github_app_private_key`, on one line with `\n`). The image is
downloaded for the first job, which waits for it. `oasys native logs shop-dev/my-mac` shows the
last machine that failed. All runners share a memory budget, whatever their project: a third of
the Mac, or the quantity written in `~/.oasys/native/runner-memory`, which applies to the next
job (`echo 10Gi > ~/.oasys/native/runner-memory`). A job that does not fit waits for another to
end, and `oasys native status` says so; one that is larger than the budget runs alone. macOS
can take the memory a machine does not use whenever it needs it, even while a job works;
Activity Monitor counts it until then. Only `linux-dind` exists here: the macOS, Windows,
Darwin and `linux-kubernetes` modes still need the cluster.

An application that serves Prometheus metrics says so with a `metrics` block, as on Kubernetes:

```hcl
app "api" {
  image = "example/api"
  port  = 8080
  metrics {}                # /metrics on the port of the application, unless path or port says so
}
```

The first one starts a Prometheus and a Perses shared by all projects, directly on the Mac.
Prometheus keeps 15 days of figures, or 4 GB. It also receives the CPU time, memory and energy of
every VM, jobs of runners included, and of the services of the Mac, under `oasys_vm_*` names. Both
are only open to the Mac:

```bash
oasys native metrics             # which applications answer, and the address of the dashboard
```

Series have a `namespace` and an `app` label. The dashboard of the project `oasys` in Perses is
written again at every start: create yours in another project, they are kept. Its pages stay blank
in a browser that believes the Mac is offline. `profiles = true` is refused.

A Prometheus that ran in a VM is replaced by an empty one; the disk of the old one stays in
`~/.oasys/native`.

`oasys dev` shows what the applications write, on both engines. After a failed build it
waits for a change, or 30 seconds, before trying again.

Two differences from Kubernetes matter in development. The default egress policy
is enforced, so an `install` step that downloads packages needs both
`mode = "local"` and `egress = "allow-all"` in the `network` block. And an
application without `resources` gets 2 CPUs and at most 1 GiB of memory; its VM
returns what it does not use to macOS.

### Moving a project from Kubernetes

Both engines can run side by side, with the same credentials, secrets and host names. The
cluster only has to stop its copy of the applications, and keeps everything else, so
going back is always possible.

```bash
# 1. Stop the applications of the cluster: two copies would answer the same webhooks.
kubectl --namespace shop-dev scale deployment --all --replicas=0

# 2. Set `engine = "native"` in the manifest, then start the environment.
oasys apply

# 3. Take the database of the cluster, which is only read.
oasys native postgres import shop-dev
```

`import` keeps the dump in `~/.oasys/backups/kubernetes`, and saves the database it
replaces. Keys kept in Valkey and secrets created with `kubectl` do not follow: copy the
values that matter, such as an encryption key, into the environment's `secret` first.

To go back, set `engine = "kubernetes"`, then:

```bash
oasys native remove shop-dev     # the gateway gives the hosts back to the cluster
oasys apply                      # starts the applications of the cluster again
```

The cluster finds its own database as it was: what was written meanwhile stays in the native
one, which `native remove` does not delete.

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

To install the local web UI and its OIDC provider:

```bash
oasys platform install dex headlamp --tld oasys
# Open https://headlamp.oasys and sign in through Dex.
```

For native development, NATS, Kafka, and OpenFeature remain available through
`kubectl` tunnels:

```bash
kubectl -n oasys-platform port-forward svc/oasys-nats 4222:4222 8222:8222
kubectl -n oasys-platform port-forward svc/oasys-kafka-kafka-bootstrap 9092:9092
kubectl -n oasys-platform port-forward svc/oasys-flagd 8013:8013
```

## Install persistent local infrastructure

To have the registry, gateway, and native applications restarted at sign-in, install a
release and then the `launchd` agents. Add `--cluster` for a Kubernetes cluster too:

```bash
cargo run --release -- upgrade --ref main
export PATH="$HOME/.oasys/bin:$PATH"
oasys service install
oasys service status
```

`oasys upgrade` keeps the previous three releases, while `oasys upgrade
--rollback` returns to the preceding release. An upgrade restarts the cluster,
if there is one, and therefore all of its pods. Native applications keep running
through it. The [runbook](docs/oasys-cri/RUNBOOK.md#infra-permanente-launchd)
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

## Operations, recovery, and known issues

Start every incident with the read-only checks below. `oasys watch` is useful
for correlation, but it counts log lines: repeated lifecycle messages can make
its error-rate counter look worse than the current Kubernetes health.

```bash
oasys cri status
kubectl get nodes
kubectl get pods -A
oasys watch --level error
```

| Symptom | Meaning and safe recovery |
| --- | --- |
| `vmnet_network_create: … 1001`, API timeout, or `oasys-node` never becomes Ready | macOS has retained the `10.244.0.0/16` vmnet allocation after a VM crash or shutdown. Oasys retries automatically and, after three failures, can restart InternetSharing if the narrowly scoped authorization below is installed. Otherwise run `oasys cri recover-network`; it writes a diagnostic, recreates pod micro-VMs, and preserves Kubernetes state, volumes, and images. Use `--dry-run` to inspect first. |
| `recover-network` reports that the node is not ready after 180 seconds | Read the diagnostic path printed by the command, run `oasys cri status` and `oasys watch --level error`, then retry once after the underlying macOS network service has settled. Do **not** use `cri down --purge` as a network fix: it deletes local cluster state. If macOS still holds vmnet after diagnostics and a normal retry, rebooting the Mac releases it. |
| `Could not kickstart … NetworkSharing: … SIP` | Expected on systems protected by SIP. Do not disable SIP and do not use `launchctl kickstart` for this recovery. Oasys uses `killall InternetSharing`; launchd restarts the macOS service. |
| `clientIsStopped: Client has been stopped` while `oasys-vmd` syncs guest time | Usually a harmless race during a pod-VM shutdown, rollout, or recovery: the time-sync task outlived its guest RPC connection. Treat it as actionable only if it continues without lifecycle activity and pods or the node become unready. |
| Headlamp completes Dex login but the Kubernetes API says `expected audience "oasys-cli" got ["headlamp"]` | Upgrade Oasys, then run `oasys platform install dex --tld oasys` to rewrite and hot-reload the API authentication configuration. Refresh Headlamp after the API reports the reload. |
| Prometheus reports `text/html` for `/metrics` on a Vite/web pod | Remove the workload `metrics` block (or do not add one). Metrics and profiling discovery are opt-in. |
| Pods stay in `ContainerCreating` after an upgrade | Check the Local Network permission for `oasys` and `~/.oasys/cri/logs/oasys-cri.log`; accept the macOS prompt or enable it in System Settings, then reload the services. |

### Automatic vmnet recovery without running Oasys as administrator

Launchd cannot answer a password prompt and a `sudo -v` timestamp is not a
reliable privilege cache for a background service. Do **not** run Oasys, its
launchd agents, or the entire cluster as root. If you want the automatic vmnet
recovery to be able to restart InternetSharing, grant only that exact command
to the account that runs Oasys:

```bash
sudo visudo -f /etc/sudoers.d/oasys-vmnet
# Replace <macos-user> with the output of: id -un
<macos-user> ALL=(root) NOPASSWD: /usr/bin/killall InternetSharing
```

Verify the rule in a new terminal with
`sudo -n /usr/bin/killall InternetSharing` only when you intentionally want to
restart the service. Without this opt-in, Oasys leaves macOS networking alone
and prints the manual `oasys cri recover-network` command instead. Recovery
diagnostics are stored below `~/.oasys/cri/diagnostics/`.

Use `oasys cri down` for an intentional, non-destructive stop. Reserve
`oasys cri down --purge` for a deliberate local-cluster reset; it removes PKI,
Kubernetes state, volumes, and images.

## Documentation map

| Document | Contents |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | components, network isolation, platform, CA, and the two runtimes |
| [CRI runbook](docs/oasys-cri/RUNBOOK.md) | installation, operations, SSO, runners, and multi-OS pods |
| [CRI decisions](docs/oasys-cri/DECISIONS.md) | architectural invariants and trade-offs |
| [CRI blueprint](docs/oasys-cri/BLUEPRINT.md) | historical implementation plan and acceptance criteria |
| [HCL example](examples/hcl/oasys.hcl) | recommended project configuration |
| [YAML example](examples/oasys.yaml) | legacy-compatible project configuration |

The internal control-plane state is stored in `~/.oasys/state/oasys.lilia`. It
does not contain application data; that data remains in the backends provisioned
for the project. Use `oasys state status`, `oasys state audit`, and `oasys state
backup <destination>` to inspect and back it up.
