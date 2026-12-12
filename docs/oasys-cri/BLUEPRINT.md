# oasys-cri — Kubernetes dont chaque pod est une micro-VM Apple

> Design + blueprint d'exécution PR par PR.
>
> **Statut.** Ce document est le plan de réalisation historique du runtime.
> L'implémentation initiale a été intégrée dans `main`; les procédures
> d'installation et d'exploitation à jour sont dans le
> [runbook](RUNBOOK.md), et les décisions effectivement retenues dans
> [DECISIONS.md]. Les sections de PR restent utiles pour retracer le périmètre
> et les critères d'acceptation, mais ne constituent pas une liste de travail
> à reprendre dans l'ordre.
> Ce document est écrit pour être suivi **par des petits modèles LLM** : chaque PR est
> autonome, bornée en taille, avec fichiers exacts, étapes ordonnées et critères
> d'acceptation vérifiables par commande.

---

## 0. Règles pour l'agent qui exécute ce plan (à lire avant CHAQUE PR)

1. **Une PR à la fois, dans l'ordre.** Ne commence jamais la PR N+1 si les critères
   d'acceptation de la PR N ne passent pas.
2. **Ne touche qu'aux fichiers listés** dans la section « Fichiers » de la PR. Si un autre
   fichier semble devoir changer, arrête-toi et signale-le au lieu de l'éditer.
3. **Pas de code temporaire** : pas de `TODO`, `unimplemented!()`, `todo!()`, code commenté,
   ni `#[allow(...)]` sans justification écrite. Une fonction hors périmètre renvoie une
   erreur typée explicite (`CriError::Unimplemented { method }` → `Status::unimplemented`).
4. **Erreurs** : `thiserror` dans les crates bibliothèques (`crates/*`), `anyhow` autorisé
   seulement dans les binaires (`src/main.rs`, `crates/*/src/bin/*`).
5. **Outillage** : `cargo check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo fmt`
   après chaque modification significative. Côté Swift : `swift build`, `swift test`.
   Jamais Docker, jamais ESLint/Prettier.
6. **Taille cible** : ≤ 600 lignes ajoutées par PR (hors code généré et `Cargo.lock`).
   Si tu dépasses, découpe et signale-le.
7. **Tests d'abord** : chaque PR ajoute des tests unitaires ; les tests qui nécessitent
   une VM réelle sont marqués `#[ignore]` **avec** un commentaire `// requiert macOS 26 + VM`
   et s'exécutent via `cargo test -- --ignored` dans la PR « e2e » correspondante.
8. **Vérifie avant d'affirmer.** Si une API Apple (Containerization, Virtualization.framework)
   n'est pas celle décrite ici, lis le code source de la version épinglée et adapte ; note
   l'écart dans `docs/oasys-cri/DECISIONS.md` (créé en PR 0).
9. **Message de commit** : `cri(<zone>): <résumé>` (ex. `cri(vmd): boot d'une VM sandbox`).

---

## 1. Vision

Remplacer « un cluster dans une grosse VM Linux de 12 GiB + containerd » par :

```
macOS (hôte, Apple Silicon, macOS 26+)
│
├── oasys-vmd        (Swift)  — seul propriétaire des VM (Containerization + Virtualization.framework)
│      ▲ gRPC sur /var/run/oasys/vmd.sock
│      │
├── oasys-cri        (Rust)   — implémentation CRI v1 (RuntimeService + ImageService)
│      ▲ gRPC sur /var/run/oasys/cri.sock  ◀── relayé par vsock depuis la node-vm
│      │
├── oasys-net        (Rust)   — IPAM pod CIDR, bridge vmnet, nftables par pod, proxy Services
├── oasys-csi        (Rust)   — volumes = dossiers APFS partagés en virtiofs, snapshots APFS
│
├── control-plane-vm (micro-VM Linux) — kube-apiserver, scheduler, controller-manager, kine
├── node-vm          (micro-VM Linux) — kubelet seul + relais unix→vsock vers oasys-cri
└── pod-vm × N       (1 micro-VM par pod) — vminitd ; les conteneurs du pod = processus
```

### Invariants
- **I1** — Le kubelet est le kubelet officiel, non patché. Toute la compatibilité passe par CRI.
- **I2** — 1 PodSandbox = 1 VM. Les conteneurs d'un pod partagent réseau, IPC et volumes.
- **I3** — `/var/lib/kubelet` vit **sur l'hôte** (`~/.oasys/cri/kubelet`) et est monté en virtiofs,
  au **même chemin**, dans la node-vm et dans chaque pod-vm.
- **I4** — Aucune logique Kubernetes dans Swift : `oasys-vmd` ne connaît que des VM,
  des processus, des montages et des interfaces réseau.
- **I5** — Tout état persistant d'oasys-cri est reconstructible depuis `oasys-vmd` + le
  store d'images (redémarrage d'oasys-cri sans perte de pods).

---

## 2. Design technique

### 2.1 Arborescence cible

```
oasys/
├── Cargo.toml                    # devient un workspace (PR 1)
├── src/                          # CLI oasys existant (inchangé hors PR 21+)
├── crates/
│   ├── oasys-cri-proto/          # protos CRI v1 + vmd v1, code généré tonic/prost
│   ├── oasys-vmd-client/         # client Rust typé de l'API oasys-vmd
│   ├── oasys-cri/                # serveur CRI (lib + bin)
│   ├── oasys-image/              # store OCI sur APFS (pull, unpack, clones)
│   ├── oasys-net/                # IPAM, nftables, proxy Services, DNS records
│   └── oasys-csi/                # driver CSI APFS
├── swift/
│   └── oasys-vmd/                # package Swift (démon de VM)
├── proto/
│   ├── cri/api.proto             # copie épinglée de k8s.io/cri-api runtime/v1
│   └── vmd/v1/vmd.proto          # API maison oasys-vmd
├── guest/
│   ├── kernel/                   # config noyau des VM (BTF, virtiofs, vsock, nftables)
│   ├── node-vm/                  # rootfs node-vm (kubelet + relay)
│   └── cp-vm/                    # rootfs control-plane-vm
└── docs/oasys-cri/
    ├── BLUEPRINT.md              # ce document
    ├── DECISIONS.md              # écarts et décisions (ADR courts)
    └── RUNBOOK.md                # comment lancer / déboguer
```

### 2.2 API `oasys-vmd` (proto/vmd/v1/vmd.proto)

Service unique `Vmd`. Tous les identifiants sont des chaînes fournies par l'appelant
(oasys-cri utilise l'ID de sandbox/conteneur CRI).

| RPC | Entrée | Sortie | Notes |
|---|---|---|---|
| `Version` | — | `{ vmd_version, containerization_version, macos_version }` | |
| `CreateVm` | `VmSpec { id, cpus, memory_mib, kernel, initfs, mounts[], nics[], vsock_ports[], labels{} }` | `VmInfo` | ne démarre pas |
| `StartVm` / `StopVm{ timeout_s }` / `DeleteVm` | `{ id }` | `VmInfo` | idempotents |
| `ListVms` | `{ label_selector{} }` | `VmInfo[]` | base de la réconciliation (I5) |
| `GetVmStats` | `{ id }` | `{ cpu_ns, mem_used_bytes, mem_balloon_bytes, net_rx/tx, energy_mj? }` | |
| `MountRootfs` | `{ vm_id, container_id, layers[], writable_dir, target }` | — | montage overlay dans la VM |
| `Spawn` | `ProcessSpec { vm_id, process_id, args[], env[], cwd, user, terminal, rootfs_target, mounts[] }` | `{ pid }` | via vminitd |
| `Signal` | `{ vm_id, process_id, signal }` | — | |
| `Wait` | `{ vm_id, process_id }` | stream `{ exit_code, finished_at }` | |
| `Exec` | `ProcessSpec` + `bool stdin` | stream bidirectionnel `ExecChunk { stdin|stdout|stderr|resize|exit }` | exec, attach |
| `PortForward` | `{ vm_id, port }` | stream bidirectionnel d'octets | |
| `ConfigureNetwork` | `{ vm_id, nic, address_cidr, gateway, routes[], nft_ruleset }` | — | appliqué dans la VM par vminitd |
| `RelayVsock` | `{ vm_id, port, host_unix_path }` | — | pont unix(hôte) ↔ vsock(VM) |

Logs : chaque `Spawn` reçoit `log_path` (chemin **hôte**) ; vmd écrit stdout/stderr au format
CRI (`<RFC3339Nano> <stream> <F|P> <ligne>`). Le kubelet le lit via le montage virtiofs (I3).

### 2.3 Correspondance CRI → oasys

| CRI | Implémentation |
|---|---|
| `Version` | renvoie `runtime_name = "oasys"`, `runtime_api_version = "v1"` |
| `Status` | `RuntimeReady` = vmd joignable ; `NetworkReady` = oasys-net prêt |
| `RunPodSandbox` | IPAM → `CreateVm` (CPU/RAM = somme des limits + overhead) → `StartVm` → `ConfigureNetwork` |
| `StopPodSandbox` / `RemovePodSandbox` | `Signal` TERM aux processus → `StopVm` → libération IP → `DeleteVm` |
| `PodSandboxStatus` / `ListPodSandbox` | état interne réconcilié avec `ListVms` |
| `CreateContainer` | `oasys-image` prépare les couches (clones APFS) → `MountRootfs` → enregistre le spec |
| `StartContainer` | `Spawn` + tâche `Wait` qui met à jour l'état |
| `StopContainer` / `RemoveContainer` | `Signal` TERM, attente `timeout`, KILL ; démontage |
| `ContainerStatus` / `ListContainers` | état interne |
| `ExecSync` | `Exec` non interactif avec timeout |
| `Exec` / `Attach` / `PortForward` | serveur streaming HTTP (SPDY/WebSocket) exposé par oasys-cri, relayé vers `Exec`/`PortForward` vmd |
| `ContainerStats` / `PodSandboxStats` | `GetVmStats` + cgroups lus via `Exec cat` (ou endpoint vminitd) |
| `UpdateContainerResources` | ballooning mémoire (`memory_mib`), CPU non changeable à chaud → erreur claire si augmentation |
| `ReopenContainerLog` | vmd rouvre `log_path` |
| `ImageService.*` | `oasys-image` |

### 2.4 Volumes (I3)

- `~/.oasys/cri/kubelet` (hôte) ⇄ `/var/lib/kubelet` dans node-vm **et** pod-vm.
- Le `CreateContainerRequest.mounts[].host_path` reçu du kubelet est un chemin
  **de la node-vm** sous `/var/lib/kubelet/...` → identique dans la pod-vm → bind mount direct.
- `host_path` hors `/var/lib/kubelet` → refus `InvalidArgument` (hostPath non supporté,
  sauf liste blanche `~/.oasys/cri/hostpaths/*`).
- PVC : `oasys-csi` crée `~/.oasys/cri/volumes/<pv>` (APFS), `NodePublishVolume`
  bind-monte sous `/var/lib/kubelet/pods/.../volumes/...` → visible par I3.
  Snapshots = `clonefile(2)`.

### 2.5 Réseau

- Pod CIDR `10.244.0.0/16` alloué par `oasys-net` (état dans LiliaDB, espace `cri_ipam`).
- Chaque pod-vm : 1 NIC sur un réseau vmnet partagé `oasys-pods`, IP statique, gateway = hôte.
- Services ClusterIP : `oasys-net` observe `Service`/`EndpointSlice` (kube-rs) et :
  1. publie les enregistrements `svc.cluster.local` dans la DNS oasys (`src/dns.rs`) ;
  2. installe dans **chaque pod-vm** des règles nftables DNAT ClusterIP → endpoints
     (équivalent kube-proxy, poussé via `ConfigureNetwork.nft_ruleset`).
- NetworkPolicy : traduites en nftables `inet filter` par pod-vm (ingress côté destination).
- Accès depuis le Mac : routes vers le pod CIDR via le bridge vmnet → IP de pod joignable directement.

### 2.6 Observabilité et sécurité
- Énergie par pod : `oasys-vmd` échantillonne l'énergie par VM (IOReport) ; exposé en
  `oasys_pod_energy_joules_total` sur `oasys-cri :9465/metrics`.
- Noyau invité avec BTF : agents eBPF optionnels lancés par vminitd si annotation
  `oasys.dev/ebpf: "falco|gadget"`.
- Pods refusés (`InvalidArgument` + policy Kyverno de doc) : `hostNetwork`, `hostPID`,
  `hostIPC`, `privileged`.

### 2.7 Overhead mémoire

`vm_memory = pod + 112 MiB + pod / 8`, où `pod = Σ limits.memory des conteneurs (ou requests,
sinon 128 MiB)` (`pod_vm_overhead_mib`, ADR-004). Les 48 MiB mesurés en PR 9 étaient l'empreinte
hôte d'une VM vide ; dans l'invité, ~45 MiB ne sont jamais disponibles et ~50 MiB sont pris au
repos, et un pod limité à 96 Mi (CoreDNS) se bloquait faute de mémoire.
Le kubelet déclare `PodOverhead` via la `RuntimeClass oasys` (`overhead.podFixed.memory: 112Mi`).

---

## 3. Blueprint PR par PR

Légende : **⏱** taille estimée (S ≤ 200 lignes, M ≤ 400, L ≤ 600) · **⛓** dépendances.

### Phase A — Fondations

#### PR 0 — Squelette documentaire · ⏱ S · ⛓ —
- **Objectif** : poser les docs de suivi.
- **Fichiers** : `docs/oasys-cri/DECISIONS.md`, `docs/oasys-cri/RUNBOOK.md`.
- **Étapes** :
  1. `DECISIONS.md` : titre + gabarit ADR (`## ADR-NNN — titre / Contexte / Décision / Conséquences`), ADR-001 = « 1 pod = 1 VM (I2) ».
  2. `RUNBOOK.md` : sections vides titrées « Prérequis », « Lancer », « Déboguer » avec une phrase chacune décrivant ce qu'elles contiendront.
- **Acceptation** : les deux fichiers existent ; aucun autre fichier modifié.

#### PR 1 — Passage en workspace Cargo · ⏱ S · ⛓ PR 0
- **Objectif** : rendre le dépôt multi-crates sans changer le comportement du CLI.
- **Fichiers** : `Cargo.toml`, `crates/.gitkeep`.
- **Étapes** :
  1. Ajouter `[workspace] members = [".", "crates/*"]` et `resolver = "3"`.
  2. Déplacer les versions partagées (`tokio`, `serde`, `thiserror`, `tonic`, `prost`, `kube`, `k8s-openapi`) dans `[workspace.dependencies]` ; le package racine les référence avec `.workspace = true`.
- **Acceptation** : `cargo check --workspace` et `cargo test` passent ; `cargo run -- --help` identique à avant.

#### PR 2 — Crate `oasys-cri-proto` (CRI v1) · ⏱ M · ⛓ PR 1
- **Objectif** : code gRPC généré pour CRI.
- **Fichiers** : `proto/cri/api.proto`, `crates/oasys-cri-proto/{Cargo.toml,build.rs,src/lib.rs}`.
- **Étapes** :
  1. Copier `api.proto` depuis `k8s.io/cri-api` à la **version du kubelet ciblé** ; noter la version + le commit en en-tête et dans DECISIONS.md (ADR-002).
  2. Retirer les options `gogoproto` incompatibles avec prost (lister celles retirées dans l'ADR).
  3. `build.rs` : `tonic_build::configure().build_server(true).build_client(true).compile_protos(...)`.
  4. `lib.rs` : `pub mod runtime { pub mod v1 { tonic::include_proto!("runtime.v1"); } }`.
- **Acceptation** : `cargo check -p oasys-cri-proto` ; test unitaire qui instancie un `VersionRequest` et vérifie l'existence de `runtime_service_server::RuntimeServiceServer`.

#### PR 3 — Proto `vmd/v1` + génération Rust · ⏱ M · ⛓ PR 2
- **Objectif** : contrat oasys-vmd (section 2.2) figé.
- **Fichiers** : `proto/vmd/v1/vmd.proto`, `crates/oasys-cri-proto/build.rs`, `crates/oasys-cri-proto/src/lib.rs`.
- **Étapes** : écrire le proto **exactement** selon le tableau 2.2 (package `oasys.vmd.v1`) ; ajouter le module `vmd::v1`.
- **Acceptation** : `cargo check -p oasys-cri-proto` ; test qui construit un `VmSpec` complet.

### Phase B — oasys-vmd (Swift)

#### PR 4 — Package Swift + serveur gRPC `Version` · ⏱ M · ⛓ PR 3
- **Fichiers** : `swift/oasys-vmd/Package.swift`, `swift/oasys-vmd/Sources/OasysVmd/{main.swift,VmdService.swift}`, `swift/oasys-vmd/Tests/OasysVmdTests/VersionTests.swift`, `swift/oasys-vmd/generate.sh`.
- **Étapes** :
  1. Dépendances : `apple/containerization` (épingler une version exacte), `grpc/grpc-swift` v2, `apple/swift-protobuf`.
  2. `generate.sh` : génère le Swift depuis `proto/vmd/v1/vmd.proto` (protoc + plugins grpc-swift) dans `Sources/OasysVmd/Generated/`.
  3. Serveur sur socket Unix `/var/run/oasys/vmd.sock` (chemin surchargeable par `--socket`), implémente `Version` ; les autres RPC renvoient `.unimplemented` avec le nom de la méthode.
- **Acceptation** : `swift build` ; `swift test` ; `grpcurl -plaintext -unix /var/run/oasys/vmd.sock oasys.vmd.v1.Vmd/Version` répond.

#### PR 5 — Cycle de vie VM : Create/Start/Stop/Delete/List · ⏱ L · ⛓ PR 4
- **Fichiers** : `Sources/OasysVmd/{VmRegistry.swift,VmLifecycle.swift}`, tests associés.
- **Étapes** :
  1. `VmRegistry` (actor) : `[String: ManagedVm]`, labels, état `created|running|stopped`.
  2. `CreateVm` → `LinuxContainer`/VM Containerization avec noyau + initfs fournis, CPU/RAM, montages virtiofs, NIC vmnet.
  3. Opérations idempotentes (Start d'une VM running = succès).
  4. `ListVms` filtre par labels.
- **Acceptation** : test `#[ignore]`-équivalent Swift (`XCTSkipUnless(ProcessInfo.vmTestsEnabled)`) qui crée, démarre, liste, stoppe, supprime une VM ; `swift test` vert sans VM.

#### PR 6 — Processus : MountRootfs / Spawn / Signal / Wait + logs CRI · ⏱ L · ⛓ PR 5
- **Fichiers** : `Sources/OasysVmd/{Processes.swift,CriLogWriter.swift}`, tests.
- **Étapes** :
  1. **Vérification préalable** : déterminer si la version épinglée de Containerization permet plusieurs processus/rootfs dans une même VM (API pod ou vminitd). Documenter dans ADR-003. Si non : lancer chaque conteneur comme processus vminitd dans un `chroot`/mount namespace sur le rootfs monté — décrire la méthode retenue.
  2. `CriLogWriter` : format `<RFC3339Nano> <stdout|stderr> <F|P> <texte>`, ligne partielle `P` si > 16 KiB.
  3. `Wait` streame la fin du processus.
- **Acceptation** : test unitaire du format de log (sans VM) ; test VM : `Spawn ["/bin/echo","hi"]` → log contient ` stdout F hi`, `Wait` renvoie 0.

#### PR 7 — Exec / PortForward / RelayVsock · ⏱ L · ⛓ PR 6
- **Fichiers** : `Sources/OasysVmd/{Exec.swift,PortForward.swift,VsockRelay.swift}`, tests.
- **Acceptation** : test VM : exec interactif `sh -c 'read x; echo $x'` renvoie l'entrée ; port-forward vers un `nc -l` ; relay unix↔vsock transmet 1 MiB sans perte.

#### PR 8 — ConfigureNetwork + GetVmStats · ⏱ M · ⛓ PR 7
- **Fichiers** : `Sources/OasysVmd/{Network.swift,Stats.swift}`, tests.
- **Acceptation** : test VM : IP configurée visible via `ip addr` (Exec) ; stats non nulles après 1 s de charge CPU.

### Phase C — Client Rust et images

#### PR 9 — Crate `oasys-vmd-client` + mesure de l'overhead · ⏱ M · ⛓ PR 8
- **Fichiers** : `crates/oasys-vmd-client/{Cargo.toml,src/lib.rs,src/error.rs,tests/e2e.rs}`.
- **Étapes** :
  1. `VmdClient::connect(path)` via `tonic` + `tower::service_fn` sur `UnixStream`.
  2. Méthodes typées 1:1 avec le proto ; erreurs `VmdError` (`thiserror`).
  3. Test e2e `#[ignore]` : boot VM vide, lire `mem_used_bytes` → consigner la valeur mesurée dans ADR-004 et fixer `POD_VM_OVERHEAD_MIB`.
- **Acceptation** : `cargo test -p oasys-vmd-client` ; ADR-004 rempli.

#### PR 10 — Crate `oasys-image` : pull OCI · ⏱ L · ⛓ PR 1
- **Fichiers** : `crates/oasys-image/{Cargo.toml,src/{lib.rs,error.rs,reference.rs,pull.rs,store.rs}}`.
- **Étapes** :
  1. Parser les références (`docker.io/library/nginx:1.27`, digests).
  2. Pull via `oci-client` (manifest list → plateforme `linux/arm64`, sinon `linux/amd64` + marque Rosetta).
  3. Store content-addressable : `~/.oasys/cri/images/blobs/sha256/<digest>`, index dans LiliaDB (espace `cri_images`).
  4. Réutiliser le cache APFS existant (`src/cache.rs`) comme miroir si configuré.
- **Acceptation** : tests unitaires de parsing ; test `#[ignore]` pull `busybox`.

#### PR 11 — `oasys-image` : unpack + clones APFS · ⏱ M · ⛓ PR 10
- **Étapes** : décompresser chaque couche une fois dans `layers/<diffid>/` ; pour un conteneur, `clonefile(2)` de la pile vers `containers/<id>/rootfs-layers/` + dossier `upper/` vierge.
- **Acceptation** : test : deux conteneurs depuis la même image → `du` montre un surcoût disque quasi nul ; écriture dans l'un invisible dans l'autre.

### Phase D — oasys-cri (Rust)

#### PR 12 — Serveur CRI : squelette, `Version`, `Status` · ⏱ M · ⛓ PR 9
- **Fichiers** : `crates/oasys-cri/{Cargo.toml,src/{lib.rs,error.rs,server.rs,runtime.rs,image.rs},src/bin/oasys-cri.rs}`.
- **Étapes** :
  1. `CriError` (`thiserror`) + `impl From<CriError> for tonic::Status`.
  2. Écoute `/var/run/oasys/cri.sock` ; `RuntimeService` + `ImageService` enregistrés ; méthodes hors périmètre → `CriError::Unimplemented { method }`.
  3. `Status` : ping vmd → `RuntimeReady`.
- **Acceptation** : `crictl --runtime-endpoint unix:///var/run/oasys/cri.sock version` affiche `RuntimeName: oasys`.

#### PR 13 — État interne + réconciliation (I5) · ⏱ M · ⛓ PR 12
- **Fichiers** : `crates/oasys-cri/src/{state.rs,reconcile.rs}`.
- **Étapes** : `SandboxRecord`, `ContainerRecord` persistés en LiliaDB (`cri_state`) ; au démarrage, croiser avec `ListVms(label oasys.dev/cri=true)` ; VM orphelines → supprimées ; records sans VM → `NOTREADY`.
- **Acceptation** : tests unitaires de la fonction pure `reconcile(records, vms) -> Plan`.

#### PR 14 — Sandboxes : Run/Stop/Remove/Status/List · ⏱ L · ⛓ PR 13
- **Étapes** : section 2.3 ; IPAM temporaire **statique** via `oasys-net` minimal (voir PR 18) n'est pas encore là → utiliser l'IP fournie par vmnet DHCP et la reporter dans `PodSandboxStatus.network.ip`. Refuser `hostNetwork/hostPID/hostIPC/privileged` (2.6).
- **Acceptation** : `crictl runp pod.json` puis `crictl pods` montre `Ready` ; `stopp`/`rmp` nettoient la VM (`ListVms` vide).

#### PR 15 — Conteneurs : Create/Start/Stop/Remove/Status/List · ⏱ L · ⛓ PR 14, PR 11
- **Étapes** : montages kubelet selon 2.4 (refus hors `/var/lib/kubelet`) ; env, args, workingDir, user ; tâche `Wait` → `exit_code`, `finished_at`, `reason`.
- **Acceptation** : `crictl create/start` d'un `busybox sleep 3600` ; `crictl ps` ; `crictl logs` ; stop en < `timeout`.

#### PR 16 — ExecSync, ContainerStats, PodSandboxStats, UpdateContainerResources · ⏱ M · ⛓ PR 15
- **Acceptation** : `crictl exec -s <id> cat /etc/os-release` ; `crictl stats` non vide.

#### PR 17 — Streaming : Exec / Attach / PortForward · ⏱ L · ⛓ PR 16
- **Étapes** : serveur streaming HTTP sur `127.0.0.1:10010` (crate `kube` ne fournit pas le serveur : implémenter WebSocket `v5.channel.k8s.io` avec `axum` + `tokio-tungstenite`) ; URL à usage unique avec jeton aléatoire (TTL 60 s).
- **Acceptation** : `crictl exec -it <id> sh` interactif ; `crictl port-forward`.

### Phase E — Nœud et control plane

#### PR 18 — `guest/kernel` : configuration noyau · ⏱ S · ⛓ PR 5
- **Fichiers** : `guest/kernel/oasys.config`, `guest/kernel/build.sh`, `guest/kernel/README.md`.
- **Contenu requis** : `VIRTIO_FS`, `VSOCKETS`, `VIRTIO_VSOCK`, `NF_TABLES` + `NFT_NAT`, `BPF_SYSCALL`, `DEBUG_INFO_BTF`, `OVERLAY_FS`, `CGROUPS` v2, `MEMORY_BALLOON`.
- **Acceptation** : `build.sh` produit `vmlinux` via le builder de Containerization ; `grep` des options dans `.config`.

#### PR 19 — node-vm : kubelet + relais · ⏱ M · ⛓ PR 17, PR 18
- **Fichiers** : `guest/node-vm/{build.sh,kubelet-config.yaml,relay.service}`.
- **Étapes** :
  1. `KubeletConfiguration` : `containerRuntimeEndpoint: unix:///run/oasys/cri.sock`, `cgroupDriver: cgroupfs`, `failSwapOn: false`, `podPidsLimit`, `maxPods: 110`.
  2. `/run/oasys/cri.sock` dans la node-vm ↔ vsock ↔ `/var/run/oasys/cri.sock` hôte (`RelayVsock` vmd).
  3. Montage virtiofs I3 de `/var/lib/kubelet`.
- **Acceptation** : depuis la node-vm, `crictl version` atteint oasys-cri sur l'hôte.

#### PR 20 — control-plane-vm · ⏱ M · ⛓ PR 18
- **Fichiers** : `guest/cp-vm/{build.sh,manifests/*.yaml}`.
- **Étapes** : apiserver + scheduler + controller-manager en binaires statiques ; stockage **kine** branché sur le Postgres plateforme (ou SQLite pour le bootstrap) ; PKI générée par `src/pki.rs`.
- **Acceptation** : `kubectl get --raw /readyz` = `ok` ; le nœud `oasys-node` apparaît `Ready` après PR 19.

#### PR 21 — CLI `oasys cri up/down/status` · ⏱ M · ⛓ PR 19, PR 20
- **Fichiers** : `src/cli.rs`, `src/main.rs`, nouveau `src/cri_cluster.rs`.
- **Étapes** : lance `oasys-vmd`, `oasys-cri`, démarre cp-vm puis node-vm, écrit le kubeconfig `oasys-cri` ; `status` liste VM + pods via kube-rs.
- **Acceptation** : `oasys cri up` puis `kubectl --context oasys-cri run nginx --image=nginx:1.27` → pod `Running` ; `oasys cri down` ne laisse aucune VM.

### Phase F — Réseau

#### PR 22 — `oasys-net` : IPAM + routes hôte · ⏱ M · ⛓ PR 21
- **Étapes** : allocateur `10.244.0.0/16` (LiliaDB `cri_ipam`), libération idempotente ; oasys-cri l'utilise dans RunPodSandbox (remplace le DHCP de PR 14) ; route hôte vers le pod CIDR.
- **Acceptation** : tests unitaires d'allocation (pas de doublon, réutilisation après libération) ; `curl <podIP>` depuis le Mac.

#### PR 23 — Services : DNS + DNAT nftables · ⏱ L · ⛓ PR 22
- **Étapes** : watcher kube-rs `Service` + `EndpointSlice` → (a) enregistrements dans `src/dns.rs`, (b) ruleset nftables généré par une fonction pure `render_service_rules(&[ServiceView]) -> String`, poussé à chaque pod-vm.
- **Acceptation** : tests snapshot du ruleset ; e2e : `curl http://nginx.default.svc.cluster.local` depuis un autre pod.

#### PR 24 — NetworkPolicy · ⏱ L · ⛓ PR 23
- **Étapes** : fonction pure `render_policy_rules(pod, &[NetworkPolicy]) -> String` ; application ingress par pod-vm.
- **Acceptation** : tests unitaires couvrant `podSelector`, `namespaceSelector`, ports ; e2e deny-all puis allow ciblé.

#### PR 25 — RuntimeClass + PodOverhead · ⏱ S · ⛓ PR 21
- **Acceptation** : `RuntimeClass oasys` appliquée par `oasys cri up` avec `overhead.podFixed.memory` = valeur ADR-004.

### Phase G — Stockage

#### PR 26 — `oasys-csi` : provisionnement + publication · ⏱ L · ⛓ PR 21
- **Étapes** : services CSI Identity/Controller/Node (gRPC) ; volume = dossier APFS ; `NodePublishVolume` bind-monte sous le chemin kubelet (visible via I3) ; `StorageClass oasys-apfs` par défaut.
- **Acceptation** : PVC + pod écrivant un fichier → présent sur l'hôte ; survit à la recréation du pod.

#### PR 27 — Snapshots APFS · ⏱ M · ⛓ PR 26
- **Acceptation** : `VolumeSnapshot` puis PVC `dataSource` → contenu identique, coût disque quasi nul.

### Phase H — Observabilité et durcissement

#### PR 28 — Métriques `/metrics` oasys-cri (dont énergie) · ⏱ M · ⛓ PR 16
- **Acceptation** : `curl :9465/metrics` expose `oasys_pod_energy_joules_total`, `oasys_pod_vm_memory_bytes`, `oasys_cri_requests_total`.

#### PR 29 — eBPF invité opt-in · ⏱ M · ⛓ PR 18, PR 15
- **Acceptation** : pod annoté `oasys.dev/ebpf: gadget` → agent lancé dans la pod-vm ; trace exec visible.

#### PR 30 — Conformité : `critest` · ⏱ M · ⛓ PR 17
- **Étapes** : exécuter `critest` (cri-tools) contre oasys-cri ; corriger ou documenter chaque échec dans `DECISIONS.md` (ADR « non supporté » explicite).
- **Acceptation** : rapport `docs/oasys-cri/critest.md` ; aucun échec non documenté.

#### PR 31 — Validation du catalogue plateforme · ⏱ M · ⛓ PR 24, PR 26
- **Étapes** : installer les profils `core`, puis un profil à la fois, sur `oasys-cri` ; tableau RAM mesurée vs VM Linux classique.
- **Acceptation** : `docs/oasys-cri/catalog-compat.md` avec statut par composant (OK / adapté / non supporté + raison).

#### PR 32 — RUNBOOK final · ⏱ S · ⛓ PR 31
- **Acceptation** : un développeur peut suivre `RUNBOOK.md` de zéro à un pod nginx joignable depuis le Mac.

---

## 4. Graphe des dépendances (résumé)

```
0 → 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 12 → 13 → 14 → 15 → 16 → 17
                     └→ 18 ─────────────────────────────────┐        │
1 → 10 → 11 ───────────────────────────────→ 15             ├→ 19 ←──┘
                                                18 → 20 ────┘   ↓
                                                         19+20 → 21 → 22 → 23 → 24
                                                                21 → 25
                                                                21 → 26 → 27
                                                        16 → 28 ; 18+15 → 29 ; 17 → 30
                                                                     24+26 → 31 → 32
```

Parallélisable sans conflit de fichiers : {10, 11} pendant {4…8} ; {18, 20} pendant {12…17} ; {25, 26, 28} après 21.

---

## 5. Définition de « terminé » (projet)

- `oasys cri up` sur un Mac vierge (macOS 26+, Apple Silicon) en moins de 60 s.
- Le profil plateforme `core` fonctionne, avec une RAM totale inférieure à celle de la VM Linux classique (mesure dans `catalog-compat.md`).
- `critest` : tous les échecs sont documentés comme non supportés par conception.
- Redémarrer `oasys-cri` ou `oasys-vmd` ne tue aucun pod (I5).
