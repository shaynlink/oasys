# oasys-cri — Runbook

## Prérequis
- Mac Apple Silicon, macOS 26 ou plus récent, ≥ 16 GiB de RAM.
- Xcode (Swift 6.2+), Rust (voir `rust-version` du workspace), `protoc`, l'outil `container`
  d'Apple (≥ 0.5) pour construire les images invitées, `kubectl`.
- Un registre local sur `127.0.0.1:5050` (le zot d'`oasys` convient) pour les images invitées.

## Lancer
1. Binaires hôtes :
   ```bash
   swift/oasys-vmd/build.sh                       # signé avec com.apple.security.virtualization
   cargo install --path crates/oasys-cri --root ~/.oasys
   cargo install --path crates/oasys-csi --root ~/.oasys
   cargo install --path .
   ```
2. Artefacts invités (une fois par version) :
   ```bash
   guest/kernel/build.sh                          # ~/.oasys/cri/guest/vmlinux
   guest/initfs/build.sh                          # ~/.oasys/cri/guest/initfs.ext4
   guest/build-images.sh                          # tools, cp-vm, node-vm → 127.0.0.1:5050/oasys
   ```
3. Cluster :
   ```bash
   oasys cri up
   export KUBECONFIG=~/.oasys/cri/kubeconfig
   kubectl get nodes                              # oasys-node Ready
   ```
4. Premier pod :
   ```bash
   kubectl run nginx --image=nginx:1.27 --overrides='{"spec":{"runtimeClassName":"oasys"}}'
   kubectl get pod nginx -o wide                  # IP 10.244.x.y
   curl http://$(kubectl get pod nginx -o jsonpath='{.status.podIP}')
   ```
   L'IP du pod est routée depuis le Mac (passerelle 10.244.0.1 du réseau vmnet partagé).
5. Arrêt : `oasys cri down` (VM et démons) ; `oasys cri down --purge` efface aussi PKI, base kine,
   volumes et images (le noyau et l'initfs sont conservés).

## Déboguer
| Quoi | Où |
|---|---|
| Démons hôtes | `~/.oasys/cri/logs/{oasys-vmd,oasys-cri,oasys-csi}.log` |
| Control plane, kubelet | `~/.oasys/cri/logs/{oasys-cp,oasys-node}.log` |
| Conteneurs | `~/.oasys/cri/pod-logs/<ns>_<pod>_<uid>/` (format CRI) |
| Boot des VM | `~/.oasys/cri/vmd/` (un dossier par VM) |
| État | `oasys cri status` (démons, VM, nœud, pods) |
| CRI direct | `crictl -r unix://$HOME/.oasys/cri/run/cri.sock pods` |
| Métriques | `curl 127.0.0.1:9465/metrics` |
| eBPF d'un pod | annotation `oasys.dev/ebpf: gadget`, puis `ig` contre `tcp://<ip-du-pod>:7474` |

Pannes courantes :
- **`oasys-vmd` quitte au démarrage** : binaire non signé avec l'entitlement de virtualisation
  (`codesign -d --entitlements - ~/.oasys/bin/oasys-vmd`).
- **Pod bloqué en `ContainerCreating`** : téléchargement en cours dans `RunPodSandbox`
  (journal d'oasys-cri) ; conteneur hors plan initial → événement `FailedPrecondition` (ADR-003).
- **Service injoignable depuis un pod** : vérifier `oasys-cri.log` (« ruleset ») ; le disque
  d'outils doit exister (`--tools`).
- **Volume vide côté pod** : le lien `…/volumes/kubernetes.io~csi/<pv>/mount` doit pointer vers
  `/var/lib/oasys/volumes/<pv>` (ADR-007).
