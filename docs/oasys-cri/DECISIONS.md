# oasys-cri — Décisions d'architecture

Gabarit d'un ADR :

```
## ADR-NNN — titre
### Contexte
### Décision
### Conséquences
```

## ADR-001 — 1 pod = 1 VM (invariant I2)
### Contexte
Le cluster Oasys actuel tourne dans une VM Linux unique de 12 GiB qui réserve sa mémoire
même quand peu de pods tournent, et partage un noyau entre tous les pods.
### Décision
Chaque `PodSandbox` CRI est une micro-VM Apple (Containerization + Virtualization.framework).
Les conteneurs du pod sont des processus de cette VM et partagent réseau, IPC et volumes.
### Conséquences
- Isolation matérielle par pod, mémoire proportionnelle aux pods réels.
- Surcoût fixe par pod (noyau + init), déclaré via `RuntimeClass oasys` (`PodOverhead`).
- `hostNetwork`, `hostPID`, `hostIPC` et `privileged` ne sont pas supportés.

## ADR-002 — Version de l'API CRI
### Contexte
Le kubelet et le runtime doivent parler la même révision de `runtime.v1`.
### Décision
`proto/cri/api.proto` est la copie de `k8s.io/cri-api` **v0.36.7**
(commit `a8887411d577d36b7e4756ce99b6bf3ff91759ec`), soit le kubelet 1.36.
Le fichier ne contient plus d'options `gogoproto` depuis cri-api v0.26 : aucune option
n'a été retirée, le fichier est copié tel quel (seul un en-tête de provenance est ajouté).
### Conséquences
Les kubelets 1.26+ restent compatibles (CRI v1 n'ajoute que des champs optionnels).
Les RPC absentes des versions antérieures (ex. `UpdatePodSandboxResources`) renvoient
`Unimplemented` tant qu'elles ne sont pas couvertes.

## ADR-003 — Rootfs ext4 par conteneur, disques attachés au boot
### Contexte
Virtualization.framework n'attache pas de disque à chaud. Le CRI crée pourtant les conteneurs
après `RunPodSandbox`. Containerization n'expose pas d'overlay multi-couches côté invité.
### Décision
- Chaque image est convertie une fois en ext4 (`BuildRootfs` d'oasys-vmd), puis clonée par
  conteneur avec `clonefile` APFS (copie sur écriture, coût quasi nul).
- `RunPodSandbox` lit le Pod via l'API (ou l'annotation `oasys.dev/images` à défaut), télécharge
  toutes les images, prépare tous les disques et démarre la VM avec eux.
- Sans plan connu, le boot est différé au premier `CreateContainer` (pod mono-conteneur).
- Un redémarrage de conteneur réutilise son disque (`/` persiste entre redémarrages, comme sous
  containerd tant que le conteneur n'est pas supprimé).
### Conséquences
`RunPodSandbox` dure le temps des téléchargements : `runtimeRequestTimeout: 10m` dans la
configuration du kubelet. Un conteneur absent du plan initial (conteneur éphémère, debug) est
refusé avec `FailedPrecondition`.

## ADR-004 — Surcoût par pod et dimensionnement du nœud
### Contexte
Le scheduler raisonne sur la capacité du nœud et les requests ; chaque pod coûte en plus un noyau
et vminitd.
### Décision
- `POD_VM_OVERHEAD_MIB = 48`, déclaré dans `RuntimeClass oasys` (`overhead.podFixed`).
- Mémoire de la VM = max(somme des limites applicatives, plus gros init), 128 MiB par conteneur
  sans limite, + 48 MiB. vCPU = somme des limites CPU arrondie au supérieur, bornée par l'hôte.
  Les ressources pod-level envoyées par le kubelet priment.
- La node-vm annonce les cœurs de l'hôte et 75 % de sa RAM : la mémoire d'une VM n'est engagée
  qu'à l'usage (le kubelet n'en consomme qu'une fraction), et cette capacité est celle que les
  pod-vm se partagent réellement.
### Conséquences
La surréservation reste possible si les pods n'ont pas de limites ; la valeur de 48 MiB doit être
remesurée avec `oasys_pod_vm_memory_bytes` à chaque montée de noyau.

## ADR-005 — Écarts d'API et streaming
### Contexte
Le blueprint prévoyait des sessions exec/port-forward en WebSocket sur 127.0.0.1.
### Décision
- Le serveur de streaming écoute sur la passerelle du réseau des pods (`10.244.0.1:10010`) :
  le kubelet tourne dans la node-vm et ne joint pas le 127.0.0.1 du Mac.
- SPDY/3.1 est implémenté en plus des WebSocket (v5/v4) : le kubelet relaie en SPDY vers le
  runtime même quand kubectl parle WebSocket à l'apiserver.
- Renvoient `Unimplemented` (typé, avec raison) : `UpdateContainerResources`,
  `UpdatePodSandboxResources` (pas de redimensionnement à chaud d'une VM), `CheckpointContainer`,
  `Attach` (le flux principal est journalisé, pas réattachable), volumes d'image.
- Refusés à la création : `privileged`, `hostNetwork`, `hostPID`, `hostIPC`.
- `ConfigureNetwork` porte un ruleset nftables complet ; oasys-vmd l'applique avec `nft` du disque
  d'outils.
### Conséquences
`kubectl attach` et le redimensionnement in-place échouent explicitement ; `kubectl exec`,
`logs`, `port-forward`, `cp` fonctionnent.

## ADR-006 — Volumes secret/projected sur le partage virtiofs
### Contexte
Le kubelet monte un tmpfs sous les volumes `secret`, `projected`, `downwardAPI` et
`emptyDir{medium: Memory}`. Un tmpfs de la node-vm est invisible des pod-vm (invariant I3).
### Décision
La node-vm remplace `mount`/`umount` par des enveloppes qui ignorent les montages tmpfs sous
`/var/lib/kubelet/pods/` : ces fichiers restent dans le partage virtiofs, visibles des pod-vm.
### Conséquences
Les secrets touchent le disque de l'hôte (`~/.oasys/cri/kubelet`, protégé par les droits du
compte macOS et FileVault). `emptyDir{medium: Memory}` est servi depuis le disque.

## ADR-007 — Stockage : dossiers APFS et provisioner intégré
### Contexte
Les sidecars CSI (external-provisioner, snapshotter, resizer, snapshot-controller) tourneraient
chacun dans une pod-vm, pour un seul pilote local.
### Décision
- Un volume est un dossier `~/.oasys/cri/volumes/<id>`, partagé au même chemin
  (`/var/lib/oasys/volumes`) avec la node-vm et chaque pod-vm. `NodePublishVolume` pose un lien
  symbolique à la cible du kubelet ; la VM le résout dans son propre partage.
- Snapshots, restaurations et clones de PVC sont des `clonefile` APFS.
- oasys-csi intègre le provisioning (PVC → PV), les VolumeSnapshots (statut renseigné
  directement, sans VolumeSnapshotContent) et l'expansion, pour la classe `oasys-apfs`.
- La capacité est déclarative : APFS n'impose pas de quota par dossier.
- `fsGroupPolicy: None` (le kubelet ne suit pas le lien) ; les volumes sont créés en 0777.
### Conséquences
Pas de volumes bloc ni de quotas stricts ; une seule classe de stockage, un seul nœud.
