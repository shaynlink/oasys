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
- `RunPodSandbox` lit le Pod via l'API (l'annotation `oasys.dev/images` sans API configurée),
  télécharge toutes les images, prépare tous les disques et démarre la VM avec eux. API
  configurée mais injoignable : `Unavailable`, le kubelet réessaie (un plan partiel figerait la
  VM sans ses conteneurs principaux).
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
- Surcoût = `POD_VM_FIXED_OVERHEAD_MIB` (112 MiB, déclaré dans `RuntimeClass oasys`,
  `overhead.podFixed`) + 1/8 de la mémoire du pod.
- Mémoire de la VM = max(somme des limites applicatives, plus gros init), 128 MiB par conteneur
  sans limite, + ce surcoût. vCPU = somme des limites CPU arrondie au supérieur, bornée par l'hôte.
  Les ressources pod-level envoyées par le kubelet priment.
- La node-vm annonce les cœurs de l'hôte et 75 % de sa RAM : la mémoire d'une VM n'est engagée
  qu'à l'usage (le kubelet n'en consomme qu'une fraction), et cette capacité est celle que les
  pod-vm se partagent réellement.
### Conséquences
La surréservation reste possible si les pods n'ont pas de limites. Le surcoût se remesure dans
l'invité à chaque montée de noyau : `MemAvailable` d'un pod limité à 96 Mi, 256 Mi et 1 Gi doit
rester au-dessus de sa limite (avec l'ancien surcoût fixe de 48 MiB : 50, 207 et 862 MiB ; avec
112 MiB + 1/8 : 128, 299 et 1 046 MiB).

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

## ADR-008 — Conteneurs privilégiés : privilégiés dans la pod-VM
### Contexte
Docker-in-Docker (runners CI `docker:dind`, BuildKit, Kind) exige `privileged: true`. Sur un
nœud Linux classique, un conteneur privilégié a les droits de l'hôte.
### Décision
- La frontière d'isolation est la pod-VM (ADR-001) : `privileged` est accepté et donne toutes
  les capabilities, `/proc` et `/sys` sans masque, `/dev` entier et `noNewPrivileges: false`,
  **dans la VM du pod uniquement**.
- `hostNetwork`, `hostPID` et `hostIPC` restent refusés : ils désigneraient la node-vm, que la
  pod-VM ne partage pas.
- Le noyau invité active ce qu'attend dockerd : bridge, veth, netfilter (iptables-nft et
  legacy, conntrack, MASQUERADE), cgroups devices/freezer/blkio, files POSIX, keyrings.
### Conséquences
Un pod privilégié ne peut ni voir les autres pods ni l'hôte ; le prix est une VM par pod, déjà
payé. Les images qui chargent des modules noyau (`modprobe`) échouent : le noyau est monolithique.

## ADR-009 — emptyDir sur un disque local de la VM
### Contexte
Les emptyDir vivaient sur le partage virtiofs du kubelet : overlayfs (dockerd), les sockets
Unix et les verrous `flock` y sont refusés ou lents.
### Décision
- Chaque pod-VM Linux reçoit un disque ext4 creux `oasys-scratch`, créé par `BuildRootfs` sans
  couche et monté sur `/run/oasys/scratch` avant le premier conteneur.
- `container_mounts` réécrit `…/volumes/kubernetes.io~empty-dir/<nom>` en
  `/run/oasys/scratch/empty-dir/<nom>`. Les emptyDir du Pod (lu dans l'API) sont créés en 0777,
  comme dans Kubernetes, au formatage du disque (`BuildRootfs.directories`) : le `mkdir` de
  vminitd ignore le mode demandé (0755) et un conteneur non root n'y écrirait pas. Sans le Pod,
  vmd crée la source à la demande (`ensure_source`, 0755).
- `medium: Memory` : vmd monte un tmpfs (0777, `sizeLimit` du volume) sur le dossier, juste
  après le disque scratch (`MountRootfs.tmpfs`) ; tous les conteneurs du pod le partagent. Un
  dossier ext4 ne suffit pas : glibc ≤ 2.33 ne sert `shm_open` depuis `/dev/shm` que si c'est un
  tmpfs, sinon il prend le premier tmpfs de `/proc/mounts` (un chemin masqué, en lecture seule) :
  PostgreSQL (CNPG) échouait en `EROFS`. Sans le Pod, le `medium` est inconnu : disque.
- Taille : annotation de pod `oasys.dev/scratch-size` (quantité Kubernetes), 20 Gio par défaut.
  Écart au plan initial (somme des `ephemeral-storage`) : le kubelet ne transmet pas ces
  limites au CRI, et le fichier étant creux, seule l'écriture réelle consomme le disque hôte.
### Conséquences
emptyDir rapides et compatibles overlayfs ; `medium: Memory` reste un tmpfs, compté dans la
mémoire de la pod-VM. Le contenu d'un
emptyDir n'est plus visible depuis la node-vm (le kubelet ne le lit pas).

## ADR-010 — Pods macOS : VM Virtualization.framework, images Tart
### Contexte
Les runners GitHub macOS arm64 manquent ; Apple Silicon virtualise macOS nativement.
### Décision
- RuntimeClass `oasys-macos` (handler `macos`) : la pod-VM est une VM macOS
  (`VZMacPlatformConfiguration`, identifiant machine neuf par pod, aucun périphérique graphique).
- Images OCI au format de Tart (config, morceaux `disk.v2` en LZ4 d'Apple, NVRAM) : le disque
  est décodé une fois dans le store puis cloné (`clonefile`) par pod. `oasys vm image build
  macos` produit la variante « oasys-ready » en installant `oasys-guest-agent` en LaunchDaemon
  sur le volume Data de l'image montée sur l'hôte (ni démarrage, ni SSH, ni identifiants).
- L'agent écoute en vsock (port `0x4f47`) ; vmd le relaie sur un socket Unix. Il exécute les
  processus (pty, signaux, stats), applique l'IP du pod (`networksetup`) et charge le ruleset
  pf de l'ancre `com.apple/oasys` : ClusterIP par `route-to lo0` + `rdr` round-robin,
  NetworkPolicy d'entrée par tables pf.
- Licence macOS : deux VM macOS au plus par Mac, imposé par vmd et annoncé au scheduler par la
  ressource étendue `oasys.dev/macos-vm: 2` (republiée par oasys-cri).
- Un seul conteneur par pod, sans conteneur d'init ; l'image du conteneur est celle de la VM.
### Conséquences
Les volumes du kubelet (secrets, configMaps, PVC, jeton de compte de service) ne sont pas
propagés : virtiofs vers l'agent n'est pas implémenté. Ni Rosetta ni disque supplémentaire.
Le premier pod d'une image décode des dizaines de Gio (plusieurs minutes).

## ADR-011 — Affichage graphique (préparé, non servi)
### Contexte
Aujourd'hui tout est sans écran ; plus tard, de vraies VM Windows et macOS avec affichage.
### Décision
- L'API porte `VmSpec.display` (`DISPLAY_NONE`, `DISPLAY_VNC`, `DISPLAY_WINDOW`, taille, dpi) ;
  seul `DISPLAY_NONE` est accepté, les autres renvoient `Unimplemented`.
- Voie prévue : VZ `VZMacGraphicsDeviceConfiguration` (macOS) ou virtio-gpu (Linux) rendus par
  une app console `OasysConsole.app` ; QEMU `-display vnc=unix:<socket>` + virtio-gpu (Windows).
  Le choix par pod passera par l'annotation `oasys.dev/display`.
### Conséquences
Aucun périphérique d'entrée ni GPU n'est attaché : les images doivent démarrer sans session.

## ADR-012 — Pods Windows (QEMU + HVF) et runtime Darwin sans VM
### Contexte
Virtualization.framework ne démarre pas Windows ; certains jobs macOS n'ont pas besoin d'une VM.
### Décision
- **Windows ARM** (RuntimeClass `oasys-windows`) : `qemu-system-aarch64 -accel hvf`, machine
  `virt`, firmware EDK2 de QEMU, disque NVMe cloné, TPM par `swtpm` s'il est installé, sans
  écran, arrêt propre par QMP `system_powerdown`.
  - Réseau sans privilège : QEMU en `-netdev stream` sur un socket Unix, relayé par vmd vers
    une interface vmnet du réseau des pods (trames préfixées de leur longueur).
  - L'agent tourne en tâche planifiée SYSTEM au démarrage, écoute en TCP 7447 sur l'IP du pod
    avec mTLS : certificats par VM (CA de vmd) et `network.conf` sur une ISO `OASYSCFG`.
  - Services : redirections TCP `netsh interface portproxy` (un endpoint par port), DNS du
    cluster pointé sur les endpoints de kube-dns. NetworkPolicy non appliquées. Le nom d'hôte
    reste celui de l'image (un renommage exige un redémarrage).
  - Image dorée : `oasys vm image build windows --iso … --drivers …` (ISO fournies par
    l'utilisateur), installation `autounattend.xml` sans écran, publiée au format Tart
    (`os: windows`, variables UEFI en guise de NVRAM). Ressource `oasys.dev/windows-vm`.
- **Runtime Darwin** (RuntimeClass `oasys-darwin`, `oasys cri up --enable-darwin-runtime`) :
  vmd lance `oasys-guest-agent --unix … --root …` sur l'hôte ; l'image `darwin/arm64` est
  extraite une fois (whiteouts OCI) puis clonée par conteneur.
  - Confinement `sandbox-exec` : écriture limitée à la racine, `/private/tmp`,
    `/private/var/folders` et aux terminaux ; option `--darwin-run-as _oasysdarwin` (`sudo -n
    -u`, environnement repassé par `/usr/bin/env`, ACL héritée sur la racine).
  - Réseau de l'hôte : l'IP du pod est la passerelle, les ports sont partagés ; l'agent refuse
    toute modification réseau ou pare-feu. Stats : descendants de l'agent.
### Conséquences
Windows et Darwin portent un seul conteneur par pod, sans volumes du kubelet. Le runtime
Darwin n'isole ni le réseau ni les processus (lecture de tout le système possible) : à
réserver à du code de confiance, d'où l'activation explicite.

## ADR-013 — iOS, Android, ChromeOS (réflexion)
### Contexte
Demande d'étendre les « conteneurs » à tout OS, sans affichage pour l'instant.
### Décision
- **iOS** : aucun iOS virtualisable. Les tests passent par le Simulateur (`xcrun simctl`) dans
  un pod `oasys-macos` (ou `oasys-darwin`), image Xcode ; c'est le modèle des runners macOS.
- **Android** : deux voies, non livrées. redroid dans une pod-VM Linux privilégiée (exige
  `binderfs` et `ashmem` dans le noyau invité) ; ou l'émulateur Android arm64 via le backend
  QEMU de vmd (même chemin que Windows, image système AOSP).
- **ChromeOS** : ChromeOS Flex est x86-64 uniquement, et il n'existe pas d'image ChromeOS arm64
  virtualisable : non pris en charge.
### Conséquences
Rien d'exécutable pour ces OS ; l'API (`GuestOs`, `oneof boot`, agent invité) accueille un
nouvel invité sans changer le CRI.

## ADR-014 — Enregistrement du pilote CSI servi par swift-nio
### Contexte
Le kubelet joint les sockets de `plugins_registry` avec grpc-go, qui envoie le chemin du socket
encodé (`%2Fvar%2Flib%2Fkubelet%2F…`) comme `:authority`. h2, sous tonic, n'accepte qu'une
autorité d'URI valide et répond `RST_STREAM PROTOCOL_ERROR` : le pilote `oasys.dev` n'était
jamais enregistré et aucun volume `oasys-apfs` ne pouvait être monté.
### Décision
- `oasys-vmd plugin-registration` sert `pluginregistration.Registration` (annonce statique :
  type, nom, socket du pilote, versions) ; swift-nio-http2 ne valide que la présence de
  `:authority`. `oasys cri up` le lance comme démon `oasys-csi-registration`.
- oasys-csi ne sert plus que CSI : le kubelet joint son socket avec `WithAuthority("localhost")`.
### Conséquences
Pas de sidecar node-driver-registrar ni d'image à télécharger. Un autre plugin du kubelet
(device plugin, DRA) se déclare avec la même commande et un autre `--type`.

## ADR-015 — Cgroups de pod dans la node-vm, redimensionnement refusé
### Contexte
Le kubelet 1.36 compare les ressources du Pod à celles qu'il a « actionnées » ; au premier
démarrage d'un conteneur après un init container, il n'en a pas encore et lance un
redimensionnement en place (`InPlacePodVerticalScaling`, verrouillé à true). Avec
`cgroupsPerQOS: false`, son gestionnaire de cgroup de pod est vide et il panique
(`doPodResizeAction`) : le nœud tombait à chaque pod avec init container (CNPG…).
### Décision
- `cgroupsPerQOS: true` : le kubelet crée `/kubepods` dans la node-vm. Ces cgroups ne limitent
  rien (chaque pod est une VM) ; `start-kubelet.sh` délègue les contrôleurs cgroup v2.
- Les parts CPU sont rapportées par `ContainerStatus` (le kubelet en déduit la requête CPU).
- `pods/resize` est refusé à l'admission (`oasys-no-pod-resize`) : la mémoire d'une pod-vm est
  fixée à son démarrage et `UpdateContainerResources` n'est pas servi.
### Conséquences
Changer les ressources d'un pod revient à le recréer, comme avant l'arrivée du redimensionnement
en place.

## ADR-016 — Montages `subPath` résolus depuis le Pod
### Contexte
Le kubelet monte un `subPath` en bind dans la node-vm (`pods/<uid>/volume-subpaths/<volume>/
<conteneur>/<index>`). Ce montage ne traverse pas le partage virtiofs : la pod-vm n'y voit que le
fichier vide qui lui sert de point de montage (configurations de Mimir, Tempo, k6… vides).
### Décision
- `CreateContainer` relit le Pod dans l'API : `index` désigne le montage dans `volumeMounts` du
  conteneur, d'où le volume et le `subPath`.
- La source devient le chemin réel dans la pod-vm : `volumes/kubernetes.io~<plugin>/<volume>/
  <subPath>` (configMap, secret, projected, downwardAPI), le disque scratch (emptyDir) ou
  `kubernetes.io~csi/<pv>/mount/<subPath>` (PVC, volume lu sur la claim) ; pour ces deux
  derniers, la source est créée si besoin, comme le fait le kubelet.
- `subPathExpr` et les autres types de volume renvoient `Unimplemented` ; sans API, un montage
  `subPath` échoue (`FailedPrecondition`), le kubelet réessaie.
### Conséquences
Comme dans Kubernetes, un fichier configMap monté en `subPath` n'est pas mis à jour : la
source est le lien du volume résolu au montage.

## ADR-017 — Statistiques et métriques des pods servies par oasys-cri
### Contexte
cAdvisor tourne dans la node-vm : il ne voit que les cgroups de pod vides de la node-vm, pas les
pod-VM. `/metrics/cadvisor` n'exposait donc aucune série par conteneur (tableaux de bord CPU et
mémoire vides), et `stats/summary` prenait CPU et mémoire chez cAdvisor (zéro).
### Décision
- Le kubelet active la porte `PodAndContainerStatsFromCRI` (alpha depuis 1.23) : `stats/summary`
  vient de `ListPodSandboxStats`/`ListContainerStats`, `/metrics/cadvisor` de
  `ListMetricDescriptors`/`ListPodSandboxMetrics`.
- oasys-cri publie, à partir de `VmStats` (vmd) : `container_cpu_usage_seconds_total`,
  `container_memory_usage_bytes`, `container_memory_working_set_bytes`,
  `container_spec_memory_limit_bytes` (libellés `container`, `id`, `image`, `namespace`, `pod`),
  et le réseau du pod (`container_network_{receive,transmit}_bytes_total`, `interface=eth0`).
- La VM entière porte `container=""`, comme le cgroup de pod chez cAdvisor : les requêtes
  usuelles `container!=""` ne comptent que les conteneurs.
### Conséquences
L'API CRI ne transporte que des entiers : le temps CPU est en secondes entières (comme chez
containerd), `rate()` est grossier pour un conteneur presque inactif. Les descripteurs sont lus
une fois au démarrage du kubelet.

## ADR-018 — Mémoire inutilisée des VM Linux rendue à macOS
### Contexte
Linux peut libérer une page sans que l'empreinte du processus XPC baisse. Après une compilation,
un pod limité à 6 Gio gardait 6 Gio sur le Mac pour moins de 0,5 Gio utiles. Une autre compilation
peut aussi toucher de nouvelles pages pour son cache de fichiers et augmenter le pic côté Mac.
### Décision
- Chaque VM Linux reçoit un ballon virtio (extension `VZInstanceExtension` de Containerization).
  Le démon attend 5 s entre deux balayages. Il traite une VM à la fois et évite de contacter
  l'agent si l'empreinte est trop petite ou si la VM est en période de repos.
- Il faut deux relevés complets du même processus XPC et des mêmes conteneurs. La mémoire utile
  est la somme, par conteneur, de l'usage moins le cache de fichiers inactif. On réserve toujours
  192 Mio au système. Une réinitialisation des compteurs ou 16 384 pages de fichiers relues après
  éviction (64 Mio sur le noyau Oasys) empêchent l'intervention.
- En dessous d'un cœur moyen, la croissance de la mémoire utile ne doit pas dépasser 64 Mio.
  On garde en plus 1/8 de la mémoire configurée. L'écart entre empreinte et cible doit atteindre
  256 Mio. La demande s'arrête à la cible ou après 3 s sans progrès significatif.
- À partir d'un cœur, il faut au moins 512 Mio de cache inactif. On garde le plus grand des deux
  relevés de mémoire utile et une réserve de 1/4 de la VM (minimum 768 Mio). On peut conserver
  jusqu'à la moitié de cette réserve en cache supplémentaire si l'écart reste d'au moins 512 Mio.
  Une croissance supérieure à la moitié de la réserve empêche l'intervention. Pendant le travail,
  stabiliser l'empreinte limite le pic. Le démon relâche le ballon si la VM devient calme
  (moins de 200 ms de CPU sur une fenêtre de 2 s).
- Pendant au plus 20 s, le démon vérifie les cgroups toutes les 100 ms sur la même connexion.
  Il rétablit la cible initiale si la mémoire utile dépasse sa marge (demi-réserve), si les relectures
  atteignent le seuil, si un conteneur change, en cas d'erreur ou d'annulation. Une tâche indépendante
  rétablit aussi la cible après 190 ms sans nouveau relevé, même si l'agent ne répond plus.
- La VM active est laissée au repos 60 s après la demande. Pour une VM calme, le repos est de
  10 min si l'empreinte a baissé d'au moins 128 Mio, sinon 1 h. Deux nouveaux relevés sont ensuite
  requis.
- `--memory-reclaim-idle-only` exclut les VM actives. `--memory-reclaim-interval 0` désactive la récupération.
### Conséquences
- Le journal indique l'empreinte XPC observée avant et après la demande, la cible et le motif d'arrêt.
  Sur macOS 27.3.1, des pages peuvent être réutilisables sans baisse de cette empreinte.
  Le [banc d'essai](../../tools/balloon-repro/README.md) distingue les compteurs Linux, le pic sur
  toute la charge et la mémoire encore comptabilisée après le dégonflement.
- Limiter le cache peut rallonger les écritures et les relectures. Une hausse brutale de la demande
  peut aussi attendre le dégonflement effectif du ballon dans Linux.
- Le cache actif compte comme utile car l'API de vminitd ne le distingue pas de la mémoire partagée,
  dont dépend PostgreSQL.
- Le processus d'une VM est reconnu par son chemin : `proc_name` tronque son nom à 31 caractères, si
  bien que l'empreinte et l'énergie des pods n'étaient jamais mesurées.

## ADR-019 — Disques de données des VM d'infrastructure : démontés à l'arrêt, vérifiés au démarrage
### Contexte
Le 2026-12-16, le nœud restait `NotReady` : ext4 du kubelet abîmé (« structure needs cleaning »).
La base kine avait aussi des blocs utilisés notés libres, donc réattribuables. Cause reproduite :
`StopVm` faisait un `sync` puis coupait la VM, disques encore montés et processus en train
d'écrire. Les disques étaient créés sans journal, et un ext4 sans journal jamais démonté reste
« not clean » d'un démarrage à l'autre : les écarts s'accumulaient sans que rien ne les vérifie.
### Décision
- **Arrêt** : pour une VM qui a des disques de données, oasys-vmd envoie SIGTERM à tous ses
  processus, SIGKILL à mi-délai, et démonte les disques avant de couper la VM. L'`umount` de
  vminitd répond « réussi » même s'il abandonne sur `EBUSY` : seul le superbloc, relu dans l'image
  côté hôte, prouve le démontage. SIGTERM sur oasys-vmd arrête d'abord ses VM de la même façon, et
  `oasys cri down` commence par les VM d'infrastructure.
- **Démarrage** : `MountRootfs` d'un disque `oasys-data-*` lance `e2fsck -p` (disque d'outils)
  avant le montage. Une réparation qui demande une décision (code ≥ 4) ou un `e2fsck` absent
  refuse le montage ; `oasys cri up` supprime alors la VM, et l'essai suivant redonne la cause.
- **Journal** : `tune2fs -J size=64` l'ajoute au premier montage, aux disques neufs comme à ceux
  créés avant cette décision. Un arrêt brutal (hibernation, coupure) se répare par rejeu.
- Pas de `e2fsck -y` automatique : il peut détacher ou supprimer des fichiers de la base.
### Conséquences
Les VM d'infrastructure ont besoin du disque d'outils : son image est lue avant le control plane.
Les disques scratch et racines, jetables, ne sont ni vérifiés ni démontés. Tests :
`crates/oasys-vmd-client/tests/data_disks.rs` (VM réelles, `oasys-vmd --no-network`).
