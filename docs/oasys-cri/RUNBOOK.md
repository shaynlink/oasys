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
| Tout, en direct | `oasys watch` (état, métriques, journaux, notifications d'erreur) |
| Démons hôtes | `~/.oasys/cri/logs/{oasys-vmd,oasys-cri,oasys-csi}.log` |
| Control plane, kubelet | `~/.oasys/cri/logs/{oasys-cp,oasys-node}.log` |
| Conteneurs | `~/.oasys/cri/pod-logs/<ns>_<pod>_<uid>/` (format CRI) |
| Boot des VM | `~/.oasys/cri/vmd/` (un dossier par VM) |
| État | `oasys cri status` (démons, VM, nœud, pods) |
| CRI direct | `crictl -r unix://$HOME/.oasys/cri/run/cri.sock pods` |
| Métriques | `curl 127.0.0.1:9465/metrics` |
| eBPF d'un pod | annotation `oasys.dev/ebpf: gadget`, puis `ig` contre `tcp://<ip-du-pod>:7474` |

`oasys watch` garde un panneau d'état en bas du terminal (API, nœud, pods, démons, CPU/RAM) et fait
défiler les journaux au-dessus. Les journaux sont lus sur le disque du Mac : ils continuent quand
l'API est injoignable. Une notification macOS part quand un démon ou agent s'arrête, quand l'API ou
le nœud tombe, quand un pod échoue ou redémarre, et sur chaque nouvelle erreur des journaux (une même
erreur n'est pas répétée avant 10 min, les rafales sont regroupées).
```bash
oasys watch                             # tout, à partir du niveau info
oasys watch --level error               # erreurs seulement
oasys watch -n oasys-auth -s dex        # un namespace, une source
oasys watch --level debug --no-notify   # avec le détail du kubelet, sans notification
```

Pannes courantes :
- **`oasys-vmd` quitte au démarrage** : binaire non signé avec l'entitlement de virtualisation
  (`codesign -d --entitlements - ~/.oasys/bin/oasys-vmd`).
- **Pod bloqué en `ContainerCreating`** : téléchargement en cours dans `RunPodSandbox`
  (journal d'oasys-cri) ; conteneur hors plan initial → événement `FailedPrecondition` (ADR-003).
- **Service injoignable depuis un pod** : vérifier `oasys-cri.log` (« ruleset ») ; le disque
  d'outils doit exister (`--tools`).
- **Volume vide côté pod** : le lien `…/volumes/kubernetes.io~csi/<pv>/mount` doit pointer vers
  `/var/lib/oasys/volumes/<pv>` (ADR-007).
- **`vmnet_network_create: … 1001`** dans `oasys-vmd.log` : macOS n'a pas encore libéré le
  réseau 10.244.0.0/16 de l'oasys-vmd précédent. D'ordinaire c'est l'affaire de quelques
  secondes. L'agent de cluster réessaie toutes les 30 s ; après trois échecs vmnet consécutifs,
  il conserve un diagnostic et tente de relancer `InternetSharing`.

  **Contournement immédiat :** lancer cette commande depuis le terminal du compte macOS qui
  exécute Oasys (sans préfixer toute la commande par `sudo`). Elle demande le mot de passe une
  seule fois pour arrêter `InternetSharing`, puis redémarre proprement les micro-VM et attend
  l'API Kubernetes et le nœud :
  ```bash
  ~/.oasys/bin/oasys cri recover-network
  ```

  Ne pas lancer Oasys ni l'agent `dev.oasys.cluster` en root : ils appartiennent à la session
  graphique du compte courant, à son trousseau et à `~/.oasys`. Un simple `sudo -v` n'est pas un
  workaround fiable non plus : son cache est temporaire et l'agent launchd n'a pas de terminal.

  **Automatisation opt-in :** un agent launchd ne peut jamais afficher une demande de mot de
  passe. La récupération automatique n'est donc active que si l'autorisation sudo *exactement
  limitée* ci-dessous a été ajoutée. Sinon, l'agent consigne une erreur actionnable et continue
  ses essais sans modifier macOS :
  ```bash
  sudo visudo -f /etc/sudoers.d/oasys-vmnet
  # Remplacer <macos-user> par le compte qui exécute oasys :
  <macos-user> ALL=(root) NOPASSWD: /usr/bin/killall InternetSharing
  ```
  L'autorisation se limite aux arguments exacts de `killall` ; elle ne donne pas de droits root
  aux autres commandes Oasys. `InternetSharing` est relancé par launchd, ce qui est compatible
  avec SIP.
  Pour inspecter l'action sans modifier macOS : `oasys cri recover-network --dry-run`.
- **`The storage device attachment is invalid.`** : une micro-VM précédente a laissé son helper
  Apple Virtualization ouvert. À l'arrêt normal, Oasys supprime les VM, arrête les démons puis
  termine seulement les helpers orphelins (PPID 1) qui tiennent un `.ext4` sous
  `~/.oasys/cri/infra`. Après un crash, le superviseur détecte cette erreur, effectue ce même
  nettoyage et recrée le cluster. Les volumes, la base kine et les images ne sont jamais effacés.

### Mémoire des pod-VM
Le ballon virtio des VM Linux peut limiter le pic d'empreinte des compilations (ADR-018).
Pour consulter la cible, les empreintes XPC observées et la cause de l'arrêt, utiliser le journal du démon.

```bash
grep 'ballon de ' ~/.oasys/cri/logs/oasys-vmd.log
```

`growth` indique une hausse de mémoire utile et `refaults` des relectures de fichiers évincés.
`timeout` indique un relevé tardif, `unavailable` une mesure invalide ou un changement de conteneurs.
Dans ces cas, le démon redonne immédiatement à la VM sa cible initiale. Un `plateau` avec une
empreinte inchangée est possible même si Linux a gonflé le ballon. Pour vérifier ce point,
utiliser le [banc d'essai isolé](../../tools/balloon-repro/README.md).

Pour les charges sensibles à la latence des écritures, lancer `oasys-vmd` avec
`--memory-reclaim-idle-only`. Ajouter `--memory-reclaim-interval 30` pour retrouver l'ancienne
cadence. La valeur par défaut est 5 s. La valeur 0 désactive toute récupération.

## Disque de données abîmé
La base kine (`oasys-cp-kine.ext4`) et l'état du kubelet (`oasys-node-kubelet.ext4`) sont des
disques ext4 dans `~/.oasys/cri/infra/data/`. À chaque démarrage, oasys-vmd les vérifie avec
`e2fsck -p` avant de les monter (ADR-019) :
- réparé : le cluster démarre, `oasys-vmd.log` indique « disque … réparé par e2fsck » ;
- non réparable sans décision : la VM n'est pas lancée et `oasys cri up` (ou
  `~/.oasys/logs/cluster.log`) affiche « disque … non monté : e2fsck -p n'a pas pu… », à chaque essai ;
- `e2fsck n'a pas pu être lancé` : image d'outils trop ancienne, lancer `guest/build-images.sh`.

« encore monté à l'arrêt » dans `oasys-vmd.log` : le démontage n'a pas abouti dans le délai ; le
disque est vérifié au démarrage suivant, rien à faire.

Réparer à la main :
1. Arrêter le cluster, sans quoi e2fsck et la VM écriraient en même temps :
   ```bash
   oasys service uninstall      # si installé : retire les agents, garde l'état et les options
   oasys cri down
   oasys cri status             # oasys-vmd doit être « arrêté »
   ```
2. Copier les disques (clones APFS, instantanés et sans espace supplémentaire) :
   ```bash
   cp -cR ~/.oasys/cri/infra/data ~/.oasys/cri/infra/backup-$(date +%F-%H%M)
   ```
3. Réparer le disque nommé dans le message, puis vérifier (le second passage doit finir sans erreur) :
   ```bash
   brew install e2fsprogs
   fsck="$(brew --prefix e2fsprogs)/sbin/e2fsck"
   "$fsck" -fy ~/.oasys/cri/infra/data/oasys-cp-kine.ext4
   "$fsck" -fn ~/.oasys/cri/infra/data/oasys-cp-kine.ext4
   ```
   Pour la base kine, contrôler aussi SQLite, sur une copie extraite du disque :
   ```bash
   debugfs="$(brew --prefix e2fsprogs)/sbin/debugfs"
   out="$(mktemp -d)"
   "$debugfs" -R "rdump / $out" ~/.oasys/cri/infra/data/oasys-cp-kine.ext4
   sqlite3 "$out/state.db" "PRAGMA integrity_check"           # ok
   rm -r "$out"                                               # contient les Secrets du cluster
   ```
4. Relancer : `oasys service reload` (réinstalle les agents avec leurs options), ou
   `oasys cri up` sans agents.

Si la réparation échoue :
- `oasys-node-kubelet.ext4` ne contient que l'état local du kubelet : le déplacer hors de `data/`,
  un disque vide est recréé au démarrage ;
- `oasys-cp-kine.ext4` **est** l'état du cluster (objets Kubernetes, Secrets) : reprendre une copie
  saine. Sans lui, le cluster repart vide.

## Infra permanente (launchd)
Registre, cluster et gateway tournent en agents launchd de ta session : relancés s'ils tombent,
redémarrés à l'ouverture de session. Un quatrième agent y relance les applications du moteur natif.
Avec FileVault, rien ne tourne avant le déverrouillage.
Une hibernation du Mac (batterie vide) arrête les VM : oasys-vmd les voit arrêtées et
`oasys cri run` redémarre tout le cluster (journal : « VM d'infrastructure arrêtée »). Les pods
de Job (`restartPolicy: Never`) dont la VM a disparu restent bloqués : les supprimer, le Job les
recrée.

Quand macOS tue la VM d'un seul pod, oasys-cri le voit en 10 s et passe son sandbox à NOTREADY : le
kubelet recrée le pod. Ses emptyDir repartent vides, comme après toute recréation du sandbox.

1. Mac toujours éveillé, relancé après une coupure de courant :
   ```bash
   sudo pmset -a sleep 0 autorestart 1 womp 1
   ```
2. Première version (compile depuis git, ~15 min ; `--repo` accepte un chemin local) :
   ```bash
   cargo run --release -- upgrade --ref main
   export PATH="$HOME/.oasys/bin:$PATH"            # à mettre dans ~/.zshrc
   ```
   Noyau et initfs sont construits ici ; les images invitées attendent le registre.
3. Agents (télécharge zot v2.1.24, vérifié par SHA-256, puis construit les images invitées) :
   ```bash
   oasys service install --cluster [--enable-darwin-runtime]
   oasys service status
   ```
   | Agent | Rôle | Journal |
   |---|---|---|
   | `dev.oasys.registry` | zot natif `127.0.0.1:5050` (images invitées, cache pull-through) | `~/.oasys/logs/registry.log` |
   | `dev.oasys.cluster` | seulement avec `--cluster` ; `oasys cri run` : démarre le cluster, le relance, l'arrête sur SIGTERM | `~/.oasys/logs/cluster.log` |
   | `dev.oasys.gateway` | `oasys gateway serve` : HTTPS et DNS des UI | `~/.oasys/logs/gateway.log` |
   | `dev.oasys.native` | `oasys native up`, une fois par ouverture de session : relance les applications natives | `~/.oasys/logs/native.log` |
   `oasys service install --no-cluster` arrête le cluster et retire son agent, sans toucher à son
   état. Sans l'une de ces options, le choix précédent est conservé.
4. Plateforme : `oasys platform install --profile core …` (avec `KUBECONFIG=~/.oasys/cri/kubeconfig`).

### Mettre à jour
```bash
oasys upgrade                 # dernière version de main ; --ref <tag|branche|commit>
oasys upgrade --rollback      # version précédente
```
`upgrade` compile la version dans `~/.oasys/releases/<commit>`, reconstruit seulement les
artefacts invités dont les sources ont changé, la copie dans `~/.oasys/bin`, recharge les agents (le
cluster redémarre : **tous les pods redémarrent** ; les applications natives continuent), puis `oasys platform upgrade` réapplique les
modules installés. Trois versions anciennes sont gardées.

### Autorisation « Réseau local » (signature stable)
oasys-cri, oasys-csi et la gateway joignent l'API et les pods sur 10.244.0.0/16 : macOS demande
l'autorisation « Réseau local » (fenêtre système). Signés ad hoc, les binaires changent
d'identité à chaque compilation, et chaque `oasys upgrade` la redemande. Tant qu'elle n'est pas
accordée, oasys-cri ne lit plus l'API (`client error (Connect)` dans `oasys-cri.log`) et les
nouveaux pods restent en `ContainerCreating` (le kubelet réessaie).
Une fois pour toutes :
1. Trousseau d'accès → Assistant de certification → Créer un certificat… : nom `oasys local`,
   type d'identité « Racine auto-signée », type de certificat « Signature de code ».
2. `oasys upgrade --codesign-identity "oasys local" …` (identité mémorisée pour les suivantes ;
   au premier `codesign`, répondre « Toujours autoriser » à l'accès à la clé).
3. Accepter « Réseau local » pour `oasys` (le programme lancé par launchd ; ses démons en
   héritent).

macOS enregistre aussi l'autorisation par chemin réel du programme : `~/.oasys/bin` est donc un
vrai dossier, dont `upgrade` remplace les fichiers, et non un lien vers `releases/<commit>`.
Si l'autorisation manque : Réglages Système → Confidentialité et sécurité → Réseau local.

oasys-vmd reste signé ad hoc : InternetSharing refuse de créer le réseau `oasys-pods` à un
binaire signé par un certificat auto-signé non approuvé (`vmnet_network_create` → 1001,
« audit token not properly signed » dans `log show --predicate 'process == "InternetSharing"'`).
Il n'a pas besoin de « Réseau local » : il joint les VM par vsock.

## Connexion (SSO)
Dex (`https://dex.oasys/dex`) authentifie les sites, la CLI et kubectl, de trois façons :
- **passkey / Touch ID** (Pocket ID) : `oasys platform install dex`, puis créer son compte et sa
  passkey sur `https://id.oasys` ;
- **« Cet appareil »** (certificat client) : `oasys device enroll --email <adresse>`, puis lancer
  les commandes `security` affichées et redémarrer le navigateur (⌘Q). `oasys device list` et `oasys device revoke <nom>` ;
- **compte local** de secours de Dex.

Sites : `oasys platform install oauth2-proxy`. Le gateway protège les Ingress annotés
`oasys.dev/auth: sso` ; sans oauth2-proxy ils répondent 503. OTLP et Faro restent ouverts.
Une connexion vaut pour tous les sites : Dex garde une session de 24 h au plus (8 h sans usage).
Révoquer un appareil empêche ses nouvelles connexions, pas les sessions déjà ouvertes.

CLI et kubectl (device code) :
```bash
oasys login                                   # code à confirmer dans le navigateur
oasys auth grant <adresse>                    # une fois : ClusterRole (défaut cluster-admin)
export KUBECONFIG=~/.oasys/auth/kubeconfig    # jetons fournis par `oasys auth token`
```
Le jeton dure 24 h. Dex ne le renouvelle pas pour « Cet appareil » : un nouveau code est alors demandé
(dans un script, la commande échoue et il faut relancer `oasys login`).
`oasys auth whoami` affiche l'identité, `oasys auth logout` supprime la session. Le kubeconfig
admin (`~/.oasys/cri/kubeconfig`, certificat client) reste valable si Dex est en panne.

L'apiserver lit l'issuer dans `~/.oasys/cri/cp/authentication-config.yaml`, rechargé à chaud, et
joint Dex par le gateway, qui écoute aussi sur 10.244.0.1:8443 pour la seule VM du control plane.

## Docker-in-Docker
Un conteneur privilégié l'est dans sa pod-VM seulement (ADR-008) :
```yaml
spec:
  runtimeClassName: oasys
  containers:
    - name: dind
      image: docker:dind
      securityContext: { privileged: true }
      volumeMounts: [{ name: docker, mountPath: /var/lib/docker }]
  volumes: [{ name: docker, emptyDir: {} }]   # disque ext4 local de la VM (ADR-009)
```
Taille du disque des emptyDir : annotation de pod `oasys.dev/scratch-size: 40Gi` (20 Gio par
défaut, fichier creux).

## Runners GitHub Actions (ARC)
1. Crée le Secret toi-même dans le namespace du projet (`<project>-<environment>`) : GitHub App
   (recommandé : `github_app_id`, `github_app_installation_id`, `github_app_private_key`) ou
   PAT (`github_token`). Oasys ne saisit jamais ce secret, il le référence.
2. Déclare les runners dans `oasys.yaml` (voir `examples/oasys.yaml`, section `ci.runners`) ;
   modes `linux-dind`, `linux-kubernetes`, `macos`, `windows`, `darwin`.
3. `oasys apply -f oasys.yaml` installe le contrôleur ARC (namespace `arc-systems`) puis
   une scale set par runner (`runs-on: <name>`).
- **Dépôt public** : exige l'approbation des workflows des forks (Settings → Actions →
  « Require approval for all outside collaborators ») ; un fork pourrait sinon exécuter du
  code sur ton Mac.
- Les runners doivent joindre `github.com` : la politique d'egress du projet doit l'autoriser.

## Pods macOS
1. Image « oasys-ready » (une fois ; `sudo` demandé pour poser l'agent en root:wheel) :
   ```bash
   cargo build --release -p oasys-guest-agent
   oasys vm image build macos --from ghcr.io/cirruslabs/macos-tahoe-base:latest
   ```
2. Pod : `runtimeClassName: oasys-macos`, image `127.0.0.1:5050/oasys/macos-tahoe:oasys`,
   `resources.limits: {oasys.dev/macos-vm: 1}`. Deux pods macOS au plus (licence).
- Pas de volumes du kubelet ni de conteneur d'init (ADR-010). Journal de l'agent dans la VM :
  `/var/log/oasys-guest-agent.log`.

## Pods Windows
1. Prérequis : `brew install qemu swtpm` (vérifier avec `oasys doctor`), une ISO Windows 11
   ARM64 et l'ISO virtio-win, fournies par toi.
2. Agent Windows : `cargo xwin build --release -p oasys-guest-agent --target
   aarch64-pc-windows-msvc` (cargo-xwin télécharge le CRT et le SDK Microsoft : leur licence
   est à accepter par toi).
3. Image dorée (≈ 30–60 min, sans écran ; journal série dans `~/.oasys/vm/images/windows-*/`) :
   ```bash
   oasys vm image build windows --iso ~/Downloads/Win11_ARM64.iso --drivers ~/Downloads/virtio-win.iso
   ```
4. Pod : `runtimeClassName: oasys-windows`, image `127.0.0.1:5050/oasys/windows-11:arm64`,
   `resources.limits: {oasys.dev/windows-vm: 1}` (`oasys-cri --windows-vms N`, 2 par défaut).
- Services TCP joignables par leur ClusterIP, DNS du cluster ; NetworkPolicy non appliquées.

## Runtime Darwin (sans VM)
1. `oasys cri up --enable-darwin-runtime` (RuntimeClass `oasys-darwin`).
2. Recommandé : un utilisateur dédié, puis `--darwin-run-as _oasysdarwin` :
   ```bash
   sudo dscl . -create /Users/_oasysdarwin
   sudo dscl . -create /Users/_oasysdarwin UniqueID 450
   sudo dscl . -create /Users/_oasysdarwin PrimaryGroupID 20
   sudo dscl . -create /Users/_oasysdarwin UserShell /usr/bin/false
   sudo dscl . -create /Users/_oasysdarwin NFSHomeDirectory /var/empty
   sudo dscl . -create /Users/_oasysdarwin IsHidden 1
   echo "$USER ALL=(_oasysdarwin) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/oasys-darwin
   sudo chmod 440 /etc/sudoers.d/oasys-darwin
   ```
- Réseau de l'hôte : l'IP du pod est la passerelle, les ports ne sont pas isolés. Réservé à du
  code de confiance (ADR-012).
