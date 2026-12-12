# Oasys

Oasys est un environnement de développement local **sans Docker** pour macOS
Apple Silicon. Il crée une plateforme Kubernetes, les services de développement
et les routes HTTPS locales en s'appuyant sur `apple/container`,
`Virtualization.framework` et APFS.

Il propose deux chemins d'exécution complémentaires :

- **Kubernetes `apple/container` + Cilium** pour un cluster de développement
  classique, des namespaces de projet isolés et la plateforme partagée ;
- **Oasys CRI** pour un cluster local où chaque `PodSandbox` est une micro-VM
  Apple. Ce runtime permet notamment les pods Linux, macOS, Windows et, de
  manière explicitement opt-in, Darwin natif.

Ce dépôt est aujourd'hui destiné à un usage local sur macOS ; il ne remplace ni
un cluster de production ni une image de build Linux générique.

## Prérequis

- Mac Apple Silicon, macOS 26 ou ultérieur ;
- Rust `1.100.0` (sélectionné par `rust-toolchain.toml`) ;
- `apple/container`, `kubectl`, `helm` et `protoc` ; Xcode et Swift 6.2+ sont
  nécessaires pour compiler le runtime CRI ;
- un checkout frère de [LiliaDB](https://github.com/shaynlink/liliadb), utilisé
  seulement par le control plane interne :

  ```text
  development/
  ├── liliadb/
  └── oasys/
  ```

Commencez toujours par vérifier la machine :

```bash
cargo run -- doctor
```

`doctor --json` produit la même vérification sous une forme exploitable par un
script. Aucune commande ne doit utiliser le TLD `.local`, réservé à mDNS/Bonjour.

## Démarrage rapide : environnement de projet

Les commandes ci-dessous préparent la configuration et les manifestes sans
supposer qu'un cluster soit déjà démarré :

```bash
# Créer et valider un manifeste. L'exemple couvre réseau, services et workloads.
cargo run -- init --project disblock --tld oasys
cargo run -- validate --file examples/oasys.yaml

# Préparer le HTTPS et le DNS local. "trust" demande sudo hors --dry-run.
cargo run -- ca init
cargo run -- ca issue disblock.oasys --san api.disblock.oasys
cargo run -- ca trust --dry-run
cargo run -- dns setup oasys --dry-run

# Générer les manifestes et les variables de services pour le développement natif.
cargo run -- env render --file examples/oasys.yaml
cargo run -- env plan-services --file examples/oasys.yaml --write-env .env.oasys
```

`oasys.yaml` isole par défaut le namespace, le rôle PostgreSQL et les clés
Valkey du projet/environnement. `env apply` applique ensuite l'environnement,
met à jour ses routes DNS et provisionne les accès aux backends partagés.

## Choisir et démarrer un runtime

### Kubernetes `apple/container`

Ce chemin convient au cluster de développement Kubernetes standard. Il installe
Cilium et, sauf option contraire, la pile interne et le profil de plateforme
`core` : stockage local, cert-manager, PostgreSQL, Valkey, NATS, Dapr et
OpenFeature.

```bash
cargo run -- cluster plan --name oasys-dev --cpus 6 --memory 12G
cargo run -- cluster up --name oasys-dev --tld oasys
cargo run -- platform status
```

Pour examiner ce qui serait fait sans rien créer, ajoutez `--dry-run` à `cluster
up`, `env apply`, `platform install` ou `gateway pf-setup`.

### Oasys CRI : un pod, une micro-VM

Le runtime CRI est le chemin approprié lorsque la frontière d'isolation doit
être la VM du pod ou pour les runners multi-OS. Sa préparation construit des
binaires hôtes et des artefacts invités ; elle est volontairement distincte du
démarrage rapide ci-dessus.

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

Le [runbook CRI](docs/oasys-cri/RUNBOOK.md) décrit les prérequis complets, le
diagnostic, les limites des pods macOS/Windows/Darwin et la procédure de
réinitialisation. Ne lancez le runtime Darwin sans VM que pour du code de
confiance : il partage le réseau de l'hôte.

## Plateforme, routes et services locaux

Les modules de la plateforme sont dédupliqués : un backend est installé une
seule fois, puis chaque projet reçoit ses propres identifiants et permissions.

```bash
# Découvrir les composants et planifier sans installation.
oasys platform list
oasys platform plan --profile auth --profile gitops

# Installer des composants et publier leurs Ingress locales.
oasys platform install headlamp perses --tld oasys
oasys gateway routes
oasys gateway serve
```

`gateway serve` publie les routes en HTTPS sur son port configuré (8443 par
défaut). `gateway pf-setup` peut rediriger les ports 80/443 vers la gateway afin
d'utiliser des URLs sans numéro de port ; cette opération touche `pfctl` et doit
être examinée avec `--dry-run` au préalable.

Pour le développement natif, les services NATS, Kafka et OpenFeature restent
accessibles par des tunnels `kubectl` :

```bash
kubectl -n oasys-platform port-forward svc/oasys-nats 4222:4222 8222:8222
kubectl -n oasys-platform port-forward svc/oasys-kafka-kafka-bootstrap 9092:9092
kubectl -n oasys-platform port-forward svc/oasys-flagd 8013:8013
```

## Installer une infrastructure locale persistante

Pour une installation locale qui relance le registre, le cluster CRI et la
gateway à l'ouverture de session, installez une version puis les agents
`launchd` :

```bash
cargo run --release -- upgrade --ref main
export PATH="$HOME/.oasys/bin:$PATH"
oasys service install
oasys service status
```

`oasys upgrade` conserve les trois versions précédentes et `oasys upgrade
--rollback` revient à la version antérieure. Une mise à jour redémarre le
cluster et donc ses pods. Le [runbook](docs/oasys-cri/RUNBOOK.md#infra-permanente-launchd)
explique aussi la signature stable recommandée pour éviter de redemander
l'autorisation macOS « Réseau local » après chaque mise à jour.

## Connexion SSO

Dex, Pocket ID et oauth2-proxy permettent une même session pour les sites
Oasys, la CLI et `kubectl`. Après l'installation des modules d'authentification :

```bash
oasys login
oasys auth whoami
export KUBECONFIG=~/.oasys/auth/kubeconfig
```

L'accès « Cet appareil » repose sur un certificat client : `oasys device enroll
--email <adresse>`. L'administrateur associe ensuite l'identité à un rôle avec
`oasys auth grant <adresse>`. Les flux, la durée de session et les implications
de révocation sont détaillés dans la [section SSO du runbook](docs/oasys-cri/RUNBOOK.md#connexion-sso).

## Repères dans la documentation

| Document | Contenu |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | composants, isolation réseau, plateforme, CA et deux runtimes |
| [Runbook CRI](docs/oasys-cri/RUNBOOK.md) | installation, exploitation, SSO, runners et pods multi-OS |
| [Décisions CRI](docs/oasys-cri/DECISIONS.md) | invariants et compromis d'architecture |
| [Blueprint CRI](docs/oasys-cri/BLUEPRINT.md) | plan de mise en œuvre et critères de validation historiques |
| [Exemple de manifeste](examples/oasys.yaml) | configuration complète d'un projet |

L'état de contrôle interne est stocké dans `~/.oasys/state/oasys.lilia`. Il ne
contient pas les données applicatives : celles-ci restent dans les backends
provisionnés pour le projet. Utilisez `oasys state status`, `oasys state audit`
et `oasys state backup <destination>` pour l'inspecter et le sauvegarder.
