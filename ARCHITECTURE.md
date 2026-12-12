# Oasys — Architecture technique

> Environnement de développement local sans Docker pour macOS Apple Silicon.
> Oasys peut piloter un cluster `apple/container` + Cilium ou son propre runtime
> Kubernetes CRI, où la frontière d'exécution est la micro-VM du pod.

## 1. Principes de conception

1. **Pas de daemon Docker.** Oasys utilise `apple/container`,
   `Virtualization.framework`, APFS et des processus macOS. Les images, caches
   et rootfs exploitent `clonefile` pour éviter les copies physiques inutiles.
2. **Deux chemins Kubernetes explicites.** `cluster up` pilote le Kubernetes
   fourni par `apple/container` avec Cilium. `cri up` démarre le runtime Oasys,
   qui sert l'API CRI v1 au kubelet et crée une micro-VM par `PodSandbox`.
   Les deux chemins ne doivent pas être confondus dans un même guide d'exploitation.
3. **Isolation par défaut.** Les environnements de projet ont un namespace,
   des NetworkPolicies, des credentials et des préfixes de messagerie distincts.
   Les ouvertures inter-namespace et vers l'hôte sont déclaratives, jamais
   implicites.
4. **Un domaine local, pas `.local`.** Un TLD dédié (par défaut `.oasys`) est
   servi par le resolver macOS, le DNS Oasys et les réécritures CoreDNS. `.local`
   est rejeté afin de ne pas interférer avec mDNS/Bonjour.
5. **HTTPS et identité locaux.** Une CA ECDSA locale est approuvée par macOS,
   distribuée aux workloads et utilisée par la gateway. Dex, Pocket ID,
   certificats d'appareil et oauth2-proxy fournissent le SSO optionnel.
6. **Backends uniques, consommateurs séparés.** PostgreSQL, Valkey, le registre
   OCI, l'observabilité et les autres composants de plateforme sont installés
   une fois. Chaque projet reçoit un rôle, un secret, un préfixe et des règles
   réseau propres.
7. **État local contrôlable.** LiliaDB ne sert qu'au control plane Oasys
   (DNS, bindings, audit et métadonnées) dans `~/.oasys/state/oasys.lilia` ;
   les données applicatives restent dans les services du projet.

## 2. Les deux topologies d'exécution

### 2.1 Kubernetes `apple/container`

Ce chemin est adapté au développement Kubernetes classique et aux environnements
rendus depuis `oasys.yaml`.

```text
macOS
├── oasys CLI : manifestes, CA, DNS, gateway, cache et control plane LiliaDB
├── apple/container → Virtualization.framework
│   └── container k8s + Cilium
│       ├── kube-system
│       ├── oasys-platform       (backends partagés)
│       ├── oasys-observability  (métriques, logs, traces)
│       └── <projet>-<environnement>
└── gateway : HTTPS local, DNS et port-forwards vers les Ingress
```

`cluster up` peut installer la pile interne et le profil `core` de la plateforme.
`--skip-internal-stack` et `--skip-platform` permettent de dissocier ces deux
étapes pour les opérations contrôlées.

### 2.2 Oasys CRI

Le runtime CRI est une autre implémentation Kubernetes locale. Le kubelet reste
le kubelet officiel ; Oasys implémente la couche CRI et ne modifie pas Kubernetes.

```text
macOS
├── oasys-vmd (Swift)       : propriétaire des VM et du réseau vmnet
├── oasys-cri (Rust)        : RuntimeService et ImageService CRI v1
├── oasys-csi (Rust)        : volumes APFS, clones et snapshots
├── control-plane-vm        : API server, scheduler, controller-manager, kine
├── node-vm                 : kubelet et relais vers le socket CRI
└── pod-vm × N              : une VM par PodSandbox
```

Un pod Linux peut contenir plusieurs conteneurs partageant la VM, le réseau et
les volumes. Les runtimes macOS et Windows n'acceptent qu'un conteneur par pod
et ont des restrictions supplémentaires ; le runtime Darwin s'exécute sur
l'hôte et n'est donc réservé qu'à du code de confiance. Les invariants, les
limitations CRI et les décisions de sécurité sont dans
[la documentation CRI](docs/oasys-cri/DECISIONS.md).

## 3. Isolation réseau et environnement

Chaque projet déclare sa politique dans `oasys.yaml` :

| Élément | Règle |
| --- | --- |
| `network.mode: strict` | deny ingress/egress, sauf DNS et dépendances explicitement déclarées |
| `inter_namespaces` | ouverture ciblée vers un namespace, des labels et des ports donnés |
| `local` | exposition explicite vers `127.0.0.1` pour le développement macOS |
| projet/environnement | namespace, base PostgreSQL, rôle SQL, utilisateur Valkey et préfixes NATS/Kafka propres |

Sur le chemin `apple/container`, Cilium applique les règles Kubernetes/Cilium.
Sur le chemin CRI, les adresses du CIDR pod et les règles nftables sont gérées
par `oasys-net` et appliquées à la VM du pod. Une politique est une frontière
entre pods Linux ; elle ne transforme pas le runtime Darwin en sandbox.

## 4. DNS, certificats et gateway

1. `oasys dns setup <tld>` crée `/etc/resolver/<tld>` pour diriger le TLD vers
   le resolver local, qui écoute normalement sur `127.0.0.1:15353`.
2. `oasys ca init` crée la CA locale ECDSA P-256. `oasys ca trust` l'installe
   dans le trousseau système macOS et les manifestes l'injectent dans les
   workloads sous la forme attendue par les runtimes.
3. `oasys gateway serve` termine TLS, résout les routes Ingress et maintient les
   port-forwards nécessaires. Par défaut, HTTPS est servi sur 8443 ;
   `gateway pf-setup` peut configurer la redirection locale 80/443.
4. Dex est exposé en `https://dex.<tld>/dex`. Les pods utilisent une réécriture
   CoreDNS vers le service Dex lorsque le module est installé, pour que
   l'issuer soit identique depuis le navigateur et le cluster.

Le resolver et la gateway enregistrent leurs opérations dans le store interne,
mais un certificat privé ou une session SSO ne doit pas être copié dans un
manifeste de projet.

## 5. Plateforme partagée

La plateforme résout les dépendances de ses composants en graphe topologique et
évite de réinstaller un backend déjà présent. Les values Helm sont générées
localement et les manifestes Oasys sont appliqués avec Server-Side Apply.

| Backend | Isolation consommateur |
| --- | --- |
| PostgreSQL CloudNativePG | base et rôle par projet/environnement ; droits de schéma restreints |
| Valkey | utilisateur ACL et préfixe de clés par projet/environnement |
| NATS / Kafka | préfixes de sujets ou topics validés par projet/environnement |
| zot | registre OCI partagé, cache pull-through et push local |
| Dex / oauth2-proxy | clients et sessions SSO ; routes protégées sur annotation |
| Observabilité | Prometheus, Loki et OTLP partagés ; les workloads reçoivent leurs variables/annotations |

Avant une installation, `platform install` compare l'empreinte estimée des
nouveaux modules à la mémoire disponible sur les nœuds et garde une marge de
768 MiB, sauf avec `--ignore-budget`.

## 6. État, persistance et exploitation

LiliaDB évite la dépendance circulaire consistant à devoir démarrer PostgreSQL
avant le CLI. Il conserve les collections internes suivantes :

- `dns_records` : enregistrements locaux ;
- `service_bindings`, `platform_meta` et `platform_secrets` : métadonnées et
  credentials générés pour la plateforme ;
- `environments` : environnements rendus ou appliqués ;
- `audit_log` : opérations du control plane.

`state status`, `state audit` et `state backup` permettent de vérifier et
sauvegarder cet état. Une installation persistante place le registre, le cluster
CRI et la gateway sous la supervision d'agents `launchd` de session ; le détail
de récupération après hibernation, des signatures macOS et de la mise à jour
est dans le [runbook](docs/oasys-cri/RUNBOOK.md#infra-permanente-launchd).

## 7. Surface CLI

| Domaine | Commandes principales |
| --- | --- |
| Diagnostic et configuration | `doctor`, `init`, `validate`, `ca`, `dns`, `state` |
| Cluster `apple/container` | `cluster`, `network`, `env`, `cache` |
| Plateforme et exposition | `platform`, `stack`, `grafana`, `gateway` |
| Identité | `login`, `auth`, `device` |
| Runtime micro-VM | `cri`, `service`, `upgrade`, `vm image` |

Exécutez `oasys <commande> --help` pour le contrat exact d'une version donnée.
Le [README](README.md) fournit les parcours d'entrée, et le
[runbook CRI](docs/oasys-cri/RUNBOOK.md) les procédures à impact opérationnel.
