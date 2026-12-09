# Oasys — Architecture Technique

> Orchestrateur de développement local sans Docker, conçu pour macOS et Apple Silicon (M3 Max), pilotant `apple/container` (`Virtualization.framework`) et Kubernetes + Cilium.

---

## 1. Objectifs et contraintes de conception

Oasys remplace Docker Desktop par une pile native macOS / Apple Silicon articulée autour de 6 piliers :

1. **Zéro Docker :** exécution exclusive sur `/usr/local/bin/container` (`Virtualization.framework`, micro-VMs Linux ARM64 natives) et processus hôtes macOS pour exploiter directement les cœurs CPU, la mémoire unifiée et l'APFS Copy-on-Write (`clonefile`).
2. **Orchestration Kubernetes + Cilium :** pilotage de `container k8s` avec Cilium (`--cni`) pour disposer d'une vraie API Kubernetes (`Namespace`, `NetworkPolicy` / `CiliumNetworkPolicy`, `Service`, `Secret`, `Gateway`/`Ingress`) et d'une isolation L3/L4/L7 stricte.
3. **Réseau configurable par projet/environnement (`strict` + `inter-namespaces` + `local`) :**
   - `strict` (défaut) : `default-deny` ingress/egress au niveau namespace (et réseaux `vmnet --internal` pour les micro-VMs standalone).
   - `inter-namespaces` : ouverture sélective vers des namespaces autorisés (ex. `oasys-platform` ou un autre service projet).
   - `local` : pont maîtrisé vers l'hôte macOS (`127.0.0.1` / `vmnet`) pour les applications exécutées en natif sur le Mac.
4. **DNS interne dédié sans `.local` :** support de TLD dédiés configurables (`.oasys` par défaut, `.test`, etc.) via `/etc/resolver/<tld>` côté macOS (avec directive `port` native vérifiée dans `man 5 resolver`, permettant un daemon DNS non-privilégié) synchronisé avec CoreDNS dans Kubernetes et `container system dns`. Le TLD `.local` est explicitement bloqué pour éviter les collisions avec mDNS/Bonjour (`mDNSResponder`).
5. **PKI / CA interne & HTTPS automatique :** Root CA locale ECDSA P-256 installée dans le Trousseau macOS (`System.keychain`) et injectée dans le cluster (`cert-manager` / Secrets) et dans les variables d'environnement des runtimes (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`).
6. **Cache de packages & Services Stateful unifiés :**
   - Registry OCI pull-through local + proxies-caches polyglottes (`npm`/`bun`, `uv`/`pip`, `GOPROXY`, `cargo`) + store partagé sur APFS.
   - Instances uniques `oasys-postgres` (CloudNativePG) et `oasys-valkey` partagées par modules et projets, avec création automatique de bases, rôles SQL, `REVOKE ALL ON SCHEMA public FROM PUBLIC`, quotas de connexions et ACL Redis strictes (`~<project>:<env>:*`).

---

## 2. Topologie globale

```text
+-----------------------------------------------------------------------+
| macOS Host (Apple M3 Max, 14 cores, 36 GB RAM, APFS CoW)              |
|                                                                       |
|  [oasys CLI / Daemon]                                                 |
|    |-- Internal Store (LiliaDB embarqué -> ~/.oasys/state/oasys.lilia)|
|    |-- DNS Server (127.0.0.1:15353) <--- /etc/resolver/{oasys,test}   |
|    |-- PKI / Root CA (~/.oasys/pki) ---> System.keychain              |
|    |-- Local Gateway / Port Bridge  ---> Apps natives sur macOS       |
|    |-- Shared Cache Store (APFS)    ---> Registry OCI + pkg proxies   |
|                                                                       |
|  [/usr/local/bin/container -> Virtualization.framework]               |
|    |-- container k8s (cluster: oasys-dev, CNI: Cilium)                |
|    |     |-- ns: kube-system      (CoreDNS, Cilium)                   |
|    |     |-- ns: oasys-platform   (Postgres CNPG, Valkey, NATS JetStream, Kafka KRaft, Dapr components, flagd) |
|    |     |-- ns: local-path-storage (StorageClass oasys-local-path requise par les PVC) |
|    |     |-- ns: cert-manager     (certificats TLS requis par OpenFeature) |
|    |     |-- ns: cnpg-system      (CloudNativePG operator)            |
|    |     |-- ns: strimzi-system   (Strimzi Kafka operator)            |
|    |     |-- ns: dapr-system      (Dapr control plane)                |
|    |     |-- ns: open-feature-operator-system (OpenFeature operator)  |
|    |     |-- ns: oasys-observability (kube-state-metrics + Grafana + LGTM + Alloy/OTel/Prom/Beyla/Faro/k6) |
|    |     |-- ns: oasys-cache      (OCI cache, verdaccio, devpi, etc.) |
|    |     |-- ns: <proj>-<env>     (Workloads + NetworkPolicies)       |
|    |-- container network (vmnet)  (réseaux isolés / --internal)       |
+-----------------------------------------------------------------------+
```

---

## 3. Modèle réseau configurable (`network`)

Chaque projet déclare dans `oasys.yaml` son profil réseau, combinant les trois axes :

| Mode / Option | Effet dans Kubernetes (Cilium) | Effet en `apple/container` (`vmnet`) |
| :--- | :--- | :--- |
| `mode: strict` | `CiliumNetworkPolicy` / `NetworkPolicy` `default-deny-ingress` + `default-deny-egress` (autorise uniquement DNS `:53` et bindings déclarés) | Réseau `vmnet` dédié `--internal` (host-only, pas d'egress Internet) |
| `inter_namespaces` | Règles explicites `allow_from` / `allow_to` vers un namespace, labels et ports donnés (plus `oasys-platform` si services activés) | Bridge contrôlé / alias DNS entre réseaux autorisés |
| `local` | Exposition explicite des ports/routes vers `127.0.0.1` sur macOS + autorisation du trafic hôte -> pod pour le dev natif | Port forwarding explicite `-p 127.0.0.1:<host>:<container>` |

---

## 4. Résolution DNS (`.oasys`, `.test`, zéro `.local`)

- **Règle stricte :** `.local` est rejeté à la validation du manifeste (`oasys.yaml`) et lors de `oasys dns setup`.
- **Côté macOS :** création de `/etc/resolver/<tld>` contenant :
  ```text
  nameserver 127.0.0.1
  port 15353
  ```
- **Côté `oasys dns serve` :** serveur UDP léger sans privilèges root résolvant :
  - `<tld>` et `*.<tld>` depuis le store interne **LiliaDB** (`~/.oasys/state/oasys.lilia`, collection `dns_records`, lecture WAL concurrente sans redémarrage) vers `127.0.0.1` ou l'IP configurée.
- **Côté Kubernetes :** génération d'un bloc CoreDNS / rewrite synchronisant `<service>.<project>.<tld>` vers `<service>.<namespace>.svc.cluster.local`, permettant exactement les mêmes URLs sur le Mac et dans les pods.

---

## 5. PKI interne, CA et HTTPS

1. `oasys ca init` génère une Root CA ECDSA P-256 dans `~/.oasys/pki/root-ca.{crt,key}` (clé `0600`).
2. `oasys ca trust` installe le certificat racine dans `/Library/Keychains/System.keychain` (ou indique la commande `sudo security add-trusted-cert ...` en mode `--dry-run`).
3. `oasys ca issue <domain>` émet un certificat feuille SAN signé par la Root CA (`<domain>` + `*.<domain>`) dans `~/.oasys/pki/certs/<domain>/`.
4. Les manifestes K8s générés incluent :
   - un `Secret` TLS (`kubernetes.io/tls`) dans le namespace du projet ;
   - un `ConfigMap` `oasys-ca-bundle` et les variables d'environnement standards (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`).

---

## 6. Backends partagés (`oasys-platform`)

Aucun module ni projet ne démarre sa propre base, son propre cache, registre, IdP ou CA : chaque
backend existe **une seule fois** et ses consommateurs reçoivent un rôle, un utilisateur ACL ou un
client OIDC dédié (`src/platform_shared.rs`). Les credentials sont générés une fois et stockés dans
LiliaDB (`platform_meta/platform_secrets`).

- **PostgreSQL (`oasys-postgres`, CloudNativePG) :** un seul `Cluster` CNPG. Un `Service`
  `oasys-postgres` stable cible l'instance primaire (`cnpg.io/instanceRole: primary`), TLS servi par CNPG.
  - Modules : rôle géré (`spec.managed.roles`) + `Database` CNPG déclarative par consommateur (`dex`, `openfga`, `spire`).
  - Projets : base `db_<project>_<env>`, rôle `u_<project>_<env>` avec `CONNECTION LIMIT`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`.
- **Valkey (`oasys-valkey`) :** une instance, utilisateur `default` désactivé, fichier ACL sur PVC.
  Les utilisateurs plateforme (`oasys_admin`, `argocd`, `oauth2_proxy`) sont ré-injectés à chaque démarrage par un
  init container ; les utilisateurs projet (`ACL SETUSER u_<project>_<env> ... ~<project>:<env>:*` + `ACL SAVE`) persistent.
- **Registre OCI (`oasys-oci-cache`, zot `v2.1.24`) :** même instance pour le cache pull-through
  (docker.io, ghcr.io, quay.io, registry.k8s.io) et le push local (Shipwright, ko, pack), métriques Prometheus.
- **OIDC (Dex) :** issuer `http://dex.<tld>/dex`, joignable depuis le navigateur via la gateway hôte et depuis les pods
  grâce à une règle CoreDNS `rewrite name exact dex.<tld> dex.oasys-auth.svc.cluster.local answer auto`
  posée par kube-rs à l'installation de Dex.
- **CA :** `ClusterIssuer oasys-ca-issuer` adossé à la Root CA Oasys (déjà approuvée par macOS).
- **Observabilité :** Prometheus découvre les pods annotés `prometheus.io/*` (aucun ServiceMonitor),
  Falcosidekick pousse vers Loki, Envoy Gateway trace vers le collecteur OTLP, Perses et OpenCost lisent le Prometheus partagé.

---

## 6.1 Plateforme modulaire (profils, dépendances, budget mémoire)

`oasys platform install <modules…> [--profile <p>…]` résout un graphe de dépendances dédupliqué
(`src/platform.rs`) : dépendances explicites + fournisseurs des backends partagés, ordre
topologique, détection de cycles. Les dépendances déjà installées (release Helm `deployed` ou
workload natif présent, détectés via kube-rs) sont conservées telles quelles ; seuls les modules
explicitement demandés sont mis à jour. Les values Helm sont **générées** par module
(`src/platform_values.rs`, fichier `values.yaml` en 0600), les manifestes Oasys appliqués en
Server-Side Apply kube-rs (`fieldManager=oasys`) avant ou après le chart selon qu'ils fournissent un
prérequis (Secret, ConfigMap, `Database`) ou un CR dépendant des CRDs du chart.

Le budget est vérifié avant toute installation : somme des empreintes estimées des nouveaux modules
+ marge 768 MiB ≤ mémoire disponible des nœuds (kubelet `stats/summary`, working sets réels).

| Profil | Modules | Variante légère retenue |
| :--- | :--- | :--- |
| `core` | storage, cert-manager, postgres, valkey, nats, dapr, openfeature | local-path (pas d'OpenEBS en doublon), placement Dapr servi par le scheduler |
| `messaging` | strimzi | KRaft mono-nœud, heap 384 MiB, topic operator seul (sorti du `core`) |
| `networking` | envoy-gateway, keda | 1 proxy Envoy 48–256 MiB |
| `security` | external-secrets, kyverno, falco, spire, inspektor-gadget | Falco `modern_ebpf` sans UI ni metacollector, Kyverno sans cleanup controller, SPIRE sans OIDC discovery |
| `auth` | dex, oauth2-proxy, openfga | Dex plutôt que Keycloak, playground OpenFGA désactivé |
| `observability` | headlamp, perses | Perses provisionné par fichier (pas de sidecar) |
| `finops` | kepler, opencost | — |
| `gitops` | argo-cd, flux | Argo CD sans Redis/Dex/notifications embarqués ; Flux sans image automation |
| `build` | zot, shipwright | stratégies ko & Buildpacks |
| `testing` | microcks | image `uber` native GraalVM, sans MongoDB ni Keycloak |
| `wasm` | spinkube | — |

**Intégration projet (`oasys.yaml`) :**

- `services.nats.enabled` : expose `NATS_URL`/`NATS_SUBJECT_PREFIX` et ouvre l'egress `oasys-platform:4222`.
- `services.kafka.enabled` : expose `KAFKA_BOOTSTRAP_SERVERS`/`KAFKA_TOPIC_PREFIX` et ouvre l'egress `:9092`.
- `services.dapr.enabled` : génère les `Component` `pubsub.jetstream`/`state.jetstream` dans le namespace du projet, ajoute les annotations `dapr.io/*` aux workloads et autorise `dapr-system` (`443`, `50005`) + l'API Kubernetes.
- `services.openfeature.enabled` : génère un `FeatureFlagSource` projet référençant `oasys-platform/oasys-flags`, ajoute les annotations `openfeature.dev/*` et autorise l'egress `:8013` + l'API Kubernetes.

Les préfixes de sujets/topics sont validés (`[a-z0-9][a-z0-9._-]{0,99}`) et par défaut
`<project>.<environment>`, ce qui isole les flux entre environnements sur un même broker.

---

## 7. Cache de packages & Unification APFS

Le namespace `oasys-cache` + le dossier `~/.oasys/cache` centralisent :
- **OCI Registry pull-through (`zot`)** sur `127.0.0.1:5050` pour éviter de re-télécharger les couches Docker Hub / GHCR et charger les images dans `container k8s load-image`.
- **Proxies-caches langages :**
  - Node/Bun/pnpm : `verdaccio` + store partagé
  - Python : `devpi` + `UV_CACHE_DIR`
  - Go / Rust : `GOPROXY` + `CARGO_HOME` / `sccache`
- **Stockage APFS :** utilisation de clones Copy-on-Write (`cp -c` / `clonefile`) pour dupliquer des arbres de dépendances entre environnements à coût disque quasi nul.

---

## 8. Control Plane auto-géré via LiliaDB (usage strictement interne)

Pour éviter toute dépendance circulaire (devoir lancer Kubernetes/Postgres/Redis avant de pouvoir démarrer l'orchestrateur), Oasys embarque **LiliaDB** (`lilia-storage-sqlite` + `lilia-core`) directement dans le binaire CLI :

- **Usage strictement interne :** LiliaDB gère uniquement l'état interne d'Oasys dans `~/.oasys/state/oasys.lilia` (mode WAL + Merkle ledger + vérification d'intégrité). Les projets utilisateurs dans Kubernetes continuent d'utiliser PostgreSQL et Valkey via `oasys-platform`.
- **Collections internes :**
  - `dns_records` : enregistrements DNS locaux lus directement en WAL par `oasys dns serve` ;
  - `service_bindings` & `platform_meta` : credentials Postgres/Valkey générés par projet/environnement ;
  - `environments` : état des environnements rendus/appliqués ;
  - `audit_log` : journal d'audit horodaté des opérations du control plane.

---

## 9. Structure du CLI MVP (Phase 1)

Commandes implémentées dans cette première version Rust :
- `oasys doctor` : audit complet du Mac (M3 Max, `container`, plugin `k8s`, `kubectl`, `helm`, `pfctl`, `/etc/resolver`, intégrité LiliaDB, état des services `container system`).
- `oasys init` : initialise `~/.oasys/` et génère un `oasys.yaml` exemple dans le projet courant.
- `oasys validate` : valide `oasys.yaml` (rejet strict de `.local`, validation des modes réseau et des bindings Postgres/Redis).
- `oasys ca init | trust | issue | status` : gestion complète de la PKI locale (Root CA + certificats SAN).
- `oasys dns setup | add | remove | list | serve` : configuration `/etc/resolver/<tld>` (zéro `.local`) + serveur DNS UDP local RFC 1035 adossé à LiliaDB.
- `oasys cluster plan | up | bootstrap-internal | down | status` : génération et exécution du provisioning `container k8s` + Cilium (`--cni`) et déploiement interne automatique de `oasys-platform`, `oasys-cache` et toute la stack `oasys-observability` (`kube-state-metrics`, stats K8s/cAdvisor/events, LGTM, Alloy, OTel, Beyla, Faro, Prometheus, k6).
- `oasys env render | apply | plan-services` : compilation d'un `oasys.yaml` en manifestes Kubernetes complets (`Namespace`, `NetworkPolicy` / `CiliumNetworkPolicy` pré-connectées à `oasys-observability`, annotations Prometheus/Pyroscope, variables `OTEL_*`/`PYROSCOPE_*`/`FARO_*`/`LOKI_URL`/`TEMPO_URL`/`MIMIR_URL`, Job `k6-loadtest.yaml`, CA/TLS et SQL/ACL Postgres & Valkey).
- `oasys cache init | env` : préparation de l'arborescence de cache unifiée APFS et export des variables d'environnement de cache partagé.
- `oasys state status | audit | backup` : contrôle d'intégrité, lecture de l'audit et sauvegarde à chaud de `~/.oasys/state/oasys.lilia`.
- `oasys grafana build | render | apply | credentials | status` : compilation ARM64 de Grafana OSS depuis les sources officielles (`https://github.com/grafana/grafana`) via `apple/container build` (`images/grafana/Containerfile`) et déploiement avec des manifestes Kubernetes natifs Oasys (zéro manifeste tiers non officiel, UID `472`, TLS Root CA, `NetworkPolicy` + `CiliumNetworkPolicy`).
- `oasys stack list | build | build-all | render | render-all | apply | apply-all | status` : build ARM64 depuis les sources officielles et manifestes natifs Oasys pour toute la stack observabilité et load-testing (**kube-state-metrics**, **Grafana**, **Mimir**, **Loki**, **Tempo**, **Pyroscope**, **k6**, **Alloy**, **Beyla**, **Faro**, **OpenTelemetry Collector Contrib**, **Prometheus**), avec RBAC lecture seule K8s, collecte complète des objets/stats/events Kubernetes, datasources & dashboard K8s pré-provisionnés dans Grafana, et métriques `/metrics` + spans OTLP émis par Oasys lui-même (`oasys dns serve --metrics-port 19090`).
- `oasys platform list | plan | render | install | status | tools` : catalogue modulaire de 28 modules open source répartis en profils (`core`, `messaging`, `networking`, `security`, `auth`, `observability`, `finops`, `gitops`, `build`, `testing`, `wasm`), graphe de dépendances dédupliqué, backends partagés uniques (Postgres CNPG, Valkey, zot, Dex, Root CA, stack observabilité), values Helm générées, Server-Side Apply kube-rs et contrôle du budget mémoire de la VM.
- `oasys gateway serve | routes | pf-setup` : passerelle HTTPS SNI (via Root CA Oasys) / HTTP + supervision automatique de `kubectl port-forward` + serveur DNS UDP intégré pour exposer directement `https://<service>.<tld>:8443` (ou `:443` via `pf-setup`).
