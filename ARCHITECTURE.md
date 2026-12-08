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
   - Instances centrales `oasys-postgres` et `oasys-valkey` (Redis) avec création automatique de bases, rôles SQL, `REVOKE ALL ON SCHEMA public FROM PUBLIC`, quotas de connexions et ACL Redis strictes (`~<project>:<env>:*`).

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
|    |     |-- ns: oasys-platform   (Postgres, Valkey, cert-manager)    |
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

## 6. Services Stateful Unifiés (`oasys-platform`)

Au lieu de démarrer N instances de Postgres et Redis par projet, `oasys` provisionne une plateforme partagée dans le namespace `oasys-platform` avec isolation stricte :

- **PostgreSQL (`oasys-postgres`) :**
  - Base dédiée : `db_<project>_<env>`
  - Rôle dédié : `u_<project>_<env>` avec `CONNECTION LIMIT` configurable et mot de passe aléatoire généré localement
  - Durcissement automatique : `REVOKE ALL ON SCHEMA public FROM PUBLIC;` + droits limités exclusivement à sa propre base/schéma
- **Redis / Valkey (`oasys-valkey`) :**
  - Utilisateur ACL dédié : `ACL SETUSER u_<project>_<env> on ><secret> ~<project>:<env>:* +@all -@dangerous`
  - Isolation stricte des clés par préfixe et interdiction des commandes destructrices globales (`FLUSHALL`, `FLUSHDB`, `CONFIG`, `ACL`, `SHUTDOWN`, `DEBUG`).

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
- `oasys cluster plan | up | down | status` : génération et exécution du provisioning `container k8s` + Cilium (`--cni`), avec profil CPU/RAM adapté au M3 Max.
- `oasys env render | apply | plan-services` : compilation d'un `oasys.yaml` en manifestes Kubernetes complets (`Namespace`, `NetworkPolicy` / `CiliumNetworkPolicy`, `ConfigMap` CA, `Secret` + scripts de provisioning SQL/ACL Postgres & Valkey, `Gateway`/`Ingress` TLS).
- `oasys cache init | env` : préparation de l'arborescence de cache unifiée APFS et export des variables d'environnement de cache partagé.
- `oasys state status | audit | backup` : contrôle d'intégrité, lecture de l'audit et sauvegarde à chaud de `~/.oasys/state/oasys.lilia`.
