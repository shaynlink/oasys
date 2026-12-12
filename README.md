# Oasys

Orchestrateur de développement local **sans Docker** pour macOS Apple Silicon (M3 Max), basé sur `apple/container` (`Virtualization.framework`) et Kubernetes + Cilium.

Voir [ARCHITECTURE.md](./ARCHITECTURE.md) pour la conception détaillée.

## Prérequis

- macOS Apple Silicon + `apple/container`, `kubectl`, `helm`
- Rust `1.100.0` (sélectionné automatiquement via `rust-toolchain.toml`)
- Checkout frère `../liliadb` ([shaynlink/liliadb](https://github.com/shaynlink/liliadb)), utilisé strictement en interne pour le control plane embarqué

## Démarrage rapide

```bash
# 1. Vérifier la machine et apple/container
cargo run -- doctor

# 2. Initialiser ~/.oasys et un oasys.yaml dans un projet
cargo run -- init --project disblock --tld oasys
cargo run -- validate --file examples/oasys.yaml

# 3. Initialiser la Root CA locale & émettre un certificat SAN
cargo run -- ca init
cargo run -- ca issue disblock.oasys --san api.disblock.oasys
cargo run -- ca trust --dry-run

# 4. Configurer le DNS dédié (sans .local) et le serveur UDP local
cargo run -- dns setup oasys --dry-run
cargo run -- dns add api.disblock.oasys --ip 127.0.0.1
cargo run -- dns serve

# 5. Planifier / démarrer le cluster K8s + Cilium sur apple/container
cargo run -- cluster plan --name oasys-dev --cpus 6 --memory 12G
cargo run -- cluster up --dry-run

# 6. Compiler l'environnement (NetworkPolicy/Cilium, TLS, Postgres/Redis stricts)
cargo run -- env render --file examples/oasys.yaml
cargo run -- env plan-services --file examples/oasys.yaml

# 7. Préparer les caches unifiés (OCI Zot + proxies polyglottes APFS)
cargo run -- cache init
eval "$(cargo run -- cache env)"

# 8. Inspecter / sauvegarder le control plane interne LiliaDB (~/.oasys/state/oasys.lilia)
cargo run -- state status
cargo run -- state audit
cargo run -- state backup /tmp/oasys-backup.lilia

# 9. Builder sa propre image Grafana OSS (ARM64 via apple/container) et générer les manifestes Oasys
cargo run -- grafana build --version v13.3.2 --load-cluster oasys-dev --dry-run
cargo run -- grafana render --tld oasys --with-postgres
cargo run -- grafana apply --tld oasys --dry-run
cargo run -- grafana credentials

# 10. Stack complète + kube-state-metrics (stats/objets K8s + LGTM + Alloy/OTel/Beyla/Faro/Prom/k6)
cargo run -- stack list
cargo run -- stack build-all --load-cluster oasys-dev --dry-run
cargo run -- cluster bootstrap-internal --tld oasys --with-postgres --dry-run
cargo run -- stack status

# 11. Exposer toutes les URLs HTTPS (*.oasys) avec DNS + TLS SNI + port-forward automatiques
cargo run -- gateway routes
cargo run -- gateway pf-setup --dry-run
cargo run -- gateway serve

# 12. Plateforme modulaire (profils + modules à la carte, backends partagés)
cargo run -- platform list
cargo run -- platform plan --profile auth --profile gitops --cluster oasys-dev
cargo run -- platform install --profile core --dry-run
cargo run -- platform install headlamp perses --tld oasys
cargo run -- platform status
cargo run -- platform tools
```

`oasys cluster up` installe le profil `core` par défaut (`--skip-platform` pour l'omettre).
Chaque module déclare ses dépendances et les **backends partagés** qu'il consomme ; le planificateur
les installe une seule fois, dans l'ordre, et ne retouche pas ceux déjà présents :

| Backend unique | Fourni par | Consommateurs |
| :--- | :--- | :--- |
| PostgreSQL `oasys-postgres` (CloudNativePG) | `postgres` | Dex, OpenFGA, SPIRE, projets (`services.postgres`) |
| Valkey `oasys-valkey` (ACL par utilisateur) | `valkey` | Argo CD, OAuth2 Proxy, projets (`services.redis`) |
| Registre OCI zot `oasys-oci-cache` | `zot` | caches `oasys cache`, Shipwright, sources OCI GitOps |
| OIDC `http://dex.<tld>/dex` | `dex` | Argo CD, Headlamp, OAuth2 Proxy |
| Root CA Oasys (`ClusterIssuer oasys-ca-issuer`) | `cert-manager` | certificats in-cluster |
| Prometheus, Loki, OTLP | stack `oasys-observability` | Perses, OpenCost, Kepler, Falco, Envoy Gateway, KEDA |

Avant d'installer, `oasys platform install` compare l'empreinte estimée des nouveaux modules à la
mémoire réellement disponible sur la VM (kubelet `stats/summary`) et refuse si la marge de 768 MiB
n'est pas respectée (`--ignore-budget` pour forcer). Les UI (`headlamp`, `perses`, `opencost`,
`argocd`, `registry`, `microcks`, `dex`, `auth`) sont publiées en `https://<host>.<tld>` via
`oasys gateway serve` ; le login OIDC suppose `oasys gateway pf-setup` (ports 80/443).

Les applications peuvent ensuite déclarer `services.postgres`, `services.redis`, `services.nats`,
`services.kafka`, `services.dapr` et `services.openfeature` dans `oasys.yaml` : `oasys env apply`
s'assure que le module partagé correspondant est installé (sans le dupliquer) puis injecte les
variables d'environnement, les annotations Dapr/OpenFeature et les autorisations réseau.

Pour un développement natif sur macOS, les variables générées par `oasys env plan-services
--write-env .env.oasys` pointent vers `127.0.0.1` ; ouvre les tunnels correspondants :

```bash
kubectl -n oasys-platform port-forward svc/oasys-nats 4222:4222 8222:8222
kubectl -n oasys-platform port-forward svc/oasys-kafka-kafka-bootstrap 9092:9092
kubectl -n oasys-platform port-forward svc/oasys-flagd 8013:8013
```
