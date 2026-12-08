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
```
