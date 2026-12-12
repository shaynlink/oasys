# Catalogue plateforme sur oasys-cri

Statut attendu de chaque composant d'`oasys platform`, d'après ses exigences (privilèges, accès
hôte, eBPF, shim containerd). La colonne RAM est à remplir avec `oasys_pod_vm_memory_bytes`
lors de la validation sur VM réelle (`oasys platform install --profile <p>`).

| Profil | Composant | Statut | Raison |
|---|---|---|---|
| core | storage | adapté | remplacé par `oasys-apfs` (oasys-csi, ADR-007) |
| core | cert-manager | OK | webhook joint via `--enable-aggregator-routing` |
| core | Postgres (CNPG) | OK | PVC `oasys-apfs` |
| core | Valkey | OK | |
| core | NATS | OK | |
| core | Dapr | OK | injecteur en webhook, sidecar dans la même pod-vm |
| core | OpenFeature | OK | |
| messaging | Strimzi (Kafka) | OK | limites mémoire requises pour dimensionner la VM |
| networking | Envoy Gateway | OK | |
| networking | KEDA | OK | API agrégée jointe sur l'IP du pod |
| security | External Secrets | OK | |
| security | Kyverno | OK | |
| security | Falco | non supporté | sonde eBPF du noyau partagé ; un noyau par pod |
| security | SPIRE | adapté | agent sans `hostPID` : attestation k8s par API |
| security | Inspektor Gadget | adapté | DaemonSet privilégié remplacé par `oasys.dev/ebpf: gadget` |
| auth | Dex, OAuth2 Proxy, OpenFGA | OK | |
| observability | Headlamp, Perses | OK | |
| finops | Kepler | adapté | remplacé par `oasys_pod_energy_joules_total` |
| finops | OpenCost | OK | |
| gitops | Argo CD, Flux | OK | |
| build | Shipwright | adapté | stratégies sans privilège uniquement (buildah rootless, ko) |
| testing | Microcks | OK | |
| wasm | SpinKube | non supporté | requiert un shim containerd (`containerd-shim-spin`) |
