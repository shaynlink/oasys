# oasys-cri — Conformité `critest`

## Exécution
```bash
oasys cri up
critest --runtime-endpoint unix://$HOME/.oasys/cri/run/cri.sock \
        --image-endpoint unix://$HOME/.oasys/cri/run/cri.sock \
        --ginkgo.skip='privileged|HostNetwork|HostPID|HostIpc|attach|update container resources|checkpoint|image volume'
```
Les sandboxes de critest ne correspondent à aucun Pod de l'API : oasys-cri retombe sur le boot
différé (ADR-003). Les scénarios mono-conteneur passent ainsi ; un second `CreateContainer` dans
une sandbox déjà démarrée est refusé (`FailedPrecondition`), écart documenté par ADR-003.

## Exclusions par conception
| Groupe critest | Raison | ADR |
|---|---|---|
| Privileged containers | VM par pod, pas d'accès à la node-vm | ADR-001 |
| HostNetwork / HostPID / HostIPC | Namespaces hôte inexistants dans une pod-vm | ADR-001 |
| Attach | Flux principal journalisé, non réattachable | ADR-005 |
| UpdateContainerResources | Pas de redimensionnement à chaud d'une VM | ADR-005 |
| Checkpoint | Non pris en charge par Containerization | ADR-005 |
| Image volumes | Disques attachés uniquement au boot | ADR-003 |

## Couverture hors VM
Les scénarios couverts sans VM (FakeVmd, `crates/oasys-cri/tests/lifecycle.rs`) : cycle
sandbox/conteneur, reprise après redémarrage, exec SPDY comme le kubelet, exec WebSocket v5.

## Résultats
L'exécution de critest requiert macOS 26 et des VM réelles ; elle n'a pas encore été faite sur
cette version. Tout échec hors des exclusions ci-dessus doit être corrigé ou ajouté au tableau
avec un ADR.
