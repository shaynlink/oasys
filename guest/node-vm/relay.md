# Relais CRI de la node-vm

`oasys cri up` appelle `RelayVsock` d'oasys-vmd après le démarrage de la VM `oasys-node` :

| Dans la VM | Canal | Sur l'hôte |
|---|---|---|
| `/run/oasys/cri.sock` (créé par vminitd) | vsock port `0x4f41` | `~/.oasys/cri/run/cri.sock` (oasys-cri) |
| `/run/oasys/csi/csi.sock` | vsock port `0x4f42` | `~/.oasys/cri/run/csi.sock` (oasys-csi) |
| `/run/oasys/plugins_registry/oasys.dev-reg.sock` | vsock port `0x4f43` | `~/.oasys/cri/run/csi-registration.sock` (`oasys-vmd plugin-registration`, ADR-014) |

Le conteneur kubelet a pour racine `/var/lib/kubelet` un disque ext4 local (`oasys-node-kubelet`,
mesurable par cAdvisor, sockets Unix possibles), où seul `pods/` vient du partage virtiofs lu par
l'hôte. Il monte `/run/oasys` tel quel, puis `/run/oasys/plugins_registry` sur
`/var/lib/kubelet/plugins_registry` et `/run/oasys/csi` sur `/var/lib/kubelet/plugins/oasys.dev`.
