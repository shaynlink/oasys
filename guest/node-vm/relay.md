# Relais CRI de la node-vm

`oasys cri up` appelle `RelayVsock` d'oasys-vmd après le démarrage de la VM `oasys-node` :

| Dans la VM | Canal | Sur l'hôte |
|---|---|---|
| `/run/oasys/cri.sock` (créé par vminitd) | vsock port `0x4f41` | `~/.oasys/cri/run/cri.sock` (oasys-cri) |
| `/run/oasys/csi/csi.sock` | vsock port `0x4f42` | `~/.oasys/cri/run/csi.sock` (oasys-csi) |
| `/run/oasys/plugins_registry/oasys.dev-reg.sock` | vsock port `0x4f43` | `~/.oasys/cri/run/csi-registration.sock` |

Le conteneur kubelet monte `/run/oasys` tel quel, puis `/run/oasys/plugins_registry` sur
`/var/lib/kubelet/plugins_registry`, `/run/oasys/csi` sur `/var/lib/kubelet/plugins/oasys.dev`,
`/run/oasys/pod-resources` et `/run/oasys/device-plugins` sur leurs dossiers du kubelet
(sockets locaux à la VM, au-dessus du partage virtiofs qui ne porte pas de socket Unix).
