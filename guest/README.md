# Artefacts invités d'oasys-cri

| Dossier | Produit | Utilisé par |
|---|---|---|
| `kernel/` | `~/.oasys/cri/guest/vmlinux` (noyau avec virtiofs, vsock, nftables, BTF, cgroups v2) | toutes les VM |
| `initfs/` | `~/.oasys/cri/guest/initfs.ext4` (vminitd de Containerization) | toutes les VM |
| `tools/` | image `oasys/tools` : `nft`, `e2fsck` et `tune2fs` statiques + `ig` (Inspektor Gadget) | disque `oasys-tools` des pod-vm et des VM d'infrastructure |
| `cp-vm/` | image `oasys/cp-vm` : kine + kube-apiserver + controller-manager + scheduler | VM `oasys-cp` |
| `node-vm/` | image `oasys/node-vm` : kubelet + crictl | VM `oasys-node` |

Les images sont poussées sur le registre local zot d'Oasys (`127.0.0.1:5050`, `oasys cache up`)
puis converties en disques ext4 par `oasys-vmd` (`BuildRootfs`) lors d'`oasys cri up`.

```bash
guest/kernel/build.sh      # ~10 min, une fois
guest/initfs/build.sh
guest/build-images.sh      # tools, cp-vm, node-vm
```
