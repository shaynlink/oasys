# Noyau invité

`oasys.config` est fusionné dans la configuration arm64 livrée par Containerization ; `build.sh`
compile `vmlinux` dans un conteneur Debian arm64 et **échoue si une option requise est absente**
après `olddefconfig` (critère d'acceptation de la PR 18).

Options clés : virtiofs + vsock (I3, relais CRI), nftables + NAT (Services, NetworkPolicy),
cgroups v2 (limites des conteneurs, stats), BTF (eBPF opt-in, PR 29), balloon mémoire.
