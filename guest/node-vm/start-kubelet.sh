#!/bin/sh
# Lance le kubelet avec la configuration écrite par `oasys cri up` dans /etc/kubernetes
# (partage virtiofs de ~/.oasys/cri/node).
set -eu
node_ip="$(cat /etc/kubernetes/node-ip)"
until [ -S /run/oasys/cri.sock ]; do sleep 1; done
# Sans propagation partagée, le kubelet re-monte /var/lib/kubelet sur lui-même (bind non
# récursif), ce qui masque les sockets locaux montés dessous (pod-resources, plugins_registry…).
mount --make-rshared /var/lib/kubelet
# cgroupsPerQOS : le kubelet crée /kubepods et y délègue les contrôleurs. En cgroup v2, un
# cgroup qui contient des processus ne délègue pas les siens : s'il le faut, les processus
# de la racine (vue du conteneur) passent dans init.scope, comme dans les nœuds kind.
cg=/sys/fs/cgroup
controllers="$(sed 's/\([^ ]*\)/+\1/g' "$cg/cgroup.controllers")"
if ! echo "$controllers" > "$cg/cgroup.subtree_control" 2>/dev/null; then
  mkdir -p "$cg/init.scope"
  while read -r pid; do
    echo "$pid" > "$cg/init.scope/cgroup.procs" 2>/dev/null || true
  done < "$cg/cgroup.procs"
  echo "$controllers" > "$cg/cgroup.subtree_control"
fi
exec kubelet \
  --config=/etc/kubernetes/kubelet-config.yaml \
  --kubeconfig=/etc/kubernetes/kubelet.kubeconfig \
  --hostname-override=oasys-node \
  --node-ip="$node_ip" \
  --node-labels=oasys.dev/runtime=micro-vm \
  --v=2
