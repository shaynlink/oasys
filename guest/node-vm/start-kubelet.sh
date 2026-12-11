#!/bin/sh
# Lance le kubelet avec la configuration écrite par `oasys cri up` dans /etc/kubernetes
# (partage virtiofs de ~/.oasys/cri/node).
set -eu
node_ip="$(cat /etc/kubernetes/node-ip)"
until [ -S /run/oasys/cri.sock ]; do sleep 1; done
# Sans propagation partagée, le kubelet re-monte /var/lib/kubelet sur lui-même (bind non
# récursif), ce qui masque les sockets locaux montés dessous (pod-resources, plugins_registry…).
mount --make-rshared /var/lib/kubelet
exec kubelet \
  --config=/etc/kubernetes/kubelet-config.yaml \
  --kubeconfig=/etc/kubernetes/kubelet.kubeconfig \
  --hostname-override=oasys-node \
  --node-ip="$node_ip" \
  --node-labels=oasys.dev/runtime=micro-vm \
  --v=2
