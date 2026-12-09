#!/bin/sh
# Lance le kubelet avec la configuration écrite par `oasys cri up` dans /etc/kubernetes
# (partage virtiofs de ~/.oasys/cri/node).
set -eu
node_ip="$(cat /etc/kubernetes/node-ip)"
until [ -S /run/oasys/cri.sock ]; do sleep 1; done
exec kubelet \
  --config=/etc/kubernetes/kubelet-config.yaml \
  --kubeconfig=/etc/kubernetes/kubelet.kubeconfig \
  --hostname-override=oasys-node \
  --node-ip="$node_ip" \
  --node-labels=oasys.dev/runtime=micro-vm \
  --v=2
