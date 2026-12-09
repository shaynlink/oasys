#!/bin/sh
# Démarre le control plane. Configuration et PKI : /var/lib/oasys/cp (partage virtiofs, écrit par
# `oasys cri up`). Base kine : disque de la VM (SQLite) sauf si KINE_ENDPOINT est fourni.
set -eu
# La cp-vm n'a pas les règles DNAT des ClusterIP (posées dans les pod-vm) : webhooks et APIs
# agrégées sont joints directement sur l'IP du pod (--enable-aggregator-routing).

cp=/var/lib/oasys/cp
pki="$cp/pki"
ip="$(cat "$cp/advertise-address")"
endpoint="${KINE_ENDPOINT:-sqlite:///var/lib/kine/state.db?_journal=WAL&cache=shared}"

kine --endpoint "$endpoint" --listen-address 127.0.0.1:2379 &
pids="$!"

kube-apiserver \
  --advertise-address="$ip" \
  --bind-address=0.0.0.0 \
  --secure-port=6443 \
  --etcd-servers=http://127.0.0.1:2379 \
  --service-cluster-ip-range=10.96.0.0/12 \
  --client-ca-file="$pki/ca.crt" \
  --tls-cert-file="$pki/apiserver.crt" \
  --tls-private-key-file="$pki/apiserver.key" \
  --kubelet-client-certificate="$pki/apiserver-kubelet-client.crt" \
  --kubelet-client-key="$pki/apiserver-kubelet-client.key" \
  --kubelet-certificate-authority="$pki/ca.crt" \
  --service-account-issuer=https://kubernetes.default.svc.cluster.local \
  --service-account-key-file="$pki/sa.pub" \
  --service-account-signing-key-file="$pki/sa.key" \
  --authorization-mode=Node,RBAC \
  --enable-admission-plugins=NodeRestriction \
  --allow-privileged=false \
  --enable-aggregator-routing=true \
  --profiling=false &
pids="$pids $!"

kube-controller-manager \
  --kubeconfig="$cp/controller-manager.kubeconfig" \
  --authentication-kubeconfig="$cp/controller-manager.kubeconfig" \
  --authorization-kubeconfig="$cp/controller-manager.kubeconfig" \
  --service-account-private-key-file="$pki/sa.key" \
  --root-ca-file="$pki/ca.crt" \
  --cluster-signing-cert-file="$pki/ca.crt" \
  --cluster-signing-key-file="$pki/ca.key" \
  --use-service-account-credentials=true \
  --bind-address=127.0.0.1 \
  --leader-elect=false &
pids="$pids $!"

kube-scheduler \
  --kubeconfig="$cp/scheduler.kubeconfig" \
  --authentication-kubeconfig="$cp/scheduler.kubeconfig" \
  --authorization-kubeconfig="$cp/scheduler.kubeconfig" \
  --bind-address=127.0.0.1 \
  --leader-elect=false &
pids="$pids $!"

trap 'kill $pids 2>/dev/null; exit 0' TERM INT
while :; do
  for pid in $pids; do
    kill -0 "$pid" 2>/dev/null || { echo "processus $pid du control plane arrêté" >&2; kill $pids 2>/dev/null; exit 1; }
  done
  sleep 5
done
