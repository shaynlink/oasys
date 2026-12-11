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

# PID des processus du control plane : paramètres positionnels, sans découpage de mots.
set --
kine --endpoint "$endpoint" --listen-address 127.0.0.1:2379 &
set -- "$@" "$!"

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
  --kubelet-preferred-address-types=InternalIP \
  --service-account-issuer=https://kubernetes.default.svc.cluster.local \
  --service-account-key-file="$pki/sa.pub" \
  --service-account-signing-key-file="$pki/sa.key" \
  --authorization-mode=Node,RBAC \
  --enable-admission-plugins=NodeRestriction \
  --allow-privileged=false \
  --enable-aggregator-routing=true \
  --profiling=false &
set -- "$@" "$!"

# Arrête tout le control plane dès qu'un de ses processus s'est terminé.
check_alive() {
  for pid in "$@"; do
    kill -0 "$pid" 2>/dev/null || { echo "processus $pid du control plane arrêté" >&2; kill "$@" 2>/dev/null; exit 1; }
  done
}

# Le controller-manager et le scheduler quittent si leurs rôles RBAC n'existent pas encore :
# ils attendent que l'apiserver soit prêt (rôles d'amorçage compris).
until curl -fsS --cacert "$pki/ca.crt" "https://$ip:6443/readyz" >/dev/null 2>&1; do
  check_alive "$@"
  sleep 1
done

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
set -- "$@" "$!"

kube-scheduler \
  --kubeconfig="$cp/scheduler.kubeconfig" \
  --authentication-kubeconfig="$cp/scheduler.kubeconfig" \
  --authorization-kubeconfig="$cp/scheduler.kubeconfig" \
  --bind-address=127.0.0.1 \
  --leader-elect=false &
set -- "$@" "$!"

trap 'kill "$@" 2>/dev/null; exit 0' TERM INT
while :; do
  check_alive "$@"
  sleep 5
done
