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

# SSO de la CLI : l'apiserver vérifie les jetons Dex (authentication-config.yaml, rechargé à chaud)
# et joint https://dex.<tld> par le gateway du Mac. `hosts` (écrit par `oasys platform install
# dex`) résout dex.<tld> vers la passerelle de l'hôte, où le gateway écoute sur son port HTTPS.
# Sans ces fichiers (ou en cas d'échec), le cluster démarre normalement, sans SSO pour kubectl.
if [ -r "$cp/host-gateway" ]; then
  read -r host_gw host_gw_port < "$cp/host-gateway"
  nft -f - <<NFT || echo "redirection vers le gateway de l'hôte impossible" >&2
table ip oasys_gateway {
  chain output {
    type nat hook output priority -100;
    ip daddr $host_gw tcp dport 443 dnat to $host_gw:$host_gw_port
  }
}
NFT
fi
sync_hosts() {
  [ -r "$cp/hosts" ] || return 0
  cmp -s "$cp/hosts" /etc/hosts || cat "$cp/hosts" > /etc/hosts || echo "/etc/hosts non modifiable" >&2
}
sync_hosts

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
  --authentication-config="$cp/authentication-config.yaml" \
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
  sync_hosts
  sleep 5
done
