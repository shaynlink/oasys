#!/usr/bin/env bash
# Construit les images invitées et les pousse sur le registre local d'Oasys (zot, HTTP).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
registry="${OASYS_REGISTRY:-127.0.0.1:5050}"
k8s="${K8S_VERSION:-v1.36.7}"

build() {
  local name="$1" tag="$2"
  shift 2
  local ref="$registry/oasys/$name:$tag"
  container build --arch arm64 -t "$ref" "$@" "$here/$name"
  container image push --scheme http "$ref"
  echo "poussé : $ref"
}

build tools latest
build cp-vm "$k8s" --build-arg K8S_VERSION="$k8s"
build node-vm "$k8s" --build-arg K8S_VERSION="$k8s"
