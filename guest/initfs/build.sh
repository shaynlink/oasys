#!/usr/bin/env bash
# Construit l'initfs (vminitd + vmexec) avec la cible `make init` de Containerization.
# Sortie : ~/.oasys/cri/guest/initfs.ext4
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
checkout="$repo/swift/oasys-vmd/.build/checkouts/containerization"
out="${OASYS_GUEST_DIR:-$HOME/.oasys/cri/guest}"

[[ -f "$checkout/Makefile" ]] || { echo "checkout Containerization absent : lancer 'swift build' dans swift/oasys-vmd" >&2; exit 1; }
make -C "$checkout" init
mkdir -p "$out"
cp "$checkout/bin/initfs.ext4" "$out/initfs.ext4"
echo "initfs : $out/initfs.ext4"
