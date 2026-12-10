#!/usr/bin/env bash
# Construit l'initfs (vminitd + vmexec) avec la cible `make init` de Containerization.
# Sortie : ~/.oasys/cri/guest/initfs.ext4
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
checkout="$repo/swift/oasys-vmd/.build/checkouts/containerization"
out="${OASYS_GUEST_DIR:-$HOME/.oasys/cri/guest}"

[[ -f "$checkout/Makefile" ]] || { echo "checkout Containerization absent : lancer 'swift build' dans swift/oasys-vmd" >&2; exit 1; }
# Le checkout SwiftPM est en lecture seule : copie modifiable, gardée pour réutiliser le cache de
# compilation (.build, bin, .local) d'une version à l'autre.
work="${OASYS_BUILD_DIR:-$HOME/.oasys/cri/build}/containerization"
mkdir -p "$work"
rsync -a --delete --exclude /.build --exclude /bin --exclude /.local "$checkout/" "$work/"
chmod -R u+w "$work"
make -C "$work" init
mkdir -p "$out"
cp "$work/bin/initfs.ext4" "$out/initfs.ext4"
echo "initfs : $out/initfs.ext4"
