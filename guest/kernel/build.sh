#!/usr/bin/env bash
# Construit le noyau invité avec la chaîne de Containerization (image de build + build.sh),
# sur sa configuration arm64 complétée par oasys.config. Sortie : ~/.oasys/cri/guest/vmlinux
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
checkout="$repo/swift/oasys-vmd/.build/checkouts/containerization/kernel"
out="${OASYS_GUEST_DIR:-$HOME/.oasys/cri/guest}"

[[ -f "$checkout/config-arm64" ]] || { echo "checkout Containerization absent : lancer 'swift build' dans swift/oasys-vmd" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -R "$checkout" "$work/kernel"
# Dans une configuration Kconfig concaténée, la dernière affectation d'un symbole l'emporte.
cat "$here/oasys.config" >> "$work/kernel/config-arm64"
make -C "$work/kernel" all TARGET_ARCH=arm64

mkdir -p "$out"
cp -L "$work/bin/vmlinux-arm64" "$out/vmlinux"
config="$(ls "$work"/kernel/source/.config "$work"/kernel/*/.config 2>/dev/null | head -1 || true)"
if [[ -n "$config" ]]; then
  missing=0
  while read -r option; do
    grep -qx "$option" "$config" || { echo "option absente du noyau construit : $option" >&2; missing=1; }
  done < <(grep -o '^CONFIG_[A-Z0-9_]*=y' "$here/oasys.config")
  cp "$config" "$out/vmlinux.config"
  [[ $missing -eq 0 ]] || exit 1
fi
echo "noyau : $out/vmlinux"
