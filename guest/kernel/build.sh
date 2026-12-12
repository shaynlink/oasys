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
# Les dépendances SwiftPM sont extraites en lecture seule : la copie doit rester modifiable.
chmod -R u+w "$work/kernel"
# Dans une configuration Kconfig concaténée, la dernière affectation d'un symbole l'emporte.
cat "$here/oasys.config" >> "$work/kernel/config-arm64"
# pahole (paquet dwarves) encode le BTF (CONFIG_DEBUG_INFO_BTF) ; l'image de compilation ne l'a pas.
printf '\nRUN apt-get update && apt-get install -y dwarves && apt-get clean && rm -rf /var/lib/apt/lists/*\n' \
  >> "$work/kernel/image/Dockerfile"
# La compilation a lieu dans /kbuild, éphémère : recopier le .config final pour le vérifier.
# shellcheck disable=SC2016 # ${IMAGE_PATH} et ${OUTPUT_NAME} sont le texte littéral à remplacer.
sed -i '' 's|cp "${IMAGE_PATH}" "/kernel/${OUTPUT_NAME}"|& \&\& cp .config /kernel/kbuild.config|' "$work/kernel/build.sh"
grep -q kbuild.config "$work/kernel/build.sh" || { echo "build.sh de Containerization inattendu : .config non récupérable" >&2; exit 1; }
make -C "$work/kernel" all TARGET_ARCH=arm64 KIMAGE=oasys-kernel-build:1

config="$work/kernel/kbuild.config"
[[ -f "$config" ]] || { echo "configuration du noyau construit introuvable" >&2; exit 1; }
# olddefconfig écarte sans prévenir une option dont les dépendances manquent.
missing=0
while read -r option; do
  grep -qx "$option" "$config" || { echo "option absente du noyau construit : $option" >&2; missing=1; }
done < <(grep -o '^CONFIG_[A-Z0-9_]*=y' "$here/oasys.config")
[[ $missing -eq 0 ]] || exit 1
mkdir -p "$out"
cp -L "$work/bin/vmlinux-arm64" "$out/vmlinux"
cp "$config" "$out/vmlinux.config"
echo "noyau : $out/vmlinux"
