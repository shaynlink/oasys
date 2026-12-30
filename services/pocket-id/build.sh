#!/usr/bin/env bash
# Compile Pocket ID pour macOS : l'interface, puis le serveur qui la contient.
# Outils : go et pnpm. Sortie : ~/.oasys/services/pocket-id
set -euo pipefail

version=3.0.0
sha256=6f4e86c9920fa4955217a375a1e0d0f1ecbacca5c14f3a233ae4fa236d2ef9c8

services="${OASYS_SERVICES_DIR:-$HOME/.oasys/services}"
prefix="$services/pocket-id"
work="${OASYS_BUILD_DIR:-$HOME/.oasys/services/build}/pocket-id"
patches="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
jobs="${OASYS_BUILD_JOBS:-$(sysctl -n hw.perflevel0.physicalcpu)}"
source="$work/pocket-id-$version"
export MACOSX_DEPLOYMENT_TARGET=26.0 CI=true

for tool in go pnpm; do
  if ! command -v "$tool" > /dev/null; then
    echo "$tool est absent : brew install go pnpm" >&2
    exit 1
  fi
done

rm -rf "$work"
mkdir -p "$work/built/bin" "$services"
trap 'rm -rf "$work"' EXIT

# Montre la fin du journal d'une étape qui échoue.
step() {
  "$@" > "$work/step.log" 2>&1 || { tail -40 "$work/step.log" >&2; exit 1; }
}

echo "Pocket ID $version"
curl --fail --silent --show-error --location --retry 3 --output "$work/source.tar.gz" \
  "https://github.com/pocket-id/pocket-id/archive/refs/tags/v$version.tar.gz"
echo "$sha256  $work/source.tar.gz" | shasum -a 256 --check --quiet
tar -xf "$work/source.tar.gz" -C "$work"

cd "$source"
# Il repart aussitôt après un arrêt brutal, et survit au redémarrage du moteur.
patch --strip=1 --quiet < "$patches/oasys.patch"
# Sans les scripts d'installation des dépendances : la compilation n'en a pas besoin.
step pnpm install --frozen-lockfile --ignore-scripts \
  --filter . --filter ./frontend --filter ./packages/ui
cd "$source/frontend"
BUILD_OUTPUT_PATH=../backend/frontend/dist step node_modules/.bin/vp build
cd "$source/backend/cmd"
CGO_ENABLED=0 step go build -p "$jobs" -trimpath \
  -ldflags "-s -w -X github.com/pocket-id/pocket-id/backend/internal/version.Current=$version" \
  -o "$work/built/bin/pocket-id" .

codesign --force --sign - "$work/built/bin/pocket-id"
"$work/built/bin/pocket-id" version
rm -rf "$prefix.previous"
[[ ! -d "$prefix" ]] || mv "$prefix" "$prefix.previous"
mv "$work/built" "$prefix"
rm -rf "$prefix.previous"
echo "Pocket ID : $prefix"
