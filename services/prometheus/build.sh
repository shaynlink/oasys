#!/usr/bin/env bash
# Compile Prometheus pour macOS, avec l'interface web publiée par le projet.
# Outil : go. Sortie : ~/.oasys/services/prometheus
set -euo pipefail

version=3.17.0
sha256=a55fa2e4434299eea144768fa77a6eef0d3bda52db35927e5b2d48d9bf2383d1
ui_sha256=7ccce00ce1179e1b9efb28c82b63b6bed11b6503be9a371cb364f6be9cb84d01

files="$(cd "$(dirname "$0")" && pwd)"
services="${OASYS_SERVICES_DIR:-$HOME/.oasys/services}"
prefix="$services/prometheus"
work="${OASYS_BUILD_DIR:-$HOME/.oasys/services/build}/prometheus"
jobs="${OASYS_BUILD_JOBS:-$(sysctl -n hw.perflevel0.physicalcpu)}"
source="$work/prometheus-$version"
github="https://github.com/prometheus/prometheus"
export MACOSX_DEPLOYMENT_TARGET=26.0

if ! command -v go > /dev/null; then
  echo "go est absent : brew install go" >&2
  exit 1
fi

rm -rf "$work"
mkdir -p "$work/built/bin" "$services"
trap 'rm -rf "$work"' EXIT

# Montre la fin du journal d'une étape qui échoue.
step() {
  "$@" > "$work/step.log" 2>&1 || { tail -40 "$work/step.log" >&2; exit 1; }
}

# Télécharge un fichier dont le contenu est connu d'avance.
fetch() {
  curl --fail --silent --show-error --location --retry 3 --output "$work/$3" "$1"
  echo "$2  $work/$3" | shasum -a 256 --check --quiet
}

echo "Prometheus $version"
fetch "$github/archive/refs/tags/v$version.tar.gz" "$sha256" source.tar.gz
fetch "$github/releases/download/v$version/prometheus-web-ui-$version.tar.gz" "$ui_sha256" ui.tar.gz
tar -xf "$work/source.tar.gz" -C "$work"
tar -xf "$work/ui.tar.gz" -C "$source/web/ui"

cp "$files/oasys.go" "$source/cmd/prometheus/"
cd "$source"
step scripts/compress_assets.sh
# Sans les services de découverte (AWS, Kubernetes…) : Oasys donne la liste des applications.
CGO_ENABLED=0 step go build -p "$jobs" -trimpath -tags netgo,builtinassets,remove_all_sd \
  -ldflags "-s -w -X github.com/prometheus/common/version.Version=$version" \
  -o "$work/built/bin/" ./cmd/prometheus

codesign --force --sign - "$work/built/bin/prometheus"
"$work/built/bin/prometheus" --version | head -1
rm -rf "$prefix.previous"
[[ ! -d "$prefix" ]] || mv "$prefix" "$prefix.previous"
mv "$work/built" "$prefix"
rm -rf "$prefix.previous"
echo "Prometheus : $prefix"
