#!/usr/bin/env bash
# Installe Perses : l'exécutable macOS publié par le projet, avec les seuls modules utiles ici.
# Sortie : ~/.oasys/services/perses
set -euo pipefail

version=0.55.2
sha256=86cf140007d2a5fec40b15190fdcf1fa55a99ff7f546613f5c48aa45325efb8b
plugins=(
  BarChart DatasourceVariable GaugeChart Markdown PieChart Prometheus StatChart
  StaticListVariable StatusHistoryChart Table TimeSeriesChart TimeSeriesTable
)

services="${OASYS_SERVICES_DIR:-$HOME/.oasys/services}"
prefix="$services/perses"
work="${OASYS_BUILD_DIR:-$HOME/.oasys/services/build}/perses"

rm -rf "$work"
mkdir -p "$work/archive" "$work/built/bin" "$work/built/plugins" "$services"
trap 'rm -rf "$work"' EXIT

echo "Perses $version"
curl --fail --silent --show-error --location --retry 3 --output "$work/perses.tar.gz" \
  "https://github.com/perses/perses/releases/download/v$version/perses_${version}_darwin_arm64.tar.gz"
echo "$sha256  $work/perses.tar.gz" | shasum -a 256 --check --quiet
tar -xf "$work/perses.tar.gz" -C "$work/archive"

mv "$work/archive/perses" "$work/built/bin/"
for plugin in "${plugins[@]}"; do
  mv "$work/archive/plugins-archive/$plugin"-[0-9]*.tar.gz "$work/built/plugins/"
done

codesign --verify "$work/built/bin/perses"
rm -rf "$prefix.previous"
[[ ! -d "$prefix" ]] || mv "$prefix" "$prefix.previous"
mv "$work/built" "$prefix"
rm -rf "$prefix.previous"
echo "Perses : $prefix"
