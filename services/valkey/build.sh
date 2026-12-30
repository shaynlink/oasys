#!/usr/bin/env bash
# Compile Valkey pour macOS : le serveur et son client, sans TLS, que les VM n'utilisent pas.
# Sortie : ~/.oasys/services/valkey
set -euo pipefail

version=9.2.2
sha256=3f9c5968701a17f16497f77396e2d1ea658c65533a455a0584d7d93fb6c072c8

services="${OASYS_SERVICES_DIR:-$HOME/.oasys/services}"
prefix="$services/valkey"
work="${OASYS_BUILD_DIR:-$HOME/.oasys/services/build}/valkey"
jobs="${OASYS_BUILD_JOBS:-$(sysctl -n hw.perflevel0.physicalcpu)}"
export MACOSX_DEPLOYMENT_TARGET=26.0

rm -rf "$work"
mkdir -p "$work/built/bin" "$services"
trap 'rm -rf "$work"' EXIT

echo "Valkey $version"
curl --fail --silent --show-error --location --retry 3 --output "$work/source.tar.gz" \
  "https://github.com/valkey-io/valkey/archive/refs/tags/$version.tar.gz"
echo "$sha256  $work/source.tar.gz" | shasum -a 256 --check --quiet
tar -xf "$work/source.tar.gz" -C "$work"
make -C "$work/valkey-$version" -j "$jobs" MALLOC=libc BUILD_TLS=no valkey-server valkey-cli \
  > "$work/make.log" 2>&1 || { tail -40 "$work/make.log" >&2; exit 1; }

for program in valkey-server valkey-cli; do
  cp "$work/valkey-$version/src/$program" "$work/built/bin/$program"
  # Dans cet ordre : macOS tue un programme modifié après sa signature.
  strip -x "$work/built/bin/$program" 2> /dev/null
  codesign --force --sign - "$work/built/bin/$program"
  if otool -L "$work/built/bin/$program" | grep -E '^\s+(/opt|/usr/local)'; then
    echo "dépendance hors de macOS" >&2
    exit 1
  fi
done

"$work/built/bin/valkey-server" --version
rm -rf "$prefix.previous"
[[ ! -d "$prefix" ]] || mv "$prefix" "$prefix.previous"
mv "$work/built" "$prefix"
rm -rf "$prefix.previous"
echo "Valkey : $prefix"
