#!/bin/sh
# Compile oasys-vmd en release, le signe (ad hoc) avec l'entitlement de virtualisation et
# l'installe dans ~/.oasys/bin, où `oasys cri up` le cherche en premier.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
dest="${OASYS_BIN_DIR:-$HOME/.oasys/bin}"
identity="${CODESIGN_IDENTITY:--}"

swift build --package-path "$here" -c release --product oasys-vmd
bin="$(swift build --package-path "$here" -c release --show-bin-path)/oasys-vmd"
codesign --force --sign "$identity" --entitlements "$here/oasys-vmd.entitlements" --options runtime "$bin"
codesign --display --entitlements - "$bin" | grep -q com.apple.security.virtualization
mkdir -p "$dest"
install -m 0755 "$bin" "$dest/oasys-vmd"
echo "oasys-vmd → $dest/oasys-vmd"
