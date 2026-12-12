#!/usr/bin/env bash
# Régénère le code Swift (messages + services gRPC) depuis proto/vmd/v1/vmd.proto,
# proto/guest/v1/agent.proto (client de l'agent des invités macOS/Windows) et
# proto/pluginregistration/api.proto (enregistrement des plugins auprès du kubelet).
# Les plugins protoc sont compilés depuis les dépendances épinglées du package,
# ce qui garantit que le code généré correspond aux bibliothèques liées.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/Sources/OasysVmdCore/Generated"

command -v protoc >/dev/null || { echo "protoc introuvable (brew install protobuf)" >&2; exit 1; }

swift package --package-path "$here" resolve
checkouts="$here/.build/checkouts"
swift build --package-path "$checkouts/swift-protobuf" -c release --product protoc-gen-swift
swift build --package-path "$checkouts/grpc-swift-protobuf" -c release --product protoc-gen-grpc-swift-2
gen_swift="$(swift build --package-path "$checkouts/swift-protobuf" -c release --show-bin-path)/protoc-gen-swift"
gen_grpc="$(swift build --package-path "$checkouts/grpc-swift-protobuf" -c release --show-bin-path)/protoc-gen-grpc-swift-2"

rm -rf "$out"
mkdir -p "$out"
protoc \
  --proto_path="$repo/proto" \
  --plugin=protoc-gen-swift="$gen_swift" \
  --plugin=protoc-gen-grpc-swift="$gen_grpc" \
  --swift_out="$out" --swift_opt=Visibility=Public \
  --grpc-swift_out="$out" --grpc-swift_opt=Visibility=Public,Client=true,Server=true \
  vmd/v1/vmd.proto guest/v1/agent.proto pluginregistration/api.proto
echo "Code généré dans $out"
