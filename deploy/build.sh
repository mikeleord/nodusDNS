#!/bin/bash
# Builds nodusDNS with version and build date.
#
#   bash deploy/build.sh [output]        (default: ./nodusdns)
#
# Version: VERSION=v0.1.0-beta.1 bash deploy/build.sh, otherwise git describe.
# Run it as a normal user, never as root.
set -euo pipefail
cd "$(dirname "$0")/.."
GO=$(command -v go || echo /usr/local/go/bin/go)
[ -x "$GO" ] || { echo "Go not found"; exit 1; }
VER=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev-build)}
LDF="-s -w -X nodusdns/internal/edition.BuildDate=$(date -u +%F) -X nodusdns/internal/edition.Version=$VER"
OUT=${1:-nodusdns}
case "$OUT" in -*) sed -n 2,7p "$0"; exit 1 ;; esac
CGO_ENABLED=0 "$GO" build -trimpath -ldflags "$LDF" -o "$OUT.new" .
mv "$OUT.new" "$OUT"
echo "$OUT: nodusDNS Community $VER"
