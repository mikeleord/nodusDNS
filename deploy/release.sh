#!/bin/bash
# Release packages in dist/: linux amd64 and arm64 binaries (without CGO),
# one tar.gz per architecture with binary, install.sh, opensuse.sh, config.example.yaml,
# LICENSE, THIRD-PARTY-LICENSES.txt, README.md and README.it.md, plus SHA256SUMS.
#
#   bash deploy/release.sh v0.1.0-beta.1
set -euo pipefail
cd "$(dirname "$0")/.."
VER=${1:?usage: bash deploy/release.sh <version, e.g. v0.1.0-beta.1>}
GO=$(command -v go || echo /usr/local/go/bin/go)
DATE=$(date -u +%F)
LDF="-s -w -X nodusdns/internal/edition.BuildDate=$DATE -X nodusdns/internal/edition.Version=$VER"
rm -rf dist
mkdir -p dist
for ARCH in amd64 arm64; do
  N=nodusdns-$VER-linux-$ARCH
  mkdir -p "dist/$N"
  CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH "$GO" build -trimpath -ldflags "$LDF" -o "dist/$N/nodusdns" .
  cp install.sh deploy/opensuse.sh config.example.yaml LICENSE README.md README.it.md "dist/$N/"
  # made again here: it always matches the modules and the Go of this build
  bash deploy/licenses.sh "dist/$N/THIRD-PARTY-LICENSES.txt"
  cmp -s THIRD-PARTY-LICENSES.txt "dist/$N/THIRD-PARTY-LICENSES.txt" \
    || echo "warning: THIRD-PARTY-LICENSES.txt in the repository is old: run deploy/licenses.sh and commit it" >&2
  # optional files for CrowdSec, to read them without installing: install.sh takes them from the binary
  mkdir -p "dist/$N/crowdsec"
  cp deploy/crowdsec/* "dist/$N/crowdsec/"
  chmod 0755 "dist/$N/crowdsec/nodusdns-allowlist.sh"
  chmod 0755 "dist/$N/nodusdns" "dist/$N/install.sh"
  # reproducible tar: same content, same archive
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="$DATE 00:00Z" \
    -C dist -czf "dist/$N.tar.gz" "$N"
  cp "dist/$N/nodusdns" "dist/nodusdns-linux-$ARCH"
  rm -rf "dist/${N:?}"
done
(cd dist && sha256sum ./*.tar.gz nodusdns-linux-* | sed 's# \./# #' > SHA256SUMS)
cat dist/SHA256SUMS
