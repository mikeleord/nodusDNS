#!/bin/bash
# Builds a plugin (TinyGo or Go) and prepares the zip to upload in Settings › Plugins.
# Usage: bash plugins/build.sh <name>     (folder plugins/<name>: main.go + plugin.json)
set -euo pipefail
cd "$(dirname "$0")"
N=${1:?usage: bash plugins/build.sh <name>}
[ -f "$N/main.go" ] && [ -f "$N/plugin.json" ] || { echo "plugins/$N/main.go or plugin.json is missing"; exit 1; }
GO=$(command -v go || echo /usr/local/go/bin/go)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
# TinyGo if present (much smaller module, see docs/plugin.md), otherwise
# standard Go; GO_STANDARD=1 uses Go anyway
if [ -z "${GO_STANDARD:-}" ] && command -v tinygo >/dev/null; then
  (cd "$N" && tinygo build -target=wasip1 -buildmode=c-shared -scheduler=none -opt=2 -no-debug -o "$T/plugin.wasm" .)
  echo "built with $(tinygo version | cut -d' ' -f1-3)"
else
  (cd "$N" && GOOS=wasip1 GOARCH=wasm "$GO" build -buildmode=c-shared -trimpath -o "$T/plugin.wasm" .)
  echo "built with $("$GO" version | cut -d' ' -f3) (TinyGo not found)"
fi
cp "$N/plugin.json" "$T/"
rm -f "$N.zip"
(cd "$T" && python3 -c 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],"w",zipfile.ZIP_DEFLATED); [z.write(f) for f in ("plugin.json","plugin.wasm")]' "$OLDPWD/$N.zip")
echo "plugins/$N.zip ($(du -h "$N.zip" | cut -f1))"
