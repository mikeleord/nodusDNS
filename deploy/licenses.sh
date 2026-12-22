#!/bin/bash
# Licenses of the third-party code compiled into the nodusdns binary (linux
# amd64 and arm64): name, version and license text of every Go module and of
# the Go standard library, copied from the module cache. Nothing is written by
# hand: after a change in go.mod run it again and commit the result.
#
#   bash deploy/licenses.sh [output]     (default: THIRD-PARTY-LICENSES.txt)
#
# The panel has no third-party JavaScript, fonts or styles. Only the binary is
# distributed, so tests and tools (test/, plugins/) are not listed.
set -euo pipefail
export LC_ALL=C
OUT=$(realpath -m "${1:-$(dirname "$0")/../THIRD-PARTY-LICENSES.txt}")
cd "$(dirname "$0")/.."
GO=$(command -v go || echo /usr/local/go/bin/go)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# "module<TAB>version<TAB>module folder<TAB>package folder", as release.sh builds
for ARCH in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH "$GO" list -deps \
    -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{"\t"}}{{$.Dir}}{{end}}{{end}}' .
done | sed '/^$/d' | sort -u > "$T/packages"
cut -f1-3 "$T/packages" | sort -u > "$T/modules"
[ -s "$T/modules" ] || { echo "no modules found" >&2; exit 1; }

GOVER=$("$GO" env GOVERSION)
ROOT=$("$GO" env GOROOT)
# Debian and Ubuntu take LICENSE and PATENTS out of GOROOT: the ones of
# golang.org/x/sys, by the same authors, have the same text
SYS=$(awk -F'\t' '$1 == "golang.org/x/sys" {print $3; exit}' "$T/modules")
go_file() { if [ -f "$ROOT/$1" ]; then echo "$ROOT/$1"; else echo "$SYS/$1"; fi; }

# license files in the module folder and in the folders above each package used;
# not the licenses of logos, which are not in the binary
license_files() { # $1 module folder
  local d
  awk -F'\t' -v m="$1" '$3 == m {print $4}' "$T/packages" | while read -r d; do
    while :; do echo "$d"; [ "$d" != "$1" ] || break; d=$(dirname "$d"); done
  done | sort -u | while read -r d; do
    find "$d" -maxdepth 1 -type f | grep -iE '/(licen[sc]e|copying|copyright|notice|patents)[^/]*$' | grep -viE 'logo|\.go$' | sort || true
  done
}
line() { printf '%s\n' "================================================================================"; }
text() { # $1 name shown, $2 file
  printf -- '--- %s ---\n\n' "$1"
  tr -d '\r' < "$2"
  printf '\n'
}

{
  echo "THIRD-PARTY LICENSES"
  echo
  echo "The nodusdns binary contains the Go standard library and the modules listed"
  echo "here, each under its own license. The texts are copied from their sources."
  echo "nodusDNS itself is under the license in the LICENSE file."
  echo "File made by deploy/licenses.sh: do not edit it by hand."
  echo
  echo "Go standard library $GOVER"
  awk -F'\t' '{print $1, $2}' "$T/modules"
  echo
  line; echo "Go standard library $GOVER"; line; echo
  text LICENSE "$(go_file LICENSE)"
  text PATENTS "$(go_file PATENTS)"
  while IFS=$'\t' read -r mod ver dir; do
    line; echo "$mod $ver"; line; echo
    license_files "$dir" > "$T/files"
    grep -qiE '/(licen[sc]e|copying)[^/]*$' "$T/files" || { echo "no license found for $mod $ver" >&2; exit 1; }
    while read -r f; do text "${f#"$dir"/}" "$f"; done < "$T/files"
  done < "$T/modules"
} > "$T/out"
install -m 0644 "$T/out" "$OUT"
echo "$OUT: Go standard library and $(wc -l < "$T/modules") modules"
