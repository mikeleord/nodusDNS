#!/bin/bash
# nodusDNS: installs in /etc/nodusdns/tls the certificate issued by the app
# (/var/lib/nodusdns/tls) and makes dnsdist use it. Started by nodusdns-tls.path.
set -euo pipefail
SRC=${1:-/var/lib/nodusdns/tls}
DST=/etc/nodusdns/tls
new=0 had=0

# certificate of the panel, DoT, DoQ and DoH3
tls_files() {
  [ -s "$SRC/fullchain.pem" ] && [ -s "$SRC/privkey.pem" ] || return 0
  local a b
  a=$(openssl x509 -in "$SRC/fullchain.pem" -noout -pubkey | sha256sum)
  b=$(openssl pkey -in "$SRC/privkey.pem" -pubout | sha256sum)
  [ "$a" = "$b" ] || { echo "key and certificate do not match: not installing"; exit 1; }
  if cmp -s "$SRC/fullchain.pem" "$DST/fullchain.pem" && cmp -s "$SRC/privkey.pem" "$DST/privkey.pem"; then
    return 0
  fi
  new=1
  if [ -s "$DST/fullchain.pem" ]; then
    cp -p "$DST/fullchain.pem" "$DST/fullchain.pem.prev"
    [ -f "$DST/privkey.pem" ] && cp -p "$DST/privkey.pem" "$DST/privkey.pem.prev"
  fi
  install -m 0640 -o root -g _dnsdist "$SRC/privkey.pem" "$DST/privkey.pem.new"
  install -m 0644 -o root -g root "$SRC/fullchain.pem" "$DST/fullchain.pem.new"
  mv -f "$DST/privkey.pem.new" "$DST/privkey.pem"
  mv -f "$DST/fullchain.pem.new" "$DST/fullchain.pem"
}

# DNSCrypt keys (folder next to the certificate one), if any
dnscrypt_files() {
  local s d f
  s=$(dirname "$SRC")/dnscrypt d=$DST/dnscrypt
  [ -s "$s/provider" ] || return 0
  for f in provider 1.cert 1.key 2.cert 2.key; do
    # regular small files: the folder is written by the app, here we are root
    [ -f "$s/$f" ] && [ ! -L "$s/$f" ] && [ "$(stat -c %s "$s/$f")" -le 300 ] || { echo "dnscrypt: $f not valid"; return 0; }
  done
  install -d -m 0750 -o root -g _dnsdist "$d"
  for f in 2.cert 2.key 1.cert 1.key provider; do
    cmp -s "$s/$f" "$d/$f" && continue
    new=1
    install -m 0640 -o root -g _dnsdist "$s/$f" "$d/$f.new" && mv -f "$d/$f.new" "$d/$f"
  done
}

[ -s "$DST/fullchain.pem" ] && had=1
tls_files
dnscrypt_files
[ $new = 1 ] || exit 0
# install.sh and listen-apply.sh: they restart dnsdist right after
[ "${ND_NORESTART:-0}" = 1 ] && exit 0
# with DoT/DoH already active reloading the certificates is enough (dnsdist console);
# at the first certificate the encrypted services must be created: a restart is needed
if [ $had = 1 ] && dnsdist -c -e 'reloadAllCertificates() return "ND_OK"' 2>/dev/null | grep -qx ND_OK; then
  echo "certificate reloaded in dnsdist"
else
  systemctl restart dnsdist
  echo "dnsdist restarted with the new certificate"
fi
