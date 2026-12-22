#!/bin/sh
# Reloads the Recursor after nodusDNS has written forward.yml / nta.lua.
# Started by nodusdns-recursor.path. The "reload" file lists the zones to
# remove from the cache; the "restart" file asks for a restart (and whoever writes it
# also rewrites "reload", the only file watched by systemd).
D=/var/lib/nodusdns/recursor

reload_all() {
  # nodusDNS asks for a restart (the Recursor has not resolved for minutes): "restart" file
  if [ -f "$D/restart" ]; then
    rm -f "$D/restart"
    logger -t nodusdns "pdns-recursor restart asked by nodusDNS (it was not resolving)"
    systemctl restart pdns-recursor
    return 0
  fi
  # options that need a restart (e.g. DNS64): restart only if changed
  SUM=/run/nodusdns-recursor-options.sum
  NEW=$(sha256sum "$D/inc/options.yml" 2>/dev/null | cut -d" " -f1)
  if [ -f "$SUM" ] && [ "$NEW" != "$(cat "$SUM")" ]; then
    echo "$NEW" > "$SUM"
    systemctl restart pdns-recursor
    return 0
  fi
  echo "$NEW" > "$SUM"
  # certificate verification of the DoT forwarders (inc/upstream.yml, Recursor 5.4):
  # before the zones, so a new forwarder never starts without verification
  rec_control reload-yaml >/dev/null 2>&1 || true
  rec_control reload-zones
  rec_control reload-lua-config
  [ -f "$D/reload" ] || return 0
  while read -r z; do
    case "$z" in ""|*[!a-zA-Z0-9._-]*) continue ;; esac
    rec_control wipe-cache "$z\$" >/dev/null
  done < "$D/reload"
  return 0
}

# systemd does not notice a file changed while this script runs: if in the
# meantime nodusDNS wrote again, the round is redone
stamp() { stat -c '%i %z' "$D/reload" 2>/dev/null; }
n=0
while [ $n -lt 20 ]; do
  n=$((n + 1))
  BEFORE=$(stamp)
  reload_all
  [ "$(stamp)" = "$BEFORE" ] && [ ! -f "$D/restart" ] && break
done
exit 0
