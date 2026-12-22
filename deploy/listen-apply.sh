#!/bin/bash
# nodusDNS: applies the ports and addresses chosen in the panel.
# Started by nodusdns-listen.path when the app writes listen.new.
#  1. checks listen.new (only known lines, numbers and IPs)
#  2. puts it in place of listen.conf (keeps listen.prev)
#  3. checks and restarts dnsdist, waits for the DNS to answer
#  4. restarts the app (it rereads the ports) and waits for the HTTPS page
# If a step fails it goes back to listen.prev. The outcome goes into listen.status.
set -uo pipefail
D=${ND_DATA:-/var/lib/nodusdns}
NEW=$D/listen.new CUR=$D/listen.conf PREV=$D/listen.prev ST=$D/listen.status
[ -f "$NEW" ] || exit 0

# The data folder belongs to the nodusdns user and here we are root: a link put
# there could lead anywhere. So in that folder everything is read and written as
# nodusdns, and we work on copies in a folder of root.
as_app() { timeout 10 setpriv --reuid=nodusdns --regid=nodusdns --clear-groups --no-new-privs -- "$@"; }
get() { as_app head -c 65536 -- "$1" 2>/dev/null; }
put() { as_app sh -c 'umask 022; rm -f -- "$1.tmp"; cat >"$1.tmp" && mv -f -- "$1.tmp" "$1"' sh "$1"; }
del() { as_app rm -f -- "$@"; }
T=$(mktemp -d -p /run) || exit 1
trap 'rm -rf "$T"' EXIT

status() { printf 'state=%s\nreason=%s\ntime=%s\n' "$1" "$2" "$(date -u +%FT%TZ)" | put "$ST"; echo "listen: $1 $2"; }
get "$NEW" >"$T/new" || { status error format; exit 1; }
val() { sed -n "s/^$1=//p" "$2" | head -n1; }

# 1) only allowed lines
if grep -vqE '^(#.*|addr=[0-9a-fA-F.:]{2,45}|(dns|dot|doq|http|https|doh3|dnscrypt)=[0-9]{1,5}|off=[a-z0-9,]{0,40}|)$' "$T/new"; then
  del "$NEW"; status error format; exit 1
fi
for k in dns dot http https; do
  v=$(val $k "$T/new")
  if [ -z "$v" ] || [ "$v" -lt 1 ] || [ "$v" -gt 65535 ]; then del "$NEW"; status error format; exit 1; fi
done

if [ -f "$CUR" ] && get "$CUR" >"$T/prev"; then
  put "$PREV" <"$T/prev"
else
  rm -f "$T/prev"; del "$PREV" # first time: going back = removing listen.conf
fi
put "$CUR" <"$T/new" || { del "$NEW"; status error format; exit 1; }
del "$NEW"

rollback() {
  if [ -f "$T/prev" ]; then put "$CUR" <"$T/prev"; else del "$CUR"; fi
  del "$D/listen.confirm"
  systemctl restart dnsdist
  systemctl restart nodusdns
  status error "$1"
  exit 1
}

# DNSCrypt keys, if it was just turned on (and the certificate, if new)
ND_NORESTART=1 "$(dirname "$0")/tls-reload.sh" >/dev/null 2>&1 || true

# 3) dnsdist
dnsdist --check-config -C /etc/dnsdist/dnsdist.conf >/dev/null 2>&1 || rollback config
systemctl restart dnsdist || rollback dnsdist
port=$(val dns "$T/new"); host=$(val addr "$T/new")
case "$host" in ""|0.0.0.0) host=127.0.0.1 ;; ::) host=::1 ;; esac
ok=0
for _ in $(seq 1 15); do
  if dig @"$host" -p "$port" localhost +time=1 +tries=1 >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[ $ok = 1 ] || rollback dns

# 4) the app rereads the ports (health check, Query, panel)
systemctl restart nodusdns
hp=$(val https "$T/new"); ok=0
for _ in $(seq 1 20); do
  if curl -sk -o /dev/null --max-time 2 "https://127.0.0.1:$hp/login" || curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$(val http "$T/new")/login"; then ok=1; break; fi
  sleep 1
done
[ $ok = 1 ] || rollback panel
status ok ""
exit 0
