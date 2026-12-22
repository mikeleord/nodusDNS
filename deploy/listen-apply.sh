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

status() { printf 'state=%s\nreason=%s\ntime=%s\n' "$1" "$2" "$(date -u +%FT%TZ)" >"$ST.tmp" && chmod 0644 "$ST.tmp" && mv -f "$ST.tmp" "$ST"; echo "listen: $1 $2"; }
val() { sed -n "s/^$1=//p" "$2" | head -n1; }

# 1) only allowed lines
if grep -vqE '^(#.*|addr=[0-9a-fA-F.:]{2,45}|(dns|dot|doq|http|https|doh3|dnscrypt)=[0-9]{1,5}|off=[a-z0-9,]{0,40}|)$' "$NEW"; then
  rm -f "$NEW"; status error format; exit 1
fi
for k in dns dot http https; do
  v=$(val $k "$NEW")
  if [ -z "$v" ] || [ "$v" -lt 1 ] || [ "$v" -gt 65535 ]; then rm -f "$NEW"; status error format; exit 1; fi
done

if [ -f "$CUR" ]; then
  cp -f "$CUR" "$PREV"
else
  rm -f "$PREV" # first time: going back = removing listen.conf
fi
install -m 0644 "$NEW" "$CUR.tmp" && mv -f "$CUR.tmp" "$CUR"
rm -f "$NEW"

rollback() {
  if [ -f "$PREV" ]; then cp -f "$PREV" "$CUR"; else rm -f "$CUR"; fi
  rm -f "$D/listen.confirm"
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
port=$(val dns "$CUR"); host=$(val addr "$CUR")
case "$host" in ""|0.0.0.0) host=127.0.0.1 ;; ::) host=::1 ;; esac
ok=0
for _ in $(seq 1 15); do
  if dig @"$host" -p "$port" localhost +time=1 +tries=1 >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[ $ok = 1 ] || rollback dns

# 4) the app rereads the ports (health check, Query, panel)
systemctl restart nodusdns
hp=$(val https "$CUR"); ok=0
for _ in $(seq 1 20); do
  if curl -sk -o /dev/null --max-time 2 "https://127.0.0.1:$hp/login" || curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$(val http "$CUR")/login"; then ok=1; break; fi
  sleep 1
done
[ $ok = 1 ] || rollback panel
status ok ""
exit 0
