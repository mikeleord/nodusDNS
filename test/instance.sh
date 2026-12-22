#!/bin/bash
# TEST instance of nodusDNS, without sudo and separate from the real installation.
#
#   bash test/instance.sh start      build and start
#   bash test/instance.sh stop       stop
#   bash test/instance.sh status     what is running
#   bash test/instance.sh log        last lines of the logs
#   bash test/instance.sh check      DNS, DoT, DoH, DoQ, DoH3 and DoH from the page
#   bash test/instance.sh apply      apply ports and protocols asked by the panel
#   bash test/instance.sh clean      stop and delete the data
#
#   HTTPS page 8456, HTTP 8093, DNS 5356, DoT/DoQ 8855, DoH/DoH3 8445,
#   folder /tmp/nodusdns-test (emptied when the machine restarts)
#
# The real installation uses 53, 853, 80, 443, 5300, 6000, 5199, 8053, 5309: the test
# never touches them. Fake certificate (self-signed, dns.test and 127.0.0.1).
# The page shows the TEST INSTANCE stripe (test_instance: true).
set -euo pipefail
cd "$(dirname "$0")/.."
BASE=/tmp/nodusdns-test
# ports
HTTP=8093 HTTPS=8456 DNS=5356 REC=5303 PB=6003 CON=5197 DOT=8855 DOH=8445 DOHB=8057 OUT=5409
ED=test
D=$BASE
RUN=$D/run
LOG=$D/log

pidof_test() { # $1 = name; prints the pid only if it really is a process of this test
  local f=$RUN/$1.pid p
  [ -f "$f" ] || return 1
  p=$(cat "$f")
  [ -d /proc/$p ] && tr '\0' ' ' </proc/$p/cmdline | grep -q -e "$D" && echo "$p"
}

stop_one() {
  local p
  if p=$(pidof_test "$1"); then
    # each piece runs in its own group (setsid): the whole group is stopped
    kill -TERM -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null || true
    for _ in $(seq 1 30); do [ -d /proc/$p ] || break; sleep 0.2; done
    [ -d /proc/$p ] && kill -9 -- "-$p" 2>/dev/null || true
    echo "$ED: stopped $1 ($p)"
  fi
  rm -f "$RUN/$1.pid"
}

fake_cert() {
  [ -s $D/tls/fullchain.pem ] && return
  mkdir -p $D/tls
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=dns.test" -addext "subjectAltName=DNS:dns.test,DNS:*.dns.test,IP:127.0.0.1" \
    -keyout $D/tls/privkey.pem -out $D/tls/fullchain.pem 2>/dev/null
  echo "fake certificate in $D/tls (dns.test, 127.0.0.1)"
}

fill() { # template $1 -> file $2, with folder and ports of the test
  sed -e "s|@D@|$D|g" -e "s/@HTTP@/$HTTP/g" -e "s/@HTTPS@/$HTTPS/g" -e "s/@DNS@/$DNS/g" \
    -e "s/@REC@/$REC/g" -e "s/@PB@/$PB/g" -e "s/@CON@/$CON/g" -e "s/@DOT@/$DOT/g" \
    -e "s/@DOH@/$DOH/g" -e "s/@DOHB@/$DOHB/g" -e "s/@OUT@/$OUT/g" "$1" >"$2"
}

port_free() { ! ss -Htlnu "sport = :$1" | grep -q .; }

# app: restarts by itself after a backup restore (code 75), as with systemd
start_app() {
  setsid nohup bash -c "mkdir -p $D/run; export RUNTIME_DIRECTORY=$D/run; while :; do $D/nodusdns -config $D/config.yaml; [ \$? = 75 ] || break; done" \
    >>$LOG/app.log 2>&1 &
  echo $! >$RUN/app.pid
}

start_dnsdist() {
  setsid nohup dnsdist --supervised --disable-syslog -C $D/dnsdist.conf >>$LOG/dnsdist.log 2>&1 &
  echo $! >$RUN/dnsdist.pid
}

# what listen-apply.sh does in production (same check of the lines)
apply() {
  [ -f $D/listen.new ] || { echo "nothing to apply"; return 1; }
  local re
  re=$(sed -n "s/^if grep -vqE '\\(.*\\)' .*/\\1/p" deploy/listen-apply.sh)
  if [ -z "$re" ] || grep -vE "$re" $D/listen.new; then echo "listen.new rejected"; return 1; fi
  mv -f $D/listen.new $D/listen.conf
  stop_one dnsdist; start_dnsdist
  stop_one app; start_app
  for _ in $(seq 1 60); do curl -sk -o /dev/null --max-time 2 "https://127.0.0.1:$HTTPS/login" && return 0; sleep 0.5; done
  echo "the panel does not answer"; return 1
}

start() {
  for p in $HTTP $HTTPS $DNS $REC $PB $CON $DOT $DOH $DOHB $OUT; do
    port_free $p || { echo "port $p already in use: 'bash test/instance.sh status' or 'bash test/instance.sh stop'"; exit 1; }
  done
  mkdir -p $RUN $LOG $D/rec
  echo "building $D/nodusdns"
  bash deploy/build.sh $D/nodusdns >/dev/null
  fake_cert
  fill test/config-test.yaml $D/config.yaml
  fill test/dnsdist-test.conf $D/dnsdist.conf
  fill test/recursor-test.yml $D/rec/recursor.yml

  local first
  first=$( (wc -l <$LOG/app.log) 2>/dev/null || echo 0)
  start_app
  echo -n "waiting for the app files"
  for _ in $(seq 1 120); do
    [ -s $D/recursor/forward.yml ] && [ -f $D/recursor/inc/zones.yml ] && [ -s $D/block.cdb ] && break
    echo -n "."; sleep 1
  done
  echo
  [ -s $D/block.cdb ] || { echo "the app did not write the files: bash test/instance.sh log"; exit 1; }

  # instead of nodusdns-forwarder.path: DoQ forwarders, when there are some
  setsid nohup bash -c "while sleep 1; do [ -f $D/recursor/forwarder.json ] && $D/nodusdns -forward $D/recursor/forwarder.json; done" >>$LOG/forwarder.log 2>&1 &
  echo $! >$RUN/forwarder.pid

  setsid nohup pdns_recursor --config-dir=$D/rec --daemon=no --write-pid=no --disable-syslog >>$LOG/recursor.log 2>&1 &
  echo $! >$RUN/recursor.pid

  # instead of nodusdns-recursor.path: reloads the test Recursor when
  # the app touches recursor/reload
  setsid nohup bash -c "f=$D/recursor/reload; last=\$(stat -c %Y \$f 2>/dev/null); while sleep 2; do
    now=\$(stat -c %Y \$f 2>/dev/null); [ \"\$now\" = \"\$last\" ] && continue; last=\$now
    rec_control --socket-dir=$D/rec reload-yaml >/dev/null; rec_control --socket-dir=$D/rec reload-zones; rec_control --socket-dir=$D/rec reload-lua-config
    rec_control --socket-dir=$D/rec wipe-cache . >/dev/null; done" >>$LOG/watch.log 2>&1 &
  echo $! >$RUN/watch.pid

  start_dnsdist
  sleep 2
  status_line
  # only the lines of this start: with a user already created there is no code
  local c
  c=$(tail -n +$((first + 1)) $LOG/app.log | grep -h "first setup" | tail -1 || true)
  if [ -n "$c" ]; then echo "$c"; else echo "users already created: log in with your password (forgotten? $D/nodusdns -config $D/config.yaml -reset-password NAME)"; fi
  echo "page: ssh -L $HTTPS:127.0.0.1:$HTTPS user@server, then https://127.0.0.1:$HTTPS"
}

stop_all() { for n in dnsdist watch recursor forwarder app; do stop_one $n; done; }

status_line() {
  local s="" n p
  for n in app forwarder recursor watch dnsdist; do
    if p=$(pidof_test $n); then s="$s $n✓"; else s="$s $n✗"; fi
  done
  printf "%s https://127.0.0.1:%s  DNS %s  DoT/DoQ %s  DoH/DoH3 %s |%s" $ED $HTTPS $DNS $DOT $DOH "$s"
  if pidof_test dnsdist >/dev/null; then
    echo -n " | example.com → "; dig @127.0.0.1 -p $DNS example.com +short +time=3 | head -1
  else
    echo
  fi
}

case "${1:-}" in
  start) start ;;
  stop) stop_all ;;
  status) status_line ;;
  apply) apply ;;
  log) tail -n 20 $LOG/*.log ;;
  check)
    echo -n "DNS $DNS: "; dig @127.0.0.1 -p $DNS example.com +short +time=3 | head -1
    (cd test/encrypted && go run . -ca $D/tls/fullchain.pem -name dns.test \
      -dot 127.0.0.1:$DOT -doh https://127.0.0.1:$DOH/dns-query \
      -doq 127.0.0.1:$DOT -doh3 https://127.0.0.1:$DOH/dns-query \
      -panel https://127.0.0.1:$HTTPS/dns-query) ;;
  clean) stop_all; rm -rf "$D"; echo "deleted $D" ;;
  *) sed -n 2,18p "$0"; exit 1 ;;
esac
