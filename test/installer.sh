#!/bin/bash
# Test of install.sh without root and without touching this machine: /etc,
# /usr/local, /var/lib and /run are empty copies in memory (user namespace), and
# systemctl, apt, dnsdist, dig... are stand-ins that only note what is asked.
#
#   bash test/installer.sh
#
# It checks the script (order, files, going back after a failure), not the real
# services: for those the real installation is needed.
set -uo pipefail
SELF=$(readlink -f "$0") REPO=$(dirname "$(dirname "$(readlink -f "$0")")")

if [ "${1:-}" != --inside ]; then
  [ "$(id -u)" != 0 ] || { echo "run it as a normal user, never as root"; exit 1; }
  bad=0
  for t in suse suse-fail fresh fresh-files fresh-recursor fresh-config fresh-dnsdist fresh-kill fresh-retry \
    update update-app update-recursor update-config update-port update-dnsdist update-active update-kill update-addr \
    update-once update-servfail update-dead update-copy update-nocopy update-older \
    uninstall uninstall-none uninstall-recursor uninstall-resolv fresh-none repo repo-modern repo-libs terminal terminal-fail silent; do
    if out=$(unshare -Urmn bash "$SELF" --inside "$t" 2>&1); then echo "ok   $t"; else echo "ERR  $t"; sed 's/^/     /' <<<"$out"; bad=$((bad + 1)); fi
  done
  [ $bad = 0 ] && echo "ALL OK" || { echo "$bad ERRORS"; exit 1; }
  exit 0
fi

T=$2
set -e
W=$(mktemp -d); mount -t tmpfs t "$W"
mkdir -p "$W/etc" "$W/bin" "$W/state"
cp -a /etc/passwd /etc/group /etc/nsswitch.conf /etc/ld.so.cache "$W/etc/" 2>/dev/null || true
mkdir -p "$W/etc/ssl"; cp -L /etc/ssl/openssl.cnf "$W/etc/ssl/"
cp -a /etc/alternatives "$W/etc/" 2>/dev/null || true
mount -t tmpfs t /usr/local; mount -t tmpfs t /var/lib; mount -t tmpfs t /run; mount -t tmpfs t /var/log
mount --bind "$W/etc" /etc
# from here on /etc is ours: if not, stop at once
touch /etc/.fake; [ -e "$W/etc/.fake" ]; rm /etc/.fake
ip link set lo up 2>/dev/null || true
mkdir -p /usr/local/bin /etc/apt/sources.list.d /etc/apt/preferences.d /etc/apt/keyrings /etc/dnsdist /etc/powerdns /etc/systemd/system /etc/systemd/resolved.conf.d
printf 'ID=ubuntu\nVERSION_CODENAME=%s\nVERSION_ID=%s\n' "${CODENAME:-noble}" "${OSVER:-24.04}" >/etc/os-release
echo '-- original dnsdist' >/etc/dnsdist/dnsdist.conf
ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
S=$W/state; export S W REPO FAIL="" CODENAME_OK=noble

stub() { cat >"$W/bin/$1"; chmod +x "$W/bin/$1"; }
stub systemctl <<'X'
#!/bin/bash
echo "systemctl $*" >>$S/log
q=0; a=(); for x in "$@"; do case $x in --quiet) q=1 ;; --now) now=1 ;; -*) ;; *) a+=("$x") ;; esac; done
c=${a[0]}; u=("${a[@]:1}")
n() { case $1 in *.*) echo $1 ;; *) echo $1.service ;; esac; }
# with the new version one service does not stay up
broken() { [ -e $S/new ] && grep -q -- '-- lua 2' /etc/dnsdist/nodusdns.lua && case $FAIL in active) [ $1 = dnsdist.service ] ;; app) [ $1 = nodusdns.service ] ;; *) false ;; esac; }
up() { broken $1 && return 0
  touch "$S/on-$1"
  [ "$1" = nodusdns.service ] && [ "$FAIL" != app ] && { D=/var/lib/nodusdns; mkdir -p $D/recursor/inc
    for f in nodusdns.db block.cdb allow.cdb nx.cdb records.cdb private.cdb rebind_ok.cdb recursor/forward.yml recursor/nta.lua recursor/inc/zones.yml; do echo x >$D/$f; done; }
  return 0; }
case $c in
  start|restart) for x in "${u[@]}"; do up $(n $x); done ;;
  enable) [ -z "${now:-}" ] || for x in "${u[@]}"; do up $(n $x); done ;;
  stop) for x in "${u[@]}"; do rm -f $S/on-$(n $x); done ;;
  disable) [ -z "${now:-}" ] || for x in "${u[@]}"; do rm -f $S/on-$(n $x); done ;;
  is-active) for x in "${u[@]}"; do [ -e $S/on-$(n $x) ] || exit 3; done ;;
esac
exit 0
X
stub dig <<'X'
#!/bin/bash
echo "dig $*" >>$S/log
case "$*" in
  *"-p 5300"*) [ "$FAIL" = recursor ] && exit 9 ;;
  *example.*|*iana.org*)
    [ "$FAIL" = dnsdist ] && exit 9
    [ "$FAIL" = addr ] && [[ "$*" != *@192.0.2.7* ]] && exit 9
    [ "$FAIL" = kill ] && { kill -TERM $(cat $S/pid); sleep 1; } ;;
esac
r=NOERROR n=1
# dnsdist answers with an error. servfail: only the new version; dead: also the
# old one put back; once: only for the first name
case "$FAIL" in
  servfail) grep -q -- '-- lua 2' /etc/dnsdist/nodusdns.lua && [[ "$*" != *"-p 5300"* ]] && r=SERVFAIL n=0 ;;
  dead) [[ "$*" != *"-p 5300"* ]] && r=SERVFAIL n=0 ;;
  once) [[ "$*" == *example.com* && "$*" != *"-p 5300"* ]] && r=SERVFAIL n=0 ;;
esac
echo ";; ->>HEADER<<- opcode: QUERY, status: $r, id: 1"
echo ";; flags: qr rd ra; QUERY: 1, ANSWER: $n, AUTHORITY: 0, ADDITIONAL: 1"
X
stub dnsdist <<'X'
#!/bin/bash
[ "$FAIL" != config ] || { echo "bad config"; exit 1; }
X
stub ss <<'X'
#!/bin/bash
[ "$FAIL" = port ] && [ -e $S/new ] && [ ! -e $S/on-dnsdist.service ] && [[ "$*" == *":53" ]] && echo 'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("named",pid=1,fd=2))'
exit 0
X
stub install <<'X'
#!/bin/bash
a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift ;; *) a+=("$1") ;; esac; shift; done
exec /usr/bin/install "${a[@]}"
X
stub getent <<'X'
#!/bin/bash
echo _dnsdist
X
stub apt-get <<'X'
#!/bin/bash
echo "apt-get $*" >>$S/log
X
stub curl <<'X'
#!/bin/bash
# the PowerDNS repository has only the CODENAME_OK release
for x in "$@"; do case $x in *dists/*) [[ $x == */dists/$CODENAME_OK-* ]] || exit 22 ;; esac; done
while [ $# -gt 0 ]; do [ "$1" = -o ] && [ "$2" != /dev/null ] && echo key >"$2"; shift; done
exit 0
X
stub gpg <<'X'
#!/bin/bash
echo pub:
echo fpr:::::::::9FAAA5577E8FCF62093D036C1B0C6205FD380FBB:
X
stub journalctl <<'X'
#!/bin/bash
echo 'first setup: open the page and use the code TEST-CODE'
X
stub setpriv <<'X'
#!/bin/bash
echo "setpriv $*" >>$S/log
while [ "$1" != -- ]; do shift; done; shift; exec "$@"
X
for c in chown useradd userdel sleep systemd-detect-virt; do echo 'exit 0' | stub $c; done
echo 'echo 2.0' | stub dpkg-query
# recursor.conf of the package: with $S/changed it was changed by hand (dpkg then ends with an error)
stub dpkg <<'X'
#!/bin/bash
[ "$1" = -V ] || exec /usr/bin/dpkg "$@"
[ ! -e $S/changed ] || { echo "??5?????? c /etc/powerdns/recursor.conf"; exit 1; }
X
export PATH=$W/bin:$PATH

# openSUSE with dnsdist and Recursor already compiled: compiling needs the real system
case $T in suse*)
  printf 'ID=opensuse-leap\nVERSION_ID=16.1\nPRETTY_NAME="openSUSE Leap 16.1"\n' >/etc/os-release
  mkdir -p /var/lib/nodusdns-build /etc/NetworkManager
  # the versions of deploy/opensuse.sh: without a network they are the newest
  (. "$REPO/deploy/opensuse.sh"; printf 'dnsdist %s leap16.1\nrecursor %s leap16.1\n' "$SUSE_DNSDIST" "$SUSE_RECURSOR") >/var/lib/nodusdns-build/versions
  rm -f /etc/dnsdist/dnsdist.conf # no package, no configuration
  for c in pdns_recursor restorecon ldconfig; do echo 'exit 0' | stub $c; done
  echo 'echo "zypper $*" >>$S/log; exit 1' | stub zypper
  echo 'echo "apt used" >>$S/log; exit 1' | stub apt-get
  echo 'echo "default via 192.0.2.1 dev eth0"' | stub ip
  stub firewall-cmd <<'X'
#!/bin/bash
echo "firewall-cmd $*" >>$S/log
case "$*" in *get-zone*) echo public ;; *list-ports*) echo 22/tcp 80/tcp ;; esac
X
esac

# the "binary": version $1
pkg() {
  mkdir -p "$W/pkg$1"
  cat >"$W/pkg$1/nodusdns" <<X
#!/bin/bash
case "\$1" in
  -version) echo "nodusDNS $1" ;;
  -help) [ "\$FAIL" = older ] && [ $1 = 2 ] || echo "  -backup" >&2 ;;
  -config) echo "copy by $1, dnsdist rules \$(tail -n1 /etc/dnsdist/nodusdns.lua)" >>$S/copies
    [ "\$FAIL" != copy ] && [ "\$FAIL" != nocopy ] || { echo "disk full" >&2; exit 1; }
    echo /var/lib/nodusdns/backups/copy.tar.gz ;;
  -export-files) mkdir -p "\$2"; cp -r $REPO/deploy/*.{sh,lua,path,service} $REPO/deploy/crowdsec "\$2/"; echo "-- lua $1" >>"\$2/dnsdist-nodusdns.lua" ;;
esac
X
  chmod +x "$W/pkg$1/nodusdns"
}
pkg 1; pkg 2
run() { # version, options: like sudo bash install.sh
  local v=$1; shift
  : >"$W/out"
  bash -c 'echo $$ >$S/pid; exec bash "$@"' _ "$REPO/install.sh" --from-dir "$W/pkg$v" --yes --no-swap --dns-ip 192.0.2.7 "$@" >"$W/out" 2>&1 </dev/null
}
snap() { (cd / && find etc usr/local -mindepth 1 -path etc/nodusdns/tls -prune -o \( -type f -o -type l \) -print0 | sort -z | while IFS= read -r -d '' f; do
  if [ -L "$f" ]; then echo "$f -> $(readlink "$f")"; else echo "$f $(stat -c %a "$f") $(sha256sum <"$f")"; fi; done; cd "$S" && ls on-* 2>/dev/null) || true; }
fail() { echo "FAILED: $*"; cat "$W/out"; exit 1; }
same() { diff "$W/before" <(snap) || fail "not as before"; }

touch $S/on-systemd-resolved.service $S/on-dnsdist.service $S/on-pdns-recursor.service $S/changed
case $T in
  fresh)
    run 1 --no-pdns-repo || fail "installation"
    grep -q TEST-CODE "$W/out" || fail "no code"
    ! grep -q TEST-CODE /var/log/nodusdns-install.log || fail "code in the log"
    [ "$(stat -c %a /var/log/nodusdns-install.log)" = 600 ] || fail "log readable by everyone"
    grep -qx '\[8/8\] Final checks: OK' "$W/out" || fail "steps"
    ! grep -q $'\033' "$W/out" /var/log/nodusdns-install.log || fail "colours outside the terminal"
    [ "$(grep -c '^nameserver' /etc/resolv.conf)" -ge 2 ] || fail resolv.conf
    diff -r "$REPO/deploy/crowdsec" /usr/local/lib/nodusdns/crowdsec || fail "CrowdSec files"
    [ -x /usr/local/lib/nodusdns/crowdsec/nodusdns-allowlist.sh ] || fail "CrowdSec script not executable"
    ! grep -qi crowdsec "$S/log" && [ ! -e /etc/crowdsec ] || fail "CrowdSec touched"
    [ -z "$(ls -d /tmp/tmp.*/old 2>/dev/null)" ] || fail "temporary folder left"
    if [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 0 ] && grep -q . /proc/net/if_inet6; then
      grep -qF 'addLocal("[::]:53"' /etc/dnsdist/dnsdist.conf || fail "IPv6 off"
      grep -qF 'ndTLSAddr = {"0.0.0.0", "::"}' /etc/dnsdist/dnsdist.conf || fail "DoT IPv6 off"
    fi ;;
  fresh-retry) # a failed attempt, then a good one
    snap >"$W/before"; export FAIL=recursor
    if run 1 --no-pdns-repo --http-port 8080; then fail "it had to fail"; fi
    FAIL=""; run 1 --no-pdns-repo || fail "second attempt"
    grep -q '":80"' /etc/nodusdns/config.yaml || fail "the ports of the failed attempt stayed" ;;
  uninstall-*|fresh-none) # dnsdist without a configuration of its own: it must stay off
    rm -f /etc/dnsdist/dnsdist.conf $S/on-dnsdist.service
    case $T in
      uninstall-resolv) rm $S/changed /etc/resolv.conf; echo 'nameserver 127.0.0.1' >/etc/resolv.conf ;; # the Recursor in use
      uninstall-recursor) ;; # its recursor.conf was changed by hand
      *) rm $S/changed $S/on-pdns-recursor.service ;;
    esac
    snap >"$W/before"
    if [ $T = fresh-none ]; then
      export FAIL=dnsdist
      if run 1 --no-pdns-repo; then fail "it had to fail"; fi
    else
      run 1 --no-pdns-repo || fail "installation"
      run 1 --uninstall || fail uninstall
      rm -rf /etc/nodusdns
    fi
    grep -q 'disable --now dnsdist' $S/log || fail "dnsdist still enabled"
    same ;;
  fresh-*)
    snap >"$W/before"; export FAIL=${T#fresh-}; [ $FAIL != files ] || FAIL=app
    if run 1 --no-pdns-repo; then fail "it had to fail"; fi
    grep -q "Putting the system back as it was: OK" "$W/out" || fail "no rollback"
    same ;;
  terminal*) # in a real terminal: colours and marks
    command -v script >/dev/null || { echo "script is missing"; exit 1; }
    [ $T = terminal ] || export FAIL=dnsdist
    TERM=xterm-256color LC_ALL=C.UTF-8 script -qec "bash $REPO/install.sh --from-dir $W/pkg1 --yes --no-swap --no-pdns-repo --dns-ip 192.0.2.7" "$W/out" >/dev/null </dev/null || true
    grep -q $'\033' "$W/out" || fail "no colours"
    if [ $T = terminal ]; then [ "$(grep -c ✔ "$W/out")" -ge 9 ] && grep -q TEST-CODE "$W/out" || fail marks
    else grep -q ✗ "$W/out" && grep -q "does not answer on port 53" "$W/out" || fail marks; fi
    [ -z "${SHOW:-}" ] || cat "$W/out" ;;
  silent) # a command that fails without a message of ours
    printf '#!/bin/bash\necho "openssl went wrong"; exit 1\n' | stub openssl
    if run 1 --no-pdns-repo; then fail "it had to fail"; fi
    grep -q "Unexpected error" "$W/out" && grep -q "openssl went wrong" "$W/out" || fail "no explanation" ;;
  uninstall)
    snap >"$W/before"; run 1 --no-pdns-repo || fail "installation"
    run 2 --no-pdns-repo || fail update
    touch /etc/systemd/system/nodusdns-crowdsec-allowlist.{path,service} /usr/local/lib/nodusdns/nodusdns-allowlist.sh # step 4 of the CrowdSec README
    run 1 --uninstall || fail uninstall
    [ ! -e /etc/powerdns/recursor.yml ] || fail "our recursor.yml stayed"
    rm -rf /etc/nodusdns; same ;;
  suse*) # NetworkManager, firewalld and the daily check, and then back
    touch $S/on-NetworkManager.service $S/on-firewalld.service; rm -f $S/on-dnsdist.service $S/on-pdns-recursor.service
    cp "$REPO/deploy/opensuse.sh" "$W/pkg1/"
    snap >"$W/before"
    if [ $T = suse-fail ]; then
      export FAIL=dnsdist
      if run 1; then fail "it had to fail"; fi
      [ ! -e /var/lib/nodusdns-build/firewall ] || fail "ports opened before the final checks"
    else
      run 1 || fail "installation"
      grep -q 'dns=none' /etc/NetworkManager/conf.d/90-nodusdns.conf || fail "NetworkManager"
      [ "$(wc -l </var/lib/nodusdns-build/firewall)" = 6 ] && ! grep -q 80/tcp /var/lib/nodusdns-build/firewall || fail "ports"
      [ -e $S/on-nodusdns-updates.timer.service ] || [ -e $S/on-nodusdns-updates.timer ] || fail "timer"
      ! grep -qE '^zypper|apt used' $S/log || fail "packages touched"
      run 1 --uninstall || fail uninstall
      grep -q 'remove-port=853/udp' $S/log && ! grep -q 'remove-port=80/tcp' $S/log || fail "ports not closed"
      rm -rf /etc/nodusdns
    fi
    same ;;
  update*)
    run 1 --no-pdns-repo || fail "installation"
    [ ! -e $S/copies ] || fail "a copy at the first installation"
    snap >"$W/before"; touch $S/new; export FAIL=${T#update}; FAIL=${FAIL#-}
    [ "$T" != update-addr ] || printf 'addr=192.0.2.7\ndns=53\ndot=853\nhttp=80\nhttps=443\n' >/var/lib/nodusdns/listen.conf
    case $T in
      update|update-addr|update-once) touch /usr/local/lib/nodusdns/crowdsec/old-file /usr/local/lib/nodusdns/nodusdns-allowlist.sh
        run 2 --no-pdns-repo || fail update
        [ "$(cat $S/copies)" = "copy by 2, dnsdist rules -- lua 1" ] || fail "copy of the settings"
        grep -q 'setpriv --reuid=nodusdns .* -backup$' $S/log || fail "copy not made as nodusdns"
        [ ! -e /usr/local/lib/nodusdns/crowdsec/old-file ] || fail "old CrowdSec file left"
        [ -e /usr/local/lib/nodusdns/nodusdns-allowlist.sh ] || fail "allowlist script in use deleted"
        grep -q -- "-- lua 2" /etc/dnsdist/nodusdns.lua || fail "old files" ;;
      update-copy) # the copy fails: nothing is changed, not even started
        cp $S/log $S/log1
        if run 2 --no-pdns-repo; then fail "it had to fail"; fi
        grep -q "nothing was changed" "$W/out" && grep -q "disk full" /var/log/nodusdns-install.log || fail "no explanation"
        ! diff $S/log1 $S/log | grep -E 'apt-get|systemctl (stop|restart|start|enable)' || fail "something was touched"
        same ;;
      update-nocopy) run 2 --no-pdns-repo --no-backup || fail update
        [ ! -e $S/copies ] || fail "copy made with --no-backup" ;;
      update-older) # a version without -backup: the installed one makes the copy
        run 2 --no-pdns-repo || fail update
        grep -q "^copy by 1," $S/copies || fail "no copy" ;;
      *) if run 2 --no-pdns-repo; then fail "it had to fail"; fi
        if [ $T = update-dead ]; then
          grep -q "the files are back but the DNS does not answer" "$W/out" || fail "an error taken for an answer"
        else grep -q "The previous version is back and answers" "$W/out" || fail "no rollback"; fi
        [ $T != update-servfail ] || grep -q "example.net from 127.0.0.1 port 53: SERVFAIL" /var/log/nodusdns-install.log || fail "answer not in the log"
        FAIL="" ; same ;;
    esac ;;
  repo*)
    d=/etc/apt/sources.list.d
    old() { echo "deb [signed-by=/etc/apt/keyrings/$1-pub.asc] http://repo.powerdns.com/ubuntu noble-$1 main"; }
    if [ $T = repo-modern ]; then # what "apt modernize-sources" leaves
      old dnsdist-21 >$d/pdns-dnsdist.list.bak; old rec-54 >$d/pdns-rec.list
      printf 'Types: deb\nURIs: http://repo.powerdns.com/ubuntu/\nSuites: noble-dnsdist-21\nComponents: main\n' >$d/pdns-dnsdist.sources
    fi
    if [ $T = repo-libs ]; then
      printf 'ID=ubuntu\nVERSION_CODENAME=resolute\nVERSION_ID=26.04\n' >/etc/os-release
      echo 'deb http://archive.ubuntu.com/ubuntu noble main' >$d/nodusdns-libs.list
    fi
    run 1 || fail "installation"; run 2 || fail update
    [ -z "$(ls $d/*.list 2>/dev/null)" ] || fail "old format left: $(ls $d)"
    [ "$(cat $d/*.sources | grep -c 'Suites: noble-dnsdist-21')" = 1 ] || fail "dnsdist repository"
    [ "$(cat $d/*.sources | grep -c 'Suites: noble-rec-54')" = 1 ] || fail "Recursor repository"
    if [ $T = repo-libs ]; then
      grep -qx 'Suites: noble noble-updates noble-security' $d/nodusdns-libs.sources || fail libraries
      [ -s /etc/apt/preferences.d/nodusdns-libs ] || fail "no low priority for the libraries"
    else [ ! -e $d/nodusdns-libs.sources ] || fail "libraries not needed"; fi ;;
esac
