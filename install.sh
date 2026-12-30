#!/bin/bash
# nodusDNS Community: one-command install (Debian/Ubuntu, openSUSE Leap 16; systemd).
# Options and what it does: bash install.sh --help
#
#   curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash
#
# Everything is inside main(), called on the last line: with curl | bash the
# script is read entirely before starting, and apt/dpkg read from
# /dev/null, not from the pipe.
set -euo pipefail

main() {

VERSION=v0.1.0-beta.4
RELEASE_BASE=https://github.com/mikeleord/nodusDNS/releases/download
PDNS_KEY_URL=https://repo.powerdns.com/FD380FBB-pub.asc
PDNS_KEY_FPR=9FAAA5577E8FCF62093D036C1B0C6205FD380FBB

BIN=/usr/local/bin/nodusdns
ETC=/etc/nodusdns
DATA=/var/lib/nodusdns
LIB=/usr/local/lib/nodusdns
UNITS=/etc/systemd/system
DD_CONF=/etc/dnsdist/dnsdist.conf
REC_CONF=/etc/powerdns/recursor.yml
ORIG=.nodusdns-orig
# openSUSE only: what deploy/opensuse.sh left for the next runs
SUSE_DONE=/var/lib/nodusdns-build/opensuse.sh

YES=0 FROM_DIR="" FROM_RELEASE=0 RELEASE_URL="" PDNS_REPO=1 SWAP=1 BACKUP=1 UNINSTALL=0 PURGE=0
SWAPFILE=/swapfile.nodusdns
DNS_IP="" HTTP_PORT=80 HTTPS_PORT=443 DNS_PORT=53 DOT_PORT=853

# ---- what is shown ----
# 8 is the screen, 9 its stderr. During the installation the normal output goes to
# the log instead: whatever a command or an echo prints ends up there.
exec 8>&1 9>&2
LOG="" STEP=0 STEPS=8 LINE="" LINE_T0=0 SPIN="" WARNINGS=() DIED=0
LIVE=0 B="" DIM="" RED="" GREEN="" YELLOW="" CYAN="" N="" YES_MARK=OK NO_MARK=FAILED
if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then
  LIVE=1
  if [ -z "${NO_COLOR:-}" ] && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
    B=$(tput bold) N=$(tput sgr0) DIM=$(tput dim || true)
    RED=$(tput setaf 1) GREEN=$(tput setaf 2) YELLOW=$(tput setaf 3) CYAN=$(tput setaf 6)
  fi
fi
FRAMES=('|' / - '\')
if [ "$LIVE" = 1 ] && [ "$(locale charmap 2>/dev/null)" = UTF-8 ]; then
  YES_MARK=✔ NO_MARK=✗ FRAMES=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
fi

show() { printf '%s\n' "$*" >&8; }
log() { [ -z "$LOG" ] || printf '%s\n' "$*" >>"$LOG"; }
# a line that ends with its outcome: "[3/8] Installing dnsdist ..... ✔"
begin() { # $1 text
  finish ok
  LINE=$1 LINE_T0=$SECONDS
  log ""; log "== $LINE  ($(date '+%F %T'))"
  [ "$LIVE" = 1 ] || return 0
  local dots=................................................
  printf '%s %s%s%s ' "$LINE" "$DIM" "${dots:${#LINE}}" "$N" >&8
  ( # the moving mark, until finish stops it or the script is gone
    i=0
    while kill -0 $$ 2>/dev/null; do
      printf '%s%s%s\b' "$CYAN" "${FRAMES[i++ % ${#FRAMES[@]}]}" "$N"
      sleep 0.1
    done
  ) >&8 2>/dev/null </dev/null &
  SPIN=$!
}
finish() { # ok | failed. KILL: during a rollback TERM is ignored, by the mark too
  local t w
  [ -n "$LINE" ] || return 0
  if [ -n "$SPIN" ]; then kill -KILL "$SPIN" 2>/dev/null || true; wait "$SPIN" 2>/dev/null || true; SPIN=""; fi
  t=$((SECONDS - LINE_T0))
  [ "$t" -ge 3 ] && t=" $DIM${t}s$N" || t=""
  if [ "$LIVE" = 1 ]; then
    if [ "$1" = ok ]; then show "$GREEN$B$YES_MARK$N$t"; else show "$RED$B$NO_MARK$N$t"; fi
  else
    if [ "$1" = ok ]; then show "$LINE: $YES_MARK"; else show "$LINE: $NO_MARK"; fi
  fi
  log "== $1"
  LINE=""
  if [ ${#WARNINGS[@]} -gt 0 ]; then
    for w in "${WARNINGS[@]}"; do show "      $YELLOW! $w$N"; done
    WARNINGS=()
  fi
}
step() { STEP=$((STEP + 1)); begin "[$STEP/$STEPS] $1"; }
# a warning waits for the end of the line in progress
warn() {
  log "warning: $*"
  if [ -n "$LINE" ]; then WARNINGS+=("$*"); else show "$YELLOW! $*$N"; fi
}
die() {
  DIED=1
  log "error: $*"
  finish failed
  printf '\n  %s%s %s%s\n' "$RED$B" "$([ "$LIVE" = 1 ] && echo "$NO_MARK" || echo Error:)" "$*" "$N" >&9
  exit 1
}
# from here on the details go to the log. Never the code of the first user
start_log() {
  LOG=/var/log/nodusdns-install.log
  rm -f "$LOG"
  (umask 077 && : >"$LOG") 2>/dev/null || { LOG=/dev/null; }
  exec >>"$LOG" 2>&1
}
# final reminder: little RAM without swap, or swap just created
low_ram_note() {
  local swap_mb size=2048
  exec 1>&8 # to the screen: it is the last thing
  swap_mb=$(awk '/^SwapTotal:/ {print int($2/1024)}' /proc/meminfo)
  [ "$MEM_MB" -lt 1900 ] || return 0
  echo
  if [ "$swap_mb" -gt 0 ]; then
    echo "   Memory:         low RAM ($MEM_MB MB), swap active ($swap_mb MB): that is fine"
    return 0
  fi
  warn "Low RAM ($MEM_MB MB) and no swap: enabling swap is recommended."
  echo "   Without it, a memory spike (many lists, updates) can freeze the server."
  if systemd-detect-virt -cq 2>/dev/null; then
    echo "   This is a container: swap is enabled on the host machine (e.g. Proxmox: Resources, Swap)."
    return 0
  fi
  if [ -e "$SWAPFILE" ]; then
    echo "   The file $SWAPFILE already exists but is off. To turn it back on:"
    echo "     sudo swapon $SWAPFILE"
    return 0
  fi
  [ "$(df -Pm / | awk 'NR==2 {print $4}')" -ge 6144 ] || size=1024
  echo "   To enable it ($size MB, kept after reboot) run this command:"
  echo "     sudo sh -c 'umask 077; dd if=/dev/zero of=$SWAPFILE bs=1M count=$size && mkswap $SWAPFILE && swapon $SWAPFILE && echo \"$SWAPFILE none swap sw 0 0\" >>/etc/fstab'"
}
usage() {
  cat <<'USAGE'
nodusDNS Community: one-command install (Debian/Ubuntu, openSUSE Leap 16; systemd).

  sudo bash install.sh                     from the extracted package (binary next to the script)
  sudo bash install.sh --from-dir DIR      take the nodusdns binary from DIR
  sudo bash install.sh --from-release [V]  download release V (default: this one) and verify SHA256SUMS
  sudo bash install.sh --yes               accept the defaults without asking
  sudo bash install.sh --uninstall [--purge]

Without the package, in one line (downloads and verifies the right release, amd64 or arm64):
  curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash
  curl -fsSL .../install.sh | sudo bash -s -- --yes     options go after "-s --"

Options: --dns-ip IP  --http-port N (80)  --https-port N (443)  --dns-port N (53)
         --dot-port N (853, also DoQ)  --release-url URL  --no-pdns-repo  --no-swap
         --no-backup (update without the copy of the settings)

What it does: installs dnsdist and PowerDNS Recursor (the newest version between
the distribution and the PowerDNS repository), offers a swap file when there is
less than 2 GB of RAM and no swap, moves systemd-resolved off port 53 (resolv.conf
points to nodusDNS), installs /usr/local/bin/nodusdns, writes
/etc/nodusdns/config.yaml, creates /var/lib/nodusdns, configures dnsdist and the
Recursor, starts nodusdns.service and shows the address and the code to create
the first user.
An update first saves a full copy of the settings in /var/lib/nodusdns/backups.
The configuration files it replaces are kept as *.nodusdns-orig:
--uninstall puts them back.
USAGE
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) YES=1 ;;
    --from-dir) FROM_DIR=${2:?--from-dir needs a directory}; shift ;;
    --from-release)
      FROM_RELEASE=1
      if [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; then VERSION=$2; shift; fi ;;
    --release-url) RELEASE_URL=${2:?}; FROM_RELEASE=1; shift ;;
    --no-pdns-repo) PDNS_REPO=0 ;;
    --no-swap) SWAP=0 ;;
    --no-backup) BACKUP=0 ;;
    --dns-ip) DNS_IP=${2:?}; shift ;;
    --http-port) HTTP_PORT=${2:?}; shift ;;
    --https-port) HTTPS_PORT=${2:?}; shift ;;
    --dns-port) DNS_PORT=${2:?}; shift ;;
    --dot-port) DOT_PORT=${2:?}; shift ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    -h|--help) usage 0 ;;
    *) warn "unknown option: $1"; usage 1 ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || die "root is required: run again with sudo"
command -v systemctl >/dev/null || die "systemd is required"

# copies the original only once (the first installation), never a file of ours:
# if there was none, an update must not take ours for the original
keep_orig() { [ -e "$1" ] || [ -L "$1" ] || return 0; ! grep -qs 'nodusDNS.*install\.sh' "$1" || return 0; [ -e "$1$ORIG" ] || [ -L "$1$ORIG" ] || cp -a "$1" "$1$ORIG"; }

valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

# internal ports, on 127.0.0.1 only (the same list of the panel, Settings › Protocols)
INTERNAL_PORTS="5300 6000 5199 8053 5309"
# the four ports are valid, all different and none is used inside: HTTPS is also
# DoH3 and DoT is also DoQ (UDP), so no pair can be the same
check_ports() {
  local p q names=(HTTP HTTPS DNS DoT/DoQ) ports=("$HTTP_PORT" "$HTTPS_PORT" "$DNS_PORT" "$DOT_PORT") i j
  for i in 0 1 2 3; do
    p=${ports[$i]}
    valid_port "$p" || die "invalid port for ${names[$i]}: $p"
    # 10#: "0853" is 853, not an octal number
    if [[ " $INTERNAL_PORTS " == *" $((10#$p)) "* ]] || { [ "$((10#$p))" -ge 5310 ] && [ "$((10#$p))" -le 5329 ]; }; then
      die "port $p for ${names[$i]} is used internally by nodusDNS: choose another one"
    fi
    for ((j = 0; j < i; j++)); do
      q=${ports[$j]}
      [ "$((10#$p))" != "$((10#$q))" ] || die "port $p used twice: ${names[$j]} and ${names[$i]}"
    done
  done
}

# systemd-resolved and the sockets that turn it back on
RESOLVED_UNITS=(systemd-resolved.service systemd-resolved-varlink.socket systemd-resolved-monitor.socket)
# who uses port $1/$2 (tcp|udp), empty if free
port_user() { ss -Hlnp -"${2:0:1}" "sport = :$1" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2 || true; }

# the machine has IPv6 and it is not turned off. "-s" does not work on the files
# in /proc: they always say 0 bytes, so the content is read
has_ipv6() {
  [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)" = 0 ] \
    && grep -q . /proc/net/if_inet6 2>/dev/null
}

# not configured before nodusDNS: off until the next installation, which enables it again
stop_unused() {
  systemctl disable --now "$1" 2>/dev/null || true
  systemctl reset-failed "$1" 2>/dev/null || true
  echo "   stopped $1 (it was not configured before nodusDNS)"
}

# puts the system back as it was before nodusDNS; configuration and data stay
restore_system() {
  local u f
  for u in nodusdns.service nodusdns-recursor.path nodusdns-tls.path nodusdns-listen.path nodusdns-forwarder.path nodusdns-forwarder.service; do
    systemctl disable --now "$u" 2>/dev/null || true
  done
  rm -f "$UNITS"/nodusdns.service "$UNITS"/nodusdns-recursor.{path,service} "$UNITS"/nodusdns-tls.{path,service} "$UNITS"/nodusdns-listen.{path,service} "$UNITS"/nodusdns-forwarder.{path,service}
  systemctl daemon-reload
  rm -f "$BIN" /etc/dnsdist/nodusdns.lua
  rm -rf "$LIB"
  for f in "$DD_CONF" "$REC_CONF"; do
    if [ -e "$f$ORIG" ]; then
      mv -f "$f$ORIG" "$f"; echo "   restored $f as it was before nodusDNS"
    elif grep -qs 'written by the nodusDNS install.sh' "$f"; then
      # there was none before: ours would point to files that are gone
      rm -f "$f"; echo "   removed $f (there was none before nodusDNS)"
    fi
  done
  if [ -e /etc/resolv.conf$ORIG ] || [ -L /etc/resolv.conf$ORIG ]; then
    rm -f /etc/resolv.conf; mv -f /etc/resolv.conf$ORIG /etc/resolv.conf
  fi
  # after resolv.conf: if it points here again, the Recursor was in use. Its package
  # brings a recursor.conf: only one changed by hand counts as a configuration
  if [ -e "$REC_CONF" ] || compgen -G '/etc/powerdns/recursor.d/*' >/dev/null \
    || [[ $(dpkg -V pdns-recursor 2>/dev/null) == *recursor.conf* ]] || grep -qsE '^nameserver +(127\.0\.0\.1|::1)$' /etc/resolv.conf; then
    systemctl restart pdns-recursor 2>/dev/null || true
  else
    stop_unused pdns-recursor
  fi
  # without a configuration dnsdist does not start, and systemd would try again every 2 seconds
  if [ -e "$DD_CONF" ] || [ -e "${DD_CONF%.conf}.yml" ]; then
    systemctl restart dnsdist 2>/dev/null || true
  else
    stop_unused dnsdist
  fi
  rm -f /etc/systemd/resolved.conf.d/nodusdns.conf
  rm -f /etc/systemd/system/pdns-recursor.service.d/nodusdns.conf
  rm -f /etc/systemd/system/dnsdist.service.d/nodusdns.conf
  rmdir /etc/systemd/system/pdns-recursor.service.d /etc/systemd/system/dnsdist.service.d 2>/dev/null || true
  systemctl daemon-reload
  if systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
    systemctl unmask "${RESOLVED_UNITS[@]}" >/dev/null 2>&1 || true
    if [ -f "$ETC/.resolved-was-enabled" ]; then
      systemctl enable systemd-resolved >/dev/null 2>&1 || true
      systemctl restart systemd-resolved || true # again with 53
    fi
  fi
  rm -f "$ETC/.resolved-was-enabled"
  # shellcheck source=/dev/null
  if [ -f "$SUSE_DONE" ]; then . "$SUSE_DONE"; suse_undo; fi
}

uninstall() {
  show "${B}Uninstalling nodusDNS$N"
  # put there by hand for CrowdSec: without our script they would only fail
  systemctl disable --now nodusdns-crowdsec-allowlist.path 2>/dev/null || true
  rm -f "$UNITS"/nodusdns-crowdsec-allowlist.{path,service}
  restore_system
  if [ -f "$SWAPFILE" ]; then
    # if the RAM is not enough to take back what is inside, it stays
    if swapoff "$SWAPFILE" 2>/dev/null || ! grep -q "^$SWAPFILE " /proc/swaps; then
      sed -i "\\|^$SWAPFILE |d" /etc/fstab
      rm -f "$SWAPFILE"; echo "   removed the swap file $SWAPFILE"
    else
      warn "the swap file $SWAPFILE is in use and stays in place"
    fi
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf "$ETC" "$DATA" /var/log/nodusdns-install.log
    userdel nodusdns 2>/dev/null || true
    echo "   deleted $ETC and $DATA"
  else
    echo "   configuration and data stay in $ETC and $DATA (--purge deletes them)"
  fi
  if [ ! -f "$SUSE_DONE" ]; then
    echo "dnsdist and pdns-recursor stay installed: sudo apt purge dnsdist pdns-recursor removes them."
  elif [ "$PURGE" = 1 ]; then
    suse_purge
    echo "   deleted dnsdist and pdns-recursor, compiled here (the compilers stay)"
  else
    echo "dnsdist and pdns-recursor stay installed: --uninstall --purge removes them."
  fi
  exit 0
}
[ "$UNINSTALL" = 1 ] && uninstall

# shellcheck source=/dev/null
OS_ID=$(. /etc/os-release && echo "$ID")
# shellcheck source=/dev/null
OS_CODENAME=$(. /etc/os-release && echo "${VERSION_CODENAME:-}")
# shellcheck source=/dev/null
OS_VERSION=$(. /etc/os-release && echo "${VERSION_ID:-}")
FAMILY=debian
if [ "$OS_ID" = opensuse-leap ] && [ "${OS_VERSION%%.*}" = 16 ]; then
  FAMILY=suse
  [ "$(uname -m)" = x86_64 ] || die "on openSUSE only x86_64 is supported for now"
  ARCH=amd64
else
  command -v apt-get >/dev/null || die "install.sh supports only Debian/Ubuntu (apt) and openSUSE Leap 16"
  ARCH=$(dpkg --print-architecture)
fi
case "$ARCH" in amd64|arm64) ;; *) die "unsupported architecture $ARCH (amd64, arm64)" ;; esac
start_log
WHAT=installation
[ -e "$BIN" ] && WHAT=update
show
show "  $CYAN${B}nodusDNS Community$N · $WHAT"
show "  $DIM$(. /etc/os-release && echo "${PRETTY_NAME:-$ID}") · $ARCH · details in $LOG$N"
show
[ -f "$ETC/config.yaml" ] || check_ports # before downloading; the final ones are checked below

TMP=$(mktemp -d)

# ---- if something fails halfway, back to how it was ----
# GUARD: "" nothing changed yet, "first" first installation, "update" nodusDNS was
# already here. INSTALL_OK=1 only when everything answers.
GUARD="" INSTALL_OK=0 NEWCONF=0 COPY=""
OLD=$TMP/old WAS_ACTIVE="" RESOLVED_ACTIVE=0
# everything the installation replaces, except packages and data
OUR_FILES=("$BIN" "$LIB" /etc/dnsdist/nodusdns.lua "$DD_CONF" "$REC_CONF" "$ETC/config.yaml" "$ETC/install.env"
  /etc/resolv.conf /etc/systemd/resolved.conf.d/nodusdns.conf
  /etc/systemd/system/pdns-recursor.service.d/nodusdns.conf /etc/systemd/system/dnsdist.service.d/nodusdns.conf
  "$UNITS"/nodusdns.service "$UNITS"/nodusdns-{recursor,tls,listen,forwarder}.{path,service})
OUR_UNITS=(pdns-recursor.service nodusdns.service dnsdist.service
  nodusdns-forwarder.path nodusdns-forwarder.service nodusdns-recursor.path nodusdns-tls.path nodusdns-listen.path)

# where dnsdist answers: only on the addresses chosen in the panel, if any
# true if the server gives a real answer: an error (SERVFAIL...) is not enough
answers() { # $1 server, $2 port, $3 name
  local out st
  out=$(dig "@$1" -p "$2" "$3" +time=2 +tries=1 2>&1) || true
  st=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out" | head -n1)
  [ "$st" = NOERROR ] && grep -qE 'ANSWER: [1-9]' <<<"$out" && return 0
  log "$(date +%T) $3 from $1 port $2: ${st:-no answer}"
  return 1
}
# up to 15 attempts, changing name: the Recursor may keep refusing for a minute a
# name that had an error, even when the others are fine
wait_answers() { # $1 server, $2 port, $3... names
  local at=$1 port=$2 i
  shift 2
  for i in $(seq 0 14); do
    answers "$at" "$port" "${@:$((i % $# + 1)):1}" && return 0
    sleep 1
  done
  return 1
}
dns_at() {
  local a
  a=$(sed -n 's/^addr=//p' "$DATA/listen.conf" 2>/dev/null | head -n1)
  case "$a" in ""|0.0.0.0) echo 127.0.0.1 ;; ::) echo ::1 ;; *) echo "$a" ;; esac
}

# called right before the first change
start_guard() {
  local f u
  if [ -e "$BIN" ] && [ -e "$UNITS/nodusdns.service" ]; then
    mkdir -p "$OLD"
    for f in "${OUR_FILES[@]}"; do
      if [ -e "$f" ] || [ -L "$f" ]; then mkdir -p "$OLD${f%/*}" && cp -a "$f" "$OLD$f"; fi
    done
    for u in "${OUR_UNITS[@]}"; do
      if systemctl is-active --quiet "$u" 2>/dev/null; then WAS_ACTIVE="$WAS_ACTIVE $u"; fi
    done
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then RESOLVED_ACTIVE=1; fi
    GUARD=update
  else
    GUARD=first
  fi
}

rollback() {
  local f u
  show
  if [ "$GUARD" = first ]; then
    begin "  Putting the system back as it was"
    restore_system
    # the answers of this attempt must not decide the next one
    [ "$NEWCONF" = 1 ] && rm -f "$ETC/config.yaml" "$ETC/install.env"
    finish ok
    show "    dnsdist and pdns-recursor stay installed, data stays in $DATA"
    return 0
  fi
  begin "  Putting the previous version back"
  for u in "${OUR_UNITS[@]}"; do systemctl stop "$u" 2>/dev/null; done
  for f in "${OUR_FILES[@]}"; do
    rm -rf "$f"
    if [ -e "$OLD$f" ] || [ -L "$OLD$f" ]; then
      cp -a "$OLD$f" "$f" || warn "$f not restored"
    fi
  done
  systemctl daemon-reload
  [ "$RESOLVED_ACTIVE" = 1 ] && systemctl restart systemd-resolved 2>/dev/null
  systemctl reset-failed "${OUR_UNITS[@]}" 2>/dev/null
  for u in $WAS_ACTIVE; do systemctl start "$u" 2>/dev/null || warn "$u does not start: systemctl status $u"; done
  if wait_answers "$(dns_at)" "$DNS_PORT" localhost; then
    finish ok
    show "    The previous version is back and answers"
    [ -z "$COPY" ] || show "    Settings from before the update: Settings › Backup, or $COPY"
    return 0
  fi
  warn "the files are back but the DNS does not answer: systemctl status dnsdist pdns-recursor nodusdns"
  finish failed
}

cleanup() {
  local rc=$?
  set +e
  trap - EXIT
  trap '' INT TERM HUP # nobody stops it halfway
  if [ "$INSTALL_OK" = 0 ] && [ "$DIED" = 0 ]; then
    finish failed
    case "$rc" in
      129|130|143) show; show "  $RED${B}Interrupted$N" ;;
      *) # a command failed without a message of ours: its last words
        show; show "  $RED${B}Unexpected error$N"
        [ "$LOG" = /dev/null ] || grep -v '^== \|^$' "$LOG" | tail -n 5 | sed 's/^/    /' >&8 ;;
    esac
  fi
  if [ -n "$GUARD" ] && [ "$INSTALL_OK" = 0 ]; then
    rollback
    [ "$rc" != 0 ] || rc=1
  fi
  rm -rf "$TMP"
  rm -f "$BIN.check" "$BIN.new" "$DD_CONF.new"
  [ "$INSTALL_OK" = 1 ] || [ "$LOG" = /dev/null ] || show "    Details: $LOG"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ---- 1) binary ----
step "Checking the package"
SRC=""
if [ -n "$FROM_DIR" ]; then
  SRC=$FROM_DIR/nodusdns
elif [ "$FROM_RELEASE" = 0 ] && [ -f "$0" ] && [ -f "$(dirname "$0")/nodusdns" ]; then
  # with curl | bash $0 is "bash": no binary next to it, the release is downloaded
  SRC=$(dirname "$0")/nodusdns
fi
if [ -z "$SRC" ]; then
  command -v curl >/dev/null || [ "$FAMILY" != suse ] || die "curl is required: sudo zypper install curl"
  command -v curl >/dev/null || { apt-get update -qq </dev/null && apt-get install -y -qq curl ca-certificates </dev/null >/dev/null; }
  PKG=nodusdns-$VERSION-linux-$ARCH.tar.gz
  BASE=${RELEASE_URL:-$RELEASE_BASE/$VERSION}
  log "downloading $BASE/$PKG"
  NOREL="cannot download release $VERSION from $BASE: it must exist, with $PKG and SHA256SUMS attached, and the repository must be readable without login"
  curl -fsSL -o "$TMP/$PKG" "$BASE/$PKG" || die "$NOREL (download of $PKG failed)"
  curl -fsSL -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS" || die "$NOREL (download of SHA256SUMS failed)"
  # some servers answer 200 with a web page (login, error) instead of the file
  if ! gzip -t "$TMP/$PKG" 2>/dev/null; then
    die "$NOREL (instead of the package it got $(head -c 200 "$TMP/$PKG" | grep -qi '<html' && echo 'a web page' || echo 'a file that is not a tar.gz'))"
  fi
  grep -q " $PKG\$" "$TMP/SHA256SUMS" || die "$NOREL (SHA256SUMS does not list $PKG)"
  (cd "$TMP" && grep " $PKG\$" SHA256SUMS | sha256sum -c --quiet -) || die "wrong checksum for $PKG: the package is damaged or does not match SHA256SUMS"
  tar -xzf "$TMP/$PKG" -C "$TMP" || die "cannot extract $PKG"
  SRC=$TMP/nodusdns-$VERSION-linux-$ARCH/nodusdns
fi
[ -f "$SRC" ] || die "binary not found: $SRC (build it with bash deploy/build.sh or use --from-release)"
SUSE=$(dirname "$SRC")/opensuse.sh
[ "$FAMILY" != suse ] || [ -f "$SUSE" ] || SUSE=$(dirname "$SRC")/deploy/opensuse.sh # from the source tree
[ "$FAMILY" != suse ] || [ -f "$SUSE" ] || die "opensuse.sh not found next to $SRC"
# tried where it will be installed: /tmp may be mounted noexec
mkdir -p "$(dirname "$BIN")"
install -m 0755 "$SRC" "$BIN.check"
"$BIN.check" -version >/dev/null 2>&1 || die "$SRC does not run on this machine (architecture $ARCH?)"
SRC=$BIN.check
VERSION_TEXT=$("$SRC" -version)
log "$VERSION_TEXT"
finish ok

# ---- 2) questions ----
first_ip() { ip -4 -o route get 1.1.1.1 2>/dev/null | grep -oP 'src \K[0-9.]+' || hostname -I | awk '{print $1}'; }
[ -n "$DNS_IP" ] || DNS_IP=$(first_ip)
ask() { # $1 question, $2 variable
  local v
  [ "$YES" = 1 ] && return 0
  if [ -r /dev/tty ]; then
    read -r -p "$1 [${!2}]: " v </dev/tty 2>/dev/tty || true
    [ -n "$v" ] && printf -v "$2" '%s' "$v"
  fi
  return 0
}
if [ -f "$ETC/config.yaml" ]; then
  show "      using the existing configuration $ETC/config.yaml"
  DNS_IP=$(grep -oP '^dns_addr:\s*"?\K[0-9a-fA-F.:]+' "$ETC/config.yaml" || echo "$DNS_IP")
  HTTP_PORT=$(grep -oP '^web_listen:\s*"?[^:"]*:\K[0-9]+' "$ETC/config.yaml" || echo "$HTTP_PORT")
  HTTPS_PORT=$(grep -oP '^web_tls_listen:\s*"?[^:"]*:\K[0-9]+' "$ETC/config.yaml" || echo "$HTTPS_PORT")
  DOT_PORT=$(grep -oP '^doq_port:\s*\K[0-9]+' "$ETC/config.yaml" || echo "$DOT_PORT")
  [ -f "$ETC/install.env" ] && DNS_PORT=$(grep -oP '^DNS_PORT=\K[0-9]+' "$ETC/install.env" || echo "$DNS_PORT")
  # ports changed from the panel (Settings › Network)
  if [ -f "$DATA/listen.conf" ]; then
    lv() { sed -n "s/^$1=\([0-9]\{1,5\}\)$/\1/p" "$DATA/listen.conf" | head -n1; }
    v=$(lv dns); [ -n "$v" ] && DNS_PORT=$v
    v=$(lv dot); [ -n "$v" ] && DOT_PORT=$v
    v=$(lv http); [ -n "$v" ] && HTTP_PORT=$v
    v=$(lv https); [ -n "$v" ] && HTTPS_PORT=$v
    show "      ports chosen in the panel: DNS $DNS_PORT, DoT/DoQ $DOT_PORT, HTTP $HTTP_PORT, HTTPS $HTTPS_PORT"
  fi
  NEWCONF=0
else
  [ "$YES" = 1 ] || show "      Configuration (Enter = value in brackets):"
  ask "      Server IP address for the devices" DNS_IP
  ask "      Panel HTTP port" HTTP_PORT
  ask "      Panel HTTPS port (also DoH and DoH3)" HTTPS_PORT
  ask "      DNS port" DNS_PORT
  ask "      DoT and DoQ port" DOT_PORT
  NEWCONF=1
fi
step "Checking settings and ports"
check_ports
[[ "$DNS_IP" =~ ^[0-9a-fA-F.:]+$ ]] || die "invalid IP address: $DNS_IP"

# ports taken by others (we remove systemd-resolved from 53; dnsdist and the
# Recursor get our configuration and leave the ports they have now)
busy=""
for pp in "$HTTP_PORT/tcp" "$HTTPS_PORT/tcp" "$HTTPS_PORT/udp" "$DNS_PORT/tcp" "$DNS_PORT/udp" "$DOT_PORT/tcp" "$DOT_PORT/udp" \
  5300/tcp 5300/udp 6000/tcp 5199/tcp 8053/tcp 5309/tcp 5309/udp; do
  u=$(port_user "${pp%/*}" "${pp#*/}")
  case "$u" in ""|nodusdns|dnsdist|pdns_recursor|systemd-resolve) ;; *) busy="$busy $pp($u)" ;; esac
done
[ -z "$busy" ] || die "ports already used by other programs:$busy. Stop them and try again."
finish ok

# a copy of the settings before anything changes: a new version may change the
# database. Made as nodusdns, because the folder belongs to that user
if [ "$BACKUP" = 1 ] && [ "$NEWCONF" = 0 ] && [ -f "$DATA/nodusdns.db" ]; then
  begin "      Saving a copy of the settings"
  # going back to a version without -backup: the installed one makes the copy
  for b in "$SRC" "$BIN"; do
    grep -q '^  -backup$' <<<"$("$b" -help 2>&1 || true)" || continue
    COPY=$(timeout 300 setpriv --reuid=nodusdns --regid=nodusdns --clear-groups --no-new-privs \
      -- "$b" -config "$ETC/config.yaml" -backup) \
      || die "copy of the settings not saved, so nothing was changed: see $LOG (--no-backup updates without the copy)"
    log "copy: $COPY"
    break
  done
  [ -n "$COPY" ] || warn "this version cannot copy the settings: no copy saved"
  finish ok
fi

# little RAM and no swap: a peak (many lists) would freeze the server
MEM_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
SWAP_KB=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
if [ "$SWAP" = 1 ] && [ "$MEM_MB" -lt 1900 ] && [ "$SWAP_KB" = 0 ] && [ ! -e "$SWAPFILE" ] \
  && ! systemd-detect-virt -cq 2>/dev/null; then
  FREE_MB=$(df -Pm / | awk 'NR==2 {print $4}')
  FSTYPE=$(findmnt -no FSTYPE /)
  SIZE_MB=2048
  [ "$FREE_MB" -ge 6144 ] || SIZE_MB=1024
  if [ "$FREE_MB" -lt 3072 ]; then
    warn "only $MEM_MB MB of RAM, no swap and little disk space ($FREE_MB MB): keep few lists"
  elif [[ ! "$FSTYPE" =~ ^(ext4|xfs)$ ]]; then
    warn "only $MEM_MB MB of RAM and no swap: on $FSTYPE create it by hand"
  else
    MKSWAP=y
    ask "      Only $MEM_MB MB of RAM and no swap: create a $SIZE_MB MB swap file? (y/n)" MKSWAP
    if [[ "$MKSWAP" =~ ^[yY] ]]; then
      begin "      Creating the swap file ($SIZE_MB MB)"
      if (umask 077 && dd if=/dev/zero of="$SWAPFILE" bs=1M count="$SIZE_MB" status=none) \
        && chmod 0600 "$SWAPFILE" && mkswap "$SWAPFILE" >/dev/null && swapon "$SWAPFILE"; then
        grep -q "^$SWAPFILE " /etc/fstab || echo "$SWAPFILE none swap sw 0 0" >>/etc/fstab
      else
        rm -f "$SWAPFILE"
        warn "swap file not created: continuing without it"
      fi
      finish ok
    fi
  fi
fi

# ---- 3) dependencies ----
step "Installing dnsdist and Recursor"
if [ "$FAMILY" = suse ]; then
  # shellcheck source=deploy/opensuse.sh
  . "$SUSE"
  suse_build
else # Debian and Ubuntu, up to "fi # Debian and Ubuntu"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq </dev/null
apt-get install -y -qq ca-certificates curl gnupg openssl bind9-dnsutils iproute2 </dev/null
# PowerDNS branches tested with nodusDNS. No priority for the repository: apt
# takes the newest version between the distribution one and this one.
# really downloads the file: to HEAD requests (curl -I) the server answers 403
pdns_has() { curl -fsSL --retry 2 -m 30 -o /dev/null "http://repo.powerdns.com/$OS_ID/dists/$1/Release" 2>/dev/null; }
# a repository in the current format (deb822, .sources): $1 file, $2 address,
# $3 releases, $4 components, $5 key
apt_source() {
  printf '# written by the nodusDNS install.sh\nTypes: deb\nURIs: %s\nSuites: %s\nComponents: %s\nSigned-By: %s\n' "$2" "$3" "$4" "$5" >"$1"
}
pdns_repo() { # $1 branch (e.g. dnsdist-21), $2 package
  local ch=$1 pkg=$2 code=$OS_CODENAME
  local list=/etc/apt/sources.list.d/pdns-${ch%-*}.sources key=/etc/apt/keyrings/$1-pub.asc
  local url=http://repo.powerdns.com/$OS_ID other
  # repository already added by hand for this program, in either format: it is not
  # touched. Only the files apt reads count (not .bak or .save)
  other=$(grep -lsF repo.powerdns.com /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources \
    | grep -vxF -e "$list" -e "${list%.sources}.list" | xargs -r grep -lsE -- "-${ch%-*}-[0-9]+" | head -1 || true)
  if [ -n "$other" ]; then echo "   $pkg: using the repository already in $other"; return 0; fi
  if [ -z "$code" ] || ! pdns_has "$code-$ch"; then
    # Release not yet (or no longer) served by PowerDNS: the packages of the
    # latest stable are used, but only if it is newer (more recent libc)
    code=""
    case "$OS_ID" in
      ubuntu) dpkg --compare-versions "${OS_VERSION:-0}" gt 24.04 && code=noble ;;
      debian) { [ -z "$OS_VERSION" ] || dpkg --compare-versions "$OS_VERSION" gt 13; } && code=trixie ;;
    esac
    if [ -z "$code" ] || ! pdns_has "$code-$ch"; then
      warn "PowerDNS repository not available for $OS_ID $OS_CODENAME: using $pkg from the distribution"
      return 0
    fi
    echo "   $pkg: PowerDNS has no packages for $OS_CODENAME, trying the ones for $code"
    pdns_libs "$code"
  fi
  install -d -m 0755 /etc/apt/keyrings
  if [ ! -s "$key" ]; then
    curl -fsSL "$PDNS_KEY_URL" -o "$TMP/pdns.asc" || die "PowerDNS repository key not downloaded ($PDNS_KEY_URL)"
    keys=$(gpg --show-keys --with-colons "$TMP/pdns.asc" 2>/dev/null || true)
    # exactly one key, and it is PowerDNS's: a file with a second key is refused
    { [ "$(grep -c '^pub:' <<<"$keys")" = 1 ] && grep -q "^fpr:::::::::$PDNS_KEY_FPR:" <<<"$keys"; } \
      || die "PowerDNS repository key not recognised (the file must contain exactly one key)"
    install -m 0644 "$TMP/pdns.asc" "$key"
  fi
  apt_source "$list" "$url" "$code-$ch" main "$key"
  rm -f "${list%.sources}.list" "${list%.sources}.list.bak" # the format used up to the first beta
  # the fixed version priority up to rc1
  [ "$pkg" = dnsdist ] && rm -f /etc/apt/preferences.d/dnsdist
  # not installable here (missing libraries): better the distribution one
  if ! apt-get update -qq </dev/null || ! apt-get install -s -qq "$pkg" </dev/null >/dev/null 2>&1; then
    warn "$pkg from the PowerDNS repository ($code) cannot be installed on $OS_CODENAME: using the distribution one"
    rm -f "$list"
    apt-get update -qq </dev/null
  fi
}
# libraries of release $1 (e.g. libre2-10 from noble) at low priority: apt
# uses them only if they are not here
pdns_libs() {
  local url=http://deb.debian.org/debian origin=Debian key=/usr/share/keyrings/debian-archive-keyring.gpg suites="$1"
  if [ "$OS_ID" = ubuntu ]; then
    url=http://archive.ubuntu.com/ubuntu origin=Ubuntu key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
    [ "$ARCH" = amd64 ] || url=http://ports.ubuntu.com/ubuntu-ports
    suites="$1 $1-updates $1-security"
  fi
  printf 'Package: *\nPin: release o=%s, n=%s*\nPin-Priority: 100\n' "$origin" "$1" >/etc/apt/preferences.d/nodusdns-libs
  local comp=main
  [ "$OS_ID" = ubuntu ] && comp="main universe"
  apt_source /etc/apt/sources.list.d/nodusdns-libs.sources "$url" "$suites" "$comp" "$key"
}
if [ "$PDNS_REPO" = 1 ]; then
  # .list and .list.bak: the format used up to the first beta
  L=/etc/apt/sources.list.d/nodusdns-libs
  LIBS="$L.sources $L.list $L.list.bak /etc/apt/preferences.d/nodusdns-libs"
  # shellcheck disable=SC2086
  rm -f $LIBS # rewritten if still needed
  pdns_repo dnsdist-21 dnsdist
  pdns_repo rec-54 pdns-recursor
  # shellcheck disable=SC2086
  ls /etc/apt/sources.list.d/pdns-*.sources >/dev/null 2>&1 || rm -f $LIBS
  apt-get update -qq </dev/null
fi
# the packages start the services: dnsdist must not take 53 too early.
# confold: the configuration files are ours, dpkg must not ask questions
apt-get install -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
  dnsdist pdns-recursor </dev/null
for p in dnsdist pdns-recursor; do echo "   $p $(dpkg-query -W -f='${Version}' "$p")"; done
fi # Debian and Ubuntu

start_guard # from here on a failure puts everything back
[ "$FAMILY" != suse ] || suse_install
step "Freeing port $DNS_PORT"

# ---- 4) port 53: systemd-resolved without stub ----
# It stays on but without listening on 53 (DNSStubListener=no): masking it
# breaks systemd-networkd-wait-online --dns of netplan, and then
# at boot nobody waits for the network and the Recursor starts too early. If
# despite the rule it still holds 53, then yes: it is stopped and masked.
if systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
  install -d -m 0755 "$ETC"
  if [ -f "$ETC/.resolved-was-enabled" ] || systemctl is-active --quiet systemd-resolved 2>/dev/null \
    || systemctl is-enabled --quiet systemd-resolved 2>/dev/null; then
    touch "$ETC/.resolved-was-enabled"
  fi
  install -d -m 0755 /etc/systemd/resolved.conf.d
  printf '# nodusDNS: port 53 belongs to dnsdist\n[Resolve]\nDNSStubListener=no\n' >/etc/systemd/resolved.conf.d/nodusdns.conf
  systemctl unmask "${RESOLVED_UNITS[@]}" >/dev/null 2>&1 || true # masked by earlier versions
  if [ -f "$ETC/.resolved-was-enabled" ]; then
    log "systemd-resolved stays on but leaves port 53 free"
    systemctl enable systemd-resolved >/dev/null 2>&1 || true
    systemctl restart systemd-resolved 2>/dev/null || true
    sleep 1
    for proto in udp tcp; do
      if [ "$(port_user "$DNS_PORT" "$proto")" = systemd-resolve ]; then
        warn "systemd-resolved still holds port $DNS_PORT/$proto: stopping and masking it"
        systemctl disable --now "${RESOLVED_UNITS[@]}" >/dev/null 2>&1 || true
        systemctl mask "${RESOLVED_UNITS[@]}" >/dev/null 2>&1 || true
        break
      fi
    done
  fi
fi
keep_orig /etc/resolv.conf
# temporary, until nodusDNS answers
rm -f /etc/resolv.conf
printf '# temporary (nodusDNS install.sh)\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n' >/etc/resolv.conf

# ---- 5) user, folders, files ----
step "Starting nodusDNS"
log "files in $BIN, $ETC, $DATA"
id nodusdns >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin nodusdns
install -d -m 0755 "$ETC"
install -d -m 0755 -o nodusdns -g nodusdns "$DATA"
getent group _dnsdist >/dev/null || die "group _dnsdist missing: dnsdist is not installed properly"
install -d -m 0755 -g _dnsdist "$ETC/tls"
systemctl stop nodusdns 2>/dev/null || true
install -m 0755 "$SRC" "$BIN.new" && mv -f "$BIN.new" "$BIN"
"$BIN" -export-files "$TMP/files" >/dev/null
install -d -m 0755 "$LIB"
install -m 0755 "$TMP/files/recursor-reload.sh" "$TMP/files/tls-reload.sh" "$TMP/files/listen-apply.sh" "$LIB/"
# optional files for CrowdSec: only put there, see their README. Emptied first, so
# an update does not leave files that are no longer used
rm -rf "$LIB/crowdsec"
install -d -m 0755 "$LIB/crowdsec"
install -m 0644 "$TMP/files/crowdsec"/* "$LIB/crowdsec/"
chmod 0755 "$LIB/crowdsec/nodusdns-allowlist.sh"
install -m 0644 "$TMP/files"/nodusdns.service "$TMP/files"/nodusdns-recursor.{path,service} "$TMP/files"/nodusdns-tls.{path,service} "$TMP/files"/nodusdns-listen.{path,service} "$TMP/files"/nodusdns-forwarder.{path,service} "$UNITS/"
install -m 0644 "$TMP/files/dnsdist-nodusdns.lua" /etc/dnsdist/nodusdns.lua
systemctl daemon-reload

if [ "$NEWCONF" = 1 ]; then
  cat >"$ETC/config.yaml" <<EOF
# nodusDNS - written by install.sh on $(date +%F). Examples and explanations:
# config.example.yaml in the package. After a change: systemctl restart nodusdns
dns_addr: $DNS_IP
web_listen: ":$HTTP_PORT"
web_tls_listen: ":$HTTPS_PORT"
web_http_redirect: true
doh_backend: 127.0.0.1:8053
doq_port: $DOT_PORT
doh3_port: $HTTPS_PORT
protobuf_listen: 127.0.0.1:6000
blocked_tag: blocked
max_domains: 20000
top_n: 25
data_dir: $DATA
update_hours: 24
recursor_conf: $REC_CONF
recursor_addr: 127.0.0.1:5300
tls_cert: $ETC/tls/fullchain.pem
filter_addr: 127.0.0.1:$DNS_PORT
test_instance: false
EOF
  chmod 0644 "$ETC/config.yaml"
fi
printf 'DNS_PORT=%s\n' "$DNS_PORT" >"$ETC/install.env"

# ---- 6) nodusDNS: writes the files for Recursor and dnsdist ----
START=$(date '+%Y-%m-%d %H:%M:%S')
systemctl enable nodusdns >/dev/null 2>&1
systemctl restart nodusdns
log "waiting for the nodusDNS files"
for _ in $(seq 1 180); do
  [ -s $DATA/block.cdb ] && [ -f $DATA/records.cdb ] && [ -s $DATA/recursor/forward.yml ] && [ -f $DATA/recursor/inc/zones.yml ] && break
  systemctl is-active --quiet nodusdns || break
  sleep 1
done
for f in block.cdb allow.cdb nx.cdb records.cdb private.cdb rebind_ok.cdb recursor/forward.yml recursor/nta.lua recursor/inc/zones.yml; do
  [ -e "$DATA/$f" ] || die "missing $DATA/$f: see journalctl -u nodusdns"
done

# DoQ forwarders, if on: before the Recursor, which uses them at once
systemctl enable --now nodusdns-forwarder.path >/dev/null 2>&1
systemctl try-restart nodusdns-forwarder.service >/dev/null 2>&1 || true # update: new binary

# ---- 7) Recursor (local only, port 5300) ----
step "Setting up the Recursor"
keep_orig "$REC_CONF"
cat >"$REC_CONF" <<EOF
# written by the nodusDNS install.sh: forwarders, zones and NTAs are managed by the panel
incoming:
  listen:
  - 127.0.0.1
  port: 5300
  allow_from:
  - 127.0.0.0/8
dnssec:
  validation: validate
recursor:
  forward_zones_file: $DATA/recursor/forward.yml
  lua_config_file: $DATA/recursor/nta.lua
  include_dir: $DATA/recursor/inc
  version_string: disabled
  server_id: disabled
outgoing:
  dot_to_port_853: true
recordcache:
  serve_stale_extensions: 120
  refresh_on_ttl_perc: 10
# an error is remembered for 5 seconds, not 60: after a moment without Internet
# the names asked meanwhile come back sooner
packetcache:
  servfail_ttl: 5
EOF
chmod 0644 "$REC_CONF"
# at boot the Recursor waits for the network (up to 60 s): if it starts without it, the first
# contact with the forwarders fails and it may stay stuck
install -d -m 0755 /etc/systemd/system/pdns-recursor.service.d
cat >/etc/systemd/system/pdns-recursor.service.d/nodusdns.conf <<'UNIT'
# nodusDNS: wait for a route to the Internet before starting (max 60 s).
# "+": outside the Recursor sandbox (no netlink there, so ip could not read
# the routes and it would always wait 60 s)
[Service]
ExecStartPre=+/bin/sh -c 'i=0; while [ $$i -lt 60 ] && [ -z "$$(ip route show default; ip -6 route show default)" ]; do sleep 1; i=$$((i+1)); done; exit 0'
TimeoutStartSec=120
UNIT
systemctl daemon-reload
systemctl enable pdns-recursor >/dev/null 2>&1
systemctl restart pdns-recursor
# with DoH forwarders the names pass through dnsdist, configured below (its check covers both)
CHECK_NAMES=(example.com example.org example.net iana.org)
NAMES=("${CHECK_NAMES[@]}"); [ -s "$DATA/doh_out.txt" ] && NAMES=(localhost)
wait_answers 127.0.0.1 5300 "${NAMES[@]}" || die "the Recursor does not answer: journalctl -u pdns-recursor"
systemctl enable nodusdns-recursor.path >/dev/null 2>&1
systemctl reset-failed nodusdns-recursor.path nodusdns-recursor.service >/dev/null 2>&1 || true
systemctl restart nodusdns-recursor.path # update: new unit
"$LIB/recursor-reload.sh" >/dev/null 2>&1 || true

# ---- 8) dnsdist ----
step "Setting up dnsdist"
log "DNS $DNS_PORT, DoT/DoQ $DOT_PORT, DoH3 $HTTPS_PORT/udp, DoH through the panel"
# a single certificate for panel and dnsdist: the one the app keeps in
# $DATA/tls (self-signed until a real one arrives from Settings ›
# Certificates); tls-reload.sh copies it to $ETC/tls for dnsdist
for _ in $(seq 1 10); do [ -s "$DATA/tls/fullchain.pem" ] && break; sleep 1; done
[ -s "$DATA/tls/fullchain.pem" ] && { ND_NORESTART=1 "$LIB/tls-reload.sh" >/dev/null || warn "app certificate not installed"; }
if [ ! -s "$ETC/tls/fullchain.pem" ]; then
  # spare (old app): replaced from Settings › Certificates
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -subj "/CN=$(hostname)" -addext "subjectAltName=DNS:$(hostname),IP:$DNS_IP" \
    -keyout "$ETC/tls/privkey.pem" -out "$ETC/tls/fullchain.pem"
  echo "   temporary self-signed certificate for $(hostname) / $DNS_IP"
fi
chmod 0644 "$ETC/tls/fullchain.pem"
chown root:_dnsdist "$ETC/tls/privkey.pem"; chmod 0640 "$ETC/tls/privkey.pem"
keep_orig "$DD_CONF"
# IPv6 only if the machine has it (otherwise dnsdist would not start)
V6LISTEN="" TLSADDR='"0.0.0.0"'
if has_ipv6; then
  V6LISTEN="addLocal(\"[::]:$DNS_PORT\", {reusePort=true})"
  TLSADDR='{"0.0.0.0", "::"}'
fi
KEY=$(grep -oP '^setKey\("\K[^"]+' "$DD_CONF" 2>/dev/null || head -c32 /dev/urandom | base64)
cat >"$DD_CONF.new" <<EOF
-- written by the nodusDNS install.sh. Rules and encrypted services: /etc/dnsdist/nodusdns.lua
setLocal("0.0.0.0:$DNS_PORT", {reusePort=true})
addLocal("0.0.0.0:$DNS_PORT", {reusePort=true})
$V6LISTEN
-- local networks only: a resolver open to the Internet would be abused for attacks
setACL({"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10"})
newServer({address="127.0.0.1:5300", name="recursor", sockets=4})
setServerPolicy(firstAvailable)
-- Recursor down: answer SERVFAIL at once instead of leaving devices waiting
setServFailWhenNoServer(true)

ndDataDir = "$DATA/"
ndLoggerAddr = "127.0.0.1:6000"
ndTLSAddr = $TLSADDR
ndTLSCert = "$ETC/tls/fullchain.pem"
ndTLSKey = "$ETC/tls/privkey.pem"
ndDoTPort = $DOT_PORT
ndDoQPort = $DOT_PORT
ndDoH3Port = $HTTPS_PORT
-- DoH goes through the HTTPS panel (port $HTTPS_PORT/tcp): dnsdist listens only locally
ndDoHBackend = "127.0.0.1:8053"
ndDoHTLS = false
-- DoH forwarders: from the Recursor to here, and out in DoH
ndDoHOut = "127.0.0.1:5309"

-- local console: used to reload the certificate without restarting dnsdist
controlSocket("127.0.0.1:5199")
setKey("$KEY")

dofile("/etc/dnsdist/nodusdns.lua")
EOF
chown root:_dnsdist "$DD_CONF.new"; chmod 0640 "$DD_CONF.new"
dnsdist --check-config -C "$DD_CONF.new" || die "invalid dnsdist configuration: the errors are in $LOG"
mv -f "$DD_CONF.new" "$DD_CONF"
# in-memory folder where dnsdist writes who it blocked (read by the panel)
install -d -m 0755 /etc/systemd/system/dnsdist.service.d
cat >/etc/systemd/system/dnsdist.service.d/nodusdns.conf <<'UNIT'
# nodusDNS: list of automatic blocks, in memory only
[Service]
RuntimeDirectory=nodusdns-dnsdist
RuntimeDirectoryMode=0755
UNIT
systemctl daemon-reload
systemctl enable dnsdist >/dev/null 2>&1
systemctl stop dnsdist 2>/dev/null || true
for proto in udp tcp; do
  who=$(port_user "$DNS_PORT" "$proto")
  if [ -n "$who" ] || ss -Hln -"${proto:0:1}" "sport = :$DNS_PORT" 2>/dev/null | grep -q .; then
    ss -Hlnp -"${proto:0:1}" "sport = :$DNS_PORT" 2>/dev/null | sed 's/^/   /'
    die "port $DNS_PORT/$proto is in use${who:+ by $who}: free it (or choose --dns-port) and run again"
  fi
done
systemctl restart dnsdist
systemctl enable --now nodusdns-tls.path >/dev/null 2>&1
systemctl enable --now nodusdns-listen.path >/dev/null 2>&1
"$LIB/tls-reload.sh" >/dev/null 2>&1 || true

wait_answers "$(dns_at)" "$DNS_PORT" "${CHECK_NAMES[@]}" || die "dnsdist does not answer on port $DNS_PORT: journalctl -u dnsdist"
step "Final checks"
# with addresses chosen in the panel (listen.conf) IPv6 may be off on purpose
if [ -n "$V6LISTEN" ] && [ ! -f "$DATA/listen.conf" ]; then
  { answers ::1 "$DNS_PORT" localhost || answers ::1 "$DNS_PORT" localhost; } \
    || warn "dnsdist does not answer over IPv6 (IPv4 works): journalctl -u dnsdist"
fi

# ---- 9) resolv.conf: the machine uses nodusDNS ----
if [ "$DNS_PORT" = 53 ]; then
  printf '# nodusDNS (install.sh). For this machine only, not for the devices: the other\n# servers are asked when nodusDNS does not answer or cannot resolve a name.\nnameserver 127.0.0.1\nnameserver 9.9.9.9\nnameserver 1.1.1.1\noptions edns0 trust-ad timeout:2\n' >/etc/resolv.conf
else
  warn "DNS on port $DNS_PORT: resolv.conf stays on 9.9.9.9 and 1.1.1.1 (it accepts only port 53)"
fi

# ---- 10) done ----
for u in nodusdns dnsdist pdns-recursor; do
  systemctl is-active --quiet "$u" || die "$u is not active: systemctl status $u"
done
[ "$FAMILY" != suse ] || suse_finish
INSTALL_OK=1 # nothing after this can fail the installation
URL=https://$DNS_IP
[ "$HTTPS_PORT" = 443 ] || URL=$URL:$HTTPS_PORT
CODE=""
for _ in $(seq 1 10); do
  CODE=$(journalctl -u nodusdns --since "$START" --no-pager -o cat 2>/dev/null | grep -oP 'first setup: .*code \K\S+' | tail -1 || true)
  [ -n "$CODE" ] && break; sleep 1
done
finish ok

RULE=$(printf '%.0s-' {1..60}) TITLE="$VERSION_TEXT is installed and answering"
[ "$YES_MARK" = OK ] || { RULE=${RULE//-/─}; TITLE="$YES_MARK $TITLE"; }
show
show "$GREEN$RULE$N"
show "  $GREEN$B$TITLE$N"
show
show "    Panel        $B$URL/$N"
if [ -n "$CODE" ]; then
  show "    First user   $B$URL/setup$N"
  show "    Setup code   $YELLOW$B$CODE$N"
  show "    ${DIM}The certificate is temporary: the browser asks for confirmation$N"
else
  show "    First user   already created. Forgot the password?"
  show "                 sudo -u nodusdns $BIN -config $ETC/config.yaml -reset-password NAME"
fi
show
show "    DNS          $DNS_IP port $DNS_PORT"
show "    DoT / DoQ    port $DOT_PORT"
show "    DoH          $URL/dns-query"
show "    Uninstall    sudo bash install.sh --uninstall"
show "$GREEN$RULE$N"
low_ram_note
}

main "$@"
