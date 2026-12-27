# shellcheck shell=bash
# nodusDNS: the openSUSE Leap part of install.sh, which reads this file. Alone it is run only
# by nodusdns-updates.timer ("check": is there a newer dnsdist or Recursor?).
# dnsdist and Recursor of the distribution lack what nodusDNS needs (CDB, DoQ, DoH3)
# or are too old, so the official PowerDNS sources are compiled here:
#   - the sources are the signed ones (SRPM) of the PowerDNS repository
#   - they are compiled by a user without privileges, never by root
#   - only what has a new version is compiled again
# It uses the functions and variables of install.sh (begin, finish, log, warn, die, $TMP...).
# shellcheck disable=SC2154,SC2034

SUSE_USER=nodusdns-build
SUSE_WORK=/var/cache/nodusdns-build # sources and objects, deleted at the end
SUSE_STATE=/var/lib/nodusdns-build  # versions, installed files, ports opened in the firewall
SUSE_NM=/etc/NetworkManager/conf.d/90-nodusdns.conf
SUSE_REPO=https://repo.powerdns.com/el/x86_64/10

# versions tried with nodusDNS: used when the list of the repository cannot be read
SUSE_DNSDIST=2.1.4-1pdns
SUSE_RECURSOR=5.4.9-1pdns
SUSE_QUICHE=0.29.3
SUSE_QUICHE_SUM=c840a0d04e2406d0989a5238f6d6054aa0139872ed49a6c48395fca0cfcad75c
SUSE_CDB=0.81
SUSE_CDB_SUM=469de2d445bf54880f652f4b6dc95c7cdf6f5502c35524a45b2122d70d47ebc2

SUSE_PACKAGES=(clang lld llvm meson ninja cmake gcc-c++ make patchelf python3-PyYAML perl cpio tar xz
  readline-devel libedit-devel libopenssl-devel libboost_headers-devel libboost_context-devel
  libboost_filesystem-devel libboost_test-devel libboost_serialization-devel libgnutls-devel
  libcap-devel libnghttp2-devel lmdb-devel luajit-devel re2-devel systemd-devel libsodium-devel
  net-snmp-devel fstrm-devel libbpf-devel libxdp-devel libcurl-devel
  git jq hostname curl openssl gpg2 bind-utils iproute2 ca-certificates)

# a command as the user who compiles
suse_as() { runuser -u "$SUSE_USER" -- env HOME="$SUSE_WORK/build" PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C "$@"; }

# before touching anything: can it be done on this machine?
suse_check() {
  local p free mem
  for p in dnsdist pdns-recursor; do
    ! rpm -q "$p" >/dev/null 2>&1 || die "the $p package of openSUSE is installed and would get in the way: sudo zypper remove $p"
  done
  mem=$(awk '/^(MemTotal|SwapTotal):/ {s += $2} END {print int(s / 1024)}' /proc/meminfo)
  free=$(df -Pm /var | awk 'NR==2 {print $4}')
  [ "$mem" -ge 3500 ] || die "compiling needs about 4 GB between RAM and swap: here there are $mem MB"
  [ "$free" -ge 5000 ] || die "compiling needs 5 GB free in /var: here there are $free MB"
}

suse_packages() {
  local want=("${SUSE_PACKAGES[@]}") missing=() p rc=0
  command -v cargo >/dev/null || want+=(cargo1.93 rust1.93)
  for p in "${want[@]}"; do rpm -q --whatprovides "$p" >/dev/null 2>&1 || missing+=("$p"); done
  [ ${#missing[@]} -gt 0 ] || return 0
  begin "      Installing compilers and libraries"
  zypper --non-interactive install --no-recommends "${missing[@]}" </dev/null || rc=$?
  # from 100 on zypper only informs (e.g. 102: a reboot is suggested)
  [ "$rc" = 0 ] || [ "$rc" -ge 100 ] || die "zypper did not install the packages needed to compile (code $rc)"
  for p in "${missing[@]}"; do rpm -q --whatprovides "$p" >/dev/null 2>&1 || die "package $p is still missing"; done
}

# newest final version of $2 in the repository $1; an error if it cannot be read
suse_remote() {
  local list v
  list=$(curl -fsSL --retry 2 -m 60 "$SUSE_REPO/$1/repodata/repomd.xml" 2>/dev/null | grep -oE 'repodata/[0-9a-f]+-primary\.xml\.gz' | head -n1) || return 1
  v=$(curl -fsSL --retry 2 -m 60 "$SUSE_REPO/$1/$list" 2>/dev/null | gzip -dc 2>/dev/null \
    | grep -oP "href=\"Packages/./$2-\K[0-9.]+-[0-9]+pdns(?=\.el10\.src\.rpm\")" | sort -uV | tail -n1) || return 1
  [ -n "$v" ] && echo "$v"
}
# the same, or $3 if it cannot be read; never older than $3, the version tried
suse_newest() {
  local v
  v=$(suse_remote "$1" "$2") || v=""
  printf '%s\n%s\n' "$3" "${v:-$3}" | sort -V | tail -n1
}

# $1 repository, $2 package, $3 version: the signed sources in $SUSE_WORK/src/$2.src.rpm
suse_source() {
  local f=$2-$3.el10.src.rpm out
  curl -fsSL --retry 2 -o "$TMP/$f" "$SUSE_REPO/$1/Packages/${2:0:1}/$f" || { warn "sources of $2 $3 not downloaded"; return 1; }
  if [ ! -d "$TMP/rpmdb" ]; then
    curl -fsSL --retry 2 "$PDNS_KEY_URL" -o "$TMP/pdns.asc" || { warn "PowerDNS key not downloaded"; return 1; }
    keys=$(gpg --show-keys --with-colons "$TMP/pdns.asc" 2>/dev/null || true)
    # exactly one key, and it is PowerDNS's: a file with a second key is refused
    { [ "$(grep -c '^pub:' <<<"$keys")" = 1 ] && grep -q "^fpr:::::::::$PDNS_KEY_FPR:" <<<"$keys"; } \
      || die "PowerDNS key not recognised (the file must contain exactly one key)"
    rpm --dbpath "$TMP/rpmdb" --import "$TMP/pdns.asc" || die "PowerDNS key not usable"
  fi
  # "signatures" must be there: rpm says OK also for a package without a signature
  out=$(LC_ALL=C rpm --dbpath "$TMP/rpmdb" -K "$TMP/$f" 2>&1) || die "wrong signature on $f: $out"
  [[ "$out" == *": digests signatures OK" ]] || die "$f is not signed by PowerDNS: $out"
  [ "$(rpm --dbpath "$TMP/rpmdb" -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$TMP/$f")" = "$2-$3.el10" ] || die "$f contains another package"
  install -m 0644 "$TMP/$f" "$SUSE_WORK/src/$2.src.rpm"
}

# $1 address, $2 sha256, $3 file
suse_tarball() {
  curl -fsSL --retry 2 -o "$TMP/$3" "$1" || { warn "$1 not downloaded"; return 1; }
  echo "$2  $TMP/$3" | sha256sum -c --quiet - || die "wrong checksum for $1"
  install -m 0644 "$TMP/$3" "$SUSE_WORK/src/$3"
}

# $1 name, $2 version, $3 text: runs suse_make_$1 as the user who compiles. What was
# already compiled is kept: after an interruption it goes on from there
suse_compile() {
  local ok=$SUSE_WORK/$1.ok
  if [ "$(cat "$ok" 2>/dev/null)" = "$2" ]; then return 0; fi
  rm -f "$ok"
  begin "      Compiling $3"
  suse_as env V="$2" J="$SUSE_JOBS" W="$SUSE_WORK" bash -euo pipefail -c "$(declare -f "suse_make_$1"); cd \"\$W/build\"; suse_make_$1" </dev/null || return 1
  echo "$2" >"$ok"
}

# only the static library: nothing to install in the system
suse_make_tinycdb() {
  rm -rf tinycdb deps-cdb; mkdir -p tinycdb deps-cdb
  tar -xzf "$W/src/tinycdb.tar.gz" -C tinycdb --strip-components=1
  make -C tinycdb piclib CFLAGS="-O2 -fPIC"
  cp tinycdb/libcdb_pic.a deps-cdb/libcdb.a
  cp tinycdb/cdb.h deps-cdb/
  printf 'Name: libcdb\nDescription: tinycdb\nVersion: %s\nCflags: -I%s\nLibs: -L%s -lcdb\n' "$V" "$PWD/deps-cdb" "$PWD/deps-cdb" >deps-cdb/libcdb.pc
}

# the same changes as builder-support/helpers/install_quiche.sh of PowerDNS
suse_make_quiche() {
  rm -rf quiche deps-quiche; mkdir -p quiche deps-quiche
  tar -xzf "$W/src/quiche.tar.gz" -C quiche --strip-components=1
  cd quiche
  sed -i 's/ffi = \["dep:cdylib-link-lines"\]/ffi = []/' quiche/Cargo.toml
  sed -i 's,cdylib_link_lines::metabuild();,//&,' quiche/src/build.rs
  cargo build -j"$J" --release --no-default-features --features ffi,boringssl-boring-crate --package quiche
  patchelf --set-soname libdnsdist-quiche.so target/release/libquiche.so
  cd ..
  cp quiche/target/release/libquiche.so deps-quiche/libdnsdist-quiche.so
  cp quiche/quiche/include/quiche.h deps-quiche/
  printf 'Name: quiche\nDescription: quiche\nVersion: %s\nCflags: -I%s\nLibs: -L%s -ldnsdist-quiche\n' "$V" "$PWD/deps-quiche" "$PWD/deps-quiche" >deps-quiche/quiche.pc
  rm -rf quiche
}

# compiler and options of the PowerDNS packages (their .spec files)
suse_make_dnsdist() {
  local d=$PWD
  rm -rf dnsdist stage-dnsdist; mkdir -p dnsdist; cd dnsdist
  rpm2cpio "$W/src/dnsdist.src.rpm" | cpio -idm --quiet
  mkdir s; tar -xJf dnsdist-*.tar.xz -C s --strip-components=1; cd s
  export CC=clang CXX=clang++ LDFLAGS="-fuse-ld=lld -Wl,--build-id=sha1" CARGO_BUILD_JOBS=$J PKG_CONFIG_PATH=$d/deps-cdb:$d/deps-quiche
  # its meson.build does not pass the folder of quiche.h to every file
  export CPPFLAGS="-I$d/deps-cdb -I$d/deps-quiche"
  meson setup build --prefix=/usr --libdir=lib64 --sysconfdir=/etc/dnsdist --buildtype=release \
    -Db_lto=true -Db_lto_mode=thin -Db_pie=true -Dsystemd-service-user=_dnsdist -Dsystemd-service-group=_dnsdist \
    -Ddns-over-tls=enabled -Ddnscrypt=enabled -Dsnmp=enabled -Ddnstap=enabled -Ddns-over-https=enabled \
    -Dtls-gnutls=enabled -Dlibcap=enabled -Dlua=luajit -Dre2=enabled -Ddns-over-quic=enabled \
    -Ddns-over-http3=enabled -Debpf=enabled -Dyaml=enabled -Dcdb=enabled
  ninja -j"$J" -C build
  DESTDIR=$d/stage-dnsdist meson install -C build --no-rebuild
  install -D -m 0644 "$d/deps-quiche/libdnsdist-quiche.so" "$d/stage-dnsdist/usr/lib64/libdnsdist-quiche.so"
  local out; out=$(LD_LIBRARY_PATH=$d/deps-quiche "$d/stage-dnsdist/usr/bin/dnsdist" --version)
  echo "$out"
  for f in cdb dns-over-quic dns-over-http3 dns-over-https dns-over-tls; do grep -qw -- "$f" <<<"$out"; done
  rm -rf "$d/dnsdist"
}

suse_make_recursor() {
  local d=$PWD
  rm -rf recursor stage-recursor; mkdir -p recursor; cd recursor
  rpm2cpio "$W/src/pdns-recursor.src.rpm" | cpio -idm --quiet
  mkdir s; tar -xJf pdns-recursor-*.tar.xz -C s --strip-components=1; cd s
  export CC=clang CXX=clang++ LDFLAGS="-fuse-ld=lld -Wl,--build-id=sha1" CARGO_BUILD_JOBS=$J
  meson setup build --prefix=/usr --libdir=lib64 --sysconfdir=/etc/powerdns --buildtype=release \
    -Db_lto=true -Db_lto_mode=thin -Db_pie=true -Ddns-over-tls=enabled -Ddnstap=enabled -Dlibcap=enabled \
    -Dlua=luajit -Dsigners-libsodium=enabled -Dsnmp=enabled -Dnod=enabled
  ninja -j"$J" -C build
  DESTDIR=$d/stage-recursor meson install -C build --no-rebuild
  "$d/stage-recursor/usr/sbin/pdns_recursor" --version 2>&1 | grep -w 'PowerDNS Recursor'
  rm -rf "$d/recursor"
}

# is $1 installed at version $2 and does its program $3 run? (after an upgrade of
# the distribution a library may be gone: then it is compiled again)
suse_current() { grep -qsxF "$1 $2" "$SUSE_STATE/versions" && "$3" --version >/dev/null 2>&1; }

# compiles what is missing or old. Nothing of the running system changes here
suse_build() {
  local os dd rec q qsum json avail
  # shellcheck source=/dev/null
  os=$(. /etc/os-release && echo "$VERSION_ID")
  dd=$(suse_newest dnsdist-21 dnsdist "$SUSE_DNSDIST")
  rec=$(suse_newest rec-54 pdns-recursor "$SUSE_RECURSOR")
  log "newest: dnsdist $dd, Recursor $rec (openSUSE Leap $os)"
  SUSE_NEW_DD="" SUSE_NEW_REC=""
  suse_current dnsdist "$dd leap$os" dnsdist || SUSE_NEW_DD="$dd leap$os"
  suse_current recursor "$rec leap$os" pdns_recursor || SUSE_NEW_REC="$rec leap$os"
  [ -n "$SUSE_NEW_DD$SUSE_NEW_REC" ] || { log "dnsdist and Recursor are already the newest"; return 0; }
  suse_check
  finish ok
  show "      Compiling dnsdist and Recursor: about half an hour, only when there is a new version"
  suse_packages
  id "$SUSE_USER" >/dev/null 2>&1 || useradd --system --home-dir "$SUSE_WORK/build" --no-create-home --shell /usr/sbin/nologin "$SUSE_USER"
  install -d -m 0755 -o root -g root "$SUSE_WORK" "$SUSE_WORK/src" "$SUSE_STATE"
  install -d -m 0755 -o "$SUSE_USER" -g "$SUSE_USER" "$SUSE_WORK/build"
  # one process every 1.5 GB of free RAM, or it would end in swap
  avail=$(awk '/^MemAvailable:/ {print int($2 / 1024 / 1500)}' /proc/meminfo)
  SUSE_JOBS=$(nproc); [ "$SUSE_JOBS" -le "$avail" ] || SUSE_JOBS=$avail; [ "$SUSE_JOBS" -ge 1 ] || SUSE_JOBS=1
  log "compiling with $SUSE_JOBS processes"

  if [ -n "$SUSE_NEW_DD" ] && ! suse_build_dnsdist "$dd" "leap$os"; then
    [ -x /usr/bin/dnsdist ] && [ -s "$SUSE_STATE/versions" ] || die "dnsdist $dd was not compiled"
    warn "dnsdist $dd was not compiled: the one already installed stays (see $LOG)"; SUSE_NEW_DD=""
  fi
  if [ -n "$SUSE_NEW_REC" ] && ! { suse_source rec-54 pdns-recursor "$rec" && suse_compile recursor "$rec leap$os" "Recursor ${rec%-*}"; }; then
    [ -x /usr/sbin/pdns_recursor ] && [ -s "$SUSE_STATE/versions" ] || die "Recursor $rec was not compiled"
    warn "Recursor $rec was not compiled: the one already installed stays (see $LOG)"; SUSE_NEW_REC=""
  fi
  finish ok
  # an update that fails must bring these back too
  OUR_FILES+=(/usr/bin/dnsdist /usr/lib64/libdnsdist-quiche.so /usr/lib/systemd/system/dnsdist.service
    /usr/sbin/pdns_recursor /usr/bin/rec_control /usr/lib/systemd/system/pdns-recursor.service "$SUSE_STATE/versions")
}

suse_build_dnsdist() { # $1 version, $2 distribution
  local q=$SUSE_QUICHE sum=$SUSE_QUICHE_SUM json
  suse_source dnsdist-21 dnsdist "$1" || return 1
  if [ "$1" != "$SUSE_DNSDIST" ]; then
    # a newer dnsdist says which quiche it wants
    json=$(curl -fsSL --retry 2 "https://raw.githubusercontent.com/PowerDNS/pdns/dnsdist-${1%-*}/builder-support/helpers/quiche.json") || return 1
    q=$(jq -r .version <<<"$json") sum=$(jq -r .SHA256SUM <<<"$json")
    [[ "$q" =~ ^[0-9.]+$ && "$sum" =~ ^[0-9a-f]{64}$ ]] || return 1
  fi
  [ -s "$SUSE_WORK/src/tinycdb.tar.gz" ] \
    || suse_tarball "https://deb.debian.org/debian/pool/main/t/tinycdb/tinycdb_$SUSE_CDB.orig.tar.gz" "$SUSE_CDB_SUM" tinycdb.tar.gz \
    || suse_tarball "https://archive.ubuntu.com/ubuntu/pool/main/t/tinycdb/tinycdb_$SUSE_CDB.orig.tar.gz" "$SUSE_CDB_SUM" tinycdb.tar.gz || return 1
  suse_tarball "https://github.com/cloudflare/quiche/archive/$q.tar.gz" "$sum" quiche.tar.gz || return 1
  suse_compile tinycdb "$SUSE_CDB" "tinycdb $SUSE_CDB" || return 1
  suse_compile quiche "$q" "quiche $q" || return 1
  suse_compile dnsdist "$1 $2" "dnsdist ${1%-*}"
}

# $1 compiled tree, $2 file, $3 mode: in place in one move, also if the program is running
suse_put() {
  local from=$SUSE_WORK/build/$1$2
  [ -f "$from" ] && [ ! -L "$from" ] || die "missing $from"
  install -D -m "$3" -o root -g root "$from" "$2.nodusdns-new" && mv -f "$2.nodusdns-new" "$2"
  restorecon "$2" 2>/dev/null || true
}
suse_user() { # $1 user, $2 home
  getent group "$1" >/dev/null || groupadd -r "$1"
  id "$1" >/dev/null 2>&1 || useradd -r -g "$1" -d "$2" -s /usr/sbin/nologin "$1"
  install -d -m 0755 -o "$1" -g "$1" "$2"
}
suse_version() { # $1 name, $2 version
  { grep -vs "^$1 " "$SUSE_STATE/versions" || true; echo "$1 $2"; } >"$TMP/versions"
  install -m 0644 "$TMP/versions" "$SUSE_STATE/versions"
}

# after start_guard: from here on a failure puts everything back
suse_install() {
  install -d -m 0755 "$SUSE_STATE" /etc/dnsdist /etc/powerdns
  # --uninstall needs it, also when install.sh is downloaded again alone
  install -m 0644 "$SUSE" "$SUSE_STATE/opensuse.sh.new" && mv -f "$SUSE_STATE/opensuse.sh.new" "$SUSE_STATE/opensuse.sh"
  if [ -n "$SUSE_NEW_DD" ]; then
    suse_user _dnsdist /var/lib/dnsdist
    suse_put stage-dnsdist /usr/lib64/libdnsdist-quiche.so 0644
    suse_put stage-dnsdist /usr/bin/dnsdist 0755
    suse_put stage-dnsdist /usr/lib/systemd/system/dnsdist.service 0644
    suse_version dnsdist "$SUSE_NEW_DD"
  fi
  if [ -n "$SUSE_NEW_REC" ]; then
    suse_user pdns-recursor /var/lib/pdns-recursor
    suse_put stage-recursor /usr/sbin/pdns_recursor 0755
    suse_put stage-recursor /usr/bin/rec_control 0755
    suse_put stage-recursor /usr/lib/systemd/system/pdns-recursor.service 0644
    suse_version recursor "$SUSE_NEW_REC"
  fi
  ldconfig
  systemctl daemon-reload
  # NetworkManager writes resolv.conf again at every boot: from now on it leaves it alone
  if systemctl is-active --quiet NetworkManager 2>/dev/null; then
    install -d -m 0755 "${SUSE_NM%/*}"
    printf '# nodusDNS (install.sh): resolv.conf points to nodusDNS\n[main]\ndns=none\n' >"$SUSE_NM"
    systemctl reload NetworkManager || warn "NetworkManager not reloaded: it may change /etc/resolv.conf"
  fi
}

# everything answers: opens the ports and deletes sources and objects
suse_finish() {
  local dev zone p open new=()
  restorecon /etc/resolv.conf 2>/dev/null || true
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    dev=$(ip -o route show default 2>/dev/null | grep -oP ' dev \K\S+' | head -n1 || true)
    zone=$(firewall-cmd --get-zone-of-interface="$dev" 2>/dev/null || firewall-cmd --get-default-zone)
    # asked once: every firewall-cmd takes a second or two
    open=" $(firewall-cmd --permanent --zone="$zone" --list-ports 2>/dev/null || true) "
    for p in "$DNS_PORT/udp" "$DNS_PORT/tcp" "$HTTP_PORT/tcp" "$HTTPS_PORT/tcp" "$HTTPS_PORT/udp" "$DOT_PORT/tcp" "$DOT_PORT/udp"; do
      # already open: it is not ours and --uninstall leaves it
      [[ "$open" == *" $p "* ]] || new+=("$p")
    done
    if [ ${#new[@]} -gt 0 ]; then
      # no --reload: it would drop the temporary rules of other programs
      if firewall-cmd --permanent --zone="$zone" "${new[@]/#/--add-port=}" && firewall-cmd --zone="$zone" "${new[@]/#/--add-port=}"; then
        for p in "${new[@]}"; do echo "$zone $p"; done >>"$SUSE_STATE/firewall"
      else
        warn "ports not opened in firewalld (zone $zone): ${new[*]}"
      fi
    fi
  fi
  suse_timer || warn "the daily check for new versions of dnsdist and Recursor is not active"
  rm -rf "$SUSE_WORK"
}

# zypper knows nothing of what is compiled here: once a day the user of nodusDNS
# (never root) looks for newer versions and the panel shows them under Service status.
# It only tells: they are compiled when install.sh is run again
suse_timer() {
  rm -f "$DATA/updates"
  cat >"$UNITS/nodusdns-updates.service" <<UNIT
[Unit]
Description=nodusDNS: looks for newer versions of dnsdist and Recursor
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=nodusdns
Group=nodusdns
ExecStart=/bin/bash $SUSE_STATE/opensuse.sh check $DATA/updates
CapabilityBoundingSet=
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DATA
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UNIT
  cat >"$UNITS/nodusdns-updates.timer" <<'UNIT'
[Unit]
Description=nodusDNS: daily check for newer versions of dnsdist and Recursor

[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload && systemctl enable --now nodusdns-updates.timer
}

# $1 file read by the panel: a line "program installed newest" for each newer version
suse_updates() {
  local name have repo pkg new out=""
  while read -r name have _; do
    case "$name" in
      dnsdist) repo=dnsdist-21 pkg=dnsdist ;;
      recursor) repo=rec-54 pkg=pdns-recursor ;;
      *) continue ;;
    esac
    # not readable now: what was written the last time stays
    new=$(suse_remote "$repo" "$pkg") || { echo "the list of $pkg cannot be read, trying again tomorrow" >&2; return 1; }
    [ "$(printf '%s\n%s\n' "$have" "$new" | sort -V | tail -n1)" = "$have" ] || out+="$pkg ${have%-*} ${new%-*}"$'\n'
  done <"$SUSE_STATE/versions"
  printf '%s' "$out" >"$1.new" && mv -f "$1.new" "$1"
  echo "${out:-dnsdist and Recursor are the newest}"
}

# --uninstall, or a first installation that failed
suse_undo() {
  local zone p
  systemctl disable --now nodusdns-updates.timer 2>/dev/null || true
  rm -f "$UNITS"/nodusdns-updates.{timer,service} "$DATA/updates"
  systemctl daemon-reload
  if [ -f "$SUSE_STATE/firewall" ]; then
    while read -r zone p; do
      firewall-cmd --permanent --zone="$zone" --remove-port="$p" >/dev/null 2>&1 || true
      firewall-cmd --zone="$zone" --remove-port="$p" >/dev/null 2>&1 || true
    done <"$SUSE_STATE/firewall"
    rm -f "$SUSE_STATE/firewall"
  fi
  if [ -f "$SUSE_NM" ]; then
    rm -f "$SUSE_NM"
    systemctl reload NetworkManager 2>/dev/null || true
  fi
  # without our configuration the Recursor would listen on port 53
  systemctl disable --now dnsdist pdns-recursor 2>/dev/null || true
  systemctl reset-failed dnsdist pdns-recursor 2>/dev/null || true
}

# --uninstall --purge: no package manager knows these files. The compilers stay
suse_purge() {
  rm -f /usr/bin/dnsdist /usr/lib64/libdnsdist-quiche.so /usr/lib/systemd/system/dnsdist.service \
    /usr/sbin/pdns_recursor /usr/bin/rec_control /usr/lib/systemd/system/pdns-recursor.service
  rmdir /etc/dnsdist /etc/powerdns /var/lib/dnsdist /var/lib/pdns-recursor 2>/dev/null || true
  userdel _dnsdist 2>/dev/null || true
  userdel pdns-recursor 2>/dev/null || true
  userdel "$SUSE_USER" 2>/dev/null || true
  rm -rf "$SUSE_WORK" "$SUSE_STATE"
  systemctl daemon-reload
}

# run by the timer. When install.sh reads this file there is nothing to do here
if [ "${BASH_SOURCE[0]}" = "$0" ] && [ "${1:-}" = check ]; then
  set -euo pipefail
  suse_updates "$2"
fi
