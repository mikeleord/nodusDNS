# nodusDNS Community

_Italiano: [README.it.md](README.it.md)_

nodusDNS is a DNS filter for homes and small networks, with a web panel.
It blocks ads, trackers and adult sites on every device in the house and
helps protect children. By default it keeps no log of individual requests:
only counters and totals.

## Why nodusDNS

nodusDNS started at home, as a replacement for the DNS server I was using.
Every DNS server I looked at had something the others lacked, and lacked
something the others had. So I tried to bring the things I needed together in
one place: a filter for the whole house, help for parents with their
children's devices, and no record of who visited what unless someone turns it
on.

Certificates were one of those things. Encrypted DNS needs a valid one, and
renewing it by hand about every two months is a nuisance if the DNS server does not
do it for you. Here you request it from the panel. With Cloudflare, OVH or
Hetzner, or through port 80, it then renews by itself. With another DNS
provider you can still get one, but you renew it by hand.

It runs on your own server, and the filter has no cloud account behind it.

## Features

- **Blocklists**: ready-made lists (HaGeZi, Threat Intelligence Feeds…) or
  any list of your own (hosts file, plain domains, AdBlock/AdGuard, regex),
  updated automatically as often as you like. You can add your own blocks,
  exceptions and rules in AdBlock syntax (`||domain^`, `@@`, `*`, `/regex/`).
- **Answer for blocked domains**: `0.0.0.0`, NXDOMAIN or a block page with
  your own text. Over HTTPS the browser first shows a certificate warning:
  this is normal and cannot be avoided.
- **Pause**: blocking suspended for 5, 30 or 60 minutes, for the whole
  network or for one profile, then it resumes by itself.
- **Filter import and export** in a JSON file, besides the full backup.
- **Services**: social networks, games, streaming and more can be blocked
  with one click (list from the AdGuard registry).
- **Safe search** across the network for Google, Bing, DuckDuckGo and
  YouTube.
- **Anti-bypass**: blocks the public encrypted DNS services, VPNs and proxies
  used to get around the filter. It also stops Firefox's automatic DoH.
- **Answer protections**: against trackers hidden behind a CNAME and against
  DNS rebinding.
- **Resolution**:
  - encrypted forwarders (DoT, DoH, DoQ) with a verified certificate, or full
    recursion;
  - conditional forwarding;
  - local zones;
  - DNS64;
  - the "Query" tool;
  - flushing the cache, all of it or for a single domain.
- **Encrypted DNS** for devices: DoT, DoH, DoQ, DoH3 and DNSCrypt, each with
  its own switch and port.
- **Proxy**: works behind a reverse proxy (`X-Forwarded-For`) or a load
  balancer (PROXY protocol), and can go out through an HTTP or SOCKS5 proxy.
  Behind a reverse proxy the DoH addresses use port 443, or the one you
  choose.
- **Devices with an ID**: each device has its own addresses
  (`https://dns.example.com/dns-query/<id>` and `<id>.dns.example.com`).
  nodusDNS recognises it even when its IP changes and, if you want, away from
  home too.
- **Detected devices**: whoever used the DNS in the last 24 hours, with IP,
  name and MAC (when on the same local network), to add with one click. A
  device chosen by MAC is recognised even when its IP changes.
- **Labels**: networks and devices split into Home, Guests and others of your
  choice, like firewall zones. For each local zone record you choose what
  outside clients see: nothing, the same value or another IP (split DNS).
- **Profiles with schedules**: services, domains and safe search for a group
  of devices, with time slots that block everything or only some services.
  Each service can follow the network, be blocked, or be allowed even when it
  is blocked on the network.
- **Temporary log**: individual requests for 5-60 minutes, to find out why a
  site does not work. Off by default, in memory only.
- **Query log**: keeps the requests for 1 to 30 days, or shows them live, with
  the reason for each block and a button to unblock. Off by default. Saved
  only on your server, without IP addresses unless you ask, with a space
  limit and CSV or JSON export.
- **Clients**: how many in the last 24 hours and how many unrecognised, with
  an alert above a threshold. In memory only; the optional ranking of the most
  active ones saves the daily totals of the devices in the list.
- **Domain rankings**: the most requested and the most blocked of the last 30
  days. In memory only; if you want them to survive a restart, nodusDNS saves
  how many times a day each domain was requested or blocked, never by whom.
- **How to connect**: the panel shows the addresses to use, guides for each
  system, the DNS Stamp, a `.mobileconfig` profile for iPhone, iPad and Mac
  and a `policies.json` for Firefox.
- **Watched devices**: alerts you if a child's or teenager's phone has made
  no DNS requests for 24 hours (the threshold can be changed). It may be
  off, away from home, or someone changed its DNS. For these devices nodusDNS
  keeps only the time of the last request.
- **Certificates**: requested from Let's Encrypt and renewed automatically.
  You can also upload your own.
- **Health check** every minute. **Alerts** go to ntfy, Telegram, a webhook
  or email, in English, Italian or Romanian.
- **Backup** and restore from the panel, with an automatic copy every day and
  one before every update (the last 7 are kept).
- **Users**: administrator or read-only. The panel is in English, Italian
  and Romanian.
- **Home Assistant**: an integration to download from the panel, with
  counters, health checks and the switch that pauses the blocking.
- **REST API** with read-only or full tokens, for other programs.
- **Manual** inside the panel: works without Internet and matches the
  installed version.
- **WebAssembly plugins** in a sandbox (see [Plugins](#plugins)).

## How it compares

nodusDNS is new and in beta. Pi-hole, AdGuard Home, Technitium DNS Server and
Blocky are good, established projects, and for many homes one of them is the
better choice.

**Choose another one if you want:**

- **something proven.** The others have years of use and outside security
  reports behind them. nodusDNS is new and has not had an independent review
  yet;
- **Docker, Windows, macOS or a router.** nodusDNS runs only on Debian,
  Ubuntu and openSUSE Leap 16, and has no Docker image;
- **a small machine.** nodusDNS runs three services (dnsdist, PowerDNS
  Recursor and its own) and recommends 2 GB of RAM. AdGuard Home and Blocky
  are a single program;
- **a DHCP server**: Pi-hole, AdGuard Home and Technitium have one;
- **several servers kept in step, or a full authoritative DNS server**:
  Technitium does both;
- **a large community**, with forums, apps and tools made by others.

**What we check.** Before every release we run the automated tests and an
internal security check. GitHub analyses the code with CodeQL. The code is
open, written by one person with the help of AI: anyone can read it and report
a problem to us privately.

**nodusDNS may suit you if you want:**

- no record of individual requests unless you turn it on;
- profiles for children with schedules, and an alert when a watched device
  stops using the DNS;
- encrypted DNS away from home, with Let's Encrypt certificates managed by the
  panel and a separate address for each device;
- full recursion and DNSSEC without installing anything else;
- a panel and an offline manual in English, Italian and Romanian.

| | nodusDNS | Pi-hole | AdGuard Home | Technitium | Blocky |
|---|---|---|---|---|---|
| Status | beta | established | established | established | established |
| Runs on | Debian, Ubuntu, openSUSE Leap | Linux | Linux, Windows, macOS, BSD | Linux, Windows, macOS | Linux and others, single binary |
| Official Docker image | no | yes | yes | yes | yes |
| Managed from | web panel | web panel | web panel | web panel | YAML file |
| Finds names by itself (recursion) | yes | with Unbound, installed separately | no, uses forwarders | yes | no, uses forwarders |
| Encrypted DNS for devices | DoT, DoH, DoH3, DoQ, DNSCrypt | not yet ¹ | DoT, DoH, DoH3, DoQ, DNSCrypt ² | DoT, DoH, DoH3, DoQ | DoT, DoH, DoH3 |
| Encrypted forwarders | DoT, DoH, DoQ | not yet ¹ | DoT, DoH, DoH3, DoQ, DNSCrypt | DoT, DoH, DoQ | DoT, DoH, DoQ |
| Let's Encrypt built in | yes ³ | – | no, planned; certbot or lego separately | – | – |
| Rules per device or group | yes | yes | yes | yes, with an app | yes |
| Blocking on a schedule | yes | – | yes, for services | – | yes, for lists |
| Forced safe search | yes | no | yes | – | – |
| Alert when a device goes quiet | yes | – | – | – | – |
| Alerts by email, Telegram, ntfy, webhook | yes | – | – | – | – |
| Individual requests, by default | not kept | kept 91 days | kept 90 days | optional apps | written to the console |
| Two-step login | yes | yes | no | yes | no login panel |
| Prometheus | yes | – | – | yes | yes |
| DHCP server | no | yes | yes | yes | no |
| Several servers in sync | no | – | – | yes | cache and blocking state, with Redis |

"–" means that we did not find it in the project's own documentation. It may
exist as an add-on made by others.

¹ DoT and DoH are in Pi-hole's development branch, not in FTL 6.9.1.

² DNSCrypt is set up in the configuration file.

³ Automatic renewal with Cloudflare, OVH, Hetzner or port 80; by hand with
other DNS providers.

Checked on 22 December 2026 against Pi-hole FTL 6.9.1, AdGuard Home 1.0.3,
Technitium 15.6.2 and Blocky's current documentation. These projects change
quickly: if something is wrong or out of date, please open an issue.

## How it works

```
 home devices
   │  DNS 53 · DoT/DoQ 853 · DoH 443 · DoH3 443/udp
   ▼
 dnsdist ────────────────▶ PowerDNS Recursor (127.0.0.1:5300) ──▶ Internet
   │ counters (protobuf)        forwarders or recursion, DNSSEC, cache
   ▼
 nodusdns: web panel (80 → 443), lists, rules, alerts
```

- [dnsdist](https://dnsdist.org) receives the devices' requests and applies
  blocks and rules.
- [PowerDNS Recursor](https://www.powerdns.com/recursor) resolves the names.
- `nodusdns` is a single program. It writes the configuration of both,
  downloads the lists, counts the requests and serves the panel.
- `nodusdns-forwarder` is the same program in a separate service. It runs only
  with DoQ forwarders: the Recursor sends it the requests on 127.0.0.1 and
  keeps doing cache and DNSSEC. DoT forwarders are used by the Recursor
  directly, DoH ones through dnsdist.

DoH requests (`https://<server>/dns-query`) go through the panel on port
443. The Recursor, the counters and the dnsdist console listen only on
127.0.0.1.

Ports used on the server:

| Port  | Protocol    | Used for                                       |
|-------|-------------|------------------------------------------------|
| 53    | udp and tcp | classic DNS                                    |
| 853   | tcp         | DoT                                            |
| 853   | udp         | DoQ                                            |
| 443   | tcp         | panel and DoH                                  |
| 443   | udp         | DoH3                                           |
| 80    | tcp         | redirect to HTTPS; Let's Encrypt verification  |
| 5443  | udp and tcp | DNSCrypt, only if you turn it on               |

## Requirements

- Debian or Ubuntu with systemd, on amd64 or arm64.
- Or openSUSE Leap 16 on amd64. There the script compiles dnsdist and the
  Recursor from the signed PowerDNS sources: the first installation takes about
  half an hour and needs 4 GB of RAM (swap included) and 5 GB of free disk.
- RAM: 2 GB recommended; it works with 1 GB, but more slowly.
- Ports 53, 80, 443 and 853 free.
- A user with `sudo`.
- A fixed IP address at home. Assign it in the router or in the network
  configuration.

## Installation

### One line

The script detects the architecture and downloads the right package. It
checks `SHA256SUMS` before installing.

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash
```

Options go after `-s --`. For example, to accept all the defaults without
questions:

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash -s -- --yes
```

### Download, check, run

This way you can read the script before running it:

```bash
curl -fsSLO https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh
less install.sh
sudo bash install.sh
```

You can also download the package by hand and check it. Take these files
from the `v0.1.0-beta.4` release page:

- `nodusdns-v0.1.0-beta.4-linux-amd64.tar.gz` (or `…-linux-arm64.tar.gz`);
- `SHA256SUMS`.

Then:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar xzf nodusdns-v0.1.0-beta.4-linux-amd64.tar.gz
cd nodusdns-v0.1.0-beta.4-linux-amd64
sudo bash install.sh
```

### From a package already on the server

If the `nodusdns` binary is in a folder, for example after building it:

```bash
sudo bash install.sh --from-dir ~/nodusdns --yes
```

### Options

| Option               | What it does                                                   |
|----------------------|----------------------------------------------------------------|
| `-y`, `--yes`        | accept the defaults, without questions                         |
| `--from-dir DIR`     | take the `nodusdns` binary from DIR                            |
| `--from-release [V]` | download release V (without V, the script's own)               |
| `--release-url URL`  | download the packages from another address                     |
| `--no-swap`          | do not offer the swap file (with less than 2 GB of RAM and no swap); at the end the script reminds you how to turn it on |
| `--no-backup`        | update without the copy of the settings that every update makes first |
| `--no-pdns-repo`     | dnsdist and Recursor from the distribution only, instead of the newer of that and the PowerDNS repository |
| `--dns-ip IP`        | address of the server that devices will use                    |
| `--dns-port N`       | DNS port (53)                                                  |
| `--dot-port N`       | DoT and DoQ port (853)                                         |
| `--http-port N`      | panel HTTP port (80)                                           |
| `--https-port N`     | panel, DoH and DoH3 HTTPS port (443)                           |
| `--uninstall`        | uninstall                                                      |
| `--purge`            | with `--uninstall`: also delete configuration and data         |
| `-h`, `--help`       | show the help                                                  |

### What the script does

- On an update, first saves a full copy of the settings. If the copy fails,
  the update does not start.
- Installs dnsdist from the official PowerDNS repository, which has DoQ and
  DoH3. It also installs PowerDNS Recursor.
- On openSUSE Leap 16 it compiles both instead, and opens the ports in
  firewalld. If you change a port later from the panel, open it in firewalld
  yourself. Once a day it checks for new versions and the panel tells you: to
  update them, run the script again.
- Moves systemd-resolved off port 53. The service stays on, so at boot the
  system still waits for the network. `/etc/resolv.conf` points to nodusDNS,
  with 9.9.9.9 and 1.1.1.1 as a fallback for this machine only: the devices
  never use them.
- Installs `/usr/local/bin/nodusdns` and writes `/etc/nodusdns/config.yaml`.
  It also creates `/var/lib/nodusdns` and the `nodusdns` system user.
- Configures dnsdist and the Recursor. dnsdist answers only local networks.
- Saves the configurations it replaces in `*.nodusdns-orig` files.
- Starts `nodusdns.service`.
- If something fails halfway, it puts everything back: the system as it was
  before the installation or, after an update, the previous version. Data and
  the dnsdist and Recursor packages are not touched.
- The details of the installation are in `/var/log/nodusdns-install.log`

## First start

1. At the end the script shows the panel address and a **code** to create
   the first user. If you lost it:

   ```bash
   sudo journalctl -u nodusdns | grep "first setup"
   ```

2. Open `https://<server-IP>`. At first the certificate is **temporary and
   self-signed**, so the browser shows a warning: accept it this one time.
   Enter the code and create the administrator user.
3. Classic DNS (port 53) works right away. Encrypted DNS (DoT, DoH, DoQ)
   needs a real certificate. You can get it in two ways:
   - **Settings › Certificates › Request from Let's Encrypt**. You need a
     domain of your own, for example `dns.example.com`. The verification can
     go through DNS (Cloudflare, OVH, Hetzner or by hand) or through HTTP on
     port 80. Renewal is automatic.
   - **Upload it by hand**: `fullchain.pem` and `privkey.pem`, also from your
     own CA. An uploaded certificate is not renewed automatically.
4. The server name is written only once, in **Settings › Certificates**. The
   guides and the Apple profile will use that name.

## Setting up devices

### The whole house: the router

In the router's DHCP settings set **the nodusDNS IP as primary DNS**. Leave
the secondary DNS empty: a public secondary would bypass the filter. Then
reconnect the devices, or wait for them to renew their address.

### A Linux PC (NetworkManager)

```bash
C=$(nmcli -g GENERAL.CONNECTION device show eth0)   # instead of eth0, your interface (ip a)
nmcli connection modify "$C" ipv4.dns 192.168.1.10 ipv4.ignore-auto-dns yes ipv6.ignore-auto-dns yes
nmcli connection up "$C"
```

Replace `192.168.1.10` with the nodusDNS IP. To check:

```bash
dig @192.168.1.10 example.com +short
```

### Windows

In PowerShell as administrator (instead of `Ethernet`, the name of your
interface, which you find with `Get-NetAdapter`):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.168.1.10
```

The command to get DoH on Windows 11 is on the **Settings › Devices** page of
the panel.

### Android (9 and later)

Go to **Settings › Network & internet › Private DNS** and choose **Private
DNS provider hostname**. Enter the server name, for example
`dns.example.com`. It needs the real certificate.

### iPhone, iPad and Mac

Download the profile from **Devices › How to connect › Profile for iPhone,
iPad and Mac** and open it in Safari. Then go to **Settings › Profile
Downloaded › Install**. The profile is not signed and shows as "Unverified":
this is normal.

### Browsers and other devices

The DoH address is `https://dns.example.com/dns-query`. On the Devices page
you also find the DoT and DoQ addresses and the DNS Stamp.

### Watch out

- **The router intercepts port 53.** Some routers redirect to themselves all
  the DNS traffic passing through them. If nodusDNS and the devices are on
  different networks, or if the answers seem to come from another server,
  turn that feature off in the router. You can also use encrypted DNS, which
  the router does not touch.
- **The router's IPv6 DNS.** Many routers also announce their own IPv6 DNS,
  and devices use it instead of nodusDNS. Turn off the IPv6 DNS announcement
  in the router or, on a Linux PC, use `ipv6.ignore-auto-dns yes` as above.
  To see which DNS servers a Linux PC really uses:

  ```bash
  resolvectl status
  cat /etc/resolv.conf
  ```

## Usage

- **Blocklist**:
  - choose the lists, add your own blocks and exceptions;
  - with "Is this domain blocked?" you see why a site does not work;
  - keep the **anti-bypass protection** on (Settings › Security).
- **Services**: tick the services to block and save. On the same page you
  turn on **safe search**.
- **Devices › Watched devices**: add the device (name and IP), choose child
  or teenager and the threshold in hours (24 by default). The alerts appear
  on the dashboard. To receive them outside the panel too, turn on a channel
  in **Settings › Alerts**: ntfy, Telegram, webhook or email.
- **Home network names.** With nodusDNS the names the router used to provide
  (for example `nas.lan` or `fritz.box`) no longer resolve by themselves. To
  bring them back go to **Resolution › Conditional forwarding** and add the
  home domain with the router's IP, for example `lan` → `192.168.1.1`. For
  names from addresses also add the reverse zone, for example
  `1.168.192.in-addr.arpa` → `192.168.1.1`.
- **Protocols, ports and proxy.** They are changed in **Settings ›
  Protocols**. After the change you must confirm within 3 minutes. If you do
  not confirm, for example because the panel can no longer be reached,
  nodusDNS goes back to the previous ports by itself.
- **Networks allowed to use the DNS**: they are in **Settings › Security**,
  with the limits on requests and on login attempts. By default only local
  networks are there; port 53 cannot be opened to the whole Internet. For
  phones away from home or a public server there is **Encrypted DNS from the
  Internet**: DoT, DoH, DoQ and DoH3 answer everyone, with an adjustable
  request limit, and port 53 stays reserved for your networks.
- **Other protections**, all optional and in **Settings › Security**: DDNS
  names for a home whose address changes, automatic blocking of abusers, the
  CrowdSec connection. **Two-step verification** is turned on from **Your
  account**.
- **Prometheus**: `GET /api/v1/metrics` gives totals, health checks, domains in
  the blocklist and pause, without domains visited or addresses. It needs an
  API token, read-only is enough (**Settings › Security**). In
  `prometheus.yml`:

  ```yaml
  scrape_configs:
    - job_name: nodusdns
      scheme: https
      metrics_path: /api/v1/metrics
      authorization:
        type: Bearer
        credentials: nd_...
      static_configs:
        - targets: ["dns.yourdomain.com"]
  ```

  The list of metrics is in the panel's manual, chapter **REST API**.

## Upgrade, backup, uninstall

**Upgrade**: run the new version's script again, in one line or from the
package. Configuration and data are kept, and before changing anything the
script saves a full copy of the settings in `/var/lib/nodusdns/backups`. Then
reload the panel in the browser.

**Backup**: done from **Settings › Backup**. From there you download a copy,
restore, or recover one of the automatic daily copies. The automatic copies
are in `/var/lib/nodusdns/backups`.

**Uninstall**:

```bash
sudo bash install.sh --uninstall            # puts dnsdist, Recursor, resolv.conf and systemd-resolved back as they were
sudo bash install.sh --uninstall --purge    # also deletes /etc/nodusdns and /var/lib/nodusdns
```

or without the package:

```bash
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/v0.1.0-beta.4/install.sh | sudo bash -s -- --uninstall
```

## Common problems

**Port 53 is busy.** See who is using it:

```bash
sudo ss -lntup 'sport = :53'
```

If it is another DNS server (dnsmasq, bind, AdGuard Home, Pi-hole…), stop
and disable it, then run the installation again.

**After a reboot DNS is slow or does not answer.** The Recursor waits for the
network to be ready, up to one minute. In the first 3 minutes the panel shows
"starting" and sends no alerts. If the Recursor then cannot resolve for 3
minutes in a row, nodusDNS restarts it by itself, at most once every 10
minutes. To check:

```bash
systemctl status nodusdns dnsdist pdns-recursor
dig @127.0.0.1 example.com +short
```

**Home network names do not resolve.** Add conditional forwarding to the
router (see [Usage](#usage)).

**A browser is not filtered.** Chrome, Edge and Firefox can use their own
"secure DNS" and skip nodusDNS. There are three remedies:

- keep anti-bypass on;
- turn off secure DNS in the browser settings;
- in the browser, set the nodusDNS DoH address as secure DNS.

**Forgotten password.** On the server:

```bash
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -users                  # list of users
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-password NAME    # gives NAME a new password
```

**Lost phone, two-step verification on.** Use a recovery code instead of the
app's code. If you lost those too, on the server:

```bash
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-2fa NAME         # NAME logs in again with the password only
```

**Reading nodusDNS messages:**

```bash
sudo journalctl -u nodusdns -n 100
```

## Plugins

Plugins add features without touching nodusDNS. They are WebAssembly files
and run in a sandbox. Each plugin declares what it can do: block, add
exceptions, read counters or statistics, send alerts, show a message. They
are uploaded as `.zip` files from **Settings › Plugins**.

Some features are **official modules**, already inside nodusDNS: on the same
page they appear with the "Official" mark and are turned on or off, without
installing anything. Today: `christmas`, greetings on the login
page and on the dashboard on the chosen days; `resources`, a box
on the dashboard with the server's CPU, RAM and bandwidth, how much the
nodusDNS services use and the charts of the last 24 hours (in memory only,
about 50 KB; off by default).

Example plugins in the `plugins/` folder:

- `example-banner`: shows a message on the login page and on the dashboard,
  on the chosen days (the same code as the christmas module);
- `schedule`: blocks services or domains at certain hours of certain
  days, for example no social networks after 22:00;
- `summary`: once a day sends an alert with the day's summary.

To build one:

```bash
bash plugins/build.sh example-banner   # creates plugins/example-banner.zip (TinyGo if present, otherwise Go)
```

How to write one: [docs/plugin.md](docs/plugin.md). How the interface will
change: [docs/plugin-api-v1.md](docs/plugin-api-v1.md) (a draft, not active
yet).

## Development

Go 1.26 is required.

```bash
go test ./...                       # tests (also builds the example plugins)
bash deploy/build.sh                # creates ./nodusdns
bash deploy/release.sh v0.1.0-beta.4   # creates dist/: amd64 and arm64 binaries, tar.gz, SHA256SUMS
bash test/instance.sh start            # test instance without sudo, on high ports
```

The test instance runs in `/tmp/nodusdns-test`. It uses these ports:

- panel: `https://127.0.0.1:8456`;
- DNS: 5356;
- DoT and DoQ: 8855;
- DoH and DoH3: 8445.

With a freshly created instance (`clean`, then `start`) you run the full
tests: `python3 test/protocols.py`, `test/devices.py`, `test/filters.py`.

The configuration is in `/etc/nodusdns/config.yaml`; the explanations are in
`config.example.yaml`. After a change:

```bash
sudo systemctl restart nodusdns
```

Code layout:

| Path                               | Contents                                                    |
|------------------------------------|-------------------------------------------------------------|
| `main.go`                          | startup                                                     |
| `recovery.go`                      | emergency commands                                          |
| `internal/filter`                  | lists, services, exceptions                                 |
| `internal/resolver`                | Recursor forwarders and zones                               |
| `internal/forwarder`                 | DoQ forwarders                                              |
| `internal/listen`                  | protocols and ports                                         |
| `internal/dnscrypt`                | DNSCrypt keys and certificates                              |
| `internal/realip`, `internal/outbound` | proxy in front and outgoing                             |
| `internal/stats`, `internal/pblog` | counters                                                    |
| `internal/querylog`                | temporary log, in memory only                               |
| `internal/modules/queryhistory`    | official module «Query log»: one SQLite file per day, live view |
| `internal/web`                     | panel                                                       |
| `internal/i18n`                    | translations                                                |
| `internal/watch`                   | watched devices                                             |
| `internal/health`                  | health check                                                |
| `internal/notify`                  | alerts                                                      |
| `internal/certs`, `internal/tlsui` | certificates                                                |
| `internal/backup`                  | backup                                                      |
| `internal/plugins`                 | plugins                                                     |
| `deploy/`                          | dnsdist rules, systemd units, build and release scripts     |
| `install.sh`                       | installation                                                |

## Support the project

nodusDNS is free. If it is useful to you and you want to help, you can donate
through [GitHub Sponsors](https://github.com/sponsors/mikeleord), once or
every month. Donations help maintain the project and add features; they do not
unlock anything.

Reporting a problem, correcting a translation or telling a friend helps too:
see [CONTRIBUTING.md](CONTRIBUTING.md). For a security problem do not open a
public issue: follow [SECURITY.md](SECURITY.md).

## License

GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later): see
[LICENSE](LICENSE).

In short: you can use, modify and redistribute nodusDNS. If you modify it and
let others use it over a network, you must give those users the source code
of your changes.
