# nodusDNS with CrowdSec

Optional, for a public server (VPS). nodusDNS works fine without it: with
CrowdSec turned off in the panel it blocks persistent offenders by itself,
for longer. `install.sh` only puts these files in
`/usr/local/lib/nodusdns/crowdsec`: it does not install CrowdSec or turn
anything on.

With CrowdSec turned on in the panel:

- whoever is rejected by the DNS several times in 24 hours (from the 2nd
  block) and whoever is blocked at login several times in 24 hours (from the
  3rd block) is banned by CrowdSec on **all ports** (DNS, panel, SSH), for
  the hours set in its profile (4 hours by default), if the firewall bouncer
  is installed;
- nodusDNS does not answer the addresses in the CrowdSec list;
- the panel shows the bans decided on this server and, with the machine
  credential, removes them with **Unblock**.

Your own networks (ACL, labels, DDNS names), this machine and the trusted
proxies are never banned: nodusDNS writes them into an allowlist that
CrowdSec reads. A 4G address never goes there, because it is shared with
many strangers.

## What is here

| File | Where it goes | What it is for |
|---|---|---|
| `nodusdns-allowlist.sh` | `/usr/local/lib/nodusdns/` | copies into CrowdSec the networks never to ban |
| `nodusdns-crowdsec-allowlist.path` and `.service` | `/etc/systemd/system/` | run the script when the networks change |
| `acquis-nodusdns.yaml` | `/etc/crowdsec/acquis.d/nodusdns.yaml` | CrowdSec reads the journal of `nodusdns` and `dnsdist` |
| `nodusdns-logs.yaml` | `/etc/crowdsec/parsers/s01-parse/` | recognises the `nodusdns: ...` lines |
| `nodusdns-login-repeat.yaml` | `/etc/crowdsec/scenarios/` | ban for whoever is blocked at login several times |
| `nodusdns-dns-repeat.yaml` | `/etc/crowdsec/scenarios/` | ban for whoever is rejected by the DNS several times |

The lines CrowdSec reads hold only address, reason, duration and counters,
for example:

```
nodusdns: login failed ip=203.0.113.5 reason=password
nodusdns: login blocked ip=203.0.113.5 duration=1800 count=3 repeat=1 crowdsec=1
nodusdns: dns blocked ip=203.0.113.9 network=203.0.113.9/32 reason=queries duration=600 action=rejected count=2 repeat=1 crowdsec=1
```

Never user names, passwords, domains, queries or devices. The scenario fires
only with `repeat=1` (repeat offender) and `crowdsec=1`: nodusDNS writes
`repeat=1` only for addresses outside your own networks.

## Procedure

Copy and paste the commands on the server, one block at a time and in this
order. Before starting, keep a second SSH session open: if something goes
wrong, you can fix it from there.

1. **Your networks in nodusDNS.** In Settings › Security › "Networks allowed
   to use the DNS" (or in a label's networks) add the home network, the DDNS
   names and, if you connect from outside through a VPN, its network (for
   example the router's VPN `10.8.0.0/24`). Whatever is listed there is
   never banned.

2. **CrowdSec, from its official repository.** The first two commands add the
   repository and must come **before** any `apt install`: without them Ubuntu
   and Debian install their own old version (1.4.6 on Ubuntu 26.04), and
   `crowdsec-firewall-bouncer-nftables` of step 6 is not found ("Unable to
   locate package").

   ```
   curl -fsSL https://install.crowdsec.net -o /tmp/crowdsec-repo.sh
   sudo sh /tmp/crowdsec-repo.sh
   sudo apt install -y crowdsec
   cscli version
   ```

   The version must be 1.6.8 or later. If it is 1.4.6 you have the one from
   Ubuntu: remove it with `sudo apt purge crowdsec`, which also deletes its
   settings (`/etc/crowdsec`) and its bans, then repeat step 2. Upgrading over
   it leaves a mixed configuration. If the version stays old, another
   repository has a higher priority: see
   <https://docs.crowdsec.net/u/getting_started/installation/linux/>.

3. **The folder with the files.** `install.sh` puts them there at every
   installation and update. The commands of steps 4 and 5 work only from
   there. The answer must be `nodusdns-allowlist.sh`; if it says "No such file
   or directory", update nodusDNS first.

   ```
   cd /usr/local/lib/nodusdns/crowdsec
   ls nodusdns-allowlist.sh
   ```

4. **The allowlist**, so you do not ban yourself. The last command must list
   your networks:

   ```
   sudo install -m 0755 nodusdns-allowlist.sh /usr/local/lib/nodusdns/
   sudo install -m 0644 nodusdns-crowdsec-allowlist.path nodusdns-crowdsec-allowlist.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now nodusdns-crowdsec-allowlist.path
   sudo systemctl start nodusdns-crowdsec-allowlist.service
   sudo cscli allowlists inspect nodusdns
   ```

   The same networks are also in
   `/etc/crowdsec/parsers/s02-enrich/nodusdns-allowlist.yaml`.

5. **SSH and system** (from the CrowdSec hub) and **the nodusDNS and dnsdist
   lines.** The last two commands must show `nodusdns/nodusdns-logs`,
   `nodusdns/login-repeat` and `nodusdns/dns-repeat`:

   ```
   sudo cscli collections install crowdsecurity/linux crowdsecurity/sshd
   sudo install -m 0644 acquis-nodusdns.yaml /etc/crowdsec/acquis.d/nodusdns.yaml
   sudo install -m 0644 nodusdns-logs.yaml /etc/crowdsec/parsers/s01-parse/
   sudo install -m 0644 nodusdns-login-repeat.yaml nodusdns-dns-repeat.yaml /etc/crowdsec/scenarios/
   sudo systemctl reload crowdsec
   sudo cscli parsers list | grep nodusdns
   sudo cscli scenarios list | grep nodusdns
   ```

6. **The firewall bouncer** (nftables): it is what closes all ports to banned
   addresses. Without it, the ban applies to DNS only and the panel says so
   with "without the firewall bouncer, bans apply to DNS only". It must answer
   `active`; it creates its own key by itself, so `sudo cscli bouncers list`
   shows it as `cs-firewall-bouncer-...`:

   ```
   sudo apt install -y crowdsec-firewall-bouncer-nftables
   systemctl is-active crowdsec-firewall-bouncer
   ```

7. **The key for nodusDNS** (it reads the list of bans). It is shown only
   once: copy it.

   ```
   sudo cscli bouncers add nodusdns
   ```

   If it already exists because CrowdSec was connected before, keep that
   one: there is no need to create another.

8. **The machine credential** (needed only for Unblock, to remove a ban from
   the panel). CrowdSec picks the password and shows it: copy it. `-f -`
   prints the credential on screen instead of overwriting
   `/etc/crowdsec/local_api_credentials.yaml`, which belongs to CrowdSec
   itself:

   ```
   sudo cscli machines add nodusdns --auto -f -
   ```

   Check: `sudo cscli machines list` shows `nodusdns` as validated.

9. **Your panel user.** Log in to the panel with your usual user. `nodusdns`
   and the password of step 8 are **not** a panel user: they do not work on
   the login page, they go only in the fields of step 10. To use Unblock, turn
   on two-step verification for your account (Your account › Two-step
   verification): without it the button stays grey.

10. **In the panel**, Settings › Security › CrowdSec:
    - turn the switch on;
    - Address `http://127.0.0.1:8080`, Key the one from step 7,
      "Test and save";
    - under "Unblock from the panel": Machine name `nodusdns`, Password the
      one from step 8, "Test and save".

    Unblock works only for administrators with two-step verification turned
    on. Each unblock leaves a line
    `nodusdns: crowdsec unblocked ip=... from the panel`.

## Uninstall

`install.sh --uninstall` deletes this folder, the allowlist script and its two
systemd units. CrowdSec and the files copied into `/etc/crowdsec` stay.

## Ban duration

It is set by the CrowdSec profile (`/etc/crowdsec/profiles.yaml`), 4 hours
by default. It is not a ban of months: after the chosen hours the address is
free again by itself.

## If you get banned yourself

A 4G or home address can be shared with others or reassigned: you may find
it already banned. To get back in:

- **change address**: switch the modem off and on again, or turn the phone's
  4G data (or airplane mode) off and on: usually a new address arrives;
- or connect to the **home VPN** (its network is one of yours, so never
  banned), log in to the panel and press **Unblock** next to the address;
- or wait for the ban to end.

## Privacy

By default nodusDNS does not record queries. An administrator can turn on the
temporary log (in memory only) or the Query log module (saved on this server
for days): CrowdSec reads neither. The lines it uses, about failed
logins and blocks, are in the journal and hold only address, reason, duration,
counters and time: never domains, devices, user names or passwords. The
counters of repeat offenders are kept in memory only and disappear on restart.
