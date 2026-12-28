# Settings

Protocols, security, certificates, copies, alerts, users and plugins. Read-only users see only General; the other tabs are for administrators.

## General

### Answer for blocked domains

| Choice | What happens | When |
|---|---|---|
| `0.0.0.0` | the app stops trying right away | recommended |
| NXDOMAIN | answers that the domain does not exist | if an app misbehaves with 0.0.0.0 |
| Block page | shows a page with the reason | if you want to explain the block to those who browse |

> In DNS over HTTPS, instead of `0.0.0.0` the answer is empty and carries the "filtered" notice. Otherwise Firefox may ask the computer's DNS and open the site anyway. See [Firefox](/manual/devices#firefox).

> With the block page, on HTTPS sites the browser first shows a certificate error. It cannot be avoided: nobody can have the certificate of someone else's site. That is why `0.0.0.0` remains the best choice.

You can change the page's title, message and contact, and show the reason for the block. It needs the panel's HTTP on port 80.

## Protocols
In which ways and on which ports the DNS can be used. Classic DNS and the panel are always on; DoT, DoH, DoH3, DoQ and DNSCrypt can be turned on and off.

Before turning a protocol off check that nobody uses it: those devices are left without DNS until you change them. For example, Android's "Private DNS" uses DoT and wants port 853.

After the change you have 3 minutes to confirm. If you do not confirm, for example because the panel no longer opens, nodusDNS goes back by itself to what there was before.

### DNSCrypt
Off at first. It is for programs such as dnscrypt-proxy and for routers with OpenWrt, and it does not need the certificate. After turning it on, copy the `sdns://` stamp from [How to connect](/settings/devices). It works only from your networks and does not recognise IDs.

### Reverse proxies for panel and DoH
If the panel is behind nginx, Caddy or Traefik, type the proxy's address in the first field. Without it, all devices seem to have the proxy's address. The proxy must pass the requested name, the address of who is asking and the protocol. With nginx:

```
location / {
    proxy_pass http://192.168.1.10:80;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Caddy and Traefik already do it by themselves.

With a proxy in this list the DoH addresses and the iPhone profile use port 443, the one of the proxy, instead of the one of the panel. If your proxy, or your router, uses another one, type it in "Public HTTPS port". DoT, DoQ and DoH3 do not go through the proxy and keep their own port.

> When the port changes, the addresses already on the devices do not change by themselves: copy them again, or download the profile again.

> Type only the proxy's address, never a whole network: those in this list can claim any address.

### PROXY protocol
For HAProxy or a load balancer in front of DNS, DoT, DNSCrypt or the panel. Type its address in the second field and turn on the PROXY protocol on its side too. With HAProxy, for DoT:

```
frontend dot
    bind :853
    mode tcp
    default_backend nodusdns_dot

backend nodusdns_dot
    mode tcp
    server nodusdns 192.168.1.10:853 send-proxy-v2
```

From that address the DNS accepts **only** requests with the PROXY protocol: if the proxy does not send it, it gets no answer. That is why you cannot type the address of nodusDNS itself.

### Outgoing proxy
Only for networks that reach the Internet through an HTTP or SOCKS5 proxy. It is used to download the lists and for the certificates. DNS requests and alerts do not go through it. nodusDNS tests it before saving, and never shows the password again.

## Security

### Networks allowed to use the DNS
Those outside these networks are refused. At home the ones already there are fine. On a VPS leave only `127.0.0.1`.

The **labels** split networks and devices into zones. Usually the Networks field stays empty and the label is given to the devices. Type a network only if its addresses are all its own, for example a guest Wi-Fi `192.168.50.0/24`.

Port 53 cannot be opened to the whole Internet, because it would be used for attacks.

### DDNS names
Useful when nodusDNS is on a remote server and your home provider often changes your address. With nodusDNS at home you do not need them.

1. Turn on a DDNS name in the router, for example `home.dyndns.org`.
2. Type it here, choose the label and press "Add".
3. Check that the current address appears. From then on your network can use the DNS, on port 53 too if the server's firewall lets it through.

nodusDNS checks the name again every 2 minutes; you can choose from 1 to 30. If the name stops answering, the last address stays valid for 24 hours.

> Use only names you control: whoever can change the name decides who gets in. If your provider makes you share the address with other customers (CGNAT), they get in too: use devices with an ID instead.

### Encrypted DNS from the Internet
- **none**: works only from your networks.
- **only devices with an ID**: the right choice for phones away from home and for a VPS. Use the DoH addresses: with DoT and DoQ the ID can be read in clear text (see [List and IDs](/manual/devices#list-and-ids)).
- **everyone**: anyone who knows the address. Only for a public service.

With **only devices with an ID** and with **everyone** two limits on requests per second apply, only to clients coming from outside your networks. Requests over the limit are refused.

- **for each outside address without an ID**: default 50. All devices behind the same router count as one.
- **for each device with an ID**: default 200, 0 = off. It helps if a device's personal address ends up with someone else.

### Automatic blocking of abusers
Off at first. Turn it on if encrypted DNS is open to the Internet; at home you usually do not need it. It stops for a while the addresses that go over one of these thresholds, counted per second and averaged over 10 seconds:

| Threshold | At first | What it usually means |
|---|---|---|
| Requests | 100 | a program gone wild or a deliberate overload |
| Names that do not exist | 20 | a virus trying made-up names |
| Failed requests | 20 | an attack on someone else's domain |

The block lasts 10 minutes. You can change all the values; with 0 that threshold is not checked. In "Blocked now" you see who is stopped, and "Unblock" frees them right away. The same list also shows the [panel login](#panel-login) blocks, with the type "login".

- **slowed down**: over UDP the sender can be forged, so nodusDNS does not block it but asks it to repeat over TCP. A real device does it by itself.
- **rejected**: the requests arrive over TCP or encrypted, where the address is real. They are refused.

Your networks are not checked unless you ask for it: it is useful to spot an infected device at home. This server is never rejected. In "Networks never blocked" you can add others.

Clients using a device with an ID from outside have their own, higher thresholds: 300 requests, 50 names that do not exist and 50 failed requests per second. If they go over, the address they come from is rejected, not the device: if the ID has ended up with someone else, your phone keeps working from another network. With the box "Also apply to clients using a device with an ID" unticked, clients using an ID are never stopped (the per-ID limit stays).

Every block leaves a line in the dnsdist log, for example `nodusdns: dns blocked ip=203.0.113.5 network=203.0.113.5/32 reason=queries duration=600 action=rejected count=1 repeat=0 crowdsec=0`. To see them: `journalctl -u dnsdist | grep 'dns blocked'`. These lines never hold the requested domains.

**Repeat offenders.** If the same address is rejected several times in 24 hours (default: at the 2nd block), with [CrowdSec](#crowdsec) on CrowdSec bans it on all ports; without it, nodusDNS blocks it by itself for longer (default 24 hours). Only rejected addresses count, not those slowed down over UDP, and never your networks. Threshold and duration are set below the thresholds (0 = never). The count is kept only in memory.

### CrowdSec
It is optional and off. CrowdSec is a separate, free program that reads the server logs and bans attackers, and also receives a list of addresses reported by many servers around the world. nodusDNS works well without it too.

At home you do not need it, because nobody reaches you from the Internet. On a VPS with encrypted DNS or the panel reachable from the Internet it is useful. With the connection on:

- nodusDNS does not answer the addresses in the CrowdSec list;
- addresses rejected by DNS or blocked at login several times in 24 hours (see [Automatic blocking](#automatic-blocking-of-abusers) and [Panel login](#panel-login)) are banned by CrowdSec on **all ports**: DNS, panel and SSH, if the firewall bouncer is installed;
- if "Also apply to clients using a device with an ID" is ticked in Automatic blocking, the ban applies to clients using an ID too; unticked, they get through;
- your networks (ACL, labels, DDNS names), this server and the trusted proxies are never banned: nodusDNS writes them to an allowlist that CrowdSec reads.

> ⚠️ **If your own address gets banned.** A CrowdSec ban is short: it lasts the hours set in its profile (4 hours by default, changed in `/etc/crowdsec/profiles.yaml`), not months. A 4G or home address can be shared with others or reassigned, so you may find it already banned. To get back in:
> - **change address**: switch the modem off and on again, or turn the phone's 4G data off and on (or airplane mode);
> - or connect to your **home VPN**, open the panel and press **Unblock** next to the address;
> - or wait for the ban to end.
>
> This is why the VPN network belongs among your networks: for example, if the router's VPN hands out `10.8.0.0/24` addresses, add that network to "Networks allowed to use the DNS" or to a label's networks. A 4G address instead never goes in the allowlist, because it is shared with many strangers.

> **Privacy.** By default nodusDNS does not record queries. An administrator can turn on the [temporary log](/manual/resolution#temporary-log), in memory only, or the [Query log](/manual/resolution#query-log), saved on this server for days: CrowdSec reads neither. The lines it uses, about failed logins and blocks, are in the journal and hold only address, reason, duration, counters and time: never domains, devices, user names or passwords. The repeat counters live only in memory and disappear at restart.

**Procedure.** Copy and paste the commands on the server, one block at a time and in this order. Keep a second SSH session open while you work. The same steps, with more details, are in `/usr/local/lib/nodusdns/crowdsec/README.md`.

1. Put your networks in nodusDNS: home network, DDNS names, VPN network.
2. Install CrowdSec from its official repository. The first two commands add it and must come **before** any `apt install`: without them Ubuntu and Debian install their own old version, and the firewall bouncer of step 6 is not found.

```
curl -fsSL https://install.crowdsec.net -o /tmp/crowdsec-repo.sh
sudo sh /tmp/crowdsec-repo.sh
sudo apt install -y crowdsec
cscli version
```

The version must be 1.6.8 or later. If it is 1.4.6 you have the one from Ubuntu: remove it with `sudo apt purge crowdsec`, which also deletes its settings and its bans, then repeat step 2. If it stays old, see the [CrowdSec documentation](https://docs.crowdsec.net/u/getting_started/installation/linux/).

3. Go to the folder with the files, put there by `install.sh`: the commands of steps 4 and 5 work only from there. The answer must be `nodusdns-allowlist.sh`; if it says "No such file or directory", update nodusDNS first.

```
cd /usr/local/lib/nodusdns/crowdsec
ls nodusdns-allowlist.sh
```

4. The allowlist, so you do not ban yourself. The last command must list your networks:

```
sudo install -m 0755 nodusdns-allowlist.sh /usr/local/lib/nodusdns/
sudo install -m 0644 nodusdns-crowdsec-allowlist.path nodusdns-crowdsec-allowlist.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nodusdns-crowdsec-allowlist.path
sudo systemctl start nodusdns-crowdsec-allowlist.service
sudo cscli allowlists inspect nodusdns
```

5. SSH protection and the nodusDNS and dnsdist lines. The last two commands must show `nodusdns/nodusdns-logs`, `nodusdns/login-repeat` and `nodusdns/dns-repeat`:

```
sudo cscli collections install crowdsecurity/linux crowdsecurity/sshd
sudo install -m 0644 acquis-nodusdns.yaml /etc/crowdsec/acquis.d/nodusdns.yaml
sudo install -m 0644 nodusdns-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo install -m 0644 nodusdns-login-repeat.yaml nodusdns-dns-repeat.yaml /etc/crowdsec/scenarios/
sudo systemctl reload crowdsec
sudo cscli parsers list | grep nodusdns
sudo cscli scenarios list | grep nodusdns
```

6. The firewall bouncer, which closes all ports to banned addresses. Without it the ban applies to DNS only, and the panel says so. It must answer `active`; it creates its own key by itself:

```
sudo apt install -y crowdsec-firewall-bouncer-nftables
systemctl is-active crowdsec-firewall-bouncer
```

7. The key for nodusDNS, which reads the list of bans. It is shown only once: copy it. If it already exists because CrowdSec was connected before, keep it:

```
sudo cscli bouncers add nodusdns
```

8. The machine credential, needed only by Unblock. CrowdSec picks the password and shows it: copy it. `-f -` prints it on screen instead of overwriting CrowdSec's own credential:

```
sudo cscli machines add nodusdns --auto -f -
```

9. In the panel, log in with **your usual user**. `nodusdns` and the password of step 8 are not a panel user: they do not work on the login page, they go only in the fields of step 10. To use Unblock, turn on [two-step verification](/account#two-step) for your account: without it the button stays grey.
10. Still in the panel, in Settings › Security › CrowdSec: turn on the switch; Address `http://127.0.0.1:8080`, Key from step 7, "Test and save". Then under "Unblock from the panel": Machine name `nodusdns`, Password from step 8, "Test and save".

**Banned right now.** The CrowdSec section shows the bans decided on this server, with the reason (the scenario) and the time left; community bans are only counted. "Unblock" removes all CrowdSec bans on that address, and the firewall lets it through within a few seconds. It works only for administrators with two-step verification on, and every unblock leaves a line `nodusdns: crowdsec unblocked ip=203.0.113.5 from the panel`. The machine password is never sent back to the page: it is stored encrypted in the database, but anyone who got into the panel as an administrator could remove bans.

The list is updated every minute and stays only in memory. If CrowdSec stops, each address remains blocked until it expires and nodusDNS alerts you.

> nodusDNS sends nothing to CrowdSec. CrowdSec itself, as a program, shares on its own the addresses that attack your server: if you do not want that, see its documentation.

### Protections
- **Anti-bypass**: blocks public encrypted DNS, VPNs, Tor and proxies used to get around the filters, and Firefox's automatic DNS. Recommended with children and teenagers. If a work VPN stops working, add its domain to the [exceptions](/blocklist/rules).
- **Trackers hidden behind an alias**: blocks names that look like the site's own but lead to a tracker. Keep it on.
- **DNS rebinding**: discards public sites that point to home addresses. If one of your services does it on purpose, for example a dynamic DNS, `nip.io` or `sslip.io`, add it to the list of allowed domains. What counts is the name requested: if it is an alias to an allowed domain, it must be added too.

### Unknown clients
Alerts you if in 24 hours too many devices are not in the list (0 = never). Here you also turn on the detected devices and the ranking of clients.

Here you also choose after how many different addresses in 24 hours to alert you if the same device comes from many networks (default 5, 0 = never). It usually means its personal address (ID) has ended up with someone else: create a new one in [Devices](/devices). A phone that often moves between home and 4G changes address: if the alert is useless, raise the threshold. Only fingerprints of the addresses are kept, in memory.

### Dashboard rankings
Off by default: the rankings of the domains stay only in memory. When on, nodusDNS saves on this server how many times a day each domain was requested or blocked in the whole network, so that they survive a restart. It keeps at most the first 1,000 of each day, for 30 days, never by whom. The names also end up in the [backups](#backup). Turning it off deletes the saved ones right away, but not those in backups already made.

### Panel login
After a few wrong passwords the login is blocked for 1 minute, and the time doubles at every error. Defaults: 5 attempts, at most 30 minutes.

Every failed login leaves a line in the log with the address, for example `nodusdns: login failed ip=203.0.113.5 reason=password` (other reasons: `unknown-user`, `2fa-code`, `api-token`, `setup-code`). To see them: `journalctl -u nodusdns | grep 'login failed'`. Behind a reverse proxy the address is right only if the proxy is among the trusted ones in Protocols.

**Repeat offenders.** If the same address is blocked several times in 24 hours (default: at the 3rd block), with [CrowdSec](#crowdsec) on CrowdSec bans it on all ports; without it, nodusDNS blocks logins from that address for longer (default 24 hours). Your networks never count. Every block leaves a line such as `nodusdns: login blocked ip=203.0.113.5 duration=1800 count=3 repeat=1 crowdsec=1`.

**Blocked now.** Login blocks appear in [Automatic blocking of abusers](#automatic-blocking-of-abusers) › "Blocked now", together with the DNS ones, with the type "login". The list is shown even when automatic blocking is off, as long as at least one login is blocked. For each row you see:

- the blocked **address**, or the **username**: after too many wrong passwords for the same name, that name stays blocked from every address. This tells you why a user cannot log in, even when someone tries random passwords on the name "admin";
- the **reason**: wrong passwords, wrong verification codes, or "blocked several times in 24 hours" (the long block for repeat offenders);
- how many **minutes** are left.

"Unblock" frees the row right away. For an address it applies both to the panel and to API tokens, and it also resets the count of blocks in 24 hours. Every unblock leaves a line in the log without names: `nodusdns: login unblocked ip=203.0.113.5 from the panel` or `nodusdns: login unblocked user from the panel`. CrowdSec bans are removed separately, in the [CrowdSec](#crowdsec) section. If the row says "also banned by CrowdSec", remove that ban too: until then the address stays out. The list is kept only in memory and is emptied on restart.

Here you also choose who must use [two-step verification](#two-step-verification):

- **each user decides**: it is optional. This is the setting at first.
- **required for administrators** or **required for everyone**: those who do not have it yet must turn it on as soon as they log in. Before choosing to require it you must have it on yourself.

Recommended if the panel can be reached from the Internet. API tokens do not use it.

### API tokens
For the programs that read or control nodusDNS. Give a different one to each program, read only if that is enough, and revoke those you do not use. See [REST API](/manual/api).

## Certificates
Needed for encrypted DNS (DoT, DoQ, DoH), and removes the browser's warning on the panel. Classic DNS works without it too.

1. Type the **server name**, for example `dns.yourdomain.com`, and save. It is the same name the devices will use. The address from the Internet is needed only if nodusDNS can be reached from outside.
2. Choose how to prove that the domain is yours.
3. The first time tick "Test" and press "Save and request". If it goes well, untick "Test" and repeat.

| Verification | Needs | Renewal | Wildcard |
|---|---|---|---|
| Cloudflare, OVH, Hetzner | a token from the provider | automatic | yes |
| Manual | creating a TXT record | by hand | yes |
| HTTP | port 80 reachable from the Internet | automatic | no |

With Cloudflare, OVH and Hetzner the server can stay closed to the Internet. Tick the **wildcard** (`*.name`) if you want to give an ID to Android devices.

The certificate lasts 90 days and is renewed 30 days before it expires, without stopping the DNS. If you already have one, upload it from "I already have a certificate": in that case it does not renew by itself.

## Backup
- **Download a backup**: all the settings. With "Accounts and certificates too" it contains passwords and keys: keep it safe.
- **Restore**: replaces the current settings and restarts nodusDNS. First it saves a copy by itself.
- **Export and import the filters**: only lists, blocks, exceptions, rules, services, safe search and block page. Handy to copy them to another nodusDNS.
- **Copies on the server**: one a day, the last 7. There is also one before every update, marked "before update": to go back to an earlier version, reinstall it and restore that copy.

The copies on the server do not protect you from a broken disk: download one now and then.

**Encrypted credentials.** In the database the CrowdSec key and password and every user's two-step verification secret are encrypted (AES-256-GCM). The same key also encrypts the tokens and passwords of the [alerts](#alerts) (ntfy, Telegram, webhook, email, including the ntfy and webhook addresses, which already contain a secret) and the DNS provider tokens of the [certificates](#certificates). Passwords, recovery codes, API tokens and sessions cannot be read even without encryption: they are stored as fingerprints. The key that opens the credentials is a random file, `/var/lib/nodusdns/keys/db.key`, readable only by nodusDNS and created at the first start.

- A backup **without** "Accounts and certificates too" has the encrypted credentials but not the key. Restored on the same server everything works. On another server, instead, the CrowdSec, alert and DNS provider credentials must be entered again and those who had two-step verification can no longer log in: remove it with the [command from the server](/manual/terminal#lost-phone) and turn it on again.
- A backup **with** "Accounts and certificates too" also contains the key and works anywhere.
- Encryption protects backups, copies of the database and anyone who opens the file by mistake. It does not protect from someone who is already an administrator of the server: the key is on the same disk.

Credentials saved by an earlier version are encrypted by themselves at the first start. Before that nodusDNS saves a copy on the server with "before-encryption" in the name. It is needed to go back to an earlier version, which cannot read encrypted credentials: reinstall that version and restore the copy. Keep it aside, because after 7 days the copies on the server are replaced.

## Alerts
In "What to send" you choose, for each type of alert, whether to get it by email and whether to get it on the other channels. Alerts contain no visited sites and no addresses.

| Alert | When |
|---|---|
| Failures | right away, then every 24 hours while they last |
| To check | right away, then every 7 days: stale lists, disk, backups, certificate about to expire |
| Problem solved | as soon as it is fixed |
| Watched device silent or back | once, after the hours set in [Watched devices](/settings/watched) |
| Unknown clients | above the threshold, one a day at most |
| ID used from many addresses | above the threshold in Security, one a day at most per device |
| Anomalies | queries or blocks over 4 times the average for that hour in the last 7 days, one a day at most; or almost no queries for 3 hours |
| Report | every day, every Monday, on the first of the month or never, at the time you like |

The report says how many queries and blocks there were, the comparison with the previous period, the silent watched devices and what needs fixing. Anomalies start after 3 days of data. If a channel does not respond, nodusDNS keeps trying for 24 hours.

"Language of the alerts" chooses the language of what is sent: English at first, Italian or Romanian. It is the same for all channels and does not depend on the language of the panel. Alerts sent by plugins stay in the language of the plugin.

### Channels

- **ntfy**: the simplest. Install the app, choose a long and hard to guess topic name, and subscribe.
- **Telegram**: create a bot with @BotFather, send it a message and enter token and chat id.
- **Webhook**: for Home Assistant, Gotify, n8n. It receives a JSON with `title`, `text` and `time`.
- **Email**: with an SMTP server. For Gmail and Outlook you need an app password.

Always press "Save and send a test". "Save and send the report now" shows you right away what the report looks like.

## Users
Who can enter the panel. Devices do not need a user to use the DNS.

- **Administrator**: can change everything.
- **Read only**: looks at dashboard, filters and manual, without changing anything.

Changing a user's password closes their sessions.

Next to the name you see "2-step" if they use [two-step verification](#two-step-verification). If a user loses the phone and the recovery codes, "Remove 2-step" lets them log in again with the password only.

## Plugins
They add functions, for example a message in the dashboard or a daily summary. You upload them as .zip files and they stay off until you turn them on and approve the permissions they ask for.

They run in a closed environment, without access to files and network, and do not see the single DNS requests. Upload only plugins you trust.

**WASM plugins are strongly in beta and limited.** They are in development: the way they are written may change in the next versions. The official modules, already included in nodusDNS, do not change.

Today a plugin **can**:

- block domains and services, and unblock domains, for the whole network, also only at certain hours;
- read the totals of requests and blocked ones and the rankings of the most requested and most blocked domains;
- send alerts on the channels already set up, at most 5 per hour;
- show a short message in the dashboard and on the login page.

Today a plugin **cannot**:

- see or change single DNS requests and answers, or answer instead of nodusDNS;
- see devices, addresses or the temporary log;
- apply only to one profile or device: it always applies to the whole network;
- download lists or data from the Internet, read files or use the network;
- have its own page in the panel: it is configured with a JSON text.

nodusDNS calls every plugin that is on once a minute, with at most 64 MiB of memory and 2 seconds per call. If a plugin fails or hangs, DNS keeps working.

## Your account
At the bottom of the menu, or in the top bar on the phone: [password and language](/account). The language applies only to you.

### Two-step verification
It is optional. Besides the password, the panel asks for a 6-digit code that changes every 30 seconds. This way a stolen password is not enough to log in.

1. Install an authenticator app on the phone, for example Aegis, 2FAS or Google Authenticator. A password manager works too.
2. In [Your account](/account) type your current password and press "Turn on".
3. Scan the QR code with the app and type the code it shows.
4. Save the 8 recovery codes somewhere other than the phone. They are shown only once.

If you do not have the phone, type a recovery code instead of the code: each one works once. When few are left, create new ones from the same page. If you lost those too there is the [command from the server](/manual/terminal#lost-phone).

> The code depends on the time. If it is not accepted, check that phone and server have the right time.
