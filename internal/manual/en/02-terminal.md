# Terminal commands

Everything you do from the server: installing, updating, checking the services and recovering access. For daily use the panel is enough.

## Installation options
Write them after `sudo bash install.sh`. With the one-line installation they go after `-s --`, for example `| sudo bash -s -- --yes`.

| Option | What it does |
|---|---|
| `--yes` | accepts the default values, no questions |
| `--from-dir DIR` | uses the `nodusdns` program found in DIR |
| `--from-release V` | downloads version V; without V, the script's own version |
| `--release-url URL` | downloads the packages from another address |
| `--dns-ip IP` | address the devices will use |
| `--dns-port N` | DNS port (53) |
| `--dot-port N` | DoT and DoQ port (853); you can split them later from the panel |
| `--http-port N` | HTTP port of the panel (80) |
| `--https-port N` | HTTPS port of the panel, DoH and DoH3 (443) |
| `--no-swap` | does not create the swap file |
| `--no-backup` | updates without the copy of the settings that every update makes first |
| `--no-pdns-repo` | takes dnsdist and Recursor only from the distribution |
| `--uninstall` | uninstalls |
| `--purge` | with `--uninstall`: also deletes configuration and data |
| `--help` | shows the help |

## Updating
Run the installation again with the new version. Configuration and data stay. Before changing anything the script saves a full copy of the settings, which you find in [Backup](/manual/settings#backup) marked "before update". If the copy fails, the update does not start. Then reload the panel in the browser.

From a folder with the source code:

```
cd ~/nodusdns && bash deploy/build.sh && sudo bash install.sh --from-dir ~/nodusdns --yes
```

To know which version you have, look at the bottom of the menu or run:

```
nodusdns -version
```

## Uninstalling
The first command puts dnsdist, Recursor and the server's DNS back as they were, and keeps the data. The second also deletes configuration, data and backup copies: there is no way back.

```
sudo bash install.sh --uninstall
sudo bash install.sh --uninstall --purge
```

## Forgotten password
The first command lists the users. The second prints a new password for the one you choose and closes their sessions.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -users
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-password NAME
```

Then change it in [Your account](/account).

## Lost phone
This command removes [two-step verification](/manual/settings#two-step-verification) for someone who lost both the phone and the recovery codes. The user logs in again with the password only.

```
sudo -u nodusdns nodusdns -config /etc/nodusdns/config.yaml -reset-2fa NAME
```

Then turn it on again from the panel with the new phone.

## Services and logs
nodusDNS works with three services: `dnsdist` receives the requests and applies the blocks, `pdns-recursor` finds the addresses, `nodusdns` runs the panel and the lists.

```
systemctl status nodusdns dnsdist pdns-recursor
sudo systemctl restart nodusdns
sudo journalctl -u nodusdns -n 100
```

If you use DoQ forwarders there is also `nodusdns-forwarder`, which starts and stops by itself when needed:

```
systemctl status nodusdns-forwarder
```

If only `nodusdns` stops, classic DNS, DoT and DoQ go on with the latest filters. DoH instead goes through the panel and stops with it.

The logs contain the program's messages, never the sites visited.

## Quick checks
```
dig @127.0.0.1 example.com +short
sudo ss -lntup 'sport = :53'
swapon --show
df -h /var/lib/nodusdns
```

In order: the DNS answers, who is using port 53, the active swap, the disk space.

## Files and folders

| Path | Contents |
|---|---|
| `/etc/nodusdns/config.yaml` | addresses and ports, written by the installation |
| `/etc/nodusdns/tls` | certificate in use |
| `/var/lib/nodusdns` | settings, lists and statistics |
| `/var/lib/nodusdns/backups` | automatic copies |
| `/run/nodusdns`, `/run/nodusdns-dnsdist` | blocked addresses and temporary data: only in memory, gone after a restart |
| `/usr/local/bin/nodusdns` | the program |
| `*.nodusdns-orig` | dnsdist and Recursor configurations from before the installation |

Everything else is changed from the panel. After editing `config.yaml` restart `nodusdns`.
