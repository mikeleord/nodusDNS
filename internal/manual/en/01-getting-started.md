# Getting started

nodusDNS answers the DNS requests of your devices and blocks ads, trackers and sites you do not want. Here you learn how to install it, connect your network and check that it works.

## At home or on a remote server
nodusDNS works the same way in both cases. What changes is how it recognises your devices.

| | At home | Remote server (VPS) |
|---|---|---|
| Who uses it | the home network | the devices you give an ID to |
| How the router connects | classic DNS, port 53 | encrypted DNS with an ID (DoH) |
| Home networks | the ones already there are fine | only `127.0.0.1` |
| Encrypted DNS from the Internet | none, or only devices with an ID | only devices with an ID |
| Domain and certificate | optional | required |

If in doubt, start at home: it is simpler and you do not need a domain.

## What you need
- Debian or Ubuntu with systemd, on an amd64 or arm64 processor. Or openSUSE Leap 16 on amd64: there dnsdist and the Recursor are compiled during the installation, which takes about half an hour and needs 4 GB of RAM (swap included) and 5 GB of free disk. The panel tells you when a newer version of the two is out: run the installation line again to update them.
- A user with `sudo`.
- Ports 53, 80, 443 and 853 free.
- At home, a fixed IP address for the server: reserve it in the router.
- 2 GB of RAM recommended. With less you need swap, see [Memory and swap](#memory-and-swap).

## Installation
The script detects the processor, downloads the right package and checks its integrity. The complete line, with the version, is on the release page:

```
curl -fsSL https://raw.githubusercontent.com/mikeleord/nodusDNS/<version>/install.sh | sudo bash
```

If the program is already in a folder on the server, for example because you built it:

```
sudo bash install.sh --from-dir ~/nodusdns
```

The script asks a few questions. With `--yes` it accepts all the default values. The other options are in [Terminal commands](/manual/terminal#installation-options).

At the end it shows the address of the panel and a **code** to create the first user.

## First login
1. Open `https://<server IP>`. The browser warns that the certificate is not trusted: at first it is temporary, so this is normal. Continue.
2. Type the code shown by the installation and create the administrator. The password must have at least 10 characters.
3. The recommended lists are already on. The first time they take a few minutes to download.

If you lost the code:

```
sudo journalctl -u nodusdns | grep "first setup"
```

## Connecting the home network
Just change the DNS in the router, once for the whole house:

1. Open the router's panel, LAN or DHCP section.
2. As DNS server type the IP of nodusDNS. Leave the second one empty: a different DNS would bypass the filters.
3. Turn the Wi-Fi of your devices off and on again.

If the router also announces an IPv6 DNS, turn it off. The guides for routers, Windows, Android, iPhone, Linux and browsers are in [Devices › How to connect](/settings/devices).

## Connecting a remote server
1. Point a name to the public IP of the server, for example `dns.yourdomain.com`.
2. In [Settings › Certificates](/settings/certificates) type the name and request the certificate.
3. In [Settings › Security](/settings/security), in the Home networks, leave only `127.0.0.1`. If you empty the field, the default private networks come back.
4. On the same page, under "Encrypted DNS from the Internet", choose "only devices with an ID".
5. In [Devices](/devices) add the router with the Home label and use its DoH address. Do the same for the phones.
6. In the server's firewall open 443 (TCP and UDP) and 853 (TCP and UDP). Port 80 is for the HTTP verification of the certificate. Keep 53 closed.

> The panel uses the same port 443 as encrypted DNS, so it can be reached from the Internet: choose a long password and turn on [two-step verification](/manual/settings#two-step-verification).

## Checking that it works
- In the [Dashboard](/) the requests go up while you browse.
- In [Blocklist](/blocklist) type `adnxs.com`, a well-known advertising domain, in "Is this domain blocked?".
- From a computer, with the IP of your server:

```
dig @192.168.1.10 example.com +short
dig @192.168.1.10 adnxs.com +short
```

The first command must return an address. The second must return `0.0.0.0`, or the IP of nodusDNS if you chose the block page.

## Memory and swap
With little RAM, updating large lists can fill the memory. Swap is a reserve on disk that prevents a freeze.

- Below about 2 GB and without swap, the installation offers to create it. `--yes` creates it, `--no-swap` skips it.
- The file is `/swapfile.nodusdns`, 2 GB in size. It is 1 GB if the disk has less than 6 GB free.
- It is not created with less than 3 GB free, or if the disk is not ext4 or xfs.
- In an LXC container, swap is enabled on the machine that hosts it.

To create it by hand:

```
sudo sh -c 'umask 077; dd if=/dev/zero of=/swapfile.nodusdns bs=1M count=2048 && mkswap /swapfile.nodusdns && swapon /swapfile.nodusdns && echo "/swapfile.nodusdns none swap sw 0 0" >>/etc/fstab'
```

To check, use `swapon --show` or `free -h`.
