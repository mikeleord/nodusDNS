# Devices

Who uses nodusDNS and with which rules. If filtering the whole house in the same way is enough, connect the router and skip this section.

## List and IDs
Each device you add receives an **ID**, that is, encrypted DNS addresses of its own:

```
DoH   https://dns.yourdomain.com/dns-query/<id>
DoT   <id>.dns.yourdomain.com
DoQ   quic://<id>.dns.yourdomain.com
```

nodusDNS recognises it even if its IP changes and, if you allow it, away from home too.

1. In [Devices](/devices) type a name, choose label and profile, and press "Add".
2. Open "Addresses and rules" and copy the right address: DoH for routers, browsers, Windows and iPhone; DoT for Android.
3. Paste it into the device. You also find ready-made commands for MikroTik and the profile for iPhone, iPad and Mac.

DoT and DoQ with an ID need a wildcard certificate (`*.dns.yourdomain.com`). DoH works without.

> With DoT and DoQ the ID travels **in clear text**, inside the server name (SNI): anyone who sees the traffic, for example a hotel Wi-Fi or the operator, can read it and use it as if it were your device. With DoH the ID is in the path of the address, which travels encrypted. For important devices and for those you use away from home choose DoH. On Android "Private DNS" only uses DoT: if you need DoH use an app or the browser with DoH. If you think an ID has been read, press "New ID".

> The ID is like a password. If it ends up in the wrong hands press "New ID": the old one stops working. The "Active" switch only suspends it.

### MAC or IP
Only needed for devices that use the classic DNS given by the router. The MAC is better, because it does not change, but it works only if nodusDNS is on the same local network. If you use the IP, reserve it in the router.

## Labels
The label says which zone a device belongs to, such as Home or Guests. It decides whether it sees the internal addresses of the [local zones](/manual/resolution#local-zones) or the external ones. "By network" chooses it from the address. You create them in [Settings › Security](/settings/security).

## Detected devices
Those that used the DNS in the last 24 hours and are not in the list yet. "Add" fills in the form for you. If you do not know which one it is, open a site from the device and refresh the page: it moves to the top.

- **other network**: it is behind a router or on the Internet, so its MAC is not visible.
- **private**: a MAC made up by the phone. In the phone's Wi-Fi settings keep it fixed for the home network.

## Profiles and schedule
A [profile](/devices/profiles) adds rules to a group of devices, for example Children.

- **Services**: each one can follow the network, be blocked or be allowed. See [below](#inherited-blocked-allowed).
- **Blocked domains** and **Always allowed domains**: they apply only to the profile.
- **Safe search**: only for the profile.
- **Also use the blocks of the whole network**: usually keep it on.
- **Schedule**: days, start and end time, and what to block. A slot can end the next day, for example 21:30–07:00.

Example "Children": block everything from 21:30 to 07:00, and social networks "on schedule" from 14:00 to 17:00.

When a profile blocks everything, local zones and always allowed domains still work. Pages already open may go on for a few minutes. The pause on the profile's page applies only to its devices.

> Check the time zone at the bottom of the Profiles page: rented servers usually use UTC, which may differ from your time by some hours.

### Inherited, Blocked, Allowed
In the profile each service has a choice:

| Choice | What happens to the devices of the profile |
|---|---|
| Inherited | the [Services](/services) page applies, that is the whole network. Next to it you read the state right now: blocked or allowed |
| Blocked | always blocked, even if the network allows it |
| Blocked on schedule | blocked only in the time slots of this profile; outside them it follows the network |
| Allowed | it works, even if the network blocks it |

Example: you block TikTok in Services, so for the whole home. In the "Teens" profile you set it to Allowed: their devices open it, the others do not.

"Allowed" wins over the blocks of the network: services, lists, personal rules, plugins and anti-bypass. It does not win over what the profile itself decides: a domain blocked in the profile stays blocked, a time slot that blocks everything also blocks the allowed services, and safe search stays on. If two services share a domain, one Blocked and one Allowed, Blocked wins.

To test it: save, wait 30 seconds, then open the service from the device in a private window, or close and reopen the app.

## Watched devices
[Alerts you](/settings/watched) if a child's or teenager's device makes no requests for too many hours: it may be off, away from home, or someone changed its DNS. nodusDNS remembers only the time of the last request.

Choose it from the [list](/devices): it is recognised by ID, MAC or IP, like for the profiles. With the ID it is watched also on the mobile network; with only the MAC or the IP, its requests on the mobile network are not seen. If you turn it off in the list it is not watched, and if you delete it there it disappears from here too.

A device that is not in the list can be watched by its IP address alone: then it must be fixed, so reserve it in the router.

The default threshold is 24 hours. To get the alert on your phone set up a channel in [Settings › Alerts](/settings/alerts).

## How to connect
[This page](/settings/devices) shows the addresses valid for the whole network and the guides for routers, Windows, Android, iPhone, Linux, Firefox, Chrome and the AdGuard apps.

| Name | Port | For |
|---|---|---|
| Classic DNS | 53 | router and home devices |
| DoT | 853 TCP | Android "Private DNS", Linux |
| DoQ | 853 UDP | AdGuard apps |
| DoH | 443 | browsers, Windows 11, iPhone, MikroTik |
| DNSCrypt | 5443 | dnscrypt-proxy, OpenWrt; only from your networks and without an ID |

The page shows only the protocols turned on in [Settings › Protocols](/settings/protocols), with the right ports. If you open the DoH address in the browser you find a page that explains how to use it: it is a good way to check that the server can be reached.

### Firefox
In Settings › Privacy & Security › DNS over HTTPS choose Custom and type the DoH address. Then decide whether to keep the tick on "Always warn me if secure DNS isn’t available":

| Tick | Home names | Blocked sites | If nodusDNS does not answer |
|---|---|---|---|
| Removed | they open, if the computer's DNS knows them | stay blocked | Firefox uses the computer's DNS, without the nodusDNS filters |
| Kept | they do not open, unless you add them in "Manage exceptions" | stay blocked | Firefox stops and warns you |

By default Firefox does not accept home addresses, such as `192.168.1.10`, from an encrypted DNS. Without the tick it asks the computer's DNS for them.

If you want the filters to always apply, keep the tick and add your zone, for example `home.lan`, in "Manage exceptions".

> If you press "Always continue for this site" on a blocked site, Firefox adds it to the exceptions and from then on it skips nodusDNS. To block it again remove it from "Manage exceptions".

### Firefox with a home name
If the server name exists only in your network, or the certificate comes from your own authority, check two things:

1. The computer must be able to find that name: use nodusDNS as system DNS and create the name in a [local zone](/manual/resolution#local-zones). Otherwise open `about:config` and type the IP of nodusDNS in `network.trr.bootstrapAddr` (in old versions it was called `network.trr.bootstrapAddress`).
2. Firefox must trust the certificate: in Settings › Privacy & Security › Certificates import your authority (CA).

### Firefox with policies.json
For advanced users, or if you look after several computers. `policies.json` is a file that Firefox reads when it starts: it sets the DoH address and the exceptions, and the user cannot change them. It works for Firefox on Windows, Mac and Linux, not on phones and tablets.

In [How to connect them](/settings/devices#firefox) choose:

- **Rules of**: a device puts its ID in the address, so its profile and schedule apply. "The whole network" uses the address without an ID.
- **If nodusDNS does not answer**: Firefox stops, and the filters always apply, or it uses the computer's DNS. For a laptop that leaves home choose the first only if nodusDNS can be reached from outside too.
- **The Firefox user**: can change the setting or not.

The downloaded file looks like this:

```
{
  "policies": {
    "DNSOverHTTPS": {
      "Enabled": true,
      "ProviderURL": "https://dns.yourdomain.com/dns-query/<id>",
      "Locked": true,
      "ExcludedDomains": ["home.lan"],
      "Fallback": false
    }
  }
}
```

The exceptions are the home names: local zones, conditional forwarding and single names, subdomains included. Firefox asks the computer's DNS for them, so that DNS must know them: usually it is nodusDNS, given by the router.

Put it here, with administrator rights. If the folder does not exist, create it:

| System | Where the file goes |
|---|---|
| Windows | `C:\Program Files\Mozilla Firefox\distribution\policies.json` |
| Linux | `/etc/firefox/policies/policies.json` |
| Mac | `/Applications/Firefox.app/Contents/Resources/distribution/policies.json` |

1. If a `policies.json` is already there, do not replace it: copy only the `DNSOverHTTPS` part into it.
2. Close Firefox completely and open it again.
3. Open `about:policies`: `DNSOverHTTPS` must appear under "Active". If there is an error you find it on the same page.

On Windows, group policies (GPO) win over the file. On a Mac a Firefox update may remove the file: check after each update.

### Tests for Firefox
Use a private window and sites you have never opened, otherwise you see answers already in memory.

1. A normal site opens.
2. A blocked site does not open.
3. A home name, for example `nas.home.lan`, opens.
4. In `about:networking#dns` the normal site has "true" in the TRR column, that is encrypted DNS. The home name has "false".
5. If you chose a device, turn on the [temporary log](/manual/resolution#temporary-log): the requests carry its name and the DoH protocol.

> The ID in the file works like a password, and anyone who uses that computer can read it. If it gets out, press "New ID" and download the file again. Download it again also when you add a local zone.

To go back, delete the file and restart Firefox.
