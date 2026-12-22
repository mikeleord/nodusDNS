# Resolution

How nodusDNS finds addresses: who it asks, which domains it sends elsewhere and which names it already knows. For most homes the default values are fine. The page is for administrators only.

## Mode
- **Forwarder**: asks the public resolvers you choose, over an encrypted connection. It is the simplest choice.
- **Full recursion**: starts from the root servers and depends on nobody. It needs outgoing port 53 to be free: press "Check full recursion" first.

## Forwarders
Turn on the ones you want to use: with more than one active, nodusDNS chooses the fastest. For each one pick the protocol among those it offers:

| Protocol | Outgoing port | When |
|---|---|---|
| DoT | 853 TCP | the normal choice |
| DoH | 443 TCP | if your network blocks port 853 |
| DoQ | 853 UDP | fast; few forwarders offer it |
| Classic DNS | 53 | no encryption, only if needed |

Before turning on a forwarder or changing its protocol, nodusDNS tests it. If it does not answer, or the certificate is not its own, everything stays as before.

Next to each one you see how the connection is protected:

- **verified**: encrypted, and nodusDNS checks the certificate. Nobody can pretend to be the forwarder.
- **not verified**: encrypted, but without knowing who is on the other side. It happens with DoT forwarders added without the server name.
- **not encrypted**: classic DNS.

### Adding a forwarder
Type the server name, for example `dns.quad9.net`, or the full address, for example `https://dns.quad9.net/dns-query`. nodusDNS looks up the IPs, or you type them. Then press "Test and add".

DNSSEC is always checked by nodusDNS, with any protocol.

## Conditional forwarding
Sends a domain to a specific server. It is mostly for the home names the router knows:

| Domain | Server | What you get |
|---|---|---|
| `lan` | `192.168.1.1` | `nas.lan` works again |
| `1.168.192.in-addr.arpa` | `192.168.1.1` | the names from the addresses 192.168.1.x |

Tick "private domain" if the domain exists only in your home.

## DNSSEC and cache
- **DNSSEC**: rejects forged answers.
- **Stale answers**: if the servers do not answer, uses the last valid answer for a while.
- **DNS64**: only for networks without IPv4 that have a NAT64 gateway. If you do not know what it is, leave it off.
- **Cache**: after a site changes its DNS, remove only that domain. "Clear all" slows the answers down for a few minutes.

## Advanced
Timeouts, outgoing queries and recursion depth of the Recursor. Change them only if you know what you are looking for. "Default values" puts everything back.

**QNAME minimization** sends outside servers only the part of the name they need: keep it on.

## Local zones
A home domain managed by nodusDNS, for example `home.lan`.

1. In [Local zones](/resolution/local-zones) type the name and press "Create zone".
2. Open "Manage records" and add, for example, name `nas`, type A, value `192.168.1.20`.
3. After a few seconds `nas.home.lan` answers.

The records are those of any DNS panel: A, AAAA, CNAME, MX, TXT, SRV, CAA and others. Below the form there is help for the chosen type.

> nodusDNS answers for the whole zone: names you do not write do not exist. Do not create a zone with a public domain you use on the Internet, use a subdomain such as `home.example.com` instead.

### Outside
For each record you choose what is seen by those with an "external values" label or coming from the Internet: nothing, the same value or another IP. This way `nas.home.example.com` can give the internal IP at home and the public one outside.

### Import and export
In [Local zones](/resolution/local-zones) choose a file and press "Import". The format is detected automatically:

| Format | Where it comes from | Notes |
|---|---|---|
| BIND | zone file of another DNS server or of a registrar | nodusDNS writes the SOA and NS of the zone itself; DNSSEC lines are skipped |
| hosts | `IP name` lines, like `/etc/hosts` or Pi-hole | names outside your zones become single names |
| CSV | a spreadsheet | the first row needs at least `name`, `type` and `value` |

- If the zone name is not in the file, write it next to it. The zone is created if it is missing.
- Normally the records are added. With "Replace the records of the zones in the file" they take the place of the current ones, only in those zones.
- Invalid records are skipped, and the message says which ones and why. The limit is 5000 records per file.

To export a zone open it and choose BIND, hosts or CSV. "Export everything as CSV" includes all the zones and the single names. CSV is the most complete format: it also keeps ALIAS, disabled records and the "Outside" choice.

## Single names
They change one name only, even a public one, leaving the rest of the domain untouched. They take precedence over filters and local zones. An alias answers with the addresses of another name.

## Query
[Query](/resolution/query) makes a DNS request as a device would and shows the answer: result, DNSSEC, records and TTL. With "Ask" you choose the server, useful to compare the filtered answer with the others. "Import" copies a record into one of your local zones.

## Temporary log
The [log](/resolution/query-log) shows individual requests as they arrive: time, device, domain, type, protocol and result. It helps you find out why a site or an app does not work. It is off by default and only administrators can see it.

1. Choose how long it should last: 5, 15, 30 or 60 minutes. Then it turns off by itself.
2. Open the site or the app that does not work.
3. Choose "blocked only" and look for the device. A click on the domain tells you which list blocks it.
4. Add the exception and press "Turn off and delete".

With "Turn off and keep" the rows stay for one more hour, then they are deleted. Restarting nodusDNS deletes them at once.

The rows stay in memory only: never on disk, in backups or in the API. There are at most 5,000, and new ones take the place of the oldest. While the log is on, a notice at the top tells anyone who enters the panel. The service messages record who turned it on.

> It shows who visited what. Tell the people on your network before turning it on, and keep it on only as long as you need.

## Query log
The temporary log lasts an hour at most. The Query log keeps the requests for days and shows them live. It is an official module, off by default: turn it on in [Plugins](/settings/plugins), then open it from [Resolution › Log](/resolution/query-log).

To find out why an app does not work:

1. Press "Watch live" and choose the device.
2. Open the app that does not work.
3. Choose "blocked and errors". Next to each blocked request you see the reason: blocklist, personal rule or service, profile, plugin, anti-bypass, alias, private address.
4. Press "Unblock": you see which list blocks the domain, and you choose whether to unblock it for the profile of the device or for the whole network.

"Pause" stops the list while you read; the new requests wait. "Merge the repeated ones" keeps identical requests in one row, with how many they are and the first and last time.

The history has the same filters, plus dates, type, class, protocol and answer code. In "Domain" type a part of the name, or `*.example.com` for a domain with its subdomains. CSV and JSON export all the rows of the filter.

- **Answer code**: `NOERROR` all right, `NXDOMAIN` the name does not exist, `SERVFAIL` the answer could not be found or verified.
- **Time**: 0 or 1 ms almost always means that the answer was in the cache.
- **Local answer**: given by nodusDNS itself, for example for a local zone.

### What it saves
In the settings at the bottom of the page you choose:

- how many days to keep: 1, 7, 15 or 30, besides today;
- the maximum space, 500 MB at first. When it is full the oldest day is deleted. If today alone fills it, new requests are not saved and the page says so;
- only blocked requests and errors, to save space. The live view still shows them all;
- the devices to record, or those never to record;
- the IP address, not saved unless you ask. Without it, unrecognised devices show as "unknown".

There is one file per day in the `querylog` folder of the data, written once a minute: if the server loses power, the last minute is lost. The files are not in the backups or in the API.

If the disk of the server has less than 500 MB free, the log stops saving and starts again by itself above 700 MB. No day is deleted for this. Meanwhile the history and the live view keep working, and the page counts the requests not saved.

When the log is on but not saving, for the disk or for the maximum space, you also see it in [Service status](/manual/dashboard#service-status) and get an [alert](/manual/settings#alerts), if you set up a channel.

When you turn it off, choose whether to delete everything or keep the requests until they expire. When off it records nothing.

> It shows who visited what. Tell the people on your network before turning it on. While it is on, a notice tells anyone who enters the panel.
