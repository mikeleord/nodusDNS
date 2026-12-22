# Blocklist

Decides which domains to block for the whole network. It has two tabs: Lists, with ready-made lists, and Personal rules, with what you add yourself. Changes are active within 30 seconds.

## Is this domain blocked?
Type a domain, for example `www.youtube.com`. nodusDNS tells you whether it gets through, and which list, service or rule blocks it. It is the first place to look when a site does not work.

## Lists
Turn the lists on and off with the switch. By default **HaGeZi Pro** (ads and trackers) and **HaGeZi TIF** (malware, phishing and scams) are on.

| If you want | Turn on |
|---|---|
| fewer sites with problems | HaGeZi Light or Normal, instead of Pro |
| more blocking | HaGeZi Pro++, instead of Pro |
| to block gambling | HaGeZi Gambling |
| to block adult content | HaGeZi NSFW or OISD NSFW |

Keep only one ad list on: two together use more memory and block almost the same domains.

### Adding a list
Paste the address and press "Add list". The automatic format recognises hosts files, domain lists and AdBlock syntax. Choose "regular expressions" only for Pi-hole regex lists.

"Lines ignored" counts the lines that have nothing to do with DNS. If they are almost all of them, the format is wrong.

### Update and limit
- **Download the lists again**: every how many hours. "Download again now" does it right away.
- **Domain limit**: protects the memory. A list that would exceed it stays off. Leave it empty for the automatic value, based on the RAM.

## Personal blocks and exceptions
In the [Personal rules](/blocklist/rules) tab.

- **Personal blocks**: domains to block always, including subdomains.
- **Exceptions**: domains to always let through. They win over everything else.

To unblock a site, look up its name in "Is this domain blocked?" and add it to the exceptions.

## AdBlock rules
For cases a plain domain does not cover. One rule per line:

- `||example.com^` blocks the domain and its subdomains.
- `@@||shop.example.com^` allows it, even if it is in a list.
- `||ads*.example.com^` uses `*` in place of any text.
- `/^ads?[0-9]+\./` is a regular expression on the name.

There can be at most 2000 rules with `*` and regular expressions, lists included.

## Which rule wins
When several rules concern the same domain, the first in this list wins:

1. your exceptions;
2. your blocks and the blocked services;
3. the exceptions (`@@`) inside the lists;
4. the lists.

## Where the other protections are
- What devices receive when a domain is blocked: [Settings › General](/manual/settings#general).
- Anti-bypass protection: [Settings › Security](/manual/settings#security).
