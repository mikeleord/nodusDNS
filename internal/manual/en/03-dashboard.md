# Dashboard

The home page: how many requests arrive, how many are blocked and whether everything works. It refreshes by itself every 10 seconds.

## Numbers at the top
- **Requests**: received from all devices since nodusDNS started.
- **Blocked** and **Blocked share**: how many were blocked. The share varies a lot from home to home, there is no right value.
- **Domains in blocklists**: different domains in the lists that are on. Each one also blocks its subdomains.
- **Clients in 24 hours**: distinct devices, and how many are not in the [Devices](/devices) list.

## Pausing the blocking
"Pause blocking for" 5 minutes, 30 minutes or 1 hour is useful when a site does not work and you want to know if the filters are the cause. Blocking resumes by itself, or with "Resume now".

It applies to the whole network and stops lists, services, personal blocks and plugins. The profiles' own rules, for example the children's schedule, stay active: you pause them from the profile's page.

## Charts and rankings
- **Last 24 hours**: one bar every 30 minutes. It survives a restart.
- **Last 30 days**: only the daily totals.
- **Most requested domains** and **Blocked domains**: the rankings of the last 30 days. They restart from zero after a restart, unless you turn on their saving in [Settings › Security](/settings/security#rankings).
- **Most active clients**: turn it on or off in [Settings › Security](/settings/security#client). For the devices in the list it covers the last 30 days and survives a restart; the unrecognised ones start again from zero.
- **By request type**, last 30 days: A is an IPv4 address, AAAA an IPv6 one, HTTPS the connection parameters of a site.

## What is recorded
By default nodusDNS does not keep a log of who visited what. An administrator can turn on a [temporary log](/manual/resolution#temporary-log), which stays in memory only and turns off by itself. On disk nodusDNS saves the totals of each day, those of each half hour for 8 days, and those of each request type for 30 days: only numbers. If you turn on the ranking of clients, it also saves for 30 days how many requests each device in the list made per day, never its address or the domains. If you turn on the saving of the domain rankings, it also saves for 30 days how many times a day each domain was requested or blocked, never by whom. The rest is only in memory and disappears after a restart. For [watched devices](/settings/watched) it also saves the time of the last request, never the domains.

## Service status
Every minute nodusDNS checks DNS, Recursor, Internet, lists, certificate, disk space and backup copies. A problem appears here in red and, if you set up a channel, also arrives as an [alert](/manual/settings#alerts).

In the first 3 minutes after the start you see "starting": this is normal.
