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
- **Most requested domains** and **Blocked domains**: the rankings since the start.
- **Most active clients**: turn it on or off in [Settings › Security](/settings/security#client).
- **By request type**: A is an IPv4 address, AAAA an IPv6 one, HTTPS the connection parameters of a site.

## What is recorded
By default nodusDNS does not keep a log of who visited what. An administrator can turn on a [temporary log](/manual/resolution#temporary-log), which stays in memory only and turns off by itself. Rankings and clients are only in memory and disappear after a restart. On disk nodusDNS saves the totals of each day and, for 8 days, those of each half hour: only numbers. For [watched devices](/settings/watched) it also saves the time of the last request, never the domains.

## Service status
Every minute nodusDNS checks DNS, Recursor, Internet, lists, certificate, disk space and backup copies. A problem appears here in red and, if you set up a channel, also arrives as an [alert](/manual/settings#alerts).

In the first 3 minutes after the start you see "starting": this is normal.
