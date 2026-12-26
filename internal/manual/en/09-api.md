# REST API

The API lets other programs read the status of nodusDNS and control it: Home Assistant, a script, a panel of your own. It exchanges JSON data over HTTPS.

## Authentication
Each program uses its own **token**. You create it in [Settings › Security](/settings/security#token) and see it only once: copy it right away. If you lose it, revoke it and create another.

| Type | What it can do |
|---|---|
| read only | statistics, status, checking a domain, lists |
| full | also pause, blocks, exceptions, services, and downloading the lists again |

The token goes in the header of every request:

```
curl -H "Authorization: Bearer nd_..." https://dns.yourdomain.com/api/v1/status
```

A token cannot change users, certificates, networks and backups: those need the panel. The panel's cookie is not valid for the API.

> If the certificate is still the temporary one, `curl` rejects it: add `-k` for a test at home, or request a real certificate.

> After restoring a backup the tokens of that moment come back: check the list.

## Main endpoints

| Method | Address | What it does | Token |
|---|---|---|---|
| GET | `/api/v1/status` | version, health checks, pause, certificate expiry, free disk space | read only |
| GET | `/api/v1/token` | name and type of the token in use | read only |
| GET | `/api/v1/stats` | totals, 24 hours, rankings of the last 30 days | read only |
| GET | `/api/v1/metrics` | metrics for [Prometheus](#prometheus) | read only |
| GET | `/api/v1/check?domain=` | tells whether a domain is blocked and by what | read only |
| POST | `/api/v1/pause` | pauses the blocking | full |
| DELETE | `/api/v1/pause` | resumes the blocking | full |
| GET | `/api/v1/blocks` | personal blocks | read only |
| POST | `/api/v1/blocks` | adds a block | full |
| DELETE | `/api/v1/blocks/{domain}` | removes a block | full |
| GET | `/api/v1/allows` | exceptions | read only |
| POST | `/api/v1/allows` | adds an exception | full |
| DELETE | `/api/v1/allows/{domain}` | removes an exception | full |
| GET | `/api/v1/services` | services and which ones are blocked | read only |
| PUT | `/api/v1/services/{id}` | blocks or unblocks a service | full |
| GET | `/api/v1/lists` | lists, domains, last update | read only |
| POST | `/api/v1/lists/refresh` | downloads the lists again | full |
| GET | `/api/v1/devices` | name, label, profile, last request | read only |

`devices` does not return the IDs, because they are like passwords.

## Examples

### Checking a domain
```
GET /api/v1/check?domain=adnxs.com

{"domain": "adnxs.com", "blocked": true, "reasons": ["HaGeZi Pro"]}
```

If it gets through thanks to an exception there is also `allowed_by`.

### Reading the health checks
`GET /api/v1/status` has a line in `checks` for each check. With `"ok": false`, `warn` tells how serious it is: `true` = to check (for example an old backup), `false` = failure. The general `ok` goes to `false` only for failures. `cert_expires` and `disk_free` (bytes) are `null` when there is no certificate or the space cannot be read.

### Pausing the blocking for 30 minutes
```
POST /api/v1/pause
{"minutes": 30}

{"paused": true, "until": "2026-01-15T18:30:00Z"}
```

`minutes` can be 5, 30 or 60. Dates are in UTC.

### Allowing a domain
```
POST /api/v1/allows
{"domain": "vpn.work.example"}
```

Answers 201 with the domain added. To remove it, which answers 204 with no text:

```
DELETE /api/v1/allows/vpn.work.example
```

### Blocking a service
```
PUT /api/v1/services/tiktok
{"blocked": true}
```

The `id` values are those of `GET /api/v1/services`.

### Home Assistant without the integration
If you don't want to install the [integration](#home-assistant), in `configuration.yaml` a sensor with the blocked share and a command for the pause are enough:

```
rest:
  - resource: https://dns.yourdomain.com/api/v1/stats
    headers:
      Authorization: Bearer nd_...
    sensor:
      - name: nodusDNS blocked
        value_template: "{{ value_json.blocked_pct | round(1) }}"
        unit_of_measurement: "%"

rest_command:
  nodusdns_pause:
    url: https://dns.yourdomain.com/api/v1/pause
    method: post
    headers:
      Authorization: Bearer nd_...
    content_type: application/json
    payload: '{"minutes": 30}'
```

## Home Assistant
nodusDNS has an integration for Home Assistant. You download it from [Settings › Security](/settings/security#token), with the **Download the integration** button.

1. Create a token for Home Assistant. With **read only** you get only the sensors; with **full** also the switches and the button.
2. Open the zip and copy the `custom_components/nodusdns` folder into the `config` folder of Home Assistant (next to `configuration.yaml`). If `custom_components` is missing, create it.
3. Restart Home Assistant.
4. Go to Settings › Devices & services › Add integration › **nodusDNS** and enter the address of this panel and the token.

To update it, replace the `custom_components/nodusdns` folder with the one in the new zip and restart Home Assistant.

If you use HACS, you can add the integration's repository as a *custom repository* of type *Integration*: updates then come from HACS.

What you get:

| Entity | What it shows or does |
|---|---|
| Queries, Blocked queries, Blocked share | since nodusDNS started, with rankings and query types of the last 30 days as attributes |
| The same three, last 24 hours | they stay after a restart |
| Problems | on when a health check is not fine, things only to check included; the `level` attribute says `warning` or `failure` |
| Open problems | how many checks are not fine |
| One for each health check | DNS, Recursor, certificate, disk, backups and the others, with the detail as attribute |
| Certificate expires in, Free disk space | days and GB |
| Blocklist domains, Blocklists updated, Blocklists with errors | list status |
| Blocked services | how many, with the names as attribute |
| Most requested domain, Most blocked domain | created disabled: if you turn them on, Home Assistant keeps the names of the sites in its history |
| Paused until, Version | filter status |
| Blocking | off = pause (5, 30 or 60 minutes, in the options); it turns back on by itself |
| Block *service* | with a full token, only for the services you choose in the options of the integration (the gear icon) |
| Reload blocklists | button |

There are also the actions `nodusdns.pause` (with the minutes) and `nodusdns.resume`, for automations: for example blocking a service in the evening or pausing the blocking from a button.

> If the panel still has the temporary certificate, untick **Verify the certificate** when you add the integration. A real certificate is better.

## Prometheus
`GET /api/v1/metrics` gives the basic numbers in the Prometheus text format instead of JSON. Create a **read only** token for Prometheus and add this to `prometheus.yml`:

```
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

| Metric | Type | What it shows |
|---|---|---|
| `nodusdns_queries_total` | counter | queries since nodusDNS started, blocked ones included |
| `nodusdns_blocked_queries_total` | counter | blocked queries since nodusDNS started |
| `nodusdns_health_check_ok{check="..."}` | gauge | one per health check: 1 = fine, 0 = problem or warning |
| `nodusdns_blocklist_domains` | gauge | domains in the blocklist |
| `nodusdns_pause_active` | gauge | 1 = blocking paused |
| `nodusdns_build_info{version="..."}` | gauge | always 1, the version is in the label |

The counters start again from zero when nodusDNS restarts: `rate()` and `increase()` take this into account. The metrics contain no domains, addresses or device names.

> If the certificate is still the temporary one, Prometheus rejects it: request a real certificate or, only for a test at home, add `tls_config` with `insecure_skip_verify: true`.

## Errors
The answer has an HTTP code, a fixed code in `error` and a message in the language of the request:

```
{"error": "invalid_domain", "message": "The domain is not valid"}
```

| Code | Meaning |
|---|---|
| 400 | badly written request or invalid value |
| 401 | token missing, wrong or revoked |
| 403 | the token is read only |
| 404 | the item does not exist |
| 429 | too many attempts with a wrong token, try again later |
| 500 | internal error, look at the logs |

## Privacy
The API gives only counters and rankings: it does not tell who visited what. The [temporary log](/manual/resolution#temporary-log) can be seen only in the panel.
