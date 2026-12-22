# nodusDNS for Home Assistant

Home Assistant integration for [nodusDNS](https://github.com/mikeleord/nodusDNS): it reads the panel's `/api/v1` REST API with a token.

## Installation

**From the nodusDNS panel:** Settings › Security › API tokens › *Download the integration*. Copy `custom_components/nodusdns` into the Home Assistant `config` folder and restart.

**With HACS:** HACS › ⋮ menu › *Custom repositories*, paste the URL of this repository, type *Integration*. Install *nodusDNS* and restart.

Then: Settings › Devices & services › *Add integration* › **nodusDNS**, with the panel address (e.g. `https://dns.example.com`) and a token created in Settings › Security › API tokens.

## Entities

| Entity | Token |
|---|---|
| Queries, Blocked queries, Blocked share, Blocklist domains, Paused until, Version | read only |
| Problems (binary sensor) | read only |
| Blocking (off = pause of 5, 30 or 60 minutes) | full |
| Block *service* (one per service, disabled at first) | full |
| Reload blocklists (button) | full |

Actions: `nodusdns.pause` (`config_entry_id`, `minutes`: 5, 30, 60) and `nodusdns.resume`.

The options (the integration's gear icon) set how often the data is read (30 s by default) and the pause length of the Blocking switch.

## Privacy

The API gives only counters and rankings, never who visited what. Device IDs never leave the API.

## Separate HACS repository

This folder is already in the shape HACS expects. To publish it on its own:

```
cp -r integrations/homeassistant/. ../nodusdns-homeassistant/
rm ../nodusdns-homeassistant/homeassistant*.go
```

License: AGPL-3.0, like nodusDNS.
