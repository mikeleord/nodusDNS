# Plugin API v1

**Status: design, not active yet.** This document describes what plugins will
look like with API v1. The current version follows [plugin.md](plugin.md):
anyone writing a plugin now follows that.

The parts marked **to be decided** are not final.

## The four principles

1. **One kind of plugin only**: a WebAssembly module in the nodusDNS sandbox.
   No scripts, binaries or containers.
2. **Manifest with the permissions**: the plugin states who it is, what it wants
   to do and what it needs.
3. **Declared system needs**: if something outside the sandbox is needed, the
   plugin writes it in the manifest. nodusDNS does it, never the plugin, and
   only after an administrator confirms.
4. **Versioned and backward-compatible API**: a plugin written for v1 works with
   every nodusDNS version that has v1.

## What changes compared to today

| | Today | API v1 |
|---|---|---|
| API version | not declared | `"api": 1` in the manifest |
| Module fingerprint | none | `wasm_sha256` in the manifest |
| System needs | not provided | `system` field, with confirmation |
| Module functions | `nd_alloc`, `nd_tick` | the same |
| Input and output | JSON | the same JSON, plus the `api` field |
| Permissions | six | the same six |
| Limits | 64 MiB, 2 seconds | the same |

A plugin of today becomes a v1 plugin by adding `"api": 1` and `wasm_sha256` to
the manifest. The code does not change.

## The package

A `.zip` file with:

| File | Required | What it contains |
|---|---|---|
| `plugin.json` | yes | the manifest |
| `plugin.wasm` | yes | the module |

Other files are not allowed.

## The manifest

```json
{
  "api": 1,
  "id": "schedule",
  "name": "Scheduled blocking",
  "version": "1.2.0",
  "description": "Blocks services or domains at certain hours of certain days.",
  "author": "Jane Doe",
  "permissions": ["block"],
  "system": [],
  "wasm_sha256": "9f2c…",
  "config": {"rules": []}
}
```

| Field | Rule |
|---|---|
| `api` | integer, the API version. If missing it is 0, i.e. a plugin of today |
| `id` | 3-32 characters among `a-z`, `0-9` and `-`. It never changes: it is the plugin's identity |
| `name`, `description`, `author` | plain text; HTML is shown as text |
| `version` | three numbers, for example `1.2.0` |
| `permissions` | list, possibly empty. An unknown permission makes the plugin refused |
| `system` | list, possibly empty, of system needs |
| `wasm_sha256` | fingerprint of `plugin.wasm`, in hexadecimal. It binds the module to the manifest |
| `config` | the default one; the administrator changes it from the panel |

An unknown field is not an error: nodusDNS ignores it and writes it in the logs.

## The permissions

| Permission | What it allows |
|---|---|
| `block` | block domains and services for the whole network |
| `allow` | unblock domains for the whole network |
| `counters` | read the totals of queries and blocked ones |
| `stats` | read the domain rankings, without devices |
| `alerts` | send alerts on the channels already configured, at most 5 an hour |
| `banner` | show a message on the dashboard and the sign-in page |

- The plugin stays off until the administrator grants the permissions.
- Permissions are granted all or none: this way the plugin is never half-enabled.
- If the plugin asks for something it did not declare, nodusDNS ignores it and
  writes it in the logs.
- If an update asks for **more** permissions, the plugin stays off until the
  administrator confirms the new ones.

No permission gives access to single queries, device addresses or the
temporary log.

## Checks on upload

On upload nodusDNS checks, in this order:

1. the package contains only the allowed files;
2. the manifest is valid and the API version is supported;
3. `wasm_sha256` matches `plugin.wasm`.

If a check fails the package is refused. Otherwise the plugin is uploaded and
stays off: to turn it on the administrator grants the permissions and ticks
«I take responsibility».

## System needs

A plugin cannot use the network, the files or the commands of the server. If
it needs something, it declares it with a type, a value and a reason:

```json
"system": [
  {"type": "download", "value": "https://lists.example/kids.txt",
   "every": "24h", "reason": "List of sites to block"}
]
```

1. The administrator sees the list with the reasons and confirms each item.
2. nodusDNS does the work, with its limits, and puts the result in the input
   JSON.
3. If the administrator refuses an item the plugin can be turned on anyway,
   but in the input it finds it marked as `"refused"`.
4. When the plugin is turned off or removed, nodusDNS stops and deletes the data.

The types are a closed list, decided by nodusDNS. There will never be a "run a
command" type. An unknown type makes the plugin refused.

Only one type is planned for v1:

| Type | What nodusDNS does | Limits |
|---|---|---|
| `download` | downloads a text from an `https://` address | 1 MiB, no more than once an hour, never to home network addresses |

**To be decided:** whether other types are needed, for example a plugin data
file that survives a restart.

## The interface

The module exports two functions, with 32-bit linear memory:

| Function | What it does |
|---|---|
| `nd_alloc(n i32) -> i32` | reserves `n` bytes and returns the address |
| `nd_tick(ptr i32, n i32) -> i64` | reads the input and returns `(address << 32) \| length` of the output; 0 = nothing to do |

If the module exports `_initialize`, nodusDNS calls it before anything else.

nodusDNS calls `nd_tick` once a minute, always on the same instance, which can
however restart from scratch at any moment (error, update, restart).
The plugin does not see single queries and does not slow DNS down.

**Input:**

```json
{
  "api": 1,
  "hook": "tick",
  "time": "22:15", "day": "mon", "date": "2026-12-07", "unix": 1796678100,
  "config": {"rules": []},
  "counters": {"queries": 1234, "blocked": 210},
  "stats": {"queried": [{"domain": "example.com", "count": 90}],
                  "blocked": [{"domain": "ads.example", "count": 30}]},
  "system": [{"type": "download", "value": "https://lists.example/kids.txt",
               "state": "ready", "text": "…"}]
}
```

`counters` and `stats` are there only with their permission. `system` is there
only if the manifest declares it; `state` is `ready`, `waiting`, `error` or
`refused`. A plugin ignores the fields and `hook` values it does not know.

**Output**, all fields optional:

```json
{
  "block": ["example.com"],
  "services": ["tiktok"],
  "allow": ["school.example"],
  "alerts": [{"title": "Out of hours", "text": "…"}],
  "banner": "Merry Christmas!",
  "log": "one line for the service logs"
}
```

A domain includes its subdomains. The output describes **everything** the
plugin wants now: a block no longer in the output ends.

## Who wins

As today, from strongest to weakest:

1. the profile's always-allowed domains;
2. the profile's blocks and its time slots;
3. the services set to "Allowed" in the profile;
4. the administrator's exceptions;
5. the plugins' exceptions;
6. the administrator's blocks: domains, services and anti-bypass;
7. the plugins' blocks;
8. the lists, with their exceptions.

Mind point 5: a plugin with the `allow` permission can also unblock a domain or
a service blocked by the administrator. The panel must say so when it asks for
confirmation.

## Limits and errors

| Limit | Value |
|---|---|
| Memory | 64 MiB |
| Time per call | 2 seconds |
| Output | 1 MiB |
| Domains per list | 10,000 |
| Alerts | 5 an hour |
| `banner` message | 200 characters, one line |

If a call fails, the error appears on the Plugins page and in the logs. DNS
keeps working. nodusDNS tries again the next minute.

## Versions and compatibility

- In v1 optional fields, permissions, need types and `hook` values can be
  **added**.
- In v1 fields cannot be removed or renamed, their meaning cannot change,
  limits cannot be lowered and a new field cannot become required.
- A change of that kind requires `"api": 2`. nodusDNS will keep running v1
  plugins alongside v2 ones for at least a year. The exact duration is **to be
  decided**.
- A plugin with a version higher than the supported one is refused, with a
  message saying to update nodusDNS.
- Plugins without `api` keep working as today.

## What stays out of v1

- plugins called for every single DNS query;
- panel pages written by plugins;
- a catalogue to install from with one click;
- language packs.
