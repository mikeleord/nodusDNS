# Writing a plugin

Plugins add features without recompiling the server. They are WebAssembly
(WASI) modules run with [wazero](https://wazero.io) inside a sandbox, managed
from **Settings › Plugins**: they are uploaded (.zip), turned on by granting
their permissions, configured (JSON) and turned off from the page.

## Two kinds

On the Plugins page extensions are of two kinds:

1. **Official modules**, inside the nodusDNS binary: plain Go code, without
   WASM and without a sandbox, shipped with the releases (the whole release is
   verified with `SHA256SUMS`). They are not installed: the panel shows them
   with the «Official» mark and they are turned on or off; when off they cost
   nothing. Today: `christmas` (`internal/modules/christmas`), `resources`
   (`internal/modules/resources`) and `query-log`
   (`internal/modules/queryhistory`, with its own page); then schedule and summary. To add one:
   `internal/plugins/official.go` (interface `Module`, `plugins.Register`)
   and an import in `main.go`. Only official modules can have a dashboard
   tile (interface `TileModule`, data and translation keys, the panel makes
   the HTML) and free their memory when turned off (`Stopper`).
2. **WASM plugins**, uploaded by the administrator: they run in the sandbox
   and are turned on by granting their permissions (with
   [Plugin API v1](plugin-api-v1.md), not active yet, also by ticking «I take
   responsibility»). They are the ones described on this page.

An official module and a plugin cannot have the same `id`: the zip is
refused. If a plugin with that `id` was already installed (for example the
old `christmas` WASM plugin), the official module wins and keeps its state and
configuration; the `plugin.wasm` stays there unused and the page offers to
remove it.

## Examples

Complete examples, in Go, with their tests in `internal/plugins/plugins_test.go`:

- `plugins/schedule`: scheduled blocking (permission `block`);
- `plugins/summary`: daily summary with the most blocked domains
  (permissions `counters`, `stats`, `alerts`);
- `plugins/example-banner`: the simplest one, to try things out: a message on
  the sign-in page and the dashboard on certain days (permission `banner`). It
  is the same code as the official `christmas` module, written as a WASM plugin.

## What a plugin can do

Every minute the server calls each plugin that is on with the time, the day and
its configuration. The plugin answers with what it wants to do. The server
keeps only what the granted permissions allow:

| Permission | Hook | What it allows |
|---|---|---|
| `block` | query | block domains (`block`) and whole services (`services`, the ids of the Services page) |
| `allow` | query | unblock domains (`allow`) |
| `counters` | statistics | receive the totals of queries and blocked ones since start |
| `stats` | statistics | receive the rankings (20 rows) of the most queried and most blocked domains since start |
| `alerts` | alerts | send alerts on the channels of Settings › Alerts (at most 5 an hour) |
| `banner` | panel | show a short message on the sign-in page (also to people who are not signed in) and on the dashboard |

**Query and answer.** Plugin rules apply to the whole network and end up in
`plugin_block.cdb` / `plugin_allow.cdb`, which dnsdist applies to every query
like the other lists; answer checking applies to them too (a CNAME alias to a
domain blocked by a plugin is blocked). The plugin is not called for every
single query: this way it does not slow DNS down and does not see who asks
for what.

**Message (banner).** Plain text on one line, at most 200 characters: line
breaks, tabs and invisible characters become spaces, HTML is shown as text.
The message stays as long as the plugin sends it again at every round: if a
round answers without `banner`, or the plugin is turned off or removed, it
disappears.

**Statistics.** Totals and rankings are aggregated since the service started:
no device addresses, no times of single queries.

What a plugin **cannot** do: read or write files, use the network, read
environment variables, see single DNS queries or device addresses. Limits:
64 MiB of memory, 2 seconds per call, 1 MiB of answer, 10,000 domains per list.

**Instance.** Each plugin that is on has an instance that stays alive from one
round to the next: the plugin runtime starts only once and global variables
stay. The instance can however restart from scratch at any moment (after an
error or a round that is too slow, when the plugin is updated, turned off or
on again, when the service restarts): do not keep data there that cannot be
lost.

## The package

A `.zip` file with two files:

- `plugin.json`, the manifest:

  ```json
  {
    "id": "schedule",
    "name": "Scheduled blocking",
    "version": "1.0",
    "description": "Blocks services or domains at certain hours of certain days.",
    "author": "Jane Doe",
    "permissions": ["block"],
    "config": {"rules": []}
  }
  ```

  `id`: 3-32 characters among `a-z`, `0-9` and `-`. `config` is the default
  one: the administrator changes it from the page (JSON).
- `plugin.wasm`, the module.

Once uploaded, the plugin stays **off**: to turn it on the administrator must
grant all the permissions in the manifest. Uploading a plugin with the same
`id` again updates it and turns it off again.

## The interface

The module exports two functions (32-bit linear memory):

- `nd_alloc(n i32) -> i32`: reserves `n` bytes and returns the address; the
  server writes the input JSON there.
- `nd_tick(ptr i32, n i32) -> i64`: reads the input and returns
  `(address << 32) | length` of the output JSON (0 = nothing to do).

If it exports `_initialize` ("reactor" modules, like Go's), the server calls
it every time the instance starts.

Input:

```json
{"hook": "tick", "time": "22:15", "day": "mon", "date": "2026-12-07",
 "unix": 1796678100, "config": {...},
 "counters": {"queries": 1234, "blocked": 210}}
```

`day` is `sun mon tue wed thu fri sat`; time and date are the server's;
`counters` is there only with the `counters` permission, `stats` only with
the `stats` permission:

```json
"stats": {"queried": [{"domain": "example.com", "count": 90}],
                "blocked":  [{"domain": "ads.example", "count": 30}]}
```

Output (all fields optional):

```json
{"block": ["example.com"], "services": ["tiktok"], "allow": ["school.example"],
 "alerts": [{"title": "Out of hours", "text": "..."}],
 "banner": "Merry Christmas!",
 "log": "one line for the service log"}
```

A domain includes its subdomains.

## Recommended SDK: TinyGo

For WASM plugins we recommend [TinyGo](https://tinygo.org) (tested with
0.45): same Go code, but a module 5-10 times smaller and much less memory.
Measured with the banner example, reused instance, interpreter engine (the one
used with `MemoryDenyWriteExecute`): Go 3.2 MB of module and ~90 MB of process
RSS, TinyGo with `-scheduler=none` 312 KB and ~19 MB.

```bash
tinygo build -target=wasip1 -buildmode=c-shared -scheduler=none -opt=2 -no-debug -o plugin.wasm .
```

- `-buildmode=c-shared`: "reactor" module with `_initialize`, as with Go.
- `-scheduler=none`: no goroutines (a plugin does not need them); without it
  the module is bigger and slower in the interpreter.
- TinyGo's reflection is partial: keep the JSON configuration simple (flat
  structs of strings and numbers, as in the examples, work with
  `encoding/json`) or read it by hand. No network, files or `net/http`: they
  are not available in the sandbox anyway.
- The default GC is fine; `-gc=leaking` is not: the instance stays alive and
  memory runs out after about a hundred rounds.

`plugins/build.sh` uses TinyGo if it is installed, otherwise standard Go
(`GO_STANDARD=1` to use Go anyway). Standard Go is still allowed, as is Rust or
any language that produces WebAssembly with the two functions.

## In Go

You need Go 1.24 or newer and `//go:wasmexport` (see `plugins/schedule/main.go`,
which already contains the two functions to copy). To build and package:

```bash
bash plugins/build.sh schedule   # -> plugins/schedule.zip
```

The script runs `GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared` and puts
`plugin.json` and `plugin.wasm` into the zip.

To try it: `bash plugins/build.sh example-banner`, then Settings › Plugins ›
Upload `plugins/example-banner.zip`, tick the permission and Turn on; within a
minute the message appears on the dashboard and the sign-in page. The default
period is the whole year (`"from": "01-01", "to": "12-31"`).

Any language that produces WebAssembly with these two functions works (Rust,
Zig, TinyGo, AssemblyScript…).

## Later

- The [Plugin API v1](plugin-api-v1.md): declared system needs, API version.
  It is a design, not active yet.
- Plugin catalogue, to install them with one click.
- Language packs as plugins.
