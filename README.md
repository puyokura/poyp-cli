# poyp

A headless client for the operations of an Android prediction app. It speaks the
app's own HTTP API from a terminal, and exposes the same operations to an AI
agent over MCP.

Both surfaces come from one binary: `poyp <command>` for the CLI, and
`poyp mcp` for JSON-RPC over stdio.

## What it does

- `fetch` calls read-only operations (markets, portfolios, leaderboards, content).
- `write` calls state-changing operations (trades, claims, comments), behind a
  confirmation gate.
- `doctor` reports config, state-file and reachability diagnostics.
- `mcp` serves `initialize` / `tools/list` / `tools/call` over stdio.
- `auth` validates, stores and renews a session; it never prints a token value.

Output is JSON by default; `--table` renders width-aware tables with no
truncation.

## Install

```sh
cargo build --release
# binary: target/release/poyp
```

There is one binary. The library and the CLI entry point live in the same crate.

## Configuration

Defaults follow OS conventions, and both may be overridden:

| platform | default directory |
|---|---|
| Windows | `%APPDATA%\poyp` |
| macOS | `~/Library/Application Support/poyp` |
| Linux | `$XDG_CONFIG_HOME/poyp` (or `~/.config/poyp`) |

```
config.toml      API and auth hosts, timeout, keys
session.json     the stored session
```

Overrides, highest priority first: `--config` / `--state`, then `POYP_CONFIG` /
`POYP_STATE`.

`config.toml` accepts six keys and rejects anything else, so a typo fails
loudly:

```toml
base_url       = "https://api.example.com/api"
auth_url       = "https://auth.example.com"
timeout_secs   = 30
client_info    = "client-name"
publishable_key = "..."      # required for session renewal
package        = "..."       # only for `auth import-adb`
```

Every key also has an environment override: `POYP_BASE_URL`, `POYP_AUTH_URL`,
`POYP_PUBLISHABLE_KEY`, `POYP_PACKAGE`. Nothing is baked into the binary;
hosts, keys and the package name are configuration, not constants.

On Unix the state file is written `0600` and its directory `0700`, through a
temporary file plus rename, so an interrupted run cannot leave it truncated.

## Usage

```sh
poyp help
poyp version
poyp operations                 # callable operations, with the measured auth status
poyp operations --group write
poyp --table operations
poyp doctor
poyp fetch fetchHomeTabs
poyp fetch fetchMarkets --query limit=5 --query sort=newest
poyp fetch fetchMarketChart --param marketId=<id> --query tf=1d
poyp write submitTradeBuy \
  --param marketId=<id> \
  --body '{"marketId":"<id>","positionIndex":0,"pointAmount":10}' \
  --dry-run
```

Global flags may appear before or after the command:

```sh
poyp --config ./config.toml --state ./session.json fetch fetchHomeTabs
poyp fetch fetchHomeTabs --config ./config.toml --state ./session.json
```

Any flag the command does not recognise is an error. Nothing is silently ignored.

## Authentication

The app signs in with a native-provider ID token and the platform sign-in SDK.
That flow needs a human at the device, so this client does not attempt an
interactive login. It takes a session another way and keeps it alive.

### Keeping the session alive

The auth service issues an access token with a one-hour lifetime plus a
refresh token. This client renews itself:

- before any operation whose stored token is expired or expiring within 90
  seconds (the same margin the app's own client uses),
- on `auth refresh`,
- and, while an MCP server is running, in the background every 60 seconds.

The renewal is a single `POST {auth}/token?grant_type=refresh_token`, and the
returned pair replaces the stored pair atomically. The auth service rotates the
refresh token, so the new one is written before anything else uses it: reusing
the old one after a rotation fails.

Renewal runs once, strictly *before* the request it precedes. It is never a
retry of a request that already failed, so a write cannot be replayed because of
a token problem.

```sh
poyp auth refresh            # renew now if due, otherwise report "not due"
poyp auth refresh --force    # renew even when the session is still valid
poyp auth refresh --dry-run  # report what would happen; sends nothing
```

#### Why a lost response does not burn the session

The refresh token is single-use: the service consumes it and answers with the
next one. If that answer never arrives, this host cannot know whether the token
was consumed. Resending it would either fail or kill the series.

The client therefore writes the attempt to the session file *before* the
request leaves. If no answer comes back, the record stays behind, and the next
command refuses to resend the token:

```
error: a renewal sent 120s ago never received a response, so the stored
refresh token may already be consumed; refusing to send it again.
```

That refusal is exit `3` — nothing was sent — not a dead end. Three outcomes are
kept apart:

| outcome | exit | what the client does |
|---|---|---|
| the service refused the token | `2` | clears the record, marks the token refused, stops |
| the request never left (connect failure, missing key) | `1` / `3` | clears the record, so a retry is allowed |
| the answer was lost mid-flight | `3` then `4` | keeps the record and refuses to resend |

When the record blocks you, `auth status` shows `refresh_unresolved: true`. If
the access token still works, keep using it. Otherwise take a fresh session with
`auth import-adb`. `auth refresh --force` sends the token once more on your
explicit instruction, knowing it may already be dead.

Concurrent commands cannot race either: a lock beside the session file lets one
process renew while the others wait, then find the session already renewed.
A stale lock is reclaimed after three minutes.


### Taking a session from a device

With a rooted emulator or device, the session can be read straight out of the
app's own storage — no token has to be copied by hand and nothing is printed:

```sh
poyp auth import-adb --package <package> --dry-run   # read only, stores nothing
poyp auth import-adb --package <package>             # read, renew if expired, store
```

`--package` is required unless `package` is set in `config.toml` or
`POYP_PACKAGE`. `--adb` and `--device` are optional: without them the client
honours `POYP_ADB`, then falls back to `adb` on `PATH`, and uses `POYP_DEVICE`
or the single attached device, refusing to guess when several are present. Only
token lengths and the resolution of the adb binary are reported, never the
values.

### Importing a token you already have

```sh
poyp auth import-token --stdin --dry-run < token.txt   # validate, write nothing
poyp auth import-token --stdin < token.txt             # validate and store
poyp auth import-token --stdin --refresh-token <refresh>   # store both
```

Supply the refresh token whenever you have it: without one, the session dies
about an hour later and cannot be renewed.

### Inspecting

```sh
poyp auth status            # presence, lengths, expiry, whether renewal is due
poyp auth status --verify   # also round-trips a protected route; exits 2 if refused
poyp auth logout            # delete the state file
```

No command prints a token value: only presence, length, kind and timestamps.

## Proxy

The client honours the conventional proxy variables, so a machine that can only
reach the internet through a proxy needs no configuration change:

| variable | used for |
|---|---|
| `https_proxy` / `HTTPS_PROXY` | `https:` targets |
| `http_proxy` / `HTTP_PROXY` | `http:` targets |
| `all_proxy` / `ALL_PROXY` | either scheme, when the scheme-specific one is unset |
| `no_proxy` / `NO_PROXY` | hosts to reach directly |

Lower-case is read first, then upper-case. Credentials go in the URL
(`http://user:pass@host:port`); they are sent on `CONNECT` and never printed.

Behaviour when things are imperfect:

- no variable set: direct connection, as before;
- a value the HTTP stack cannot parse: that variable is ignored and the run
  continues directly, and `doctor` reports it under `proxy` as unusable;
- a proxy that cannot be reached: the request fails rather than silently going
  direct, because a proxy-required network would otherwise leak traffic;
- rejected proxy credentials: exit `3` (nothing was sent), not a retry of the
  request.

`poyp doctor` prints a `proxy` line with credentials masked.

## Safety gates

Every operation that changes state, spends points or coins, or claims a reward
requires confirmation.

On the CLI, a `write` command:

- with `--dry-run` renders the request and sends nothing (exit `6`);
- without `--yes` prompts on a terminal for the literal word `yes`; a
  non-terminal stdin is refused rather than assumed;
- with `--yes` proceeds without the prompt.

Over MCP, the same operation requires `confirm: true`. Without it the call is
refused and `isError` is true; `dry_run: true` previews the request.

## Exit codes

| code | meaning | safe to retry? |
|---|---|---|
| 0 | success | — |
| 1 | usage, config, or local I/O error; nothing sent | yes |
| 2 | authentication failed or session missing | after importing a token |
| 3 | not sent (connection failed before the request left) | yes |
| 4 | unknown outcome; the request may have been applied | check state first |
| 5 | the server answered with a non-2xx response | depends on the response |
| 6 | confirmation withheld, or the dry run stopped there | yes, with `--yes` |

Write operations are never retried automatically. A transport failure that
happens before connect is reported as `3`; one that happens mid-flight on a write
is reported as `4`, because the request may have landed.

## Updating and re-login

The access token lasts one hour, the refresh token lasts much longer, and the
client renews the access token on its own. In practice:

| situation | what to do |
|---|---|
| normal use | nothing; renewal happens before the request |
| `auth status` shows `renewal_blocked` | read the reason: a missing key is configuration, a refused token needs `auth import-adb`, an unresolved attempt needs `--force` or a re-import |
| `auth status` shows `renewal_due: true` | `poyp auth refresh` |
| `auth status` shows `refresh_unresolved: true` | a renewal's answer was lost; use the access token while it lasts, then `poyp auth import-adb`, or `auth refresh --force` to send once more |
| a command is refused because another process is renewing | wait a moment and run it again |
| `401`, `renewal_blocked: "the stored refresh token was refused"` | the token is dead; take a new session with `auth import-adb` |
| `401`, `renewal_blocked: "no publishable key configured"` | set `publishable_key` or `POYP_PUBLISHABLE_KEY` |
| `401`, `auth status --verify` exits 2, `renewable: false` | no refresh token is stored; take one again |
| the refresh token itself is refused | `poyp auth import-adb` (the device session is usually still live) |
| the device is signed out too | open the app and sign in once, then `poyp auth import-adb` |

`import-adb` renews an expired device session before storing it, so it recovers
even when the device's own access token has aged out.

## Limits

- Operations that need a watched ad or a device sensor are not implemented; they
  are listed with the reason by `poyp operations`.
- Account deletion, phone-verification send/check, and step syncing are excluded
  for the same reasons.
- The API responses are point-in-time; field names are stable, values are not.
- A refused refresh token is reported as exit `2` and no API request is sent. A
  write is never replayed because of a token problem.
- A renewal whose answer never arrived blocks further renewals until a human
  decides, because resending a possibly-consumed token is what kills the
  session. The record is in the session file, so the decision survives restarts.

## Development

```sh
cargo test              # 123 tests: 85 unit + 38 integration against local mocks
cargo build --release
cargo clippy --all-targets
```

`tests/proxy.rs` drives the binary through a local forwarding proxy —
`http_proxy`, `no_proxy`, credentials, a dead proxy, and an unusable value.
`tests/mock_server.rs` covers request classification, exit codes, and the
confirmation gate; `tests/refresh.rs` covers renewal, rotation persistence, the
single-send guarantee for writes, and a refused refresh token; `tests/rotation.rs`
covers the failure modes of a rotated token — a dropped answer, four processes
racing, `--force`, an unsendable request, a background renewal in an idle MCP
server, and 25 consecutive expiry/renewal cycles with no re-import. All three start a loopback HTTP server and drive the real binary,
including an MCP session where a slow tool must not block a later `ping`.

Layout:

```
src/main.rs       entry point, exit-code mapping
src/cli.rs        argument grammar and commands
src/client.rs     plan / call, request validation
src/http.rs       one request, explicit timeout, no retry
src/routes.rs     the route table
src/ops.rs        query keys and body shapes per operation
src/auth.rs       token validation, renewal, storage, status
src/lock.rs       cross-process exclusive lock around renewal
src/proxy.rs      proxy selection from the environment
src/adbimport.rs  `auth import-adb`
src/doctor.rs     diagnostics
src/tool.rs       operation catalog shared by CLI and MCP
src/mcp.rs        JSON-RPC over stdio
src/config.rs     config and state paths
src/state.rs      session file
src/table.rs      width-aware table output
```

## Legal

This is an independent, unofficial client. It is not affiliated with, endorsed
by, or supported by the application's developer. It implements the HTTP
interface the shipped client uses, recovered by analysing the package the user
installed. Usage is subject to that application's terms of service and any
applicable law; the operator carries both.

## License

MIT. See `LICENSE`.
