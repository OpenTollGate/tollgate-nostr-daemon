# tollgate-nostrd

> Remote Nostr control plane for an OpenWrt **TollGate** router.
> Receive signed commands over Nostr → bridge them to the local TollGate CLI Unix socket → publish responses + telemetry back to Nostr. **No inbound ports.**

`tollgate-nostrd` is a small Python `asyncio` daemon that runs *on the router*. It holds a
long-lived **outbound** `wss` connection to a set of Nostr relays, listens for signed command
events from a whitelisted set of operator keys, translates each command into a `CLIMessage`,
sends it over the local Unix domain socket (`/var/run/tollgate.sock`) to the TollGate Go
service (`tollgate-wrt`), and publishes the result back to Nostr as a signed response event.
A periodic telemetry task publishes router status the same way.

This lets an operator fully manage a behind-NAT, firewalled, or otherwise unreachable router
from anywhere on the internet, using nothing but a Nostr identity they already own.

```
                         Nostr relays (wss, outbound only)
                                   ▲   │
                            31998  │   │  31999  (signed command, d=tollgate-*)
                       resp/telem  │   ▼
 ┌──────────────────────────────────────────────────────────────┐
 │                      tollgate-nostrd  (this repo)            │
 │                                                              │
 │  NostrClient ──► Whitelist ──► CommandRouter ──► UnixSocketBridge
 │   (sign/verify)   (npubs)      (d-tag →         │
 │                                   CLIMessage)    │ CLIMessage JSON
 │                                                  ▼
 │  TelemetryPublisher ─────────────────────► /var/run/tollgate.sock  (0660)
 │   (periodic status)                            │
 └────────────────────────────────────────────────┼─────────────────┘
                                                  ▼
 ┌──────────────────────────────────────────────────────────────┐
 │  tollgate-wrt  (Go service, tollgate-module-basic-go)        │
 │   CLIServer: wallet · network · upstream · status · version  │
 │               config · health   (+ nodogsplash captive portal)│
 └──────────────────────────────────────────────────────────────┘
```

## How it works

1. **Outbound-only.** The daemon opens `wss` to each configured relay. The router opens no
   listening TCP/UDP ports to the internet. It works behind NAT, CGNAT, and most firewalls.
2. **Commands are Nostr events.** An operator publishes a `kind:31999` event whose `d` tag
   names the command (`tollgate-status`, `tollgate-wallet-balance`, …). The event `content`
   carries the command arguments as JSON. See [Protocol](docs/protocol.md).
3. **Authorization is identity-based.** Only events signed by an npub in
   `TOLLGATE_ALLOWED_NPUBS` are executed. Every event is cryptographically signed (Schnorr /
   BIP-340), so authorization is forged-key-resistant. See [Security](#security).
4. **The bridge is local & trusted.** The daemon talks to `tollgate-wrt` over a mode-`0660`
   Unix socket on the box. All cross-network traffic is Nostr-over-`wss`; all box-local
   traffic is a Unix socket. No shell is ever invoked with user input — command dispatch is a
   JSON → typed-message translation (see [Constraints](#constraints)).

## Status

| Phase | Scope | Kanban | State |
|-------|-------|--------|-------|
| NTD-1 | Core: `NostrClient`, `UnixSocketBridge`, `CommandRouter`, daemon loop, unit tests | `t_986939bb` | in flight |
| NTD-2 | Telemetry publisher + service control d-tags (start/stop/restart/logs) | `t_7a4c334a` | in flight |
| NTD-3 | Signature verify, replay protection, rate limiting, confirmation events | `t_514fc5a1` | in flight |
| NTD-4 | Ansible role: init script, `.env`, deploy to DQ05 | `t_37f8f6be` | in flight |
| NTD-5 | **This documentation** | `t_2adfa480` | this task |

This README, [docs/protocol.md](docs/protocol.md), and [docs/operator-guide.md](docs/operator-guide.md)
are the **authoritative specification** the NTD-1…4 implementers build against. Where the
daemon code does not yet exist, the behaviour described here is the contract.

## Quick start (on the router)

```bash
# 1. Install runtime deps (OpenWrt / any Linux with Python 3.11+)
pip install -r requirements.txt          # websockets, coincurve, bech32, pyyaml

# 2. Configure
cp .env.example .env
#   - leave TOLLGATE_NSEC blank to auto-generate a daemon keypair on first run
#   - set TOLLGATE_ALLOWED_NPUBS to YOUR controller npub(s), comma-separated
#   - keep TOLLGATE_RELAYS pointing at relays you and the daemon both read

# 3. Run (foreground, for a smoke test)
python -m daemon.main
#   -> prints: "tollgate-nostrd starting (npub=npub1…)" and "Whitelist: 1 npubs"

# 4. In production: install the init script (NTD-4) and enable it
/etc/init.d/tollgate-nostrd enable && /etc/init.d/tollgate-nostrd start
```

The daemon will auto-generate `TOLLGATE_NSEC` / `TOLLGATE_NPUB` into `.env` on first run if
absent (mode `600`). Treat that nsec as a root-equivalent credential — anyone holding it can
issue commands to your router.

## Command reference (24 routable d-tags)

Every command is a `kind:31999` event. The `d` tag selects the command; the `content` JSON
carries `args` and optional `flags`. Full schemas and worked examples live in
[docs/protocol.md](docs/protocol.md) and [docs/operator-guide.md](docs/operator-guide.md).

| # | d-tag | CLI equivalent | content args | returns |
|---|-------|----------------|--------------|---------|
|  1 | `tollgate-status`            | `status`              | —                | service status: running, version, uptime, config/wallet/network ok |
|  2 | `tollgate-version`           | `version`             | —                | version, commit, build time, go/openwrt version |
|  3 | `tollgate-health`            | `health`              | —                | liveness probe (`status=ok`, component booleans) |
|  4 | `tollgate-wallet-balance`    | `wallet balance`      | —                | `balance_sats` |
|  5 | `tollgate-wallet-info`       | `wallet info`         | —                | total balance + per-mint balances |
|  6 | `tollgate-wallet-fund`       | `wallet fund <token>` | `{"token":"cashu…"}` | sats received |
|  7 | `tollgate-wallet-drain`      | `wallet drain cashu`  | `{"type":"cashu","save_to_file":"…"}` | Cashu tokens per mint + total |
|  8 | `tollgate-network-private-status`     | `network private status`        | —    | ssid, password, enabled |
|  9 | `tollgate-network-private-enable`     | `network private enable`        | —    | ack |
| 10 | `tollgate-network-private-disable`    | `network private disable`       | —    | ack (⚠ may lock you out) |
| 11 | `tollgate-network-private-rename`     | `network private rename <ssid>` | `{"ssid":"…"}` | ack |
| 12 | `tollgate-network-private-set-password` | `network private set-password [pw]` | `{"password":"…"}` *(omit → random)* | new password (8–63 chars) |
| 13 | `tollgate-upstream-scan`     | `upstream scan`       | —                | list of visible SSIDs (signal, encryption, bssid, radio) |
| 14 | `tollgate-upstream-connect`  | `upstream connect <ssid> [pw]` | `{"ssid":"…","passphrase":"…"}` | ack *(streams `[n/7]` progress events)* |
| 15 | `tollgate-upstream-list`     | `upstream list`       | —                | configured STA interfaces (active/disabled) |
| 16 | `tollgate-upstream-remove`   | `upstream remove <ssid>` | `{"ssid":"…"}` | ack |
| 17 | `tollgate-config-get`        | `config get`          | —                | full config + identities |
| 18 | `tollgate-config-set`        | `config set <k> <v>`  | `{"key":"…","value":"…"}` | ack (restart `tollgate-wrt` to apply) |
| 19 | `tollgate-config-schema`     | `config schema`       | —                | config + identities JSON schema |
| 20 | `tollgate-config-save`       | `config save <json>`  | `{"config":{…}}` | ack (full config replace; validates `profit_share`) |
| 21 | `tollgate-config-save-identities` | `config save-identities <json>` | `{"identities":{…}}` | ack |
| 22 | `tollgate-service-start`     | `start`               | —                | starts nodogsplash then tollgate-wrt |
| 23 | `tollgate-service-stop`      | `stop`                | —                | stops tollgate-wrt then nodogsplash |
| 24 | `tollgate-service-restart`   | `restart`             | —                | restarts nodogsplash then tollgate-wrt |

Related, non-counted channels:

- **`tollgate-service-logs`** — pulls recent `logread -e tollgate` output into a response.
  Streaming/follow is not exposed over Nostr (use `--tail N`); see [operator guide](docs/operator-guide.md).
- **`tollgate-telemetry`** — *outbound only*. The daemon publishes periodic router status as
  `kind:31998` with `d=tollgate-telemetry`. Not a command; there is nothing to send.

Responses come back as `kind:31998` events with `d=tollgate-response-<command>` (or
`tollgate-response-<request-event-id>` — see [protocol](docs/protocol.md#responses)). The
`content` is a `CLIResponse` JSON object:

```json
{ "success": true, "message": "Total wallet balance: 1337 sats",
  "data": { "balance_sats": 1337 }, "timestamp": "2026-07-01T12:00:00Z" }
```

## Security

The control plane is only as safe as its authorization. Read this section before enabling
remote control.

- **Identity-based authz.** Only events whose signing pubkey is in `TOLLGATE_ALLOWED_NPUBS`
  are executed. Add controller keys deliberately; default to one.
- **Signature verification (NTD-3).** Every accepted event is Schnorr/BIP-340 verified against
  its declared pubkey before dispatch. Unsigned or badly-signed events are dropped.
- **Replay protection (NTD-3).** The daemon tracks the highest `created_at` seen per pubkey
  and ignores any event at or below it. An attacker who replays a captured command event is
  ignored. (Keep daemon clocks sane — see [Constraints](#constraints).)
- **Rate limiting (NTD-3).** Per-pubkey command rate limiting bounds abuse from a compromised
  but still-whitelisted key. Tunable via `TOLLGATE_RATE_LIMIT_*`.
- **Confirmation for destructive ops (NTD-3).** State-changing commands that the CLI guards
  behind an interactive `y/N` (`wallet drain`, `network private disable`) require an explicit
  `"confirm": true` flag in the command content; without it the daemon returns a confirmation
  request rather than executing.
- **No inbound ports.** The daemon dials out to relays only; the Unix socket is box-local
  (`0660`). There is no HTTP/RPC listener exposed to the network.
- **No shell, no string interpolation.** Commands become a typed `CLIMessage` struct and are
  serialized as JSON over the socket. User input never reaches a shell. See [Constraints](#constraints).
- **Key hygiene.** The daemon nsec is root-equivalent. Store `.env` mode `600`, never commit
  it, and rotate `TOLLGATE_ALLOWED_NPUBS` if a controller device is lost.

## Constraints

- **Outbound wss only.** No listening sockets face the internet.
- **All content is JSON.** Command args and responses are structured; there is no raw string
  passed to a shell anywhere in the path. The Go side enforces the same rule.
- **Follow the contextvm-anker-solix patterns** for event signing, the npub whitelist, and
  config loading (see `daemon/` once NTD-1 lands). Do not reinvent signing.
- **Clocks matter.** Replay protection keys on `created_at`. Run a sane clock (ntpd/chrony)
  on the router; a skewed clock widens the replay window.
- **Do not commit planning documents** (`*-plan.md`, `PLAN.md`, `TODO-*.md`, `docs/tmp/`).
  Production docs only: this README, `docs/protocol.md`, `docs/operator-guide.md`,
  `CHANGELOG.md`. See `AGENTS.md`.

## Project layout

```
tollgate-nostr-daemon/
├── README.md                 # you are here
├── AGENTS.md                 # rules for AI agents working in this repo
├── .env.example              # documented config vars (NTD-5)
├── .gitignore
├── requirements.txt          # NTD-1
├── daemon/                   # NTD-1: NostrClient, UnixSocketBridge, CommandRouter, main
├── ansible/                  # NTD-4: role + init script + deploy
├── tests/                    # NTD-1/2/3
└── docs/
    ├── protocol.md           # event kinds, d-tags, content schemas (NTD-5)
    └── operator-guide.md     # send commands, read telemetry (NTD-5)
```

## License

TBD — match `tollgate-module-basic-go` upstream.
