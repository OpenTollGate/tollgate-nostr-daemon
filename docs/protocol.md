# Protocol Specification

Wire-level contract for `tollgate-nostrd`. This is the authoritative spec the daemon
implements and operators code against. If the daemon and this document disagree, **this
document is wrong and must be updated** — open an issue.

## Event kinds

| Kind | Direction | Purpose | `d` tag |
|------|-----------|---------|---------|
| `31999` | **inbound** (operator → daemon) | command | `tollgate-<command>` |
| `31998` | **outbound** (daemon → relays) | response / telemetry | `tollgate-response-…` / `tollgate-telemetry` |

Parameterized replaceable events (NIP-33 semantics): the `d` tag is the parameter, the
daemon's npub is the author. A command replaces any prior command with the same `d` tag.

---

## Commands — `kind:31999`

### Common tags

```jsonc
{
  "kind": 31999,
  "pubkey": "<operator npub hex>",
  "tags": [
    ["d", "tollgate-status"],          // selects the command (see table in README)
    ["t", "tollgate-control"]          // routing/topic tag
  ],
  "content": "<JSON string — see per-command schema below>",
  "created_at": 1782912600
}
```

The event MUST be Schnorr/BIP-340 signed. `pubkey` MUST be in `TOLLGATE_ALLOWED_NPUBS`.
`created_at` MUST be newer than the last-seen for that pubkey (replay protection) and
within `TOLLGATE_MAX_EVENT_AGE` seconds of daemon clock.

### `content` schema

`content` is a JSON-encoded object. For commands that take no arguments it is the empty
object `{}`. For the rest:

```
{ "args":   [ "<positional>", ... ],   // mirrors CLI positional args
  "flags":  { "<name>": "<value>" },   // mirrors CLI flags
  "confirm": true }                    // REQUIRED for destructive ops (see below)
```

### Destructive commands require `"confirm": true`

The interactive CLI guards these behind a `y/N` prompt. Over Nostr there is no prompt, so
the daemon instead **refuses to execute on first request** and returns a response with
`success: false`, `error: "confirmation-required"`, and a `data.confirm_token`. Re-send the
same command with `"confirm": true` and that exact `data.confirm_token` to execute. The token
is single-use, bound to `(pubkey, d-tag)`, and expires after `TOLLGATE_CONFIRM_TTL` seconds.

| d-tag | Why destructive |
|-------|-----------------|
| `tollgate-wallet-drain` | removes ALL funds from the wallet |
| `tollgate-network-private-disable` | can lock the operator out of the router |
| `tollgate-config-save` | replaces the entire config |
| `tollgate-service-stop` | stops paid-access services |

---

## The 24 commands

Args/flags below mirror the Go `CLIMessage` exactly (`command`, `args[]`, `flags{}`).
The router-side handlers live in `tollgate-module-basic-go/src/cli/`.

### Status & meta
| d-tag | `command` | `args` | `flags` |
|-------|-----------|--------|---------|
| `tollgate-status` | `status` | `[]` | — |
| `tollgate-version` | `version` | `[]` | — |
| `tollgate-health` | `health` | `[]` | — |

### Wallet (`command = "wallet"`)
| d-tag | `args` | `flags` |
|-------|--------|---------|
| `tollgate-wallet-balance` | `["balance"]` | — |
| `tollgate-wallet-info` | `["info"]` | — |
| `tollgate-wallet-fund` | `["fund", "<cashu-token>"]` | — |
| `tollgate-wallet-drain` ⚠ | `["drain", "cashu"]` | `{"save_to_file":"<name>"}` |

### Private network (`command = "network"`)
| d-tag | `args` |
|-------|--------|
| `tollgate-network-private-status` | `["private","status"]` |
| `tollgate-network-private-enable` | `["private","enable"]` |
| `tollgate-network-private-disable` ⚠ | `["private","disable"]` |
| `tollgate-network-private-rename` | `["private","rename","<new-ssid>"]` |
| `tollgate-network-private-set-password` | `["private","set-password","<pw>"]` *(omit `<pw>` → random)* |

### Upstream WiFi (`command = "upstream"`)
| d-tag | `args` | notes |
|-------|--------|-------|
| `tollgate-upstream-scan` | `["scan"]` | |
| `tollgate-upstream-connect` | `["connect","<ssid>","<passphrase>"]` | **streams** `[1/7]…[7/7]` progress |
| `tollgate-upstream-list` | `["list-upstream"]` | |
| `tollgate-upstream-remove` | `["remove-upstream","<ssid>"]` | |

### Config (`command = "config"`)
| d-tag | `args` |
|-------|--------|
| `tollgate-config-get` | `["get"]` |
| `tollgate-config-set` | `["set","<dot-key>","<value>"]` |
| `tollgate-config-schema` | `["schema"]` |
| `tollgate-config-save` ⚠ | `["save","<config-json-string>"]` |
| `tollgate-config-save-identities` | `["save-identities","<identities-json-string>"]` |

`config set` accepts dot-paths, e.g. `metric`, `step_size`, `accepted_mints.0.price_per_step`,
`show_setup`. `config save` requires `config_version, metric, step_size, accepted_mints,
profit_share` and validates `profit_share`.

### Service control (NTD-2; local init.d, surfaced over Nostr)
| d-tag | action | init.d order |
|-------|--------|--------------|
| `tollgate-service-start` | start | nodogsplash → tollgate-wrt |
| `tollgate-service-stop` ⚠ | stop | tollgate-wrt → nodogsplash |
| `tollgate-service-restart` | restart | nodogsplash → tollgate-wrt |

`tollgate-service-logs` (not counted in the 24) wraps `logread -e tollgate`; `content`
accepts `{"tail": <n>}`. Live `--follow` is intentionally not exposed over Nostr.

---

## Responses — `kind:31998`

```jsonc
{
  "kind": 31998,
  "pubkey": "<daemon npub hex>",
  "tags": [
    ["d", "tollgate-response-<command>"],     // e.g. tollgate-response-tollgate-status
    ["e", "<source-command-event-id>"],        // correlates to the request
    ["p", "<requester npub hex>"]              // NIP-01 pubkey hint
  ],
  "content": "<CLIResponse JSON string>"
}
```

### `CLIResponse` (the `content`)

Mirrors the Go `CLIResponse` struct verbatim:

```jsonc
{
  "success": true,
  "message": "Total wallet balance: 1337 sats",  // human summary (omittable)
  "data":    { /* typed payload, see below */ }, // omittable
  "error":   "",                                 // present only when success=false
  "progress":"[3/7] Found 'home' (-42 dBm on phy0)", // present only for streaming progress
  "timestamp": "2026-07-01T12:00:00Z"
}
```

### Notable `data` shapes

- **status** → `ServiceStatus`: `{running, version, uptime, config_ok, wallet_ok, network_ok}`
- **wallet-info** → `{total_balance, mint_count, mint_balances:{<mint>: <sats>}}`
- **wallet-drain** → `{tokens:[{mint_url, balance_sats, token}], total_sats}` (+ `save_to_file`)
- **upstream-scan** → `[{ssid, signal, channel, encryption, bssid, radio}, …]`
- **upstream-list** → `[{ssid, status:"ACTIVE"|"disabled", radio, encryption}, …]`
- **network-private-status** → `{ssid, password, enabled}`
- **config-schema** → `{config:{…}, identities:{…}}` (field types/defaults/validation)

### Streaming (`upstream-connect`)

Connect emits up to seven interim `CLIResponse` frames with only `progress` set
(`[1/7] Enabling radios…` … `[6/7] Switching upstream…`), then a final frame with
`success`/`message`. Each frame is its own `kind:31998` event (same `d` tag) so the
operator sees live progress.

---

## Telemetry — `kind:31998`, `d = tollgate-telemetry`

Published every `TOLLGATE_TELEMETRY_INTERVAL` seconds (set to 0 to disable). Same author
as responses; no `e`/`p` tags.

```jsonc
{
  "kind": 31998,
  "tags": [["d","tollgate-telemetry"],["t","tollgate-telemetry"]],
  "content": "{\"ts\":\"…\",\"status\":{...ServiceStatus...},\"wallet\":{\"balance_sats\":1337},\"upstream\":{...}}"
}
```

Telemetry reuses the `status` command payload plus a wallet balance snapshot and the active
upstream STA. It is a convenience digest; for authoritative state run the matching command.

---

## Correlation & idempotency

- **Correlation:** every response carries `["e", <request-event-id>]`. Subscribe to
  `kind:31998` from the daemon npub and match on that `e`.
- **Idempotency:** commands are NIP-33 parameterized-replaceable on `d`. Re-publishing the
  *same* `d` tag with a newer `created_at` replaces the prior command event. The daemon's
  replay guard (per-pubkey high-water `created_at`) means a literal byte-for-byte re-send
  is ignored; bump `created_at` (and re-sign) to re-run.
