# Operator Guide

How to drive a router running `tollgate-nostrd` from your own machine, and how to read what
it reports back. You need:

- a controller Nostr key (the npub you put in `TOLLGATE_ALLOWED_NPUBS`), and
- [`nak`](https://github.com/fiatjaf/nak) (the Nostr Army Knife) — the fastest path — **or**
  any websocket client (`websocat`, `wscat`, a few lines of Python) if you want to go raw.

Examples below assume:

```bash
export NOSTR_SECRET_KEY=nsec1...                 # your controller key (in the whitelist)
export RELAYS="wss://relay.damus.io wss://nos.lol"
export DAEMON_NPUB=npub1...                      # printed by the daemon on startup
```

Find `DAEMON_NPUB` either in the router's `.env` (`TOLLGATE_NPUB=`, auto-generated on first
run) or in the first line of the daemon's stdout: `tollgate-nostrd starting (npub=npub1…)`.

---

## 1. Send a command with `nak`

A command is a signed `kind:31999` event. `nak event` signs and publishes in one step:

```bash
# Read-only: service status
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-status -t t=tollgate-control -c '{}' \
  $RELAYS

# Wallet balance
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-wallet-balance -t t=tollgate-control -c '{}' \
  $RELAYS

# Scan upstream WiFi
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-upstream-scan -t t=tollgate-control -c '{}' \
  $RELAYS
```

### Commands with arguments

Arguments go in the JSON `content` under `args` (positional) and `flags`:

```bash
# Rename the private network
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-network-private-rename -t t=tollgate-control \
  -c '{"args":["MyHomeWiFi"]}' \
  $RELAYS

# Set a new private-network password (omit the value → router generates a random one)
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-network-private-set-password -t t=tollgate-control \
  -c '{"args":["private","set-password","correct-horse-9"]}' \
  $RELAYS

# Connect to an upstream SSID (streams [1/7]…[7/7] progress — see §3)
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-upstream-connect -t t=tollgate-control \
  -c '{"args":["connect","HomeNet","supersecret"]}' \
  $RELAYS

# Set one config value by dot-path
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-config-set -t t=tollgate-control \
  -c '{"args":["set","step_size","44040192"]}' \
  $RELAYS
```

### Destructive commands — two-step confirmation

`drain`, `network private disable`, `config save`, and `service stop` refuse on first
request and return a confirmation token. Re-send with `"confirm": true`:

```bash
# Step 1 — daemon replies: success=false, error="confirmation-required", data.confirm_token=...
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-wallet-drain -t t=tollgate-control \
  -c '{"args":["drain","cashu"],"flags":{"save_to_file":"drain.txt"}}' \
  $RELAYS

# Step 2 — confirmed execute
nak event --sec "$NOSTR_SECRET_KEY" -k 31999 \
  -d tollgate-wallet-drain -t t=tollgate-control \
  -c '{"args":["drain","cashu"],"flags":{"save_to_file":"drain.txt"},"confirm":true}' \
  $RELAYS
```

> Re-publishing the **same** `d` tag is ignored by the replay guard unless you also bump
> `created_at` (add `--time $(date +%s)` to `nak event`) and re-sign. `nak` defaults
> `created_at` to "now", so simply re-running the command is sufficient.

---

## 2. Read the response

Responses are `kind:31998` from `DAEMON_NPUB`, correlated to your command by an `e` tag.

```bash
# Stream every response + telemetry event from the daemon:
nak req -k 31998 -a "$DAEMON_NPUB_HEX" --stream $RELAYS | jq .

# Just the latest 5 responses (closes after EOSE):
nak req -k 31998 -a "$DAEMON_NPUB_HEX" -l 5 $RELAYS | jq '.content | fromjson'

# Only responses to a specific command you sent (match its event id):
nak req -k 31998 -a "$DAEMON_NPUB_HEX" -e "<your-command-event-id>" $RELAYS | jq .
```

`-a` takes the pubkey in **hex**. Convert with `nak`: `nak npub-to-hex $DAEMON_NPUB`.

Every response `content` is a `CLIResponse`:

```bash
... | jq '.content | fromjson'
# {
#   "success": true,
#   "message": "Total wallet balance: 1337 sats",
#   "data": { "balance_sats": 1337 },
#   "timestamp": "2026-07-01T12:00:00Z"
# }
```

Full `data` shapes (status, wallet-info, upstream-scan, …) are in [protocol.md](protocol.md#notable-data-shapes).

---

## 3. Watch telemetry

The daemon publishes a digest every `TOLLGATE_TELEMETRY_INTERVAL` seconds as
`kind:31998` with `d=tollgate-telemetry`:

```bash
# Live telemetry stream
nak req -k 31998 -a "$DAEMON_NPUB_HEX" -d tollgate-telemetry --stream $RELAYS \
  | jq -c '{ts:.created_at, payload:(.content|fromjson)}'

# Or scope it to the last 10 minutes
nak req -k 31998 -a "$DAEMON_NPUB_HEX" -d tollgate-telemetry --stream \
  --tag-since "$(($(date +%s)-600))" $RELAYS | jq '.content | fromjson'
```

A healthy telemetry frame looks like:

```jsonc
{ "ts": "2026-07-01T12:00:30Z",
  "status": { "running": true, "version": "v0.0.4", "uptime": "4h2m11s",
              "config_ok": true, "wallet_ok": true, "network_ok": true },
  "wallet": { "balance_sats": 1337 },
  "upstream": { "ssid": "HomeNet", "status": "ACTIVE", "radio": "phy0" } }
```

If `network_ok` flips to `false` or telemetry stops entirely, the router has lost its
upstream or the daemon has died — neither is recoverable over Nostr until upstream returns.

---

## 4. Raw relay access (no `nak`)

Nostr relays speak **websocket**, not HTTP, so there is no literal `curl`. Use any websocket
client to speak the NIP-01 `["EVENT", …]` / `["REQ", …]` frames yourself. You still have to
produce a valid Schnorr-signed event — so generate it once with a signer, then ship the
envelope over a raw socket.

### `websocat` (publish a pre-signed envelope)

```bash
# Build + sign the event with any signer, then:
echo '["EVENT",{"id":"…","pubkey":"…","created_at":1782912600,"kind":31999,
  "tags":[["d","tollgate-status"],["t","tollgate-control"]],"content":"{}","sig":"…"}]' \
  | websocat -1 wss://relay.damus.io
```

### Subscribe with `websocat`

```bash
echo '["REQ","sub1",{"kinds":[31998],"authors":["<daemon-npub-hex>"],"limit":5}]' \
  | websocat -1 wss://nos.lol
```

### Minimal Python (sign + publish + listen)

```python
import asyncio, json, time, websockets
from coincurve import PrivateKey
from bech32 import bech32_decode, convertbits

def sign(nsec, kind, content, tags):
    sk = PrivateKey(bytes(convertbits(bech32_decode(nsec)[1], 5, 8, False)))
    pub = sk.public_key.format(compressed=False)[1:].hex()
    evt = {"kind": kind, "content": content, "tags": tags,
           "created_at": int(time.time()), "pubkey": pub}
    serial = json.dumps([0, pub, evt["created_at"], kind, tags, content],
                        separators=(",", ":"))
    import hashlib
    evt["id"] = hashlib.sha256(serial.encode()).hexdigest()
    evt["sig"] = sk.sign_schnorr(bytes.fromhex(evt["id"])).hex()
    return evt

async def main():
    cmd = sign("nsec1...", 31999, "{}",
               [["d", "tollgate-status"], ["t", "tollgate-control"]])
    async with websockets.connect("wss://relay.damus.io") as ws:
        await ws.send(json.dumps(["EVENT", cmd]))
        # then read kind:31998 responses from the daemon npub
        for _ in range(5):
            print(await ws.recv())

asyncio.run(main())
```

---

## 5. Operator's quick reference

| I want to… | d-tag | one-liner |
|---|---|---|
| check the router is alive | `tollgate-health` | `nak event --sec $NOSTR_SECRET_KEY -k31999 -d tollgate-health -t t=tollgate-control -c '{}' $RELAYS` |
| see full status | `tollgate-status` | … `-d tollgate-status …` |
| check wallet | `tollgate-wallet-balance` | … `-d tollgate-wallet-balance …` |
| find a wifi network | `tollgate-upstream-scan` | … `-d tollgate-upstream-scan …` |
| switch upstream | `tollgate-upstream-connect` | `-c '{"args":["connect","SSID","PASS"]}'` |
| change wifi password | `tollgate-network-private-set-password` | `-c '{"args":["private","set-password","newpass1"]}'` |
| drain funds (⚠ confirm) | `tollgate-wallet-drain` | `-c '{"args":["drain","cashu"],"confirm":true}'` |
| restart services | `tollgate-service-restart` | … `-d tollgate-service-restart …` |
| read replies | — | `nak req -k31998 -a $DAEMON_NPUB_HEX --stream $RELAYS \| jq '.content\|fromjson'` |

### Troubleshooting

- **No response at all.** Confirm `DAEMON_NPUB` is right and that your controller npub is in
  `TOLLGATE_ALLOWED_NPUBS` (hex form). Check `nak req -k31998 -a $DAEMON_NPUB_HEX -l3 $RELAYS`
  for a recent telemetry event — if there is none, the daemon isn't running or can't reach
  the relay.
- **`error: "confirmation-required"`.** Destructive op; re-send with `"confirm": true`
  (§1).
- **`error: "rate-limited"`.** You hit `TOLLGATE_RATE_LIMIT_MAX` in
  `TOLLGATE_RATE_LIMIT_WINDOW`. Wait or raise the limits on the router.
- **`error: "stale event"`.** Your clock (or the router's) is skewed past
  `TOLLGATE_MAX_EVENT_AGE`. Sync time and re-send.
- **Command accepted but no effect.** Many config changes need `tollgate-service-restart` to
  apply — the response `message` will say so.
