# AGENTS.md — rules for AI agents (opencode / Hermes / codex) working in this repo

## What this repo is
`tollgate-nostrd` — a Python `asyncio` daemon that exposes remote Nostr control of an
OpenWrt TollGate router. It bridges signed `kind:31999` command events to the local
TollGate Go CLI Unix socket (`/var/run/tollgate.sock`) and publishes `kind:31998`
responses + telemetry. See `README.md` and `docs/protocol.md`.

Upstream sources of truth (do not duplicate, adapt):
- Go CLI service: `/home/c03rad0r/repos/tollgate-module-basic-go/src/cli/`
  (`server.go`, `types.go`, `network.go`, `config.go`) and
  `src/cmd/tollgate-cli/main.go`.
- Nostr daemon patterns to follow: `/home/c03rad0r/contextvm-anker-solix/daemon/`
  (`nostr_client.py`, `nostr_event.py`, `whitelist.py`, `config.py`, `solixd.py`).

## Never do
- **Never commit `.env`, `secrets/`, any `*.local`, or any nsec/private key.**
  `.env` is gitignored. The daemon nsec is root-equivalent.
- **Never print or log `TOLLGATE_NSEC` / the contents of `.env`.**
- **Never pass user-controlled content to a shell.** Commands become a typed
  `CLIMessage` (`{command, args[], flags{}, timestamp}`) serialized as JSON over the
  socket. There is no `subprocess`/`os.system` with user input anywhere in the path.
- **Never open an inbound listening port.** Outbound `wss` to relays only.
- **Never accept a command event whose pubkey is not in `TOLLGATE_ALLOWED_NPUBS`.**
- **Never reinvent Nostr signing.** Reuse the `sign_event` / Schnorr-BIP340 flow from
  the contextvm daemon.
- **Never commit planning documents.** See "What to commit" below.

## What to commit
Production code & docs only:
- `README.md`, `docs/protocol.md`, `docs/operator-guide.md`, `CHANGELOG.md`
- `daemon/`, `ansible/`, `tests/`, `requirements.txt`, `.env.example`, `AGENTS.md`

Do **not** commit: `*-plan.md`, `PLAN*.md`, `TODO-*.md`, `MOCK-*.md`,
`TEST-COVERAGE-*.md`, `docs/tmp/`. They are gitignored — keep them local.

## Conventions
- **Python:** stdlib + `websockets` + `coincurve` + `bech32` + `pyyaml` only. Keep
  `daemon/config.py` as the single config entry point (mirror contextvm's `Config`).
- **Shell/init scripts:** `set -euo pipefail`. The init script controls
  `tollgate-nostrd` (NOT `tollgate-wrt` — that is owned by the Go service).
- **Command mapping is the contract.** The 24 d-tags in `README.md` ↔
  `docs/protocol.md` are authoritative. If you add a command, update both and the table.

## Testing before any real publish
1. `python -m daemon.main` — confirm it connects to relays and prints its npub.
2. Send a `tollgate-health` command from a whitelisted key → expect a `kind:31998`
   response with `status=ok`.
3. Only then exercise state-changing commands, and only against a test router.

## Quality hooks (automatic)
All repos here use pre-push hooks via `git config --global core.hooksPath ~/.git/hooks`
(`~/scripts/check-quality.sh`). If unset, run that config command once. This is a
one-time per-machine setup, not per-repo.
