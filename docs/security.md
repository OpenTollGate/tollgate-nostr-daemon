# Security model — `tollgate-nostrd` (NTD-3)

Every inbound `kind:31999` command event passes a single gate —
`daemon.security.SecurityGate.check(event)` — **before** NTD-1's `CommandRouter`
is allowed to act on it. The gate is fail-closed: any structural problem with the
event is a denial, never a crash, and every denial carries a ready-to-publish
`CLIResponse` so the operator gets feedback.

## Stage order (cheapest-to-detect first)

1. **Kind** — must be `31999`. Anything else → `malformed-event`.
2. **Signature** — Schnorr/BIP-340 `sig` must verify against the claimed
   `pubkey` over the canonical event `id` (NIP-01). The `id` must also be
   honestly derived from the event body (`sha256(serialize_event(event))`),
   so an attacker cannot re-sign a tampered payload under a fresh valid id.
   → `bad-signature`.
3. **Authorization** — `pubkey` must be in `TOLLGATE_ALLOWED_NPUBS`.
   → `unauthorized`.
4. **Freshness / replay** — `created_at` within `±TOLLGATE_MAX_EVENT_AGE` of the
   daemon clock, strictly newer than the per-pubkey high-water mark, and the
   event `id` not seen within the dedup LRU (`TOLLGATE_REPLAY_CACHE_SIZE` ids,
   `TOLLGATE_REPLAY_CACHE_TTL` seconds). → `stale-event` / `replay`.
5. **Rate limit** — per-pubkey (`TOLLGATE_RATE_PER_PUBKEY_MAX` per
   `…_WINDOW`) and global (`TOLLGATE_RATE_GLOBAL_MAX` per `…_WINDOW`) sliding
   windows. → `rate-limited-pubkey` / `rate-limited-global`.
6. **Confirmation** — destructive d-tags (`tollgate-wallet-drain`,
   `tollgate-network-private-disable`, `tollgate-config-save`,
   `tollgate-service-stop`) require a two-event handshake. The first request is
   refused with a single-use `confirm_token`; the operator re-sends the same
   command with `confirm: true` and the token to execute.
   → `confirmation-required`.

A denial at any stage short-circuits; no later stage runs. In particular **no
confirmation token is ever issued for a request that failed an earlier gate**
(unauthorized / stale / replayed), and **no token is consumed for a request that
later fails rate limiting** — the gate peeks token validity with
`ConfirmationManager.is_valid()` before the rate check and only calls
`consume()` once rate limiting has also passed.

## The confirmation handshake vs. the per-pubkey rate window

The handshake needs two events close together, but the per-pubkey limit defaults
to 1 command / 5 s. The resolution: a *valid confirmation token* marks the
second event as the **completion** of an in-flight handshake the operator
already paid the per-pubkey budget for on the issuing half. Completions are
therefore **exempt from the per-pubkey window** (still bounded by the global
window). This keeps the handshake working *without* opening a token-spam
loophole — a flood of destructive requests that never completes the handshake is
still throttled by the per-pubkey limit on the issuing half.

## Signature verification: coincurve and the pure-Python fallback

The primary verifier is **`coincurve`** (`PublicKeyXOnly.verify`), which binds
libsecp256k1. It is resolved lazily so the module imports cleanly even when
`coincurve` is absent.

On targets where libsecp256k1 is unavailable — notably a **stripped OpenWrt
build** that lacks the shared library, or any musl/static toolchain where the
`coincurve` wheel won't link — the gate falls back to a **pure-Python BIP-340
verifier** (`daemon.security._py_verify_schnorr`). It is slow (affine elliptic-
curve arithmetic, no precomputation) but dependency-free and correct.

Both paths are **cross-validated** in the test suite
(`tests/test_security.py::TestBip340Fallback`): the pure-Python verifier must
agree with `coincurve` across many random signatures **and** must independently
satisfy the official BIP-340 test vectors, so the fallback is not a silent
second-class citizen. When you deploy:

- Prefer the `coincurve` wheel if your toolchain can link libsecp256k1 (faster,
  constant-time). The OpenWrt `python3-coincurve` feed package, when available,
  is the easiest path.
- If it cannot, the pure-Python fallback runs automatically — no code change,
  no config flag. Expect roughly an order of magnitude slower verification under
  sustained load; the rate limiter keeps that manageable on a router.

## Outbound signing is untouched

This module only **verifies** inbound signatures. Outbound signing (the daemon's
own `kind:31998` responses and telemetry) uses the single
`daemon.nostr_event.sign_event` Schnorr/BIP-340 path, per AGENTS.md: *"Never
reinvent Nostr signing."*
