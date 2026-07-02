"""Inbound security layer for ``tollgate-nostrd`` (NTD-3).

Every ``kind:31999`` command event the daemon receives must pass this gate
before NTD-1's ``CommandRouter`` is allowed to act on it. The gate enforces, in
order of cheapest-to-detect first:

    1. **Signature** — the event's Schnorr/BIP-340 signature must verify against
       the claimed ``pubkey`` over the canonical event id (NIP-01). A relay can
       lie about authorship; the daemon must not trust it.
    2. **Authorization** — ``pubkey`` must be in ``TOLLGATE_ALLOWED_NPUBS``.
    3. **Freshness** — ``created_at`` within ``±max_event_age`` of the daemon
       clock (defeats delayed replay of old, once-valid events).
    4. **Replay / dedup** — a per-pubkey *high-water* ``created_at`` mark plus a
       bounded LRU of seen event ids (so a byte-for-byte re-send is rejected
       even within the freshness window).
    5. **Rate limit** — per-pubkey (1 cmd / 5 s) and global (10 cmd / min)
       sliding windows.
    6. **Confirmation** — destructive d-tags require a two-event handshake: the
       first request is refused and answered with a single-use ``confirm_token``;
       the operator re-sends the same command with that token (and
       ``confirm: true``) to execute.

Design notes
------------
* Signing (outbound) is NOT touched here — ``daemon.nostr_event.sign_event`` is
  the single signing path (AGENTS.md: "Never reinvent Nostr signing"). This
  module only *verifies* inbound signatures.
* ``coincurve`` (libsecp256k1) is the primary verifier. On targets where
  ``libsecp256k1`` is unavailable (e.g. a stripped OpenWrt build) a pure-Python
  BIP-340 verifier (``_py_verify_schnorr``) is used instead — see the fallback
  note at the bottom of this file and ``docs/security.md``. Both paths are
  cross-validated in the test suite.
* No exceptions cross the public API: every check returns a
  :class:`GuardResult`. A malformed event is a deny, never a crash.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Iterable, Mapping, Optional

from .cli_types import CLIResponse, COMMAND_KIND
from .nostr_event import serialize_event

log = logging.getLogger("tollgate.security")

# D-tags that mutate or destroy state and therefore require the two-event
# confirmation handshake (authoritative list — mirrors docs/protocol.md).
DESTRUCTIVE_DTAGS: frozenset[str] = frozenset(
    {
        "tollgate-wallet-drain",
        "tollgate-network-private-disable",
        "tollgate-config-save",
        "tollgate-service-stop",
    }
)

# Machine-readable deny reason codes (stable contract for logs/metrics).
REASON_OK = "ok"
REASON_BAD_SIGNATURE = "bad-signature"
REASON_UNAUTHORIZED = "unauthorized"
REASON_STALE = "stale-event"
REASON_REPLAY = "replay"
REASON_RATE_PUBKEY = "rate-limited-pubkey"
REASON_RATE_GLOBAL = "rate-limited-global"
REASON_CONFIRM_REQUIRED = "confirmation-required"
REASON_CONFIRM_BAD = "confirmation-bad-token"
REASON_MALFORMED = "malformed-event"


# ===========================================================================
# Signature verification
# ===========================================================================
# Primary path: coincurve (libsecp256k1). In coincurve >= 20 the BIP-340
# verifier is ``PublicKeyXOnly.verify(signature, message)`` — *not* the regular
# ``PublicKey.verify`` (which is ECDSA). We resolve it lazily so the module
# imports cleanly even when coincurve is absent (fallback path).
_XONLY_VERIFY = None
_USE_COINCURVE: Optional[bool] = None


def _resolve_verifier() -> tuple[Optional[Any], bool]:
    """Return ``(callable, is_coincurve)``. Falls back to pure-Python BIP-340."""
    global _XONLY_VERIFY, _USE_COINCURVE
    if _USE_COINCURVE is not None:
        return _XONLY_VERIFY, bool(_USE_COINCURVE)
    try:
        from coincurve import PublicKeyXOnly  # type: ignore

        # Sanity-check the binding once: PublicKeyXOnly(pubkey32).verify must exist.
        probe = PublicKeyXOnly  # noqa: F841
        if not hasattr(PublicKeyXOnly, "verify"):
            raise AttributeError("PublicKeyXOnly.verify missing")
        _XONLY_VERIFY = PublicKeyXOnly
        _USE_COINCURVE = True
        log.debug("schnorr verifier: coincurve (libsecp256k1)")
    except Exception as exc:  # pragma: no cover - exercised only without coincurve
        log.warning("coincurve unavailable (%s); using pure-Python BIP-340 fallback", exc)
        _XONLY_VERIFY = None
        _USE_COINCURVE = False
    return _XONLY_VERIFY, bool(_USE_COINCURVE)


def verify_event_signature(event: Mapping[str, Any]) -> bool:
    """Verify the Schnorr/BIP-340 signature on a Nostr event.

    Two independent checks, both must pass:

    1. The claimed ``id`` equals ``sha256(serialize_event(event))`` — i.e. the
       id is honestly derived from the event body (defends against an attacker
       who re-signs a tampered payload under a *new* valid id).
    2. ``sig`` verifies against ``pubkey`` over those id bytes.

    Any structural problem (missing fields, bad hex, wrong byte length) yields
    ``False`` rather than raising — a malformed command is a rejection.
    """
    try:
        claimed_id = event["id"]
        pubkey_hex = event["pubkey"]
        sig_hex = event["sig"]
        if not isinstance(claimed_id, str) or not isinstance(pubkey_hex, str) or not isinstance(sig_hex, str):
            return False
        pubkey = bytes.fromhex(pubkey_hex)
        sig = bytes.fromhex(sig_hex)
        msg = bytes.fromhex(claimed_id)
    except (KeyError, ValueError):
        return False
    if len(pubkey) != 32 or len(sig) != 64 or len(msg) != 32:
        return False

    # Check 1: id honestly binds the event body.
    recomputed = hashlib.sha256(serialize_event(event).encode()).hexdigest()
    if recomputed != claimed_id:
        return False

    # Check 2: signature over the id.
    return _schnorr_verify(pubkey, sig, msg)


def _schnorr_verify(pubkey: bytes, sig: bytes, msg: bytes) -> bool:
    """Dispatch to coincurve, else pure-Python BIP-340. Never raises."""
    cls, use_cc = _resolve_verifier()
    try:
        if use_cc and cls is not None:
            return bool(cls(pubkey).verify(sig, msg))
        return _py_verify_schnorr(pubkey, sig, msg)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Pure-Python BIP-340 Schnorr verification (fallback when libsecp256k1 absent).
# Reference: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
# Slow (affine arithmetic, no precomputation) but dependency-free and correct;
# cross-validated against coincurve + the official BIP-340 test vectors in the
# test suite. See docs/security.md for when/why this runs.
# ---------------------------------------------------------------------------
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _tagged_hash(tag: str, data: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + data).digest()


def _lift_x(x: int):
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y * y) % _P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _P - y)


def _pa_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _P, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _pa_mul(k: int, point):
    """Scalar multiplication via double-and-add (constant-time not required for verify)."""
    r = None
    addend = point
    while k:
        if k & 1:
            r = _pa_add(r, addend)
        addend = _pa_add(addend, addend)
        k >>= 1
    return r


def _py_verify_schnorr(pubkey: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        px = int.from_bytes(pubkey, "big")
        point = _lift_x(px)
        if point is None:
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if r >= _P or s >= _N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _N
        # R = s*G - e*P  ==  s*G + (N-e)*P
        big_r = _pa_add(_pa_mul(s, (_GX, _GY)), _pa_mul((_N - e) % _N, point))
        if big_r is None:
            return False
        rx, ry = big_r
        return rx == r and ry % 2 == 0
    except Exception:
        return False


# ===========================================================================
# Guard result
# ===========================================================================
@dataclass
class GuardResult:
    """Outcome of a gate check.

    ``allowed`` is True only for REASON_OK. ``response`` carries a ready-to-send
    :class:`CLIResponse` for denials (so the router can publish it directly);
    it is ``None`` when allowed. ``confirm_token`` is set only for the
    confirmation-required denial.
    """

    allowed: bool
    reason: str
    message: str = ""
    response: Optional[CLIResponse] = None
    confirm_token: Optional[str] = None

    @classmethod
    def allow(cls) -> "GuardResult":
        return cls(allowed=True, reason=REASON_OK)

    @classmethod
    def deny(
        cls,
        reason: str,
        message: str,
        *,
        data: Any = None,
        confirm_token: Optional[str] = None,
    ) -> "GuardResult":
        resp = CLIResponse(success=False, error=reason, message=message, data=data)
        return cls(allowed=False, reason=reason, message=message, response=resp, confirm_token=confirm_token)


# ===========================================================================
# Replay / freshness guard
# ===========================================================================
class ReplayGuard:
    """Freshness window + per-pubkey high-water mark + seen-id LRU.

    A command is accepted only when:

    * ``|now - created_at| <= max_event_age`` (freshness — defeats a delayed
      replay of an old, once-valid signed event), AND
    * ``created_at >`` the last accepted ``created_at`` for that pubkey
      (high-water — NIP-33 replaceable semantics: re-publishing the same d-tag
      with a newer timestamp is the legitimate way to re-run), AND
    * the event ``id`` has not been seen within ``cache_ttl`` seconds (dedup of
      a literal byte-for-byte re-send within the freshness window).
    """

    def __init__(self, *, max_event_age: int = 60, cache_size: int = 1000, cache_ttl: int = 300, clock=time.time) -> None:
        self.max_event_age = int(max_event_age)
        self.cache_size = int(cache_size)
        self.cache_ttl = int(cache_ttl)
        self._clock = clock
        self._high_water: dict[str, int] = {}
        # event id -> expiry timestamp (OrderedDict = insertion-ordered LRU)
        self._seen: "OrderedDict[str, float]" = OrderedDict()

    def check(self, event: Mapping[str, Any], *, now: Optional[float] = None) -> GuardResult:
        t = now if now is not None else self._clock()
        try:
            created_at = int(event["created_at"])
            pubkey = str(event["pubkey"])
            event_id = str(event["id"])
        except (KeyError, TypeError, ValueError):
            return GuardResult.deny(REASON_MALFORMED, "event missing created_at/pubkey/id")

        # Freshness window (±max_event_age).
        if abs(t - created_at) > self.max_event_age:
            return GuardResult.deny(
                REASON_STALE,
                f"event created_at {created_at} outside ±{self.max_event_age}s window (now={int(t)})",
            )

        # Per-pubkey high-water mark: strictly newer than last accepted.
        last = self._high_water.get(pubkey)
        if last is not None and created_at <= last:
            return GuardResult.deny(
                REASON_REPLAY,
                f"event created_at {created_at} not newer than last-seen {last} for pubkey",
            )

        # Seen-id dedup within TTL.
        self._evict(t)
        exp = self._seen.get(event_id)
        if exp is not None and exp > t:
            return GuardResult.deny(REASON_REPLAY, f"duplicate event id {event_id[:16]}… seen within TTL")

        # Accept: record state.
        self._high_water[pubkey] = created_at
        self._seen[event_id] = t + self.cache_ttl
        self._seen.move_to_end(event_id)
        while len(self._seen) > self.cache_size:
            self._seen.popitem(last=False)
        return GuardResult.allow()

    def _evict(self, now: float) -> None:
        while self._seen:
            eid, exp = next(iter(self._seen.items()))
            if exp <= now:
                self._seen.popitem(last=False)
            else:
                break


# ===========================================================================
# Rate limiter (sliding window, per-pubkey + global)
# ===========================================================================
class RateLimiter:
    """Token-free sliding-window limiter.

    Two independent windows: per-pubkey (``per_pubkey_max`` cmds per
    ``per_pubkey_window`` s) and global (``global_max`` cmds per
    ``global_window`` s). A command is accepted only when *both* windows have
    room; accepting records the timestamp in both.
    """

    def __init__(
        self,
        *,
        per_pubkey_max: int = 1,
        per_pubkey_window: int = 5,
        global_max: int = 10,
        global_window: int = 60,
        clock=time.time,
    ) -> None:
        self.per_pubkey_max = int(per_pubkey_max)
        self.per_pubkey_window = int(per_pubkey_window)
        self.global_max = int(global_max)
        self.global_window = int(global_window)
        self._clock = clock
        self._per_pubkey: dict[str, Deque[float]] = {}
        self._global: Deque[float] = deque()

    def check(
        self, pubkey: str, *, now: Optional[float] = None, exempt_per_pubkey: bool = False
    ) -> GuardResult:
        """Sliding-window check; records the timestamp only on success.

        ``exempt_per_pubkey`` skips the per-pubkey window (but still enforces +
        records the global one). It is set for the *completion* half of a
        confirmation handshake: the operator already cleared the per-pubkey
        budget when the token was issued, so the confirming re-send must not be
        blocked by the very budget the first half spent. The global window still
        bounds total load.
        """
        t = now if now is not None else self._clock()
        # Global window — always enforced and recorded.
        self._prune(self._global, t, self.global_window)
        if len(self._global) >= self.global_max:
            return GuardResult.deny(
                REASON_RATE_GLOBAL,
                f"global rate limit reached ({self.global_max}/{self.global_window}s)",
            )
        # Per-pubkey window — skipped for in-flight confirmation completions.
        if not exempt_per_pubkey:
            bucket = self._per_pubkey.setdefault(pubkey, deque())
            self._prune(bucket, t, self.per_pubkey_window)
            if len(bucket) >= self.per_pubkey_max:
                return GuardResult.deny(
                    REASON_RATE_PUBKEY,
                    f"per-pubkey rate limit reached ({self.per_pubkey_max}/{self.per_pubkey_window}s)",
                )
            bucket.append(t)
        # Accept: stamp global (per-pubkey already stamped above when applicable).
        self._global.append(t)
        return GuardResult.allow()

    @staticmethod
    def _prune(dq: Deque[float], now: float, window: int) -> None:
        cutoff = now - window
        while dq and dq[0] <= cutoff:
            dq.popleft()


# ===========================================================================
# Confirmation manager (two-event handshake for destructive commands)
# ===========================================================================
@dataclass
class _PendingConfirm:
    pubkey: str
    d_tag: str
    token: str
    expires_at: float
    used: bool = False


class ConfirmationManager:
    """Issue + verify single-use confirmation tokens for destructive d-tags.

    Flow (see ``docs/protocol.md``):

    1. First destructive request (no/invalid token) → ``confirmation-required``
       deny carrying a fresh ``data.confirm_token``. Nothing executes.
    2. Operator re-sends the *same* command with ``confirm: true`` and that
       exact token within ``ttl`` seconds → token consumed (single-use), gate
       allows, handler runs.

    A token binds ``(pubkey, d_tag)``: it cannot be used to authorize a
    different command or a different operator, and it cannot be replayed.
    """

    def __init__(self, *, ttl: int = 60, clock=time.time) -> None:
        self.ttl = int(ttl)
        self._clock = clock
        self._pending: dict[str, _PendingConfirm] = {}

    def _purge(self, now: float) -> None:
        expired = [k for k, v in self._pending.items() if v.expires_at <= now or v.used]
        for k in expired:
            self._pending.pop(k, None)

    def is_valid(
        self, pubkey: str, d_tag: str, supplied_token: Optional[str], *, now: Optional[float] = None
    ) -> bool:
        """Read-only check: would ``supplied_token`` authorize ``(pubkey, d_tag)``?

        Does **not** consume the token — call :meth:`consume` once the rest of
        the gate (rate limiting) has also passed, so a token is never burned by
        a request that is subsequently denied on an unrelated check. This is what
        lets :class:`SecurityGate` peek validity to exempt the completion half
        from the per-pubkey rate window *before* it knows whether rate limiting
        will allow the request through.
        """
        if not supplied_token:
            return False
        t = now if now is not None else self._clock()
        self._purge(t)
        entry = self._pending.get(supplied_token)
        return (
            entry is not None
            and not entry.used
            and entry.expires_at > t
            and entry.pubkey == pubkey
            and entry.d_tag == d_tag
        )

    def consume(self, supplied_token: Optional[str]) -> bool:
        """Mark a previously-:meth:`is_valid`-ated token used (single-use).

        Returns ``False`` if the token is already gone (consumed / expired /
        purged) — the caller should treat that as a denial.
        """
        if not supplied_token:
            return False
        entry = self._pending.get(supplied_token)
        if entry is None or entry.used:
            return False
        entry.used = True
        self._pending.pop(supplied_token, None)
        return True

    def issue(self, pubkey: str, d_tag: str, *, now: Optional[float] = None) -> GuardResult:
        """Issue a fresh single-use confirmation token for ``(pubkey, d_tag)``."""
        t = now if now is not None else self._clock()
        token = secrets.token_hex(16)
        self._pending[token] = _PendingConfirm(
            pubkey=pubkey, d_tag=d_tag, token=token, expires_at=t + self.ttl
        )
        return GuardResult.deny(
            REASON_CONFIRM_REQUIRED,
            f"{d_tag} is destructive; resend with this confirm_token and \"confirm\": true within {self.ttl}s",
            data={
                "requires_confirm": True,
                "confirm_token": token,
                "expires_in": self.ttl,
                "resend_with": {"confirm": True, "confirm_token": token},
            },
            confirm_token=token,
        )

    def require(
        self, pubkey: str, d_tag: str, supplied_token: Optional[str], *, now: Optional[float] = None
    ) -> GuardResult:
        """All-in-one: allow on a valid token, else (re-)issue one.

        Convenience for callers that do not need to interleave rate limiting
        between validation and issuance (e.g. the unit tests below). The
        :class:`SecurityGate` calls :meth:`is_valid`/:meth:`consume`/:meth:`issue`
        directly so it can exempt the completion from the per-pubkey rate window.
        """
        if self.is_valid(pubkey, d_tag, supplied_token, now=now):
            self.consume(supplied_token)
            return GuardResult.allow()
        return self.issue(pubkey, d_tag, now=now)


# ===========================================================================
# Configuration
# ===========================================================================
@dataclass
class SecurityConfig:
    """All knobs for the security gate, with task-spec defaults.

    ``SecurityConfig.from_env(os.environ)`` reads the ``TOLLGATE_*`` variables
    documented in ``.env.example``. NTD-1 owns the canonical ``daemon/config``;
    this dataclass is the security-relevant subset so NTD-3 is self-contained
    and testable before NTD-1's ``Config`` lands.
    """

    allowed_pubkeys: set[str] = field(default_factory=set)
    max_event_age: int = 60
    replay_cache_size: int = 1000
    replay_cache_ttl: int = 300
    rate_per_pubkey_max: int = 1
    rate_per_pubkey_window: int = 5
    rate_global_max: int = 10
    rate_global_window: int = 60
    confirm_ttl: int = 60

    @staticmethod
    def _decode_npub(npub: str) -> Optional[str]:
        """bech32 npub → 32-byte hex pubkey (or None if unparseable)."""
        try:
            from bech32 import bech32_decode, convertbits

            hrp, data = bech32_decode(npub.strip())
            if hrp != "npub" or not data:
                return None
            raw = bytes(convertbits(data, 5, 8, False))
            return raw.hex() if len(raw) == 32 else None
        except Exception:
            return None

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "SecurityConfig":
        import os

        e = env if env is not None else os.environ

        def _i(name: str, default: int) -> int:
            try:
                return int(e.get(name, "").strip()) if e.get(name, "").strip() else default
            except ValueError:
                return default

        allowed: set[str] = set()
        raw = e.get("TOLLGATE_ALLOWED_NPUBS", "")
        for item in raw.split(","):
            item = item.strip()
            if not item:
                continue
            # Accept bech32 npub, or a raw 64-char hex pubkey (forgiving).
            if item.startswith("npub1"):
                dec = cls._decode_npub(item)
                if dec:
                    allowed.add(dec)
            elif len(item) == 64:
                try:
                    bytes.fromhex(item)
                    allowed.add(item.lower())
                except ValueError:
                    pass
        return cls(
            allowed_pubkeys=allowed,
            max_event_age=_i("TOLLGATE_MAX_EVENT_AGE", 60),
            replay_cache_size=_i("TOLLGATE_REPLAY_CACHE_SIZE", 1000),
            replay_cache_ttl=_i("TOLLGATE_REPLAY_CACHE_TTL", 300),
            rate_per_pubkey_max=_i("TOLLGATE_RATE_PER_PUBKEY_MAX", 1),
            rate_per_pubkey_window=_i("TOLLGATE_RATE_PER_PUBKEY_WINDOW", 5),
            rate_global_max=_i("TOLLGATE_RATE_GLOBAL_MAX", 10),
            rate_global_window=_i("TOLLGATE_RATE_GLOBAL_WINDOW", 60),
            confirm_ttl=_i("TOLLGATE_CONFIRM_TTL", 60),
        )


# ===========================================================================
# Helpers — extract structured fields from a raw Nostr event dict.
# ===========================================================================
def extract_d_tag(event: Mapping[str, Any]) -> Optional[str]:
    for tag in event.get("tags", []) or []:
        if isinstance(tag, (list, tuple)) and len(tag) >= 2 and tag[0] == "d":
            return str(tag[1])
    return None


def extract_content(event: Mapping[str, Any]) -> dict:
    """Parse the ``content`` JSON; return ``{}`` on any failure (fail-closed)."""
    import json

    raw = event.get("content", "")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


def _is_command_event(event: Mapping[str, Any]) -> bool:
    try:
        return int(event.get("kind")) == COMMAND_KIND
    except (TypeError, ValueError):
        return False


# ===========================================================================
# SecurityGate — the single entry point NTD-1's CommandRouter calls.
# ===========================================================================
class SecurityGate:
    """Run every inbound check and return one :class:`GuardResult`.

    Usage (from NTD-1's router)::

        result = gate.check(event)
        if not result.allowed:
            await publisher.publish_response(result.response, event)
            return
        # ... route to the command handler ...
    """

    def __init__(self, config: Optional[SecurityConfig] = None, *, clock=time.time) -> None:
        self.config = config or SecurityConfig()
        c = self.config
        self._replay = ReplayGuard(
            max_event_age=c.max_event_age,
            cache_size=c.replay_cache_size,
            cache_ttl=c.replay_cache_ttl,
            clock=clock,
        )
        self._rate = RateLimiter(
            per_pubkey_max=c.rate_per_pubkey_max,
            per_pubkey_window=c.rate_per_pubkey_window,
            global_max=c.rate_global_max,
            global_window=c.rate_global_window,
            clock=clock,
        )
        self._confirm = ConfirmationManager(ttl=c.confirm_ttl, clock=clock)
        self._clock = clock

    # -- individual checks, exposed for unit testing ------------------------
    def check_signature(self, event: Mapping[str, Any]) -> GuardResult:
        if verify_event_signature(event):
            return GuardResult.allow()
        return GuardResult.deny(REASON_BAD_SIGNATURE, "event signature/id verification failed")

    def check_authorization(self, event: Mapping[str, Any]) -> GuardResult:
        pubkey = str(event.get("pubkey", "")).lower()
        if pubkey and pubkey in self.config.allowed_pubkeys:
            return GuardResult.allow()
        return GuardResult.deny(REASON_UNAUTHORIZED, f"pubkey {pubkey[:16]}… not in allowlist")

    # -- full pipeline ------------------------------------------------------
    def check(self, event: Mapping[str, Any], *, now: Optional[float] = None) -> GuardResult:
        """Full ordered check. Returns a deny on the first failing stage.

        Stage order (cheapest-to-detect first): kind → signature → authorization
        → freshness/replay → rate-limit → confirmation. Confirmation is still
        the *last* gate that can block execution, but its token-validity is
        *peeked* before the rate limiter so that the confirming second half of a
        handshake is exempt from the per-pubkey window (the issuing first half
        already paid that budget). No token is ever issued for an event that
        failed an earlier gate, and no token is consumed for one that later
        fails the rate limiter.
        """
        if not _is_command_event(event):
            return GuardResult.deny(REASON_MALFORMED, f"expected kind {COMMAND_KIND} command event")

        for stage in (self.check_signature, self.check_authorization):
            r = stage(event)
            if not r.allowed:
                log.info("deny %s: %s", r.reason, r.message)
                return r

        r = self._replay.check(event, now=now)
        if not r.allowed:
            log.info("deny %s: %s", r.reason, r.message)
            return r

        pubkey = str(event["pubkey"]).lower()
        d_tag = extract_d_tag(event)
        destructive = d_tag in DESTRUCTIVE_DTAGS

        # Peek confirmation validity up-front (read-only — no consumption yet).
        # A valid token marks this as the completion half of a handshake and
        # earns an exemption from the per-pubkey rate window.
        confirm_token: Optional[str] = None
        is_completion = False
        if destructive:
            content = extract_content(event)
            raw_token = content.get("confirm_token")
            confirm_token = raw_token if isinstance(raw_token, str) and raw_token else None
            is_completion = self._confirm.is_valid(pubkey, d_tag, confirm_token, now=now)

        r = self._rate.check(pubkey, now=now, exempt_per_pubkey=is_completion)
        if not r.allowed:
            log.info("deny %s: %s", r.reason, r.message)
            return r

        # Confirmation is the final gate. For destructive d-tags only — and only
        # after every other gate has passed, so no token is issued for a request
        # that is unauthorized, stale, or replayed.
        if destructive:
            if is_completion:
                # Rate limiter passed — safe to burn the single-use token now.
                self._confirm.consume(confirm_token)
                return GuardResult.allow()
            r = self._confirm.issue(pubkey, d_tag, now=now)
            log.info("confirm-required %s token=%s", d_tag, r.confirm_token)
            return r

        return GuardResult.allow()


__all__ = [
    "DESTRUCTIVE_DTAGS",
    "REASON_OK",
    "REASON_BAD_SIGNATURE",
    "REASON_UNAUTHORIZED",
    "REASON_STALE",
    "REASON_REPLAY",
    "REASON_RATE_PUBKEY",
    "REASON_RATE_GLOBAL",
    "REASON_CONFIRM_REQUIRED",
    "REASON_CONFIRM_BAD",
    "REASON_MALFORMED",
    "GuardResult",
    "ReplayGuard",
    "RateLimiter",
    "ConfirmationManager",
    "SecurityConfig",
    "SecurityGate",
    "verify_event_signature",
    "extract_d_tag",
    "extract_content",
]
