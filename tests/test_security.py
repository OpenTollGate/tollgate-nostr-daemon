"""Unit tests for daemon.security (NTD-3).

Covers every check the gate performs and proves two security-critical
properties beyond happy-path coverage:

* **Signature correctness** — the pure-Python BIP-340 fallback agrees with
  coincurve (libsecp256k1) across many random signatures, and matches the
  official BIP-340 test vector #0 independently of coincurve.
* **Fail-closed ordering** — a destructive event that is *also* stale is
  rejected as stale, never as confirmation-required (no token leaks for
  requests that failed an earlier gate).
"""

from __future__ import annotations

import json
import secrets

import pytest

from daemon.cli_types import CLIResponse, COMMAND_KIND
from daemon.nostr_event import sign_event, get_pubkey
from daemon.security import (
    DESTRUCTIVE_DTAGS,
    REASON_BAD_SIGNATURE,
    REASON_CONFIRM_REQUIRED,
    REASON_MALFORMED,
    REASON_OK,
    REASON_RATE_GLOBAL,
    REASON_RATE_PUBKEY,
    REASON_REPLAY,
    REASON_STALE,
    REASON_UNAUTHORIZED,
    ConfirmationManager,
    GuardResult,
    RateLimiter,
    ReplayGuard,
    SecurityConfig,
    SecurityGate,
    extract_content,
    extract_d_tag,
    verify_event_signature,
)
from daemon.security import _py_verify_schnorr  # noqa: F401 (fallback path)

from fakes import make_nsec

# Try the coincurve reference; if absent, cross-validation tests skip (the
# pure-Python path still gets the official-vector check below).
try:
    from coincurve import PublicKeyXOnly

    _HAS_CC = True
except Exception:  # pragma: no cover
    _HAS_CC = False

NOW = 1_782_912_600


# ---------------------------------------------------------------------------
# Event-building helpers
# ---------------------------------------------------------------------------
def _evt(nsec: str, *, d_tag="tollgate-status", content=None, created_at=NOW, kind=COMMAND_KIND):
    e = {
        "kind": kind,
        "content": json.dumps(content if content is not None else {"args": ["status"]}),
        "tags": [["d", d_tag], ["t", "tollgate-control"]],
        "created_at": int(created_at),
    }
    sign_event(e, nsec)
    return e


def _drain(nsec: str, *, created_at, confirm=False, token=None):
    body = {"args": ["drain", "cashu"]}
    if confirm:
        body["confirm"] = True
    if token:
        body["confirm_token"] = token
    return _evt(nsec, d_tag="tollgate-wallet-drain", content=body, created_at=created_at)


@pytest.fixture
def op_nsec() -> str:
    return make_nsec()


@pytest.fixture
def op_hex(op_nsec) -> str:
    return get_pubkey(op_nsec)


@pytest.fixture
def gate(op_hex):
    """A gate allowing the operator pubkey, with a controllable clock."""
    box = {"t": float(NOW)}
    cfg = SecurityConfig(allowed_pubkeys={op_hex})
    g = SecurityGate(cfg, clock=lambda: box["t"])
    g._now = box  # type: ignore[attr-defined]  (test handle to advance time)
    return g


def _advance(gate, dt):
    gate._now["t"] += dt  # type: ignore[attr-defined]


# ===========================================================================
# Signature verification
# ===========================================================================
class TestSignature:
    def test_valid_event_verifies(self, op_nsec):
        assert verify_event_signature(_evt(op_nsec)) is True

    def test_tampered_content_fails(self, op_nsec):
        e = _evt(op_nsec)
        e["content"] = json.dumps({"args": ["drain", "cashu"]})  # body changed, sig now stale
        assert verify_event_signature(e) is False

    def test_wrong_pubkey_fails(self, op_nsec):
        e = _evt(op_nsec)
        other = get_pubkey(make_nsec())
        e["pubkey"] = other  # sig was made by op_nsec, not `other`
        assert verify_event_signature(e) is False

    def test_bad_id_not_matching_body_fails(self, op_nsec):
        """An attacker can't re-sign a tampered payload under a fresh valid id
        and have the gate accept it: the id must bind the body honestly."""
        e = _evt(op_nsec)
        import hashlib
        from daemon.nostr_event import serialize_event

        e["content"] = json.dumps({"args": ["evil"]})
        # recompute an *honest* id for the tampered body, but leave the OLD sig
        e["id"] = hashlib.sha256(serialize_event(e).encode()).hexdigest()
        assert verify_event_signature(e) is False  # sig no longer matches id

    @pytest.mark.parametrize("bad", [
        {},  # missing fields
        {"id": "x", "pubkey": "y", "sig": "z", "kind": 31999, "created_at": 1, "tags": [], "content": ""},  # bad hex
        {"id": "ab", "pubkey": "cd", "sig": "ef", "kind": 31999, "created_at": 1, "tags": [], "content": ""},  # short
    ])
    def test_malformed_events_return_false(self, bad):
        assert verify_event_signature(bad) is False

    def test_wrong_length_hex_returns_false(self, op_nsec):
        e = _evt(op_nsec)
        e["sig"] = "00" * 10  # 20 bytes, not 64
        assert verify_event_signature(e) is False


# ===========================================================================
# Pure-Python BIP-340 fallback correctness
# ===========================================================================
class TestBip340Fallback:
    # Official BIP-340 test vector index 0 (valid) — independent of coincurve.
    V0_PK = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    V0_MSG = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    V0_SIG = bytes.fromhex(
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
    )

    def test_official_vector_valid(self):
        assert _py_verify_schnorr(self.V0_PK, self.V0_SIG, self.V0_MSG) is True

    def test_official_vector_tampered_sig_invalid(self):
        bad = self.V0_SIG[:-1] + bytes([self.V0_SIG[-1] ^ 0xFF])
        assert _py_verify_schnorr(self.V0_PK, bad, self.V0_MSG) is False

    def test_official_vector_wrong_pubkey_invalid(self):
        other = bytes.fromhex(get_pubkey(make_nsec()))
        assert _py_verify_schnorr(other, self.V0_SIG, self.V0_MSG) is False

    @pytest.mark.skipif(not _HAS_CC, reason="coincurve not installed; cross-check unavailable")
    def test_cross_validation_random(self):
        """Pure-Python fallback must agree with coincurve on 60 random sigs."""
        from coincurve import PrivateKey

        for _ in range(60):
            sk = PrivateKey(secrets.token_bytes(32))
            msg = secrets.token_bytes(32)
            sig = sk.sign_schnorr(msg)
            pk = sk.public_key.format(compressed=False)[1:33]
            cc = PublicKeyXOnly(pk).verify(sig, msg)
            py = _py_verify_schnorr(pk, sig, msg)
            assert cc is py is True, (cc, py)

    @pytest.mark.skipif(not _HAS_CC, reason="coincurve not installed")
    def test_cross_validation_tampered(self):
        """Both paths reject a flipped signature byte."""
        from coincurve import PrivateKey

        sk = PrivateKey(secrets.token_bytes(32))
        msg = secrets.token_bytes(32)
        sig = sk.sign_schnorr(msg)
        pk = sk.public_key.format(compressed=False)[1:33]
        bad = sig[:-1] + bytes([sig[-1] ^ 1])
        assert PublicKeyXOnly(pk).verify(bad, msg) is False
        assert _py_verify_schnorr(pk, bad, msg) is False


# ===========================================================================
# Replay / freshness guard
# ===========================================================================
class TestReplayGuard:
    def _g(self):
        box = {"t": float(NOW)}
        g = ReplayGuard(max_event_age=60, cache_size=3, cache_ttl=300, clock=lambda: box["t"])
        g._box = box  # type: ignore[attr-defined]
        return g

    def test_fresh_event_passes(self, op_nsec):
        g = self._g()
        assert g.check(_evt(op_nsec, created_at=NOW + 5)).allowed is True

    def test_stale_event_rejected(self, op_nsec):
        g = self._g()
        r = g.check(_evt(op_nsec, created_at=NOW - 120))
        assert r.allowed is False and r.reason == REASON_STALE

    def test_future_event_rejected(self, op_nsec):
        g = self._g()
        r = g.check(_evt(op_nsec, created_at=NOW + 120))
        assert r.allowed is False and r.reason == REASON_STALE

    def test_boundary_at_max_age_passes(self, op_nsec):
        g = self._g()
        assert g.check(_evt(op_nsec, created_at=NOW - 60)).allowed is True  # exactly ±60

    def test_high_water_rejects_non_increasing(self, op_nsec):
        """A second event with created_at <= the first is a replay."""
        g = self._g()
        assert g.check(_evt(op_nsec, created_at=NOW + 10)).allowed is True
        r = g.check(_evt(op_nsec, created_at=NOW + 10))  # equal -> reject
        assert r.allowed is False and r.reason == REASON_REPLAY
        r = g.check(_evt(op_nsec, created_at=NOW + 5))  # older -> reject
        assert r.allowed is False and r.reason == REASON_REPLAY

    def test_high_water_allows_strictly_newer(self, op_nsec):
        g = self._g()
        assert g.check(_evt(op_nsec, created_at=NOW + 10)).allowed is True
        # NEWER id (re-signed) — but event id is derived from created_at so it differs
        assert g.check(_evt(op_nsec, created_at=NOW + 20)).allowed is True

    def test_duplicate_event_id_within_ttl_rejected(self, op_nsec):
        """Exact byte-for-byte re-send is rejected even though created_at
        advances (the high-water check would pass) — because the *id* is seen."""
        g = self._g()
        e = _evt(op_nsec, created_at=NOW + 10)
        assert g.check(e).allowed is True
        # bump created_at so high-water passes, but reuse the SAME id+sig
        dup = dict(e)
        dup["created_at"] = NOW + 30  # would pass high-water...
        # but we force the same id (simulating a literal re-send that didn't re-sign)
        r = g.check(dup)
        assert r.allowed is False and r.reason == REASON_REPLAY

    def test_lru_eviction_at_capacity(self, op_nsec):
        """cache_size=3: the 4th distinct id evicts the oldest, which becomes
        acceptable again ONLY if it is also newer than high-water."""
        g = self._g()
        op = get_pubkey(op_nsec)
        for i in range(3):
            assert g.check(_evt(op_nsec, created_at=NOW + 1 + i)).allowed is True
        assert len(g._seen) == 3
        # 4th distinct id evicts the oldest entry
        g.check(_evt(op_nsec, created_at=NOW + 10))
        assert len(g._seen) == 3  # capacity held

    def test_malformed_event_denied(self):
        g = self._g()
        r = g.check({"pubkey": "ab", "id": "cd"})  # no created_at
        assert r.allowed is False and r.reason == REASON_MALFORMED


# ===========================================================================
# Rate limiter
# ===========================================================================
class TestRateLimiter:
    def _g(self):
        box = {"t": float(NOW)}
        g = RateLimiter(per_pubkey_max=1, per_pubkey_window=5, global_max=10, global_window=60, clock=lambda: box["t"])
        g._box = box  # type: ignore[attr-defined]
        return g

    def test_per_pubkey_first_allowed_second_blocked(self):
        g = self._g()
        assert g.check("pk1").allowed is True
        r = g.check("pk1")
        assert r.allowed is False and r.reason == REASON_RATE_PUBKEY

    def test_per_pubkey_allows_after_window(self):
        g = self._g()
        g.check("pk1")
        g._box["t"] += 6  # type: ignore[attr-defined]  # past the 5s window
        assert g.check("pk1").allowed is True

    def test_different_pubkeys_independent_budgets(self):
        g = self._g()
        assert g.check("pk1").allowed is True
        assert g.check("pk2").allowed is True  # separate per-pubkey budget

    def test_global_limit_blocks_across_pubkeys(self):
        g = self._g()
        # global_max=10: 10 distinct pubkeys exhaust the global window.
        for i in range(10):
            assert g.check(f"pk{i}").allowed is True
        r = g.check("pk_new")
        assert r.allowed is False and r.reason == REASON_RATE_GLOBAL

    def test_global_allows_after_window(self):
        g = self._g()
        for i in range(10):
            g.check(f"pk{i}")
        assert g.check("pkX").allowed is False
        g._box["t"] += 61  # type: ignore[attr-defined]
        assert g.check("pkX").allowed is True


# ===========================================================================
# Confirmation manager
# ===========================================================================
class TestConfirmation:
    def _m(self):
        box = {"t": float(NOW)}
        m = ConfirmationManager(ttl=60, clock=lambda: box["t"])
        m._box = box  # type: ignore[attr-defined]
        return m

    def test_first_request_issues_token(self):
        m = self._m()
        r = m.require("pk", "tollgate-wallet-drain", None)
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED
        assert r.confirm_token and len(r.confirm_token) == 32
        assert r.response.data["confirm_token"] == r.confirm_token

    def test_valid_token_allows(self):
        m = self._m()
        tok = m.require("pk", "tollgate-wallet-drain", None).confirm_token
        r = m.require("pk", "tollgate-wallet-drain", tok)
        assert r.allowed is True

    def test_token_is_single_use(self):
        m = self._m()
        tok = m.require("pk", "tollgate-wallet-drain", None).confirm_token
        assert m.require("pk", "tollgate-wallet-drain", tok).allowed is True
        r = m.require("pk", "tollgate-wallet-drain", tok)
        assert r.allowed is False  # consumed -> re-issued

    def test_token_binds_pubkey(self):
        m = self._m()
        tok = m.require("pkA", "tollgate-wallet-drain", None).confirm_token
        r = m.require("pkB", "tollgate-wallet-drain", tok)
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED

    def test_token_binds_dtag(self):
        m = self._m()
        tok = m.require("pk", "tollgate-wallet-drain", None).confirm_token
        r = m.require("pk", "tollgate-config-save", tok)
        assert r.allowed is False  # can't pivot token to a different destructive op

    def test_expired_token_rejected(self):
        m = self._m()
        tok = m.require("pk", "tollgate-wallet-drain", None).confirm_token
        m._box["t"] += 61  # type: ignore[attr-defined]  # past ttl
        r = m.require("pk", "tollgate-wallet-drain", tok)
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED

    def test_is_valid_does_not_consume_token(self):
        """The is_valid/consume split is what lets SecurityGate avoid burning a
        token on a request that later fails rate limiting: peeking validity must
        be idempotent, and only consume() actually spends the single-use token."""
        m = self._m()
        tok = m.issue("pk", "tollgate-wallet-drain").confirm_token
        # peek is repeatable and never spends the token
        assert m.is_valid("pk", "tollgate-wallet-drain", tok) is True
        assert m.is_valid("pk", "tollgate-wallet-drain", tok) is True
        # a wrong binding does not consume either
        assert m.is_valid("pkB", "tollgate-wallet-drain", tok) is False
        assert m.is_valid("pk", "tollgate-wallet-drain", tok) is True
        # consume spends it once
        assert m.consume(tok) is True
        assert m.consume(tok) is False  # already gone
        assert m.is_valid("pk", "tollgate-wallet-drain", tok) is False


# ===========================================================================
# SecurityGate — integration + ordering
# ===========================================================================
class TestSecurityGate:
    def test_valid_non_destructive_allowed(self, gate, op_nsec):
        assert gate.check(_evt(op_nsec, created_at=NOW + 1)).allowed is True

    def test_wrong_kind_denied(self, gate, op_nsec):
        e = _evt(op_nsec, created_at=NOW + 1, kind=31998)
        r = gate.check(e)
        assert r.allowed is False and r.reason == REASON_MALFORMED

    def test_bad_signature_denied_before_authz(self, gate, op_nsec):
        e = _evt(op_nsec, created_at=NOW + 1)
        e["sig"] = "00" * 64  # valid-length but wrong sig
        r = gate.check(e)
        assert r.allowed is False and r.reason == REASON_BAD_SIGNATURE

    def test_unauthorized_pubkey_denied(self, gate):
        rogue = make_nsec()
        e = _evt(rogue, created_at=NOW + 1)  # not in allowlist
        r = gate.check(e)
        assert r.allowed is False and r.reason == REASON_UNAUTHORIZED

    def test_stale_denied(self, gate, op_nsec):
        r = gate.check(_evt(op_nsec, created_at=NOW - 120))
        assert r.allowed is False and r.reason == REASON_STALE

    def test_replay_denied(self, gate, op_nsec):
        assert gate.check(_evt(op_nsec, created_at=NOW + 1)).allowed is True
        r = gate.check(_evt(op_nsec, created_at=NOW + 1))  # same ts
        assert r.allowed is False and r.reason == REASON_REPLAY

    def test_rate_limited_denied(self, gate, op_nsec):
        _advance(gate, 1)
        assert gate.check(_evt(op_nsec, created_at=NOW + 1)).allowed is True
        _advance(gate, 1)  # only 2s apart, per-pubkey window is 5s
        r = gate.check(_evt(op_nsec, created_at=NOW + 2))
        assert r.allowed is False and r.reason == REASON_RATE_PUBKEY

    def test_destructive_requires_confirmation(self, gate, op_nsec):
        _advance(gate, 1)
        r = gate.check(_drain(op_nsec, created_at=NOW + 1))
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED
        assert r.confirm_token

    def test_destructive_full_handshake(self, gate, op_nsec):
        _advance(gate, 1)
        tok = gate.check(_drain(op_nsec, created_at=NOW + 1)).confirm_token
        _advance(gate, 1)
        r = gate.check(_drain(op_nsec, created_at=NOW + 2, confirm=True, token=tok))
        assert r.allowed is True and r.reason == REASON_OK

    def test_destructive_flood_is_rate_limited(self, gate, op_nsec):
        """Security property: the per-pubkey rate window still throttles a flood
        of destructive requests that never complete the handshake. The completion
        exemption must not open a token-spam loophole."""
        _advance(gate, 1)
        assert gate.check(_drain(op_nsec, created_at=NOW + 1)).reason == REASON_CONFIRM_REQUIRED
        _advance(gate, 1)  # only 2s apart — still inside the 5s per-pubkey window
        r = gate.check(_drain(op_nsec, created_at=NOW + 2))  # second issue attempt
        assert r.allowed is False
        assert r.reason == REASON_RATE_PUBKEY  # throttled, NOT another token issue

    def test_destructive_bad_token_reissues(self, gate, op_nsec):
        _advance(gate, 1)
        r = gate.check(_drain(op_nsec, created_at=NOW + 1, confirm=True, token="deadbeef"))
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED

    def test_confirm_without_token_reissues(self, gate, op_nsec):
        """confirm:true but no token -> still needs a valid token."""
        _advance(gate, 1)
        r = gate.check(_drain(op_nsec, created_at=NOW + 1, confirm=True, token=None))
        assert r.allowed is False and r.reason == REASON_CONFIRM_REQUIRED

    def test_stale_destructive_is_stale_not_confirm(self, gate, op_nsec):
        """Ordering proof: a destructive event that is also stale must be
        rejected as STALE, never leak a confirmation token."""
        r = gate.check(_drain(op_nsec, created_at=NOW - 200))
        assert r.reason == REASON_STALE
        assert r.confirm_token is None

    def test_unauthorized_destructive_is_unauthorized(self, gate):
        rogue = make_nsec()
        r = gate.check(_drain(rogue, created_at=NOW + 1))
        assert r.reason == REASON_UNAUTHORIZED  # no token issued for rogue

    def test_deny_response_is_publishable_cliresponse(self, gate, op_nsec):
        r = gate.check(_evt(op_nsec, created_at=NOW - 200))
        assert isinstance(r.response, CLIResponse)
        assert r.response.success is False
        assert r.response.error == REASON_STALE

    @pytest.mark.parametrize("dtag", sorted(DESTRUCTIVE_DTAGS))
    def test_all_destructive_tags_require_confirm(self, gate, op_nsec, dtag):
        _advance(gate, 1)
        e = _evt(op_nsec, d_tag=dtag, content={"args": []}, created_at=NOW + 1)
        r = gate.check(e)
        assert r.reason == REASON_CONFIRM_REQUIRED


# ===========================================================================
# Config + extractors
# ===========================================================================
class TestConfig:
    def test_from_env_parses_npub(self):
        nsec = make_nsec()
        from daemon.nostr_event import get_npub

        npub = get_npub(nsec)
        hexpk = get_pubkey(nsec)
        cfg = SecurityConfig.from_env({"TOLLGATE_ALLOWED_NPUBS": npub})
        assert hexpk in cfg.allowed_pubkeys

    def test_from_env_parses_hex_pubkey(self):
        hexpk = get_pubkey(make_nsec())
        cfg = SecurityConfig.from_env({"TOLLGATE_ALLOWED_NPUBS": hexpk})
        assert hexpk in cfg.allowed_pubkeys

    def test_from_env_multiple(self):
        a = get_pubkey(make_nsec())
        b = get_pubkey(make_nsec())
        cfg = SecurityConfig.from_env({"TOLLGATE_ALLOWED_NPUBS": f"{a},{b}"})
        assert {a, b} <= cfg.allowed_pubkeys

    def test_from_env_ints_and_defaults(self):
        cfg = SecurityConfig.from_env({
            "TOLLGATE_MAX_EVENT_AGE": "90",
            "TOLLGATE_RATE_GLOBAL_MAX": "5",
        })
        assert cfg.max_event_age == 90
        assert cfg.rate_global_max == 5
        assert cfg.rate_per_pubkey_max == 1  # default preserved

    def test_from_env_bad_int_falls_back(self):
        cfg = SecurityConfig.from_env({"TOLLGATE_MAX_EVENT_AGE": "notanint"})
        assert cfg.max_event_age == 60  # default

    def test_defaults_match_task_spec(self):
        cfg = SecurityConfig()
        assert cfg.max_event_age == 60        # ±60s window
        assert cfg.replay_cache_size == 1000  # 1000-entry LRU
        assert cfg.replay_cache_ttl == 300    # 5 min TTL
        assert (cfg.rate_per_pubkey_max, cfg.rate_per_pubkey_window) == (1, 5)
        assert (cfg.rate_global_max, cfg.rate_global_window) == (10, 60)


class TestExtractors:
    def test_extract_d_tag(self):
        assert extract_d_tag({"tags": [["d", "tollgate-status"], ["t", "x"]]}) == "tollgate-status"

    def test_extract_d_tag_missing(self):
        assert extract_d_tag({"tags": [["t", "x"]]}) is None

    def test_extract_content_json(self):
        assert extract_content({"content": '{"confirm": true}'}) == {"confirm": True}

    def test_extract_content_malformed_returns_empty(self):
        assert extract_content({"content": "not json"}) == {}

    def test_extract_content_empty(self):
        assert extract_content({}) == {}
