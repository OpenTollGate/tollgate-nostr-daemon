"""Nostr event signing for ``tollgate-nostrd``.

Faithful adaptation of the contextvm-anker-solix signing flow
(``contextvm-anker-solix/daemon/nostr_event.py``) — per ``AGENTS.md``:
"Never reinvent Nostr signing. Reuse the ``sign_event`` / Schnorr-BIP340 flow
from the contextvm daemon."

Ownership note
--------------
This module is a *shared foundation*: every event the daemon emits (telemetry
*and* command responses) must be Schnorr/BIP-340 signed, so the signing helpers
live here. **NTD-1 owns the canonical version of this file**; this copy is
provided by NTD-2 so the telemetry publish path is runnable and end-to-end
testable today. If NTD-1 lands a richer version, reconcile here — the public
API (``sign_event``, ``create_event``, ``create_telemetry_event``,
``create_response_event``) is the contract.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, List, Mapping, Optional, Sequence

from bech32 import bech32_decode, bech32_encode, convertbits
from coincurve import PrivateKey

from .cli_types import COMMAND_KIND, RESPONSE_KIND, TELEMETRY_DTAG


def _xonly_pubkey(sk: PrivateKey) -> bytes:
    """Return the 32-byte x-only (BIP-340) pubkey for a private key.

    ``PublicKey.format(compressed=False)`` is the 65-byte SEC1 uncompressed
    encoding ``0x04 || X(32) || Y(32)``. NIP-01 / BIP-340 want just ``X`` (32
    bytes / 64 hex) — the ``Y`` parity is folded into the Schnorr signature, not
    the pubkey. Slicing ``[1:]`` would wrongly keep ``X || Y`` (64 bytes / 128
    hex) and every conformant relay would reject the event.
    """
    return sk.public_key.format(compressed=False)[1:33]


# ---------------------------------------------------------------------------
# bech32 (nsec/npub) ↔ 32-byte secret
# ---------------------------------------------------------------------------
def decode_nsec(nsec_str: str) -> bytes:
    """Decode a bech32 ``nsec`` to its 32-byte scalar."""
    hrp, data = bech32_decode(nsec_str)
    if hrp != "nsec" or data is None:
        raise ValueError("invalid nsec (expected bech32 hrp 'nsec')")
    return bytes(convertbits(data, 5, 8, False))


def encode_npub(pubkey_bytes: bytes) -> str:
    """Encode a 32-byte x-only pubkey as a bech32 ``npub``."""
    return bech32_encode("npub", convertbits(pubkey_bytes, 8, 5))


def get_pubkey(nsec_str: str) -> str:
    """Derive the hex x-only pubkey for a given ``nsec``."""
    return _xonly_pubkey(PrivateKey(decode_nsec(nsec_str))).hex()


def get_npub(nsec_str: str) -> str:
    """Derive the bech32 ``npub`` for a given ``nsec``."""
    return encode_npub(_xonly_pubkey(PrivateKey(decode_nsec(nsec_str))))


# ---------------------------------------------------------------------------
# Core signing — Schnorr/BIP-340 over the canonical NIP-01 event serialization.
# ---------------------------------------------------------------------------
def serialize_event(evt: Mapping[str, Any]) -> str:
    """Canonical JSON used for the event id hash (NIP-01)."""
    return json.dumps(
        [0, evt["pubkey"], evt["created_at"], evt["kind"], evt["tags"], evt["content"]],
        separators=(",", ":"),
    )


def sign_event(evt: dict, nsec_str: str) -> dict:
    """Attach ``pubkey``/``id``/``sig`` to ``evt`` in place and return it."""
    sk = PrivateKey(decode_nsec(nsec_str))
    evt["pubkey"] = _xonly_pubkey(sk).hex()
    serialized = serialize_event(evt)
    evt["id"] = hashlib.sha256(serialized.encode()).hexdigest()
    evt["sig"] = sk.sign_schnorr(bytes.fromhex(evt["id"])).hex()
    return evt


def create_event(
    kind: int,
    content: str,
    tags: Sequence[Sequence[str]],
    nsec_str: str,
    created_at: Optional[int] = None,
) -> dict:
    """Build + sign a Nostr event."""
    evt: dict = {
        "kind": kind,
        "content": content,
        "tags": [list(t) for t in tags],
        "created_at": int(created_at if created_at is not None else time.time()),
    }
    return sign_event(evt, nsec_str)


# ---------------------------------------------------------------------------
# Convenience builders for the two event shapes this daemon emits.
# ---------------------------------------------------------------------------
def create_telemetry_event(
    content: str, nsec_str: str, d_tag: str = TELEMETRY_DTAG
) -> dict:
    """``kind:31998`` parameterized-replaceable telemetry event.

    ``d`` = ``tollgate-telemetry``; ``t`` = ``tollgate-telemetry`` (topic tag,
    matching ``docs/protocol.md``).
    """
    return create_event(
        RESPONSE_KIND,
        content,
        [["d", d_tag], ["t", "tollgate-telemetry"]],
        nsec_str,
    )


def create_response_event(
    content: str,
    nsec_str: str,
    command_d_tag: str,
    request_event_id: str = "",
    requester_npub_hex: str = "",
) -> dict:
    """``kind:31998`` command-response event.

    ``d`` = ``tollgate-response-<command>``; optional ``e`` correlates to the
    source command event id, optional ``p`` is the requester pubkey hint.
    """
    tags: List[List[str]] = [["d", f"tollgate-response-{command_d_tag}"]]
    if request_event_id:
        tags.append(["e", request_event_id])
    if requester_npub_hex:
        tags.append(["p", requester_npub_hex])
    return create_event(RESPONSE_KIND, content, tags, nsec_str)
