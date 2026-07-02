"""Shared test doubles for NTD-1's NostrClient / UnixSocketBridge.

Importable as ``from fakes import ...`` (pytest prepend-mode puts ``tests/`` on
``sys.path``). These stand in for NTD-1 so NTD-2 modules can be exercised
without relays or the Go service.
"""

from __future__ import annotations

import asyncio
import functools
import secrets
from typing import Mapping, Optional, Sequence

from bech32 import bech32_encode, convertbits
from coincurve import PrivateKey  # noqa: F401  (kept to assert dep present)

from daemon.cli_types import CLIResponse


def async_test(coro):
    """Run an ``async def`` test under ``asyncio.run`` — no pytest-asyncio needed.

    Keeps the daemon's test deps to stdlib + the runtime requirements
    (AGENTS.md: "stdlib + websockets + coincurve + bech32 + pyyaml only").
    """

    @functools.wraps(coro)
    def _wrapper(*args, **kwargs):
        return asyncio.run(coro(*args, **kwargs))

    return _wrapper


def make_nsec() -> str:
    """Generate a fresh throwaway bech32 nsec for tests (never committed)."""
    sk = secrets.token_bytes(32)
    return bech32_encode("nsec", convertbits(sk, 8, 5))


class FakeNostrClient:
    """Records published events; optionally signs them with a real nsec.

    Satisfies ``daemon.cli_types.NostrPublisher``. With ``sign=True`` it runs the
    real Schnorr/BIP-340 ``sign_event`` — proving the telemetry → signed Nostr
    event path without contacting a relay.
    """

    def __init__(self, *, nsec: Optional[str] = None, sign: bool = False) -> None:
        self.nsec = nsec
        self.sign = sign
        self.published: list[dict] = []

    async def publish(self, event: Mapping) -> int:
        ev = dict(event)
        if self.sign and self.nsec:
            from daemon.nostr_event import sign_event

            ev = sign_event(ev, self.nsec)
        self.published.append(ev)
        return 1


class FakeBridge:
    """Scriptable stand-in for NTD-1's UnixSocketBridge.

    ``responses`` maps ``command`` → a :class:`CLIResponse` or a callable
    ``(args:list) -> CLIResponse``. Unconfigured commands return a loud failure
    rather than silently empty data.
    """

    def __init__(self, responses: Optional[Mapping[str, object]] = None) -> None:
        self.responses = dict(responses or {})
        self.calls: list[tuple[str, tuple, dict]] = []

    async def request(
        self,
        command: str,
        args: Sequence[str] = (),
        flags: Optional[Mapping[str, str]] = None,
    ) -> CLIResponse:
        self.calls.append((command, tuple(args), dict(flags or {})))
        handler = self.responses.get(command, "missing")
        if handler == "missing":
            return CLIResponse.fail(error=f"no fake response for command={command!r}")
        if callable(handler):
            return handler(list(args))
        assert isinstance(handler, CLIResponse)
        return handler
