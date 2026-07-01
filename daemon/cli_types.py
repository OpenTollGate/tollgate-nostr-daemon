"""Shared wire types and dependency seams for ``tollgate-nostrd``.

These mirror the Go structs in ``tollgate-module-basic-go/src/cli/types.go`` exactly,
because they are the newline-delimited JSON spoken over ``/var/run/tollgate.sock``
(mode ``0660``). See ``docs/protocol.md`` for the authoritative wire contract.

The two ``Protocol`` classes (:class:`NostrPublisher`, :class:`BridgeRequester`)
decouple NTD-2 (telemetry + service commands) from NTD-1's ``NostrClient`` and
``UnixSocketBridge``, which are not yet implemented. NTD-1's real classes will
satisfy these Protocols; NTD-2's tests use fakes.
"""

from __future__ import annotations

from types import MappingProxyType
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Protocol, Sequence

# A frozen empty mapping, safe as a default argument.
_EMPTY_FLAGS: Mapping[str, str] = MappingProxyType({})

# ---------------------------------------------------------------------------
# Defaults — kept in sync with .env.example. Single source of truth for NTD-2.
# ---------------------------------------------------------------------------
DEFAULT_SOCKET_PATH = "/var/run/tollgate.sock"
DEFAULT_SOCKET_TIMEOUT = 60.0
DEFAULT_TELEMETRY_INTERVAL = 30.0
TELEMETRY_DTAG = "tollgate-telemetry"
RESPONSE_KIND = 31998
COMMAND_KIND = 31999


def _utcnow() -> datetime:
    """tz-aware UTC now. Factored so tests can monkeypatch ``cli_types._utcnow``."""
    return datetime.now(timezone.utc)


def _parse_ts(value: Any) -> Optional[datetime]:
    """Best-effort parse of a Go ``time.Time`` JSON marshal (RFC3339) or epoch int.

    Go emits e.g. ``2026-07-01T12:00:00.123456789Z``. ``datetime.fromisoformat``
    (3.11+) accepts the ``Z`` suffix and most fractional precisions; we fall back
    to treating ``value`` as an epoch second count, then to ``None``.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(s)
        except ValueError:
            return None
    return None


def _isoformat(dt: Optional[datetime]) -> str:
    """RFC3339 string with trailing ``Z`` (matches Go ``time.Time`` JSON shape)."""
    if dt is None:
        dt = _utcnow()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Wire messages — mirror Go CLIMessage / CLIResponse (src/cli/types.go).
# ---------------------------------------------------------------------------
@dataclass
class CLIMessage:
    """A command sent *to* ``tollgate-wrt`` over the Unix socket.

    ``json:"command"`` / ``"args,omitempty"`` / ``"flags,omitempty"`` / ``"timestamp"``.
    """

    command: str
    args: Sequence[str] = field(default_factory=list)
    flags: Mapping[str, str] = field(default_factory=dict)
    timestamp: Optional[datetime] = None

    def __post_init__(self) -> None:
        if self.timestamp is None:
            self.timestamp = _utcnow()

    def to_dict(self) -> dict:
        out: dict = {
            "command": self.command,
            "timestamp": _isoformat(self.timestamp),
        }
        if self.args:
            out["args"] = list(self.args)
        if self.flags:
            out["flags"] = dict(self.flags)
        return out


@dataclass
class CLIResponse:
    """A response *from* ``tollgate-wrt`` (or synthesised by the daemon).

    Mirrors Go ``CLIResponse``: ``success``, ``message?``, ``data?``, ``error?``,
    ``progress?``, ``timestamp``. ``progress`` is set only on interim streaming
    frames (``upstream-connect``); terminal frames set ``success``/``message``.
    """

    success: bool = False
    message: str = ""
    data: Any = None
    error: str = ""
    progress: str = ""
    timestamp: Optional[datetime] = None

    def __post_init__(self) -> None:
        if self.timestamp is None:
            self.timestamp = _utcnow()

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "CLIResponse":
        return cls(
            success=bool(d.get("success", False)),
            message=d.get("message") or "",
            data=d.get("data"),
            error=d.get("error") or "",
            progress=d.get("progress") or "",
            timestamp=_parse_ts(d.get("timestamp")),
        )

    def to_dict(self) -> dict:
        out: dict = {
            "success": self.success,
            "timestamp": _isoformat(self.timestamp),
        }
        if self.message:
            out["message"] = self.message
        if self.data is not None:
            out["data"] = self.data
        if self.error:
            out["error"] = self.error
        if self.progress:
            out["progress"] = self.progress
        return out

    # Convenience constructors ------------------------------------------------
    @classmethod
    def ok(cls, message: str = "", data: Any = None) -> "CLIResponse":
        return cls(success=True, message=message, data=data)

    @classmethod
    def fail(cls, error: str, message: str = "") -> "CLIResponse":
        return cls(success=False, error=error, message=message)

    @classmethod
    def progress_frame(cls, step: str, detail: str) -> "CLIResponse":
        return cls(progress=f"{step} {detail}".strip())


# ---------------------------------------------------------------------------
# Dependency seams — NTD-1's real classes satisfy these; tests use fakes.
# ---------------------------------------------------------------------------
class NostrPublisher(Protocol):
    """Anything that can sign + broadcast a Nostr event to relays.

    Satisfied by NTD-1's ``NostrClient.publish``. The event dict is unsigned on
    entry; the publisher attaches ``pubkey``/``id``/``sig`` (Schnorr/BIP-340).
    """

    async def publish(self, event: Mapping[str, Any]) -> int:
        """Sign and broadcast; return the number of relays that accepted it."""
        ...


class BridgeRequester(Protocol):
    """Anything that can send a ``CLIMessage`` to ``tollgate-wrt`` and read the
    ``CLIResponse`` (or streaming frames) back over ``/var/run/tollgate.sock``.

    Satisfied by NTD-1's ``UnixSocketBridge.request``.
    """

    async def request(
        self,
        command: str,
        args: Sequence[str] = (),
        flags: Mapping[str, str] = _EMPTY_FLAGS,
    ) -> CLIResponse:
        ...
