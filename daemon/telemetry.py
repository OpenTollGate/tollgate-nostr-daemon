"""Periodic telemetry publisher for ``tollgate-nostrd`` (NTD-2).

Publishes a ``kind:31998`` parameterized-replaceable event with
``d = tollgate-telemetry`` every ``TOLLGATE_TELEMETRY_INTERVAL`` seconds
(default 30; ``0`` disables). The payload is a convenience digest that reuses
the live ``status`` command plus a wallet-balance snapshot, the active upstream
STA, and router-local system metrics (load average + procfs memory/uptime) —
see ``docs/protocol.md`` §Telemetry.

Design
------
- Depends on NTD-1's ``NostrClient`` and ``UnixSocketBridge`` only through the
  :class:`~daemon.cli_types.NostrPublisher` and
  :class:`~daemon.cli_types.BridgeRequester` Protocols. No real relay/socket
  code is imported here, so this module is fully unit-testable with fakes.
- Resilient: each data source is fetched independently; if one fails the rest
  are still published (a flaky wallet must not silence status). ``system``
  metrics never raise — they degrade to ``None`` when procfs is absent.
- Signing happens inside ``NostrClient.publish`` (it owns the daemon nsec); the
  telemetry event is handed over unsigned, exactly as contextvm's
  ``solixd._telemetry_publisher`` does.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any, Mapping, Optional, Sequence

from .cli_types import (
    DEFAULT_TELEMETRY_INTERVAL,
    RESPONSE_KIND,
    TELEMETRY_DTAG,
    CLIResponse,
    BridgeRequester,
    NostrPublisher,
    _utcnow,
    _isoformat,
)

log = logging.getLogger("tollgate.telemetry")


class TelemetryPublisher:
    """Publish ``kind:31998 d=tollgate-telemetry`` on a fixed cadence.

    Parameters
    ----------
    nostr:
        Anything satisfying :class:`NostrPublisher` (NTD-1's ``NostrClient``).
    bridge:
        Anything satisfying :class:`BridgeRequester` (NTD-1's
        ``UnixSocketBridge``). Telemetry calls ``status``, ``wallet balance``
        and ``upstream list-upstream`` through it.
    interval:
        Seconds between publishes. ``<= 0`` disables the loop (commands still
        work). Mirrors ``TOLLGATE_TELEMETRY_INTERVAL``.
    include_system:
        Collect local loadavg/mem/uptime (the NTD-2 constraint: no ``psutil``).
    """

    KIND = RESPONSE_KIND
    D_TAG = TELEMETRY_DTAG

    def __init__(
        self,
        nostr: NostrPublisher,
        bridge: BridgeRequester,
        *,
        interval: float = DEFAULT_TELEMETRY_INTERVAL,
        include_system: bool = True,
        clock=None,
    ) -> None:
        self.nostr = nostr
        self.bridge = bridge
        self.interval = float(interval)
        self.include_system = bool(include_system)
        self._clock = clock or _utcnow
        self._stop = asyncio.Event()
        self.last_payload: Optional[dict] = None
        self.last_event: Optional[dict] = None
        self.published_count = 0

    # ------------------------------------------------------------------ loop
    def stop(self) -> None:
        """Signal the run loop to exit after the current cycle."""
        self._stop.set()

    async def run(self) -> None:
        """Publish forever (or until :meth:`stop`) at ``self.interval``.

        A disabled publisher (``interval <= 0``) returns immediately — matches
        ``.env.example`` ("Set to 0 to disable periodic telemetry").
        """
        if self.interval <= 0:
            log.info("telemetry disabled (interval=%s)", self.interval)
            return
        log.info("telemetry publisher starting (interval=%ss)", self.interval)
        # First publish immediately so a freshly-started daemon reports without
        # waiting a full interval; then pace on the cadence.
        while not self._stop.is_set():
            await self._cycle_once()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval)
            except asyncio.TimeoutError:
                pass
        log.info("telemetry publisher stopped")

    async def _cycle_once(self) -> None:
        try:
            await self.publish_once()
        except Exception as exc:  # never let the loop die on a transient error
            log.warning("telemetry publish failed: %s", exc)

    # -------------------------------------------------------------- publish
    async def publish_once(self) -> dict:
        """Collect one payload, build the event, hand it to the publisher.

        Returns the unsigned event dict (useful for tests / dry runs). The
        publisher attaches ``pubkey``/``id``/``sig``.
        """
        payload = await self.collect_payload()
        content = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        event = self.build_event(content)
        sent = await self.nostr.publish(event)
        self.last_payload = payload
        self.last_event = event
        self.published_count += 1
        log.debug("telemetry published (#%d) to %d relay(s)", self.published_count, sent)
        return event

    def build_event(self, content: str, created_at: Optional[int] = None) -> dict:
        """Construct the (unsigned) telemetry event for ``content``."""
        return {
            "kind": self.KIND,
            "content": content,
            "tags": [["d", self.D_TAG], ["t", "tollgate-telemetry"]],
            "created_at": int(created_at if created_at is not None else time.time()),
        }

    # --------------------------------------------------------------- collect
    async def collect_payload(self) -> dict:
        """Gather status + wallet + upstream concurrently, then add system metrics.

        Each source is independent: a failure omits that key, never the whole
        telemetry event. ``ts`` and ``system`` are always present.
        """
        status, wallet, upstream = await asyncio.gather(
            self._fetch_status(),
            self._fetch_wallet(),
            self._fetch_upstream(),
            return_exceptions=True,
        )
        payload: dict = {"ts": _isoformat(self._clock())}
        if isinstance(status, dict):
            payload["status"] = status
        elif isinstance(status, BaseException):
            log.debug("status source failed: %s", status)
        if isinstance(wallet, dict):
            payload["wallet"] = wallet
        elif isinstance(wallet, BaseException):
            log.debug("wallet source failed: %s", wallet)
        if isinstance(upstream, dict):
            payload["upstream"] = upstream
        elif isinstance(upstream, BaseException):
            log.debug("upstream source failed: %s", upstream)
        if self.include_system:
            payload["system"] = self.system_metrics()
        return payload

    # ---------------------------------------------------------- source fetch
    async def _fetch_status(self) -> Optional[dict]:
        resp = await self.bridge.request("status")
        return _extract_data(resp)

    async def _fetch_wallet(self) -> Optional[dict]:
        resp = await self.bridge.request("wallet", ["balance"])
        data = _extract_data(resp)
        if isinstance(data, Mapping):
            # Normalise: WalletInfo serialises as {balance_sats, address?, ...}
            return {"balance_sats": data.get("balance_sats")}
        return None

    async def _fetch_upstream(self) -> Optional[dict]:
        resp = await self.bridge.request("upstream", ["list-upstream"])
        data = _extract_data(resp)
        if not isinstance(data, Sequence) or isinstance(data, (str, bytes)):
            return None
        for sta in data:
            if isinstance(sta, Mapping) and str(sta.get("status", "")).upper() == "ACTIVE":
                return dict(sta)
        # No active STA: report the first configured one (or nothing).
        if data and isinstance(data[0], Mapping):
            return dict(data[0])
        return None

    # ------------------------------------------------------------ system metrics
    @staticmethod
    def _loadavg() -> Optional[list]:
        try:
            return list(os.getloadavg())  # [1m, 5m, 15m]
        except (OSError, AttributeError):
            return None

    @staticmethod
    def _meminfo() -> dict:
        """Parse ``/proc/meminfo`` for total/free/available (kB)."""
        out: dict = {}
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    key = line.split(":", 1)[0]
                    if key in ("MemTotal", "MemFree", "MemAvailable"):
                        val = line.split(":", 1)[1].strip().split()[0]
                        out[f"{key[0].lower()}{key[1:]}_kb"] = int(val)
        except (OSError, ValueError, IndexError):
            pass
        return out

    @staticmethod
    def _uptime() -> Optional[float]:
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as fh:
                return float(fh.read().split()[0])
        except (OSError, ValueError, IndexError):
            return None

    def system_metrics(self) -> dict:
        """Router-local metrics with zero third-party deps (no psutil)."""
        metrics: dict = {}
        loadavg = self._loadavg()
        if loadavg is not None:
            metrics["loadavg"] = loadavg
        metrics.update(self._meminfo())
        uptime = self._uptime()
        if uptime is not None:
            metrics["uptime_s"] = round(uptime, 1)
        return metrics


def _extract_data(resp: CLIResponse) -> Any:
    """Return ``resp.data`` when the call succeeded and carries data, else None."""
    if isinstance(resp, CLIResponse):
        if resp.success and resp.data is not None:
            return resp.data
        return None
    # A bare dict (e.g. from a permissive fake) — accept if it looks like data.
    if isinstance(resp, Mapping):
        return dict(resp)
    return None
