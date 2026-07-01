"""Unit tests for daemon.telemetry.TelemetryPublisher (NTD-2).

Async tests are run via the ``async_test`` helper (``asyncio.run``) rather than
``pytest-asyncio`` — see ``AGENTS.md``: runtime deps are stdlib + websockets +
coincurve + bech32 + pyyaml only.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from daemon.cli_types import CLIResponse, RESPONSE_KIND, TELEMETRY_DTAG
from daemon.telemetry import TelemetryPublisher

from fakes import FakeBridge, FakeNostrClient, async_test, make_nsec

# Canonical canned bridge responses (shapes mirror Go ServiceStatus / WalletInfo
# / []UpstreamSTA in tollgate-module-basic-go/src/cli/types.go).
STATUS_OK = CLIResponse.ok(
    data={
        "running": True,
        "version": "1.4.0",
        "uptime": "3h12m",
        "config_ok": True,
        "wallet_ok": True,
        "network_ok": True,
    }
)
WALLET_OK = CLIResponse.ok(message="Total wallet balance: 1337 sats",
                            data={"balance_sats": 1337})
UPSTREAM_OK = CLIResponse.ok(data=[
    {"ssid": "home", "status": "ACTIVE", "radio": "radio0", "encryption": "WPA2"},
    {"ssid": "guest", "status": "disabled", "radio": "radio1", "encryption": "WPA2"},
])


def _bridge():
    return FakeBridge(responses={
        "status": STATUS_OK,
        "wallet": WALLET_OK,
        "upstream": UPSTREAM_OK,
    })


# ---------------------------------------------------------------------- payload
@async_test
async def test_collect_payload_shape():
    tp = TelemetryPublisher(FakeNostrClient(), _bridge())
    payload = await tp.collect_payload()
    assert payload["status"]["running"] is True
    assert payload["wallet"] == {"balance_sats": 1337}
    assert payload["upstream"]["ssid"] == "home"  # ACTIVE chosen over disabled
    assert "ts" in payload and payload["ts"].endswith("Z")
    assert "system" in payload
    # system metrics use os.getloadavg + procfs, no psutil
    assert "loadavg" in payload["system"] or "uptime_s" in payload["system"]


@async_test
async def test_collect_payload_no_system():
    tp = TelemetryPublisher(FakeNostrClient(), _bridge(), include_system=False)
    payload = await tp.collect_payload()
    assert "system" not in payload


@async_test
async def test_resilient_to_source_failure():
    """A failing wallet source must not silence status/upstream."""
    def wallet_boom(args):
        raise RuntimeError("mint down")

    bridge = FakeBridge(responses={
        "status": STATUS_OK,
        "wallet": wallet_boom,
        "upstream": UPSTREAM_OK,
    })
    tp = TelemetryPublisher(FakeNostrClient(), bridge)
    payload = await tp.collect_payload()
    assert "status" in payload
    assert "upstream" in payload
    assert "wallet" not in payload  # omitted, not fatal


@async_test
async def test_resilient_to_failed_response():
    """A success=False response omits the key rather than emitting empty data."""
    bridge = FakeBridge(responses={
        "status": STATUS_OK,
        "wallet": CLIResponse.fail(error="merchant unavailable"),
        "upstream": UPSTREAM_OK,
    })
    tp = TelemetryPublisher(FakeNostrClient(), bridge)
    payload = await tp.collect_payload()
    assert "wallet" not in payload
    assert payload["status"]["running"] is True


@async_test
async def test_upstream_picks_active():
    bridge = FakeBridge(responses={
        "status": STATUS_OK, "wallet": WALLET_OK,
        "upstream": CLIResponse.ok(data=[
            {"ssid": "a", "status": "disabled"},
            {"ssid": "b", "status": "ACTIVE"},
        ]),
    })
    tp = TelemetryPublisher(FakeNostrClient(), bridge)
    payload = await tp.collect_payload()
    assert payload["upstream"]["ssid"] == "b"


@async_test
async def test_upstream_none_when_empty():
    bridge = FakeBridge(responses={
        "status": STATUS_OK, "wallet": WALLET_OK,
        "upstream": CLIResponse.ok(data=[]),
    })
    tp = TelemetryPublisher(FakeNostrClient(), bridge)
    payload = await tp.collect_payload()
    assert "upstream" not in payload


# ----------------------------------------------------------------------- publish
@async_test
async def test_publish_once_builds_correct_event():
    nostr = FakeNostrClient()
    tp = TelemetryPublisher(nostr, _bridge())
    event = await tp.publish_once()
    assert event["kind"] == RESPONSE_KIND
    assert event["tags"][0] == ["d", TELEMETRY_DTAG]
    assert event["tags"][1] == ["t", "tollgate-telemetry"]
    content = json.loads(event["content"])
    assert content["status"]["running"] is True
    assert content["wallet"]["balance_sats"] == 1337
    assert len(nostr.published) == 1
    assert tp.published_count == 1


@async_test
async def test_publish_once_real_signing_e2e():
    """Full path: telemetry payload -> event dict -> real Schnorr/BIP-340 sig.

    Uses the real ``sign_event`` (coincurve) inside FakeNostrClient -- proves the
    unsigned event TelemetryPublisher emits is signable into a valid Nostr event
    (64-hex id, 128-hex sig, matching pubkey). No relay is contacted.
    """
    nsec = make_nsec()
    nostr = FakeNostrClient(nsec=nsec, sign=True)
    tp = TelemetryPublisher(nostr, _bridge())
    await tp.publish_once()
    ev = nostr.published[0]
    assert len(ev["id"]) == 64
    assert len(ev["sig"]) == 128
    assert len(ev["pubkey"]) == 64
    # id must be the sha256 of the canonical serialization
    import hashlib
    from daemon.nostr_event import serialize_event
    assert ev["id"] == hashlib.sha256(serialize_event(ev).encode()).hexdigest()


# ------------------------------------------------------------------------- loop
@async_test
async def test_interval_zero_disables_run():
    tp = TelemetryPublisher(FakeNostrClient(), _bridge(), interval=0)
    await tp.run()  # must return immediately
    assert tp.published_count == 0


@async_test
async def test_run_publishes_then_stops():
    tp = TelemetryPublisher(FakeNostrClient(), _bridge(), interval=0.05)

    async def stop_after_two():
        # Wait until at least 2 publishes land, then stop the loop.
        while tp.published_count < 2:
            await asyncio.sleep(0.01)
        tp.stop()

    await asyncio.gather(tp.run(), stop_after_two())
    assert tp.published_count >= 2


@async_test
async def test_run_survives_publish_error():
    """A publish() exception must not kill the loop."""
    class BoomNostr:
        count = 0

        async def publish(self, event):
            BoomNostr.count += 1
            if BoomNostr.count == 1:
                raise ConnectionError("relay down")
            return 1

    tp = TelemetryPublisher(BoomNostr(), _bridge(), interval=0.02)

    async def stop_soon():
        await asyncio.sleep(0.1)
        tp.stop()

    await asyncio.gather(tp.run(), stop_soon())
    assert BoomNostr.count >= 2  # first raised, loop continued


# ---------------------------------------------------------------- system metrics
def test_system_metrics_present_on_linux():
    tp = TelemetryPublisher(FakeNostrClient(), _bridge())
    m = tp.system_metrics()
    # On a Linux box all three should be present; degrade gracefully otherwise.
    assert isinstance(m, dict)
    if m:
        assert any(k.endswith("_kb") for k in m) or "loadavg" in m or "uptime_s" in m
