"""Unit tests for daemon.service_commands.ServiceCommands (NTD-2).

Exercises the four ``tollgate-service-*`` channels without spawning any real
subprocess: a fake ``runner`` records the argv list each step would exec and
returns canned ``(exit_code, output)``. This also pins the security property --
every command is an ``argv`` list handed to ``create_subprocess_exec`` (never a
shell string), satisfying ``AGENTS.md``: "Never pass user-controlled content to a
shell."
"""

from __future__ import annotations

import asyncio

import pytest

from daemon.cli_types import CLIResponse
from daemon.service_commands import (
    DTAGS,
    INIT_STEPS,
    SERVICE_NODOGSPLASH,
    SERVICE_TOLLGATE,
    ServiceCommands,
    _run_subprocess,
)
from fakes import async_test

INIT = "/etc/init.d"


class FakeRunner:
    """Records every argv it is asked to exec; returns scripted results.

    ``returns`` may be a single ``(rc, out)`` tuple (reused for every call) or a
    list consumed in call order (lets the first step fail while the second
    succeeds, etc.).
    """

    def __init__(self, returns=(0, "ok\n")):
        self.calls: list[tuple[list, float]] = []
        if isinstance(returns, list):
            self._queue = list(returns)
            self._single = None
        else:
            self._queue = None
            self._single = returns

    async def __call__(self, argv, *, timeout):
        self.calls.append((list(argv), float(timeout)))
        if self._queue is not None:
            return self._queue.pop(0)
        return self._single


def _svc(runner=None, **kw) -> ServiceCommands:
    return ServiceCommands(init_dir=INIT, logread_bin="logread",
                           step_timeout=30.0, runner=runner, **kw)


# --------------------------------------------------------------- d-tag surface
def test_dtags_match_protocol():
    """The four service d-tags are the public contract with NTD-1's router."""
    assert DTAGS == (
        "tollgate-service-start",
        "tollgate-service-stop",
        "tollgate-service-restart",
        "tollgate-service-logs",
    )


def test_init_steps_dependency_order():
    """start/restart bring nodogsplash up before tollgate-wrt; stop reverses.

    Mirrors the Go CLI's executeServiceCommand (src/cmd/tollgate-cli/main.go):
    the captive portal must be ready before the tollgate service binds, and on
    stop tollgate-wrt (which owns the socket) goes down first.
    """
    assert INIT_STEPS["start"] == [
        (SERVICE_NODOGSPLASH, "start"), (SERVICE_TOLLGATE, "start")]
    assert INIT_STEPS["stop"] == [
        (SERVICE_TOLLGATE, "stop"), (SERVICE_NODOGSPLASH, "stop")]
    assert INIT_STEPS["restart"] == [
        (SERVICE_NODOGSPLASH, "restart"), (SERVICE_TOLLGATE, "restart")]


# ---------------------------------------------------------------------- start
@async_test
async def test_start_runs_init_steps_in_order():
    r = FakeRunner()
    resp = await _svc(r).start()
    assert resp.success is True
    assert [c[0] for c in r.calls] == [
        [f"{INIT}/nodogsplash", "start"],
        [f"{INIT}/tollgate-wrt", "start"],
    ]


@async_test
async def test_start_is_no_shell_exec():
    """Every argv is a list passed to execve, never a shell string."""
    r = FakeRunner()
    await _svc(r).start()
    for argv, _ in r.calls:
        assert isinstance(argv, list)
        assert all(isinstance(a, str) for a in argv)
        assert argv[0].startswith(INIT)  # direct init.d path, no /bin/sh -c


# --------------------------------------------------------------------- restart
@async_test
async def test_restart_runs_both_services():
    r = FakeRunner()
    resp = await _svc(r).restart()
    assert resp.success is True
    assert [c[0] for c in r.calls] == [
        [f"{INIT}/nodogsplash", "restart"],
        [f"{INIT}/tollgate-wrt", "restart"],
    ]


# ------------------------------------------------------------------------ stop
@async_test
async def test_stop_requires_confirm_and_runs_nothing():
    """stop is destructive; without confirm it refuses and spawns nothing."""
    r = FakeRunner()
    resp = await _svc(r).stop(confirm=False)
    assert resp.success is False
    assert resp.error == "confirmation-required"
    assert resp.data == {"requires_confirm": True, "resend_with": {"confirm": True}}
    assert r.calls == []  # gate held: no subprocess touched


@async_test
async def test_stop_with_confirm_runs_in_reverse_order():
    r = FakeRunner()
    resp = await _svc(r).stop(confirm=True)
    assert resp.success is True
    assert [c[0] for c in r.calls] == [
        [f"{INIT}/tollgate-wrt", "stop"],
        [f"{INIT}/nodogsplash", "stop"],
    ]


# ---------------------------------------------------------------- fail-fast
@async_test
async def test_fail_fast_on_first_step_error():
    """A failing first step must abort the sequence (no partial state)."""
    r = FakeRunner(returns=[(1, "init failed: already running\n"), (0, "ok\n")])
    resp = await _svc(r).start()
    assert resp.success is False
    assert "failed to start nodogsplash" in resp.error
    assert resp.message.strip() == "init failed: already running"
    assert len(r.calls) == 1  # second step never ran


@async_test
async def test_fail_fast_mid_sequence():
    r = FakeRunner(returns=[(0, "ok\n"), (5, "tollgate-wrt not found\n")])
    resp = await _svc(r).start()
    assert resp.success is False
    assert "tollgate-wrt" in resp.error
    assert len(r.calls) == 2


# ----------------------------------------------------------------------- logs
@async_test
async def test_logs_invokes_logread_with_tail():
    r = FakeRunner(returns=(0, "line1\nline2\nline3\n"))
    resp = await _svc(r).logs(tail=50)
    assert resp.success is True
    argv = r.calls[0][0]
    assert argv == ["logread", "-e", "tollgate", "-l", "50"]
    assert resp.data["tail"] == 50
    assert resp.data["lines"].count("\n") == 3


@async_test
async def test_logs_default_omits_tail_flag():
    r = FakeRunner(returns=(0, "only line\n"))
    resp = await _svc(r).logs(tail=0)
    assert resp.success is True
    assert r.calls[0][0] == ["logread", "-e", "tollgate"]  # no -l
    assert resp.data["tail"] == 0


@async_test
async def test_logs_failure_returns_fail():
    r = FakeRunner(returns=(3, "logread: not found\n"))
    resp = await _svc(r).logs()
    assert resp.success is False
    assert "logread exited 3" in resp.error


# ------------------------------------------------------------------- dispatch
@async_test
async def test_handle_routes_each_dtag():
    r = FakeRunner(returns=(0, "ok\n"))
    svc = _svc(r)
    assert (await svc.handle("tollgate-service-start", {})).success is True
    assert (await svc.handle("tollgate-service-restart", {})).success is True
    # stop without confirm -> confirmation-required
    stop_resp = await svc.handle("tollgate-service-stop", {})
    assert stop_resp.error == "confirmation-required"
    # stop with confirm -> ok
    assert (await svc.handle("tollgate-service-stop", {"confirm": True})).success is True
    # logs
    assert (await svc.handle("tollgate-service-logs", {"tail": 10})).success is True


@async_test
async def test_handle_unknown_dtag_returns_fail():
    r = FakeRunner()
    resp = await _svc(r).handle("tollgate-service-explode", {})
    assert resp.success is False
    assert "unknown service command" in resp.error
    assert r.calls == []


@async_test
async def test_handle_stop_with_confirm_falsey_string():
    """A stringly-typed 'false' must not be coerced to True (defensive)."""
    r = FakeRunner()
    resp = await _svc(r).handle("tollgate-service-stop", {"confirm": "false"})
    assert resp.error == "confirmation-required"
    assert r.calls == []


# ----------------------------------------------- real _run_subprocess exec path
# These two hit the real asyncio.create_subprocess_exec (no fake runner) to prove
# the no-shell exec contract end-to-end against binaries guaranteed on PATH.
@async_test
async def test_run_subprocess_true_exits_zero():
    rc, out = await _run_subprocess(["/bin/true"], timeout=10)
    assert rc == 0


@async_test
async def test_run_subprocess_false_exits_nonzero():
    rc, out = await _run_subprocess(["/bin/false"], timeout=10)
    assert rc != 0


@async_test
async def test_run_subprocess_captures_stdout():
    rc, out = await _run_subprocess(["/bin/echo", "tollgate-rc"], timeout=10)
    assert rc == 0
    assert "tollgate-rc" in out


@async_test
async def test_run_subprocess_timeout_returns_124():
    """A hung step is killed and surfaced as rc=124 (the init.d timeout contract)."""
    rc, out = await _run_subprocess(["/bin/sleep", "5"], timeout=0.2)
    assert rc == 124
    assert "timeout" in out.lower()
