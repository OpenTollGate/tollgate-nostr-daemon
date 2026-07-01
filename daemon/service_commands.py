"""Router service control surfaced over Nostr (NTD-2).

Implements the four ``tollgate-service-*`` channels from ``docs/protocol.md``:

    tollgate-service-start    → /etc/init.d/nodogsplash start, then tollgate-wrt start
    tollgate-service-stop  ⚠  → /etc/init.d/tollgate-wrt stop, then nodogsplash stop
    tollgate-service-restart  → /etc/init.d/nodogsplash restart, then tollgate-wrt restart
    tollgate-service-logs     → logread -e tollgate [-l N]

Why these bypass the Unix socket
--------------------------------
``tollgate-service-stop`` stops ``tollgate-wrt`` — the very service that *owns*
``/var/run/tollgate.sock``. Routing service control through that socket would be
circular (and the socket vanishes mid-call). So, mirroring the Go CLI's own
``executeServiceCommand`` (``src/cmd/tollgate-cli/main.go``), the daemon runs the
init.d / ``logread`` commands *directly* on the box. This is the only place in
the daemon that spawns subprocesses, and it never invokes a shell: every command
is ``asyncio.create_subprocess_exec`` with a fixed argv list — no user input
reaches ``/bin/sh`` (``AGENTS.md``: "Never pass user-controlled content to a shell").

Each handler returns a :class:`~daemon.cli_types.CLIResponse`; NTD-1's
``CommandRouter`` wraps it as ``kind:31998 d=tollgate-response-…`` and publishes.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
from typing import Optional

from .cli_types import CLIResponse

log = logging.getLogger("tollgate.service")

# init.d services under control, in dependency order. Mirrors the Go CLI's
# executeServiceCommand switch (src/cmd/tollgate-cli/main.go:579).
SERVICE_NODOGSPLASH = "nodogsplash"
SERVICE_TOLLGATE = "tollgate-wrt"

INIT_STEPS = {
    "start": [(SERVICE_NODOGSPLASH, "start"), (SERVICE_TOLLGATE, "start")],
    "stop": [(SERVICE_TOLLGATE, "stop"), (SERVICE_NODOGSPLASH, "stop")],
    "restart": [(SERVICE_NODOGSPLASH, "restart"), (SERVICE_TOLLGATE, "restart")],
}

# D-tags that the CommandRouter (NTD-1) routes here. Documented for the router
# author; also used by tests to assert the full d-tag surface.
DTAGS = (
    "tollgate-service-start",
    "tollgate-service-stop",
    "tollgate-service-restart",
    "tollgate-service-logs",
)

# Per-step timeout. init.d scripts are fast, but nodogsplash/tollgate-wrt
# restarts can take a few seconds; bound it so a hung service can't wedge the
# daemon's command loop.
DEFAULT_STEP_TIMEOUT = 30.0


class ServiceCommands:
    """start / stop / restart / logs for the box-local TollGate services.

    Parameters
    ----------
    init_dir:
        Directory containing the init.d scripts (default ``/etc/init.d``).
    logread_bin:
        Path to ``logread`` (default ``logread``; resolved via ``$PATH``).
    step_timeout:
        Max seconds to wait for any single init.d step.
    runner:
        Inject the subprocess runner for testing (defaults to
        :func:`_run_subprocess`, which uses ``asyncio.create_subprocess_exec``).
    """

    def __init__(
        self,
        *,
        init_dir: str = "/etc/init.d",
        logread_bin: str = "logread",
        step_timeout: float = DEFAULT_STEP_TIMEOUT,
        runner=None,
    ) -> None:
        self.init_dir = init_dir
        self.logread_bin = logread_bin
        self.step_timeout = float(step_timeout)
        self._run = runner or _run_subprocess

    # ------------------------------------------------------------- dispatch
    async def handle(self, d_tag: str, content: dict) -> CLIResponse:
        """Dispatch by d-tag. ``content`` is the parsed command content JSON.

        This is the seam NTD-1's ``CommandRouter`` calls for the four
        ``tollgate-service-*`` d-tags.
        """
        confirm = (content.get("confirm") is True) if isinstance(content, dict) else False
        tail = 0
        if isinstance(content, dict):
            try:
                tail = int(content.get("tail", 0))
            except (TypeError, ValueError):
                tail = 0

        if d_tag == "tollgate-service-start":
            return await self.start()
        if d_tag == "tollgate-service-stop":
            return await self.stop(confirm=confirm)
        if d_tag == "tollgate-service-restart":
            return await self.restart()
        if d_tag == "tollgate-service-logs":
            return await self.logs(tail=tail)
        return CLIResponse.fail(error=f"unknown service command: {d_tag}")

    # ------------------------------------------------------------- actions
    async def start(self) -> CLIResponse:
        return await self._run_sequence("start")

    async def restart(self) -> CLIResponse:
        return await self._run_sequence("restart")

    async def stop(self, confirm: bool = False) -> CLIResponse:
        """Stop is destructive (paid-access services go down).

        Without ``confirm=True`` the daemon refuses and returns a confirmation
        request, exactly like the other destructive d-tags in
        ``docs/protocol.md``. NTD-3 will issue/verify a ``confirm_token``; until
        then the gate is the boolean ``confirm`` flag.
        """
        if not confirm:
            return CLIResponse(
                success=False,
                error="confirmation-required",
                message="tollgate-service-stop halts paid-access services; "
                "resend with \"confirm\": true to execute.",
                data={"requires_confirm": True, "resend_with": {"confirm": True}},
            )
        return await self._run_sequence("stop")

    async def logs(self, tail: int = 0) -> CLIResponse:
        """Return recent ``logread -e tollgate`` output.

        ``tail`` mirrors the CLI ``--tail N`` flag (``logread -l N``). Live
        ``--follow`` is intentionally NOT exposed over Nostr (an open relay
        subscription would stream forever) — see ``docs/operator-guide.md``.
        """
        argv = [self.logread_bin, "-e", "tollgate"]
        if tail and tail > 0:
            argv += ["-l", str(tail)]
        rc, out = await self._run(argv, timeout=self.step_timeout)
        if rc != 0:
            return CLIResponse.fail(
                error=f"failed to read logs (logread exited {rc})",
                message=out.strip(),
            )
        return CLIResponse.ok(
            message=f"{out.strip().count(chr(10)) + (1 if out.strip() else 0)} log line(s)",
            data={"tail": tail, "lines": out},
        )

    # ------------------------------------------------------------- internals
    async def _run_sequence(self, action: str) -> CLIResponse:
        """Run each init.d step in order; fail fast on the first error."""
        steps = INIT_STEPS[action]
        log.info("service %s: %s", action, ", ".join(f"{s}.{a}" for s, a in steps))
        for service, act in steps:
            argv = [f"{self.init_dir}/{service}", act]
            rc, out = await self._run(argv, timeout=self.step_timeout)
            if rc != 0:
                log.warning("service %s %s failed (rc=%d): %s", service, act, rc, out.strip())
                # Fail fast: continuing a stop/restart after a partial failure
                # leaves services in an inconsistent state, so we surface it.
                return CLIResponse.fail(
                    error=f"failed to {act} {service} (exit {rc})",
                    message=out.strip(),
                )
        return CLIResponse.ok(message=f"Successfully {action}ed services ({len(steps)} steps)")


async def _run_subprocess(argv: list, *, timeout: float) -> tuple[int, str]:
    """Run a fixed argv list with NO shell; return ``(exit_code, combined_output)``.

    Uses ``asyncio.create_subprocess_exec`` so the argv is passed to ``execve``
    directly — there is no ``/bin/sh -c`` and therefore no injection surface,
    satisfying the hard constraint in ``AGENTS.md``.
    """
    log.debug("exec: %s", shlex.join(argv))
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            pass
        return (124, f"<timeout after {timeout:g}s: {' '.join(argv)}>\n")
    return (proc.returncode if proc.returncode is not None else 1,
            stdout.decode("utf-8", errors="replace") if stdout else "")
