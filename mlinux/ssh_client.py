"""SSH transport abstraction.

Two implementations share one interface:

* ``RealConnection``  — a live SSH session backed by ``asyncssh`` (key OR
  password auth, optional ``sudo`` privilege escalation, streaming output).
* ``SimConnection``   — a synthetic host that answers commands from canned
  fleet data (see :mod:`mlinux.simulator`). Lets the entire product be driven
  end-to-end with zero real infrastructure (``simulated: true`` on a host).

Callers only ever touch :func:`connect`, ``Connection.run`` and
``Connection.stream``.
"""
from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass
from typing import AsyncIterator, Optional

from . import config
from .models import Host

try:  # asyncssh is optional at import time so simulated mode works without it.
    import asyncssh  # type: ignore
except Exception:  # pragma: no cover - only hit when dependency missing
    asyncssh = None  # type: ignore


@dataclass
class CommandResult:
    exit_status: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_status == 0


def _wrap_sudo(host: Host, command: str) -> tuple[str, Optional[str]]:
    """Return (command, stdin) wrapping *command* in sudo when required.

    When a sudo password is configured we feed it on stdin via ``sudo -S``;
    otherwise we assume passwordless sudo (``sudo -n``). Non-root users always
    escalate; root runs the command directly.
    """
    if not host.become or host.username == "root":
        return command, None
    inner = f"bash -lc {shlex.quote(command)}"
    if host.become_password:
        return f"sudo -S -p '' {inner}", host.become_password + "\n"
    return f"sudo -n {inner}", None


class Connection:
    """Abstract SSH connection."""

    async def run(self, command: str, become: bool = False,
                  timeout: Optional[int] = None) -> CommandResult:
        raise NotImplementedError

    async def stream(self, command: str, become: bool = False
                     ) -> AsyncIterator[tuple[str, str]]:
        """Yield ``(stream, line)`` tuples as the command produces output."""
        raise NotImplementedError
        yield  # pragma: no cover - makes this an async generator

    async def close(self) -> None:
        raise NotImplementedError


class RealConnection(Connection):
    def __init__(self, host: Host, conn: "asyncssh.SSHClientConnection") -> None:
        self._host = host
        self._conn = conn

    async def run(self, command: str, become: bool = False,
                  timeout: Optional[int] = None) -> CommandResult:
        cmd, stdin = _wrap_sudo(self._host, command) if become else (command, None)
        try:
            result = await asyncio.wait_for(
                self._conn.run(cmd, input=stdin, check=False),
                timeout=timeout or config.SSH_COMMAND_TIMEOUT,
            )
        except asyncio.TimeoutError:
            return CommandResult(124, "", f"command timed out after {timeout}s")
        return CommandResult(
            int(result.exit_status or 0),
            result.stdout or "",
            result.stderr or "",
        )

    async def stream(self, command: str, become: bool = False
                     ) -> AsyncIterator[tuple[str, str]]:
        cmd, stdin = _wrap_sudo(self._host, command) if become else (command, None)
        async with self._conn.create_process(cmd, stderr=asyncssh.STDOUT) as proc:
            if stdin:
                proc.stdin.write(stdin)
            async for line in proc.stdout:
                yield "stdout", line.rstrip("\n")
            await proc.wait()
            yield "system", f"[exit {proc.exit_status}]"

    async def close(self) -> None:
        self._conn.close()
        try:
            await self._conn.wait_closed()
        except Exception:
            pass


class SimConnection(Connection):
    def __init__(self, host: Host) -> None:
        from .simulator import SimHost  # local import avoids cycle
        self._host = host
        self._sim = SimHost.for_host(host)

    async def run(self, command: str, become: bool = False,
                  timeout: Optional[int] = None) -> CommandResult:
        await asyncio.sleep(0.02)  # a little realism
        rc, out, err = self._sim.execute(command, become=become)
        return CommandResult(rc, out, err)

    async def stream(self, command: str, become: bool = False
                     ) -> AsyncIterator[tuple[str, str]]:
        rc, out, err = self._sim.execute(command, become=become, streaming=True)
        for line in out.splitlines():
            await asyncio.sleep(0.05)
            yield "stdout", line
        if err.strip():
            for line in err.splitlines():
                yield "stderr", line
        yield "system", f"[exit {rc}]"

    async def close(self) -> None:
        return None


async def connect(host: Host) -> Connection:
    """Open a connection to *host*, returning a :class:`Connection`."""
    if host.simulated:
        return SimConnection(host)

    if asyncssh is None:
        raise RuntimeError(
            "asyncssh is not installed; run `pip install -r requirements.txt` "
            "or mark the host as simulated."
        )

    opts: dict = {
        "host": host.address,
        "port": host.port,
        "username": host.username,
        "known_hosts": None,  # trust-on-first-use; tighten for production
        "connect_timeout": config.SSH_CONNECT_TIMEOUT,
    }
    if host.auth_method == "password":
        opts["password"] = host.password
    else:  # key auth
        if host.key_path:
            opts["client_keys"] = [host.key_path]
        if host.key_passphrase:
            opts["passphrase"] = host.key_passphrase

    conn = await asyncio.wait_for(
        asyncssh.connect(**opts), timeout=config.SSH_CONNECT_TIMEOUT
    )
    return RealConnection(host, conn)
