"""SSH transport abstraction.

A live SSH session backed by ``asyncssh`` (key OR password auth, optional
``sudo`` privilege escalation, streaming output, and interactive PTY shells).
Callers only ever touch :func:`connect`, :func:`open_shell`, ``Connection.run``
and ``Connection.stream``.
"""
from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass
from typing import AsyncIterator, Optional

from . import config
from .models import Host

try:  # imported defensively so import never hard-fails before a clear error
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

    async def open_shell(self, cols: int, rows: int) -> "Shell":
        """Start an interactive PTY shell session."""
        raise NotImplementedError

    async def put_file(self, local_path: str, remote_path: str) -> None:
        """Copy a local file to *remote_path* on the host (SFTP)."""
        raise NotImplementedError

    async def close(self) -> None:
        raise NotImplementedError


class Shell:
    """An interactive terminal session (bidirectional byte stream + resize)."""

    async def read(self) -> str:
        """Return the next chunk of terminal output, or '' at EOF."""
        raise NotImplementedError

    def write(self, data: str) -> None:
        """Send keystrokes/input to the remote shell."""
        raise NotImplementedError

    def resize(self, cols: int, rows: int) -> None:
        raise NotImplementedError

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

    async def open_shell(self, cols: int, rows: int) -> "Shell":
        proc = await self._conn.create_process(
            term_type="xterm-256color", term_size=(cols, rows),
            encoding="utf-8", errors="replace")
        return RealShell(self, proc)

    async def put_file(self, local_path: str, remote_path: str) -> None:
        async with self._conn.start_sftp_client() as sftp:
            await sftp.put(local_path, remote_path)

    async def close(self) -> None:
        self._conn.close()
        try:
            await self._conn.wait_closed()
        except Exception:
            pass


class RealShell(Shell):
    def __init__(self, conn: RealConnection, proc) -> None:
        self._conn = conn
        self._proc = proc

    async def read(self) -> str:
        try:
            return await self._proc.stdout.read(4096)
        except Exception:
            return ""

    def write(self, data: str) -> None:
        try:
            self._proc.stdin.write(data)
        except Exception:
            pass

    def resize(self, cols: int, rows: int) -> None:
        try:
            self._proc.change_terminal_size(cols, rows)
        except Exception:
            pass

    async def close(self) -> None:
        try:
            self._proc.close()
        except Exception:
            pass
        await self._conn.close()


async def connect(host: Host) -> Connection:
    """Open a connection to *host*, returning a :class:`Connection`."""
    if asyncssh is None:
        raise RuntimeError(
            "asyncssh is not installed; run `pip install -r requirements.txt`."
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


async def open_shell(host: Host, cols: int = 80, rows: int = 24) -> Shell:
    """Connect to *host* and start an interactive PTY shell."""
    conn = await connect(host)
    try:
        return await conn.open_shell(cols, rows)
    except Exception:
        await conn.close()
        raise
