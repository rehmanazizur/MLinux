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

    async def open_shell(self, cols: int, rows: int) -> "Shell":
        """Start an interactive PTY shell session."""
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

    async def open_shell(self, cols: int, rows: int) -> "Shell":
        return SimShell(self, self._host, self._sim)

    async def close(self) -> None:
        return None


class SimShell(Shell):
    """A tiny interactive shell for simulated hosts (line-buffered, echoing)."""

    def __init__(self, conn: SimConnection, host: Host, sim) -> None:
        self._conn = conn
        self._host = host
        self._sim = sim
        self._buf = ""
        self._q: "asyncio.Queue[Optional[str]]" = asyncio.Queue()
        self._prompt = f"root@{host.name}:~# "
        self._q.put_nowait(
            f"MLinux simulated shell on {host.name} "
            f"({host.sim_distro or host.distro or 'linux'}). Type 'exit' to close.\r\n")
        self._q.put_nowait(self._prompt)

    async def read(self) -> str:
        item = await self._q.get()
        return "" if item is None else item

    def write(self, data: str) -> None:
        for ch in data:
            if ch in ("\r", "\n"):
                self._q.put_nowait("\r\n")
                self._handle(self._buf.strip())
                self._buf = ""
            elif ch in ("\x7f", "\b"):
                if self._buf:
                    self._buf = self._buf[:-1]
                    self._q.put_nowait("\b \b")
            elif ch == "\x03":                       # Ctrl-C
                self._q.put_nowait("^C\r\n" + self._prompt)
                self._buf = ""
            elif ch == "\x04":                       # Ctrl-D
                if not self._buf:
                    self._q.put_nowait("logout\r\n")
                    self._q.put_nowait(None)
            elif ch >= " ":
                self._buf += ch
                self._q.put_nowait(ch)               # local echo

    def _handle(self, cmd: str) -> None:
        if not cmd:
            self._q.put_nowait(self._prompt)
            return
        base = cmd.split()[0]
        if base in ("exit", "logout"):
            self._q.put_nowait("logout\r\n")
            self._q.put_nowait(None)
            return
        builtins = {
            "pwd": "/root",
            "whoami": "root",
            "hostname": self._host.name,
            "ls": "bin  boot  dev  etc  home  lib  root  usr  var",
            "id": "uid=0(root) gid=0(root) groups=0(root)",
        }
        if cmd == "clear":
            out = "\x1b[2J\x1b[H"
        elif base in builtins:
            out = builtins[base] + "\r\n"
        elif base == "help":
            out = ("Simulated shell. Try: uname -r, cat /etc/os-release, ls, pwd, "
                   "whoami, apt/dnf commands, clear, exit\r\n")
        else:
            rc, sout, serr = self._sim.execute(cmd, become=True)
            out = (sout + serr).replace("\n", "\r\n")
            if not out.strip():
                out = f"{base}: simulated — no output\r\n"
        self._q.put_nowait(out)
        self._q.put_nowait(self._prompt)

    def resize(self, cols: int, rows: int) -> None:
        return None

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


async def open_shell(host: Host, cols: int = 80, rows: int = 24) -> Shell:
    """Connect to *host* and start an interactive PTY shell."""
    conn = await connect(host)
    try:
        return await conn.open_shell(cols, rows)
    except Exception:
        await conn.close()
        raise
