"""Detect the remote distribution and select the right package-manager adapter."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .ssh_client import Connection

# distro id (or ID_LIKE token) -> package manager key
_ID_TO_PM = {
    "debian": "apt", "ubuntu": "apt", "linuxmint": "apt", "pop": "apt",
    "raspbian": "apt", "kali": "apt", "devuan": "apt",
    "rhel": "dnf", "centos": "dnf", "fedora": "dnf", "rocky": "dnf",
    "almalinux": "dnf", "ol": "dnf", "amzn": "dnf",
    "opensuse": "zypper", "opensuse-leap": "zypper",
    "opensuse-tumbleweed": "zypper", "sles": "zypper", "sled": "zypper",
    "arch": "pacman", "manjaro": "pacman", "endeavouros": "pacman",
    "alpine": "apk",
}


@dataclass
class DistroFacts:
    distro: str
    version: str
    pretty_name: str
    pkg_manager: str
    kernel: str
    arch: str


def _parse_os_release(text: str) -> dict[str, str]:
    facts: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        facts[key.strip()] = val.strip().strip('"').strip("'")
    return facts


def _pm_from_facts(facts: dict[str, str]) -> Optional[str]:
    ident = (facts.get("ID") or "").lower()
    if ident in _ID_TO_PM:
        return _ID_TO_PM[ident]
    for like in (facts.get("ID_LIKE") or "").lower().split():
        if like in _ID_TO_PM:
            return _ID_TO_PM[like]
    return None


async def detect(conn: Connection) -> DistroFacts:
    """Read ``/etc/os-release`` + ``uname`` and resolve the package manager."""
    osr = await conn.run("cat /etc/os-release 2>/dev/null")
    facts = _parse_os_release(osr.stdout)

    kernel = (await conn.run("uname -r")).stdout.strip()
    arch = (await conn.run("uname -m")).stdout.strip()

    pm = _pm_from_facts(facts)
    if pm is None:
        # Fall back to probing for a binary if os-release was unhelpful.
        probe = await conn.run(
            "for b in apt-get dnf yum zypper pacman apk; do "
            "command -v $b >/dev/null 2>&1 && echo $b && break; done"
        )
        found = probe.stdout.strip()
        pm = {"apt-get": "apt", "yum": "dnf"}.get(found, found) or "unknown"

    return DistroFacts(
        distro=(facts.get("ID") or "unknown").lower(),
        version=facts.get("VERSION_ID") or facts.get("BUILD_ID") or "",
        pretty_name=facts.get("PRETTY_NAME") or facts.get("NAME") or "Linux",
        pkg_manager=pm,
        kernel=kernel,
        arch=arch,
    )
