"""Synthetic Linux hosts for demo / offline use.

A :class:`SimHost` holds structured fake state (distro facts, pending updates,
a small app catalogue) and renders command output in exactly the shape the
real package-manager adapters expect to parse. This lets the whole product —
scan, vulnerabilities, planning, upgrade streaming, search and install — be
exercised without any real machines.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .models import Host


@dataclass
class _Upd:
    name: str
    old: str
    new: str
    repo: str
    security: bool = False
    severity: str = "unknown"
    cves: list[str] = field(default_factory=list)


@dataclass
class _App:
    name: str
    version: str
    summary: str
    installed: bool = False


# --------------------------------------------------------------------------- #
# Fleet profiles
# --------------------------------------------------------------------------- #
_CATALOG = [
    _App("nginx", "1.26.0", "High performance web server / reverse proxy"),
    _App("apache2", "2.4.59", "Apache HTTP Server"),
    _App("httpd", "2.4.59", "Apache HTTP Server"),
    _App("postgresql", "16.3", "Object-relational SQL database"),
    _App("redis", "7.2.5", "In-memory data structure store"),
    _App("docker", "26.1.3", "Container runtime and tooling"),
    _App("git", "2.45.1", "Distributed version control system"),
    _App("htop", "3.3.0", "Interactive process viewer"),
    _App("vim", "9.1", "Vi IMproved text editor"),
    _App("python3", "3.12.3", "Python interpreter"),
    _App("nodejs", "20.13.1", "JavaScript runtime"),
    _App("curl", "8.7.1", "Command line tool for transferring data"),
]


def _os_release(distro: str, version: str, pretty: str, id_like: str = "") -> str:
    lines = [
        f'PRETTY_NAME="{pretty}"',
        f'NAME="{pretty}"',
        f'ID={distro}',
        f'VERSION_ID="{version}"',
    ]
    if id_like:
        lines.append(f'ID_LIKE="{id_like}"')
    return "\n".join(lines) + "\n"


def _profile(distro: str) -> dict:
    if distro in ("ubuntu", "debian"):
        return dict(
            distro="ubuntu", version="22.04", pm="apt",
            pretty="Ubuntu 22.04.4 LTS", id_like="debian",
            kernel="5.15.0-105-generic", arch="x86_64",
            reboot=True, restart=["nginx.service", "ssh.service"],
            updates=[
                _Upd("openssl", "3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.16",
                     "jammy-security", True, "critical", ["CVE-2024-6119"]),
                _Upd("nginx", "1.18.0-6ubuntu14.4", "1.18.0-6ubuntu14.5",
                     "jammy-security", True, "high", ["CVE-2024-7347"]),
                _Upd("libc6", "2.35-0ubuntu3.6", "2.35-0ubuntu3.8",
                     "jammy-security", True, "high", ["CVE-2024-2961"]),
                _Upd("curl", "7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.16",
                     "jammy-updates", False),
                _Upd("vim", "2:8.2.3995-1ubuntu2.16", "2:8.2.3995-1ubuntu2.17",
                     "jammy-updates", False),
                _Upd("tzdata", "2024a-0ubuntu0.22.04", "2024b-0ubuntu0.22.04",
                     "jammy-updates", False),
            ],
        )
    if distro in ("rocky", "rhel", "almalinux", "centos", "fedora"):
        return dict(
            distro="rocky", version="9.4", pm="dnf",
            pretty="Rocky Linux 9.4 (Blue Onyx)", id_like="rhel centos fedora",
            kernel="5.14.0-427.el9", arch="x86_64",
            reboot=True, restart=["httpd.service", "sshd.service"],
            updates=[
                _Upd("openssl-libs", "3.0.7-27.el9", "3.0.7-28.el9",
                     "baseos", True, "critical", ["CVE-2024-6119"]),
                _Upd("httpd", "2.4.57-5.el9", "2.4.57-8.el9",
                     "appstream", True, "high", ["CVE-2024-38476"]),
                _Upd("kernel", "5.14.0-427.el9", "5.14.0-427.13.1.el9",
                     "baseos", True, "high", ["CVE-2024-26925"]),
                _Upd("sudo", "1.9.5p2-10.el9", "1.9.5p2-10.el9_4",
                     "baseos", False),
                _Upd("bash", "5.1.8-9.el9", "5.1.8-9.el9_4", "baseos", False),
            ],
        )
    if distro in ("opensuse", "opensuse-leap", "sles"):
        return dict(
            distro="opensuse-leap", version="15.5", pm="zypper",
            pretty="openSUSE Leap 15.5", id_like="suse",
            kernel="5.14.21-150500", arch="x86_64",
            reboot=False, restart=["nginx.service"],
            updates=[
                _Upd("openssl-3", "3.0.8-150500.5.3", "3.0.8-150500.5.6",
                     "repo-update", True, "high", ["CVE-2024-6119"]),
                _Upd("nginx", "1.21.5-150500", "1.21.5-150500.3", "repo-update",
                     True, "medium", ["CVE-2024-7347"]),
                _Upd("vim", "9.0-150500", "9.1-150500", "repo-oss", False),
            ],
        )
    if distro in ("arch", "manjaro"):
        return dict(
            distro="arch", version="rolling", pm="pacman",
            pretty="Arch Linux", id_like="",
            kernel="6.9.3-arch1-1", arch="x86_64",
            reboot=True, restart=[],
            updates=[
                _Upd("openssl", "3.3.0-1", "3.3.1-1", "core", True, "high",
                     ["CVE-2024-6119"]),
                _Upd("linux", "6.9.3.arch1-1", "6.9.4.arch1-1", "core", True,
                     "medium", []),
                _Upd("firefox", "126.0-1", "126.0.1-1", "extra", False),
            ],
        )
    # alpine
    return dict(
        distro="alpine", version="3.20", pm="apk",
        pretty="Alpine Linux v3.20", id_like="",
        kernel="6.6.31-0-lts", arch="x86_64",
        reboot=False, restart=[],
        updates=[
            _Upd("openssl", "3.3.0-r0", "3.3.1-r0", "main", True, "high",
                 ["CVE-2024-6119"]),
            _Upd("busybox", "1.36.1-r15", "1.36.1-r16", "main", False),
        ],
    )


class SimHost:
    def __init__(self, host: Host) -> None:
        distro = (host.sim_distro or host.distro or "ubuntu").lower()
        self.p = _profile(distro)
        # Deterministically mark a couple of catalogue apps as installed.
        self.catalog = [
            _App(a.name, a.version, a.summary,
                 installed=a.name in {"vim", "curl", "git", "python3"})
            for a in _CATALOG
        ]

    @classmethod
    def for_host(cls, host: Host) -> "SimHost":
        return cls(host)

    # ------------------------------------------------------------------ #
    def execute(self, command: str, become: bool = False,
                streaming: bool = False) -> tuple[int, str, str]:
        c = command
        p = self.p

        # --- facts ----------------------------------------------------- #
        if "cat /etc/os-release" in c:
            return 0, _os_release(p["distro"], p["version"], p["pretty"], p["id_like"]), ""
        if c.strip() == "uname -r":
            return 0, p["kernel"] + "\n", ""
        if c.strip() == "uname -m":
            return 0, p["arch"] + "\n", ""
        if "for b in apt-get" in c:
            binmap = {"apt": "apt-get", "dnf": "dnf", "zypper": "zypper",
                      "pacman": "pacman", "apk": "apk"}
            return 0, binmap.get(p["pm"], "") + "\n", ""

        # Simple probes used by the connectivity self-test.
        if c.strip().startswith("echo ") and "&&" not in c and "||" not in c:
            return 0, c.strip()[5:].strip().strip("'\"") + "\n", ""
        if c.strip() == "id -u":
            return 0, "0\n", ""   # simulated sudo always succeeds as root

        # --- reboot ---------------------------------------------------- #
        if "shutdown -r" in c or c.strip() == "reboot":
            return 0, ("Broadcast message: The system is going down for reboot NOW!\n"
                       "Reboot signal sent (simulated).\n"), ""

        # --- reboot-required / restart -------------------------------- #
        if "/var/run/reboot-required" in c:
            return 0, ("yes" if p["reboot"] else "no") + "\n", ""
        if "needs-restarting -r" in c:
            return 0, ("0\n" if not p["reboot"] else "1\n"), ""
        if "needs-restarting -s" in c or "needrestart" in c or "zypper -n ps" in c:
            return 0, "\n".join(p["restart"]) + "\n", ""

        # --- update listing ------------------------------------------- #
        handler = getattr(self, f"_pm_{p['pm']}", None)
        if handler:
            res = handler(c, streaming)
            if res is not None:
                return res

        # Unrecognised command (e.g. an ad-hoc user script): echo a simulated
        # execution trace so the demo shows meaningful output. Package-manager
        # metadata commands (refresh/makecache) also land here but their output
        # is discarded by callers, so this is harmless.
        lines = [ln for ln in c.strip().splitlines() if ln.strip()]
        if lines:
            out = [f"[simulated {p['distro']}] $ {ln}" for ln in lines[:20]]
            out.append("[simulated] ok")
            return 0, "\n".join(out) + "\n", ""
        return 0, "", ""

    # ------------------------------------------------------------------ #
    # Per-manager command rendering
    # ------------------------------------------------------------------ #
    def _installed_names(self) -> str:
        return "\n".join(a.name for a in self.catalog if a.installed) + "\n"

    def _search(self, query: str) -> list[_App]:
        q = query.strip().strip("'\"").lower()
        return [a for a in self.catalog if q in a.name.lower() or q in a.summary.lower()]

    def _install_log(self, command: str) -> tuple[int, str, str]:
        dry = any(f in command for f in ("-s ", "--dry-run", "--simulate",
                                         "--assumeno", "--print", "tsflags=test"))
        head = "Simulating changes (no packages will be modified)\n" if dry else ""
        log = (
            head +
            "Reading package lists... Done\n"
            "Building dependency tree... Done\n"
            "The following NEW packages will be installed:\n"
            "Fetching packages...\n"
            "Unpacking...\n"
            "Setting up...\n"
            "Processing triggers...\n"
            + ("Simulation complete.\n" if dry else "Done.\n")
        )
        return 0, log, ""

    # ---- apt ---------------------------------------------------------- #
    def _pm_apt(self, c: str, streaming: bool):
        if "apt list --upgradable" in c:
            out = ["Listing..."]
            for u in self.p["updates"]:
                out.append(f"{u.name}/{u.repo} {u.new} amd64 "
                           f"[upgradable from: {u.old}]")
            return 0, "\n".join(out) + "\n", ""
        if "dpkg-query -W" in c:
            return 0, self._installed_names(), ""
        if "apt-cache search" in c:
            q = c.split("--names-only", 1)[1].strip()
            rows = [f"{a.name} - {a.summary}" for a in self._search(q)]
            return 0, "\n".join(rows) + "\n", ""
        if "apt-get install" in c or "dist-upgrade" in c:
            return self._install_log(c)
        return None

    # ---- dnf ---------------------------------------------------------- #
    def _pm_dnf(self, c: str, streaming: bool):
        if "check-update" in c:
            rows = [f"{u.name}.x86_64 {u.new} {u.repo}" for u in self.p["updates"]]
            return 100, "\n" + "\n".join(rows) + "\n", ""
        if "updateinfo list --security" in c:
            rows = []
            for u in self.p["updates"]:
                if u.security:
                    sev = {"critical": "Critical", "high": "Important",
                           "medium": "Moderate"}.get(u.severity, "Moderate")
                    rows.append(f"RLSA-2024:0001 {sev} {u.name}-{u.new}.x86_64")
            return 0, "\n".join(rows) + "\n", ""
        if "updateinfo list cves" in c:
            rows = []
            for u in self.p["updates"]:
                for cve in u.cves:
                    sev = {"critical": "Critical", "high": "Important",
                           "medium": "Moderate"}.get(u.severity, "Moderate")
                    rows.append(f"{cve} {sev} {u.name}-{u.new}.x86_64")
            return 0, "\n".join(rows) + "\n", ""
        if "rpm -qa" in c:
            return 0, self._installed_names(), ""
        if "dnf -q search" in c:
            q = c.split("search", 1)[1].strip()
            rows = [f"{a.name}.x86_64 : {a.summary}" for a in self._search(q)]
            return 0, "\n".join(rows) + "\n", ""
        if "dnf install" in c or "dnf upgrade" in c or "dnf downgrade" in c \
                or "dnf reinstall" in c:
            return self._install_log(c)
        return None

    # ---- zypper ------------------------------------------------------- #
    def _pm_zypper(self, c: str, streaming: bool):
        if "list-updates" in c:
            out = ["S | Repository | Name | Current | Available | Arch",
                   "--+------------+------+---------+-----------+-----"]
            for u in self.p["updates"]:
                out.append(f"v | {u.repo} | {u.name} | {u.old} | {u.new} | x86_64")
            return 0, "\n".join(out) + "\n", ""
        if "list-patches --category security" in c:
            out = ["Repository | Name | Category | Severity | Interactive | Status"]
            for u in self.p["updates"]:
                if u.security:
                    sev = {"critical": "critical", "high": "important",
                           "medium": "moderate"}.get(u.severity, "moderate")
                    out.append(f"{u.repo} | openSUSE-2024-{u.name} | security "
                               f"| {sev} | --- | needed")
            return 0, "\n".join(out) + "\n", ""
        if "list-patches --cve" in c:
            out = []
            for u in self.p["updates"]:
                for cve in u.cves:
                    out.append(f"{cve} | {u.name} | security | needed")
            return 0, "\n".join(out) + "\n", ""
        if "zypper -n -q search" in c:
            q = c.split("search", 1)[1].strip()
            out = ["S | Name | Summary | Type",
                   "--+------+---------+-----"]
            for a in self._search(q):
                flag = "i" if a.installed else " "
                out.append(f"{flag} | {a.name} | {a.summary} | package")
            return 0, "\n".join(out) + "\n", ""
        if "zypper" in c and ("install" in c or "update" in c or "patch" in c):
            return self._install_log(c)
        return None

    # ---- pacman ------------------------------------------------------- #
    def _pm_pacman(self, c: str, streaming: bool):
        if "checkupdates" in c or "pacman -Qu" in c:
            rows = [f"{u.name} {u.old} -> {u.new}" for u in self.p["updates"]]
            return 0, "\n".join(rows) + "\n", ""
        if "arch-audit" in c:
            rows = []
            for u in self.p["updates"]:
                if u.security and u.cves:
                    risk = "Critical" if u.severity == "critical" else "High"
                    rows.append(f"Package {u.name} is affected by "
                                f"{','.join(u.cves)}. {risk} risk!")
            return 0, "\n".join(rows) + "\n", ""
        if "pacman -Ss" in c:
            q = c.split("-Ss", 1)[1].strip()
            out = []
            for a in self._search(q):
                tag = " [installed]" if a.installed else ""
                out.append(f"extra/{a.name} {a.version}{tag}")
                out.append(f"    {a.summary}")
            return 0, "\n".join(out) + "\n", ""
        if "pacman -S" in c or "pacman -Syu" in c or "pacman -U" in c:
            return self._install_log(c)
        return None

    # ---- apk ---------------------------------------------------------- #
    def _pm_apk(self, c: str, streaming: bool):
        if "apk version -l" in c:
            if "grep -q '^linux-'" in c:
                return 0, ("yes" if self.p["reboot"] else "no") + "\n", ""
            rows = [f"{u.name}-{u.old} < {u.new}" for u in self.p["updates"]]
            return 0, "\n".join(rows) + "\n", ""
        if c.strip() == "apk info" or "apk info " in c:
            return 0, self._installed_names(), ""
        if "apk search -v" in c:
            q = c.split("-v", 1)[1].strip()
            rows = [f"{a.name}-{a.version} - {a.summary}" for a in self._search(q)]
            return 0, "\n".join(rows) + "\n", ""
        if "apk add" in c or "apk upgrade" in c:
            return self._install_log(c)
        return None
