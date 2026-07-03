"""Package-manager adapters.

Every supported distro family is represented by a :class:`PackageManager`
subclass that knows how to:

* refresh repository metadata,
* list available updates and flag the security ones,
* determine whether a reboot / service restart is pending,
* search the repositories for applications,
* build ``install`` and ``upgrade`` shell commands honouring default and
  advanced options.

Each adapter builds shell command strings and parses the tool's output into the
shared domain models.
"""
from __future__ import annotations

import re
import shlex
from typing import Optional

from .models import AppResult, InstallOptions, PackageUpdate, Severity, Vulnerability
from .ssh_client import Connection


# --------------------------------------------------------------------------- #
# Base
# --------------------------------------------------------------------------- #
class PackageManager:
    key: str = "base"
    display: str = "Package manager"

    # ---- discovery -------------------------------------------------------- #
    async def refresh(self, conn: Connection) -> None:
        """Update the local metadata cache (needs privilege)."""

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        raise NotImplementedError

    async def vulnerabilities(self, conn: Connection,
                              updates: list[PackageUpdate]) -> list[Vulnerability]:
        """Annotate *updates* in place with security/severity/cves and return
        a flat list of :class:`Vulnerability` records for the UI."""
        return []

    async def reboot_required(self, conn: Connection) -> bool:
        return False

    async def restart_services(self, conn: Connection) -> list[str]:
        return []

    # ---- app catalogue ---------------------------------------------------- #
    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        raise NotImplementedError

    # ---- command builders (pure) ----------------------------------------- #
    def build_install_cmd(self, opts: InstallOptions) -> str:
        raise NotImplementedError

    def build_upgrade_cmd(self, *, security_only: bool = False,
                          packages: Optional[list[str]] = None,
                          assume_yes: bool = True, dry_run: bool = False) -> str:
        raise NotImplementedError

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        """Downgrade *packages* (name -> previous version) to roll back an upgrade."""
        raise NotImplementedError

    # Install a package file that has already been copied onto the host.
    _LOCAL_INSTALL = {
        "apt": "apt-get install -y {p}",
        "dnf": "dnf install -y {p}",
        "zypper": "zypper -n install --allow-unsigned-rpm {p}",
        "pacman": "pacman -U --noconfirm {p}",
        "apk": "apk add --allow-untrusted {p}",
    }

    def build_install_local_cmd(self, path: str) -> str:
        tmpl = self._LOCAL_INSTALL.get(self.key)
        if not tmpl:
            raise NotImplementedError(f"local install unsupported for {self.key}")
        return tmpl.format(p=shlex.quote(path))


def _installed_matcher(names_output: str) -> set[str]:
    return {ln.strip() for ln in names_output.splitlines() if ln.strip()}


# --------------------------------------------------------------------------- #
# APT — Debian / Ubuntu / Mint / Kali ...
# --------------------------------------------------------------------------- #
class Apt(PackageManager):
    key = "apt"
    display = "APT (Debian/Ubuntu)"

    async def refresh(self, conn: Connection) -> None:
        await conn.run("apt-get update -q", become=True)

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        res = await conn.run("apt list --upgradable 2>/dev/null")
        updates: list[PackageUpdate] = []
        # e.g. "nginx/jammy-security 1.24.0-1 amd64 [upgradable from: 1.22.0-1]"
        pat = re.compile(
            r"^(?P<name>[^/]+)/(?P<repo>\S+)\s+(?P<newv>\S+)\s+\S+"
            r"(?:\s+\[upgradable from:\s+(?P<oldv>[^\]]+)\])?"
        )
        for line in res.stdout.splitlines():
            if "/" not in line or line.startswith("Listing"):
                continue
            m = pat.match(line.strip())
            if not m:
                continue
            repo = m.group("repo")
            security = "-security" in repo or "security" in repo.lower()
            updates.append(PackageUpdate(
                name=m.group("name"),
                current_version=m.group("oldv"),
                new_version=m.group("newv"),
                repo=repo,
                security=security,
                severity="high" if security else "unknown",
            ))
        return updates

    async def vulnerabilities(self, conn, updates) -> list[Vulnerability]:
        # APT exposes no CVE metadata locally; the security *origin* is the best
        # signal available. Emit one advisory-style record per security package.
        vulns: list[Vulnerability] = []
        for u in updates:
            if u.security:
                vulns.append(Vulnerability(
                    cve=f"USN/{u.repo}",
                    severity=u.severity,
                    package=u.name,
                    fixed_version=u.new_version,
                    description=f"Security update available from {u.repo}",
                ))
        return vulns

    async def reboot_required(self, conn: Connection) -> bool:
        res = await conn.run("test -f /var/run/reboot-required && echo yes || echo no")
        return res.stdout.strip() == "yes"

    async def restart_services(self, conn: Connection) -> list[str]:
        res = await conn.run(
            "command -v needrestart >/dev/null 2>&1 && "
            "needrestart -b -r l 2>/dev/null || true", become=True)
        svcs = re.findall(r"NEEDRESTART-SVC:\s*(\S+)", res.stdout)
        return sorted(set(svcs))

    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        # Search package names *and* descriptions so partial / topic queries
        # (e.g. "web server", "sql") match, not just exact names.
        q = shlex.quote(query)
        res = await conn.run(f"apt-cache search {q}")
        inst = _installed_matcher(
            (await conn.run("dpkg-query -W -f='${Package}\\n' 2>/dev/null")).stdout)
        out: list[AppResult] = []
        for line in res.stdout.splitlines():
            if " - " not in line:
                continue
            name, _, summary = line.partition(" - ")
            name = name.strip()
            out.append(AppResult(name=name, summary=summary.strip(),
                                 installed=name in inst))
        return out[:100]

    def build_install_cmd(self, opts: InstallOptions) -> str:
        parts = ["apt-get", "install"]
        if opts.assume_yes:
            parts.append("-y")
        if opts.dry_run:
            parts.append("-s")
        if opts.no_recommends:
            parts.append("--no-install-recommends")
        if opts.reinstall:
            parts.append("--reinstall")
        if opts.allow_downgrade:
            parts.append("--allow-downgrades")
        if opts.from_repo:
            parts += ["-t", shlex.quote(opts.from_repo)]
        parts += opts.extra_flags
        for pkg in opts.packages:
            spec = f"{pkg}={opts.version}" if opts.version else pkg
            parts.append(shlex.quote(spec))
        return " ".join(parts)

    def build_upgrade_cmd(self, *, security_only=False, packages=None,
                          assume_yes=True, dry_run=False) -> str:
        y = "-y" if assume_yes else ""
        s = "-s" if dry_run else ""
        if security_only and packages:
            pkgs = " ".join(shlex.quote(p) for p in packages)
            return f"apt-get install {y} {s} --only-upgrade {pkgs}".strip()
        return f"apt-get {y} {s} dist-upgrade".strip()

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        specs = " ".join(shlex.quote(f"{n}={v}") for n, v in packages.items())
        return f"apt-get install -y --allow-downgrades {specs}"


# --------------------------------------------------------------------------- #
# DNF / YUM — RHEL / Fedora / Rocky / Alma / Amazon ...
# --------------------------------------------------------------------------- #
class Dnf(PackageManager):
    key = "dnf"
    display = "DNF/YUM (RHEL/Fedora)"

    async def refresh(self, conn: Connection) -> None:
        await conn.run("dnf -q -y makecache", become=True)

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        # check-update exits 100 when updates exist; parse "name.arch  ver  repo".
        res = await conn.run("dnf -q check-update 2>/dev/null")
        updates: list[PackageUpdate] = []
        for line in res.stdout.splitlines():
            line = line.rstrip()
            if not line or line.startswith("Obsoleting") or line.startswith("Last metadata"):
                continue
            cols = line.split()
            if len(cols) < 3 or "." not in cols[0]:
                continue
            name = cols[0].rsplit(".", 1)[0]
            updates.append(PackageUpdate(
                name=name, new_version=cols[1], repo=cols[2]))
        return updates

    async def vulnerabilities(self, conn, updates) -> list[Vulnerability]:
        by_name = {u.name: u for u in updates}
        vulns: list[Vulnerability] = []
        # advisory -> severity -> package  (columns vary; parse leniently)
        sec = await conn.run("dnf -q updateinfo list --security 2>/dev/null")
        sev_by_pkg: dict[str, Severity] = {}
        for line in sec.stdout.splitlines():
            cols = line.split()
            if len(cols) < 3:
                continue
            advisory, severity, pkg_nvr = cols[0], cols[1], cols[2]
            if not advisory[0:1].isalpha():
                continue
            name = re.split(r"-\d", pkg_nvr, 1)[0]
            sev = _norm_severity(severity)
            sev_by_pkg[name] = sev
            if name in by_name:
                u = by_name[name]
                u.security = True
                u.severity = sev
        # CVE mapping
        cve_res = await conn.run("dnf -q updateinfo list cves 2>/dev/null")
        for line in cve_res.stdout.splitlines():
            m = re.search(r"(CVE-\d{4}-\d+)\s+(\S+)\s+(\S+)", line)
            if not m:
                continue
            cve, sev, pkg_nvr = m.group(1), m.group(2), m.group(3)
            name = re.split(r"-\d", pkg_nvr, 1)[0]
            severity = _norm_severity(sev)
            if name in by_name and cve not in by_name[name].cves:
                by_name[name].cves.append(cve)
                by_name[name].security = True
            vulns.append(Vulnerability(cve=cve, severity=severity, package=name))
        return vulns

    async def reboot_required(self, conn: Connection) -> bool:
        res = await conn.run("dnf -q needs-restarting -r >/dev/null 2>&1; echo $?", become=True)
        return res.stdout.strip().endswith("1")

    async def restart_services(self, conn: Connection) -> list[str]:
        res = await conn.run("dnf -q needs-restarting -s 2>/dev/null || true", become=True)
        return sorted({ln.strip() for ln in res.stdout.splitlines() if ln.strip()})[:50]

    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        q = shlex.quote(query)
        res = await conn.run(f"dnf -q search {q} 2>/dev/null")
        inst = _installed_matcher(
            (await conn.run("rpm -qa --qf '%{NAME}\\n' 2>/dev/null")).stdout)
        out: list[AppResult] = []
        for line in res.stdout.splitlines():
            if " : " not in line or line.startswith("="):
                continue
            name, _, summary = line.partition(" : ")
            name = name.strip().rsplit(".", 1)[0]
            out.append(AppResult(name=name, summary=summary.strip(),
                                 installed=name in inst))
        return out[:100]

    def build_install_cmd(self, opts: InstallOptions) -> str:
        verb = "reinstall" if opts.reinstall else (
            "downgrade" if opts.allow_downgrade and not opts.version else "install")
        parts = ["dnf", verb]
        if opts.assume_yes and not opts.dry_run:
            parts.append("-y")
        if opts.dry_run:
            parts.append("--assumeno")
        if opts.no_recommends:
            parts.append("--setopt=install_weak_deps=False")
        if opts.from_repo:
            parts.append(f"--enablerepo={shlex.quote(opts.from_repo)}")
        parts += opts.extra_flags
        for pkg in opts.packages:
            spec = f"{pkg}-{opts.version}" if opts.version else pkg
            parts.append(shlex.quote(spec))
        return " ".join(parts)

    def build_upgrade_cmd(self, *, security_only=False, packages=None,
                          assume_yes=True, dry_run=False) -> str:
        parts = ["dnf", "upgrade"]
        if security_only:
            parts.append("--security")
        parts.append("--assumeno" if dry_run else ("-y" if assume_yes else ""))
        if packages:
            parts += [shlex.quote(p) for p in packages]
        return " ".join(p for p in parts if p)

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        specs = " ".join(shlex.quote(f"{n}-{v}") for n, v in packages.items())
        return f"dnf downgrade -y {specs}"


# --------------------------------------------------------------------------- #
# Zypper — openSUSE / SLES
# --------------------------------------------------------------------------- #
class Zypper(PackageManager):
    key = "zypper"
    display = "Zypper (openSUSE/SLES)"

    async def refresh(self, conn: Connection) -> None:
        await conn.run("zypper -n refresh", become=True)

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        res = await conn.run("zypper -n -q list-updates 2>/dev/null")
        updates: list[PackageUpdate] = []
        for line in res.stdout.splitlines():
            if not line.startswith("v |"):
                continue
            cols = [c.strip() for c in line.split("|")]
            # v | repo | name | current | available | arch
            if len(cols) >= 6:
                updates.append(PackageUpdate(
                    name=cols[2], current_version=cols[3],
                    new_version=cols[4], repo=cols[1]))
        return updates

    async def vulnerabilities(self, conn, updates) -> list[Vulnerability]:
        by_name = {u.name: u for u in updates}
        vulns: list[Vulnerability] = []
        res = await conn.run("zypper -n -q list-patches --category security 2>/dev/null")
        for line in res.stdout.splitlines():
            cols = [c.strip() for c in line.split("|")]
            if len(cols) < 5 or cols[0] in ("Repository", "Name", ""):
                continue
            # repo | name | category | severity | interactive | status
            name, severity = cols[1], _norm_severity(cols[3]) if len(cols) > 3 else "unknown"
            if name in by_name:
                by_name[name].security = True
                by_name[name].severity = severity
        # CVE listing
        cve_res = await conn.run("zypper -n -q list-patches --cve 2>/dev/null")
        for line in cve_res.stdout.splitlines():
            m = re.search(r"(CVE-\d{4}-\d+)", line)
            if not m:
                continue
            cols = [c.strip() for c in line.split("|")]
            pkg = cols[1] if len(cols) > 1 else ""
            vulns.append(Vulnerability(cve=m.group(1), package=pkg,
                                       severity="high"))
        return vulns

    async def reboot_required(self, conn: Connection) -> bool:
        res = await conn.run("zypper -n ps -s 2>/dev/null | grep -qi 'reboot' && echo yes || echo no")
        return "yes" in res.stdout

    async def restart_services(self, conn: Connection) -> list[str]:
        res = await conn.run("zypper -n ps -sss 2>/dev/null || true", become=True)
        return sorted({ln.strip() for ln in res.stdout.splitlines() if ln.strip()})[:50]

    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        q = shlex.quote(query)
        res = await conn.run(f"zypper -n -q search {q} 2>/dev/null")
        out: list[AppResult] = []
        for line in res.stdout.splitlines():
            cols = [c.strip() for c in line.split("|")]
            if len(cols) < 3 or cols[1] in ("Name", ""):
                continue
            installed = cols[0] == "i"
            out.append(AppResult(name=cols[1], summary=cols[2] if len(cols) > 2 else None,
                                 installed=installed))
        return out[:100]

    def build_install_cmd(self, opts: InstallOptions) -> str:
        parts = ["zypper"]
        if opts.assume_yes:
            parts.append("-n")
        parts.append("install")
        if opts.dry_run:
            parts.append("--dry-run")
        if opts.no_recommends:
            parts.append("--no-recommends")
        if opts.reinstall:
            parts.append("--force")
        if opts.allow_downgrade:
            parts.append("--oldpackage")
        if opts.from_repo:
            parts += ["--repo", shlex.quote(opts.from_repo)]
        parts += opts.extra_flags
        for pkg in opts.packages:
            spec = f"{pkg}={opts.version}" if opts.version else pkg
            parts.append(shlex.quote(spec))
        return " ".join(parts)

    def build_upgrade_cmd(self, *, security_only=False, packages=None,
                          assume_yes=True, dry_run=False) -> str:
        n = "-n" if assume_yes else ""
        dry = "--dry-run" if dry_run else ""
        if security_only:
            return f"zypper {n} patch {dry} --category security".strip()
        return f"zypper {n} {dry} update".strip()

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        specs = " ".join(shlex.quote(f"{n}={v}") for n, v in packages.items())
        return f"zypper -n install --oldpackage {specs}"


# --------------------------------------------------------------------------- #
# Pacman — Arch / Manjaro
# --------------------------------------------------------------------------- #
class Pacman(PackageManager):
    key = "pacman"
    display = "Pacman (Arch)"

    async def refresh(self, conn: Connection) -> None:
        await conn.run("pacman -Sy --noconfirm", become=True)

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        # `checkupdates` (pacman-contrib) is safe; fall back to `pacman -Qu`.
        res = await conn.run(
            "command -v checkupdates >/dev/null 2>&1 && checkupdates || pacman -Qu 2>/dev/null")
        updates: list[PackageUpdate] = []
        for line in res.stdout.splitlines():
            m = re.match(r"^(\S+)\s+(\S+)\s*->\s*(\S+)", line)
            if m:
                updates.append(PackageUpdate(
                    name=m.group(1), current_version=m.group(2),
                    new_version=m.group(3), repo="arch"))
        return updates

    async def vulnerabilities(self, conn, updates) -> list[Vulnerability]:
        by_name = {u.name: u for u in updates}
        vulns: list[Vulnerability] = []
        res = await conn.run(
            "command -v arch-audit >/dev/null 2>&1 && arch-audit 2>/dev/null || true")
        for line in res.stdout.splitlines():
            m = re.search(r"Package (\S+) is affected by (.+?)\.", line)
            if not m:
                continue
            pkg = m.group(1)
            cves = re.findall(r"CVE-\d{4}-\d+", m.group(2))
            severity: Severity = "critical" if "critical" in line.lower() else (
                "high" if "high" in line.lower() else "medium")
            if pkg in by_name:
                by_name[pkg].security = True
                by_name[pkg].severity = severity
                by_name[pkg].cves.extend(cves)
            for cve in cves or ["(advisory)"]:
                vulns.append(Vulnerability(cve=cve, package=pkg, severity=severity))
        return vulns

    async def reboot_required(self, conn: Connection) -> bool:
        # Kernel or systemd upgrade implies reboot on Arch.
        res = await conn.run(
            "pacman -Qu 2>/dev/null | grep -Eiq '^(linux|systemd) ' && echo yes || echo no")
        return "yes" in res.stdout

    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        q = shlex.quote(query)
        res = await conn.run(f"pacman -Ss {q} 2>/dev/null")
        out: list[AppResult] = []
        lines = res.stdout.splitlines()
        for i, line in enumerate(lines):
            m = re.match(r"^\S+/(\S+)\s+(\S+)(\s+\[installed[^\]]*\])?", line)
            if m:
                summary = lines[i + 1].strip() if i + 1 < len(lines) else None
                out.append(AppResult(name=m.group(1), version=m.group(2),
                                     summary=summary,
                                     installed=bool(m.group(3))))
        return out[:100]

    def build_install_cmd(self, opts: InstallOptions) -> str:
        parts = ["pacman", "-S"]
        if opts.assume_yes:
            parts.append("--noconfirm")
        if opts.dry_run:
            parts.append("--print")
        if not opts.reinstall:
            parts.append("--needed")
        parts += opts.extra_flags
        parts += [shlex.quote(p) for p in opts.packages]
        return " ".join(parts)

    def build_upgrade_cmd(self, *, security_only=False, packages=None,
                          assume_yes=True, dry_run=False) -> str:
        conf = "--noconfirm" if assume_yes else ""
        if dry_run:
            return "pacman -Qu"  # list only; Arch has no true dry-run upgrade
        return f"pacman -Syu {conf}".strip()

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        # Downgrade from the local package cache (pacman-contrib keeps old builds).
        globs = " ".join(f"/var/cache/pacman/pkg/{n}-{v}-*.pkg.tar.*"
                         for n, v in packages.items())
        return f"pacman -U --noconfirm {globs}"


# --------------------------------------------------------------------------- #
# APK — Alpine
# --------------------------------------------------------------------------- #
class Apk(PackageManager):
    key = "apk"
    display = "APK (Alpine)"

    async def refresh(self, conn: Connection) -> None:
        await conn.run("apk update", become=True)

    async def list_updates(self, conn: Connection) -> list[PackageUpdate]:
        res = await conn.run("apk version -l '<' 2>/dev/null")
        updates: list[PackageUpdate] = []
        for line in res.stdout.splitlines():
            m = re.match(r"^(\S+?)-(\d\S*)\s+<\s+(\S+)", line)
            if m:
                updates.append(PackageUpdate(
                    name=m.group(1), current_version=m.group(2),
                    new_version=m.group(3), repo="alpine"))
        return updates

    async def reboot_required(self, conn: Connection) -> bool:
        res = await conn.run(
            "apk version -l '<' 2>/dev/null | grep -q '^linux-' && echo yes || echo no")
        return "yes" in res.stdout

    async def search(self, conn: Connection, query: str) -> list[AppResult]:
        # -d also searches package descriptions, not only names.
        q = shlex.quote(query)
        res = await conn.run(f"apk search -v -d {q} 2>/dev/null")
        inst = _installed_matcher(
            (await conn.run("apk info 2>/dev/null")).stdout)
        out: list[AppResult] = []
        for line in res.stdout.splitlines():
            m = re.match(r"^(\S+?)-(\d\S*)\s+-\s+(.*)$", line)
            if m:
                out.append(AppResult(name=m.group(1), version=m.group(2),
                                     summary=m.group(3),
                                     installed=m.group(1) in inst))
        return out[:100]

    def build_install_cmd(self, opts: InstallOptions) -> str:
        parts = ["apk", "add"]
        if opts.dry_run:
            parts.append("--simulate")
        parts += opts.extra_flags
        for pkg in opts.packages:
            spec = f"{pkg}={opts.version}" if opts.version else pkg
            parts.append(shlex.quote(spec))
        return " ".join(parts)

    def build_upgrade_cmd(self, *, security_only=False, packages=None,
                          assume_yes=True, dry_run=False) -> str:
        if dry_run:
            return "apk upgrade --simulate"
        return "apk upgrade"

    def build_rollback_cmd(self, packages: dict[str, str]) -> str:
        specs = " ".join(shlex.quote(f"{n}={v}") for n, v in packages.items())
        return f"apk add {specs}"


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
_SEVERITY_MAP = {
    "critical": "critical", "important": "high", "high": "high",
    "moderate": "medium", "medium": "medium", "low": "low",
    "minor": "low", "unspecified": "unknown", "none": "unknown",
}


def _norm_severity(raw: str) -> Severity:
    return _SEVERITY_MAP.get((raw or "").strip().lower(), "unknown")  # type: ignore[return-value]


_REGISTRY: dict[str, PackageManager] = {
    "apt": Apt(), "dnf": Dnf(), "zypper": Zypper(),
    "pacman": Pacman(), "apk": Apk(),
}


def get_manager(pkg_manager: str) -> Optional[PackageManager]:
    return _REGISTRY.get(pkg_manager)


def supported() -> list[str]:
    return list(_REGISTRY)
