"""System health / log diagnostics.

Collects OS-level logs and state from a host (systemd, journald, dmesg, disk
usage, syslog, package-manager audit) and classifies entries that indicate the
system is — or may become — unstable: failed services, kernel/driver faults,
out-of-memory kills, filesystem I/O errors, full disks, process crashes, etc.

Distro-agnostic and defensive: every probe tolerates missing tools (e.g. a
non-systemd host falls back to /var/log and dmesg).
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

from . import db
from .models import HealthFinding, HealthReport, Host
from .ssh_client import connect

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

# Ordered most-severe first: each log line is classified by the FIRST match.
# (compiled regex, category, severity, title)
_RULES: list[tuple[re.Pattern, str, str, str]] = [
    (re.compile(r"oom-killer|Out of memory: Kill", re.I), "memory", "critical",
     "Out-of-memory killer triggered"),
    (re.compile(r"No space left on device", re.I), "disk", "critical",
     "No space left on device"),
    (re.compile(r"Remounting filesystem read-only|EXT4-fs error|XFS.*(error|corrupt)|"
                r"BTRFS error|Buffer I/O error|blk_update_request.*I/O error|"
                r"critical (target|medium) error", re.I), "filesystem", "critical",
     "Filesystem / disk I/O errors"),
    (re.compile(r"kernel BUG at|BUG: unable to handle|Oops:|Kernel panic|general protection fault",
                re.I), "kernel", "critical", "Kernel oops / BUG / panic"),
    (re.compile(r"Hardware Error|Machine check events logged|\bMCE\b|"
                r"Core temperature above threshold|thermal.*(critical|throttl)", re.I),
     "kernel", "high", "Hardware / thermal errors"),
    (re.compile(r"watchdog: BUG: soft lockup|rcu_sched.*stall|hung_task|"
                r"task .* blocked for more than", re.I), "kernel", "high",
     "Task hangs / soft lockups"),
    (re.compile(r"nvme\d+.*(error|timeout|reset|failed)|ata\d+.*(error|failed|hard resetting)|"
                r"scsi.*(error|aborting)|md/raid.*(fail|degraded)", re.I), "driver", "high",
     "Storage driver / disk errors"),
    (re.compile(r"firmware.*fail|Direct firmware load.*failed|failed to load firmware|"
                r"probe.*failed|module.*(taint|failed to load)", re.I), "driver", "high",
     "Driver / firmware load failures"),
    (re.compile(r"segfault at|general protection|traps:.*trap|core dumped", re.I), "app",
     "high", "Application crashes (segfault / core dump)"),
    (re.compile(r"Failed to start|entered failed state|start request repeated too quickly|"
                r"Main process exited.*(FAILURE|code=exited, status=[1-9])", re.I), "service",
     "high", "Service start/exit failures"),
    (re.compile(r"link is down|carrier lost|NIC Link is Down|eth\d+.*(reset|error)|"
                r"e1000e?.*(Reset|hang)", re.I), "driver", "medium",
     "Network driver / link errors"),
    (re.compile(r"authentication failure|Failed password|possible break-in|"
                r"invalid user|POSSIBLE BREAK-IN", re.I), "security", "medium",
     "Repeated authentication failures"),
    (re.compile(r"USB disconnect|device descriptor read.*error|reset (high|full|super)-speed",
                re.I), "driver", "low", "USB / device resets"),
]


def _worst(findings: list[HealthFinding]) -> str:
    best = 0
    for f in findings:
        best = max(best, _SEV_RANK.get(f.severity, 0))
    return {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "none"}[best]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


async def _collect(conn) -> dict[str, str]:
    async def run(cmd: str) -> str:
        try:
            return (await conn.run(cmd, become=True, timeout=60)).stdout
        except Exception:
            return ""

    return {
        "state": (await run("systemctl is-system-running 2>/dev/null")).strip(),
        "failed": await run("systemctl --failed --no-legend --plain 2>/dev/null"),
        "journal": await run("journalctl -p err -b --no-pager -q 2>/dev/null | tail -n 400"),
        "kernel": await run("journalctl -k -b --no-pager -q 2>/dev/null | tail -n 400"),
        "dmesg": await run("dmesg --level=err,warn 2>/dev/null | tail -n 300"),
        "df": await run("df -P 2>/dev/null"),
        "syslog": await run("tail -n 300 /var/log/messages 2>/dev/null; "
                            "tail -n 300 /var/log/syslog 2>/dev/null"),
        "dpkg": await run("command -v dpkg >/dev/null 2>&1 && dpkg --audit 2>/dev/null "
                          "| head -n 40 || true"),
    }


def analyze(data: dict[str, str]) -> tuple[str, list[str], list[HealthFinding]]:
    findings: list[HealthFinding] = []
    state = data.get("state") or None

    # --- failed systemd units ------------------------------------------- #
    failed_units = [ln.split()[0] for ln in data.get("failed", "").splitlines()
                    if ln.strip() and not ln.startswith("0 ")]
    if failed_units:
        findings.append(HealthFinding(
            category="service", severity="high", source="systemctl",
            title=f"{len(failed_units)} failed service unit(s)",
            detail=", ".join(failed_units[:20]), count=len(failed_units),
            sample=failed_units[0]))
    if state and state not in ("running", "", "unknown"):
        findings.append(HealthFinding(
            category="service", severity="medium" if state == "degraded" else "low",
            source="systemctl", title=f"systemd state: {state}",
            detail="System manager reports it is not fully running."))

    # --- disk usage ----------------------------------------------------- #
    for line in data.get("df", "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        cap, mount = parts[-2], parts[-1]
        if mount.startswith(("/dev", "/run", "/sys", "/proc")) or "%" not in cap:
            continue
        try:
            pct = int(cap.rstrip("%"))
        except ValueError:
            continue
        if pct >= 90:
            findings.append(HealthFinding(
                category="disk", severity="critical" if pct >= 97 else "high",
                source="df", title=f"Filesystem {pct}% full at {mount}",
                detail="A full filesystem can crash services and corrupt data.",
                sample=line.strip()))

    # --- package manager broken state ----------------------------------- #
    if data.get("dpkg", "").strip():
        findings.append(HealthFinding(
            category="packages", severity="medium", source="dpkg",
            title="Broken / half-configured packages",
            detail="dpkg --audit reported packages in an inconsistent state.",
            sample=data["dpkg"].strip().splitlines()[0]))

    # --- classify log lines --------------------------------------------- #
    agg: dict[tuple[str, str], HealthFinding] = {}
    for source in ("journal", "kernel", "dmesg", "syslog"):
        for raw in data.get(source, "").splitlines():
            line = raw.strip()
            if not line:
                continue
            for pat, cat, sev, title in _RULES:
                if pat.search(line):
                    key = (cat, title)
                    if key in agg:
                        agg[key].count += 1
                    else:
                        agg[key] = HealthFinding(
                            category=cat, severity=sev, source=source, title=title,
                            count=1, sample=line[:300])
                    break
    findings.extend(agg.values())

    findings.sort(key=lambda f: (-_SEV_RANK.get(f.severity, 0), -f.count))
    return state, failed_units, findings


async def check_host(host: Host) -> HealthReport:
    report = HealthReport(host_id=host.id, host_name=host.name, checked_at=_now())
    conn = None
    try:
        conn = await connect(host)
        data = await _collect(conn)
        state, failed_units, findings = analyze(data)
        report.system_state = state
        report.failed_units = failed_units
        report.findings = findings
        report.risk = _worst(findings)
        report.ok = True
    except Exception as exc:  # noqa: BLE001
        report.ok = False
        report.error = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            await conn.close()
    db.save_health(report)
    return report
