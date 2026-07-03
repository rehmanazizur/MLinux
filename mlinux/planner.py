"""Build a minimal-downtime upgrade plan from the latest scan results.

The planner turns per-host scan data + fleet metadata (group / canary / role)
into an ordered set of phases that:

* apply security-critical hosts first (``security_first``),
* never take more than ``max_group_parallel`` members of the same replica
  *group* down at once (``rolling``), keeping services available, and
* isolate canaries into the opening phase so a bad patch is caught early.

Each phase reports estimated apply time and service downtime so an operator can
see the trade-off before executing.
"""
from __future__ import annotations

from collections import Counter
from typing import Optional

from . import db
from .models import (Host, PlanPhase, PlanRequest, PlanStepHost, PlanStrategy,
                     ScanResult, Severity, UpgradePlan)

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
_REBOOT_S = 90
_RESTART_S = 8
_PER_UPDATE_S = 4


def _highest_severity(scan: ScanResult, security_only: bool) -> Severity:
    best = "unknown"
    for u in scan.updates:
        if security_only and not u.security:
            continue
        if _SEV_RANK[u.severity] > _SEV_RANK[best]:
            best = u.severity
    return best  # type: ignore[return-value]


def _counts(scan: ScanResult, security_only: bool) -> tuple[int, int]:
    total = sum(1 for u in scan.updates if not security_only or u.security)
    security = scan.security_count
    return total, security


def _reboot_for(scan: ScanResult, mode: str) -> bool:
    if mode == "never":
        return False
    if mode == "always":
        return True
    return scan.reboot_required


def _step(host: Host, scan: ScanResult, req: PlanRequest) -> Optional[PlanStepHost]:
    total, security = _counts(scan, req.security_only)
    if total == 0:
        return None
    reboot = _reboot_for(scan, req.reboot)
    downtime = (_REBOOT_S if reboot else len(scan.restart_services) * _RESTART_S)
    return PlanStepHost(
        host_id=host.id, host_name=host.name,
        updates=total, security=security,
        reboot_required=reboot, restart_services=scan.restart_services,
        est_downtime_s=downtime,
        highest_severity=_highest_severity(scan, req.security_only),
    )


def _apply_seconds(step: PlanStepHost) -> int:
    return (step.updates * _PER_UPDATE_S
            + (_REBOOT_S if step.reboot_required else 0)
            + len(step.restart_services) * _RESTART_S)


def _batch_by_group(steps: list[PlanStepHost], hosts_by_id: dict[int, Host],
                    max_parallel: int) -> list[list[PlanStepHost]]:
    """Greedily pack steps into phases; a non-null group appears at most
    ``max_parallel`` times per phase. Ungrouped hosts have no constraint."""
    phases: list[list[PlanStepHost]] = []
    counters: list[Counter] = []
    for step in steps:
        group = hosts_by_id[step.host_id].group
        placed = False
        if group is None:
            # No availability constraint — first phase is fine.
            if not phases:
                phases.append([]); counters.append(Counter())
            phases[0].append(step)
            placed = True
        else:
            for phase, cnt in zip(phases, counters):
                if cnt[group] < max_parallel:
                    phase.append(step); cnt[group] += 1
                    placed = True
                    break
        if not placed:
            cnt = Counter()
            if group is not None:
                cnt[group] += 1
            phases.append([step]); counters.append(cnt)
    return [p for p in phases if p]


def build_plan(req: PlanRequest) -> UpgradePlan:
    hosts = {h.id: h for h in db.list_hosts()}
    scans = db.all_scans()

    target_ids = req.host_ids or list(scans.keys())
    steps: list[PlanStepHost] = []
    notes: list[str] = []

    for hid in target_ids:
        host = hosts.get(hid)
        scan = scans.get(hid)
        if not host or not scan or not scan.ok:
            continue
        step = _step(host, scan, req)
        if step:
            steps.append(step)
        if req.security_only and scan.pkg_manager in ("pacman", "apk"):
            notes.append(
                f"{host.name}: {scan.pkg_manager} has no security-only channel; "
                "a full upgrade will be applied for its security fixes.")

    if not steps:
        return UpgradePlan(strategy=req.strategy, security_only=req.security_only,
                           phases=[], total_hosts=0, total_updates=0,
                           total_security=0, est_wallclock_s=0, reboots_required=0,
                           notes=["No hosts have applicable updates."])

    # Priority ordering.
    if req.strategy == PlanStrategy.security_first:
        steps.sort(key=lambda s: (-_SEV_RANK[s.highest_severity], -s.security))
    else:
        steps.sort(key=lambda s: (-s.security, -s.updates))

    canaries = [s for s in steps if hosts[s.host_id].canary]
    rest = [s for s in steps if not hosts[s.host_id].canary]

    phases: list[PlanPhase] = []
    idx = 0

    def add_phase(group_steps: list[PlanStepHost], title: str, reason: str,
                  parallel: bool) -> None:
        nonlocal idx
        if not group_steps:
            return
        if parallel:
            duration = max(_apply_seconds(s) for s in group_steps)
        else:
            duration = sum(_apply_seconds(s) for s in group_steps)
        phases.append(PlanPhase(
            index=idx, title=title, reason=reason, hosts=group_steps,
            est_duration_s=duration, parallel=parallel))
        idx += 1

    if req.strategy == PlanStrategy.all_at_once:
        add_phase(canaries + rest, "Apply to entire fleet",
                  "all_at_once strategy — maximum speed, availability not preserved",
                  parallel=True)
        notes.append("all_at_once can cause simultaneous downtime across a group.")
    else:
        # Canary phase(s) first.
        for batch in _batch_by_group(canaries, hosts, max(1, req.max_group_parallel)):
            add_phase(batch, "Canary rollout",
                      "Validate patches on canary hosts before the fleet",
                      parallel=True)
        # Rolling batches for the rest.
        for batch in _batch_by_group(rest, hosts, max(1, req.max_group_parallel)):
            add_phase(batch, "Rolling batch",
                      f"At most {max(1, req.max_group_parallel)} host(s) per group "
                      "down at once to preserve availability",
                      parallel=True)

    ungrouped = [s for s in rest if hosts[s.host_id].group is None]
    if ungrouped and req.strategy != PlanStrategy.all_at_once:
        notes.append(f"{len(ungrouped)} host(s) have no 'group' set and are treated "
                     "as independent (no availability constraint).")

    return UpgradePlan(
        strategy=req.strategy,
        security_only=req.security_only,
        phases=phases,
        total_hosts=len(steps),
        total_updates=sum(s.updates for s in steps),
        total_security=sum(s.security for s in steps),
        est_wallclock_s=sum(p.est_duration_s for p in phases),
        reboots_required=sum(1 for s in steps if s.reboot_required),
        notes=notes,
    )
