"""Maintenance-window scheduler.

Evaluates cron expressions (UTC) against the wall clock and fires auto-upgrade
jobs when a schedule is due. Cron format: ``min hour day-of-month month
day-of-week`` supporting ``*``, ``*/n``, ranges (``a-b``) and comma lists.
Day-of-week is cron-style (Sun=0, also accepts 7).
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import config, db
from .models import PlanRequest, Schedule


# --------------------------------------------------------------------------- #
# Cron matching
# --------------------------------------------------------------------------- #
def _parse_field(expr: str, lo: int, hi: int) -> set[int]:
    values: set[int] = set()
    for part in expr.split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            rng, step_s = part.split("/", 1)
            step = int(step_s)
        else:
            rng = part
        if rng in ("*", ""):
            start, end = lo, hi
        elif "-" in rng:
            a, b = rng.split("-", 1)
            start, end = int(a), int(b)
        else:
            start = end = int(rng)
        values.update(range(start, end + 1, step))
    return values


def cron_match(cron: str, dt: datetime) -> bool:
    fields = cron.split()
    if len(fields) != 5:
        return False
    try:
        minute = _parse_field(fields[0], 0, 59)
        hour = _parse_field(fields[1], 0, 23)
        dom = _parse_field(fields[2], 1, 31)
        month = _parse_field(fields[3], 1, 12)
        dow = _parse_field(fields[4], 0, 7)
    except ValueError:
        return False
    cron_dow = dt.isoweekday() % 7          # Mon=1..Sun=7 -> Sun=0
    dow_ok = cron_dow in dow or (cron_dow == 0 and 7 in dow)
    return (dt.minute in minute and dt.hour in hour and dt.day in dom
            and dt.month in month and dow_ok)


def next_run(cron: str, after: Optional[datetime] = None,
             horizon_days: int = 90) -> Optional[str]:
    """First minute at/after *after* (exclusive of the current minute) matching."""
    start = (after or datetime.now(timezone.utc)).replace(second=0, microsecond=0)
    for i in range(1, horizon_days * 24 * 60 + 1):
        cand = start + timedelta(minutes=i)
        if cron_match(cron, cand):
            return cand.isoformat(timespec="minutes")
    return None


# --------------------------------------------------------------------------- #
# Scheduler
# --------------------------------------------------------------------------- #
def plan_request_for(sched: Schedule) -> PlanRequest:
    if sched.target_type == "group":
        host_ids = [h.id for h in db.list_hosts() if h.group == sched.target_group]
    elif sched.target_type == "hosts":
        host_ids = sched.host_ids or []
    else:  # all
        host_ids = None
    return PlanRequest(
        host_ids=host_ids, strategy=sched.strategy,
        security_only=sched.security_only,
        max_group_parallel=sched.max_group_parallel, reboot=sched.reboot)


class Scheduler:
    def __init__(self, manager) -> None:
        self._manager = manager
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None

    async def _loop(self) -> None:
        while True:
            try:
                self._tick(datetime.now(timezone.utc))
            except Exception:  # noqa: BLE001 - never let the loop die
                pass
            await asyncio.sleep(config.SCHEDULER_INTERVAL)

    def _tick(self, now: datetime) -> None:
        minute_key = now.strftime("%Y-%m-%dT%H:%M")
        for sched in db.list_schedules():
            if not sched.enabled or sched.last_fired_minute == minute_key:
                continue
            if cron_match(sched.cron, now):
                self.fire(sched, now, minute_key)

    def fire(self, sched: Schedule, now: datetime, minute_key: str) -> str:
        job = self._manager.submit_upgrade(plan_request_for(sched),
                                           dry_run=sched.dry_run)
        sched.last_run = now.isoformat(timespec="seconds")
        sched.last_job_id = job.id
        sched.last_fired_minute = minute_key
        db.save_schedule(sched)
        return job.id
