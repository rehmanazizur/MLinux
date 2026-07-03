"""Tiny SQLite persistence layer for hosts and the latest scan per host.

Kept intentionally dependency-free (stdlib sqlite3). Scan results are stored as
JSON blobs; hosts are stored as columns so the fleet list can be queried cheaply.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Optional

from . import config
from .models import (HealthReport, Host, HostIn, RestorePoint, Schedule, ScheduleIn,
                     ScanResult, UploadedPackage)

_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    data TEXT NOT NULL          -- JSON of the Host model (facts + config)
);
CREATE TABLE IF NOT EXISTS scans (
    host_id INTEGER PRIMARY KEY,
    data TEXT NOT NULL           -- JSON of the latest ScanResult
);
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    data TEXT NOT NULL           -- JSON of the Schedule
);
CREATE TABLE IF NOT EXISTS restore_points (
    id TEXT PRIMARY KEY,
    host_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    data TEXT NOT NULL           -- JSON of the RestorePoint
);
CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY,
    uploaded_at TEXT NOT NULL,
    data TEXT NOT NULL           -- JSON of the UploadedPackage
);
CREATE TABLE IF NOT EXISTS health (
    host_id INTEGER PRIMARY KEY,
    data TEXT NOT NULL           -- JSON of the latest HealthReport
);
"""


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(config.DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with _LOCK, _conn() as c:
        c.executescript(_SCHEMA)


# --------------------------------------------------------------------------- #
# Hosts
# --------------------------------------------------------------------------- #
def _row_to_host(row: sqlite3.Row) -> Host:
    data = json.loads(row["data"])
    data["id"] = row["id"]
    return Host(**data)


def list_hosts() -> list[Host]:
    with _LOCK, _conn() as c:
        rows = c.execute("SELECT id, data FROM hosts ORDER BY name").fetchall()
    return [_row_to_host(r) for r in rows]


def get_host(host_id: int) -> Optional[Host]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT id, data FROM hosts WHERE id=?", (host_id,)).fetchone()
    return _row_to_host(row) if row else None


def get_host_by_name(name: str) -> Optional[Host]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT id, data FROM hosts WHERE name=?", (name,)).fetchone()
    return _row_to_host(row) if row else None


def add_host(host_in: HostIn) -> Host:
    payload = host_in.model_dump()
    with _LOCK, _conn() as c:
        cur = c.execute(
            "INSERT INTO hosts (name, data) VALUES (?, ?)",
            (host_in.name, json.dumps(payload)),
        )
        host_id = cur.lastrowid
    return get_host(host_id)  # type: ignore[return-value]


def upsert_host(host_in: HostIn) -> Host:
    existing = get_host_by_name(host_in.name)
    if existing is None:
        return add_host(host_in)
    # Preserve previously discovered facts unless overwritten by a fresh scan.
    merged = existing.model_dump()
    merged.update(host_in.model_dump())
    save_host(Host(**merged))
    return get_host_by_name(host_in.name)  # type: ignore[return-value]


def save_host(host: Host) -> None:
    payload = host.model_dump()
    payload.pop("id", None)
    with _LOCK, _conn() as c:
        c.execute(
            "UPDATE hosts SET name=?, data=? WHERE id=?",
            (host.name, json.dumps(payload), host.id),
        )


def delete_host(host_id: int) -> None:
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        c.execute("DELETE FROM scans WHERE host_id=?", (host_id,))
        c.execute("DELETE FROM health WHERE host_id=?", (host_id,))


def update_host_facts(host_id: int, facts: dict[str, Any]) -> None:
    host = get_host(host_id)
    if not host:
        return
    data = host.model_dump()
    data.update(facts)
    save_host(Host(**data))


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
def save_scan(result: ScanResult) -> None:
    with _LOCK, _conn() as c:
        c.execute(
            "INSERT INTO scans (host_id, data) VALUES (?, ?) "
            "ON CONFLICT(host_id) DO UPDATE SET data=excluded.data",
            (result.host_id, result.model_dump_json()),
        )


def get_scan(host_id: int) -> Optional[ScanResult]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT data FROM scans WHERE host_id=?", (host_id,)).fetchone()
    return ScanResult(**json.loads(row["data"])) if row else None


def all_scans() -> dict[int, ScanResult]:
    with _LOCK, _conn() as c:
        rows = c.execute("SELECT host_id, data FROM scans").fetchall()
    return {r["host_id"]: ScanResult(**json.loads(r["data"])) for r in rows}


# --------------------------------------------------------------------------- #
# Schedules
# --------------------------------------------------------------------------- #
def _row_to_schedule(row: sqlite3.Row) -> Schedule:
    data = json.loads(row["data"])
    data["id"] = row["id"]
    return Schedule(**data)


def list_schedules() -> list[Schedule]:
    with _LOCK, _conn() as c:
        rows = c.execute("SELECT id, data FROM schedules ORDER BY id").fetchall()
    return [_row_to_schedule(r) for r in rows]


def get_schedule(sched_id: int) -> Optional[Schedule]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT id, data FROM schedules WHERE id=?", (sched_id,)).fetchone()
    return _row_to_schedule(row) if row else None


def add_schedule(sched_in: ScheduleIn) -> Schedule:
    payload = sched_in.model_dump()
    with _LOCK, _conn() as c:
        cur = c.execute("INSERT INTO schedules (data) VALUES (?)",
                        (json.dumps(payload),))
        sid = cur.lastrowid
    return get_schedule(sid)  # type: ignore[return-value]


def save_schedule(sched: Schedule) -> None:
    payload = sched.model_dump()
    payload.pop("id", None)
    payload.pop("next_run", None)   # derived, never persisted
    with _LOCK, _conn() as c:
        c.execute("UPDATE schedules SET data=? WHERE id=?",
                  (json.dumps(payload), sched.id))


def delete_schedule(sched_id: int) -> None:
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM schedules WHERE id=?", (sched_id,))


# --------------------------------------------------------------------------- #
# Restore points (rollback)
# --------------------------------------------------------------------------- #
def add_restore_point(rp: RestorePoint) -> None:
    with _LOCK, _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO restore_points (id, host_id, created_at, data) "
            "VALUES (?, ?, ?, ?)",
            (rp.id, rp.host_id, rp.created_at, rp.model_dump_json()))


def list_restore_points(host_id: Optional[int] = None) -> list[RestorePoint]:
    with _LOCK, _conn() as c:
        if host_id is None:
            rows = c.execute(
                "SELECT data FROM restore_points ORDER BY created_at DESC").fetchall()
        else:
            rows = c.execute(
                "SELECT data FROM restore_points WHERE host_id=? "
                "ORDER BY created_at DESC", (host_id,)).fetchall()
    return [RestorePoint(**json.loads(r["data"])) for r in rows]


def get_restore_point(rp_id: str) -> Optional[RestorePoint]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT data FROM restore_points WHERE id=?", (rp_id,)).fetchone()
    return RestorePoint(**json.loads(row["data"])) if row else None


def delete_restore_point(rp_id: str) -> None:
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM restore_points WHERE id=?", (rp_id,))


# --------------------------------------------------------------------------- #
# Uploaded packages
# --------------------------------------------------------------------------- #
def save_package(pkg: UploadedPackage) -> None:
    with _LOCK, _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO packages (id, uploaded_at, data) VALUES (?, ?, ?)",
            (pkg.id, pkg.uploaded_at, pkg.model_dump_json()))


def list_packages() -> list[UploadedPackage]:
    with _LOCK, _conn() as c:
        rows = c.execute("SELECT data FROM packages ORDER BY uploaded_at DESC").fetchall()
    return [UploadedPackage(**json.loads(r["data"])) for r in rows]


def get_package(pkg_id: str) -> Optional[UploadedPackage]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT data FROM packages WHERE id=?", (pkg_id,)).fetchone()
    return UploadedPackage(**json.loads(row["data"])) if row else None


def delete_package(pkg_id: str) -> None:
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM packages WHERE id=?", (pkg_id,))


# --------------------------------------------------------------------------- #
# Health reports
# --------------------------------------------------------------------------- #
def save_health(report: HealthReport) -> None:
    with _LOCK, _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO health (host_id, data) VALUES (?, ?)",
            (report.host_id, report.model_dump_json()))


def get_health(host_id: int) -> Optional[HealthReport]:
    with _LOCK, _conn() as c:
        row = c.execute("SELECT data FROM health WHERE host_id=?", (host_id,)).fetchone()
    return HealthReport(**json.loads(row["data"])) if row else None


def all_health() -> dict[int, HealthReport]:
    with _LOCK, _conn() as c:
        rows = c.execute("SELECT host_id, data FROM health").fetchall()
    return {r["host_id"]: HealthReport(**json.loads(r["data"])) for r in rows}


def delete_health(host_id: int) -> None:
    with _LOCK, _conn() as c:
        c.execute("DELETE FROM health WHERE host_id=?", (host_id,))
