"""Application search across managed hosts.

Search is executed live against a host's repositories (results differ per
distro), so it is synchronous rather than a background job. Installs are routed
through :mod:`mlinux.jobs` because they mutate the system and stream output.
"""
from __future__ import annotations

from . import db, packages
from .models import AppResult
from .ssh_client import connect


async def search_host(host_id: int, query: str) -> list[AppResult]:
    host = db.get_host(host_id)
    if not host:
        raise ValueError(f"unknown host {host_id}")
    scan = db.get_scan(host_id)
    pm_key = (scan.pkg_manager if scan else None) or host.pkg_manager
    mgr = packages.get_manager(pm_key or "")
    if not mgr:
        raise ValueError(
            f"host '{host.name}' has no known package manager — scan it first")
    conn = await connect(host)
    try:
        return await mgr.search(conn, query)
    finally:
        await conn.close()
