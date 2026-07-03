"""Fleet scanning: connect, detect distro, collect updates + vulnerabilities."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from . import config, db, packages
from .distro import detect
from .models import Host, ScanResult, TestResult
from .ssh_client import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


async def scan_host(host: Host, *, refresh: bool = True) -> ScanResult:
    """Scan a single host and persist the result + refreshed facts."""
    result = ScanResult(host_id=host.id, host_name=host.name, ok=False,
                        scanned_at=_now())
    conn = None
    try:
        conn = await connect(host)
        facts = await detect(conn)
        result.distro = facts.distro
        result.distro_version = facts.version
        result.pretty_name = facts.pretty_name
        result.pkg_manager = facts.pkg_manager
        result.kernel = facts.kernel
        result.arch = facts.arch

        mgr = packages.get_manager(facts.pkg_manager)
        if mgr is None:
            raise RuntimeError(f"Unsupported package manager: {facts.pkg_manager}")

        if refresh:
            try:
                await mgr.refresh(conn)
            except Exception:
                pass  # a stale cache still yields useful (if older) results

        updates = await mgr.list_updates(conn)
        vulns = await mgr.vulnerabilities(conn, updates)
        result.updates = updates
        result.vulnerabilities = vulns
        result.reboot_required = await mgr.reboot_required(conn)
        try:
            result.restart_services = await mgr.restart_services(conn)
        except Exception:
            result.restart_services = []
        result.ok = True
    except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
        result.ok = False
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            await conn.close()

    _persist(host, result)
    return result


def _persist(host: Host, result: ScanResult) -> None:
    db.save_scan(result)
    db.update_host_facts(host.id, {
        "distro": result.distro,
        "distro_version": result.distro_version,
        "pretty_name": result.pretty_name,
        "pkg_manager": result.pkg_manager,
        "kernel": result.kernel,
        "arch": result.arch,
        "reachable": result.ok,
        "last_error": result.error,
        "last_scan": result.scanned_at,
        "updates_count": len(result.updates),
        "security_count": result.security_count,
        "reboot_required": result.reboot_required,
    })


async def test_connection(host: Host) -> TestResult:
    """Quick SSH self-test: connectivity, latency, distro facts, and sudo check."""
    result = TestResult(ok=False, host_id=host.id, host_name=host.name)
    conn = None
    t0 = time.perf_counter()
    try:
        conn = await connect(host)
        probe = await conn.run("echo mlinux-ok", timeout=15)
        result.latency_ms = int((time.perf_counter() - t0) * 1000)
        if "mlinux-ok" not in probe.stdout:
            raise RuntimeError(probe.stderr.strip() or "unexpected probe response")
        facts = await detect(conn)
        result.distro = facts.distro
        result.pretty_name = facts.pretty_name
        result.pkg_manager = facts.pkg_manager
        if host.become and host.username != "root":
            sudo = await conn.run("id -u", become=True, timeout=15)
            result.become_ok = sudo.stdout.strip() == "0"
        result.ok = True
    except Exception as exc:  # noqa: BLE001
        result.error = f"{type(exc).__name__}: {exc}"
        if result.latency_ms is None:
            result.latency_ms = int((time.perf_counter() - t0) * 1000)
    finally:
        if conn is not None:
            await conn.close()
    return result


async def scan_hosts(hosts: list[Host], *, refresh: bool = True,
                     on_result=None) -> list[ScanResult]:
    """Scan many hosts concurrently (bounded by ``SCAN_CONCURRENCY``)."""
    sem = asyncio.Semaphore(config.SCAN_CONCURRENCY)

    async def _one(h: Host) -> ScanResult:
        async with sem:
            res = await scan_host(h, refresh=refresh)
            if on_result:
                await on_result(res)
            return res

    return await asyncio.gather(*(_one(h) for h in hosts))
