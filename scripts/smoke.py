"""Logic smoke test (no SSH / no simulation).

Seeds fabricated scan state directly into a throwaway database and exercises the
pure logic: minimal-downtime planner, package-manager command builders
(install / upgrade / rollback), the cron scheduler, and restore-point
persistence. Live scan / search / terminal paths require real hosts and are not
covered here.

Run:  python scripts/smoke.py
"""
from __future__ import annotations

import os
import sys
import tempfile

os.environ["MLINUX_DATA_DIR"] = tempfile.mkdtemp(prefix="mlinux-smoke-")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mlinux import db, packages, planner  # noqa: E402
from mlinux.models import (HostIn, InstallOptions, PackageUpdate, PlanRequest,  # noqa: E402
                           PlanStrategy, RestorePoint, ScanResult, Vulnerability)

_failures = 0


def check(cond: bool, msg: str) -> None:
    global _failures
    if not cond:
        _failures += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")


def seed_host(name, pm, group=None, canary=False, updates=None, reboot=False):
    h = db.add_host(HostIn(name=name, address="10.0.0.1", username="root",
                           group=group, canary=canary))
    scan = ScanResult(host_id=h.id, host_name=name, ok=True, pkg_manager=pm,
                      distro=pm, reboot_required=reboot,
                      restart_services=["nginx.service"] if not reboot else [],
                      updates=updates or [],
                      vulnerabilities=[Vulnerability(cve=c, package=u.name,
                                                     severity=u.severity)
                                       for u in (updates or []) for c in u.cves])
    db.save_scan(scan)
    db.update_host_facts(h.id, {"pkg_manager": pm, "reachable": True,
                                "updates_count": len(updates or []),
                                "security_count": sum(1 for u in (updates or []) if u.security),
                                "reboot_required": reboot})
    return h


def main() -> int:
    db.init()
    print("== Seed fabricated scan state ==")
    apt_upd = [
        PackageUpdate(name="openssl", current_version="3.0.2", new_version="3.0.3",
                      security=True, severity="critical", cves=["CVE-2024-6119"]),
        PackageUpdate(name="nginx", current_version="1.18.0", new_version="1.18.1",
                      security=True, severity="high", cves=["CVE-2024-7347"]),
        PackageUpdate(name="curl", current_version="7.81", new_version="7.82"),
    ]
    dnf_upd = [
        PackageUpdate(name="httpd", current_version="2.4.57-5", new_version="2.4.57-8",
                      security=True, severity="high", cves=["CVE-2024-38476"]),
        PackageUpdate(name="kernel", current_version="5.14.0-427", new_version="5.14.0-427.13",
                      security=True, severity="high"),
    ]
    seed_host("web-01", "apt", group="web-cluster", canary=True, updates=apt_upd, reboot=True)
    seed_host("web-02", "apt", group="web-cluster", updates=apt_upd, reboot=True)
    seed_host("db-01", "dnf", group="db-cluster", updates=dnf_upd, reboot=True)
    seed_host("db-02", "dnf", group="db-cluster", updates=dnf_upd, reboot=True)
    check(len(db.list_hosts()) == 4, "4 hosts seeded")

    print("\n== Minimal-downtime plan (rolling, security-first) ==")
    plan = planner.build_plan(PlanRequest(strategy=PlanStrategy.security_first,
                                          max_group_parallel=1))
    for ph in plan.phases:
        print(f"    Phase {ph.index + 1}: {ph.title:16} "
              f"[{', '.join(h.host_name for h in ph.hosts)}] ~{ph.est_duration_s}s")
    check(len(plan.phases) >= 2, "plan produced multiple phases")
    check(plan.phases[0].title == "Canary rollout", "canary phase is first")
    check(plan.phases[0].hosts[0].host_name == "web-01", "web-01 canary goes first")
    for ph in plan.phases:
        groups = [db.get_host_by_name(h.host_name).group for h in ph.hosts]
        check(groups.count("web-cluster") <= 1, f"phase {ph.index + 1}: <=1 web-cluster host")
        check(groups.count("db-cluster") <= 1, f"phase {ph.index + 1}: <=1 db-cluster host")
    check(plan.reboots_required == 4, "all 4 hosts flagged for reboot")

    print("\n== Command builders ==")
    apt = packages.get_manager("apt")
    ins = apt.build_install_cmd(InstallOptions(packages=["nginx"], version="1.26.0",
                                               no_recommends=True))
    print(f"  apt install: {ins}")
    check("nginx=1.26.0" in ins and "--no-install-recommends" in ins, "apt install advanced opts")
    up = packages.get_manager("dnf").build_upgrade_cmd(security_only=True)
    print(f"  dnf upgrade: {up}")
    check("--security" in up, "dnf security-only upgrade")
    rb = apt.build_rollback_cmd({"nginx": "1.18.0", "curl": "7.81"})
    print(f"  apt rollback: {rb}")
    check("--allow-downgrades" in rb and "nginx=1.18.0" in rb, "apt rollback pins versions")
    rb2 = packages.get_manager("dnf").build_rollback_cmd({"httpd": "2.4.57-5"})
    print(f"  dnf rollback: {rb2}")
    check(rb2.startswith("dnf downgrade") and "httpd-2.4.57-5" in rb2, "dnf rollback downgrades")

    print("\n== Cron scheduler ==")
    from datetime import datetime, timezone
    from mlinux.scheduler import cron_match, next_run
    sun2 = datetime(2026, 7, 5, 2, 0, tzinfo=timezone.utc)   # a Sunday
    check(cron_match("0 2 * * 0", sun2), "cron matches Sunday 02:00")
    check(not cron_match("0 2 * * 1", sun2), "cron rejects wrong weekday")
    check(cron_match("*/15 * * * *", sun2.replace(minute=45)), "cron */15 matches :45")
    nr = next_run("0 2 * * 0", datetime(2026, 7, 4, 12, 0, tzinfo=timezone.utc))
    print(f"  next_run(Sun 02:00) = {nr}")
    check(nr == "2026-07-05T02:00+00:00", "next_run computes correct next fire")

    print("\n== Restore point persistence ==")
    rp = RestorePoint(id="testrp01", host_id=1, host_name="web-01",
                      created_at="2026-07-04T00:00:00+00:00", pkg_manager="apt",
                      packages={"nginx": "1.18.0"})
    db.add_restore_point(rp)
    check(any(r.id == "testrp01" for r in db.list_restore_points()), "restore point persisted")

    print("\n== Result ==")
    if _failures:
        print(f"FAILED — {_failures} check(s) failed")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
