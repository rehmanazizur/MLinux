"""End-to-end smoke test using simulated hosts (no real infrastructure).

Run:  python scripts/smoke.py
Exercises: host creation, scanning, distro detection, update + CVE collection,
minimal-downtime planning, app search, and install command building.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile

# Use a throwaway data dir so the smoke test never touches real state.
os.environ["MLINUX_DATA_DIR"] = tempfile.mkdtemp(prefix="mlinux-smoke-")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mlinux import apps, db, planner, scanner  # noqa: E402
from mlinux.models import (HostIn, InstallOptions, PlanRequest,  # noqa: E402
                           PlanStrategy)
from mlinux import packages  # noqa: E402


FLEET = [
    ("web-01", "ubuntu", "web-cluster", True),
    ("web-02", "ubuntu", "web-cluster", False),
    ("db-01", "rocky", "db-cluster", False),
    ("db-02", "rocky", "db-cluster", False),
    ("cache-01", "opensuse", None, False),
    ("build-01", "arch", None, False),
    ("edge-01", "alpine", None, False),
]

_failures = 0


def check(cond: bool, msg: str) -> None:
    global _failures
    status = "PASS" if cond else "FAIL"
    if not cond:
        _failures += 1
    print(f"  [{status}] {msg}")


async def main() -> int:
    db.init()
    print("== Seeding simulated fleet ==")
    for name, distro, group, canary in FLEET:
        db.add_host(HostIn(name=name, address="10.0.0.1", username="root",
                           simulated=True, sim_distro=distro, group=group,
                           canary=canary, become=False))
    hosts = db.list_hosts()
    check(len(hosts) == len(FLEET), f"created {len(hosts)} hosts")

    print("\n== Scanning ==")
    results = await scanner.scan_hosts(hosts)
    for r in results:
        pm = r.pkg_manager
        print(f"  {r.host_name:10} {r.distro:14} pm={pm:7} "
              f"updates={len(r.updates):2} security={r.security_count:2} "
              f"cves={len(r.vulnerabilities):2} reboot={r.reboot_required}")
        check(r.ok, f"{r.host_name} scanned ok")
        check(len(r.updates) > 0, f"{r.host_name} found updates")
    check(all(r.pkg_manager in packages.supported() for r in results),
          "all package managers recognised")
    check(any(v.severity == "critical" for r in results for v in r.vulnerabilities),
          "at least one critical CVE surfaced")

    print("\n== Minimal-downtime plan (rolling, security-first) ==")
    plan = planner.build_plan(PlanRequest(strategy=PlanStrategy.security_first,
                                          max_group_parallel=1))
    print(f"  phases={len(plan.phases)} hosts={plan.total_hosts} "
          f"security={plan.total_security} wallclock={plan.est_wallclock_s}s "
          f"reboots={plan.reboots_required}")
    for ph in plan.phases:
        names = ", ".join(h.host_name for h in ph.hosts)
        print(f"    Phase {ph.index + 1}: {ph.title:16} [{names}] ~{ph.est_duration_s}s")
    check(len(plan.phases) >= 1, "plan produced phases")
    check(plan.phases[0].title == "Canary rollout", "canary phase is first")
    # web-cluster has 2 members but max_group_parallel=1 -> must not share a phase
    for ph in plan.phases:
        groups = [db.get_host_by_name(h.host_name).group for h in ph.hosts]
        web = groups.count("web-cluster")
        check(web <= 1, f"phase {ph.index + 1} has <=1 web-cluster host ({web})")

    print("\n== App search (ubuntu host) ==")
    ub = db.get_host_by_name("web-01")
    found = await apps.search_host(ub.id, "nginx")
    print(f"  found {len(found)} result(s): "
          + ", ".join(a.name for a in found[:5]))
    check(any(a.name == "nginx" for a in found), "nginx found via search")

    print("\n== Install command building ==")
    mgr = packages.get_manager("apt")
    cmd = mgr.build_install_cmd(InstallOptions(
        packages=["nginx"], version="1.26.0", no_recommends=True))
    print(f"  apt: {cmd}")
    check("nginx=1.26.0" in cmd and "--no-install-recommends" in cmd,
          "apt install honours version pin + no-recommends")
    dnf_cmd = packages.get_manager("dnf").build_upgrade_cmd(security_only=True)
    print(f"  dnf upgrade (security): {dnf_cmd}")
    check("--security" in dnf_cmd, "dnf security-only upgrade")

    print("\n== Rollback command building ==")
    rb = packages.get_manager("apt").build_rollback_cmd({"nginx": "1.18.0", "curl": "7.81.0"})
    print(f"  apt: {rb}")
    check("--allow-downgrades" in rb and "nginx=1.18.0" in rb, "apt rollback pins old versions")
    rb2 = packages.get_manager("dnf").build_rollback_cmd({"httpd": "2.4.57-5.el9"})
    print(f"  dnf: {rb2}")
    check(rb2.startswith("dnf downgrade") and "httpd-2.4.57-5.el9" in rb2, "dnf rollback downgrades")

    print("\n== Cron scheduler ==")
    from datetime import datetime, timezone
    from mlinux.scheduler import cron_match, next_run
    sun2 = datetime(2026, 7, 5, 2, 0, tzinfo=timezone.utc)  # a Sunday
    check(cron_match("0 2 * * 0", sun2), "cron matches Sunday 02:00")
    check(not cron_match("0 2 * * 1", sun2), "cron rejects wrong weekday")
    check(cron_match("*/15 * * * *", sun2.replace(minute=45)), "cron */15 matches :45")
    nr = next_run("0 2 * * 0", datetime(2026, 7, 4, 12, 0, tzinfo=timezone.utc))
    print(f"  next_run(Sun 02:00) = {nr}")
    check(nr == "2026-07-05T02:00+00:00", "next_run computes correct next fire")

    print("\n== Restore point persistence ==")
    from mlinux.models import RestorePoint
    from datetime import datetime as _dt
    rp = RestorePoint(id="testrp01", host_id=ub.id, host_name="web-01",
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
    sys.exit(asyncio.run(main()))
