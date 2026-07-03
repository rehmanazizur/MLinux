"""Background job execution with live output streaming.

A :class:`JobManager` owns long-running operations (scan / upgrade / install),
records their output line-by-line, and fans each line out to any number of
WebSocket subscribers so the dashboard can tail progress in real time.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import AsyncIterator, Optional

from . import db, health, packages, planner
from .models import (InstallOptions, Job, JobKind, JobLine, JobState, PlanRequest,
                     RestorePoint, UpgradePlan)
from .scanner import scan_host
from .ssh_client import connect


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class JobManager:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}
        self._subs: dict[str, list[asyncio.Queue]] = {}
        self._tasks: dict[str, asyncio.Task] = {}

    # ------------------------------------------------------------------ #
    # Registry / introspection
    # ------------------------------------------------------------------ #
    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def list_jobs(self) -> list[Job]:
        return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    def _new_job(self, kind: JobKind, title: str, host_ids: list[int]) -> Job:
        job = Job(id=uuid.uuid4().hex[:12], kind=kind, state=JobState.queued,
                  title=title, created_at=_now(), host_ids=host_ids)
        self._jobs[job.id] = job
        self._subs[job.id] = []
        return job

    # ------------------------------------------------------------------ #
    # Output plumbing
    # ------------------------------------------------------------------ #
    def _emit(self, job: Job, text: str, host: Optional[str] = None,
              stream: str = "stdout") -> None:
        line = JobLine(ts=_now(), host=host, stream=stream, text=text)  # type: ignore[arg-type]
        job.lines.append(line)
        for q in self._subs.get(job.id, []):
            q.put_nowait(line)

    def _finish(self, job: Job, state: JobState, **summary) -> None:
        job.state = state
        job.finished_at = _now()
        job.exit_summary = summary
        self._emit(job, f"=== job {state.value} ===", stream="system")
        for q in self._subs.get(job.id, []):
            q.put_nowait(None)  # sentinel closes subscribers

    async def subscribe(self, job_id: str) -> AsyncIterator[JobLine]:
        """Yield past lines then live lines until the job finishes."""
        job = self._jobs.get(job_id)
        if not job:
            return
        q: asyncio.Queue = asyncio.Queue()
        for line in list(job.lines):
            await q.put(line)
        if job.state in (JobState.success, JobState.failed, JobState.cancelled):
            await q.put(None)
        self._subs[job_id].append(q)
        try:
            while True:
                line = await q.get()
                if line is None:
                    break
                yield line
        finally:
            if q in self._subs.get(job_id, []):
                self._subs[job_id].remove(q)

    # ------------------------------------------------------------------ #
    # Submission
    # ------------------------------------------------------------------ #
    def submit_scan(self, host_ids: list[int]) -> Job:
        job = self._new_job(JobKind.scan, f"Scan {len(host_ids)} host(s)", host_ids)
        self._tasks[job.id] = asyncio.create_task(self._run_scan(job))
        return job

    def submit_upgrade(self, req: PlanRequest, dry_run: bool = False) -> Job:
        plan = planner.build_plan(req)
        title = ("Dry-run upgrade" if dry_run else "Upgrade") + \
                f" — {plan.total_hosts} host(s), {plan.total_updates} update(s)"
        host_ids = [s.host_id for p in plan.phases for s in p.hosts]
        job = self._new_job(JobKind.upgrade, title, host_ids)
        self._tasks[job.id] = asyncio.create_task(
            self._run_upgrade(job, plan, req, dry_run))
        return job

    def submit_rollback(self, rp_id: str) -> Optional[Job]:
        rp = db.get_restore_point(rp_id)
        if not rp:
            return None
        job = self._new_job(JobKind.rollback,
                            f"Rollback {rp.host_name} → {len(rp.packages)} package(s)",
                            [rp.host_id])
        self._tasks[job.id] = asyncio.create_task(self._run_rollback(job, rp))
        return job

    def submit_install(self, host_ids: list[int], opts: InstallOptions) -> Job:
        verb = "Dry-run install" if opts.dry_run else "Install"
        job = self._new_job(JobKind.install,
                            f"{verb} {', '.join(opts.packages)} on {len(host_ids)} host(s)",
                            host_ids)
        self._tasks[job.id] = asyncio.create_task(
            self._run_install(job, host_ids, opts))
        return job

    def submit_run_script(self, host_ids: list[int], script: str,
                          become: bool = True) -> Job:
        first = script.strip().splitlines()[0] if script.strip() else "(empty)"
        job = self._new_job(JobKind.command,
                            f"Run script on {len(host_ids)} host(s): {first[:60]}",
                            host_ids)
        self._tasks[job.id] = asyncio.create_task(
            self._run_script(job, host_ids, script, become))
        return job

    def submit_reboot(self, host_ids: list[int]) -> Job:
        job = self._new_job(JobKind.reboot, f"Reboot {len(host_ids)} host(s)", host_ids)
        self._tasks[job.id] = asyncio.create_task(self._run_reboot(job, host_ids))
        return job

    def submit_health(self, host_ids: list[int]) -> Job:
        job = self._new_job(JobKind.health,
                            f"Health / log scan of {len(host_ids)} host(s)", host_ids)
        self._tasks[job.id] = asyncio.create_task(self._run_health(job, host_ids))
        return job

    def submit_deploy(self, pkg, local_path: str, host_ids: list[int]) -> Job:
        job = self._new_job(JobKind.deploy,
                            f"Install uploaded {pkg.filename} on {len(host_ids)} host(s)",
                            host_ids)
        self._tasks[job.id] = asyncio.create_task(
            self._run_deploy(job, pkg, local_path, host_ids))
        return job

    def cancel(self, job_id: str) -> bool:
        task = self._tasks.get(job_id)
        job = self._jobs.get(job_id)
        if task and not task.done():
            task.cancel()
            if job:
                self._finish(job, JobState.cancelled)
            return True
        return False

    # ------------------------------------------------------------------ #
    # Runners
    # ------------------------------------------------------------------ #
    async def _run_scan(self, job: Job) -> None:
        job.state = JobState.running
        ok = failed = 0
        try:
            for hid in job.host_ids:
                host = db.get_host(hid)
                if not host:
                    continue
                self._emit(job, "scanning…", host=host.name, stream="system")
                res = await scan_host(host)
                if res.ok:
                    ok += 1
                    self._emit(job, f"{len(res.updates)} updates, "
                               f"{res.security_count} security", host=host.name)
                else:
                    failed += 1
                    self._emit(job, res.error or "scan failed", host=host.name,
                               stream="stderr")
            self._finish(job, JobState.success if not failed else JobState.failed,
                         scanned=ok, failed=failed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _apply_host(self, job: Job, host, cmd: str,
                          become: bool = True, echo: bool = True) -> bool:
        if echo:
            self._emit(job, f"$ {cmd}", host=host.name, stream="system")
        conn = None
        try:
            conn = await connect(host)
            async for stream, line in conn.stream(cmd, become=become):
                self._emit(job, line, host=host.name, stream=stream)
            return True
        except Exception as exc:  # noqa: BLE001
            self._emit(job, f"ERROR: {exc}", host=host.name, stream="stderr")
            return False
        finally:
            if conn is not None:
                await conn.close()

    async def _run_upgrade(self, job: Job, plan: UpgradePlan, req: PlanRequest,
                           dry_run: bool) -> None:
        job.state = JobState.running
        succeeded = failed = 0
        try:
            self._emit(job, f"Strategy={plan.strategy.value} "
                       f"security_only={plan.security_only} dry_run={dry_run}",
                       stream="system")
            for phase in plan.phases:
                self._emit(job, f"── Phase {phase.index + 1}: {phase.title} "
                           f"({len(phase.hosts)} host(s)) ──", stream="system")

                async def do_host(step) -> bool:
                    host = db.get_host(step.host_id)
                    scan = db.get_scan(step.host_id)
                    if not host or not scan:
                        return False
                    mgr = packages.get_manager(scan.pkg_manager or "")
                    if not mgr:
                        self._emit(job, "no adapter", host=host.name, stream="stderr")
                        return False
                    sec_pkgs = [u.name for u in scan.updates if u.security]
                    # Capture a restore point (pre-upgrade versions) so this can
                    # be rolled back later — only for real (non dry-run) applies.
                    if not dry_run:
                        self._capture_restore_point(job, host, scan, req)
                    cmd = mgr.build_upgrade_cmd(
                        security_only=req.security_only,
                        packages=sec_pkgs if req.security_only else None,
                        dry_run=dry_run)
                    ok = await self._apply_host(job, host, cmd)
                    if ok and not dry_run:
                        if step.reboot_required and req.reboot != "never":
                            self._emit(job, "rebooting…", host=host.name, stream="system")
                            await self._reboot(host)
                        # refresh facts so the dashboard reflects the new state
                        await scan_host(host)
                    return ok

                results = await asyncio.gather(
                    *(do_host(s) for s in phase.hosts), return_exceptions=True)
                for r in results:
                    if r is True:
                        succeeded += 1
                    else:
                        failed += 1
            self._finish(job, JobState.success if not failed else JobState.failed,
                         hosts_ok=succeeded, hosts_failed=failed,
                         phases=len(plan.phases))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _run_install(self, job: Job, host_ids: list[int],
                           opts: InstallOptions) -> None:
        job.state = JobState.running
        ok = failed = 0
        try:
            for hid in host_ids:
                host = db.get_host(hid)
                scan = db.get_scan(hid)
                if not host:
                    continue
                pm_key = (scan.pkg_manager if scan else None) or host.pkg_manager
                mgr = packages.get_manager(pm_key or "")
                if not mgr:
                    self._emit(job, f"unknown package manager for host",
                               host=host.name, stream="stderr")
                    failed += 1
                    continue
                cmd = mgr.build_install_cmd(opts)
                if await self._apply_host(job, host, cmd):
                    ok += 1
                    if not opts.dry_run:
                        await scan_host(host)
                else:
                    failed += 1
            self._finish(job, JobState.success if not failed else JobState.failed,
                         installed_ok=ok, failed=failed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    def _capture_restore_point(self, job: Job, host, scan, req) -> None:
        """Record the pre-upgrade versions of the packages about to change."""
        pkgs = {
            u.name: u.current_version
            for u in scan.updates
            if u.current_version and (not req.security_only or u.security)
        }
        if not pkgs:
            return
        rp = RestorePoint(
            id=uuid.uuid4().hex[:12], host_id=host.id, host_name=host.name,
            created_at=_now(), job_id=job.id,
            pkg_manager=scan.pkg_manager or host.pkg_manager or "",
            packages=pkgs, note=f"Auto-captured before {job.title}")
        db.add_restore_point(rp)
        self._emit(job, f"restore point {rp.id} captured ({len(pkgs)} pkgs)",
                   host=host.name, stream="system")

    async def _run_rollback(self, job: Job, rp: RestorePoint) -> None:
        job.state = JobState.running
        try:
            host = db.get_host(rp.host_id)
            mgr = packages.get_manager(rp.pkg_manager)
            if not host or not mgr:
                self._emit(job, "host or package manager unavailable", stream="stderr")
                self._finish(job, JobState.failed)
                return
            self._emit(job, f"Rolling back {len(rp.packages)} package(s) to "
                       f"pre-upgrade versions", host=host.name, stream="system")
            cmd = mgr.build_rollback_cmd(rp.packages)
            ok = await self._apply_host(job, host, cmd)
            if ok:
                await scan_host(host)
            self._finish(job, JobState.success if ok else JobState.failed,
                         host=host.name, packages=len(rp.packages))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _run_script(self, job: Job, host_ids: list[int], script: str,
                          become: bool) -> None:
        job.state = JobState.running
        ok = failed = 0
        try:
            self._emit(job, f"Running {'as root (sudo) ' if become else ''}"
                       f"on {len(host_ids)} host(s)", stream="system")

            async def one(hid: int) -> bool:
                host = db.get_host(hid)
                if not host:
                    return False
                self._emit(job, "── executing script ──", host=host.name, stream="system")
                return await self._apply_host(job, host, script, become=become, echo=False)

            results = await asyncio.gather(*(one(h) for h in host_ids),
                                           return_exceptions=True)
            for r in results:
                ok += 1 if r is True else 0
                failed += 0 if r is True else 1
            self._finish(job, JobState.success if not failed else JobState.failed,
                         hosts_ok=ok, hosts_failed=failed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _run_health(self, job: Job, host_ids: list[int]) -> None:
        job.state = JobState.running
        ok = failed = 0
        try:
            async def one(hid: int):
                host = db.get_host(hid)
                if not host:
                    return None
                self._emit(job, "collecting logs & system state…", host=host.name,
                           stream="system")
                rep = await health.check_host(host)
                if rep.ok:
                    crit = sum(1 for f in rep.findings if f.severity in ("critical", "high"))
                    self._emit(job, f"risk={rep.risk} · {len(rep.findings)} finding(s), "
                               f"{crit} high/critical · state={rep.system_state or 'n/a'}",
                               host=host.name)
                    for f in rep.findings[:8]:
                        self._emit(job, f"[{f.severity}] {f.title}"
                                   + (f" (x{f.count})" if f.count > 1 else ""),
                                   host=host.name)
                else:
                    self._emit(job, rep.error or "failed", host=host.name, stream="stderr")
                return rep

            reports = await asyncio.gather(*(one(h) for h in host_ids))
            for r in reports:
                if r is None:
                    continue
                ok += 1 if r.ok else 0
                failed += 0 if r.ok else 1
            self._finish(job, JobState.success if not failed else JobState.failed,
                         checked=ok, failed=failed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _run_deploy(self, job: Job, pkg, local_path: str,
                          host_ids: list[int]) -> None:
        job.state = JobState.running
        ok = failed = 0
        remote = f"/tmp/{pkg.filename}"
        try:
            self._emit(job, f"Deploying {pkg.filename} (sha256 {pkg.sha256[:16]}…)",
                       stream="system")
            for hid in host_ids:
                host = db.get_host(hid)
                scan = db.get_scan(hid)
                if not host:
                    continue
                pm_key = (scan.pkg_manager if scan else None) or host.pkg_manager
                mgr = packages.get_manager(pm_key or "")
                if not mgr:
                    self._emit(job, "unknown package manager — scan the host first",
                               host=host.name, stream="stderr")
                    failed += 1
                    continue
                conn = None
                try:
                    self._emit(job, f"uploading → {remote}", host=host.name, stream="system")
                    conn = await connect(host)
                    await conn.put_file(local_path, remote)
                    cmd = mgr.build_install_local_cmd(remote)
                    self._emit(job, f"$ {cmd}", host=host.name, stream="system")
                    ran = True
                    async for stream, line in conn.stream(cmd, become=True):
                        self._emit(job, line, host=host.name, stream=stream)
                    # best-effort cleanup of the uploaded file
                    await conn.run(f"rm -f {remote}", become=True, timeout=15)
                    if ran:
                        ok += 1
                        await scan_host(host)
                except Exception as exc:  # noqa: BLE001
                    self._emit(job, f"ERROR: {exc}", host=host.name, stream="stderr")
                    failed += 1
                finally:
                    if conn is not None:
                        await conn.close()
            self._finish(job, JobState.success if not failed else JobState.failed,
                         installed_ok=ok, failed=failed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _run_reboot(self, job: Job, host_ids: list[int]) -> None:
        job.state = JobState.running
        done = 0
        try:
            for hid in host_ids:
                host = db.get_host(hid)
                if not host:
                    continue
                self._emit(job, "sending reboot signal…", host=host.name, stream="system")
                conn = None
                try:
                    conn = await connect(host)
                    res = await conn.run("shutdown -r now || reboot",
                                         become=True, timeout=10)
                    for line in (res.stdout + res.stderr).splitlines():
                        if line.strip():
                            self._emit(job, line, host=host.name)
                    self._emit(job, "reboot signal sent", host=host.name, stream="system")
                    done += 1
                except Exception as exc:  # noqa: BLE001
                    # A dropped connection is the normal outcome of a reboot.
                    self._emit(job, f"connection closed (expected during reboot): {exc}",
                               host=host.name, stream="system")
                    done += 1
                finally:
                    if conn is not None:
                        await conn.close()
            self._finish(job, JobState.success, rebooted=done)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._emit(job, str(exc), stream="stderr")
            self._finish(job, JobState.failed, error=str(exc))

    async def _reboot(self, host) -> None:
        conn = None
        try:
            conn = await connect(host)
            await conn.run("shutdown -r now || reboot", become=True, timeout=10)
        except Exception:
            pass  # connection drop on reboot is expected
        finally:
            if conn is not None:
                await conn.close()


# Process-wide singleton used by the API.
manager = JobManager()
