"""FastAPI application: REST endpoints + WebSocket job streaming + static UI."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import (FastAPI, HTTPException, Request, WebSocket,
                     WebSocketDisconnect)
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import config, db, packages, planner, scanner, apps, ssh_client, pkgscan
from .jobs import manager
from .models import (Host, HostIn, InstallOptions, PlanRequest, ScanResult,
                     Schedule, ScheduleIn, TestResult, UploadedPackage)
from .scheduler import Scheduler, next_run

app = FastAPI(title="MLinux", version="1.3.0")
scheduler = Scheduler(manager)


@app.on_event("startup")
async def _startup() -> None:
    db.init()
    scheduler.start()


# --------------------------------------------------------------------------- #
# Hosts
# --------------------------------------------------------------------------- #
@app.get("/api/hosts", response_model=list[Host])
async def get_hosts() -> list[Host]:
    return db.list_hosts()


@app.post("/api/hosts", response_model=Host)
async def create_host(host: HostIn) -> Host:
    if db.get_host_by_name(host.name):
        raise HTTPException(409, f"host '{host.name}' already exists")
    return db.add_host(host)


@app.put("/api/hosts/{host_id}", response_model=Host)
async def update_host(host_id: int, host: HostIn) -> Host:
    existing = db.get_host(host_id)
    if not existing:
        raise HTTPException(404, "host not found")
    merged = existing.model_dump()
    merged.update(host.model_dump())
    db.save_host(Host(**merged))
    return db.get_host(host_id)


@app.delete("/api/hosts/{host_id}")
async def remove_host(host_id: int) -> dict:
    db.delete_host(host_id)
    return {"ok": True}


@app.post("/api/hosts/{host_id}/test", response_model=TestResult)
async def test_host(host_id: int) -> TestResult:
    host = db.get_host(host_id)
    if not host:
        raise HTTPException(404, "host not found")
    return await scanner.test_connection(host)


class TestHostDraft(HostIn):
    pass


@app.post("/api/hosts/test", response_model=TestResult)
async def test_host_draft(draft: TestHostDraft) -> TestResult:
    """Test a host's connection settings before saving it."""
    host = Host(id=0, **draft.model_dump())
    return await scanner.test_connection(host)


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #
@app.get("/api/scans/{host_id}", response_model=Optional[ScanResult])
async def get_scan(host_id: int):
    return db.get_scan(host_id)


class ScanRequest(BaseModel):
    host_ids: Optional[list[int]] = None
    background: bool = True


@app.post("/api/scan")
async def start_scan(req: ScanRequest):
    ids = req.host_ids or [h.id for h in db.list_hosts()]
    if not ids:
        raise HTTPException(400, "no hosts to scan")
    if req.background:
        job = manager.submit_scan(ids)
        return {"job_id": job.id}
    hosts = [db.get_host(i) for i in ids]
    results = await scanner.scan_hosts([h for h in hosts if h])
    return {"results": [r.model_dump() for r in results]}


# --------------------------------------------------------------------------- #
# Vulnerabilities (aggregated view)
# --------------------------------------------------------------------------- #
@app.get("/api/vulnerabilities")
async def vulnerabilities() -> dict:
    out = []
    for hid, scan in db.all_scans().items():
        for v in scan.vulnerabilities:
            out.append({**v.model_dump(), "host_id": hid,
                        "host_name": scan.host_name})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    out.sort(key=lambda v: order.get(v["severity"], 5))
    return {"vulnerabilities": out, "count": len(out)}


# --------------------------------------------------------------------------- #
# System health / log diagnostics
# --------------------------------------------------------------------------- #
class HealthRequest(BaseModel):
    host_ids: Optional[list[int]] = None


@app.post("/api/health/scan")
async def start_health(req: HealthRequest):
    ids = req.host_ids or [h.id for h in db.list_hosts()]
    if not ids:
        raise HTTPException(400, "no hosts")
    job = manager.submit_health(ids)
    return {"job_id": job.id}


@app.get("/api/health")
async def health_summary():
    reports = db.all_health()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    items = [r.model_dump() for r in reports.values()]
    items.sort(key=lambda r: order.get(r["risk"], 5))
    return {"reports": items,
            "at_risk": sum(1 for r in items if r["risk"] in ("critical", "high"))}


@app.get("/api/health/{host_id}")
async def health_one(host_id: int):
    rep = db.get_health(host_id)
    if not rep:
        return None
    return rep.model_dump()


# --------------------------------------------------------------------------- #
# Planning
# --------------------------------------------------------------------------- #
@app.post("/api/plan")
async def make_plan(req: PlanRequest):
    return planner.build_plan(req).model_dump()


# --------------------------------------------------------------------------- #
# Upgrades / installs (jobs)
# --------------------------------------------------------------------------- #
class UpgradeRequest(BaseModel):
    plan: PlanRequest
    dry_run: bool = False


@app.post("/api/upgrade")
async def start_upgrade(req: UpgradeRequest):
    job = manager.submit_upgrade(req.plan, dry_run=req.dry_run)
    return {"job_id": job.id}


class InstallRequest(BaseModel):
    host_ids: list[int]
    options: InstallOptions


@app.post("/api/install")
async def start_install(req: InstallRequest):
    if not req.host_ids:
        raise HTTPException(400, "no hosts selected")
    job = manager.submit_install(req.host_ids, req.options)
    return {"job_id": job.id}


class RunScriptRequest(BaseModel):
    host_ids: list[int]
    script: str
    become: bool = True


@app.post("/api/run-script")
async def run_script(req: RunScriptRequest):
    if not req.host_ids:
        raise HTTPException(400, "no hosts selected")
    if not req.script.strip():
        raise HTTPException(400, "empty script")
    job = manager.submit_run_script(req.host_ids, req.script, req.become)
    return {"job_id": job.id}


class RebootRequest(BaseModel):
    host_ids: list[int]


@app.post("/api/reboot")
async def reboot_hosts(req: RebootRequest):
    if not req.host_ids:
        raise HTTPException(400, "no hosts selected")
    job = manager.submit_reboot(req.host_ids)
    return {"job_id": job.id}


# --------------------------------------------------------------------------- #
# App search
# --------------------------------------------------------------------------- #
@app.get("/api/search")
async def search(host_id: int, q: str):
    if not q.strip():
        raise HTTPException(400, "empty query")
    try:
        results = await apps.search_host(host_id, q)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"results": [r.model_dump() for r in results]}


# --------------------------------------------------------------------------- #
# Schedules (maintenance-window auto-upgrades)
# --------------------------------------------------------------------------- #
def _with_next_run(sched: Schedule) -> Schedule:
    sched.next_run = next_run(sched.cron) if sched.enabled else None
    return sched


@app.get("/api/schedules")
async def list_schedules():
    return {"schedules": [_with_next_run(s).model_dump() for s in db.list_schedules()]}


@app.post("/api/schedules", response_model=Schedule)
async def create_schedule(sched: ScheduleIn) -> Schedule:
    return _with_next_run(db.add_schedule(sched))


@app.put("/api/schedules/{sched_id}", response_model=Schedule)
async def update_schedule(sched_id: int, sched: ScheduleIn) -> Schedule:
    existing = db.get_schedule(sched_id)
    if not existing:
        raise HTTPException(404, "schedule not found")
    merged = existing.model_dump()
    merged.update(sched.model_dump())
    db.save_schedule(Schedule(**merged))
    return _with_next_run(db.get_schedule(sched_id))


@app.delete("/api/schedules/{sched_id}")
async def remove_schedule(sched_id: int) -> dict:
    db.delete_schedule(sched_id)
    return {"ok": True}


@app.post("/api/schedules/{sched_id}/run")
async def run_schedule_now(sched_id: int):
    from datetime import datetime, timezone
    sched = db.get_schedule(sched_id)
    if not sched:
        raise HTTPException(404, "schedule not found")
    now = datetime.now(timezone.utc)
    job_id = scheduler.fire(sched, now, now.strftime("%Y-%m-%dT%H:%M"))
    return {"job_id": job_id}


# --------------------------------------------------------------------------- #
# Restore points / rollback
# --------------------------------------------------------------------------- #
@app.get("/api/restore-points")
async def list_restore_points(host_id: Optional[int] = None):
    return {"restore_points": [rp.model_dump()
                               for rp in db.list_restore_points(host_id)]}


@app.delete("/api/restore-points/{rp_id}")
async def delete_restore_point(rp_id: str) -> dict:
    db.delete_restore_point(rp_id)
    return {"ok": True}


class RollbackRequest(BaseModel):
    restore_point_id: str


@app.post("/api/rollback")
async def rollback(req: RollbackRequest):
    job = manager.submit_rollback(req.restore_point_id)
    if not job:
        raise HTTPException(404, "restore point not found")
    return {"job_id": job.id}


# --------------------------------------------------------------------------- #
# Uploaded packages (upload → security scan → acknowledge → install)
# --------------------------------------------------------------------------- #
def _pkg_path(pkg: UploadedPackage) -> Path:
    return config.UPLOAD_DIR / pkg.id / pkg.filename


@app.post("/api/packages", response_model=UploadedPackage)
async def upload_package(request: Request, filename: str):
    safe = os.path.basename(filename).strip()
    if not safe:
        raise HTTPException(400, "missing filename")
    body = await request.body()
    if not body:
        raise HTTPException(400, "empty upload")
    if len(body) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(413, "file too large")

    pkg_id = uuid.uuid4().hex[:12]
    dest_dir = config.UPLOAD_DIR / pkg_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / safe
    dest.write_bytes(body)

    pkg_type = pkgscan.detect_type(safe)
    sha256, size = pkgscan.sha256_of(dest)
    name, version, arch = pkgscan.parse_nva(safe, pkg_type)
    pkg = UploadedPackage(
        id=pkg_id, filename=safe, name=name, version=version, arch=arch,
        pkg_type=pkg_type, size=size, sha256=sha256,
        uploaded_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))

    # Security scan (offline, structural + heuristic + optional clamav).
    status, findings = await asyncio.to_thread(pkgscan.scan, dest, safe, pkg_type)
    pkg.scan_status = status
    pkg.findings = findings
    db.save_package(pkg)
    return pkg


@app.get("/api/packages")
async def list_packages():
    return {"packages": [p.model_dump() for p in db.list_packages()]}


@app.get("/api/packages/{pkg_id}", response_model=UploadedPackage)
async def get_package(pkg_id: str):
    pkg = db.get_package(pkg_id)
    if not pkg:
        raise HTTPException(404, "package not found")
    return pkg


class AcknowledgeRequest(BaseModel):
    proceed: bool


@app.post("/api/packages/{pkg_id}/acknowledge")
async def acknowledge_package(pkg_id: str, req: AcknowledgeRequest):
    """Continue-or-exit after reviewing the security findings/disclaimer."""
    pkg = db.get_package(pkg_id)
    if not pkg:
        raise HTTPException(404, "package not found")
    if not req.proceed:
        _delete_pkg(pkg)
        return {"deleted": True}
    pkg.acknowledged = True
    db.save_package(pkg)
    return {"acknowledged": True}


class DeployRequest(BaseModel):
    host_ids: list[int]


@app.post("/api/packages/{pkg_id}/install")
async def install_package(pkg_id: str, req: DeployRequest):
    pkg = db.get_package(pkg_id)
    if not pkg:
        raise HTTPException(404, "package not found")
    if not req.host_ids:
        raise HTTPException(400, "no hosts selected")
    if pkg.blocking and not pkg.acknowledged:
        raise HTTPException(
            409, "package has unacknowledged security findings; acknowledge the "
                 "disclaimer to proceed")
    path = _pkg_path(pkg)
    if not path.exists():
        raise HTTPException(410, "package file is missing")
    job = manager.submit_deploy(pkg, str(path), req.host_ids)
    return {"job_id": job.id}


@app.delete("/api/packages/{pkg_id}")
async def delete_package(pkg_id: str):
    pkg = db.get_package(pkg_id)
    if pkg:
        _delete_pkg(pkg)
    return {"ok": True}


def _delete_pkg(pkg: UploadedPackage) -> None:
    import shutil
    db.delete_package(pkg.id)
    shutil.rmtree(config.UPLOAD_DIR / pkg.id, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #
@app.get("/api/jobs")
async def list_jobs():
    return {"jobs": [j.model_dump(exclude={"lines"}) for j in manager.list_jobs()]}


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    return job.model_dump()


@app.post("/api/jobs/{job_id}/cancel")
async def cancel_job(job_id: str):
    return {"cancelled": manager.cancel(job_id)}


@app.websocket("/ws/jobs/{job_id}")
async def job_stream(ws: WebSocket, job_id: str):
    await ws.accept()
    if not manager.get(job_id):
        await ws.send_json({"type": "error", "text": "unknown job"})
        await ws.close()
        return
    try:
        async for line in manager.subscribe(job_id):
            await ws.send_json({"type": "line", **line.model_dump()})
        job = manager.get(job_id)
        await ws.send_json({"type": "done",
                            "state": job.state.value if job else "unknown",
                            "summary": job.exit_summary if job else {}})
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await ws.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Interactive SSH terminal
# --------------------------------------------------------------------------- #
@app.websocket("/ws/terminal/{host_id}")
async def terminal(ws: WebSocket, host_id: int):
    await ws.accept()
    host = db.get_host(host_id)
    if not host:
        await ws.send_json({"type": "error", "text": "unknown host"})
        await ws.close()
        return

    # Optional initial size from the client.
    cols, rows = 80, 24
    try:
        first = await asyncio.wait_for(ws.receive_json(), timeout=5)
        if first.get("type") == "resize":
            cols, rows = int(first.get("cols", 80)), int(first.get("rows", 24))
    except Exception:
        pass

    try:
        shell = await ssh_client.open_shell(host, cols, rows)
    except Exception as exc:  # noqa: BLE001
        await ws.send_json({"type": "error", "text": f"{type(exc).__name__}: {exc}"})
        await ws.close()
        return

    async def pump_out() -> None:
        while True:
            chunk = await shell.read()
            if chunk == "":
                break
            await ws.send_json({"type": "output", "data": chunk})
        await ws.send_json({"type": "exit"})

    async def pump_in() -> None:
        while True:
            msg = await ws.receive_json()
            kind = msg.get("type")
            if kind == "input":
                shell.write(msg.get("data", ""))
            elif kind == "resize":
                shell.resize(int(msg.get("cols", 80)), int(msg.get("rows", 24)))

    out_task = asyncio.create_task(pump_out())
    in_task = asyncio.create_task(pump_in())
    try:
        await asyncio.wait({out_task, in_task}, return_when=asyncio.FIRST_COMPLETED)
    except WebSocketDisconnect:
        pass
    finally:
        for t in (out_task, in_task):
            t.cancel()
        await shell.close()
        try:
            await ws.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Meta + static frontend
# --------------------------------------------------------------------------- #
@app.get("/api/meta")
async def meta():
    return {"version": app.version, "package_managers": packages.supported()}


if config.WEB_DIR.exists():
    @app.get("/")
    async def index():
        return FileResponse(config.WEB_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=config.WEB_DIR), name="static")
else:  # pragma: no cover
    @app.get("/")
    async def index_missing():
        return JSONResponse({"error": "web assets not found"}, status_code=500)
