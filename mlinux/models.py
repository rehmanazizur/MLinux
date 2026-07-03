"""Domain models shared across the backend and the HTTP/WebSocket API."""
from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


# --------------------------------------------------------------------------- #
# Inventory / hosts
# --------------------------------------------------------------------------- #
class AuthMethod(str, Enum):
    key = "key"
    password = "password"


class HostIn(BaseModel):
    """Payload to create or update a managed host."""

    name: str = Field(..., description="Friendly unique name for the host")
    address: str = Field(..., description="Hostname or IP address")
    port: int = 22
    username: str = "root"
    auth_method: AuthMethod = AuthMethod.key

    # Key auth
    key_path: Optional[str] = Field(None, description="Path to private key on the controller")
    key_passphrase: Optional[str] = None

    # Password auth
    password: Optional[str] = None

    # Privilege escalation
    become: bool = Field(True, description="Use sudo for privileged commands")
    become_password: Optional[str] = Field(None, description="sudo password (blank if NOPASSWD)")

    # Fleet metadata used by the downtime planner.
    group: Optional[str] = Field(None, description="Cluster/replica group; rolled one batch at a time")
    role: Optional[str] = Field(None, description="e.g. web, db, cache")
    tags: list[str] = Field(default_factory=list)
    canary: bool = Field(False, description="Update first as a canary")
    maintenance_window: Optional[str] = Field(
        None, description="Free-form window label, e.g. 'Sun 02:00-04:00 UTC'"
    )


class Host(HostIn):
    id: int
    # Last known facts (populated by scans).
    distro: Optional[str] = None
    distro_version: Optional[str] = None
    pretty_name: Optional[str] = None
    pkg_manager: Optional[str] = None
    kernel: Optional[str] = None
    arch: Optional[str] = None
    reachable: Optional[bool] = None
    last_error: Optional[str] = None
    last_scan: Optional[str] = None
    updates_count: int = 0
    security_count: int = 0
    reboot_required: bool = False


# --------------------------------------------------------------------------- #
# Scan results
# --------------------------------------------------------------------------- #
Severity = Literal["critical", "high", "medium", "low", "unknown"]


class PackageUpdate(BaseModel):
    name: str
    current_version: Optional[str] = None
    new_version: Optional[str] = None
    repo: Optional[str] = None
    security: bool = False
    severity: Severity = "unknown"
    cves: list[str] = Field(default_factory=list)
    # Services that will need restart / whether a reboot is implied by this package.
    restart_hint: Optional[str] = None


class Vulnerability(BaseModel):
    cve: str
    severity: Severity = "unknown"
    package: str
    fixed_version: Optional[str] = None
    description: Optional[str] = None


class ScanResult(BaseModel):
    host_id: int
    host_name: str
    ok: bool
    error: Optional[str] = None
    distro: Optional[str] = None
    distro_version: Optional[str] = None
    pretty_name: Optional[str] = None
    pkg_manager: Optional[str] = None
    kernel: Optional[str] = None
    arch: Optional[str] = None
    reboot_required: bool = False
    restart_services: list[str] = Field(default_factory=list)
    updates: list[PackageUpdate] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    scanned_at: Optional[str] = None

    @property
    def security_count(self) -> int:
        return sum(1 for u in self.updates if u.security)


# --------------------------------------------------------------------------- #
# App search / install
# --------------------------------------------------------------------------- #
class AppResult(BaseModel):
    name: str
    version: Optional[str] = None
    summary: Optional[str] = None
    installed: bool = False
    repo: Optional[str] = None


class InstallOptions(BaseModel):
    """Default + advanced install controls, mapped to package-manager flags."""

    packages: list[str]
    # Advanced options
    version: Optional[str] = Field(None, description="Pin a specific version")
    from_repo: Optional[str] = Field(None, description="Enable/prefer a specific repo")
    no_recommends: bool = Field(False, description="Skip recommended/weak deps")
    reinstall: bool = False
    allow_downgrade: bool = False
    assume_yes: bool = True
    dry_run: bool = Field(False, description="Simulate only, make no changes")
    extra_flags: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Planning
# --------------------------------------------------------------------------- #
class PlanStrategy(str, Enum):
    security_first = "security_first"   # prioritise hosts with high-severity CVEs
    rolling = "rolling"                 # never take a whole group down at once
    all_at_once = "all_at_once"         # maximum speed, ignores availability


class PlanRequest(BaseModel):
    host_ids: Optional[list[int]] = Field(None, description="Subset; default = all scanned")
    strategy: PlanStrategy = PlanStrategy.rolling
    security_only: bool = Field(False, description="Only apply security updates")
    max_group_parallel: int = Field(1, description="Hosts per group updated simultaneously")
    reboot: Literal["if_required", "never", "always"] = "if_required"


class PlanStepHost(BaseModel):
    host_id: int
    host_name: str
    updates: int
    security: int
    reboot_required: bool
    restart_services: list[str] = Field(default_factory=list)
    est_downtime_s: int
    highest_severity: Severity = "unknown"


class PlanPhase(BaseModel):
    index: int
    title: str
    reason: str
    hosts: list[PlanStepHost]
    est_duration_s: int
    parallel: bool


class UpgradePlan(BaseModel):
    strategy: PlanStrategy
    security_only: bool
    phases: list[PlanPhase]
    total_hosts: int
    total_updates: int
    total_security: int
    est_wallclock_s: int
    reboots_required: int
    notes: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Jobs (execution)
# --------------------------------------------------------------------------- #
class JobKind(str, Enum):
    scan = "scan"
    upgrade = "upgrade"
    install = "install"
    rollback = "rollback"
    command = "command"
    reboot = "reboot"
    deploy = "deploy"
    health = "health"


class JobState(str, Enum):
    queued = "queued"
    running = "running"
    success = "success"
    failed = "failed"
    cancelled = "cancelled"


class JobLine(BaseModel):
    ts: str
    host: Optional[str] = None
    stream: Literal["stdout", "stderr", "system"] = "stdout"
    text: str


class Job(BaseModel):
    id: str
    kind: JobKind
    state: JobState
    title: str
    created_at: str
    finished_at: Optional[str] = None
    host_ids: list[int] = Field(default_factory=list)
    exit_summary: dict[str, Any] = Field(default_factory=dict)
    lines: list[JobLine] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Scheduling / maintenance windows
# --------------------------------------------------------------------------- #
class TargetType(str, Enum):
    all = "all"
    group = "group"
    hosts = "hosts"


class ScheduleIn(BaseModel):
    """A recurring maintenance-window auto-upgrade."""

    name: str
    cron: str = Field("0 2 * * 0",
                      description="min hour day-of-month month day-of-week (UTC)")
    enabled: bool = True
    window_minutes: int = Field(120, description="informational maintenance window length")

    target_type: TargetType = TargetType.all
    target_group: Optional[str] = None
    host_ids: Optional[list[int]] = None

    strategy: PlanStrategy = PlanStrategy.rolling
    security_only: bool = True
    max_group_parallel: int = 1
    reboot: Literal["if_required", "never", "always"] = "if_required"
    dry_run: bool = Field(False, description="Plan/log only, make no changes")


class Schedule(ScheduleIn):
    id: int
    last_run: Optional[str] = None
    last_job_id: Optional[str] = None
    last_fired_minute: Optional[str] = None   # guards against double firing
    next_run: Optional[str] = None            # computed for display


# --------------------------------------------------------------------------- #
# Rollback / restore points
# --------------------------------------------------------------------------- #
class RestorePoint(BaseModel):
    id: str
    host_id: int
    host_name: str
    created_at: str
    job_id: Optional[str] = None
    pkg_manager: str
    packages: dict[str, str] = Field(default_factory=dict)   # name -> pre-upgrade version
    note: Optional[str] = None


# --------------------------------------------------------------------------- #
# Uploaded packages (bring-your-own package install)
# --------------------------------------------------------------------------- #
class ScanFinding(BaseModel):
    severity: Severity = "unknown"
    title: str
    detail: Optional[str] = None


class UploadedPackage(BaseModel):
    id: str
    filename: str
    name: Optional[str] = None
    version: Optional[str] = None
    arch: Optional[str] = None
    pkg_type: str = "unknown"          # deb|rpm|apk|pacman|unknown
    size: int = 0
    sha256: str = ""
    uploaded_at: str = ""
    scan_status: str = "pending"        # pending|clean|issues|error
    findings: list[ScanFinding] = Field(default_factory=list)
    acknowledged: bool = False          # user chose to proceed despite findings

    @property
    def max_severity(self) -> Severity:
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
        best: Severity = "unknown"
        for f in self.findings:
            if rank[f.severity] > rank[best]:
                best = f.severity
        return best

    @property
    def blocking(self) -> bool:
        """True when findings warrant a disclaimer before install."""
        return any(f.severity in ("critical", "high", "medium") for f in self.findings)


# --------------------------------------------------------------------------- #
# System health / log diagnostics
# --------------------------------------------------------------------------- #
HealthCategory = Literal["service", "kernel", "driver", "disk", "memory",
                         "filesystem", "app", "security", "packages", "other"]


class HealthFinding(BaseModel):
    category: HealthCategory = "other"
    severity: Severity = "unknown"
    title: str
    detail: Optional[str] = None
    source: Optional[str] = None        # journal|dmesg|systemctl|df|syslog|dpkg
    count: int = 1
    sample: Optional[str] = None        # a representative log line


class HealthReport(BaseModel):
    host_id: int
    host_name: str
    ok: bool = False
    error: Optional[str] = None
    checked_at: Optional[str] = None
    system_state: Optional[str] = None  # systemd: running|degraded|...
    risk: str = "none"                  # critical|high|medium|low|none
    failed_units: list[str] = Field(default_factory=list)
    findings: list[HealthFinding] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Connectivity self-test
# --------------------------------------------------------------------------- #
class TestResult(BaseModel):
    ok: bool
    host_id: int
    host_name: str
    latency_ms: Optional[int] = None
    error: Optional[str] = None
    distro: Optional[str] = None
    pretty_name: Optional[str] = None
    pkg_manager: Optional[str] = None
    become_ok: Optional[bool] = None      # whether sudo works (if configured)
