"""Security scanning of user-uploaded package files.

Fully offline and dependency-free. Performs:

* **Format validation** — the file's magic bytes must match its extension
  (catches renamed / corrupt / spoofed packages).
* **Maintainer-script inspection** (``.deb``) — extracts pre/post-install
  scripts and flags dangerous shell patterns (piping remote content to a shell,
  ``rm -rf /``, disabling firewalls, adding SSH keys, etc.).
* **Malware scan** — runs ``clamscan`` if it is installed on the controller.

If no external scanner is available it says so explicitly (an "unknown"-severity
note) rather than implying the package is safe. A SHA-256 is always returned so
the user can verify the file against a trusted source.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

from .models import ScanFinding

_MAGIC = {
    "deb": b"!<arch>",
    "rpm": b"\xed\xab\xee\xdb",
}

# (regex, severity, human title) — scanned against .deb maintainer scripts.
_RISKY = [
    (r"\brm\s+-rf\s+/(?:\s|$|\*)", "high", "Recursive delete of the root filesystem"),
    (r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba)?sh", "high", "Pipes remote content into a shell"),
    (r"\bbase64\s+-d[^\n|]*\|\s*(ba)?sh", "high", "Decodes and executes base64 payload"),
    (r">>?\s*/root/\.ssh/authorized_keys", "high", "Writes an SSH authorized_keys entry"),
    (r"\b(mkfs|dd\s+if=/dev/(zero|urandom))", "high", "Raw disk write / format"),
    (r":\(\)\s*\{\s*:\|\:&\s*\}", "high", "Fork-bomb pattern"),
    (r"\bchmod\s+-R?\s*777\s+/", "medium", "Loosens permissions on system paths"),
    (r"\b(systemctl|service)\s+(stop|disable)\s+(ufw|firewalld|apparmor|selinux)",
     "medium", "Disables a security service"),
    (r"\bsetenforce\s+0\b", "medium", "Disables SELinux enforcement"),
    (r"\bcrontab\b|/etc/cron", "medium", "Modifies scheduled tasks"),
    (r"\bnc\b[^\n]*-e\b|/dev/tcp/", "high", "Reverse-shell / netcat exec pattern"),
    (r"useradd|usermod\s+-aG\s+sudo|passwd\s", "medium", "Creates or elevates a user account"),
]

_SCRIPT_MEMBERS = {"preinst", "postinst", "prerm", "postrm", "./preinst",
                   "./postinst", "./prerm", "./postrm", "config"}


def detect_type(filename: str) -> str:
    low = filename.lower()
    if low.endswith(".deb"):
        return "deb"
    if low.endswith(".rpm"):
        return "rpm"
    if low.endswith(".apk"):
        return "apk"
    if ".pkg.tar" in low:                     # foo-1.0-1-x86_64.pkg.tar.zst
        return "pacman"
    return "unknown"


def parse_nva(filename: str, pkg_type: str) -> tuple[str | None, str | None, str | None]:
    """Best-effort (name, version, arch) from the filename."""
    stem = filename
    try:
        if pkg_type == "deb":                 # name_version_arch.deb
            base = stem[:-4]
            parts = base.split("_")
            if len(parts) >= 3:
                return parts[0], parts[1], parts[2]
            if len(parts) == 2:
                return parts[0], parts[1], None
        if pkg_type == "rpm":                 # name-version-release.arch.rpm
            base = stem[:-4]
            arch = base.rsplit(".", 1)[-1] if "." in base else None
            body = base.rsplit(".", 1)[0]
            m = re.match(r"(.+)-([^-]+)-([^-]+)$", body)
            if m:
                return m.group(1), f"{m.group(2)}-{m.group(3)}", arch
        if pkg_type == "apk":                 # name-version.apk
            base = stem[:-4]
            m = re.match(r"(.+)-(\d[^-]*(?:-r\d+)?)$", base)
            if m:
                return m.group(1), m.group(2), None
        if pkg_type == "pacman":              # name-version-rel-arch.pkg.tar.zst
            base = stem.split(".pkg.tar")[0]
            m = re.match(r"(.+)-([^-]+-[^-]+)-([^-]+)$", base)
            if m:
                return m.group(1), m.group(2), m.group(3)
    except Exception:
        pass
    return stem, None, None


def sha256_of(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


# --------------------------------------------------------------------------- #
# .deb maintainer-script extraction (pure stdlib ar + tar reader)
# --------------------------------------------------------------------------- #
def _iter_ar_members(data: bytes):
    """Yield (name, bytes) for each member of a Unix `ar` archive (.deb)."""
    if not data.startswith(b"!<arch>\n"):
        return
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[0:16].decode("ascii", "replace").strip()
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            break
        start = pos + 60
        yield name.rstrip("/"), data[start:start + size]
        pos = start + size + (size & 1)       # members are 2-byte aligned


def _extract_deb_scripts(path: Path) -> dict[str, str]:
    scripts: dict[str, str] = {}
    data = path.read_bytes()
    for name, blob in _iter_ar_members(data):
        if not name.startswith("control.tar"):
            continue
        try:
            if name.endswith(".gz"):
                blob = gzip.decompress(blob)
            elif name.endswith(".xz"):
                blob = lzma.decompress(blob)
            elif name.endswith(".zst"):
                return {"__note__": "zstd-compressed control archive; scripts not inspected"}
            tf = tarfile.open(fileobj=io.BytesIO(blob))
            for m in tf.getmembers():
                base = m.name.split("/")[-1]
                if base in _SCRIPT_MEMBERS or m.name.lstrip("./") in _SCRIPT_MEMBERS:
                    f = tf.extractfile(m)
                    if f:
                        scripts[base] = f.read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            scripts["__error__"] = str(exc)
        break
    return scripts


def _scan_deb_scripts(path: Path) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    scripts = _extract_deb_scripts(path)
    if "__note__" in scripts:
        findings.append(ScanFinding(severity="unknown", title="Scripts not inspected",
                                    detail=scripts["__note__"]))
        return findings
    for sname, body in scripts.items():
        if sname.startswith("__"):
            continue
        for pattern, sev, title in _RISKY:
            if re.search(pattern, body, re.IGNORECASE):
                findings.append(ScanFinding(
                    severity=sev, title=title,
                    detail=f"Found in maintainer script '{sname}'"))
    return findings


# --------------------------------------------------------------------------- #
# Optional external malware scan
# --------------------------------------------------------------------------- #
def _clamscan(path: Path) -> list[ScanFinding]:
    if not shutil.which("clamscan"):
        return [ScanFinding(
            severity="unknown", title="No malware scanner on controller",
            detail="clamscan not found — only structural checks were performed. "
                   "Install ClamAV for signature-based malware scanning.")]
    try:
        proc = subprocess.run(["clamscan", "--no-summary", str(path)],
                              capture_output=True, text=True, timeout=120)
        if proc.returncode == 1:              # 1 = virus found
            hits = [ln for ln in proc.stdout.splitlines() if ln.strip().endswith("FOUND")]
            return [ScanFinding(severity="critical", title="Malware detected",
                                detail=h.strip()) for h in hits] or \
                   [ScanFinding(severity="critical", title="Malware detected")]
    except Exception as exc:  # noqa: BLE001
        return [ScanFinding(severity="unknown", title="Malware scan failed",
                            detail=str(exc))]
    return []


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def scan(path: Path, filename: str, pkg_type: str) -> tuple[str, list[ScanFinding]]:
    """Return (status, findings). status is 'clean' | 'issues' | 'error'."""
    findings: list[ScanFinding] = []
    try:
        with open(path, "rb") as f:
            head = f.read(8)

        expected = _MAGIC.get(pkg_type)
        if expected and not head.startswith(expected):
            findings.append(ScanFinding(
                severity="high", title="File does not match its extension",
                detail=f"Expected a {pkg_type} package but the magic bytes differ — "
                       "the file may be corrupt, renamed, or spoofed."))

        if pkg_type == "deb":
            findings += _scan_deb_scripts(path)
        elif pkg_type in ("rpm", "pacman", "apk"):
            findings.append(ScanFinding(
                severity="unknown", title="Script inspection limited",
                detail=f"Deep maintainer-script inspection is implemented for .deb; "
                       f"only format + checksum + malware scan run for {pkg_type}."))

        findings += _clamscan(path)
    except Exception as exc:  # noqa: BLE001
        return "error", [ScanFinding(severity="high", title="Scan error", detail=str(exc))]

    blocking = any(f.severity in ("critical", "high", "medium") for f in findings)
    return ("issues" if blocking else "clean"), findings
