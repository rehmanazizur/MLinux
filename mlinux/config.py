"""Runtime configuration and paths."""
from __future__ import annotations

import os
from pathlib import Path

# Base directory for persisted state (SQLite db, imported inventory, logs).
DATA_DIR = Path(os.environ.get("MLINUX_DATA_DIR", Path.home() / ".mlinux"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "mlinux.db"

# Uploaded package files live here (one subdir per upload id).
UPLOAD_DIR = DATA_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# Reject uploads larger than this (bytes). Default 512 MiB.
MAX_UPLOAD_BYTES = int(os.environ.get("MLINUX_MAX_UPLOAD", str(512 * 1024 * 1024)))

# Web server bind settings.
HOST = os.environ.get("MLINUX_HOST", "127.0.0.1")
PORT = int(os.environ.get("MLINUX_PORT", "8760"))

# SSH behaviour.
SSH_CONNECT_TIMEOUT = int(os.environ.get("MLINUX_SSH_TIMEOUT", "20"))
SSH_COMMAND_TIMEOUT = int(os.environ.get("MLINUX_SSH_CMD_TIMEOUT", "600"))

# Max hosts scanned concurrently.
SCAN_CONCURRENCY = int(os.environ.get("MLINUX_SCAN_CONCURRENCY", "8"))

# Where the bundled web frontend lives (packaged inside mlinux/web).
WEB_DIR = Path(__file__).resolve().parent / "web"

# How often the maintenance-window scheduler wakes up (seconds).
SCHEDULER_INTERVAL = int(os.environ.get("MLINUX_SCHEDULER_INTERVAL", "30"))
