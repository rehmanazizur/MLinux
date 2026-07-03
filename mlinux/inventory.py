"""Import hosts from a YAML inventory file."""
from __future__ import annotations

from pathlib import Path
from typing import Union

from . import db
from .models import Host, HostIn


def load_yaml(path: Union[str, Path]) -> list[Host]:
    import yaml  # imported lazily so the app runs without PyYAML for other tasks

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    raw_hosts = data.get("hosts", data if isinstance(data, list) else [])
    defaults = data.get("defaults", {}) if isinstance(data, dict) else {}

    imported: list[Host] = []
    for entry in raw_hosts:
        merged = {**defaults, **entry}
        host_in = HostIn(**merged)
        imported.append(db.upsert_host(host_in))
    return imported
