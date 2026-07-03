"""Entry point.

    python -m mlinux                    # start the web dashboard
    python -m mlinux --import inv.yaml  # import an inventory, then start
    python -m mlinux --seed             # create a simulated demo fleet, then start
"""
from __future__ import annotations

import argparse
import sys

from . import config, db


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mlinux", description="MLinux control plane")
    parser.add_argument("--host", default=config.HOST, help="bind address")
    parser.add_argument("--port", type=int, default=config.PORT, help="bind port")
    parser.add_argument("--import", dest="inventory", metavar="FILE",
                        help="import a YAML inventory before starting")
    parser.add_argument("--seed", action="store_true",
                        help="create a simulated demo fleet before starting")
    parser.add_argument("--no-serve", action="store_true",
                        help="perform import/seed only, do not start the server")
    args = parser.parse_args(argv)

    db.init()

    if args.inventory:
        from . import inventory
        hosts = inventory.load_yaml(args.inventory)
        print(f"Imported {len(hosts)} host(s) from {args.inventory}")

    if args.seed:
        from .models import HostIn
        demo = [
            ("web-01", "ubuntu", "web", "web-cluster", True),
            ("web-02", "ubuntu", "web", "web-cluster", False),
            ("db-01", "rocky", "db", "db-cluster", False),
            ("db-02", "rocky", "db", "db-cluster", False),
            ("cache-01", "opensuse", "cache", None, False),
            ("build-01", "arch", "ci", None, False),
            ("edge-01", "alpine", "edge", None, False),
        ]
        created = 0
        for i, (name, distro, role, group, canary) in enumerate(demo):
            if db.get_host_by_name(name):
                continue
            db.add_host(HostIn(name=name, address=f"10.0.0.{i + 10}",
                               username="root", simulated=True, sim_distro=distro,
                               role=role, group=group, canary=canary, become=False))
            created += 1
        print(f"Seeded {created} simulated host(s)")

    if args.no_serve:
        return 0

    import uvicorn
    print(f"MLinux dashboard -> http://{args.host}:{args.port}")
    uvicorn.run("mlinux.api:app", host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
