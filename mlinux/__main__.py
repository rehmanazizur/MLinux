"""Entry point.

    python -m mlinux                    # start the web dashboard
    python -m mlinux --import inv.yaml  # import an inventory, then start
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
    parser.add_argument("--no-serve", action="store_true",
                        help="perform import only, do not start the server")
    args = parser.parse_args(argv)

    db.init()

    if args.inventory:
        from . import inventory
        hosts = inventory.load_yaml(args.inventory)
        print(f"Imported {len(hosts)} host(s) from {args.inventory}")

    if args.no_serve:
        return 0

    import uvicorn
    print(f"MLinux dashboard -> http://{args.host}:{args.port}")
    uvicorn.run("mlinux.api:app", host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
