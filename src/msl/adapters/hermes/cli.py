#!/usr/bin/env python3
"""
MSL Hermes Integration CLI

Install or uninstall MSL memory security layers in Hermes Agent.

Usage:
    python -m msl.adapters.hermes.cli install
    python -m msl.adapters.hermes.cli uninstall
    python -m msl.adapters.hermes.cli status
"""

import sys
from pathlib import Path

# Import from sibling patch module
from .patch import apply, revert, status


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        sys.exit(1)

    action = sys.argv[1].lower()
    custom_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None

    if action == "install":
        ok = apply(custom_path)
        if ok:
            print("\n  MSL installed. Activate with:")
            print("    MSL_ENABLED=1 MSL_POLICY=balanced hermes")
        sys.exit(0 if ok else 1)

    elif action in ("uninstall", "remove", "revert"):
        ok = revert(custom_path)
        sys.exit(0 if ok else 1)

    elif action == "status":
        print(status(custom_path))
        sys.exit(0)

    else:
        print(f"Unknown action: {action}")
        sys.exit(1)


if __name__ == "__main__":
    main()
