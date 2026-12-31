#!/usr/bin/env python3
"""Veritas Studio — Cross-platform environment checker & profile installer."""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys

PROFILES = {
    "core": {"hardware": "CPU", "description": "Stdlib Python GRIM/GRIMMER, PRISMA, citation & DOM gates"},
    "extraction": {"hardware": "CPU", "description": "Optional scrapling, markitdown, duckdb & polars packages"},
}


def run_check(as_json: bool = False) -> int:
    binaries = [{"name": "python", "present": bool(shutil.which("python")), "path": shutil.which("python") or "", "hint": "Python 3.10+"}]
    packages = [{"name": m, "installed": importlib.util.find_spec(m) is not None} for m in ("scrapling", "markitdown", "duckdb", "polars")]
    report = {"studio": "Veritas", "platform": sys.platform, "binaries": binaries, "python_packages": packages, "profiles": list(PROFILES)}
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    for b in binaries:
        print(f"  [{'OK  ' if b['present'] else 'MISS'}] {b['name']:<10} {b['path'] or b['hint']}")
    for pkg in packages:
        print(f"  [{'OK  ' if pkg['installed'] else 'MISS'}] python:{pkg['name']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Veritas Studio environment checker & installer")
    p.add_argument("profile", nargs="?", help=f"Profile ({', '.join(PROFILES)}, all)")
    p.add_argument("--check", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    if args.check:
        return run_check(as_json=args.json)
    if args.profile in ("core", "all"):
        print("[Veritas] Core verification gates run natively on stdlib Python.")
    if args.profile in ("extraction", "all"):
        cmd = ["uv", "pip", "install", "scrapling", "markitdown", "duckdb", "polars"] if shutil.which("uv") else [sys.executable, "-m", "pip", "install", "scrapling", "markitdown", "duckdb", "polars"]
        print("  $", " ".join(cmd))
        if not args.dry_run:
            return subprocess.run(cmd).returncode
    if args.profile in ("core", "extraction", "all"):
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
