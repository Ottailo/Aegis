#!/usr/bin/env python3
"""Aegis Studio — Cross-platform environment checker & profile installer."""

from __future__ import annotations

import argparse
import json
import shutil
import sys

PROFILES = {
    "core": {"hardware": "CPU", "description": "Stdlib Python AppSec, RLS, taint & SARIF gates"},
    "scanners": {"hardware": "CPU", "description": "External SAST/secrets/SBOM CLI checks (semgrep, gitleaks, trivy, osv-scanner)"},
}


def _check_bin(name: str, hint: str) -> dict:
    p = shutil.which(name)
    return {"name": name, "present": bool(p), "path": p or "", "hint": hint}


def run_check(as_json: bool = False) -> int:
    binaries = [
        _check_bin("python", "Python 3.10+"),
        _check_bin("git", "Git"),
        _check_bin("semgrep", "Optional: pip install semgrep"),
        _check_bin("gitleaks", "Optional: https://github.com/gitleaks/gitleaks"),
        _check_bin("trivy", "Optional: https://github.com/aquasecurity/trivy"),
        _check_bin("osv-scanner", "Optional: https://github.com/google/osv-scanner"),
    ]
    report = {"studio": "Aegis", "platform": sys.platform, "binaries": binaries, "profiles": list(PROFILES)}
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    for b in binaries:
        print(f"  [{'OK  ' if b['present'] else 'MISS'}] {b['name']:<12} {b['path'] or b['hint']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Aegis Studio environment checker & installer")
    p.add_argument("profile", nargs="?", help=f"Profile ({', '.join(PROFILES)}, all)")
    p.add_argument("--check", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    if args.check:
        return run_check(as_json=args.json)
    if args.profile in ("core", "scanners", "all"):
        if args.profile in ("core", "all"):
            print("[Aegis] Core AppSec/RLS/taint gates run natively on stdlib Python.")
        if args.profile in ("scanners", "all"):
            print("[Aegis] Optional scanners: semgrep, gitleaks, trivy, osv-scanner.")
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
