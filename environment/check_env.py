#!/usr/bin/env python3
"""Runtime self-check for Harbor task #17262: Python >= 3.12, sqlite3, required files."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "task.yaml", "instruction.md", "milestones.json",
    "starter/app/supply_security.py", "starter/app/store.py", "starter/app/gateway.py",
    "solution/solve.sh", "solution/app/supply_security.py", "solution/app/store.py", "solution/app/gateway.py",
    "tests/test_outputs.py", "scripts/run.sh", "scripts/mutation_check.py",
    "docs/SOURCES.md", "docs/audit_record.json", "docs/mutation_report.json",
)


def main() -> int:
    errors: list[str] = []
    if sys.version_info < (3, 12):  # noqa: UP036 - explicit runtime guard for older interpreters
        errors.append(f"python >= 3.12 required, got {sys.version}")
    if sqlite3.sqlite_version_info < (3, 35):
        errors.append(f"sqlite >= 3.35 required, got {sqlite3.sqlite_version}")
    for rel in REQUIRED:
        if not (ROOT / rel).exists():
            errors.append(f"missing {rel}")
    info = {
        "ok": not errors,
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "platform": sys.platform,
        "errors": errors,
    }
    print(json.dumps(info, ensure_ascii=False))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
