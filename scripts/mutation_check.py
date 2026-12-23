#!/usr/bin/env python3
"""Mutation testing: apply semantic mutants to the reference module and require every one to be killed.

Writes docs/mutation_report.json with per-mutant label, description, status and the failing tests.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

TASK_ROOT = Path(__file__).resolve().parents[1]
MODULE = "app/supply_security.py"
MUTANTS = [
    {
        "label": "timestamp_ge",
        "description": "timestamp window boundary uses >= so |now-ts| == 300 is wrongly rejected",
        "old": "    if abs(float(now) - float(timestamp)) > window_sec:",
        "new": "    if abs(float(now) - float(timestamp)) >= window_sec:",
    },
    {
        "label": "signature_unchecked",
        "description": "verify_request skips the HMAC comparison and accepts any signature",
        "old": "    if not hmac.compare_digest(expected, signature):",
        "new": "    if False:",
    },
    {
        "label": "exe_not_blocked",
        "description": "executable extensions are no longer quarantined",
        "old": "    if ext in EXECUTABLE_EXTENSIONS:",
        "new": '    if ext in ("__never__",):',
    },
    {
        "label": "nonce_replay_allowed",
        "description": "NonceStore.consume no longer rejects a replayed nonce",
        "old": "        if nonce in self._expiry:\n            raise ReplayError(nonce)",
        "new": "        if False:\n            raise ReplayError(nonce)",
    },
    {
        "label": "tenant_check_disabled",
        "description": "can_access no longer rejects a supplier reading another supplier's order",
        "old": '    if str(order.get("owner_supplier_id")) != str(supplier_id):\n        raise TenantViolation(f"supplier {supplier_id} cannot access order {order.get(\'order_id\')}")',
        "new": '    if False:\n        raise TenantViolation(f"supplier {supplier_id} cannot access order {order.get(\'order_id\')}")',
    },
    {
        "label": "magic_not_checked",
        "description": "attachment magic-byte mismatch is no longer quarantined",
        "old": '        if not content.startswith(magic):\n            return quarantine("MAGIC_MISMATCH")',
        "new": '        if False:\n            return quarantine("MAGIC_MISMATCH")',
    },
]

_FAILED = re.compile(r"FAILED (tests/[^\s:]+::[^\s]+)")


def main() -> int:
    workdir = Path(sys.argv[1]).resolve()
    source = (workdir / MODULE).read_text(encoding="utf-8")
    results: list[dict[str, object]] = []
    for mutant in MUTANTS:
        label = str(mutant["label"])
        old = str(mutant["old"])
        new = str(mutant["new"])
        if old not in source:
            results.append({"label": label, "description": mutant["description"],
                            "status": "invalid", "reason": "pattern not found"})
            continue
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "work"
            shutil.copytree(workdir, copy)
            (copy / MODULE).write_text(source.replace(old, new, 1), encoding="utf-8")
            env = dict(os.environ)
            env["HARBOR_WORKDIR"] = str(copy)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "tests/test_outputs.py", "-q", "-p", "no:cacheprovider"],
                cwd=TASK_ROOT, env=env, capture_output=True, text=True,
            )
            killed = proc.returncode != 0
            failed = sorted(set(_FAILED.findall(proc.stdout + proc.stderr)))[:6]
            results.append({
                "label": label,
                "description": mutant["description"],
                "status": "killed" if killed else "survived",
                "returncode": proc.returncode,
                "failed_tests": failed,
            })
    total = len(MUTANTS)
    killed_count = sum(1 for r in results if r["status"] == "killed")
    report = {
        "task_id": "17262",
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python": platform.python_version(),
        "mutants": total,
        "killed": killed_count,
        "kill_rate": round(killed_count / total, 3),
        "results": results,
    }
    out = TASK_ROOT / "docs" / "mutation_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0 if killed_count == total else 1


if __name__ == "__main__":
    sys.exit(main())
