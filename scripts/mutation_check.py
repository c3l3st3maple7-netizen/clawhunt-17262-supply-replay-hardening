#!/usr/bin/env python3
"""Mutation testing: apply semantic mutants to the reference modules and require every one to be killed.

Writes docs/mutation_report.json with per-mutant label, module, description, status and failing tests.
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
CORE = "app/supply_security.py"
STORE = "app/store.py"
GATEWAY = "app/gateway.py"
MUTANTS = [
    {
        "module": CORE, "label": "timestamp_ge",
        "description": "timestamp window boundary uses >= so |now-ts| == 300 is wrongly rejected",
        "old": "    if abs(float(now) - float(timestamp)) > window_sec:",
        "new": "    if abs(float(now) - float(timestamp)) >= window_sec:",
    },
    {
        "module": CORE, "label": "signature_unchecked",
        "description": "verify_request skips the HMAC comparison and accepts any signature",
        "old": "    if not hmac.compare_digest(expected, signature):",
        "new": "    if False:",
    },
    {
        "module": CORE, "label": "exe_not_blocked",
        "description": "executable extensions are no longer quarantined",
        "old": "    if ext in EXECUTABLE_EXTENSIONS:",
        "new": '    if ext in ("__never__",):',
    },
    {
        "module": CORE, "label": "nonce_replay_allowed",
        "description": "NonceStore.consume no longer rejects a replayed nonce",
        "old": "        if nonce in self._expiry:\n            raise ReplayError(nonce)",
        "new": "        if False:\n            raise ReplayError(nonce)",
    },
    {
        "module": CORE, "label": "tenant_check_disabled",
        "description": "can_access no longer rejects a supplier reading another supplier's order",
        "old": '    if str(order.get("owner_supplier_id")) != str(supplier_id):\n        raise TenantViolation(f"supplier {supplier_id} cannot access order {order.get(\'order_id\')}")',
        "new": '    if False:\n        raise TenantViolation(f"supplier {supplier_id} cannot access order {order.get(\'order_id\')}")',
    },
    {
        "module": CORE, "label": "magic_not_checked",
        "description": "attachment magic-byte mismatch is no longer quarantined",
        "old": '        if not content.startswith(magic):\n            return quarantine("MAGIC_MISMATCH")',
        "new": '        if False:\n            return quarantine("MAGIC_MISMATCH")',
    },
    {
        "module": STORE, "label": "store_nonce_prune_le",
        "description": "durable nonce prune deletes rows with expires_at == now (boundary shifts)",
        "old": 'self._conn.execute("DELETE FROM nonce_ledger WHERE expires_at < ?", (float(now),))',
        "new": 'self._conn.execute("DELETE FROM nonce_ledger WHERE expires_at <= ?", (float(now),))',
    },
    {
        "module": STORE, "label": "store_audit_hash_unchecked",
        "description": "store verify_audit_chain skips recomputing entry_hash and only checks prev_hash",
        "old": '            if stored_prev != expected_prev or str(row["entry_hash"]) != expected_hash:',
        "new": "            if stored_prev != expected_prev:",
    },
    {
        "module": STORE, "label": "store_attachment_verdict_filter_ignored",
        "description": "list_attachments ignores the verdict filter and returns every row",
        "old": "            if verdict is None:",
        "new": "            if True:",
    },
    {
        "module": GATEWAY, "label": "gateway_skip_tenant_check",
        "description": "handle_callback skips the tenant/category check (any registered supplier may callback any order)",
        "old": '            can_access(supplier_id, order, set(supplier["allowed_categories"]))\n        except (OrderNotFound, TenantViolation, CategoryNotAllowed) as exc:',
        "new": '            pass\n        except (OrderNotFound, TenantViolation, CategoryNotAllowed) as exc:',
    },
    {
        "module": GATEWAY, "label": "gateway_denied_audit_skipped",
        "description": "denied authenticated callbacks are no longer written to the audit chain",
        "old": '            self.store.add_audit_event(supplier_id, "CALLBACK_DENIED", order_id, type(exc).__name__, now)',
        "new": "            pass",
    },
    {
        "module": GATEWAY, "label": "gateway_quarantine_event_wrong",
        "description": "quarantined uploads are audited as ATTACHMENT_ACCEPTED instead of ATTACHMENT_QUARANTINED",
        "old": '            event, detail = "ATTACHMENT_QUARANTINED", f"{filename}:{verdict.code}"',
        "new": '            event, detail = "ATTACHMENT_ACCEPTED", filename',
    },
]

_FAILED = re.compile(r"FAILED (tests/[^\s:]+::[^\s]+)")


def main() -> int:
    workdir = Path(sys.argv[1]).resolve()
    sources = {mod: (workdir / mod).read_text(encoding="utf-8") for mod in (CORE, STORE, GATEWAY)
               if (workdir / mod).exists()}
    results: list[dict[str, object]] = []
    for mutant in MUTANTS:
        module = str(mutant["module"])
        label = str(mutant["label"])
        old = str(mutant["old"])
        new = str(mutant["new"])
        source = sources.get(module, "")
        if old not in source:
            results.append({"label": label, "module": module, "description": mutant["description"],
                            "status": "invalid", "reason": "pattern not found"})
            continue
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "work"
            shutil.copytree(workdir, copy)
            (copy / module).write_text(source.replace(old, new, 1), encoding="utf-8")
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
                "module": module,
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
