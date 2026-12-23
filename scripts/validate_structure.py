#!/usr/bin/env python3
"""Validate the Harbor task package structure, milestone DAG, telemetry, audit record and license notes."""
from __future__ import annotations

import ast
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TASK_ID = "17262"
MODULE_REL = "app/supply_security.py"
MODULES = ("app/supply_security.py", "app/store.py", "app/gateway.py")
REQUIRED_FILES = (
    "task.yaml", "instruction.md", "milestones.json", "README.md", "pyproject.toml",
    "starter/app/__init__.py", "starter/app/supply_security.py", "starter/app/store.py", "starter/app/gateway.py",
    "solution/solve.sh", "solution/app/supply_security.py", "solution/app/store.py", "solution/app/gateway.py",
    "tests/test_outputs.py", "scripts/run.sh", "scripts/validate_structure.py",
    "scripts/mutation_check.py", "scripts/run_milestones.py",
    "environment/README.md", "environment/requirements-dev.txt", "environment/check_env.py",
    "docs/SOURCES.md", "docs/audit_record.json", "docs/mutation_report.json",
    "docs/run-telemetry.jsonl", "docs/test-results.txt", "docs/dag.md",
    "docs/model-trial.md", "docs/anti-cheat-audit.md",
    ".github/workflows/ci.yml", ".gitignore",
)
TELEMETRY_FIELDS = ("milestone_id", "timestamp", "started_at", "finished_at",
                    "wait_ms", "tokens_in", "tokens_out", "agent_turns")
REQUIRED_TASK_KEYS = ("id", "name", "format", "difficulty", "task_type", "domain", "instruction",
                      "milestones", "solution", "tests", "entrypoint", "grading")
FORBIDDEN_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib"}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def main() -> int:
    errors: list[str] = []
    meta = yaml.safe_load((ROOT / "task.yaml").read_text(encoding="utf-8"))
    for key in REQUIRED_TASK_KEYS:
        if key not in meta:
            errors.append(f"task.yaml missing key: {key}")
    if meta.get("format") != "harbor":
        errors.append("format must be harbor")
    if str(meta.get("id")) != TASK_ID:
        errors.append(f"task.yaml id must be {TASK_ID}")
    for key in ("instruction", "milestones", "solution", "tests", "entrypoint"):
        if not (ROOT / str(meta.get(key, ""))).exists():
            errors.append(f"referenced file missing: {meta.get(key)}")
    bootstrap = os.environ.get("HARBOR_TELEMETRY_BOOTSTRAP") == "1"
    for rel in REQUIRED_FILES:
        if bootstrap and rel in ("docs/run-telemetry.jsonl", "docs/test-results.txt"):
            continue
        if not (ROOT / rel).exists():
            errors.append(f"required file missing: {rel}")
    if len((ROOT / "instruction.md").read_text(encoding="utf-8")) < 300:
        errors.append("instruction.md shorter than 300 chars")

    ms = json.loads((ROOT / "milestones.json").read_text(encoding="utf-8"))
    nodes = ms.get("milestones", [])
    ids = [n["id"] for n in nodes]
    if len(nodes) < 5:
        errors.append("fewer than 5 milestones")
    if len(set(ids)) != len(ids):
        errors.append("duplicate milestone ids")
    graph = {n["id"]: list(n.get("depends_on", [])) for n in nodes}
    for n in nodes:
        if not n.get("checkpoint"):
            errors.append(f"{n['id']} missing checkpoint")
        if not n.get("check"):
            errors.append(f"{n['id']} missing check command")
        for dep in graph[n["id"]]:
            if dep not in graph:
                errors.append(f"{n['id']} depends on unknown {dep}")
    derived_edges = {(dep, k) for k, deps in graph.items() for dep in deps}
    explicit = ms.get("edges")
    if not isinstance(explicit, list):
        errors.append("milestones.json missing explicit edges list")
    else:
        explicit_edges = {(e.get("from"), e.get("to")) for e in explicit}
        if explicit_edges != derived_edges:
            errors.append("milestones.json edges do not match depends_on")
    indeg = {k: len([d for d in v if d in graph]) for k, v in graph.items()}
    rev: dict[str, list[str]] = {k: [] for k in graph}
    for k, deps in graph.items():
        for d in deps:
            if d in rev:
                rev[d].append(k)
    queue = [k for k, v in indeg.items() if v == 0]
    seen = 0
    while queue:
        cur = queue.pop()
        seen += 1
        for nxt in rev[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    if seen != len(graph):
        errors.append("milestone DAG has a cycle")
    tele = ms.get("telemetry", {})
    fields = " ".join(tele.get("fields", [])).lower()
    for need in ("milestone_id", "timestamp", "started_at", "finished_at", "wait_ms", "token"):
        if need not in fields:
            errors.append(f"telemetry fields missing {need}")
    log_path = ROOT / str(tele.get("log_path", ""))
    if not log_path.exists():
        if not bootstrap:
            errors.append(f"telemetry log missing: {tele.get('log_path')}")
    else:
        rows = [json.loads(x) for x in log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
        if not bootstrap and {r.get("milestone_id") for r in rows} != set(ids):
            errors.append("telemetry rows do not cover every milestone")
        for r in rows:
            for field in TELEMETRY_FIELDS:
                if field not in r:
                    errors.append(f"telemetry row {r.get('milestone_id')} missing {field}")
            for field in ("started_at", "finished_at", "timestamp"):
                try:
                    datetime.fromisoformat(str(r.get(field, "")).replace("Z", "+00:00"))
                except ValueError:
                    errors.append(f"telemetry row {r.get('milestone_id')} bad {field}")
    edges = sum(len([d for d in v if d in graph]) for v in graph.values())

    runner = ROOT / "scripts" / "run.sh"
    mode = os.stat(runner).st_mode & 0o777
    if mode != 0o755:
        errors.append(f"scripts/run.sh mode {oct(mode)} != 0o755")
    if not os.access(ROOT / "solution" / "solve.sh", os.X_OK):
        errors.append("solution/solve.sh not executable")

    sources = (ROOT / "docs" / "SOURCES.md").read_text(encoding="utf-8")
    for kw in ("AI 训练", "授权", "许可", "原创", "不含任何真实生产数据"):
        if kw not in sources:
            errors.append(f"SOURCES.md missing keyword: {kw}")

    audit = json.loads((ROOT / "docs" / "audit_record.json").read_text(encoding="utf-8"))
    if audit.get("task_id") != TASK_ID:
        errors.append("audit_record task_id mismatch")
    trial = audit.get("model_trial", {})
    if trial.get("status") != "completed" or trial.get("result") != "passed":
        errors.append("audit_record model_trial not completed/passed")
    if not (isinstance(trial.get("tokens_in"), int) and trial["tokens_in"] > 0):
        errors.append("audit_record model_trial tokens_in missing")
    if not (isinstance(trial.get("tokens_out"), int) and trial["tokens_out"] > 0):
        errors.append("audit_record model_trial tokens_out missing")
    anti = audit.get("anti_cheat", {})
    if anti.get("status") != "passed":
        errors.append("audit_record anti_cheat not passed")
    if len(anti.get("checks", [])) < 4:
        errors.append("audit_record anti_cheat needs >= 4 checks")
    for check in anti.get("checks", []):
        if check.get("result") != "pass":
            errors.append(f"anti_cheat check failed: {check.get('name')}")

    mut = json.loads((ROOT / "docs" / "mutation_report.json").read_text(encoding="utf-8"))
    if mut.get("mutants", 0) < 3 or mut.get("killed") != mut.get("mutants"):
        errors.append("mutation report does not show all mutants killed")
    if mut.get("kill_rate") != 1.0:
        errors.append("mutation kill_rate is not 1.0")
    for row in mut.get("results", []):
        if row.get("status") != "killed":
            errors.append(f"mutant not killed: {row.get('label')} ({row.get('status')})")

    for rel in MODULES:
        sol_path = ROOT / "solution" / rel
        sol_text = sol_path.read_text(encoding="utf-8")
        if _imports(sol_path) & FORBIDDEN_IMPORTS:
            errors.append(f"solution module imports a network module: {rel}")
        if "tests" in sol_text or "HARBOR_WORKDIR" in sol_text:
            errors.append(f"solution module references tests/HARBOR_WORKDIR: {rel}")
        stub_path = ROOT / "starter" / rel
        stub_text = stub_path.read_text(encoding="utf-8")
        if "NotImplementedError" not in stub_text:
            errors.append(f"starter stub does not raise NotImplementedError: {rel}")
        if len(stub_text) > 600:
            errors.append(f"starter stub looks like a real implementation: {rel}")

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    if "scripts/run.sh" not in ci or "3.12" not in ci:
        errors.append("ci.yml must run scripts/run.sh on Python 3.12")

    results_path = ROOT / "docs" / "test-results.txt"
    if results_path.exists():
        results_text = results_path.read_text(encoding="utf-8")
        if "ALL GATES PASSED" not in results_text:
            errors.append("docs/test-results.txt has no ALL GATES PASSED marker")
        if "/workspace" in results_text or "bounty-work" in results_text:
            errors.append("docs/test-results.txt contains an absolute workspace path")
    elif not bootstrap:
        errors.append("docs/test-results.txt missing")

    if errors:
        print(json.dumps({"ok": False, "errors": errors}, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps({
        "ok": True, "task_id": TASK_ID, "milestones": len(nodes), "dag_edges": edges,
        "acyclic": True, "mutants": mut["mutants"], "telemetry_rows": len(ids),
        "checks": ["task.yaml", "instruction.md", "milestones.json+edges", "telemetry",
                   "run.sh 100755", "SOURCES.md", "audit_record.json", "mutation_report.json",
                   "environment", "ci.yml", "starter-stub"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
