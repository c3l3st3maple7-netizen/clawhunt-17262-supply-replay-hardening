#!/usr/bin/env python3
"""Replay every milestone check in dependency order and write docs/run-telemetry.jsonl.

Each row records the eight required telemetry fields:
milestone_id, timestamp, started_at, finished_at, wait_ms, tokens_in, tokens_out, agent_turns.
The replay is deterministic shell/pytest work (no LLM calls), so token and turn counters are 0.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _topo(nodes: dict[str, dict[str, object]]) -> list[str]:
    indeg = {k: len([d for d in v.get("depends_on", []) if d in nodes]) for k, v in nodes.items()}
    children: dict[str, list[str]] = {k: [] for k in nodes}
    for k, v in nodes.items():
        for dep in v.get("depends_on", []):
            if dep in children:
                children[dep].append(k)
    ready = sorted(k for k, d in indeg.items() if d == 0)
    order: list[str] = []
    while ready:
        cur = ready.pop(0)
        order.append(cur)
        for nxt in children[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                ready.append(nxt)
                ready.sort()
    if len(order) != len(nodes):
        raise SystemExit("milestone graph has a cycle")
    return order


def main() -> int:
    ms = json.loads((ROOT / "milestones.json").read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in ms["milestones"]}
    env = dict(os.environ)
    env["HARBOR_TELEMETRY_BOOTSTRAP"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    out = ROOT / "docs" / "run-telemetry.jsonl"
    rows: list[dict[str, object]] = []
    for mid in _topo(nodes):
        node = nodes[mid]
        if "run.sh" in str(node["check"]):
            # make the earlier telemetry rows visible to the gate's pytest run
            out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
        started = time.time()
        proc = subprocess.run(str(node["check"]), shell=True, cwd=ROOT, env=env,
                              capture_output=True, text=True)
        finished = time.time()
        row = {
            "milestone_id": mid,
            "timestamp": _iso(finished),
            "started_at": _iso(started),
            "finished_at": _iso(finished),
            "wait_ms": 0,
            "tokens_in": 0,
            "tokens_out": 0,
            "agent_turns": 0,
            "check": str(node["check"]),
            "exit_code": proc.returncode,
            "duration_ms": int(round((finished - started) * 1000)),
            "mode": "deterministic-replay",
        }
        rows.append(row)
        print(f"{mid}: exit={proc.returncode} ({row['duration_ms']} ms) {node['check']}")
        if proc.returncode != 0:
            print(proc.stdout[-2000:])
            print(proc.stderr[-2000:], file=sys.stderr)
    out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    failed = [r["milestone_id"] for r in rows if r["exit_code"] != 0]
    print(json.dumps({"milestones": len(rows), "failed": failed, "log": "docs/run-telemetry.jsonl"}))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
