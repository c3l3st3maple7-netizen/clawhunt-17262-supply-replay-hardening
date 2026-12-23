"""Grading tests for Harbor task #17262 (供应链协同 · 安全加固与合规改造)."""
from __future__ import annotations

import ast
import hashlib
import importlib
import json
import os
import socket
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

TASK_ROOT = Path(__file__).resolve().parents[1]
WORKDIR = Path(os.environ.get("HARBOR_WORKDIR", TASK_ROOT / "solution")).resolve()
if str(WORKDIR) not in sys.path:
    sys.path.insert(0, str(WORKDIR))

sec: Any = importlib.import_module("app.supply_security")

SECRET = "test-shared-secret"
BODY = b'{"order_id":"PO-1","qty":10}'

REQUIRED_FILES = (
    "task.yaml", "instruction.md", "milestones.json", "README.md", "pyproject.toml",
    "starter/app/__init__.py", "starter/app/supply_security.py",
    "solution/solve.sh", "solution/app/supply_security.py",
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
PUBLIC_SYMBOLS = ("canonical_path", "sign_request", "verify_request", "NonceStore", "can_access",
                  "scan_attachment", "AttachmentVerdict", "SignatureError", "TimestampError",
                  "ReplayError", "TenantViolation", "CategoryNotAllowed", "PATH_TRAVERSAL",
                  "EXECUTABLE", "UNSUPPORTED_EXTENSION", "TOO_LARGE", "MAGIC_MISMATCH",
                  "MAX_ATTACHMENT_BYTES", "DEFAULT_WINDOW_SEC")
GATE_RUN = os.environ.get("HARBOR_GATE_RUN") == "1"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("network is disabled for this Harbor task")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


def _sign(path: str = "/api/v1/orders/PO-1", ts: float = 1000, nonce: str = "n-1",
          body: bytes = BODY, method: str = "POST") -> str:
    return sec.sign_request(SECRET, method, path, body, ts, nonce)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


# -- package-level checks ----------------------------------------------------
def test_task_yaml_and_layout() -> None:
    meta = yaml.safe_load((TASK_ROOT / "task.yaml").read_text(encoding="utf-8"))
    assert meta["format"] == "harbor"
    assert str(meta["id"]) == "17262"
    for rel in REQUIRED_FILES:
        if GATE_RUN and rel == "docs/test-results.txt":
            continue
        assert (TASK_ROOT / rel).exists(), rel
    assert (os.stat(TASK_ROOT / "scripts" / "run.sh").st_mode & 0o777) == 0o755
    assert os.access(TASK_ROOT / "solution" / "solve.sh", os.X_OK)
    assert len((TASK_ROOT / "instruction.md").read_text(encoding="utf-8")) >= 300
    assert (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8").strip()


def test_milestones_dag() -> None:
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in ms["milestones"]}
    assert len(nodes) >= 5 and {"M1", "M6"} <= set(nodes)
    for node in nodes.values():
        assert node["checkpoint"] and node["check"]
        assert all(dep in nodes for dep in node["depends_on"])
    derived_edges = {(dep, k) for k, v in nodes.items() for dep in v["depends_on"]}
    explicit_edges = {(e["from"], e["to"]) for e in ms["edges"]}
    assert explicit_edges == derived_edges, "edges must match depends_on"
    indeg = {k: len(v["depends_on"]) for k, v in nodes.items()}
    children: dict[str, list[str]] = {k: [] for k in nodes}
    for k, v in nodes.items():
        for dep in v["depends_on"]:
            children[dep].append(k)
    stack = [k for k, d in indeg.items() if d == 0]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        for nxt in children[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                stack.append(nxt)
    assert visited == len(nodes)
    fields = " ".join(ms["telemetry"]["fields"]).lower()
    for need in ("milestone_id", "timestamp", "started_at", "finished_at", "wait_ms", "token"):
        assert need in fields, need
    assert ms["telemetry"]["log_path"] == "docs/run-telemetry.jsonl"


def test_telemetry_records() -> None:
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    lines = [json.loads(line) for line in
             (TASK_ROOT / "docs" / "run-telemetry.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = {m["id"] for m in ms["milestones"]}
    if not GATE_RUN:
        assert len(lines) == len(ids)
        assert {row["milestone_id"] for row in lines} == ids
    for row in lines:
        for field in TELEMETRY_FIELDS:
            assert field in row, field
        for field in ("tokens_in", "tokens_out", "agent_turns"):
            assert isinstance(row[field], int) and row[field] >= 0
        assert isinstance(row["wait_ms"], int) and row["wait_ms"] >= 0
        assert datetime.fromisoformat(str(row["started_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["finished_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))


def test_mutation_report() -> None:
    report = json.loads((TASK_ROOT / "docs" / "mutation_report.json").read_text(encoding="utf-8"))
    assert report["mutants"] >= 3
    assert report["killed"] == report["mutants"] and report["kill_rate"] == 1.0
    assert all(r["status"] == "killed" for r in report["results"])
    assert len({r["label"] for r in report["results"]}) == report["mutants"]
    assert all(r.get("description") for r in report["results"])
    assert report.get("python", "").startswith("3.12")


def test_audit_record_schema() -> None:
    audit = json.loads((TASK_ROOT / "docs" / "audit_record.json").read_text(encoding="utf-8"))
    assert audit["task_id"] == "17262"
    trial = audit["model_trial"]
    assert trial["status"] == "completed"
    assert trial["result"] == "passed"
    assert trial["run_at"]
    assert trial["duration_sec"] > 0
    assert trial["tokens_in"] > 0 and trial["tokens_out"] > 0
    assert "passed" in trial["pytest"]
    assert trial.get("notes")
    anti = audit["anti_cheat"]
    assert anti["status"] == "passed"
    assert len(anti["checks"]) >= 4
    assert all(c["result"] == "pass" and c["method"] for c in anti["checks"])


def test_sources_license() -> None:
    text = (TASK_ROOT / "docs" / "SOURCES.md").read_text(encoding="utf-8")
    for kw in ("原创", "AI 训练", "授权", "许可", "不含任何真实生产数据"):
        assert kw in text, kw


def test_instruction_documents_public_api() -> None:
    text = (TASK_ROOT / "instruction.md").read_text(encoding="utf-8")
    for sym in PUBLIC_SYMBOLS:
        assert sym in text, sym
    for phrase in ("Python 3.12", "HARBOR_WORKDIR", "HMAC-SHA256", "256"):
        assert phrase in text, phrase


def test_environment_manifest() -> None:
    readme = (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8")
    req = (TASK_ROOT / "environment" / "requirements-dev.txt").read_text(encoding="utf-8")
    for kw in ("3.12", "无网络", "no network"):
        assert kw in readme, kw
    for pkg in ("pytest", "ruff", "mypy", "PyYAML"):
        assert pkg.lower() in req.lower(), pkg
    ci = (TASK_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "scripts/run.sh" in ci and "3.12" in ci


def test_no_network_dependencies() -> None:
    mod = WORKDIR / "app" / "supply_security.py"
    imports = _imports(mod)
    assert not imports & {"socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib"}
    assert "tests" not in mod.read_text(encoding="utf-8")


def test_starter_is_stub() -> None:
    stub = (TASK_ROOT / "starter" / "app" / "supply_security.py").read_text(encoding="utf-8")
    assert "NotImplementedError" in stub
    for sym in ("def sign_request", "def verify_request", "def scan_attachment", "class NonceStore"):
        assert sym not in stub


def test_test_results_artifact() -> None:
    if GATE_RUN:
        return
    text = (TASK_ROOT / "docs" / "test-results.txt").read_text(encoding="utf-8")
    assert "ALL GATES PASSED" in text
    assert "passed" in text
    assert "/workspace" not in text and "bounty-work" not in text
    assert "FAIL:" not in text


# -- solution behaviour: signing & canonical path ---------------------------
def test_valid_signature_verifies() -> None:
    sig = _sign()
    assert len(sig) == 64
    store = sec.NonceStore(window_sec=300)
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1000,
                       nonce_store=store)
    assert "n-1" in store


def test_tampered_body_or_wrong_secret_fails() -> None:
    sig = _sign()
    with pytest.raises(sec.SignatureError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY + b" ", 1000, "n-1", sig, now=1000)
    with pytest.raises(sec.SignatureError):
        sec.verify_request("wrong-secret", "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1000)
    with pytest.raises(sec.SignatureError):
        sec.verify_request(SECRET, "GET", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1000)
    with pytest.raises(sec.SignatureError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-2", sig, now=1000)
    with pytest.raises(sec.SignatureError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1001, "n-1", sig, now=1001)


def test_sign_request_input_validation() -> None:
    with pytest.raises(ValueError):
        sec.sign_request("", "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1")
    with pytest.raises(ValueError):
        sec.sign_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "")
    with pytest.raises(ValueError):
        sec.sign_request(SECRET, "POST", "", BODY, 1000, "n-1")
    assert sec.sign_request(SECRET, "POST", "/x", "abc", 1000, "n-1") == \
        sec.sign_request(SECRET, "POST", "/x", b"abc", 1000, "n-1")


def test_signature_covers_every_component() -> None:
    base = _sign()
    assert _sign(body=BODY + b"x") != base
    assert _sign(ts=1001) != base
    assert _sign(nonce="n-2") != base
    assert _sign(method="GET") != base
    assert _sign(path="/api/v1/orders/PO-2") != base
    # timestamp is truncated to int in the signing string
    assert _sign(ts=1000.9) == base


def test_verify_timestamp_checked_before_signature() -> None:
    with pytest.raises(sec.TimestampError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", "bad-signature",
                           now=5000)


def test_canonical_path_blocks_bypass() -> None:
    assert sec.canonical_path("/API//v1/Orders/../orders/PO-1") == "/api/v1/orders/po-1"
    assert sec.canonical_path("\\api\\v1\\orders\\") == "/api/v1/orders"
    sig = _sign(path="/api/v1/orders/../orders/PO-1")
    sec.verify_request(SECRET, "post", "/API//V1/ORDERS/PO-1", BODY, 1000, "n-1", sig, now=1000)
    with pytest.raises(ValueError):
        sec.canonical_path("")


def test_canonical_path_variants() -> None:
    assert sec.canonical_path("api/v1/orders") == "/api/v1/orders"
    assert sec.canonical_path("/api/v1/orders/") == "/api/v1/orders"
    assert sec.canonical_path("/api/./v1/./orders") == "/api/v1/orders"
    assert sec.canonical_path("/../api/x") == "/api/x"
    assert sec.canonical_path("/API/V1/ORDERS") == "/api/v1/orders"
    with pytest.raises(ValueError):
        sec.canonical_path(None)  # type: ignore[arg-type]


def test_timestamp_window_boundaries() -> None:
    sig = _sign(ts=1000)
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1300)
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=700)
    with pytest.raises(sec.TimestampError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1301)
    with pytest.raises(sec.TimestampError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=699)
    with pytest.raises(sec.TimestampError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1300.001)


def test_nonce_replay_and_prune() -> None:
    store = sec.NonceStore(window_sec=300)
    sig = _sign(ts=1000, nonce="n-1")
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1000,
                       nonce_store=store)
    with pytest.raises(sec.ReplayError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1100,
                           nonce_store=store)
    sig2 = _sign(ts=1000, nonce="n-2")
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-2", sig2, now=1100,
                       nonce_store=store)
    assert len(store) == 2
    assert store.prune(now=1301) == 2
    assert len(store) == 0
    with pytest.raises(sec.TimestampError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1301,
                           nonce_store=store)


def test_nonce_prune_boundary_is_strict() -> None:
    store = sec.NonceStore(window_sec=300)
    store.consume("n-1", timestamp=1000, now=1000)
    assert store.prune(now=1300) == 0  # expires == now is not yet expired
    assert "n-1" in store
    assert store.prune(now=1301) == 1
    assert "n-1" not in store


def test_nonce_reusable_after_expiry_with_fresh_timestamp() -> None:
    store = sec.NonceStore(window_sec=300)
    store.consume("n-1", timestamp=1000, now=1000)
    store.consume("n-1", timestamp=1400, now=1400)  # 1300 < 1400 so pruned first
    assert "n-1" in store
    with pytest.raises(sec.ReplayError):
        store.consume("n-1", timestamp=1400, now=1401)


def test_nonce_replay_even_with_different_body() -> None:
    store = sec.NonceStore(window_sec=300)
    sig = _sign(ts=1000, nonce="n-1")
    sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-1", BODY, 1000, "n-1", sig, now=1000,
                       nonce_store=store)
    sig_other = sec.sign_request(SECRET, "POST", "/api/v1/orders/PO-2", BODY, 1000, "n-1")
    with pytest.raises(sec.ReplayError):
        sec.verify_request(SECRET, "POST", "/api/v1/orders/PO-2", BODY, 1000, "n-1", sig_other, now=1000,
                           nonce_store=store)


# -- solution behaviour: tenant isolation -----------------------------------
def test_supplier_tenant_isolation() -> None:
    order = {"order_id": "PO-1", "owner_supplier_id": "sup-a", "category": "electronics"}
    assert sec.can_access("sup-a", order, {"electronics", "packaging"}) is True
    with pytest.raises(sec.TenantViolation):
        sec.can_access("sup-b", order, {"electronics"})
    with pytest.raises(sec.CategoryNotAllowed):
        sec.can_access("sup-a", order, {"packaging"})
    assert sec.can_access("sup-a", order) is True


def test_can_access_missing_owner_or_category() -> None:
    with pytest.raises(sec.TenantViolation):
        sec.can_access("sup-a", {"order_id": "PO-1", "category": "electronics"})
    with pytest.raises(sec.CategoryNotAllowed):
        sec.can_access("sup-a", {"order_id": "PO-1", "owner_supplier_id": "sup-a"}, {"electronics"})
    assert sec.can_access("sup-a", {"order_id": "PO-1", "owner_supplier_id": "sup-a"}) is True


# -- solution behaviour: attachment quarantine ------------------------------
def test_attachment_quarantine_rules() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    ok = sec.scan_attachment("logo.png", png)
    assert ok.verdict == "accepted" and ok.code is None
    assert ok.sha256 == hashlib.sha256(png).hexdigest() and ok.size == len(png)
    assert ok.filename == "logo.png"

    exe = sec.scan_attachment("setup.exe", b"MZ...")
    assert exe.verdict == "quarantined" and exe.code == "EXECUTABLE"
    assert exe.sha256 == hashlib.sha256(b"MZ...").hexdigest() and exe.size == 5

    traversal = sec.scan_attachment("../logo.png", png)
    assert traversal.verdict == "quarantined" and traversal.code == "PATH_TRAVERSAL"
    nested = sec.scan_attachment("sub/logo.png", png)
    assert nested.verdict == "quarantined" and nested.code == "PATH_TRAVERSAL"

    unsupported = sec.scan_attachment("notes.txt", b"hello")
    assert unsupported.verdict == "quarantined" and unsupported.code == "UNSUPPORTED_EXTENSION"

    mismatch = sec.scan_attachment("fake.png", b"not a png")
    assert mismatch.verdict == "quarantined" and mismatch.code == "MAGIC_MISMATCH"

    csv_ok = sec.scan_attachment("data.csv", "id,name\n1,张三\n".encode())
    assert csv_ok.verdict == "accepted"
    csv_bad = sec.scan_attachment("data.csv", b"id\x00,name")
    assert csv_bad.verdict == "quarantined" and csv_bad.code == "MAGIC_MISMATCH"

    too_large = sec.scan_attachment("big.csv", b"a" * (sec.MAX_ATTACHMENT_BYTES + 1))
    assert too_large.verdict == "quarantined" and too_large.code == "TOO_LARGE"
    with pytest.raises(ValueError):
        sec.scan_attachment("", b"x")


def test_attachment_magic_variants() -> None:
    cases = {
        ".jpg": b"\xff\xd8\xff\xe0" + b"\x00" * 8,
        ".pdf": b"%PDF-1.7\n" + b"\x00" * 8,
        ".xlsx": b"PK\x03\x04" + b"\x00" * 8,
    }
    for ext, content in cases.items():
        good = sec.scan_attachment(f"file{ext}", content)
        assert good.verdict == "accepted", ext
        bad = sec.scan_attachment(f"file{ext}", b"not-matching")
        assert bad.verdict == "quarantined" and bad.code == "MAGIC_MISMATCH", ext
    bad_utf8 = sec.scan_attachment("data.csv", b"\xff\xfe\xfd")
    assert bad_utf8.verdict == "quarantined" and bad_utf8.code == "MAGIC_MISMATCH"


def test_attachment_path_traversal_variants() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
    for name in ("../logo.png", "sub/logo.png", "sub\\logo.png", "./logo.png", "/abs/logo.png",
                 "a/../../b.png"):
        res = sec.scan_attachment(name, png)
        assert res.verdict == "quarantined" and res.code == "PATH_TRAVERSAL", name


def test_attachment_case_insensitive_extensions() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
    assert sec.scan_attachment("LOGO.PNG", png).verdict == "accepted"
    assert sec.scan_attachment("SETUP.EXE", b"MZ").code == "EXECUTABLE"
    assert sec.scan_attachment("Notes.TXT", b"x").code == "UNSUPPORTED_EXTENSION"
    assert sec.scan_attachment("no_extension", b"x").code == "UNSUPPORTED_EXTENSION"


def test_attachment_size_boundary_exact() -> None:
    magic = b"\x89PNG\r\n\x1a\n"
    at_limit = magic + b"\x00" * (sec.MAX_ATTACHMENT_BYTES - len(magic))
    assert len(at_limit) == sec.MAX_ATTACHMENT_BYTES
    assert sec.scan_attachment("edge.png", at_limit).verdict == "accepted"
    over = sec.scan_attachment("edge.png", at_limit + b"\x00")
    assert over.verdict == "quarantined" and over.code == "TOO_LARGE"


def test_attachment_invalid_filenames() -> None:
    with pytest.raises(ValueError):
        sec.scan_attachment("", b"x")
    with pytest.raises(ValueError):
        sec.scan_attachment("bad\x00name.png", b"x")
