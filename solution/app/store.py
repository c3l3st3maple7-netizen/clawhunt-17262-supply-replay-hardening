"""SQLite persistence layer for the supply-chain hardening gateway (Harbor task #17262).

Public API
----------
SupplyStore(db_path)
  register_supplier / get_supplier
  upsert_order / get_order
  consume_nonce / nonce_count
  add_attachment / list_attachments
  add_audit_event / list_audit_events / verify_audit_chain
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from typing import Any

from .supply_security import ReplayError

GENESIS_HASH = "0" * 64
DEFAULT_WINDOW_SEC = 300.0

_SCHEMA = """
CREATE TABLE IF NOT EXISTS suppliers (
    supplier_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret TEXT NOT NULL,
    allowed_categories TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY,
    owner_supplier_id TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS nonce_ledger (
    supplier_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (supplier_id, nonce)
);
CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    verdict TEXT NOT NULL,
    code TEXT,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT NOT NULL,
    ts REAL NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class SupplyStore:
    """Thread-safe SQLite store: suppliers, orders, durable nonce ledger, attachments and hash-chained audit."""

    def __init__(self, db_path: str) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SupplyStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- suppliers & orders --------------------------------------------------
    def register_supplier(self, supplier_id: str, name: str, secret: str,
                          allowed_categories: list[str] | tuple[str, ...] = ()) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO suppliers (supplier_id, name, secret, allowed_categories) VALUES (?,?,?,?) "
                "ON CONFLICT(supplier_id) DO UPDATE SET name = excluded.name, secret = excluded.secret, "
                "allowed_categories = excluded.allowed_categories",
                (supplier_id, name, secret, json.dumps(sorted(set(allowed_categories)), ensure_ascii=False)),
            )

    def get_supplier(self, supplier_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM suppliers WHERE supplier_id = ?", (supplier_id,)).fetchone()
        if row is None:
            return None
        return {
            "supplier_id": str(row["supplier_id"]),
            "name": str(row["name"]),
            "secret": str(row["secret"]),
            "allowed_categories": list(json.loads(str(row["allowed_categories"]))),
        }

    def upsert_order(self, order_id: str, owner_supplier_id: str, category: str,
                     status: str = "open") -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO orders (order_id, owner_supplier_id, category, status) VALUES (?,?,?,?) "
                "ON CONFLICT(order_id) DO UPDATE SET owner_supplier_id = excluded.owner_supplier_id, "
                "category = excluded.category, status = excluded.status",
                (order_id, owner_supplier_id, category, status),
            )

    def get_order(self, order_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        if row is None:
            return None
        return {
            "order_id": str(row["order_id"]),
            "owner_supplier_id": str(row["owner_supplier_id"]),
            "category": str(row["category"]),
            "status": str(row["status"]),
        }

    # -- durable nonce ledger ------------------------------------------------
    def consume_nonce(self, supplier_id: str, nonce: str, timestamp: float, now: float,
                      window_sec: float = DEFAULT_WINDOW_SEC) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM nonce_ledger WHERE expires_at < ?", (float(now),))
            row = self._conn.execute(
                "SELECT 1 FROM nonce_ledger WHERE supplier_id = ? AND nonce = ?", (supplier_id, nonce)
            ).fetchone()
            if row is not None:
                raise ReplayError(f"nonce replayed: {nonce}")
            try:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO nonce_ledger (supplier_id, nonce, expires_at) VALUES (?,?,?)",
                        (supplier_id, nonce, float(timestamp) + float(window_sec)),
                    )
            except sqlite3.IntegrityError as exc:
                raise ReplayError(f"nonce replayed: {nonce}") from exc

    def nonce_count(self, supplier_id: str | None = None) -> int:
        with self._lock:
            if supplier_id is None:
                row = self._conn.execute("SELECT COUNT(*) AS n FROM nonce_ledger").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM nonce_ledger WHERE supplier_id = ?", (supplier_id,)
                ).fetchone()
        return int(row["n"])

    # -- attachments ---------------------------------------------------------
    def add_attachment(self, supplier_id: str, order_id: str, filename: str, verdict: str,
                       code: str | None, sha256: str, size: int, created_at: float) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO attachments (supplier_id, order_id, filename, verdict, code, sha256, size, "
                "created_at) VALUES (?,?,?,?,?,?,?,?)",
                (supplier_id, order_id, filename, verdict, code, sha256, int(size), float(created_at)),
            )
        return int(cur.lastrowid or 0)

    def list_attachments(self, order_id: str, verdict: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if verdict is None:
                rows = self._conn.execute(
                    "SELECT * FROM attachments WHERE order_id = ? ORDER BY id", (order_id,)
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM attachments WHERE order_id = ? AND verdict = ? ORDER BY id",
                    (order_id, verdict),
                ).fetchall()
        return [
            {
                "id": int(r["id"]), "supplier_id": str(r["supplier_id"]), "order_id": str(r["order_id"]),
                "filename": str(r["filename"]), "verdict": str(r["verdict"]),
                "code": None if r["code"] is None else str(r["code"]), "sha256": str(r["sha256"]),
                "size": int(r["size"]), "created_at": float(r["created_at"]),
            }
            for r in rows
        ]

    # -- hash-chained audit --------------------------------------------------
    def add_audit_event(self, actor: str, event: str, subject: str, detail: str, ts: float) -> int:
        with self._lock, self._conn:
            last = self._conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
            payload = {"actor": actor, "event": event, "subject": subject, "detail": detail,
                       "ts": float(ts)}
            entry_hash = hashlib.sha256(
                f"{prev_hash}|{_canonical(payload)}".encode()
            ).hexdigest()
            cur = self._conn.execute(
                "INSERT INTO audit_events (actor, event, subject, detail, ts, prev_hash, entry_hash) "
                "VALUES (?,?,?,?,?,?,?)",
                (actor, event, subject, detail, float(ts), prev_hash, entry_hash),
            )
        return int(cur.lastrowid or 0)

    def list_audit_events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        return [
            {
                "id": int(r["id"]), "actor": str(r["actor"]), "event": str(r["event"]),
                "subject": str(r["subject"]), "detail": str(r["detail"]), "ts": float(r["ts"]),
                "prev_hash": str(r["prev_hash"]), "entry_hash": str(r["entry_hash"]),
            }
            for r in rows
        ]

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        expected_prev = GENESIS_HASH
        count = 0
        for row in rows:
            count += 1
            payload = {"actor": str(row["actor"]), "event": str(row["event"]),
                       "subject": str(row["subject"]), "detail": str(row["detail"]),
                       "ts": float(row["ts"])}
            stored_prev = str(row["prev_hash"])
            expected_hash = hashlib.sha256(f"{stored_prev}|{_canonical(payload)}".encode()).hexdigest()
            if stored_prev != expected_prev or str(row["entry_hash"]) != expected_hash:
                return {"ok": False, "rows": count, "broken_at": int(row["id"])}
            expected_prev = str(row["entry_hash"])
        return {"ok": True, "rows": count, "broken_at": None}
