"""Callback gateway: signature + durable nonce + tenant checks + attachment quarantine (Harbor task #17262).

Public API
----------
UnknownSupplier(PermissionError)
OrderNotFound(LookupError)
CallbackGateway(store, window_sec=300)
  handle_callback(supplier_id, method, path, body, timestamp, nonce, signature, now) -> dict
  upload_attachment(supplier_id, order_id, filename, content, now) -> dict
  quarantine_list(order_id) -> list[dict]
  audit_summary() -> dict
"""
from __future__ import annotations

import json
from typing import Any

from .store import DEFAULT_WINDOW_SEC, SupplyStore
from .supply_security import (
    CategoryNotAllowed,
    TenantViolation,
    can_access,
    canonical_path,
    scan_attachment,
    verify_request,
)


class UnknownSupplier(PermissionError):
    """Raised when a callback or upload names a supplier that is not registered."""


class OrderNotFound(LookupError):
    """Raised when a callback or upload names an order that does not exist."""


class CallbackGateway:
    """Orchestrates the request pipeline on top of a SupplyStore and the supply_security primitives."""

    def __init__(self, store: SupplyStore, window_sec: float = DEFAULT_WINDOW_SEC) -> None:
        self.store = store
        self.window_sec = float(window_sec)

    def _require_supplier(self, supplier_id: str) -> dict[str, Any]:
        supplier = self.store.get_supplier(supplier_id)
        if supplier is None:
            raise UnknownSupplier(supplier_id)
        return supplier

    def handle_callback(self, supplier_id: str, method: str, path: str, body: bytes | str,
                        timestamp: float, nonce: str, signature: str, now: float) -> dict[str, Any]:
        supplier = self._require_supplier(supplier_id)
        raw_body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        # 1) timestamp window, 2) HMAC signature -- neither consumes the nonce
        verify_request(str(supplier["secret"]), method, path, raw_body, timestamp, nonce, signature,
                       now, self.window_sec, None)
        # 3) durable nonce consumption (atomic, survives reconnects)
        self.store.consume_nonce(supplier_id, nonce, timestamp, now, self.window_sec)
        # 4) body parsing: must be a JSON object with a non-empty string order_id
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("body must be valid UTF-8 JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("order_id"), str) or not data["order_id"]:
            raise ValueError("body must be a JSON object with a non-empty order_id")
        order_id = data["order_id"]
        # 5) order existence + tenant + category allow-list; denied attempts are audited
        try:
            order = self.store.get_order(order_id)
            if order is None:
                raise OrderNotFound(order_id)
            can_access(supplier_id, order, set(supplier["allowed_categories"]))
        except (OrderNotFound, TenantViolation, CategoryNotAllowed) as exc:
            self.store.add_audit_event(supplier_id, "CALLBACK_DENIED", order_id, type(exc).__name__, now)
            raise
        normalized = canonical_path(path)
        self.store.add_audit_event(supplier_id, "CALLBACK_ACCEPTED", order_id,
                                   f"{method.upper()} {normalized}", now)
        return {
            "order_id": order_id,
            "supplier_id": supplier_id,
            "status": "accepted",
            "path": normalized,
            "nonce": nonce,
        }

    def upload_attachment(self, supplier_id: str, order_id: str, filename: str, content: bytes,
                          now: float) -> dict[str, Any]:
        supplier = self._require_supplier(supplier_id)
        order = self.store.get_order(order_id)
        if order is None:
            raise OrderNotFound(order_id)
        can_access(supplier_id, order, set(supplier["allowed_categories"]))
        verdict = scan_attachment(filename, content)
        attachment_id = self.store.add_attachment(
            supplier_id, order_id, filename, verdict.verdict, verdict.code, verdict.sha256,
            verdict.size, now,
        )
        if verdict.verdict == "accepted":
            event, detail = "ATTACHMENT_ACCEPTED", filename
        else:
            event, detail = "ATTACHMENT_QUARANTINED", f"{filename}:{verdict.code}"
        self.store.add_audit_event(supplier_id, event, order_id, detail, now)
        return {
            "id": attachment_id,
            "filename": filename,
            "verdict": verdict.verdict,
            "code": verdict.code,
            "sha256": verdict.sha256,
            "size": verdict.size,
        }

    def quarantine_list(self, order_id: str) -> list[dict[str, Any]]:
        return self.store.list_attachments(order_id, verdict="quarantined")

    def audit_summary(self) -> dict[str, Any]:
        result = self.store.verify_audit_chain()
        return {"ok": bool(result["ok"]), "rows": int(result["rows"]), "broken_at": result["broken_at"]}
