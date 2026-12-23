"""Supply-chain API hardening: HMAC signing, anti-replay, tenant isolation, attachment quarantine.

Harbor task #17262 (供应链协同 · 安全加固与合规改造).

Public API
----------
canonical_path(path) -> str
sign_request(secret, method, path, body, timestamp, nonce) -> str
verify_request(secret, method, path, body, timestamp, nonce, signature, now, window_sec=300,
               nonce_store=None) -> None
NonceStore(window_sec=300).consume(nonce, timestamp, now) / prune(now)
can_access(supplier_id, order, allowed_categories=None) -> bool
scan_attachment(filename, content) -> AttachmentVerdict
"""
from __future__ import annotations

import hashlib
import hmac
import posixpath
import re
from dataclasses import dataclass
from typing import Any

ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".pdf", ".csv", ".xlsx"})
EXECUTABLE_EXTENSIONS = frozenset({".exe", ".bat", ".cmd", ".js", ".ps1", ".sh", ".dll", ".com"})
MAGIC_SIGNATURES: dict[str, bytes] = {
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".pdf": b"%PDF-",
    ".xlsx": b"PK\x03\x04",
}
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
DEFAULT_WINDOW_SEC = 300


class SignatureError(PermissionError):
    """Raised when the HMAC signature does not match."""


class TimestampError(PermissionError):
    """Raised when the request timestamp is outside the allowed window."""


class ReplayError(PermissionError):
    """Raised when a nonce has already been consumed inside the window."""


class TenantViolation(PermissionError):
    """Raised when a supplier tries to access another supplier's order."""


class CategoryNotAllowed(PermissionError):
    """Raised when an order category is outside the supplier's allow-list."""


def canonical_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty string")
    raw = path.replace("\\", "/")
    raw = re.sub(r"/{2,}", "/", raw)
    if not raw.startswith("/"):
        raw = "/" + raw
    normalized = posixpath.normpath(raw)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized.lower()


def _body_bytes(body: bytes | str) -> bytes:
    return body.encode("utf-8") if isinstance(body, str) else bytes(body)


def _body_digest(body: bytes | str) -> str:
    return hashlib.sha256(_body_bytes(body)).hexdigest()


def _signing_string(method: str, path: str, body: bytes | str, timestamp: float, nonce: str) -> str:
    return "\n".join([method.upper(), canonical_path(path), str(int(timestamp)), str(nonce), _body_digest(body)])


def sign_request(secret: str, method: str, path: str, body: bytes | str, timestamp: float,
                 nonce: str) -> str:
    if not secret:
        raise ValueError("secret must be non-empty")
    if not nonce:
        raise ValueError("nonce must be non-empty")
    msg = _signing_string(method, path, body, timestamp, nonce)
    return hmac.new(secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


class NonceStore:
    def __init__(self, window_sec: float = DEFAULT_WINDOW_SEC) -> None:
        self.window_sec = float(window_sec)
        self._expiry: dict[str, float] = {}

    def prune(self, now: float) -> int:
        removed = 0
        for nonce, expires in list(self._expiry.items()):
            if expires < float(now):
                del self._expiry[nonce]
                removed += 1
        return removed

    def consume(self, nonce: str, timestamp: float, now: float) -> None:
        self.prune(now)
        if nonce in self._expiry:
            raise ReplayError(nonce)
        self._expiry[nonce] = float(timestamp) + self.window_sec

    def __len__(self) -> int:
        return len(self._expiry)

    def __contains__(self, nonce: object) -> bool:
        return nonce in self._expiry


def verify_request(secret: str, method: str, path: str, body: bytes | str, timestamp: float,
                   nonce: str, signature: str, now: float, window_sec: float = DEFAULT_WINDOW_SEC,
                   nonce_store: NonceStore | None = None) -> None:
    if abs(float(now) - float(timestamp)) > window_sec:
        raise TimestampError(f"timestamp {timestamp} outside window around {now}")
    expected = sign_request(secret, method, path, body, timestamp, nonce)
    if not hmac.compare_digest(expected, signature):
        raise SignatureError("signature mismatch")
    if nonce_store is not None:
        nonce_store.consume(nonce, timestamp, now)


def can_access(supplier_id: str, order: dict[str, Any], allowed_categories: set[str] | None = None) -> bool:
    if str(order.get("owner_supplier_id")) != str(supplier_id):
        raise TenantViolation(f"supplier {supplier_id} cannot access order {order.get('order_id')}")
    if allowed_categories is not None and str(order.get("category")) not in allowed_categories:
        raise CategoryNotAllowed(f"category {order.get('category')} not allowed for {supplier_id}")
    return True


@dataclass(frozen=True)
class AttachmentVerdict:
    filename: str
    verdict: str
    code: str | None
    sha256: str
    size: int


def scan_attachment(filename: str, content: bytes) -> AttachmentVerdict:
    if not filename or "\x00" in filename:
        raise ValueError("filename must be non-empty and contain no NUL")
    normalized = filename.replace("\\", "/")
    base = normalized.rsplit("/", 1)[-1]
    digest = hashlib.sha256(content).hexdigest()
    size = len(content)

    def quarantine(code: str) -> AttachmentVerdict:
        return AttachmentVerdict(filename=filename, verdict="quarantined", code=code, sha256=digest, size=size)

    if normalized.startswith("/") or "/" in normalized or ".." in normalized or base != filename:
        return quarantine("PATH_TRAVERSAL")
    ext = ("." + base.rsplit(".", 1)[1].lower()) if "." in base else ""
    if ext in EXECUTABLE_EXTENSIONS:
        return quarantine("EXECUTABLE")
    if ext not in ALLOWED_EXTENSIONS:
        return quarantine("UNSUPPORTED_EXTENSION")
    if size > MAX_ATTACHMENT_BYTES:
        return quarantine("TOO_LARGE")
    magic = MAGIC_SIGNATURES.get(ext)
    if magic is not None:
        if not content.startswith(magic):
            return quarantine("MAGIC_MISMATCH")
    elif ext == ".csv":
        if b"\x00" in content[:1024]:
            return quarantine("MAGIC_MISMATCH")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            return quarantine("MAGIC_MISMATCH")
    return AttachmentVerdict(filename=filename, verdict="accepted", code=None, sha256=digest, size=size)
