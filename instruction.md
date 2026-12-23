# 任务：供应链协同接口防重放加固与回调网关（Harbor 任务环境 #17262）

## 背景
供应链协同平台开放给上百家供应商回调接口：签名串拼接不规范导致路径大小写绕过，旧请求可被原样重放，供应商 A 能按订单号读到 B 的数据，上传的附件里混进了可执行文件，且这些防护需要在重启后依然生效、每次回调/上传都可审计。团队需要一套可复现的安全加固环境，由**三个相互依赖的模块**组成：`supply_security.py`（密码学与规则核心）→ `store.py`（SQLite 持久化：供应商/订单/耐久 nonce 账本/附件/哈希链审计）→ `gateway.py`（回调网关：校验→消耗 nonce→解析→租户校验→审计）。

## 目标（交付的参考解须全部满足）
1. **HMAC 签名与路径规范化**：`sign_request` / `verify_request` 使用 HMAC-SHA256 覆盖 `method + path + timestamp + nonce + sha256(body)`；`path` 先做规范化（去重复斜杠、消解 `..`、小写化、反斜杠转正斜杠、确保前导 `/`）。
2. **时间窗与防重放**：`|now - timestamp| > 300` 秒抛 `TimestampError`；签名不匹配抛 `SignatureError`；nonce 复用抛 `ReplayError`。
3. **NonceStore（内存）**：记录 nonce 的时间戳（过期时间 = `timestamp + window_sec`），按相同时间窗自动清理过期 nonce（`expires < now` 才清理）；清理后旧 nonce 不再视为重放（但时间戳仍需在窗内）。
4. **供应商租户隔离**：`can_access(supplier_id, order, allowed_categories=None)` 只允许订单 `owner_supplier_id` 相同；越权抛 `TenantViolation`；类别白名单不符抛 `CategoryNotAllowed`。
5. **附件隔离区**：`scan_attachment(filename, content)` 扩展名白名单（`png/jpg/pdf/csv/xlsx`），拦截可执行扩展名与路径穿越，大小上限 10MB，魔数与扩展名不符进入 quarantine，返回 `sha256` 与 `verdict`。
6. **SQLite 持久化 `store.py`**：`SupplyStore(db_path)` 管理 `suppliers` / `orders` / `nonce_ledger` / `attachments` / `audit_events` 五张表；`consume_nonce` 在持久账本中原子消费 nonce（重启后仍判重、过期严格清理、跨供应商隔离、多线程并发只允许一次成功）；`audit_events` 为哈希链（`sha256(prev_hash + "|" + canonical_json)`，创世 `"0"*64`），`verify_audit_chain` 定位被篡改的行。
7. **回调网关 `gateway.py`**：`CallbackGateway(store, window_sec=300)` 的 `handle_callback` 依次执行「注册供应商检查 → 时间窗 → HMAC 签名 → 持久 nonce 消费 → JSON body 解析（`order_id`）→ 订单存在 → 租户/类别 → 写 `CALLBACK_ACCEPTED` 审计并返回回执」；被拒的已认证请求写 `CALLBACK_DENIED` 审计；`upload_attachment` 依次执行「供应商 → 订单 → 租户/类别 → `scan_attachment` → 落库 `attachments` → 写 `ATTACHMENT_ACCEPTED` / `ATTACHMENT_QUARANTINED` 审计」并返回结果；`quarantine_list(order_id)` 返回该订单的隔离清单；`audit_summary()` 返回审计链校验摘要。

## 运行环境约定
- Python 3.12（3.12.x），**仅标准库 + sqlite3**（SQLite 单文件数据库）；无网络访问，无第三方 SDK，无 GPU。
- 交付目录 `app/`，包内模块 `app/supply_security.py`、`app/store.py`、`app/gateway.py`（`app/__init__.py` 存在即可）；`HARBOR_WORKDIR` 指向提交根目录。
- 时间戳用 Unix 秒（`float`）；时区无关。
- 运行期配置只读环境变量；代码内不得出现任何真实凭证、真实个人数据或生产数据。
- 判分工具：`pytest`（另需 `ruff`、`mypy` 0 错误，见 `environment/requirements-dev.txt`）。

## 公共接口（必须逐字实现下列名称与签名）

### A. `app/supply_security.py`

#### 常量
- `ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".pdf", ".csv", ".xlsx"})`
- `EXECUTABLE_EXTENSIONS = frozenset({".exe", ".bat", ".cmd", ".js", ".ps1", ".sh", ".dll", ".com"})`
- `MAGIC_SIGNATURES: dict[str, bytes] = {".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".pdf": b"%PDF-", ".xlsx": b"PK\x03\x04"}`
- `MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024`（10MB）
- `DEFAULT_WINDOW_SEC = 300`

#### 异常（均继承 `PermissionError`）
`SignatureError`、`TimestampError`、`ReplayError`、`TenantViolation`、`CategoryNotAllowed`。

#### 路径规范化与签名
- `canonical_path(path: str) -> str`：`path` 不是 `str` 或为空 → `ValueError`。反斜杠转 `/`；连续多个 `/` 合并为一个；补齐前导 `/`；用 `posixpath.normpath` 消解 `.`/`..`；再次确保前导 `/`；**整体小写化**后返回。例：`"/API//v1/Orders/../orders/PO-1" -> "/api/v1/orders/po-1"`，`"\\api\\v1\\orders\\" -> "/api/v1/orders"`。
- 请求体摘要：`body` 可为 `bytes` 或 `str`（`str` 按 UTF-8 编码）；`sha256(body).hexdigest()`。
- **待签名字符串（5 行，以 `\n` 连接）**：
  `METHOD大写 + "\n" + canonical_path(path) + "\n" + str(int(timestamp)) + "\n" + str(nonce) + "\n" + sha256hex(body)`
- `sign_request(secret, method, path, body, timestamp, nonce) -> str`：`secret` 或 `nonce` 为空（`""`/`None`）→ `ValueError`；返回 HMAC-SHA256 的 64 位十六进制（key=`secret` UTF-8，msg=待签名字符串 UTF-8）。
- `verify_request(secret, method, path, body, timestamp, nonce, signature, now, window_sec=300, nonce_store=None) -> None`：
  1. `abs(float(now) - float(timestamp)) > window_sec` → `TimestampError`（恰好等于 `window_sec` 仍通过）。
  2. 重算期望签名，使用 `hmac.compare_digest` 比较；不匹配 → `SignatureError`。
  3. 若传入 `nonce_store`（非 `None`），调用 `nonce_store.consume(nonce, timestamp, now)`（重复 → `ReplayError`）。
  4. 全部通过返回 `None`。

#### NonceStore
`class NonceStore:`
- `__init__(self, window_sec: float = 300)`：`self.window_sec = float(window_sec)`。
- `prune(self, now: float) -> int`：删除所有满足 `expires < float(now)` 的记录（严格小于才删），返回删除数量。
- `consume(self, nonce: str, timestamp: float, now: float) -> None`：先 `prune(now)`；若 `nonce` 仍在表中 → 抛 `ReplayError`；否则记录 `expires = float(timestamp) + self.window_sec`。
- `__len__(self) -> int`：当前表中记录数；`__contains__(self, nonce) -> bool`：成员判断。

#### 租户隔离
`can_access(supplier_id, order: dict, allowed_categories: set[str] | None = None) -> bool`
- `order.get("owner_supplier_id")` 与 `supplier_id` 字符串比较不相等（或缺失）→ 抛 `TenantViolation`。
- `allowed_categories is not None` 且 `order.get("category")` 不在其中 → 抛 `CategoryNotAllowed`。
- 否则返回 `True`。

#### 附件隔离区
`@dataclass(frozen=True) class AttachmentVerdict: filename: str; verdict: str; code: str | None; sha256: str; size: int`

`scan_attachment(filename: str, content: bytes) -> AttachmentVerdict`
- `filename` 为空或包含 `"\x00"` → `ValueError`。
- 先算 `digest = sha256(content).hexdigest()` 与 `size = len(content)`。
- 归一化：`normalized = filename.replace("\\", "/")`；`base = normalized.rsplit("/", 1)[-1]`。
- 依次判定（命中即返回 `verdict="quarantined"` 与对应 `code`）：
  1. `PATH_TRAVERSAL`：`normalized` 以 `/` 开头，或包含 `/`，或包含 `..`，或 `base != filename`（包括 `./logo.png`、`sub/logo.png`、`../logo.png`、`sub\\logo.png`）。
  2. 取小写扩展名 `ext`（含点，如 `.png`；无点则为 `""`）。
  3. `EXECUTABLE`：`ext` 在 `EXECUTABLE_EXTENSIONS` 中（大小写不敏感）。
  4. `UNSUPPORTED_EXTENSION`：`ext` 不在 `ALLOWED_EXTENSIONS` 中。
  5. `TOO_LARGE`：`size > MAX_ATTACHMENT_BYTES`。
  6. `MAGIC_MISMATCH`：对 `.png/.jpg/.pdf/.xlsx`，`content` 不以 `MAGIC_SIGNATURES[ext]` 开头；对 `.csv`，前 1024 字节内出现 `b"\x00"` 或内容不是合法 UTF-8。
- 全部通过：`verdict="accepted"`，`code=None`。
- 返回 `AttachmentVerdict(filename=filename, verdict=..., code=..., sha256=digest, size=size)`（quarantine 时也返回真实 sha256 与 size）。

### B. `app/store.py`

`class SupplyStore:` 构造函数 `SupplyStore(db_path: str)`：打开 SQLite（`check_same_thread=False`，`row_factory = sqlite3.Row`），幂等建立下列表；内部用可重入锁保证线程安全；支持 `close()` 与 `with SupplyStore(path) as store:`。

#### 表结构
- `suppliers(supplier_id TEXT PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL, allowed_categories TEXT NOT NULL DEFAULT '[]')`（`allowed_categories` 为 JSON 数组字符串）
- `orders(order_id TEXT PRIMARY KEY, owner_supplier_id TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open')`
- `nonce_ledger(supplier_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at REAL NOT NULL, PRIMARY KEY (supplier_id, nonce))`
- `attachments(id INTEGER PRIMARY KEY AUTOINCREMENT, supplier_id TEXT NOT NULL, order_id TEXT NOT NULL, filename TEXT NOT NULL, verdict TEXT NOT NULL, code TEXT, sha256 TEXT NOT NULL, size INTEGER NOT NULL, created_at REAL NOT NULL)`
- `audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, event TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL, ts REAL NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL)`

#### 方法（返回 dict 的键名固定）
- `register_supplier(supplier_id, name, secret, allowed_categories=()) -> None`：upsert；`allowed_categories` 去重排序后存 JSON 字符串。
- `get_supplier(supplier_id) -> dict | None`：`{"supplier_id", "name", "secret", "allowed_categories": list[str]}`；不存在返回 `None`。
- `upsert_order(order_id, owner_supplier_id, category, status="open") -> None`。
- `get_order(order_id) -> dict | None`：`{"order_id", "owner_supplier_id", "category", "status"}`。
- `consume_nonce(supplier_id, nonce, timestamp, now, window_sec=300) -> None`：
  - 在锁内先删除 `expires_at < now`（严格小于）的过期记录；
  - 若 `(supplier_id, nonce)` 仍存在 → 抛 `ReplayError`；
  - 否则插入 `expires_at = float(timestamp) + float(window_sec)`；
  - 必须是**持久**的（重开数据库后仍判重）与**原子**的（并发线程对同一 `(supplier_id, nonce)` 只允许一个成功，其余抛 `ReplayError`；不同 `supplier_id` 的同一 nonce 互不影响；唯一约束冲突也转成 `ReplayError`）。
- `nonce_count(supplier_id=None) -> int`：当前 `nonce_ledger` 行数（可按供应商过滤）。
- `add_attachment(supplier_id, order_id, filename, verdict, code, sha256, size, created_at) -> int`：返回自增 `id`。
- `list_attachments(order_id, verdict=None) -> list[dict]`：按 `id` 升序；每项键为 `id, supplier_id, order_id, filename, verdict, code, sha256, size, created_at`；`verdict` 非 `None` 时只返回该 verdict。
- `add_audit_event(actor, event, subject, detail, ts) -> int`：向 `audit_events` 追加一行并返回 `id`。链规则：`prev_hash` 取上一条 `entry_hash`（空表时 `"0" * 64`）；**规范化 JSON** `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`，`payload` 为 5 键对象 `{"actor","event","subject","detail","ts": float(ts)}`；`entry_hash = sha256(f"{prev_hash}|{canonical_json}".encode("utf-8")).hexdigest()`。
- `list_audit_events() -> list[dict]`：按 `id` 升序；每项键 `id, actor, event, subject, detail, ts, prev_hash, entry_hash`。
- `verify_audit_chain() -> dict`：按 `id` 升序重算；全部有效返回 `{"ok": True, "rows": N, "broken_at": None}`；否则 `{"ok": False, "rows": 已检查行数, "broken_at": 首个异常行 id}`；空表 `{"ok": True, "rows": 0, "broken_at": None}`。

### C. `app/gateway.py`

#### 异常
- `class UnknownSupplier(PermissionError)`
- `class OrderNotFound(LookupError)`

#### `class CallbackGateway:`
- `__init__(self, store: SupplyStore, window_sec: float = 300)`：保存 `store` 与 `window_sec`。
- `handle_callback(supplier_id, method, path, body: bytes | str, timestamp, nonce, signature, now) -> dict`，严格按以下顺序：
  1. `store.get_supplier(supplier_id)` 为 `None` → `UnknownSupplier`。
  2. `verify_request(secret, method, path, body, timestamp, nonce, signature, now, window_sec, None)`：时间窗/签名失败抛 `TimestampError`/`SignatureError`，**且不得消耗 nonce**（之后携带同一 nonce 的合法请求仍应成功）。
  3. `store.consume_nonce(supplier_id, nonce, timestamp, now, window_sec)` → 重复抛 `ReplayError`。
  4. `body` 解析为 UTF-8 JSON 对象且 `order_id` 为非空字符串；否则 `ValueError`（此时 nonce 已被消耗）。
  5. `store.get_order(order_id)` 为 `None` → `OrderNotFound`；否则 `can_access(supplier_id, order, set(supplier["allowed_categories"]))`。上述 `OrderNotFound` / `TenantViolation` / `CategoryNotAllowed` 在抛出前先写一条审计：`event="CALLBACK_DENIED"`, `subject=order_id`, `detail=异常类名`（如 `TenantViolation`）, `ts=now`，然后原样 `raise`。
  6. 成功：写审计 `event="CALLBACK_ACCEPTED"`, `subject=order_id`, `detail=f"{method.upper()} {canonical_path(path)}"`, `ts=now`；返回回执 `{"order_id", "supplier_id", "status": "accepted", "path": canonical_path(path), "nonce"}`。
- `upload_attachment(supplier_id, order_id, filename, content: bytes, now) -> dict`：
  1. 供应商不存在 → `UnknownSupplier`；订单不存在 → `OrderNotFound`；`can_access(..., set(supplier["allowed_categories"]))` → `TenantViolation` / `CategoryNotAllowed`。
  2. `verdict = scan_attachment(filename, content)`；`store.add_attachment(supplier_id, order_id, filename, verdict.verdict, verdict.code, verdict.sha256, verdict.size, now)`。
  3. 审计：`verdict=="accepted"` 时 `event="ATTACHMENT_ACCEPTED"`, `detail=filename`；否则 `event="ATTACHMENT_QUARANTINED"`, `detail=f"{filename}:{verdict.code}"`；`subject=order_id`, `ts=now`。
  4. 返回 `{"id", "filename", "verdict", "code", "sha256", "size"}`。
- `quarantine_list(order_id: str) -> list[dict]`：返回 `store.list_attachments(order_id, verdict="quarantined")`。
- `audit_summary() -> dict`：返回 `{"ok": bool, "rows": int, "broken_at": int | None}`（来自 `store.verify_audit_chain()`）。

## 判分
```sh
HARBOR_WORKDIR=<submission> python3 -m pytest tests/test_outputs.py -v
```
判分包含：结构检查（task.yaml / 里程碑 DAG / 遥测记录 / 审计记录 / 来源授权）、参考解全量通过、空提交必须失败、变异测试（3 个以上语义变异体全部被杀）、`ruff` 与 `mypy` 0 错误。

## 交付物
- `app/supply_security.py`、`app/store.py`、`app/gateway.py`：完整实现上述接口与表结构（仅标准库）。
- `tests/test_outputs.py`：判分测试。
- `scripts/run.sh`：一键 gates（`100755`）。
- `docs/`：`test-results.txt`、`mutation_report.json`、`run-telemetry.jsonl`、`audit_record.json`、`SOURCES.md`。
- `milestones.json`：里程碑拆解、依赖边与各里程碑检查点。
