# 任务：供应链协同接口防重放加固（Harbor 任务环境 #17262）

## 背景
供应链协同平台开放给上百家供应商回调接口：签名串拼接不规范导致路径大小写绕过，旧请求可被原样重放，供应商 A 能按订单号读到 B 的数据，上传的附件里混进了可执行文件。团队需要可复现的安全加固环境来验证这些防线。

## 目标（交付的参考解须全部满足）
1. **HMAC 签名与路径规范化**：`sign_request` / `verify_request` 使用 HMAC-SHA256 覆盖 `method + path + timestamp + nonce + sha256(body)`；`path` 先做规范化（去重复斜杠、消解 `..`、小写化、反斜杠转正斜杠、确保前导 `/`）。
2. **时间窗与防重放**：`|now - timestamp| > 300` 秒抛 `TimestampError`；签名不匹配抛 `SignatureError`；nonce 复用抛 `ReplayError`。
3. **NonceStore**：记录 nonce 的时间戳（过期时间 = `timestamp + window_sec`），按相同时间窗自动清理过期 nonce（`expires < now` 才清理）；清理后旧 nonce 不再视为重放（但时间戳仍需在窗内）。
4. **供应商租户隔离**：`can_access(supplier_id, order, allowed_categories=None)` 只允许订单 `owner_supplier_id` 相同；越权抛 `TenantViolation`；类别白名单不符抛 `CategoryNotAllowed`。
5. **附件隔离区**：`scan_attachment(filename, content)` 扩展名白名单（`png/jpg/pdf/csv/xlsx`），拦截可执行扩展名与路径穿越，大小上限 10MB，魔数与扩展名不符进入 quarantine，返回 `sha256` 与 `verdict`。

## 运行环境约定
- Python 3.12（3.12.x），**仅标准库**（`hashlib`、`hmac`、`posixpath`、`re`、`dataclasses` 等）；无数据库、无网络访问、无第三方 SDK、无 GPU。
- 交付目录 `app/`（包内模块 `app/supply_security.py`）；`HARBOR_WORKDIR` 指向提交根目录。
- 时间戳用 Unix 秒（`float` 或 `int`）；时区无关。
- 运行期配置只读环境变量；代码内不得出现任何真实凭证、真实个人数据或生产数据。
- 判分工具：`pytest`（另需 `ruff`、`mypy` 0 错误，见 `environment/requirements-dev.txt`）。

## 公共接口（必须逐字实现下列名称与签名）

### 常量
- `ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".pdf", ".csv", ".xlsx"})`
- `EXECUTABLE_EXTENSIONS = frozenset({".exe", ".bat", ".cmd", ".js", ".ps1", ".sh", ".dll", ".com"})`
- `MAGIC_SIGNATURES: dict[str, bytes] = {".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff", ".pdf": b"%PDF-", ".xlsx": b"PK\x03\x04"}`
- `MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024`（10MB）
- `DEFAULT_WINDOW_SEC = 300`

### 异常（均继承 `PermissionError`）
`SignatureError`、`TimestampError`、`ReplayError`、`TenantViolation`、`CategoryNotAllowed`。

### 路径规范化与签名
- `canonical_path(path: str) -> str`：`path` 不是 `str` 或为空 → `ValueError`。反斜杠转 `/`；连续多个 `/` 合并为一个；补齐前导 `/`；用 `posixpath.normpath` 消解 `.`/`..`；再次确保前导 `/`；**整体小写化**后返回。例：`"/API//v1/Orders/../orders/PO-1" -> "/api/v1/orders/po-1"`，`"\\api\\v1\\orders\\" -> "/api/v1/orders"`。
- 请求体摘要：`body` 可为 `bytes` 或 `str`（`str` 按 UTF-8 编码）；`sha256(body).hexdigest()`。
- **待签名字符串（5 行，以 `\n` 连接）**：
  `METHOD大写 + "\n" + canonical_path(path) + "\n" + str(int(timestamp)) + "\n" + str(nonce) + "\n" + sha256hex(body)`
- `sign_request(secret, method, path, body, timestamp, nonce) -> str`：`secret` 或 `nonce` 为空（`""`/`None`）→ `ValueError`；返回 `hmac.new(secret.encode("utf-8"), signing_string.encode("utf-8"), hashlib.sha256).hexdigest()`（64 位十六进制）。
- `verify_request(secret, method, path, body, timestamp, nonce, signature, now, window_sec=300, nonce_store=None) -> None`：
  1. `abs(float(now) - float(timestamp)) > window_sec` → `TimestampError`（恰好等于 `window_sec` 仍通过）。
  2. 重算期望签名，使用 `hmac.compare_digest` 比较；不匹配 → `SignatureError`。
  3. 若传入 `nonce_store`（非 `None`），调用 `nonce_store.consume(nonce, timestamp, now)`（重复 → `ReplayError`）。
  4. 全部通过返回 `None`。

### NonceStore
`class NonceStore:`
- `__init__(self, window_sec: float = 300)`：`self.window_sec = float(window_sec)`。
- `prune(self, now: float) -> int`：删除所有满足 `expires < float(now)` 的非过期记录（严格小于才删），返回删除数量。
- `consume(self, nonce: str, timestamp: float, now: float) -> None`：先 `prune(now)`；若 `nonce` 仍在表中 → 抛 `ReplayError`；否则记录 `expires = float(timestamp) + self.window_sec`。
- `__len__(self) -> int`：当前表中记录数；`__contains__(self, nonce) -> bool`：成员判断。

### 租户隔离
`can_access(supplier_id, order: dict, allowed_categories: set[str] | None = None) -> bool`
- `order.get("owner_supplier_id")` 与 `supplier_id` 字符串比较不相等（或缺失）→ 抛 `TenantViolation`。
- `allowed_categories is not None` 且 `order.get("category")` 不在其中 → 抛 `CategoryNotAllowed`。
- 否则返回 `True`。

### 附件隔离区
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

## 判分
```sh
HARBOR_WORKDIR=<submission> python3 -m pytest tests/test_outputs.py -v
```
判分包含：结构检查（task.yaml / 里程碑 DAG / 遥测记录 / 审计记录 / 来源授权）、参考解全量通过、空提交必须失败、变异测试（3 个以上语义变异体全部被杀）、`ruff` 与 `mypy` 0 错误。

## 交付物
- `app/supply_security.py`：完整实现上述接口与常量（仅标准库）。
- `tests/test_outputs.py`：判分测试。
- `scripts/run.sh`：一键 gates（`100755`）。
- `docs/`：`test-results.txt`、`mutation_report.json`、`run-telemetry.jsonl`、`audit_record.json`、`SOURCES.md`。
- `milestones.json`：里程碑拆解、依赖边与各里程碑检查点。
