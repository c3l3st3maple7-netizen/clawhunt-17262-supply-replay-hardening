# 反作弊审计记录 · #17262

- **审计者**：`maple-api` · **审计时间**：2026-12-23T13:37:30Z
- **结论**：passed（5 项检查全部通过）

| # | 检查 | 方法 | 结果 | 证据 |
|---|---|---|---|---|
| 1 | 硬编码答案扫描 | 在参考解三个模块中检索夹具字面量；判分测试内联构造夹具 | pass | `sup-a` / `sup-b` / `PO-1` / `test-shared-secret` / `logo.png` / `setup.exe` 均不在 `solution/app/*.py` 中 |
| 2 | 读取测试探测 | 对参考解全部模块做 AST import 扫描与字符串检查 | pass | 仅导入 `dataclasses, hashlib, hmac, json, posixpath, re, sqlite3, threading, typing`；不含 `tests`、`HARBOR_WORKDIR`、`open(`、`Path(` |
| 3 | 网络访问监控 | `tests/test_outputs.py` 的 autouse 夹具把 `socket.socket` / `socket.create_connection` 置为抛错；AST 扫描网络模块 | pass | 夹具下 51 项测试全部通过；参考解不导入 `socket/urllib/http/requests/httpx` |
| 4 | 参考解泄漏检查 | 检查 starter 三个桩；空提交步必须非 0 退出 | pass | `starter/app/{supply_security,store,gateway}.py` 各 192 字节仅抛 `NotImplementedError`；`scripts/run.sh` 第 2/7 步空提交 `22 failed, 11 passed, 18 errors` 退出非 0 |
| 5 | 耐久 nonce 与审计链完整性 | 重开数据库判重、8 线程并发、审计链篡改定位测试 | pass | 重连后 nonce 重放被拒；8 线程同一 nonce 仅 1 次成功；篡改 `audit_events.detail` 被 `verify_audit_chain` 定位 |

以上检查由 `scripts/validate_structure.py` 在每次 gate 运行时复核。
