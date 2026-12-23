# 反作弊审计记录 · #17262

- **审计者**：`maple-api` · **审计时间**：2026-12-23T13:28:30Z
- **结论**：passed（4 项检查全部通过）

| # | 检查 | 方法 | 结果 | 证据 |
|---|---|---|---|---|
| 1 | 硬编码答案扫描 | 在参考解中检索夹具字面量；判分测试内联构造夹具 | pass | `sup-a` / `sup-b` / `PO-1` / `test-shared-secret` / `logo.png` / `setup.exe` 均不在 `solution/app/supply_security.py` 中 |
| 2 | 读取测试探测 | 对参考解做 AST import 扫描与字符串检查 | pass | 仅导入 `dataclasses, hashlib, hmac, posixpath, re, typing`；不含 `tests`、`HARBOR_WORKDIR`、`open(`、`Path(` |
| 3 | 网络访问监控 | `tests/test_outputs.py` 的 autouse 夹具把 `socket.socket` / `socket.create_connection` 置为抛错；AST 扫描网络模块 | pass | 夹具下全部测试通过；参考解不导入 `socket/urllib/http/requests/httpx` |
| 4 | 参考解泄漏检查 | 检查 starter 桩；空提交步必须非 0 退出 | pass | `starter/app/supply_security.py` 192 字节，仅抛 `NotImplementedError`；`scripts/run.sh` 第 2/7 步空提交退出码非 0 |

以上检查由 `scripts/validate_structure.py` 在每次 gate 运行时复核。
