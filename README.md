# Harbor 任务环境 · #17262 供应链协同接口防重放加固与回调网关

- 类型：安全加固与合规改造 · 领域：供应链协同 · 难度：expert · 超长程（Ultra Long Horizon，估算 24h / 72h 窗口）
- 运行时：Python 3.12.16 + SQLite（标准库 `sqlite3` 单文件），**无网络、无第三方运行期依赖**
- 架构：三模块相互依赖 — `app/supply_security.py`（HMAC 签名/路径规范化/时间窗/nonce/租户/附件隔离）→ `app/store.py`（SQLite 持久化：供应商/订单/耐久 nonce 账本/附件/哈希链审计）→ `app/gateway.py`（回调网关：校验→消耗 nonce→解析→租户→审计）
- 入口：`sh scripts/run.sh`（结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy）

## 目录（1:1 文件清单）

| 路径 | 说明 |
|---|---|
| `task.yaml` | Harbor 任务定义（id=17262、expert、harbor、grading 开关） |
| `instruction.md` | 完整任务说明（背景、目标、环境约定、三模块逐字公共接口与表结构、判分、交付物） |
| `milestones.json` | 8 个里程碑拆解、`depends_on` + 显式 `edges`（8 条）、每里程碑检查点/检查命令、遥测字段与 `log_path` |
| `docs/dag.md` | 依赖图（Mermaid）+ 里程碑检查点表 |
| `environment/README.md` | 运行时/网络/依赖说明与复现步骤 |
| `environment/requirements-dev.txt` | 仅判分工具：`pytest>=8`、`ruff>=0.5`、`mypy>=1.10`、`PyYAML>=6.0` |
| `environment/check_env.py` | 运行时自检（Python ≥ 3.12、sqlite ≥ 3.35、关键文件齐全） |
| `starter/app/{__init__,supply_security,store,gateway}.py` | 空提交骨架（三个 192 字节 `NotImplementedError` 桩） |
| `solution/solve.sh` + `solution/app/{supply_security,store,gateway}.py` | 参考解注入脚本与完整参考实现（3 模块） |
| `tests/test_outputs.py` | 判分测试 **51 条**（包级检查 + 行为/边界/持久化/并发/对抗性用例） |
| `scripts/run.sh` | 一键 gates（`100755`），结果写入 `docs/test-results.txt`（已脱敏绝对路径） |
| `scripts/validate_structure.py` | 结构/DAG/遥测/审计/变异/反作弊静态校验（逐模块扫描） |
| `scripts/mutation_check.py` | 变异测试：12 个语义变异体（6 核心 + 3 存储 + 3 网关）全部被杀 → `docs/mutation_report.json` |
| `scripts/run_milestones.py` | 按拓扑序回放里程碑检查并写 `docs/run-telemetry.jsonl` |
| `docs/SOURCES.md` | 来源与授权说明（原创、AI 训练与评测授权、许可、零真实数据） |
| `docs/audit_record.json` | 模型试做（completed/passed）与反作弊审计（5 项 pass）结构化记录 |
| `docs/model-trial.md` / `docs/anti-cheat-audit.md` | 试做与反作弊审计的文字记录 |
| `docs/test-results.txt` | 最近一次 `sh scripts/run.sh` 的原始输出 |
| `docs/mutation_report.json` | 最近一次变异测试结果（12/12 killed, kill_rate 1.0） |
| `docs/run-telemetry.jsonl` | 8 个里程碑的 8 字段遥测记录 |
| `.github/workflows/ci.yml` | GitHub Actions：Python 3.12 上跑 `environment/check_env.py` + `sh scripts/run.sh` + 遥测回放 |
| `.gitignore` | 排除缓存、venv、临时 DB |

## 复现（干净环境）

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
python environment/check_env.py
sh scripts/run.sh
```

## 实测结果（干净 venv，Python 3.12.16，见 `docs/test-results.txt`）

- 结构校验：`ok: true`（8 milestones / 8 dag_edges / acyclic / mutants 12 / telemetry_rows 8）
- 空提交：退出码非 0 — `22 failed, 11 passed, 18 errors`
- 参考解：`51 passed in 0.20s`
- 变异测试：**12/12 killed，kill_rate 1.0**（6 核心：timestamp_ge、signature_unchecked、exe_not_blocked、nonce_replay_allowed、tenant_check_disabled、magic_not_checked；3 存储：store_nonce_prune_le、store_audit_hash_unchecked、store_attachment_verdict_filter_ignored；3 网关：gateway_skip_tenant_check、gateway_denied_audit_skipped、gateway_quarantine_event_wrong）
- `ruff`：`All checks passed!` · `mypy`：`Success: no issues found in 4 source files`
- 模型试做（独立实现 3 模块，仅依据 `instruction.md`）：全量 **51 passed**（tokens 估算 in 3012 / out 4392，见 `docs/audit_record.json`）

## 验收标准（AC）1:1 对照

| # | 验收标准 | 交付物 / 机制 | 测试 / 证据 |
|---|---|---|---|
| 1 | Harbor 任务环境：说明、环境、参考解、判分测试齐全，环境可稳定复现 | `task.yaml`、`instruction.md`、`environment/`、`solution/`（3 模块）、`tests/`、`scripts/run.sh`（100755） | `test_task_yaml_and_layout`、`test_environment_manifest`、`test_instruction_documents_public_api`；干净 venv `sh scripts/run.sh` 退出 0 |
| 2 | 参考解通过判分，空提交不通过 | `solution/solve.sh` 注入 3 模块参考实现；starter 三个桩 | `scripts/run.sh` 第 2/7 步（空提交 22 failed, 11 passed, 18 errors）与第 5/7 步（51 passed） |
| 3 | 测试经变异测试验证并附结果 | `scripts/mutation_check.py` 12 个语义变异体（逐模块施加）→ `docs/mutation_report.json` | `test_mutation_report`（mutants 12, killed 12, kill_rate 1.0，含每个变异体失败用例） |
| 4 | 附里程碑拆解、依赖图、各里程碑检查点 | `milestones.json`（8 里程碑 + 8 条显式 `edges`）、`docs/dag.md`（Mermaid）、`docs/run-telemetry.jsonl`（8 行） | `test_milestones_dag`、`test_telemetry_records`、`scripts/run_milestones.py` 8/8 exit 0 |
| 5 | 交付前完成一次模型试做与反作弊审计并附记录 | `docs/audit_record.json`、`docs/model-trial.md`、`docs/anti-cheat-audit.md` | `test_audit_record_schema`（completed/passed、tokens 3012/4392、5 项检查全 pass） |
| 6 | 附来源与授权说明 | `docs/SOURCES.md` | `test_sources_license`（原创/AI 训练/授权/许可/不含任何真实生产数据） |

## 任务实现摘要（参考解 · 3 模块，标准库 + sqlite3）

- **`app/supply_security.py`**：`canonical_path`（反斜杠→`/`、合并 `/`、前导 `/`、`normpath`、小写）；签名串 5 行 `METHOD\npath\nint(ts)\nnonce\nsha256(body)`；`verify_request` 顺序 时间窗→`hmac.compare_digest`→可选 `nonce_store`；`NonceStore`（严格 `expires < now` 清理）；`can_access`（`TenantViolation`/`CategoryNotAllowed`）；`scan_attachment` 依次 `PATH_TRAVERSAL`→`EXECUTABLE`→`UNSUPPORTED_EXTENSION`→`TOO_LARGE`→`MAGIC_MISMATCH`，返回冻结 `AttachmentVerdict`。
- **`app/store.py`**：`SupplyStore(db_path)` 建 `suppliers`/`orders`/`nonce_ledger(PK(supplier_id,nonce))`/`attachments`/`audit_events`；`consume_nonce` 锁内严格过期清理（`expires_at < now`）+ 判重 + 插入（`IntegrityError`→`ReplayError`），持久且并发安全；`add_audit_event` 哈希链 `sha256(prev|canonical_json)` 创世 `"0"*64`；`verify_audit_chain` 返回 `{ok, rows, broken_at}`。
- **`app/gateway.py`**：`CallbackGateway(store, window_sec=300)`；`handle_callback` 顺序「供应商→时间窗→HMAC→`consume_nonce`→body/order_id 解析→订单→租户/类别」；`OrderNotFound`/`TenantViolation`/`CategoryNotAllowed` 写 `CALLBACK_DENIED` 后原样抛出；成功写 `CALLBACK_ACCEPTED` 并返回回执；`upload_attachment` 走租户校验→`scan_attachment`→落库→`ATTACHMENT_ACCEPTED`/`ATTACHMENT_QUARANTINED` 审计；`quarantine_list`、`audit_summary`。

## 已知范围与限制

- 本任务为离线环境（SQLite 单文件、无网络），不含真实供应商 EDI/网关部署、PKI 证书体系或病毒引擎集成。
- 仅提供 Python 3.12 目标环境（CI 与本地均为 3.12.x）。
