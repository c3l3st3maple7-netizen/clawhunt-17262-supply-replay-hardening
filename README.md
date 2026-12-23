# Harbor 任务环境 · #17262 供应链协同接口防重放加固

- 类型：安全加固与合规改造 · 领域：供应链协同 · 难度：expert · 超长程（Ultra Long Horizon，估算 18h / 72h 窗口）
- 运行时：Python 3.12.16，**仅标准库**（无数据库、无网络、无第三方运行期依赖）
- 入口：`sh scripts/run.sh`（结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy）

## 目录（1:1 文件清单）

| 路径 | 说明 |
|---|---|
| `task.yaml` | Harbor 任务定义（id=17262、expert、harbor、grading 开关） |
| `instruction.md` | 完整任务说明（背景、目标、环境约定、逐字公共接口、判分、交付物） |
| `milestones.json` | 6 个里程碑拆解、`depends_on` + 显式 `edges`（6 条）、每里程碑检查点/检查命令、遥测字段与 `log_path` |
| `docs/dag.md` | 依赖图（Mermaid）+ 里程碑检查点表 |
| `environment/README.md` | 运行时/网络/依赖说明与复现步骤 |
| `environment/requirements-dev.txt` | 仅判分工具：`pytest>=8`、`ruff>=0.5`、`mypy>=1.10`、`PyYAML>=6.0` |
| `environment/check_env.py` | 运行时自检（Python ≥ 3.12、sqlite ≥ 3.35、关键文件齐全） |
| `starter/app/supply_security.py` | 空提交骨架（192 字节，仅 `NotImplementedError` 桩） |
| `solution/solve.sh` + `solution/app/supply_security.py` | 参考解注入脚本与完整参考实现（177 行） |
| `tests/test_outputs.py` | 判分测试 **31 条**（包级检查 + 行为/边界/对抗性用例） |
| `scripts/run.sh` | 一键 gates（`100755`），结果写入 `docs/test-results.txt`（已脱敏绝对路径） |
| `scripts/validate_structure.py` | 结构/DAG/遥测/审计/变异/反作弊静态校验 |
| `scripts/mutation_check.py` | 变异测试：6 个语义变异体全部被杀 → `docs/mutation_report.json` |
| `scripts/run_milestones.py` | 按拓扑序回放里程碑检查并写 `docs/run-telemetry.jsonl` |
| `docs/SOURCES.md` | 来源与授权说明（原创、AI 训练与评测授权、许可、零真实数据） |
| `docs/audit_record.json` | 模型试做（completed/passed）与反作弊审计（4 项 pass）结构化记录 |
| `docs/model-trial.md` / `docs/anti-cheat-audit.md` | 试做与反作弊审计的文字记录 |
| `docs/test-results.txt` | 最近一次 `sh scripts/run.sh` 的原始输出 |
| `docs/mutation_report.json` | 最近一次变异测试结果（6/6 killed, kill_rate 1.0） |
| `docs/run-telemetry.jsonl` | 6 个里程碑的 8 字段遥测记录 |
| `.github/workflows/ci.yml` | GitHub Actions：Python 3.12 上跑 `environment/check_env.py` + `sh scripts/run.sh` + 遥测回放 |
| `.gitignore` | 排除缓存、venv、临时 DB |

## 复现（干净环境）

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
python environment/check_env.py
sh scripts/run.sh
```

## 实测结果（Python 3.12.16，见 `docs/test-results.txt`）

- 结构校验：`ok: true`（6 milestones / 6 dag_edges / acyclic / mutants 6 / telemetry_rows 6）
- 空提交：退出码非 0 — `20 failed, 11 passed`
- 参考解：`31 passed in 0.14s`
- 变异测试：**6/6 killed，kill_rate 1.0**（timestamp_ge、signature_unchecked、exe_not_blocked、nonce_replay_allowed、tenant_check_disabled、magic_not_checked）
- `ruff`：`All checks passed!` · `mypy`：`Success: no issues found in 2 source files`
- 模型试做（独立实现，仅依据 `instruction.md`）：全量 **31 passed**（tokens 估算 in 1366 / out 1306，见 `docs/audit_record.json`）

## 验收标准（AC）1:1 对照

| # | 验收标准 | 交付物 / 机制 | 测试 / 证据 |
|---|---|---|---|
| 1 | Harbor 任务环境：说明、环境、参考解、判分测试齐全，环境可稳定复现 | `task.yaml`、`instruction.md`、`environment/`、`solution/`、`tests/`、`scripts/run.sh`（100755） | `test_task_yaml_and_layout`、`test_environment_manifest`、`test_instruction_documents_public_api`；`sh scripts/run.sh` |
| 2 | 参考解通过判分，空提交不通过 | `solution/solve.sh` 注入参考实现；starter 仅桩 | `scripts/run.sh` 第 2/7 步（空提交 20 failed, 11 passed）与第 5/7 步（31 passed） |
| 3 | 测试经变异测试验证并附结果 | `scripts/mutation_check.py` 6 个语义变异体 → `docs/mutation_report.json` | `test_mutation_report`（mutants 6, killed 6, kill_rate 1.0，含每个变异体失败用例） |
| 4 | 附里程碑拆解、依赖图、各里程碑检查点 | `milestones.json`（6 里程碑 + 6 条显式 `edges`）、`docs/dag.md`（Mermaid）、`docs/run-telemetry.jsonl` | `test_milestones_dag`、`test_telemetry_records`、`scripts/run_milestones.py` 全部 exit 0 |
| 5 | 交付前完成一次模型试做与反作弊审计并附记录 | `docs/audit_record.json`、`docs/model-trial.md`、`docs/anti-cheat-audit.md` | `test_audit_record_schema`（status completed/passed、tokens、4 项检查全 pass） |
| 6 | 附来源与授权说明 | `docs/SOURCES.md` | `test_sources_license`（原创/AI 训练/授权/许可/不含任何真实生产数据） |

## 任务实现摘要（参考解 · `app/supply_security.py`）

- `canonical_path`：反斜杠转 `/`、合并重复 `/`、补前导 `/`、`posixpath.normpath`、小写化；空路径 `ValueError`。
- 签名串 5 行：`METHOD大写 \n canonical_path \n int(timestamp) \n nonce \n sha256hex(body)`；`sign_request` 返回 HMAC-SHA256 64 位 hex；空 secret/nonce → `ValueError`。
- `verify_request` 顺序：时间窗（`> window_sec` 抛 `TimestampError`，恰好等于通过）→ `hmac.compare_digest`（`SignatureError`）→ `NonceStore.consume`（`ReplayError`）。
- `NonceStore`：`expires = timestamp + window_sec`；`prune(now)` 删除 `expires < now`（严格小于）；`consume` 先 prune 再判重；`__len__`/`__contains__`。
- `can_access`：owner 不一致或缺失 → `TenantViolation`；类别白名单不符 → `CategoryNotAllowed`；否则 `True`。
- `scan_attachment`：`filename` 空/NUL → `ValueError`；依次 `PATH_TRAVERSAL` → `EXECUTABLE` → `UNSUPPORTED_EXTENSION` → `TOO_LARGE`(>10MB) → `MAGIC_MISMATCH`（png/jpg/pdf/xlsx 魔数；csv 前 1024 字节无 NUL 且合法 UTF-8）；返回 `AttachmentVerdict(filename, verdict, code, sha256, size)`。

## 已知范围与限制

- 本任务为离线环境（纯内存数据结构、无网络），不含真实供应商 EDI/网关部署、PKI 证书体系或病毒引擎集成。
- 仅提供 Python 3.12 目标环境（CI 与本地均为 3.12.x）。
