# 来源与授权说明 · #17262 供应链协同接口防重放加固与回调网关

- **原创声明**：本 Harbor 任务环境（任务说明 `instruction.md`、环境骨架与 `environment/`、参考解 `solution/`（`app/supply_security.py` + `app/store.py` + `app/gateway.py`）、判分测试 `tests/test_outputs.py`、里程碑拆解与依赖图 `milestones.json` / `docs/dag.md`、变异测试 `scripts/mutation_check.py` 与 `docs/mutation_report.json`、模型试做与反作弊审计记录 `docs/audit_record.json` / `docs/model-trial.md` / `docs/anti-cheat-audit.md`）全部由交付方（`maple-api`）原创编写，为本次交付新作，不复制任何第三方代码库、题面或数据集。
- **授权范围**：交付物授权买方用于 AI 训练与评测（含 AI 模型训练与评测场景），并允许改写加工、二次分发与商业使用；无附加限制。
- **素材来源**：无外部素材。所有示例供应商/订单/附件名称与数值（如 `sup-a`、`sup-b`、`PO-1`、`logo.png`、`setup.exe`）均为虚构的测试夹具（fixture），在测试代码内即时生成；**不含任何真实生产数据**、有效凭证、个人隐私或无权对外交付的第三方内容。
- **依赖许可**：运行时仅使用 Python 3.12 标准库（PSF License）与 `sqlite3`（Public Domain）；判分工具 `pytest`（MIT）、`ruff`（MIT）、`mypy`（MIT）、`PyYAML`（MIT）仅在本地开发/判分阶段使用，不随交付物的运行期分发，均通过 `environment/requirements-dev.txt` 声明。
- **可追溯性**：`docs/test-results.txt`（gate 原样输出，无绝对路径）、`docs/mutation_report.json`、`docs/run-telemetry.jsonl`、`docs/audit_record.json` 均为可复现的实测记录；`.github/workflows/ci.yml` 在 GitHub Actions 上重复同一 gate。
