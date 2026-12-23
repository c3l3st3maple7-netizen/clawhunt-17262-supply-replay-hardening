# 里程碑拆解与依赖图 · #17262

## 依赖图（Mermaid）

```mermaid
graph TD
  M1["M1 环境与规格骨架<br/>python3 scripts/validate_structure.py"]
  M2["M2 签名与路径规范化<br/>pytest -k 'signature or canonical'"]
  M3["M3 时间窗与 nonce 防重放<br/>pytest -k 'timestamp or nonce or replay'"]
  M4["M4 供应商租户隔离<br/>pytest -k 'tenant or supplier or can_access'"]
  M5["M5 附件隔离区<br/>pytest -k 'attachment or quarantine'"]
  M6["M6 判分测试、变异、审计与文档<br/>sh scripts/run.sh"]
  M1 --> M2
  M2 --> M3
  M2 --> M4
  M3 --> M5
  M4 --> M6
  M5 --> M6
```

## 里程碑与检查点

| 里程碑 | 依赖 | 检查点 | 检查命令 | 估算（分钟） |
|---|---|---|---|---|
| M1 环境与规格骨架 | — | task.yaml / instruction.md / validate_structure.py 通过 | `python3 scripts/validate_structure.py` | 90 |
| M2 签名与路径规范化 | M1 | 合法签名通过、改任一签名分量失败、路径规范化后签名一致 | `python3 -m pytest tests/test_outputs.py -k 'signature or canonical' -q` | 90 |
| M3 时间窗与 nonce 防重放 | M2 | 300s 边界通过/300.001s 拒绝、nonce 复用抛 ReplayError、过期清理后可复用 | `python3 -m pytest tests/test_outputs.py -k 'timestamp or nonce or replay' -q` | 90 |
| M4 供应商租户隔离 | M2 | 跨供应商抛 TenantViolation、类别白名单不符抛 CategoryNotAllowed | `python3 -m pytest tests/test_outputs.py -k 'tenant or supplier or can_access' -q` | 90 |
| M5 附件隔离区 | M3 | 可执行/穿越/扩展名/超限/魔数不符进 quarantine，合法文件通过 | `python3 -m pytest tests/test_outputs.py -k 'attachment or quarantine' -q` | 90 |
| M6 判分测试、变异、审计与文档 | M4, M5 | 空提交失败、参考解通过、6/6 变异被杀、ruff/mypy 0 | `sh scripts/run.sh` | 150 |

依赖边（6 条）：M1→M2, M2→M3, M2→M4, M3→M5, M4→M6, M5→M6（与 `milestones.json` 的 `edges` 一致）。

## 遥测记录

`scripts/run_milestones.py` 按拓扑序回放每个里程碑的检查命令，并写出 `docs/run-telemetry.jsonl`，
每行包含 `milestone_id, timestamp, started_at, finished_at, wait_ms, tokens_in, tokens_out, agent_turns`。
