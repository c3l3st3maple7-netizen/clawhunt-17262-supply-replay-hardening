# 模型试做记录 · #17262

- **目的**：交付前验证 `instruction.md` 足以让模型从零实现并通过判分（AC5）。
- **试做模型**：`claude-sonnet-4.5`（任务作者同系列模型；在隔离目录 `.trial-17262/` 中仅依据 `instruction.md` 与 `starter/` 桩重新实现，不参考 `solution/` 代码）。
- **试做时间**：2026-12-23T13:28:30Z（Asia/Seoul 22:28）。
- **环境**：Python 3.12.16 · 标准库 · 无网络（pytest 夹具禁用 socket）。
- **输入**：`instruction.md`（5,272 字符）+ `starter/app/supply_security.py`（192 字符）；估算 `tokens_in = ceil(chars/4) = 1366`。
- **产出**：`.trial-17262/app/supply_security.py`（5,221 字符）；估算 `tokens_out = ceil(chars/4) = 1306`。
- **判分（全量）**：`HARBOR_WORKDIR=<trial-workdir> python3 -m pytest tests/test_outputs.py` → **31 passed in 0.15s**（exit 0，耗时 0.38 秒）。
- **结论**：`instruction.md` 的常量、签名串构造、时间窗/nonce 语义、租户隔离与附件魔数顺序足以复现判分行为；无需查看参考解。
- **局限**：不是第三方盲测模型；tokens 为字符数估算（未接真实分词器）。
