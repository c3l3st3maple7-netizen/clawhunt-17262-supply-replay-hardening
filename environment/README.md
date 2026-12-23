# 运行环境 · #17262 供应链协同接口防重放加固

- **运行时**：Python 3.12.x（开发/判分实测 Python 3.12.16），仅标准库（`hashlib`、`hmac`、`posixpath`、`re`、`dataclasses` 等），无数据库、无第三方 SDK。
- **网络**：无网络访问（no network access；判分测试禁用了 socket 连接）。不需要任何账号、密钥、外网或付费服务，无需 GPU 或容器权限。
- **操作系统**：Linux / macOS（任意有 Python 3.12 的系统）。时间戳统一为 Unix 秒（float），时区无关。

## 开发/判分依赖（仅这些包）

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
```

`environment/requirements-dev.txt` 列出 `pytest`、`ruff`、`mypy`、`PyYAML`（均为 MIT/BSD 系许可）。

## 自检

```sh
python3 environment/check_env.py
```

检查 Python 版本 ≥ 3.12、`sqlite3` 可用及其版本、关键文件是否齐全。

## 一键复现 gates

```sh
sh scripts/run.sh
```

依次执行：结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy。
退出码 0 且最后一行输出 `ALL GATES PASSED` 表示环境可稳定复现。
