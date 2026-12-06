# S0 真实开源 Python PR 评测集清单（Manifest）

- **扫描起始日期 (`--since`)**：`2025-07-01`
- **引入提交防污染截止 (`--intro-since`)**：`2025-07-01`
- **样本实际日期区间**：`2025-07-02` ～ `2026-11-23`
- **随机种子**：`42`
- **开发集 (`dev.json`)**：`73` 个 PR（Bug: `36` / Clean: `37`）
- **留出集 (`holdout.json`)**：`35` 个 PR（Bug: `17` / Clean: `18`），`sha256=27b7e8f0b459…`

## 1. 分仓库样本分布

| 开源仓库 | Dev Bug | Dev Clean | Holdout Bug | Holdout Clean | 合计 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `aio-libs/aiohttp` | 8 | 8 | 4 | 4 | **24** |
| `celery/celery` | 11 | 11 | 4 | 4 | **30** |
| `encode/starlette` | 0 | 1 | 0 | 1 | **2** |
| `pydantic/pydantic` | 6 | 6 | 3 | 3 | **18** |
| `scrapy/scrapy` | 7 | 7 | 3 | 3 | **20** |
| `sqlalchemy/sqlalchemy` | 3 | 3 | 2 | 2 | **10** |
| `urllib3/urllib3` | 1 | 1 | 1 | 1 | **4** |

## 2. 关注点粗分布（按 `concern_hints` 统计，单 PR 可命中多个）

- `correctness`: `70`
- `interface_contract`: `57`
- `security`: `41`
- `concurrency_resource`: `39`

## 3. 使用与隔离纪律（ARCHITECTURE.md §12.1）

1. **只看开发集调优**：日常调试、提示词与检查清单编写只允许查看 `dev.json`；严禁查阅 `holdout.json` 具体代码与描述。
2. **标注不完备性**：回溯得到的 Bug PR 仅保证标注了事后被修复的那一处缺陷，不能假定不存在其他真实问题；离线评测中未命中已知标签的额外告警须导出至裁决队列经人工抽样判定后再计入精确率。
3. **留出集一次性封存**：`holdout.lock` 已锁定 `holdout.json` 的 SHA-256，仅在 S0 里程碑最终判定时运行。
