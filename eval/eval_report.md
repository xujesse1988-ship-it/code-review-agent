# AI Code Review Agent — 端到端自动化评测报告（3-Way Ablation）

- **运行模式**：`Real LLM (deepseek-flash | critic=deepseek-flash | judge=LLM)`
- **评测集规模**：`12` 个多文件 PR（8 个真实缺陷 PR 共 10 个 Bug + 4 个干净/跨文件误报陷阱 PR）

## 1. 核心指标对比

| 架构变体 | Bug 召回率 (Recall) | 精准率 (Precision) | F1 Score | 干净 PR 误报率 (FPR) | TP / FN / FP | 平均 Token/PR | 平均耗时 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_prompt` | **100.0%** | **14.7%** | **25.6%** | **100.0%** | 10 / 0 / 58 | 2828.6 | 15878.9 |
| `hybrid_no_critic` | **100.0%** | **55.6%** | **71.4%** | **0.0%** | 10 / 0 / 8 | 4541.0 | 9402.0 |
| `hybrid_full` | **100.0%** | **66.7%** | **80.0%** | **0.0%** | 10 / 0 / 5 | 6639.5 | 15822.8 |

## 2. 相对 Baseline 提升摘要（`hybrid_full` vs `baseline_prompt`）

- **Bug 召回率**：`100.0%` → **`100.0%`** (`+0.0 pp`)
- **精准率 (Precision)**：`14.7%` → **`66.7%`** (`+52.0 pp`)
- **干净 PR 误报率**：`100.0%` → **`0.0%`** (`-100.0 pp`)
- **误报总数 (FP)**：`58` 条 → **`5` 条**

## 3. 分用例明细（Badcase 归因矩阵）

| Case ID | 类型 | `baseline_prompt` (TP/FP) | `hybrid_no_critic` (TP/FP) | `hybrid_full` (TP/FP) |
| :--- | :---: | :---: | :---: | :---: |
| `bug_01_deduct_race_and_neg` | Bug PR | 2/2 | 2/2 | **2/2** |
| `bug_02_socket_timeout_and_swallow` | Bug PR | 2/5 | 2/2 | **2/1** |
| `bug_03_protocol_smuggling` | Bug PR | 1/3 | 1/0 | **1/0** |
| `bug_04_path_traversal` | Bug PR | 1/5 | 1/0 | **1/0** |
| `bug_05_shell_injection` | Bug PR | 1/3 | 1/1 | **1/1** |
| `bug_06_async_event_loop_block` | Bug PR | 1/5 | 1/0 | **1/0** |
| `bug_07_aenter_resource_leak` | Bug PR | 1/8 | 1/0 | **1/0** |
| `bug_08_cpp_imu_watchdog` | Bug PR | 1/10 | 1/3 | **1/1** |
| `clean_01_locked_caller_trap` | Clean/Trap | 0/3 | 0/0 | **0/0** |
| `clean_02_pure_utils` | Clean/Trap | 0/5 | 0/0 | **0/0** |
| `clean_03_comment_and_init_only` | Clean/Trap | 0/2 | 0/0 | **0/0** |
| `clean_04_safe_socket_client` | Clean/Trap | 0/7 | 0/0 | **0/0** |
