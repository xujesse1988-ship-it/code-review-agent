# AI Code Review Agent — 端到端自动化评测报告（4-Way Ablation）

- **运行模式**：`Real LLM (hunter=deepseek-v4-pro (deepseek) | critic=k3.1-pro (kimi) | judge=LLM)`
- **评测集规模**：`16` 个多文件 PR（`9` 个真实缺陷 PR 共 `11` 个 Bug + `7` 个干净/跨文件/大文件/`pre_existing` 陷阱 PR）

## 1. 核心指标对比

| 架构变体 | Bug 召回率 (Recall) | 精准率 (Precision) | F1 Score | 干净 PR 误报率 (FPR) | TP / FN / FP | 共识率 | 平均 Token/PR | 平均耗时 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_prompt` | **100.0%** | **12.5%** | **22.2%** | **100.0%** | 11 / 0 / 77 | 100.0% | 2954.8 | 12515.7 |
| `hybrid_no_critic` | **100.0%** | **84.6%** | **91.7%** | **14.3%** | 11 / 0 / 2 | 100.0% | 3891.2 | 34135.5 |
| `hybrid_full` | **81.8%** | **75.0%** | **78.3%** | **14.3%** | 9 / 2 / 3 | 100.0% | 4772.2 | 47822.2 |
| `hybrid_cross_model` | **100.0%** | **91.7%** | **95.7%** | **0.0%** | 11 / 0 / 1 | 90.9% | 5783.9 | 46468.1 |

## 2. Phase 1 异构审验与风险分级增益（`hybrid_cross_model` vs `hybrid_full`）

- **精准率 (Precision)**：`75.0%` → **`91.7%`** (`+16.7 pp`)
- **综合 F1 Score**：`78.3%` → **`95.7%`** (`+17.4 pp`)
- **Bug 召回率 (Recall)**：`81.8%` → **`100.0%`**
- **干净 PR 误报率 (Clean FPR)**：`14.3%` → **`0.0%`**
- **误报总数 (FP)**：`3` 条 → **`1` 条**
- **平均 Token 开销变化**：`4772.2` → `5783.9` (`+21.2%`)

## 3. 相对裸 Prompt 基线整体跃升（`hybrid_cross_model` vs `baseline_prompt`）

- **精准率 (Precision)**：`12.5%` → **`91.7%`** (`+79.2 pp`)
- **干净 PR 误报率**：`100.0%` → **`0.0%`** (`-100.0 pp`)
- **误报总数 (FP)**：`77` 条 → **`1` 条**

## 4. 分用例明细（4-Way Badcase 归因与风险分级矩阵）

| Case ID | 类型 | Risk | `baseline_prompt` (TP/FP) | `hybrid_no_critic` (TP/FP) | `hybrid_full` (TP/FP) | `hybrid_cross_model` (TP/FP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `bug_01_deduct_race_and_neg` | Bug PR | `L1` | 2/1 | 2/0 | 2/0 | **2/0** |
| `bug_02_socket_timeout_and_swallow` | Bug PR | `L1` | 2/5 | 2/1 | 2/1 | **2/1** |
| `bug_03_protocol_smuggling` | Bug PR | `L1` | 1/5 | 1/0 | 0/0 | **1/0** |
| `bug_04_path_traversal` | Bug PR | `L1` | 1/7 | 1/0 | 1/0 | **1/0** |
| `bug_05_shell_injection` | Bug PR | `L2` | 1/4 | 1/0 | 1/1 | **1/0** |
| `bug_06_async_event_loop_block` | Bug PR | `L1` | 1/4 | 1/0 | 1/0 | **1/0** |
| `bug_07_aenter_resource_leak` | Bug PR | `L1` | 1/5 | 1/0 | 0/0 | **1/0** |
| `bug_08_cpp_imu_watchdog` | Bug PR | `L2` | 1/6 | 1/0 | 1/0 | **1/0** |
| `clean_01_locked_caller_trap` | Clean/Trap | `L2` | 0/2 | 0/0 | 0/0 | **0/0** |
| `clean_02_pure_utils` | Clean/Trap | `L1` | 0/6 | 0/0 | 0/0 | **0/0** |
| `clean_03_comment_and_init_only` | Clean/Trap | `L0` | 0/3 | 0/0 | 0/0 | **0/0** |
| `clean_04_safe_socket_client` | Clean/Trap | `L1` | 0/11 | 0/0 | 0/0 | **0/0** |
| `bug_09_large_file_tail_sql_injection` | Bug PR | `L2` | 1/2 | 1/0 | 1/0 | **1/0** |
| `clean_05_large_file_validated_tail` | Clean/Trap | `L2` | 0/6 | 0/0 | 0/0 | **0/0** |
| `clean_06_pre_existing_legacy_bug_trap` | Clean/Trap | `L1` | 0/6 | 0/0 | 0/0 | **0/0** |
| `clean_07_pre_existing_bare_except_trap` | Clean/Trap | `L1` | 0/4 | 0/1 | 0/1 | **0/0** |
