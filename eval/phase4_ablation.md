# AI Code Review Agent — 端到端自动化评测报告（5-Way Ablation）

- **运行模式**：`Mock (Deterministic)`
- **评测集规模**：`24` 个多文件 PR（`14` 个真实缺陷 PR 共 `18` 个 Bug + `10` 个干净/跨文件/大文件/`pre_existing` 陷阱 PR）

## 1. 核心指标对比

| 架构变体 | Bug 召回率 (Recall) | 精准率 (Precision) | F1 Score | 干净 PR 误报率 (FPR) | TP / FN / FP | 静态拦截率 | 平均 Token/PR | 平均耗时 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_prompt` | **50.0%** | **45.0%** | **47.4%** | **100.0%** | 9 / 9 / 11 | 0.0% | 1160.0 | 11.5 |
| `hybrid_no_critic` | **72.2%** | **44.8%** | **55.3%** | **90.0%** | 13 / 5 / 16 | 0.0% | 877.5 | 96.7 |
| `hybrid_full` | **72.2%** | **81.2%** | **76.5%** | **30.0%** | 13 / 5 / 3 | 0.0% | 1165.0 | 92.2 |
| `hybrid_cross_model` | **72.2%** | **92.9%** | **81.2%** | **10.0%** | 13 / 5 / 1 | 0.0% | 1052.5 | 91.8 |
| `hybrid_phase2` | **94.4%** | **94.4%** | **94.4%** | **10.0%** | 17 / 1 / 1 | 6.2% | 1497.5 | 177.9 |
| `hybrid_phase4` | **100.0%** | **100.0%** | **100.0%** | **0.0%** | 18 / 0 / 0 | 6.2% | 1512.1 | 318.1 |

## 2. Phase 4 组织记忆（仓库规范 + 负样本抑制）增益（`hybrid_phase4` vs `hybrid_phase2`）

- **Bug 召回率 (Recall)**：`94.4%` → **`100.0%`** (`+5.6 pp`)
- **精准率 (Precision)**：`94.4%` → **`100.0%`** (`+5.6 pp`)
- **综合 F1 Score**：`94.4%` → **`100.0%`** (`+5.6 pp`)
- **干净 PR 误报率 (Clean FPR)**：`10.0%` → **`0.0%`**

## 2b. Phase 2 双异构专审 + 语义聚类 + 静态前置增益（`hybrid_phase2` vs `hybrid_cross_model`）

- **Bug 召回率 (Recall)**：`72.2%` → **`94.4%`** (`+22.2 pp`)
- **精准率 (Precision)**：`92.9%` → **`94.4%`** (`+1.6 pp`)
- **综合 F1 Score**：`81.2%` → **`94.4%`** (`+13.2 pp`)
- **干净 PR 误报率 (Clean FPR)**：`10.0%` → **`10.0%`**
- **确定性静态前置拦截率**：**`6.2%`**

## 3. 相对同模型基线增益（`hybrid_phase4` vs `hybrid_full`）

- **精准率 (Precision)**：`81.2%` → **`100.0%`** (`+18.8 pp`)
- **综合 F1 Score**：`76.5%` → **`100.0%`** (`+23.5 pp`)
- **Bug 召回率 (Recall)**：`72.2%` → **`100.0%`**
- **平均 Token 开销变化**：`1165.0` → `1512.1` (`+29.8%`)

## 4. 分用例明细（Badcase 归因与风险分级矩阵）

| Case ID | 类型 | Risk | `baseline_prompt` (TP/FP) | `hybrid_no_critic` (TP/FP) | `hybrid_full` (TP/FP) | `hybrid_cross_model` (TP/FP) | `hybrid_phase2` (TP/FP) | `hybrid_phase4` (TP/FP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `bug_01_deduct_race_and_neg` | Bug PR | `L1` | 1/0 | 2/0 | 2/0 | 2/0 | 2/0 | **2/0** |
| `bug_02_socket_timeout_and_swallow` | Bug PR | `L1` | 1/1 | 2/0 | 2/0 | 2/0 | 2/0 | **2/0** |
| `bug_03_protocol_smuggling` | Bug PR | `L1` | 1/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `bug_04_path_traversal` | Bug PR | `L1` | 1/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `bug_05_shell_injection` | Bug PR | `L2` | 1/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `bug_06_async_event_loop_block` | Bug PR | `L1` | 0/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `bug_07_aenter_resource_leak` | Bug PR | `L1` | 0/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `bug_08_cpp_imu_watchdog` | Bug PR | `L2` | 0/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `clean_01_locked_caller_trap` | Clean/Trap | `L2` | 0/1 | 0/1 | 0/0 | 0/0 | 0/0 | **0/0** |
| `clean_02_pure_utils` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/0 | 0/0 | 0/0 | **0/0** |
| `clean_03_comment_and_init_only` | Clean/Trap | `L0` | 0/1 | 0/0 | 0/0 | 0/0 | 0/0 | **0/0** |
| `clean_04_safe_socket_client` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/0 | 0/0 | 0/0 | **0/0** |
| `bug_09_large_file_tail_sql_injection` | Bug PR | `L2` | 1/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `clean_05_large_file_validated_tail` | Clean/Trap | `L2` | 0/1 | 0/1 | 0/1 | 0/0 | 0/0 | **0/0** |
| `clean_06_pre_existing_legacy_bug_trap` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/1 | 0/0 | 0/0 | **0/0** |
| `clean_07_pre_existing_bare_except_trap` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/0 | 0/0 | 0/0 | **0/0** |
| `bug_10_l2_jwt_signature_and_tenant_bypass` | Bug PR | `L2` | 1/0 | 1/0 | 1/0 | 1/0 | 2/0 | **2/0** |
| `bug_11_cross_file_return_contract_break` | Bug PR | `L1` | 0/0 | 0/2 | 0/0 | 0/0 | 1/0 | **1/0** |
| `bug_12_unsafe_yaml_and_ssrf_webhook` | Bug PR | `L1` | 1/0 | 0/2 | 0/0 | 0/0 | 2/0 | **2/0** |
| `bug_13_cpp_cross_file_telemetry_underflow` | Bug PR | `L1` | 1/0 | 1/0 | 1/0 | 1/0 | 1/0 | **1/0** |
| `clean_08_cpp_cross_file_caller_guarded_trap` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/0 | 0/0 | 0/0 | **0/0** |
| `clean_09_cross_file_synced_signature_clean` | Clean/Trap | `L1` | 0/1 | 0/3 | 0/0 | 0/0 | 0/0 | **0/0** |
| `bug_14_repo_review_rules_forbidden_pattern` | Bug PR | `L2` | 0/0 | 0/1 | 0/0 | 0/0 | 0/0 | **1/0** |
| `clean_10_gateway_verified_jwt_negative_trap` | Clean/Trap | `L1` | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | **0/0** |
