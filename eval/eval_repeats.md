# AI Code Review Agent — 重复评测稳定性报告（3 次重复）

- **运行模式**：`Real LLM (hunter=deepseek-flash (deepseek) | critic=deepseek-flash (deepseek) | judge=LLM)`
- **评测集规模**：`16` 个 PR | **对比变体**：`hybrid_full`, `hybrid_cross_model`
- **说明**：同一模型 temperature=0 仍存在非确定性输出；小样本下单次 1 条 FP 即可造成约 ±6pp 的 Precision 波动，故以多次重复的均值 ± 标准差与合并统计（pooled）作为结论依据。

## 1. 均值 ± 标准差（区间为 min ~ max）

| 变体 | Recall | Precision | F1 | Clean FPR | FP/次 | 平均 Token/PR | 共识率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_full` | 90.9% ± 0.0 | **81.6% ± 8.1** (76.9% ~ 90.9%) | **85.9% ± 4.4** (83.3% ~ 90.9%) | 0.0% | 2.33 ± 1.15 | 6803 ± 1086 | 100.0% |
| `hybrid_cross_model` | 100.0% ± 0.0 | **82.9% ± 7.6** (78.6% ~ 91.7%) | **90.5% ± 4.4** (88.0% ~ 95.7%) | 9.5% | 2.33 ± 1.15 | 6303 ± 149 | 89.3% |

## 2. 合并统计（Pooled，跨全部重复累加 TP/FN/FP）

| 变体 | TP / FN / FP (累计) | Pooled Precision | Pooled Recall | Pooled F1 |
| :--- | :---: | :---: | :---: | :---: |
| `hybrid_full` | 30 / 3 / 7 | **81.1%** | 90.9% | **85.7%** |
| `hybrid_cross_model` | 33 / 0 / 7 | **82.5%** | 100.0% | **90.4%** |

## 3. 逐次结果

| Repeat | `hybrid_full` P / R / FP | `hybrid_cross_model` P / R / FP |
| :---: | :---: | :---: |
| #1 | 76.9% / 90.9% / 3 | 78.6% / 100.0% / 3 |
| #2 | 90.9% / 90.9% / 1 | 91.7% / 100.0% / 1 |
| #3 | 76.9% / 90.9% / 3 | 78.6% / 100.0% / 3 |

## 4. 不稳定用例（FP 或 FN 在任一次出现）

| 变体 | Case ID | FP 出现次数 / 累计 FP | FN 出现次数 |
| :--- | :--- | :---: | :---: |
| `hybrid_full` | `bug_01_deduct_race_and_neg` | 1 / 1 | 0 |
| `hybrid_full` | `bug_02_socket_timeout_and_swallow` | 3 / 3 | 0 |
| `hybrid_full` | `bug_07_aenter_resource_leak` | 1 / 1 | 3 |
| `hybrid_full` | `bug_08_cpp_imu_watchdog` | 2 / 2 | 0 |
| `hybrid_cross_model` | `bug_02_socket_timeout_and_swallow` | 3 / 3 | 0 |
| `hybrid_cross_model` | `bug_05_shell_injection` | 1 / 1 | 0 |
| `hybrid_cross_model` | `bug_08_cpp_imu_watchdog` | 1 / 1 | 0 |
| `hybrid_cross_model` | `clean_02_pure_utils` | 1 / 1 | 0 |
| `hybrid_cross_model` | `clean_07_pre_existing_bare_except_trap` | 1 / 1 | 0 |
