# AI Code Review Agent — 重复评测稳定性报告（1 次重复）

- **运行模式**：`Real LLM (hunter=deepseek-v4-pro (deepseek) | critic=k3.1-pro (kimi) | judge=LLM)`
- **评测集规模**：`22` 个 PR | **对比变体**：`hybrid_cross_model`, `hybrid_phase2`
- **说明**：同一模型 temperature=0 仍存在非确定性输出；小样本下单次 1 条 FP 即可造成约 ±6pp 的 Precision 波动，故以多次重复的均值 ± 标准差与合并统计（pooled）作为结论依据。

## 1. 均值 ± 标准差（区间为 min ~ max）

| 变体 | Recall | Precision | F1 | Clean FPR | FP/次 | 平均 Token/PR | 共识率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_cross_model` | 94.1% ± 0.0 | **100.0% ± 0.0** (100.0% ~ 100.0%) | **97.0% ± 0.0** (97.0% ~ 97.0%) | 0.0% | 0.00 ± 0.00 | 7252 ± 0 | 94.1% |
| `hybrid_phase2` | 100.0% ± 0.0 | **89.5% ± 0.0** (89.5% ~ 89.5%) | **94.4% ± 0.0** (94.4% ~ 94.4%) | 0.0% | 2.00 ± 0.00 | 11751 ± 0 | 100.0% |

## 2. 合并统计（Pooled，跨全部重复累加 TP/FN/FP）

| 变体 | TP / FN / FP (累计) | Pooled Precision | Pooled Recall | Pooled F1 |
| :--- | :---: | :---: | :---: | :---: |
| `hybrid_cross_model` | 16 / 1 / 0 | **100.0%** | 94.1% | **97.0%** |
| `hybrid_phase2` | 17 / 0 / 2 | **89.5%** | 100.0% | **94.4%** |

## 3. 逐次结果

| Repeat | `hybrid_cross_model` P / R / FP | `hybrid_phase2` P / R / FP |
| :---: | :---: | :---: |
| #1 | 100.0% / 94.1% / 0 | 89.5% / 100.0% / 2 |

## 4. 不稳定用例（FP 或 FN 在任一次出现）

| 变体 | Case ID | FP 出现次数 / 累计 FP | FN 出现次数 |
| :--- | :--- | :---: | :---: |
| `hybrid_cross_model` | `bug_12_unsafe_yaml_and_ssrf_webhook` | 0 / 0 | 1 |
| `hybrid_phase2` | `bug_02_socket_timeout_and_swallow` | 1 / 1 | 0 |
| `hybrid_phase2` | `bug_09_large_file_tail_sql_injection` | 1 / 1 | 0 |

## 5. 运行健壮性（用例级异常 / 文件级降级）

| 变体 | 用例级异常（计为空结果） | 文件/Critic 级降级为人工复核 |
| :--- | :---: | :---: |
| `hybrid_cross_model` | 0 | 2 |
| `hybrid_phase2` | 0 | 1 |
