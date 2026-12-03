# AI Code Review Agent — 重复评测稳定性报告（3 次重复）

- **运行模式**：`Real LLM (hunter=deepseek-flash (deepseek) | critic=deepseek-flash (deepseek) | judge=LLM)`
- **评测集规模**：`15` 个 PR | **对比变体**：`hybrid_full`, `hybrid_cross_model`, `hybrid_cross_model_gated`
- **说明**：同一模型 temperature=0 仍存在非确定性输出；小样本下单次 1 条 FP 即可造成约 ±6pp 的 Precision 波动，故以多次重复的均值 ± 标准差与合并统计（pooled）作为结论依据。

## 1. 均值 ± 标准差（区间为 min ~ max）

| 变体 | Recall | Precision | F1 | Clean FPR | FP/次 | 平均 Token/PR | 共识率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_full` | 85.7% ± 0.0 | **65.4% ± 10.3** (54.5% ~ 75.0%) | **73.9% ± 6.7** (66.7% ~ 80.0%) | 8.3% | 3.33 ± 1.53 | 7035 ± 320 | 100.0% |
| `hybrid_cross_model` | 95.2% ± 8.2 | **66.8% ± 3.2** (63.6% ~ 70.0%) | **78.4% ± 3.7** (75.0% ~ 82.3%) | 8.3% | 3.33 ± 0.58 | 7628 ± 554 | 89.2% |
| `hybrid_cross_model_gated` | 90.5% ± 8.2 | **68.3% ± 7.6** (60.0% ~ 75.0%) | **77.6% ± 6.2** (70.6% ~ 82.3%) | 8.3% | 3.00 ± 1.00 | 8075 ± 170 | 81.8% |

## 2. 合并统计（Pooled，跨全部重复累加 TP/FN/FP）

| 变体 | TP / FN / FP (累计) | Pooled Precision | Pooled Recall | Pooled F1 |
| :--- | :---: | :---: | :---: | :---: |
| `hybrid_full` | 18 / 3 / 10 | **64.3%** | 85.7% | **73.5%** |
| `hybrid_cross_model` | 20 / 1 / 10 | **66.7%** | 95.2% | **78.4%** |
| `hybrid_cross_model_gated` | 19 / 2 / 9 | **67.9%** | 90.5% | **77.5%** |

## 3. 逐次结果

| Repeat | `hybrid_full` P / R / FP | `hybrid_cross_model` P / R / FP | `hybrid_cross_model_gated` P / R / FP |
| :---: | :---: | :---: | :---: |
| #1 | 66.7% / 85.7% / 3 | 63.6% / 100.0% / 4 | 60.0% / 85.7% / 4 |
| #2 | 75.0% / 85.7% / 2 | 66.7% / 85.7% / 3 | 75.0% / 85.7% / 2 |
| #3 | 54.5% / 85.7% / 5 | 70.0% / 100.0% / 3 | 70.0% / 100.0% / 3 |

## 4. 不稳定用例（FP 或 FN 在任一次出现）

| 变体 | Case ID | FP 出现次数 / 累计 FP | FN 出现次数 |
| :--- | :--- | :---: | :---: |
| `hybrid_full` | `ho_bug_02_cpp_frame_length` | 3 / 3 | 0 |
| `hybrid_full` | `ho_bug_03_tmp_toctou` | 1 / 1 | 3 |
| `hybrid_full` | `ho_bug_04_mutable_default` | 3 / 3 | 0 |
| `hybrid_full` | `ho_bug_05_retry_non_idempotent` | 1 / 1 | 0 |
| `hybrid_full` | `ho_clean_03_atomic_write` | 2 / 2 | 0 |
| `hybrid_cross_model` | `ho_bug_02_cpp_frame_length` | 1 / 1 | 0 |
| `hybrid_cross_model` | `ho_bug_03_tmp_toctou` | 2 / 2 | 1 |
| `hybrid_cross_model` | `ho_bug_04_mutable_default` | 3 / 5 | 0 |
| `hybrid_cross_model` | `ho_clean_03_atomic_write` | 2 / 2 | 0 |
| `hybrid_cross_model_gated` | `ho_bug_02_cpp_frame_length` | 1 / 1 | 0 |
| `hybrid_cross_model_gated` | `ho_bug_03_tmp_toctou` | 0 / 0 | 2 |
| `hybrid_cross_model_gated` | `ho_bug_04_mutable_default` | 3 / 6 | 0 |
| `hybrid_cross_model_gated` | `ho_clean_03_atomic_write` | 2 / 2 | 0 |

## 5. 运行健壮性（用例级异常 / 文件级降级）

| 变体 | 用例级异常（计为空结果） | 文件/Critic 级降级为人工复核 |
| :--- | :---: | :---: |
| `hybrid_full` | 0 | 0 |
| `hybrid_cross_model` | 0 | 0 |
| `hybrid_cross_model_gated` | 0 | 0 |
