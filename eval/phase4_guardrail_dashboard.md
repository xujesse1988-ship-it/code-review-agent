# AI Code Review Agent — 业务护栏可观测性周报（Guardrail Dashboard）

- **统计样本范围**：PR 终态记录 `0` 个 · 本地审查 Trace `137` 条 · 累计追踪告警 `55` 条

## 1. 四大核心业务结果护栏指标（Business Guardrail KPIs）

| 指标名称 | 字段标识 | 当前值 | 护栏目标 (SLO) | 状态 |
| :--- | :--- | :---: | :---: | :---: |
| **告警采纳修复率** | `finding_acceptance_rate` | **`56.4%`** | `>= 70.0%` | 🟡 关注 |
| **开发者误报豁免率** | `fp_dismiss_rate` | **`21.8%`** | `<= 15.0%` | 🔴 偏高（建议运行飞轮沉淀负样本） |
| **增量提交自动消警率** | `auto_resolved_rate` | **`79.5%`** | `>= 60.0%` | 🟢 达标 |
| **审查放行逃逸 Revert 率** | `escaped_revert_rate` | **`0.0%`** | `<= 2.0%` | 🟢 达标 |

## 2. 分周期核心护栏指标趋势（Weekly Trend）

| 周期 (ISO Week) | PR 数 | Trace 数 | 采纳率 (`acceptance`) | 误报率 (`fp_dismiss`) | 自动消警率 (`auto_resolved`) | 逃逸回滚率 (`escaped_revert`) | 平均 Token/次 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `2026-W49` | 42 | 137 | **56.4%** | 21.8% | 79.5% | 0.0% | 1328.7 |
