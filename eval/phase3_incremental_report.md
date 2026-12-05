# AI Code Review Agent — Phase 3 多 Commit 持续增量审查与消警评测报告

- **运行模式**：`Mock (Deterministic)`
- **演进场景数**：`6` 个多文件 PR（共 `15` 次提交/评论事件，其中 `9` 次后续增量事件）

## 1. 核心闭环与成本指标（Phase 2 全量重跑 vs Phase 3 持续增量生命周期）

| 指标项 | Phase 2 全量重跑 (`full_rerun`) | Phase 3 增量闭环 (`incremental_lifecycle`) | 增益 / DoD 结论 |
| :--- | :---: | :---: | :---: |
| 后续 Push 平均 Token 消耗 | `4476.7` | **`1555.6`** | **节省 `65.2%`** (✅ 满足 ≥60% DoD) |
| 跨 Commit 自动消警与延续准确率 | - | **`100.0%`** | ✅ 100% 精准消警且防无关提交绕过 |
| Check Run 阻断/放行门禁准确率 | - | **`100.0%`** | ✅ 红绿灯切换与 `/dismiss` 豁免零误差 |

## 2. 分场景多 Commit 收敛明细

| 场景 ID | Step | 事件 / Commit | 模式 | 未决 / 自动消警 / 豁免 | 门禁结论 | Full Tokens | Inc Tokens | 节省比例 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `inc_01_l2_jwt_dual_bug_two_step_fix` | #1 | `c1_introduce_dual_auth_bugs` | `full` | `2` / `0` / `0` | 🔴 `failure` | 5850 | **5850** | 首轮基线 |
| `inc_01_l2_jwt_dual_bug_two_step_fix` | #2 | `c2_fix_signature_only` | `incremental` | `1` / `1` / `0` | 🔴 `failure` | 5850 | **2370** | **-59.5%** |
| `inc_01_l2_jwt_dual_bug_two_step_fix` | #3 | `c3_fix_tenant_idor` | `incremental` | `0` / `1` / `0` | 🟢 `success` | 5500 | **2170** | **-60.6%** |
| `inc_02_payment_untouched_carryover_then_fix` | #1 | `c1_introduce_deduct_race` | `full` | `1` / `0` / `0` | 🔴 `failure` | 5850 | **5850** | 首轮基线 |
| `inc_02_payment_untouched_carryover_then_fix` | #2 | `c2_unrelated_receipt_tweak` | `incremental` | `1` / `0` / `0` | 🔴 `failure` | 5850 | **1970** | **-66.3%** |
| `inc_02_payment_untouched_carryover_then_fix` | #3 | `c3_fix_lock_and_decimal` | `incremental` | `0` / `1` / `0` | 🟢 `success` | 5500 | **2170** | **-60.6%** |
| `inc_03_static_yaml_and_ssrf_zero_token_recheck` | #1 | `c1_introduce_yaml_and_ssrf` | `full` | `2` / `0` / `0` | 🔴 `failure` | 3810 | **3810** | 首轮基线 |
| `inc_03_static_yaml_and_ssrf_zero_token_recheck` | #2 | `c2_fix_safe_load_and_ssrf_allowlist` | `incremental` | `0` / `2` / `0` | 🟢 `success` | 2750 | **2170** | **-21.1%** |
| `inc_04_cpp_telemetry_underflow_incremental_fix` | #1 | `c1_drop_bounds_check` | `full` | `1` / `0` / `0` | 🔴 `failure` | 2690 | **2690** | 首轮基线 |
| `inc_04_cpp_telemetry_underflow_incremental_fix` | #2 | `c2_restore_bounds_guard` | `incremental` | `0` / `1` / `0` | 🟢 `success` | 1560 | **980** | **-37.2%** |
| `inc_05_sql_whitelist_fix_and_comment_only_push` | #1 | `c1_introduce_order_by_sqli` | `full` | `1` / `0` / `0` | 🔴 `failure` | 4660 | **4660** | 首轮基线 |
| `inc_05_sql_whitelist_fix_and_comment_only_push` | #2 | `c2_fix_order_by_whitelist` | `incremental` | `0` / `1` / `0` | 🟢 `success` | 4310 | **2170** | **-49.6%** |
| `inc_05_sql_whitelist_fix_and_comment_only_push` | #3 | `c3_add_comment_note` | `incremental` | `0` / `0` / `0` | 🟢 `success` | 4310 | **0** | **-100.0%** |
| `inc_06_dismiss_directive_same_sha_unblock` | #1 | `c1_shell_runner` | `full` | `1` / `0` / `0` | 🔴 `failure` | 4660 | **4660** | 首轮基线 |
| `inc_06_dismiss_directive_same_sha_unblock` | #2 | `c1_same_sha_dismiss_comment` | `same_sha_recheck` | `0` / `0` / `1` | 🟢 `success` | 4660 | **0** | **-100.0%** |
