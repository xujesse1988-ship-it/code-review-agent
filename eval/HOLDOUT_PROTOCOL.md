# 留出集（Held-out）评测协议

> 本文件写于留出集**任何一次运行之前**。目的：防止“看到结果后再改规则”。

## 1. 数据集划分

| 集合 | 文件 | 用途 | 状态 |
| :--- | :--- | :--- | :--- |
| 开发集（Dev） | `eval/dataset.json`（16 PR） | 诊断、设计与调试修复 | 已被反复查看，结果视为有偏 |
| 留出集（Held-out） | `eval/holdout.json`（15 PR：7 个 Bug PR / 7 个 Bug，8 个干净 PR） | **只用于最终判定** | 由 `eval/holdout.lock` 锁定 SHA-256，runner 校验不一致时拒绝运行 |

留出集与开发集**不共享任何文件名、函数名或代码片段**。7 个 Bug 中有 5 个已在本地用可执行脚本复现（分页跳页、C++ 长度下溢、可变默认参数串号、UTC+8 下令牌多有效 8 小时、事务悬挂导致下一次 `BEGIN` 失败）；`/tmp` TOCTOU 与重试非幂等 POST 依赖竞态/网络时序，未做脚本复现，属于公认缺陷模式。8 个干净 PR 均通过功能测试，其中纯重构用例验证了新旧实现输出逐字一致，C++ SPSC 队列另在 ThreadSanitizer 下跑了 200 万条有序收发无报告。

## 2. 已知偏差与对冲

- 留出集由同一 Agent 编写，且编写时已知修复方向（CALIBRATION.md 已指出“Mode A 对缺乏具体触发路径的 medium 告警放行偏宽”）。
- 对冲做法：留出集特意放入**触发条件看起来“极端/推测性”但确属真实缺陷**的 Bug PR —— C++ 长度字段下溢（需要异常长度值）、`/tmp` TOCTOU 符号链接攻击（需要竞态窗口）、时区偏移（需要非 UTC 服务器）。如果修复误压了这类告警，召回会在留出集上直接下降。
- 干净 PR 均为正常工程代码，不针对修复方向专门设计“极端值陷阱”。

## 3. 对比配置（同一批次、同一时间运行）

| 变体 | 说明 |
| :--- | :--- |
| `hybrid_full` | v0.1 同模型基线（参考） |
| `hybrid_cross_model` | Phase 1 当前版本（修复关闭） |
| `hybrid_cross_model_gated` | Phase 1 + 修复（修复开启），其余完全相同 |

每个变体重复 3 次，合并（pooled）统计，严格口径为主、裁决口径为辅。

## 4. 预注册判定规则

当且仅当以下三条**同时满足**时，将修复设为默认开启：

1. **干净 PR 误报下降**：`gated` 合并干净 PR 误报条数严格少于 `hybrid_cross_model`；
2. **召回不明显下降**：`gated` 合并 TP ≥ `hybrid_cross_model` 合并 TP − 1（21 个 Bug 实例中最多少检出 1 次）；
3. **没有系统性漏检**：不存在某个 GT Bug 被 `gated` 3 次全漏、而 `hybrid_cross_model` 至少检出 2 次。

否则修复保持默认关闭，并如实报告。

## 5. 一次性使用

本留出集只用于本次判定。判定之后若再修改 Prompt / 规则，需要新建留出集才能宣称泛化效果。

## 6. 运行前记录（开发集验证结果，写于留出集首次运行之前）

- 修复（Trigger Gate）在开发集 3 次重复中**未显示改进**：干净 PR 误报 `hybrid_cross_model` 0/21、`gated` 1/21；合并 TP 32 vs 33。
- 同一未开门控配置在上一批次为 2/21、本批次为 0/21 —— 开发集上干净 PR 误报的基础发生率约 2/42，**统计功效不足以调优**。
- 门控机制本身生效（36/40 条外露告警带有 `trigger_class`），但模型对自身告警的触发条件分级偏宽（如把 `readline(4096)` 半包归为 `untrusted_input`）。
- 决定：**不基于开发集噪声修改门控**，按第 3–4 节原样执行留出集一次性评测。留出集此次运行的首要价值是在新数据上独立测量干净 PR 误报是否真实存在。

## 7. 首次留出集运行中断记录（写于重跑之前）

- **现象**：第 1 次重复进行到 `hybrid_cross_model_gated` 中途时，一次 DeepSeek 请求 TLS 读挂起超过 45s；单 Provider 配置下 Router 没有备用端点，直接抛 `ModelRouterError`；`review_file` 未捕获该异常，导致整轮 `asyncio.gather` 失败，MCP 子进程随之关闭，其余并发用例连带报 `Connection closed`。
- **性质**：这是系统本身的健壮性缺陷（生产 CLI 中同样会因一次超时让整个 PR 审查崩溃），与审查质量无关。
- **修复（仅基础设施，未改任何 Prompt / 规则 / 门控逻辑）**：
  1. Router：单 Provider 无备用端点时，对同一端点做 1 次退避重试；
  2. `review_file`：单文件 LLM 失败降级为空结果并记录 `review_errors`，不再拖垮整个 PR；
  3. Verifier：Critic 整体失败时 fail-closed，把候选折叠为 `needs_manual_check`；
  4. Runner：单用例异常隔离并在报告“运行健壮性”一节显式计数；
  5. CLI 报告新增“审查不完整”提示。
- **数据完整性**：留出集文件未改动（哈希仍为 `f85567db…`）。中断那次运行没有产出汇总；日志里能看到部分用例的单行 TP/FP，这些信息**未被用于任何修改**。留出集从头完整重跑，判定只以重跑结果为准。

## 8. 判定结果（重跑完成，0 个用例级异常，0 次降级）

按第 4 节预注册规则（3 次重复合并，严格口径）：

| 条件 | `hybrid_cross_model` | `gated` | 结果 |
| :--- | :---: | :---: | :---: |
| 1. 干净 PR 误报严格下降 | 2 | 2 | ✗ |
| 2. 合并 TP ≥ 未门控 − 1 | 20 | 19 | ✓ |
| 3. 无系统性漏检 | `hb03` 漏 1/3 | `hb03` 漏 2/3 | ✓ |

**结论：拒绝 Trigger Gate。** 门控代码随后已从仓库移除（见第 9 节）。本留出集已用完，后续任何改动需要新的留出集。

### 事后观察（只用于规划下一步，不改变本次判定）

- 三个变体唯一的干净 PR 误报都来自 `ho_clean_03_atomic_write`：`mkstemp` 以 0600 创建临时文件，`os.replace` 后报告文件权限从 umask 默认值变为 0600。**这条告警在技术上成立，是我编写留出集时没有预料到的行为**。按锁定的标注仍计为 FP；若视为标注错误，三个变体的干净 PR 误报率都是 0%。
- `hybrid_cross_model` / `gated` 的主要误报来源是**同一根因跨文件重复报告**：可变默认参数在定义处（`tagging.py`）和调用处（`tag_api.py`）各报一次，3/3 次运行都出现；`hybrid_full` 0/3。现有去重键是 `(file, line, category)`，无法合并跨文件同根因告警 —— 对应 ROADMAP Phase 2.1“语义聚类去重”。
- 门控确实折叠掉了不可达的 `job_id` 路径穿越告警（调用方只传 `int` + 日期），但同时多漏了一次 TOCTOU。

## 9. 门控代码已移除（实验存档）

判定拒绝后，Trigger Gate 的代码已从仓库删除：包括配置开关 `enable_trigger_gate` / `ENABLE_TRIGGER_GATE`、`graph.py` 中的门控逻辑与参数、评测变体 `hybrid_cross_model_gated` 及其单元测试。原因：它没有达到目的，而保留它会让 4 个核验函数多一个参数、6 处 Prompt 多一个改写钩子，还可能让人误以为打开会有改善。

结果文件 `holdout_repeats.json` / `dev_gate_repeats.json` 中的 `hybrid_cross_model_gated` 数据保留，但该变体**已无法重跑**。如需重新实验，按下面的设计重写即可（约 100 行）。

### 设计摘要

- **触发方式**：开启后，向 Mode A、Mode B 双席位、Tie-breaker 以及各自的重试 Prompt 统一追加下面的规则 5，并在裁决 JSON 中新增必填字段 `trigger_class`。
- **判定逻辑**：`trigger_class ∈ {extreme_boundary, speculative}` 的 `keep` 裁决不算有效保留，强制 `tier='nit'` 折叠（不删除）；其余三类按原逻辑处理。Mode B 中某一席位被门控时视为分歧，交给 Tie-breaker。
- **为什么失败**：分类由 Critic 模型给自己的告警打标签，打得过宽。留出集上外露告警的标签只出现 `normal_usage` / `untrusted_input` / `runtime_fault` 三类，被拦截的两类基本没被用上。

### 规则原文

```text
5. **触发条件分级 (`trigger_class`，必填)**：对每条候选给出触发它所需的现实条件：
   - `normal_usage`：正常调用参数或常规数据即可触发；
   - `runtime_fault`：生产运行中常见的故障即可触发（网络超时/中断、并发交错、依赖失败、硬件或传感器异常）；
   - `untrusted_input`：外部或不可信方可控制的输入即可触发（包括刻意构造的恶意值）；
   - `extreme_boundary`：只有病态/极端取值或罕见输入才能触发，且这些输入既不在现有调用方的用法中、也无证据来自不可信方；
   - `speculative`：依赖代码与上下文中不存在的假设。
   仅前三类可判为 `tier='blocking'|'non_blocking'`；后两类即使成立也只能标为 `tier='nit'`。
```

JSON 字段：`"trigger_class": "normal_usage|runtime_fault|untrusted_input|extreme_boundary|speculative"`
