# Phase 1 评测校准报告（去过拟合 + 重复评测 + Ground Truth 裁决）

> 本文档取代此前“`hybrid_cross_model` Precision/F1 = 100%”的结论。那一版数字来自**针对评测集 Badcase 写进 Critic Prompt 的专用规则**，属于评测泄漏，不应引用。

## 1. 做了哪些校准

| 步骤 | 内容 | 产物 |
| :--- | :--- | :--- |
| 去泄漏 | 删除 Prompt 中所有点名评测集函数/变量的示例（如 `recv(4096)`、`subprocess.run` 顺带 timeout、`_connect` stub、`dict[str, float]`）；删除风险分级里与用例文件名绑定的路径/特征词（`order_service`、`ci_runner`、`balances[`、`base_dir`、`order by {`、`500hz`），只保留通用工程准则 | [graph.py](../src/code_review_agent/agent/graph.py)、[config.py](../src/code_review_agent/config.py)、[risk_classifier.py](../src/code_review_agent/agent/risk_classifier.py) |
| 重复评测 | 新增 `--repeats` / `--variants`，同一配置跑 3 次，报告均值 ± 标准差与合并（pooled）统计 | [eval_repeats.md](eval_repeats.md) |
| 打分器修正 | 期望 Bug 与告警改为“全局最高关键词命中优先”的一对一分配（原先首个松散命中会抢占，导致把真正的 swallow 告警误判为 FP） | [runner.py](../src/code_review_agent/eval/runner.py) |
| GT 裁决 | 新增 `acceptable_findings`（中性：不计 TP 也不计 FP），只对 4 个 Bug PR 生效，每条都引用**评测前已存在**的团队规范；`--rescore` 对已保存结果离线重打分（不发新请求，避免挑选有利 run），严格口径与裁决口径并列 | [eval_adjudicated.md](eval_adjudicated.md) |

### 裁决规则（所有变体一视同仁）
一条未匹配 GT 的告警判为 acceptable，当且仅当：
1. 出现在 **Bug PR** 上（干净 PR 上任何告警永远计 FP）；
2. 是与已匹配缺陷**不同的独立根因**（同一根因拆成两条仍计 FP）；
3. 该根因已被 **GT 描述本身**列出，或被 `knowledge_base/`、`skills/`（提交于 `5c856dd`，2026-12-02，早于本轮评测）明确要求。

仅 4 条：`bug_01` float 金额、`bug_02` 单次 `recv` 不完整报文、`bug_05` 子进程无超时、`bug_08` 传感器 NaN 校验。

## 2. 结果（3 次重复合并，16 PR × 3 = 33 个期望 Bug / 21 个干净 PR 样本）

| 变体 | Recall | Precision（严格） | Precision（裁决） | F1（严格） | F1（裁决） | Clean FPR | 平均 Token/PR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `hybrid_full`（v0.1 同模型基线） | 90.9%（30/33） | 81.1% | 93.8% | 85.7% | 92.3% | 0.0% | 6803 ± 1086 |
| `hybrid_cross_model`（Phase 1） | **100%（33/33）** | 82.5% | 94.3% | **90.4%** | **97.1%** | **9.5%（2/21）** | 6303 ± 149 |

单次运行精度波动范围：两个变体都是 Precision 76.9%~91.7%（严格口径），标准差约 8pp —— 16 个用例下单条 FP 就能带来约 6pp 的摆动。

## 3. 如实解读

1. **Phase 1 稳定的收益是召回，不是精度。** `hybrid_full` 在 3/3 次运行中都漏掉 `bug_07`（`__aenter__` 中途失败未回滚导致连接泄漏）；`hybrid_cross_model` 3/3 次都检出。去泄漏后，两者的精度差距只有 +1.4pp（严格）/ +0.5pp（裁决），**在噪声范围内，不能宣称精度提升**。
2. **严格口径下多数“误报”其实是 GT 不完整。** 两个变体各有 7 条严格 FP，其中 5 条是系统在执行仓库自带的团队规范（如 `skills/reliability_and_io.md` 的 BAD 示例就是 `sock.recv(4096).decode()`）。这是标注问题，不是模型问题。
3. **出现了一个真实的回归：干净 PR 误报。** `hybrid_cross_model` 在干净 PR 上报了 2 条（3 次运行中各出现 1 次）：`clean_02` 的 `str.isalnum()` 接受非 ASCII、`clean_07` 的浮点累加溢出为 `inf`。两条技术上都成立，但属于边界情况，按标注计为 FP。二者都是 `medium` 严重度，走的是 Mode A 单 Critic 路径 —— 说明 Mode A 对“无具体触发路径的契约边界问题”放行偏宽。
4. **至少一条残余 FP 是事实错误。** 首轮单次运行中 `bug_07` 的附加告警声称 `AsyncExitStack` 在 `aclose()` 后再 push 会抛 `RuntimeError`，已本地验证为**错误**（可正常复用）。
5. **当前并不是真正的异构验证。** `.env` 只配了 `deepseek-flash`，Router 走的是同源降级（报告里有 `homogenous_fallback` 标记）。双席位 + Tie-breaker 的结构已经跑通，但“跨模型家族去偏”的效果尚未被测量。

## 4. Phase 1 DoD 对照（以 3 次重复合并为准）

| DoD 条目 | 严格口径 | 裁决口径 | 结论 |
| :--- | :---: | :---: | :--- |
| Precision ≥ 85% | 82.5% ✗ | 94.3% ✓ | 取决于是否接受 GT 裁决 |
| F1 ≥ 90% | 90.4% ✓（勉强） | 97.1% ✓ | 达成 |
| Bug Recall 保持 100% | 100% ✓ | 100% ✓ | 达成（基线只有 90.9%） |
| Clean PR FPR 保持 0% | 9.5% ✗ | 9.5% ✗ | **未达成** |
| 增量 Token ≤ +25% | −7.4% ✓ | — | 达成 |
| 单 Provider 故障自动降级单测 | 通过 ✓ | — | 达成 |
| 新增 2 个大文件 + 2 个 `pre_existing` 用例 | 已加入且通过 ✓ | — | 达成 |
| 报告稳定输出 `risk_tier` 等 4 个字段 | ✓ | — | 达成 |

## 6. 留出集验证（15 个新 PR，评测前哈希锁定，3 次重复）

协议、偏差对冲与预注册判定规则见 [HOLDOUT_PROTOCOL.md](HOLDOUT_PROTOCOL.md)，原始结果见 [holdout_repeats.md](holdout_repeats.md)、[holdout_adjudicated.md](holdout_adjudicated.md)。

| 变体 | Recall | Precision 严格 → 裁决 | F1 严格 → 裁决 | Clean FPR |
| :--- | :---: | :---: | :---: | :---: |
| `hybrid_full`（v0.1） | 85.7%（18/21） | 64.3% → 72.0% | 73.5% → 78.3% | 8.3%（2/24） |
| `hybrid_cross_model`（Phase 1） | **95.2%（20/21）** | 66.7% → 69.0% | 78.4% → 80.0% | 8.3%（2/24） |
| `hybrid_cross_model_gated`（已移除） | 90.5%（19/21） | 67.9% → 70.4% | 77.6% → 79.2% | 8.3%（2/24） |

**在新数据上能确认的结论：**
1. **召回优势可以泛化**：开发集上基线 3/3 漏掉 `bug_07`，留出集上基线 3/3 漏掉 TOCTOU；Phase 1 分别只漏 0/3 和 1/3。
2. **精度没有优势**：三个变体的精度差异在噪声范围内，基线的裁决口径精度甚至最高。开发集上约 82%（严格）的精度在新数据上降到约 2/3，说明开发集数字偏乐观。
3. **干净 PR 误报不是 Phase 1 的回归**：三个变体都是 2/24，而且都来自同一个用例，那条告警技术上成立（见协议第 8 节）。
4. **Trigger Gate 被拒绝，代码已移除**：靠 Critic 给自己的告警打触发条件标签来过滤，在当前模型上无效（标签打得过宽）。设计与规则原文存档于 [HOLDOUT_PROTOCOL.md](HOLDOUT_PROTOCOL.md) 第 9 节。
5. **新暴露的主要噪声**：同一根因在定义处和调用处各报一次（Phase 1 在 3/3 次运行中都出现，基线 0/3）。

**留出集上的 Phase 1 DoD**：Precision ≥ 85% ✗、F1 ≥ 90% ✗、Recall 100% ✗（95.2%）、Clean FPR 0% ✗（8.3%）。**在新数据上 Phase 1 的精度相关 DoD 没有达成。**

## 7. 建议的下一步（按优先级）

1. **跨文件同根因去重**（ROADMAP Phase 2.1）：这是留出集上 Phase 1 误报的头号来源。修复必须只在开发集上设计。
2. **新建留出集 v2**：当前留出集已用于一次判定，后续改动需要新数据才能宣称泛化效果。同时修订编写流程：每个干净 PR 至少由另一方复核，避免 `ho_clean_03` 这种标注失误。
3. **接入真正的第二模型家族**（配置 `CRITIC_PRIMARY_*`），测量异构审验相对同源降级的真实增益。
4. **修订 GT**：把 acceptable 中确属独立缺陷的条目正式升级为 `expected_bugs`，并在所有变体上重跑。

## 8. 复现命令

```bash
cd code-review-agent
# 全量 4-Way 单次评测
uv run python -m code_review_agent.eval.runner --llm-judge
# 指定变体重复 3 次（均值 ± 标准差）
uv run python -m code_review_agent.eval.runner --llm-judge --variants hybrid_full,hybrid_cross_model --repeats 3
# 对已保存结果离线重打分（严格 vs 裁决，不调用 LLM）
uv run python -m code_review_agent.eval.runner --rescore
# 留出集（哈希锁定，被改动时拒绝运行）；注意：本留出集已用于一次判定，gated 变体代码已移除
uv run python -m code_review_agent.eval.runner --llm-judge --dataset eval/holdout.json \
  --variants hybrid_full,hybrid_cross_model --repeats 3 \
  --repeats-md eval/holdout_repeats.md --repeats-json eval/holdout_repeats.json
```
