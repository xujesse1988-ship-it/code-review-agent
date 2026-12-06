# Code Review Agent 演进路线图（v0.5 · 按上线阶段组织）

> **目标架构**：[ARCHITECTURE.md](ARCHITECTURE.md)（v0.5，已确认采用）
> **组织原则**：按 [ARCHITECTURE.md §14](ARCHITECTURE.md#14-上线计划) 的上线阶段（**S0 → S4**）推进，而不是按功能模块堆叠；每个阶段的退出标准都基于**真实 PR 数据**，而非合成用例或 Mock 结果。

---

## 1. v0.4 历史基线状态

原 v0.4 路线图（归档见 [docs/archive/ROADMAP_v0.4.md](docs/archive/ROADMAP_v0.4.md)，原架构见 [docs/archive/ARCHITECTURE_v0.4.md](docs/archive/ARCHITECTURE_v0.4.md)）已完成代码实现与合成/Mock 验证，但尚未经过真实 PR 线上验证。按 v0.5 §16 统一更新状态如下：

| 原阶段 | 原主题 | 现状态 | v0.5 处置方向 |
| :--- | :--- | :--- | :--- |
| **Phase 1** | 多模型路由、异构审验、风险分级、PR Explainer | 已实现，待线上验证 | 模型角色收敛为 3 个；异构降为实验项；风险分级简化为预算旋钮 |
| **Phase 2** | 双 Hunter、安全专审、跨文件合成、静态前置、C++ | 已实现，待线上验证 | 改为全 PR 按关注点分工；第三方静态工具迁入隔离 job；双 Hunter 降为实验项 |
| **Phase 3** | 行内评论、门禁阻断、稳定指纹、增量消警、本地 Hook | 已实现，待线上验证 | 用线程对账替代稳定指纹状态机；阻断权按证据层级逐步放开；本地 Hook 与 PR 状态解耦 |
| **Phase 4** | 仓库规则、负样本硬抑制、自动飞轮、自适应调优 | 已实现，待线上验证 | 移除自动路由与自动调参；负样本改为人工审核指导；飞轮改为收集与提案 PR |

---

## 2. 上线阶段总览（S0–S4）

| 阶段 | 状态 | 对开发者可见性 / 权限边界 | 核心目标 | 退出条件（均基于真实数据） |
| :--- | :---: | :--- | :--- | :--- |
| **S0 离线验证** | 🚧 进行中：数据集与最小核心已完成，待跑真实评测 | 离线运行，不触达任何 PR | 建真实 PR 评测集；实现 v0.5 最小核心；跑完关键架构消融 | 真实 PR 集（含封存留出集）精确率与召回率达标（附置信区间）；完成 §17 #1/#2 拍板 |
| **S1 影子运行**（2–4 周） | ⏳ 待开始 | 真实 PR 上自动运行，**不发布评论、不阻断** | 接入隔离静态扫描与风险预算；人工抽样标注摸清基线 | 噪声、p95 时延与单 PR 成本在预算内；确定 S2 指标基线与所有 TBD 阈值 |
| **S2 建议模式** | ⏳ 待开始 | 发布行内评论与单条 Summary，**不阻断合并** | 落地线程对账、增量范围控制、`/dismiss` 与本地 Hook | 告警修复率（采纳率）、人工抽样真阳性率与开发者反馈达标 |
| **S3 有限阻断** | ⏳ 待开始 | 仅 **T1**（可选 **T3 安全类**）阻断；配一键关闭开关 | 落地证据分级门禁、安全两人原则、未审查结论与 Fork PR 策略 | 阻断误判率低于门槛；无门禁绕过或误卡死事故 |
| **S4 扩展** | ⏳ 待开始 | 多仓库、多语言逐步推广 | 按仓库准入扩展；评估“提案 PR”反馈回路、T2 沙箱与高保障模式 | 按仓库逐个评估达标 |

---

## 3. 分阶段实施计划

### S0：离线验证（当前优先）

> **阶段目标**：用真实历史 PR 建立可信评测基线，只实现离线评测必需的 v0.5 最小核心，通过消融实验决定哪些组件准入，避免再次盲目堆叠功能。

#### S0 进度（2026-12-06）

| 项 | 状态 | 说明 |
| :--- | :---: | :--- |
| 3.0 前置拍板 | ✅ | 试点语言与基准模型配置已定 |
| 3.1 真实 PR 数据集 + 封存留出集 | ✅ | [eval/real_prs/](eval/real_prs/DATASET_MANIFEST.md)：开发集 73（Bug 36 / Clean 37），留出集 35（Bug 17 / Clean 18），`holdout.lock` 已锁定 |
| 3.1 v0.4 真实 PR 基线 | ⏳ 未跑 | 后端 `v04_phase4` 已注册，尚未用真实模型运行 |
| 3.2 v0.5 最小可评测核心 | ✅ | 已实现于 [agent/v05/](src/code_review_agent/agent/v05/)，与 v0.4 并存作对照 |
| 3.3 核心消融 | ⏳ 未跑 | 对照变体已注册到 [real_pr_runner.py](src/code_review_agent/eval/real_pr_runner.py)，无真实结果 |
| §17 #1 / #2 拍板 | ⏳ 待消融数据 | — |

**剩余工作（按顺序）**：
1. **环境与冒烟**：在 `.env` 配置 `kimi` / `deepseek` Key；用 [real_pr_collector.py](src/code_review_agent/eval/real_pr_collector.py) 克隆仓库缓存到 `eval/real_prs/repos/`（或 `--local-repo` 指定）；开发集 `--limit 5` 冒烟，测单 PR Token、耗时与错误，估算全量成本。
2. **开发集全量对照**（多次重复，按配对用例集比较）：先跑 `v04_phase4`、`v05_concerns_same`、`v05_generalist_same`、`v05_concerns_hetero`，覆盖 D1、§17 #2、§17 #1；`v05_concerns_same_nowarmup` 仅用于前缀缓存成本对照，可抽子集、单次运行。
3. **人工裁决**：处理 `adjudication_queue.json`（未命中已知标签的额外告警，裁决后才计入精确率）；抽样 `rejected_audit_pool.json`（验证者驳回与降为 T4 的候选），量化错误驳回率。可与第 2 步并行。
4. **书面确定 S0 门槛**：在看过开发集结果之后、启用留出集**之前**，写定精确率/召回率门槛，避免事后定标准。
5. **留出集一次性评测**：只运行一次；随后完成 §17 #1 / #2 书面拍板，确定 S1 默认配置。

> **样本量提示**：开发集 Bug PR 仅 36 个、留出集 17 个，召回率置信区间较宽，变体之间的差异可能不显著。如需扩充样本，必须在启用留出集之前完成，否则按 [§12.1](ARCHITECTURE.md#121-数据集) 需重建留出集。

#### 3.0 前置拍板（已确定）
- **试点目标与首发语言**：公开开源 **Python** 仓库的近期 PR（优先选取模型知识截止日期之后的 PR，按 [§12.1](ARCHITECTURE.md#121-数据集) 避免数据污染；先聚焦 Python，暂不铺多语言）。
- **S0 基准模型配置**（固定版本用于可复现评测）：
  - `reviewer` / `verifier`（主力强模型，默认同强模型独立验证）：`k3.1-pro`（`kimi`）；
  - `light`（去重、摘要等轻量任务）：`deepseek-flash`（`deepseek`）；
  - 异构验证消融对照组（验证 D4 / [§17 #1](ARCHITECTURE.md#17-待决问题)）：`verifier` 切为 `deepseek-v4-pro`（`deepseek`）。

#### 3.1 构建真实 PR 数据集并跑出 v0.4 基线（数据集 ✅ / v0.4 基线 ⏳）
- 从真实历史提交的 `bugfix` / `revert` 回溯引入缺陷的 PR，搭配随机抽样的干净 PR（初始目标 `≥ 100` 个，可先用首批 30–50 个跑通评测与抽样裁定流程）。
- 一次性构建并封存独立的**留出集**，制定隔离规则（编写检查清单与规则的人不接触留出集，见 [§12.1](ARCHITECTURE.md#121-数据集)）。
- 复用现有 [runner.py](src/code_review_agent/eval/runner.py) 底座，先用**现行 v0.4 代码**在真实 PR 集上跑出基线成绩（召回、人工抽样精确率、每 PR 评论数、Token、耗时），区分管线单测（允许假模型）与效果评测（必须真实模型与真实 PR）。

#### 3.2 实现 v0.5 最小可评测核心（✅ 已完成）
仅改造离线审查主链路，**暂不动 GitHub 发布、线程对账、阻断门禁与数据飞轮**。v0.5 流水线实现于 [agent/v05/](src/code_review_agent/agent/v05/)，S0 期间与 v0.4 的 [graph.py](src/code_review_agent/agent/graph.py) 并存，以便在同一批 PR 上跑对照；消融拍板后再下线 v0.4 外层编排：
1. **收敛模型角色**（[router.py](src/code_review_agent/llm/router.py)、[config.py](src/code_review_agent/config.py)）：
   - 从 6 个角色收敛为 `reviewer` / `verifier` / `light` 3 个；
   - 默认 `reviewer` 与 `verifier` 使用同一强模型（独立上下文），保留异构配置开关用于消融。
2. **`asyncio` 流水线骨架与新 Finding 契约**（替代 [graph.py](src/code_review_agent/agent/graph.py) 外层 LangGraph）：
   - 按 [§4.2](ARCHITECTURE.md#42-编排方式) 定义阶段契约，实现普通 `asyncio` 编排；
   - 按 [§7.1](ARCHITECTURE.md#71-finding候选--已验证) 落地结构化 Finding（强制包含 `evidence`、`trigger_scenario`、`verification`、`evidence_tier`）。
3. **上下文装配**（复用 [git_server.py](src/code_review_agent/mcp_servers/git_server.py)、[code_intel_server.py](src/code_review_agent/mcp_servers/code_intel_server.py)）：
   - 装配 PR 意图、全 PR diff、改动函数完整函数体、1 跳调用方/被调方、受信任基线仓库规则（规模小时直接放上下文）；
   - 按 [§3.3](ARCHITECTURE.md#33-主要威胁与设计对策) 对不可信输入统一定界，并按 [§6.2](ARCHITECTURE.md#62-上下文装配) 固定 Prompt Prefix Caching 布局；
   - 超预算时按模块分片并附 PR 级“变更签名清单”，不支持语言显式列入“未审查”清单。
4. **全 PR 关注点审查者 + 简化去重 + 独立验证者**：
   - 实现 4 个关注点审查者（正确性、安全、并发与资源、接口契约）以及 1 个“通用强模型 + 结构化清单”对照变体；缺证据或 `trigger_scenario` 的候选降为 T4 并记录（不静默丢弃）；
   - 去重简化为位置/符号粗分组 + `light` 模型一次判定（改造 [semantic_dedup.py](src/code_review_agent/agent/semantic_dedup.py)）；
   - 单个独立验证者：仅接收候选结论、`trigger_scenario`、客观证据与代码（不传审查者推理过程），尝试证伪并输出 `confirmed` / `refuted` / `uncertain` 与 T3/T4；失败/超时一律记 `uncertain`。
5. **观测指标补齐**（[tracer.py](src/code_review_agent/observability/tracer.py)）：
   - 记录运行覆盖率、Token/花费/耗时、被降为 T4 的候选数、验证者驳回率，并把被驳回候选写入抽样审计池。

#### 3.3 核心消融实验与拍板（⏳ 变体已就绪，待运行）
在真实 PR 数据集上多次重复运行（报告均值与置信区间，[§12.2](ARCHITECTURE.md#122-实验方法)）：
- **D1 校验**：v0.5 全 PR 按关注点 vs v0.4 按文件派发；
- **待决问题 #2**：4 个关注点审查者 vs 1 个通用强模型（带结构化清单）看全 PR；
- **D4 / 待决问题 #1**：同强模型独立验证 vs 异构模型验证；
- **成本验证**：Prompt Prefix Caching 实际命中率与成本/首字延迟收益；
- **误杀审计**：跨关注点抽样被验证者驳回及因缺 `trigger_scenario` 降为 T4 的候选，量化错误驳回率与召回损失。

#### S0 明确不做
- 不改 GitHub 评论发布、线程对账、`/dismiss`、阻断 Check Run、Fork PR 触发；
- 不接隔离静态工具 job、不做数据飞轮与负样本库、不做 T2 沙箱。

#### S0 退出条件
- 在真实 PR 开发集与**首次启用的留出集**上，精确率与召回率达到约定门槛（附置信区间）；
- 完成“多关注点 vs 单通用审查者”与“同模型 vs 异构验证”的书面拍板，确定 S1 默认配置。

---

### S1：影子运行（2–4 周，不发布评论）

> **阶段目标**：接入真实 PR 流量但保持对开发者零打扰，跑通安全隔离边界与预算降级，通过人工抽样获得真实环境的精确、召回、噪声和成本基线。

#### 实施内容
1. **静态分析隔离与既有 CI SARIF 消费**（[§3.3](ARCHITECTURE.md#33-主要威胁与设计对策)、[§4.2](ARCHITECTURE.md#42-编排方式)、[§6.2](ARCHITECTURE.md#62-上下文装配)）：
   - 审查进程内的 [static_analysis_server.py](src/code_review_agent/mcp_servers/static_analysis_server.py) 收敛为只读 artifact/SARIF 与运行内置无插件规则；
   - 所有第三方静态工具（ruff / mypy / bandit / cppcheck / clang-tidy 等）统一迁至不持有模型 Key 与写权限 `GITHUB_TOKEN` 的独立隔离 job；
   - 优先消费仓库既有 CI 产出的 SARIF，严格校验产出 run 的 `head_sha`（区分 merge commit SHA），仅白名单高精度规则进入 T1 候选。
2. **风险预算与覆盖记录**（改造 [risk_classifier.py](src/code_review_agent/agent/risk_classifier.py)）：
   - 改为初始预算旋钮（低/中/高）+ 按改动信号启用关注点（正确性常开，召回优先）+ 审查中动态升级；按路径段/glob 匹配；与审批人数彻底解耦；
   - 记录已审/未审区域与覆盖欠账（[§7.3](ARCHITECTURE.md#73-运行记录)），实现超预算按顺序降级并在摘要标注实际覆盖范围。
3. **CI 影子挂载与安全运行边界**（改造 `.github/workflows/ai-code-review.yml`）：
   - Agent 始终从受信任 ref 运行；规则文件与 workflow 受 CODEOWNERS 保护；
   - 同一 PR 审查串行；缺凭证、超时、模型失败均显式输出“未审查/部分审查”，禁止任何 Mock 结果（[§9](ARCHITECTURE.md#9-失败处理与降级)）；
   - 将运行记录与候选输出写入 artifact/内部日志，**不向 PR 发表评论或影响合并**。
4. **人工抽样标注与基线校准**（[§13](ARCHITECTURE.md#13-指标slo-与预算)）：
   - 持续 2–4 周收集真实 PR 影子结果，人工抽样裁定真阳性率、已放行 PR 漏报率、跳过关注点导致的漏报率；
   - 基于真实数据敲定 [ARCHITECTURE.md](ARCHITECTURE.md) 中全部 `TBD` 参数：单 PR p95 时延、单 PR 成本预算、评论上限（初始建议 5–8）、精确率/召回率与 S2/S3 退出门槛。

#### S1 退出条件
- 连续 2–4 周影子运行稳定，噪声、p95 时延与单 PR 成本（按每次 push 全 PR diff 前缀计费）落入校准后预算；
- 所有 `TBD` 指标基线与门槛已定稿；隔离静态扫描链路无凭证泄露风险。

---

### S2：建议模式（发布评论，不阻断）

> **阶段目标**：开始面向开发者发布审查意见，用线程对账替代旧版指纹状态机，验证真实研发工作流下的体验与采纳率。

#### 实施内容
1. **GitHub 行内评论与单条 Summary**（改造 [github_pr.py](src/code_review_agent/integrations/github_pr.py)）：
   - 实施评论上限（按“层级 → 严重度 → 置信度”排序，其余入 Summary 折叠区）；
   - 锚点优先挂 diff hunk 变更行，未改动调用方作为正文代码链接，挂不上时降级到 Summary；
   - 在 bot 评论正文写入 finding 快照（[§7.2](ARCHITECTURE.md#72-线程记录)），Check Run 固定不阻断，只展示摘要与覆盖状态。
2. **线程对账替代稳定指纹**（下线 [lifecycle.py](src/code_review_agent/agent/lifecycle.py) 指纹状态机，[§6.8](ARCHITECTURE.md#68-线程对账)、[§8](ARCHITECTURE.md#8-状态与持久化)）：
   - 以 GitHub 评论线程作为唯一身份和状态，不另建阻断账本；缓存（`last_reviewed_sha`、覆盖记录/欠账）放 Check Run `output` 或 CI artifact，丢失安全回退全量重审；
   - `synchronize` push 保留全 PR diff 基座并高亮新增变更，仅对本次影响区（含未覆盖欠账区）发布新行内评论，已审区域新冒出的非 T1/非安全阻断项折叠入 Summary；
   - 分级对账模型：普通线程由 `light` 对账，T1 只能由确定性重跑关闭，T3 阻断级/安全类由 `verifier` 复核；
   - 人工关闭的线程不重开、不再对账，在 Summary 留痕；发布前与未解决/人工关闭/已豁免线程去重。
3. **结构化 `/dismiss` 指令**（[§6.1](ARCHITECTURE.md#61-触发与模式)、[§11.1](ARCHITECTURE.md#111-信号)）：
   - 评论指令独立于审查队列运行，支持结构化理由（误报 / 接受风险 / 延期修复 / 其他）+ 自由文本，只更新线程与重算 Check。
4. **开发期本地接入**（改造 [cli.py](src/code_review_agent/cli.py)、[scripts/install-hooks.sh](scripts/install-hooks.sh)、[.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)）：
   - `pre-commit` 只跑秒级确定性检查；`pre-push` 默认只提示不阻断；
   - Claude Code Stop hook 与 PR 线程解耦，仅保留按 `session_id` 存放的本地会话级临时状态用于 `MAX_REVIEW_FIX_ROUNDS = 3` 轮次熔断（[§6.9](ARCHITECTURE.md#69-开发期接入)）。

#### S2 退出条件
- 告警被代码提交实际修复的比例（采纳率）、人工抽样真阳性率及开发者满意度反馈达到 S1 设定的目标值；
- 多 commit 演进用例与线上观测中，误消警率、重复评论率处于可接受区间。

---

### S3：有限阻断（按证据层级授权门禁）

> **阶段目标**：仅对高确定性证据授予合并阻断权，补齐门禁完整性与防误卡死机制，保留人工最终裁决与一键逃生通道。

#### 实施内容
1. **证据分级阻断与一键开关**（[§6.7](ARCHITECTURE.md#67-证据分级与发布策略)）：
   - Check 状态每次从 GitHub 线程现状重算（不依赖缓存）：默认仅 **T1**（白名单高精度规则 + 既有 CI SARIF）可阻断，仓库可按需配置将 **T3 安全类** 加入阻断；
   - 开启 T1 阻断的仓库在 SARIF 到达前 Check 保持 `in_progress`，由 `workflow_run` 完成事件触发无 LLM 的 T1 补评，超时/失败按“部分未审查”处理；
   - 阻断项不受评论上限限制，行内挂不上时改用文件级评论（保证有线程）；
   - 提供仓库级**一键关闭阻断开关**，并建议关闭 Branch Protection 的“合并前必须解决所有对话”。
2. **阻断级安全问题两人原则**（[§3.3](ARCHITECTURE.md#33-主要威胁与设计对策)、[§6.8](ARCHITECTURE.md#68-线程对账)）：
   - 通过线程 `resolvedBy` 识别作者自行关闭：不重开线程，Summary 标出并请求安全 CODEOWNERS，Check 保持 `failure`，直到非作者有权限成员确认或对账确认修复；
   - `/dismiss` 校验操作人具备仓库 `write`/`maintain` 权限或属于安全 CODEOWNERS（不仅校验 `commenter != author`）。
3. **未审查结论策略与 Fork PR 审查定型**（[§6.7](ARCHITECTURE.md#67-证据分级与发布策略)、[§17 #3](ARCHITECTURE.md#17-待决问题)）：
   - 普通仓库未审查输出 `neutral`；高安全仓库实测 `action_required` / `failure` 在 Branch Protection 下的阻断与授权放行流程；
   - 落地 Fork PR 维护者加标签触发审查，并落实审查工具仅可读仓库目录内文件的隔离约束。

#### S3 退出条件
- 阻断误判率低于 S1/S2 设定的门槛；
- 门禁一键关闭、SARIF 补评、两人原则与 Fork PR 流程均通过真实仓库演练。

---

### S4：扩展与按需演进

> **阶段目标**：在单一试点仓库验证闭环并稳定运行后，按证据和业务诉求逐步横向扩展与引入重型能力。

#### 实施内容
1. **多仓库与多语言扩展**：按仓库逐个走轻量化 S1→S2→S3 评估准入，按实际需求排定新增语言优先级（[§17 #5](ARCHITECTURE.md#17-待决问题)）。
2. **组织记忆与“只收集 + 提案 PR”学习回路**（改造 [feedback/](src/code_review_agent/feedback/)、[rag/knowledge_base.py](src/code_review_agent/rag/knowledge_base.py)）：
   - 团队知识规模超阈值后再引入检索，否则直接放入上下文（[§10](ARCHITECTURE.md#10-组织记忆)）；
   - 负样本仅通过人工审核的 PR 进入，必须限定作用域并设过期/复审日期，只作为验证者参考指导，且不适用于 T1/T2 与阻断级安全类；
   - 收集线程结局、`/dismiss` 理由与人工归因后的 revert/事故，只产出供人审核的提案 PR（负样本、检查清单、规则建议、新评测用例）；明确**不做自动路由调参、不做自动阈值调整、不直写评测集/留出集**（[§11.4](ARCHITECTURE.md#114-明确不做的事)）。
3. **高成本/高保障能力按需评估**（均不阻塞 S0–S3）：
   - **T2 可执行证据沙箱**（[§17 #4](ARCHITECTURE.md#17-待决问题)）：评估安全隔离、依赖复现与成本；
   - **高保障独立 GitHub App 模式**（[§17 #7](ARCHITECTURE.md#17-待决问题)）：仅在确有强合规审计诉求时评估；
   - **A/B 分流模型路由实验**（[§11.4](ARCHITECTURE.md#114-明确不做的事)）：具备随机分流能力后再评估模型对比。

---

## 4. v0.4 → v0.5 模块迁移阶段映射

| 模块 | S0 离线验证 | S1 影子运行 | S2 建议模式 | S3 有限阻断 | S4 扩展 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `eval/` 与 `src/.../eval/runner.py` | 建真实 PR 集 + 封存留出集 + 跑 v0.4 基线与消融 | 影子抽样标注脚本 | 线上采纳率追踪 | 阻断误判率追踪 | 提案 PR 补充开发集 |
| `src/.../llm/router.py` & `config.py` | 收敛为 3 角色，移除自适应路由 | 接入预算上限与失败降级 | 保持 | 保持 | 有 A/B 分流后再评估路由实验 |
| `src/.../agent/graph.py` | 替换为 `asyncio` 流水线 + 全 PR 关注点审查 + 单独立验证 | 接入动态升级与覆盖记录 | 接入增量影响区与线程对账 | 保持 | 保持 |
| `src/.../agent/semantic_dedup.py` | 简化为粗分组 + `light` 一次判定 | 保持 | 保持 | 保持 | 保持 |
| `src/.../agent/risk_classifier.py` | S0 暂用固定预算跑对照 | 简化为预算旋钮 + 路径段匹配 + 关注点信号 | 保持 | 保持 | 保持 |
| `src/.../mcp_servers/static_analysis_server.py` | S0 暂不依赖第三方静态工具 | 收敛为只读 artifact/SARIF + 无插件内置规则；第三方工具迁隔离 job | 保持 | T1 白名单 + SARIF 补评阻断 | 扩展新语言规则 |
| `src/.../mcp_servers/git_server.py` & `code_intel_server.py` | 直接复用（全 PR 上下文与 1 跳调用链） | 保持 | 保持 | 增加仓库目录只读路径限制 | 按需扩语言 |
| `src/.../agent/lifecycle.py` | 不动 | 不动 | 下线指纹状态机，替换为线程对账 | 保持 | 保持 |
| `src/.../integrations/github_pr.py` | 不动 | 只读写运行摘要/状态（不发评论） | 行内评论、单条 Summary、finding 快照、线程对账、`/dismiss` | 重算 Check、两人原则、未审查结论、Fork PR 标签触发 | 保持 |
| `src/.../observability/tracer.py` | 补覆盖率、预算/成本、T4 降级与驳回率 | 补跳过关注点漏报、覆盖欠账观测 | 补采纳率、人工关闭留痕观测 | 补作者自关与阻断误判观测 | 保持 |
| `src/.../skills/` & `src/.../rag/` | 规则小规模直接入上下文；清单按关注点组织 | 仅从受信任基线读取 | 保持 | 保持 | 超阈值再启检索；人工审核负样本指导 |
| `src/.../feedback/` | 不动（关闭自动飞轮） | 不动 | 采集线程结局与 `/dismiss` 信号 | 保持 | 改造为“只收集 + 提案 PR” |
