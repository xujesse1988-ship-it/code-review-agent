# Code Review Agent 优化演进 Roadmap

> 参考架构与工程理念：[Solving Code Review at Anthropic](https://claude.dev/blog/solving-code-review-at-anthropic/)（*How the Claude Code team does code review*）
>
> 核心目标：将当前的「单次 PR 静态审查 Agent」演进为**风险分层、多道防线、持续增量收敛、可量化闭环**的研发效能审查系统。

---

## 一、当前基线与演进目标

### 1.1 当前系统基线（v0.1）
依据当前 3-Way 消融评测结果（[eval/eval_report.md](eval/eval_report.md)，12 个多文件 PR）：
- **已有优势**：具备 Hybrid LangGraph 状态机、前置 `triage_files` 过滤、Tree-sitter 跨文件引用、渐进式 Skill、Hybrid RAG 与 L1/L2 Critic 降噪，已将干净 PR 误报率从 `100.0%` 压降至 `0.0%`，总误报从 `58` 条降至 `5` 条。
- **核心短板**：
  1. **审验精度与上下文**：L2 Critic 仅看到截断 3000 字符的 Diff（无法查阅跨文件证据）、单次批处理弱模型且默认 Fail-open；单文件读取硬编码 `1..400` 行；未区分本次引入与历史遗留问题。
  2. **资源与风险错配**：所有非跳过文件走同一算力预算，缺少风险分级与人工审批路由；安全审查与通用 Bug 审查混在一个 Loop 中，且缺乏 PR 级跨文件整体视图。
  3. **持续集成闭环缺失**：GitHub Actions 每次 push 全量重跑并刷屏追加评论，无行内评论、无门禁阻断、无增量审查与自动消警。
  4. **规模化与反馈飞轮缺失**：Tree-sitter 仅支持 Python 且全仓重复解析；无确定性静态工具前置层；无误报 Dismiss / 线上 Revert 反哺知识库与评测集的闭环。

### 1.2 演进目标架构

```mermaid
flowchart TD
    S(["START (PR / Push / Worktree)"]) --> INC["collect_diff (支持全量与 Commit 增量 Diff)"]
    INC --> RISK["triage_and_risk_classifier (L0/L1/L2 风险分级 + CODEOWNERS + 审批建议)"]
    RISK --> STATIC["static_preflight (可选: Ruff / Bandit / Semgrep / Cppcheck)"]
    STATIC -. "L0/L1 单模型 · L2 双异构模型并行" .-> BH["bug_hunter (按 Hunk 动态窗口 + Skill + RAG + MCP)"]
    STATIC -. "L1/L2 或敏感路径并行" .-> SEC["security_auditor (独立阻断式安全专审 Pass)"]
    STATIC --> XFILE["pr_cross_file_synthesizer (PR 级跨文件契约检查 + PR Explainer)"]
    BH --> CLUSTER["semantic_cluster_dedup (函数级结构分桶 + 跨模型语义聚类合并)"]
    SEC --> CLUSTER
    XFILE --> CLUSTER
    CLUSTER --> VER["cross_model_verifier (异构审验分离 + 高危双 Critic 投票 + 辩论式 Tie-breaker)"]
    VER --> LIFE["finding_lifecycle (跨 Commit 自动消警 + Dismiss 校验 + 轮次熔断)"]
    LIFE --> OUT(["PR Inline Review + Summary Explainer + Check Run 门禁 + Trace/Feedback"])
```

### 1.3 分阶段路线图总览

| 阶段 | 优先级 | 状态 | 主题 | 核心产出 | 预计周期 |
| :--- | :---: | :---: | :--- | :--- | :---: |
| **Phase 1** | **P0** | ✅ 已完成 | 精准度跃升、异构交叉验证与风险分级 | 多模型路由层、证据化异构审验（模式 A/B）、L0/L1/L2 Risk Classifier、PR Explainer、Hunk 动态上下文 | 1–2 周 |
| **Phase 2** | **P1** | ✅ 已完成 | 多视角/双模型专审与多语言底座 | L2 双异构并行猎杀（模式 C）+ 函数级/跨文件语义聚类、独立 Security Pass、跨文件审查、静态前置层、C++ Tree-sitter + 倒排索引 | 2–3 周 |
| **Phase 3** | **P1** | ⏳ 待推进 | 持续增量审查与 CI 门禁闭环 | Inline Comments + Check Run 阻断、Commit 增量审查与自动消警、Dismiss 指令、Auto-Fix 熔断 | 2–3 周 |
| **Phase 4** | **P2** | ⏳ 待推进 | 数据飞轮与组织记忆闭环 | 仓库级 `REVIEW_RULES.md`、误报负样本抑制、Revert 漏报回溯、业务护栏观测看板 | 持续演进 |

---

## 二、分阶段详细实施计划

---

### Phase 1（P0）：精准度跃升、异构交叉验证与风险分级

> **阶段目标**：直接解决当前 Precision 瓶颈（消除同源模型自证偏见与剩余 FP）、引入风险分级算力/审批路由、补齐人类审阅导读，并修复大文件截断硬伤。

#### 1.1 多模型路由层与异构审-验交叉机制（模式 A + 模式 B）
- **涉及模块**：新增 `src/code_review_agent/llm/router.py`，改造 `src/code_review_agent/agent/graph.py`、`src/code_review_agent/config.py`、`src/code_review_agent/observability/tracer.py`
- **实现内容**：
  1. **多 Provider `ModelRouter` 抽象与优雅降级**：
     - 解耦当前单例 `AsyncOpenAI` 客户端，支持按角色配置不同模型家族（兼容 OpenAI-compatible / OpenRouter / LiteLLM）：`hunter_primary`、`hunter_secondary`、`critic_primary`、`critic_secondary`、`tie_breaker`；
     - 启动时校验**审-验异构约束**（`hunter_primary.provider != critic_primary.provider`），若仅配置单一 Key 或某 Provider 超时/429 限流，则通过 `asyncio.gather(..., return_exceptions=True)` 自动优雅降级并在报告标注 `degraded_models`，不阻塞 CI。
  2. **模式 A — 异构审-验分离（L1+ 默认开启）**：
     - `review_file`（Hunter）使用模型 A，`verifier`（Critic）强制使用不同家族的模型 B，且仅向 Critic 传入原始 Diff、证据片段与候选结论，不透传 Hunter 的推理过程，以近似零增量成本打破同源“自证偏见”。
  3. **扩展 Finding 结构化 Schema 与消除 Critic“盲审”**：
     - 新增 `scope`: `"introduced"`（本次 Diff 引入/暴露） | `"pre_existing"`（历史遗留）、`tier`: `"blocking"` | `"non_blocking"` | `"nit"`、`evidence`（引用行号与 MCP 查到的调用方片段）；
     - 将 `review_file` 探索阶段拉取的跨文件工具证据透传给 Verifier，并为 Critic 开放受限只读 MCP 核验能力（`max_verify_steps=2`）。
  4. **模式 B — 高危告警异构仲裁面板（L1 高危项 / L2 全部）**：
     - 对 `severity == "high"` 或 `category == "security"` 的候选告警逐条独立并发交由 `critic_primary` + `critic_secondary` 两个异构模型证伪投票：
       - `2 keep` → 高共识放行；`2 drop` → 拦截；
       - `1 keep / 1 drop`（分歧）→ 将双方正反理由一并交由更强的 `tie_breaker` 模型做辩论式终裁；
     - 修复默认 Fail-open（Critic 漏输出 ID 时重试一次，仍缺失则标为 `needs_manual_check`）；L1/L2 默认折叠 `pre_existing` 与 `nit`。
  5. **按模型真实费率与共识率观测**：
     - 升级 `tracer.py`，将写死的单一均价替换为按 `model` 维度分别计费，并记录 `model_agreement_rate`、`tie_breaker_rate` 与 `provider_fallback_count`。

#### 1.2 风险分级分类器与动态路由（Risk-Based Routing）
- **涉及模块**：新增 `src/code_review_agent/agent/risk_classifier.py`，改造 `src/code_review_agent/agent/graph.py`、`src/code_review_agent/config.py`
- **实现内容**：
  1. **升级 `triage_files` 为 `triage_and_classify_risk`**：
     - 保留现有低价值文件过滤（空 Diff、纯注释、极小 `__init__.py`）；
     - 引入可配置的敏感路径规则（如 `auth/`, `billing/`, `security/`, `.github/workflows/`, 并发/存储核心、C++ 控制环路）与仓库 `CODEOWNERS` 解析；
     - 结合变更规模、敏感路径命中与可选轻量语义分类，为 PR 与文件打标 `risk_tier: L0 | L1 | L2`。
  2. **动态算力、模型组合与审批人数路由**：
     - `L0（低风险）`：单轻量模型、`max_explore_steps=0`、不启用交叉审核；输出 `recommended_human_approvals: 0`；
     - `L1（中风险）`：启用**模式 A**（异构审-验分离）+ 对 `high`/`security` 启用**模式 B**；输出 `recommended_human_approvals: 1`；
     - `L2（高风险/敏感路径）`：提升探索步数（`max_explore_steps=6`）、全量启用**模式 B**（Phase 2 叠加模式 C 与安全专审）；输出 `recommended_human_approvals: 2` 及命中的 `CODEOWNERS`。

#### 1.3 Diff Hunk 动态上下文窗口与 PR Explainer
- **涉及模块**：`src/code_review_agent/agent/graph.py`、`src/code_review_agent/mcp_servers/git_server.py`、`src/code_review_agent/cli.py`
- **实现内容**：
  1. **修复 400 行硬编码截断**：
     - 解析 unified diff 的 `@@ -a,b +c,d @@` hunk 行号区间，按改动窗口（如每个 hunk 上下各扩展 40 行，或直接对齐所属 AST 函数边界）精准拉取文件上下文，彻底解决大文件 400 行后丢失上下文的问题。
  2. **新增 PR Explainer（变更导读区块）**：
     - 复用已提取的符号与上游调用方信息，在 Markdown/JSON 报告顶部输出：
       - **改动意图摘要**（1–3 句话说明 PR 做了什么）；
       - **Blast Radius 影响面**（改动了哪些对外符号及关联上游模块）；
       - **人工审批焦点清单**（提炼 1–3 个最需人类权衡的设计/边界点）。

#### Phase 1 验收标准（DoD）
- 在 `eval/runner.py` 中新增第 4 组消融变体 `hybrid_cross_model`，运行 4-Way 评测（`--llm-judge`）：
  - 相对 `hybrid_full`（同模型），`hybrid_cross_model` 的 Precision 提升至 `≥ 85%`，F1 提升至 `≥ 90%`；
  - Bug Recall 保持 `100%`，Clean PR FPR 保持 `0%`，多模型增量 Token 成本可控（`≤ +25%`）；
- 单一 Provider 不可用/超时场景下，自动降级单测 100% 通过；
- Eval 数据集新增至少 2 个大文件（>500 行）用例与 2 个 `pre_existing` 噪声陷阱用例并通过验证；
- 报告 JSON 与 Markdown 稳定输出 `risk_tier`、`recommended_human_approvals`、`model_agreement_rate` 与 `pr_explainer`。

---

### Phase 2（P1）：多视角/双模型专审与确定性/多语言底座

> **阶段目标**：明确确定性工具与 LLM 的边界，为 L2 高风险路径引入双异构模型并行猎杀与语义聚类对齐，拆出独立安全防线与跨文件全局视角，并补齐 C/C++ 与大仓性能短板。

#### 2.1 L2 双异构并行猎杀（模式 C）+ 函数级语义聚类去重
- **涉及模块**：`src/code_review_agent/agent/graph.py`、`src/code_review_agent/llm/router.py`
- **实现内容**：
  1. **模式 C — L2 高风险路径双模型并行猎杀（Dual-Hunter Ensemble）**：
     - 仅对判定为 `L2` 的敏感文件（鉴权、资金、核心并发、C++ 实时控制环路、CI 权限）并发派发 `hunter_primary` 与 `hunter_secondary` 两个不同家族的模型独立审查，兼顾高危召回率与整体成本可控。
  2. **两级跨模型去重与融合规则（替代精确坐标去重）**：
     - **结构分桶**：复用 `code_intel` 提取的 AST 函数行号范围，将同一文件 + 同一函数内（或行号相差 `≤ 5` 行）来自不同模型的候选告警归为同一簇；
     - **语义合并**：同簇内出现 `≥2` 条候选时，由轻量模型合并指向同一根因的告警，记录 `agreed_by: [model_a, model_b]` 并汇总证据链；
     - **防误报爆炸决策**：两模型共同命中直接标记高共识提权；仅单模型独报的告警不直接放行也不直接丢弃，强制送入第三方异构 Critic（带只读 MCP 工具）严格复核，证据成立才放行。

#### 2.2 独立安全专审 Pass 与 PR 级跨文件审查
- **涉及模块**：`src/code_review_agent/agent/graph.py`、`skills/security_and_validation.md`
- **实现内容**：
  1. **独立 `security_auditor` 节点**：
     - 对 `L2` PR 或命中安全关键词/路径（I/O、子进程、网络、鉴权、反序列化、CI Workflow）的文件，与通用 `bug_hunter` 并行执行独立的 Security Review Pass；
     - 采用专用的攻击面思维 Prompt（关注污点源 → 汇聚点可达性、权限边界、密钥泄露与供应链风险），产出明确标记 `blocking_security=True`。
  2. **新增 `pr_cross_file_synthesizer` 节点**：
     - 接收全 PR 文件变更清单、接口签名 Diff 与跨文件引用摘要，专门检测单文件视角无法发现的缺陷（例如：函数签名/异常类型/返回值语义变更但调用方未适配、配置键名变更与读取代码不一致）。

#### 2.3 Shift-Left 确定性静态扫描前置层
- **涉及模块**：新增 `src/code_review_agent/mcp_servers/static_analysis_server.py`（或 `tools/static_preflight.py`），改造 `src/code_review_agent/agent/graph.py`
- **实现内容**：
  1. **接入轻量确定性扫描器**（可按环境自动探测启用，零侵入降级）：
     - Python：`ruff`（逻辑/Lint 规则）、`bandit`（常见安全反模式）、可选 `mypy`；
     - C/C++：`cppcheck` / `clang-tidy`；
     - 通用：支持直接导入外部 CI 产出的 **SARIF 报告**（如 Semgrep / CodeQL）。
  2. **分层融合策略**：
     - 静态工具命中的高确定性规则问题直接进入 Finding 列表并去重，提示 LLM 不再重复报告低级风格/基础规则问题；
     - 将中置信度静态告警作为线索注入 `review_file` / `security_auditor`，由 LLM 顺着跨文件调用链判断是否真可达。

#### 2.4 Code-Intel MCP 多语言扩展与大仓索引加速
- **涉及模块**：`src/code_review_agent/mcp_servers/code_intel_server.py`、`pyproject.toml`
- **实现内容**：
  1. **补齐 C/C++ AST 能力**：
     - 引入 `tree-sitter-cpp`，支持 `.c/.cc/.cpp/.h/.hpp` 的类/结构体/函数符号提取、定义查找与引用检索，打通 `cpp_embedded_safety.md` Skill 的跨文件审查能力。
  2. **仓库级符号索引缓存**：
     - 将当前每次 `find_symbol_references` 全仓 `rglob` 重建 AST 的实现，改造为**PR 级惰性构建 + 内存倒排索引**（按文件路径 + mtime/git blob hash 缓存），并先用快速文本预筛再做 AST 精确确认，避免大仓超时。

#### Phase 2 验收标准（DoD）
- Eval 数据集扩充至 `≥ 20` 个 PR，新增隐蔽高危 L2 用例、跨文件接口破坏用例、独立安全漏洞用例及 C++ 跨文件调用陷阱用例；
- L2 双模型并行猎杀经过函数级语义聚类去重后，重复告警率为 `0%`，高危召回率优于任一单模型且不引入误报反弹；
- 静态前置层开启后，基础安全/语法类缺陷由确定性工具毫秒级拦截，LLM 误报率与平均 Token 消耗不升反降；
- 1000+ 文件仓库中 `find_symbol_references` 单次 P95 耗时 `< 300ms`。

---

### Phase 3（P1）：持续增量审查与 CI 门禁闭环

> **阶段目标**：将审查从“PR 末期一次性静态报告”升级为“开发期 + PR 持续增量收敛、自动消警、可阻断合并”的工程流水线。

#### 3.1 GitHub PR 深度集成与阻断式门禁
- **涉及模块**：新增 `src/code_review_agent/integrations/github_pr.py`，改造 `.github/workflows/ai-code-review.yml`、`src/code_review_agent/cli.py`
- **实现内容**：
  1. **精准行内评论 + 单条滚动 Summary**：
     - 替换当前的 `issues.createComment`，改用 GitHub Pull Request Review API 将每条 Verified Finding 精准挂载到对应文件与 Diff 行号；
     - 使用隐藏锚点标记（如 `<!-- code-review-agent-summary -->`）就地更新同一条 PR 顶部 Summary Comment（含风险等级、审批建议与 PR Explainer），彻底杜绝多次 push 刷屏。
  2. **Check Run 阻断门禁与风险打标**：
     - CLI 新增 `--fail-on blocking|security|none` 参数：存在未解决的阻断级告警时返回非零退出码，阻断 PR Merge；
     - 根据 `risk_tier` 自动为 PR 添加 Label（`risk:low` / `risk:medium` / `risk:high`），命中 `L2` 时自动触发 `CODEOWNERS` Review 请求。

#### 3.2 Commit 绑定、增量审查与 Finding 自动生命周期管理
- **涉及模块**：`src/code_review_agent/cli.py`、`src/code_review_agent/agent/graph.py`、`src/code_review_agent/integrations/github_pr.py`
- **实现内容**：
  1. **状态持久化与 Finding 指纹**：
     - 为每条告警生成稳定指纹 `finding_id = hash(file + symbol + category + normalized_root_cause)`；
     - 在 PR Summary 隐藏元数据块或 CI Artifact 中记录 `last_reviewed_sha` 与当前 `open_findings`。
  2. **增量 Diff 审查 + 自动消警（Auto-Resolve）**：
     - 首次 PR 打开审全量 `base..head`；后续 `synchronize` push 仅对 `last_reviewed_sha..new_head` 增量审查；
     - 对上一轮遗留的 `open_findings` 执行轻量复核：若新提交已修复该问题，自动将对应 Review Thread 标记为 Resolved 并更新 Check Run 为绿灯。
  3. **人工误报 Dismiss 机制**：
     - 支持开发者在告警 Thread 回复 `/dismiss <原因>` 解除该条阻断，并记录 Dismiss 元数据供 Phase 4 反馈飞轮使用。

#### 3.3 开发期 Shift-Left 接入与 Auto-Fix 轮次熔断
- **涉及模块**：`src/code_review_agent/cli.py`、新增 `scripts/install-hooks.sh`（或 `.pre-commit-hooks.yaml`）
- **实现内容**：
  1. **开发期无缝自检**：
     - 封装 `--base WORKTREE` 模式为 `pre-commit` / `pre-push` hook 及 Claude Code / IDE Hook 命令，实现写完代码先由 Fresh Context 审查再提 PR。
  2. **Auto-Fix 熔断护栏（防 Runaway Loop）**：
     - 预留自动化修复循环接入点时，强制在配置与状态机中内置 `MAX_REVIEW_FIX_ROUNDS = 3`（借鉴 Anthropic 一夜 50+ 轮失控的教训），超限立即中止自动修复并转交人工重构思路。

#### Phase 3 验收标准（DoD）
- 在真实 GitHub 仓库 PR 上完成端到端演练：
  1. 首次提交有高危 Bug → 行内精准评论 + Check Run 红灯阻断；
  2. 第二次提交修复该 Bug → 仅跑增量审查、自动消警旧评论、Check Run 转绿灯，且 PR 顶部仅保留 1 条最新 Summary；
  3. 模拟误报回复 `/dismiss` → 解除阻断并记录原因；
- 增量 push 审查的平均 Token 消耗相比全量重跑下降 `≥ 60%`。

---

### Phase 4（P2）：数据飞轮、组织记忆与真实护栏观测体系

> **阶段目标**：让系统具备“越用越准”的长期演进能力，并将评估视角从单纯离线跑分升级为线上真实研发护栏指标。

#### 4.1 仓库级审查规范与误报负样本抑制
- **涉及模块**：`src/code_review_agent/skills/loader.py`、`src/code_review_agent/rag/knowledge_base.py`
- **实现内容**：
  1. **自动发现仓库级 `REVIEW_RULES.md` / `CLAUDE.md`**：
     - 支持按目录层级就近加载目标仓库自带的审查约定与架构约束，无需修改 Agent 代码即可适配不同业务仓。
  2. **负样本/误报抑制库（Negative Examples）**：
     - 在 `knowledge_base/` 新增 `false_positive_patterns.md` 索引，将团队确认过的高频误报模式检索注入 Critic，防止同类误报反复出现。

#### 4.2 Dismiss 误报 & 线上 Revert 自动回流管线
- **涉及模块**：新增 `src/code_review_agent/feedback/`、`eval/dataset.json`
- **实现内容**：
  1. **Dismiss 反馈入库**：定期拉取被 `/dismiss` 的告警及开发者理由，经审核后自动生成 `false_positive_patterns.md` 规则及 `eval/dataset.json` 的新 Trap 用例。
  2. **Revert 漏报回溯脚本**：扫描仓库近期 `Revert "..."` 提交，定位被回滚的原 PR，由分析 Agent 总结漏检根因并产出候选条目，补充进 `knowledge_base/historical_bugs.md` 或对应领域 Skill。

#### 4.3 业务护栏可观测性指标扩展
- **涉及模块**：`src/code_review_agent/observability/tracer.py`
- **实现内容**：
  - 在现有工程指标（耗时、Token、成本、JSON 解析错误、MCP 缓存命中率）基础上，新增并聚合 4 个面向业务结果的护栏指标：
    - `finding_acceptance_rate`（告警被代码提交实际修复的比例）；
    - `fp_dismiss_rate`（告警被开发者标记误报的比例）；
    - `auto_resolved_rate`（增量提交自动消警比例）；
    - `escaped_revert_rate`（审查放行后仍导致 Revert 的 PR 比例）。

#### Phase 4 验收标准（DoD）
- 跑通「线上 Dismiss / Revert 采集 → 知识库与 Eval 集增量更新 → 4-Way 回归评测验证 → 发版」完整闭环；
- Tracer/Langfuse 或周报脚本可输出核心业务护栏指标趋势。

---

## 三、关键模块改动地图

| 模块路径 | Phase 1 | Phase 2 | Phase 3 | Phase 4 |
| :--- | :---: | :---: | :---: | :---: |
| `src/code_review_agent/llm/router.py` *(新增)* | 多 Provider 路由、异构校验、超时/限流优雅降级 | 支持 L2 双 Hunter 并发派发 | 增量复核轻量模型路由 | 按模型采纳率动态调优组合 |
| `src/code_review_agent/agent/graph.py` | 异构审验分离、高危双 Critic + Tie-breaker、动态 Hunk、PR Explainer | L2 双模型猎杀 + 函数级语义聚类、独立 Security Pass、跨文件节点、静态前置 | 增量 Diff 状态、自动消警与熔断 | 负样本注入 |
| `src/code_review_agent/agent/risk_classifier.py` *(新增)* | L0/L1/L2 风险分级、CODEOWNERS、审批与模型路由 | — | 联动 PR Label / Review 请求 | 阈值按 Revert 率校准 |
| `src/code_review_agent/mcp_servers/code_intel_server.py` | — | C++ Tree-sitter + 符号索引缓存 | — | — |
| `src/code_review_agent/mcp_servers/static_analysis_server.py` *(新增)* | — | Ruff / Bandit / Cppcheck / SARIF | — | — |
| `src/code_review_agent/integrations/github_pr.py` *(新增)* | — | — | Inline Comments、Check Run、Dismiss/Resolve | 采集终态反馈 |
| `.github/workflows/ai-code-review.yml` | 输出风险与 Explainer | 接入静态扫描产物 | 门禁阻断 + 增量状态持久化 | — |
| `src/code_review_agent/rag/` & `skills/` | — | 安全专审规则强化 | — | 仓库 `REVIEW_RULES.md` + 负样本抑制 |
| `src/code_review_agent/observability/tracer.py` | 按模型真实计费、共识率/分歧率/降级统计 | 记录静态工具拦截率 | 记录增量省 Token 比例 | 采纳率 / 误报率 / Revert 率指标 |
| `eval/dataset.json` & `runner.py` | 新增 `hybrid_cross_model` 4-Way 评测、大文件与 `pre_existing` 用例 | 新增 L2 隐蔽 Bug、跨文件契约与 C++ 用例 | 新增多 Commit 增量消警评测 | 线上真实 Badcase 持续回流 |
