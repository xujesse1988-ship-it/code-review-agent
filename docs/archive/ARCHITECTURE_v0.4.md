# Code Review Agent 系统架构设计文档（Architecture）

> **适用版本**：v0.4（已完成 [ROADMAP.md](ROADMAP.md) **v0.1 基线 + Phase 1 + Phase 2 + Phase 3 + Phase 4 全量路线图**）  
> **核心技术栈**：Python 3.12 · LangGraph (`StateGraph` + `Send` + `MemorySaver`) · MCP (`stdio`) · Tree-sitter (`python` / `cpp`) · Ruff / Bandit / Cppcheck / Clang-Tidy / SARIF v2.1.0 · GitHub REST v3 & GraphQL v4 · Hybrid RAG (正/负样本双索引 BM25 + 256d 哈希向量 + RRF)  
> **源码规模**：核心实现约 `17,100+` 行（`src/code_review_agent/`）+ `52` 项自动化单元与端到端闭环测试 + `24` PR 开发评测集、`6` PR 多 Commit 增量评测集 & `15` PR 哈希锁定留出集

---

## 1. 系统概述与核心设计原则

### 1.1 架构演进背景

在早期最小原型验证中，项目对比了两种主流 Agent 范式：
- **纯自主 ReAct Loop**：模型自行决定读取与检索顺序，灵活性高，但在多文件 PR 场景下存在串行延迟高、容易漏看文件、Token 不可控以及风格类噪声偏多的问题。
- **纯固定工作流状态机**：并发与质量门控可控，但缺乏对未知深层调用链的按需追查能力。

基于此，本系统采用 **「外层确定性图编排 + 内层受限自主探索 + 多模型异构交叉证伪 + 跨 Commit 增量生命周期 + 闭环数据飞轮」的 Hybrid Agent 架构**，从「单次 PR 静态审查器」演进为**风险分层、多道防线、持续增量收敛、组织记忆可演进、业务结果可量化**的研发效能审查系统。

### 1.2 七大核心设计原则

1. **外层确定性编排 + 内层受限探索**：由 LangGraph 10 节点状态机显式编排增量 Diff 采集、风险分级、静态扫描、并发扇出、跨文件合成、语义聚类、交叉审验、生命周期收敛与 PR 导读；仅在单文件审查和证据截断的 Critic 核验中，开放受步数与 Doom Loop Guard 约束的只读 MCP Tool Loop。
2. **Shift-Left 确定性边界分离**：将 100% 确定性的语法、未定义符号、高危反序列化、危险 C API 与外部 SARIF Error 交给静态扫描前置层毫秒级直通拦截，并告知 LLM 勿重复报告；将需结合跨文件上下文判断可达性的静态问题作为线索（Clues）注入 LLM 深审。
3. **风险分级驱动动态算力与审批路由**：依据敏感路径、高危 Diff 信号、改动规模、`CODEOWNERS`、仓库规范敏感路径以及历史逃逸 Revert 校准策略，将 PR 及单文件划分为 `L0 / L1 / L2`，动态调节探索步数、单/双猎手并发、单/双 Critic 审验模式、GitHub PR 标签及建议人工审批人数。
4. **异构审-验分离与信息屏障**：通过 6 角色多 Provider 路由将 Hunter、Critic、Tie-Breaker 与增量复核器解耦到不同模型家族；Critic 仅接收客观代码 Diff、Hunk、AST 引用、候选结论及负样本约束，**绝不接收 Hunter 的推理思维链**，消除同源“自证偏见”。
5. **跨 Commit 增量收敛与不可绕过门禁**：以 AST 符号 + 概念根因稳定指纹追踪 Finding 全生命周期，增量 Push 仅扫 `last_reviewed_sha..head` 并对遗留告警自动消警或零 Token 延续，配合 Check Run 阻断、`MAX_REVIEW_FIX_ROUNDS = 3` 自动修复熔断与防作者自审安全漏洞机制，实现“越修越干净”而非重复刷屏。
6. **受信任基线的组织记忆与可验证数据飞轮**：仓库级 `REVIEW_RULES.md`/`CLAUDE.md` 与 `.code-review/false_positive_patterns.md` 在 PR 审查中强制从受信任 `pr_base_ref` 读取（杜绝 PR 规则投毒）；线上 `/dismiss` 误报与 Git `Revert` 漏报经审核复盘回流知识库与开发集，发版前强制过回归评测红线，不达标则原子回滚。
7. **Fail-Closed 容错与优雅降级**：任何单一文件失败、静态工具缺失、外部 Provider 超时/429、Fork PR 权限受限或 Critic 漏输出 ID，均不阻断整次流水线，也不会静默放行未核验告警（Fail-open），而是按降级链切换或显式标记 `needs_manual_check` 供人工复核。

### 1.3 总体分层架构

```mermaid
flowchart TD
    subgraph Entry["接入、触发与开发期 Shift-Left 层"]
        CLI["cli.py (CLI / Hook 预设 / 报告渲染 / 终态反馈采集)"]
        CFG["config.py (Settings / 特性开关 / 6 角色模型 / MAX_REVIEW_FIX_ROUNDS=3)"]
        CI[".github/workflows/ai-code-review.yml (ai-review / collect-pr-feedback / data-flywheel)"]
        HOOKS["scripts/install-hooks.sh & .pre-commit-hooks.yaml (pre-commit / pre-push / Claude Code Stop Hook)"]
    end

    subgraph Orchestration["核心编排层 (LangGraph 10 节点 StateGraph + MemorySaver)"]
        G["agent/graph.py (10 节点状态机 + Send 并发扇出 + Hybrid Tool Loop)"]
        RC["agent/risk_classifier.py (L0/L1/L2 分级 + CODEOWNERS + Revert 阈值校准)"]
        SD["agent/semantic_dedup.py (AST 函数级 + 跨文件调用边两级语义聚类)"]
        LC["agent/lifecycle.py (稳定指纹 / 跨 Commit 消警 / /dismiss / Gate / 熔断)"]
        EX["agent/explainer.py (PR 改动意图 + Blast Radius + 审批焦点)"]
    end

    subgraph IntegrationFlywheel["外部集成与 Phase 4 闭环数据飞轮层"]
        GH["integrations/github_pr.py (REST v3 & GraphQL v4: 行内评论 / Summary / 消警 / Check Run / 终态采集)"]
        FB["feedback/ (dismiss_ingestor + revert_analyzer + flywheel 回归门禁与原子回滚)"]
    end

    subgraph ModelObs["异构模型路由与可观测层"]
        RT["llm/router.py (ModelRouter: 6 角色路由 / 异构校验 / 采纳率自适应晋升 / 故障转移)"]
        TR["observability/tracer.py (ReviewTracer: 按模型计费 / 增量省流 / 4 大业务护栏周报 / Langfuse)"]
    end

    subgraph ContextLayer["组织记忆、领域知识与工具协议层"]
        SK["skills/loader.py (Progressive Skills + 受信任 base_ref 仓库级 REVIEW_RULES.md/CLAUDE.md)"]
        KB["rag/knowledge_base.py (正/负样本双索引 Hybrid RAG: BM25 + 256d 哈希向量 + RRF + guard_signals)"]
        HUB["agent/mcp_bridge.py (MCPToolHub: stdio / Single-Flight 缓存 / 沙箱路径注入)"]
    end

    subgraph MCPServers["三大独立 MCP Server 子进程"]
        GIT["mcp_servers/git_server.py (8 工具: Diff / STAGED / Hunk 窗口 / 祖先校验 / 状态变更)"]
        INTEL["mcp_servers/code_intel_server.py (Python+C++ Tree-sitter + 内存倒排索引)"]
        STAT["mcp_servers/static_analysis_server.py (Python AST / Ruff / Bandit / Mypy / Cppcheck / Clang-Tidy / SARIF)"]
    end

    CI --> CLI
    CI --> FB
    HOOKS --> CLI
    CLI --> CFG
    CLI --> G
    CLI --> GH
    G --> RC
    G --> SD
    G --> LC
    G --> EX
    G --> RT
    G --> TR
    G --> SK
    G --> KB
    G --> HUB
    HUB --> GIT
    HUB --> INTEL
    HUB --> STAT
    GH -. "pr_outcomes / dismissed_findings" .-> FB
    FB -. "更新知识库 / Eval / model_performance / revert_calibration" .-> KB
    FB -. "自适应模型晋升" .-> RT
    FB -. "热点目录晋升 L2 & 阈值收紧" .-> RC
    FB --> TR
```

---

## 2. 目录结构与模块全景

```text
code-review-agent/
├── .env.example                                  # 6 角色多 Provider 模型、Phase 1-4 特性开关与观测配置模板
├── .pre-commit-hooks.yaml                        # pre-commit (STAGED) & pre-push (增量) 标准 Hook 清单
├── .github/workflows/ai-code-review.yml          # 三 Job 流水线：ai-review / collect-pr-feedback / data-flywheel
├── pyproject.toml                                # 依赖声明与 console_scripts 入口 `code-review-agent`
├── scripts/
│   └── install-hooks.sh                          # 一键安装 pre-commit / pre-push / Claude Code Stop Hook 模板
├── skills/                                       # 渐进式领域审查 Skill（YAML Frontmatter + Checklist）
│   ├── concurrency_safety.md                     # 并发竞态、锁粒度、事件循环阻塞
│   ├── security_and_validation.md                # 污点追踪、注入、反序列化、鉴权、CI 供应链、下溢
│   ├── reliability_and_io.md                     # 超时控制、异常吞吐、TCP 流式读取、资源泄漏
│   └── cpp_embedded_safety.md                    # C++ 内存安全、高频控制环路禁忌、传感器容错
├── knowledge_base/                               # 正/负样本双索引 Hybrid RAG 组织记忆库
│   ├── backend_standards.md                      # 正样本：金额/并发/网络/异常/输入安全规范
│   ├── historical_bugs.md                        # 正样本：P0/P1 历史线上故障案例（含 Revert 回溯沉淀）
│   └── false_positive_patterns.md                # 负样本：高频误报模式 FP-001~005（含 cra-fp-meta 守护信号）
├── src/code_review_agent/
│   ├── cli.py                           (827 行) # CLI 入口、Hook 预设、GitHub 闭环联动、反馈采集与周报生成
│   ├── config.py                        (213 行) # 6 角色 RoleModelSpec、Settings、29 类默认敏感路径与熔断常量
│   ├── llm/
│   │   └── router.py                    (742 行) # ModelRouter：6 角色路由、异构校验、采纳率自适应调优、降级链
│   ├── agent/
│   │   ├── graph.py                    (3946 行) # 10 节点 LangGraph 状态机、双猎手、安全/跨文件、审验与生命周期
│   │   ├── lifecycle.py                (1134 行) # 稳定指纹、行号平移、增量三通道消警、/dismiss、Gate 与熔断器
│   │   ├── risk_classifier.py           (646 行) # 低价值过滤、CODEOWNERS、L0/L1/L2 分级、标签治理与 Revert 校准
│   │   ├── semantic_dedup.py            (624 行) # 函数/跨文件并查集分桶、21 类概念指纹、LLM 语义归并、solo_hunter
│   │   ├── explainer.py                 (200 行) # PR 意图、Blast Radius 影响面与人工审批焦点生成
│   │   └── mcp_bridge.py                (197 行) # MCPToolHub：子进程生命周期、Schema 脱敏、Single-Flight 缓存
│   ├── integrations/
│   │   └── github_pr.py                (1161 行) # GitHub REST v3 & GraphQL v4：行内评论、滚动 Summary、消警、Check Run、终态采集
│   ├── feedback/
│   │   ├── dismiss_ingestor.py          (479 行) # `/dismiss` 理由三分类审核、守护信号提炼、负样本与 Trap 幂等入库
│   │   ├── revert_analyzer.py           (568 行) # Git Revert 扫描、原快照还原、LLM/确定性漏报复盘与病例/Skill 回流
│   │   └── flywheel.py                  (355 行) # 闭环飞轮编排：采集 → 入库 → 回归门禁 → 原子回滚 / 发版清单
│   ├── mcp_servers/
│   │   ├── git_server.py                (332 行) # 8 个 Git 只读工具（含 STAGED、Hunk 动态窗口、祖先校验、状态变更）
│   │   ├── code_intel_server.py         (669 行) # Python + C/C++ Tree-sitter AST + 仓库级内存倒排索引
│   │   └── static_analysis_server.py   (1052 行) # 内置 AST/C++ 规则 + Ruff/Bandit/Mypy/Cppcheck/Clang-Tidy/SARIF
│   ├── skills/
│   │   └── loader.py                    (832 行) # SkillRegistry + 受信任 base_ref 仓库级 REVIEW_RULES.md/CLAUDE.md 就近发现
│   ├── rag/
│   │   └── knowledge_base.py            (630 行) # HybridKnowledgeBase：正/负样本双索引、RRF 融合、安全前置条件校验
│   ├── observability/
│   │   └── tracer.py                    (968 行) # ReviewTracer：Span/模型计费/增量省流/4 大业务护栏周报/Langfuse Score
│   └── eval/
│       └── runner.py                   (1463 行) # 6-Way 消融评测、Phase 3 多 Commit 增量评测、留出集锁校验、离线重打分
├── eval/                                         # Golden(24 PR)、增量(6 PR)、Holdout(15 PR+.lock) 及 Phase 1-4 评测/看板报告
└── tests/                                        # 7 个测试模块共 52 项单元与端到端闭环测试（含 1100+ 文件大仓性能基准）
```

---

## 3. 核心编排引擎：LangGraph 10 节点状态机

主图在 [graph.py](src/code_review_agent/agent/graph.py) 的 `build_review_graph()` 中构建，共注册 **10 个节点**，并挂载 `MemorySaver` 检查点器。

### 3.1 执行拓扑与并发数据流

```mermaid
flowchart TD
    S(["START (PR / Push / Worktree / Staged)"]) --> N1["1. collect_diff (祖先校验: full / incremental / same_sha_recheck / force_push_fallback)"]
    N1 --> N2["2. triage_and_classify_risk (低价值跳过 + 受信任 base_ref 仓库规则 + Revert 校准 + L0/L1/L2)"]
    N2 --> N3["3. static_preflight (内置 AST / Ruff / Bandit / Cppcheck / SARIF 分层融合)"]

    N3 -- "无可审文件 / same_sha_recheck" --> N6
    N3 -- "fan_out_files: Send 并行扇出" --> N4A["4a. review_file (动态 Hunk + 仓库规范 + 正向 RAG + L2 Mode C 双猎手 + MCP Loop)"]
    N3 -- "L2 或敏感攻击面并行派发" --> N4B["4b. security_auditor (独立污点追踪安全专审, blocking_security=True)"]

    N4A --> N5["5. pr_cross_file_synthesizer (PR 级跨文件签名/返回值/长度契约检查)"]
    N4B --> N5
    N5 --> N6["6. semantic_cluster_dedup (L1 阈值过滤 + AST/调用边并查集分桶 + 根因语义聚类)"]
    N6 --> N7["7. verifier (仓库 EXEMPT 局部过滤 + 静态直通 + 负样本双索引 RAG + Mode A / Mode B / Tie-breaker)"]
    N7 --> N8["8. finding_lifecycle (稳定指纹 + /dismiss 防自审 + 跨 Commit 自动消警 + Gate 门禁 + 3 轮熔断)"]
    N8 --> N9["9. pr_explainer (改动意图 + Blast Radius + 人工审批焦点)"]
    N9 --> E(["END (JSON / Markdown + GitHub PR Sync + Trace / Guardrails)"])
```

### 3.2 全局状态 `PRReviewState` 与并发 Reducer

为保障多个 `review_file` 与 `security_auditor` 并发分支安全汇聚到主状态，[graph.py](src/code_review_agent/agent/graph.py) 为并发写入字段定义了显式 Reducer：

| 状态字段 | 类型 | Reducer 策略 | 说明 |
| :--- | :--- | :--- | :--- |
| `repo_path` / `base_ref` / `head_ref` / `pr_base_ref` / `effective_base_ref` / `head_sha` | `str` | 覆盖 | 仓库路径、PR 完整基准 ref、实际本次对比基准 ref（增量时为 `last_reviewed_sha`）与解析后的 40 位 `head_sha` |
| `review_mode` / `incremental_status_changes` / `all_changed_paths` | `str` / `list` | 覆盖 | 审查模式（`full` / `incremental` / `same_sha_recheck` / `full_fallback_force_push`）、含 `D/R` 的增量文件状态表与全变更路径（用于检测治理规则文件改动） |
| `lifecycle_state_in` / `pr_author` / `dismiss_directives` / `rejected_dismiss_directives` / `is_auto_fix_round` / `fix_round` | `dict` / `list` / 标量 | 覆盖 | 上一轮持久化状态、PR 作者（防自审阻断级安全漏洞）、`/dismiss` 授权与被拒指令、Auto-Fix 轮次追踪 |
| `changed_files` / `reviewable_files` / `skipped_files` | `list[dict]` | 覆盖 | 采集到的可支持文件、进入审查的文件与被 Triage 跳过的文件 |
| `file_diffs` | `dict[str, str]` | `_merge_str_dicts` | 单文件 unified diff 映射 |
| `file_evidence` | `dict[str, dict]` | `_merge_nested_dicts` | 单文件客观证据包（Hunk 窗口、`is_truncated`、AST 符号、跨文件引用、工具探索片段） |
| `risk_tier` / `recommended_human_approvals` / `codeowners` / `risk_report` | 标量/列表/字典 | 覆盖 | 风险分级与审批路由决策（增量模式下维持 PR 级风险不退化） |
| `static_summary` / `static_clues_by_file` / `static_direct_by_file` | `dict` | 覆盖 | 确定性静态前置扫描的摘要、线索与直出项 |
| `l2_dual_hunter_files` | `list[str]` | `operator.add` | 实际启用了 Mode C 双异构猎手的 L2 文件列表 |
| `raw_findings` | `list[dict]` | `operator.add` | 汇聚 `static_preflight`、`review_file`、`security_auditor`、`pr_cross_file_synthesizer` 全部原始候选 |
| `clustered_findings` / `pre_verifier_dropped` | `list[dict]` | 覆盖 | 语义聚类去重后的候选集与被过滤/合并的副本 |
| `verified_findings` / `folded_findings` / `dropped_findings` | `list[dict]` | 覆盖 | 最终有效告警（经 `finding_lifecycle` 后为全 PR 活跃未决告警）、折叠项与证伪丢弃项 |
| `new_findings` / `carried_over_findings` / `auto_resolved_findings` / `dismissed_findings` | `list[dict]` | 覆盖 | Phase 3 生命周期四分流结果：本轮新增、跨 Commit 延续、自动消警与人工豁免项 |
| `gate_result` / `circuit_breaker` / `lifecycle_state` / `incremental_token_savings_ratio` | `dict` / `float` | 覆盖 | CI 门禁结论、Auto-Fix 熔断状态、下一轮压缩持久化状态块与增量 Token 节省比例 |
| `pr_explainer` | `dict` | 覆盖 | 三段式人类审阅导读 |
| `repo_rules_loaded` / `negative_examples_hits` / `fp_suppressed_count` / `adaptive_routing_adjustments` / `business_guardrails` | 列表/计数/字典 | 覆盖 | Phase 4 仓库规范命中、负样本召回与抑制数、自适应模型晋升记录与单次业务护栏快照 |
| `model_agreement_rate` / `tie_breaker_rate` / `static_interception_rate` / `degraded_models` / `provider_fallback_count` | 指标/列表 | 覆盖 | 审验共识率、仲裁率、静态拦截率与模型降级记录 |
| `review_errors` | `list[dict]` | `operator.add` | 单文件或 Critic 调用异常记录，用于报告头部“审查不完整”提示 |

### 3.3 Finding 结构化数据契约

经过 `_normalize_finding()`、语义聚类、Verifier 增强与 `finding_lifecycle` 身份标注后，每条 Finding 遵循统一的 Schema：

```json
{
  "finding_id": "cra-9b3e41a7c2d80f12",
  "file": "auth/jwt_guard.py",
  "line": 12,
  "symbol": "JWTGuard.verify_request",
  "normalized_root_cause": "authz_idor",
  "related_files": ["api/order_router.py"],
  "category": "security",
  "severity": "high",
  "confidence": 0.95,
  "scope": "introduced",
  "tier": "blocking",
  "evidence": "line 12 快速缓存分支跳过 claims['tenant_id'] 校验 | 关联跨文件调用点: ...",
  "message": "新增令牌快路径跳过了跨租户归属校验，存在越权访问（IDOR）风险",
  "source": "hunter_secondary",
  "sources": ["hunter_secondary", "security_auditor"],
  "hunter_model": "k3.1-pro",
  "hunter_provider": "kimi",
  "deterministic": false,
  "blocking_security": true,
  "cross_file": false,
  "ensemble_consensus": true,
  "solo_hunter": false,
  "verification_mode": "mode_b_consensus",
  "agreed_by": ["k3.1-pro", "deepseek-v4-pro"],
  "critic_note": "[Mode B 2/2 共识通过 | ...] ...",
  "first_seen_sha": "a1b2c3d4e5f6...",
  "status": "open",
  "carried_over": false,
  "is_new_finding": true
}
```

---

### 3.4 十大节点逐层拆解

#### Node 1：`collect_diff`
- 调用 `git__resolve_commit_sha` 解析 40 位 `head_sha`，并结合上一轮 `lifecycle_state_in.last_reviewed_sha` 判定四种执行模式：
  1. **`same_sha_recheck`**（`prev_sha == head_sha`）：如开发者在未推新 Commit 时触发 `/dismiss` 评论事件，直接跳过代码扫描，零 LLM Token 直达 `finding_lifecycle` 更新豁免与 Check Run；
  2. **`incremental`**（`git__is_ancestor_commit(prev_sha, head_ref) == True`）：正常 `synchronize` 追加提交，将对比区间收窄为 `last_reviewed_sha..head_ref`，并额外调用 `git__get_commit_status_changes` 获取含 `D`（已删除）与 `R`（重命名）原路径的完整变更清单供自动消警使用；
  3. **`full_fallback_force_push`**（非线性祖先）：检测到 `git push --force` 或 Rebase 改写历史，自动安全回退到 `pr_base_ref..head_ref` 全量重审；
  4. **`full`**（首次 PR 打开、禁用增量、或本地 `WORKTREE` / `STAGED` 模式）：执行全量区间采集。
- 同时记录全部变更路径 `all_changed_paths`（用于检测是否修改治理类规则文件），再按语言与路径白名单（`_is_supported_review_path`）筛选可审文件：
  - AST 支持语言：`.py`、`.c`、`.cc`、`.cpp`、`.cxx`、`.h`、`.hpp`；
  - CI 供应链安全路径：位于 `.github/workflows/`、`ci/` 或 `*/ci/` 下的 `.yml` / `.yaml`。

#### Node 2：`triage_and_classify_risk`
结合 [risk_classifier.py](src/code_review_agent/agent/risk_classifier.py) 与 [loader.py](src/code_review_agent/skills/loader.py) 实现三步门控：
1. **前置低价值跳过**：逐文件拉取 unified diff（上限 `12,000` 字符），自动跳过无文本差异、纯注释/空行改动（`is_comment_only_diff`），以及有效代码 `<= 5` 行的极小 `__init__.py` 文件。
2. **组织记忆与历史 Revert 策略融合**：
   - 当 `enable_repo_rules=True` 时，调用 `discover_pr_repo_rules(..., git_ref=trusted_rules_ref)` 严格从受信任 `pr_base_ref` 聚合仓库自定义 `sensitive_paths`；
   - 当 `enable_revert_calibration=True` 时，调用 `calibrate_risk_policy_from_feedback(settings.feedback_dir)` 加载 `feedback/revert_calibration.json`（或实时聚合），自动注入逃逸 Revert 热点模块目录并动态收紧行数阈值；
   - **治理文件防绕过护栏**：若 `all_changed_paths` 包含 `REVIEW_RULES.md`、`CLAUDE.md` 或 `.code-review/` 下文件（即便不是可审源码后缀），强制将 PR 升格为 `L2` 触发双人 + `CODEOWNERS` 人工审批。
3. **文件级与 PR 级风险分类**：
   - 解析仓库 `CODEOWNERS`（`.github/CODEOWNERS` → `CODEOWNERS` → `docs/CODEOWNERS`，严格按 GitHub 语义以**最后一条命中规则**为准）；
   - **升级 `L2` 规则（命中任一即升 L2）**：命中 29 类默认敏感路径（含 `auth/`、`jwt`、`billing/`、`security/`、`.github/workflows/`、`control`、`imu`、`watchdog`、`rtos`、`review_rules.md`、`claude.md`、`.code-review/` 等）+ 仓库自定义与 Revert 校准敏感路径；变更代码命中 15 类高危信号；命中关键团队 `CODEOWNERS`；或变更规模超阈（默认单文件 `>= 150` 行、整 PR `>= 300` 行或 `>= 8` 文件，Revert 超限时自动收紧至 `100` / `200` / `5`）；
   - **降级 `L0` 规则**：`.pyi` / 测试/常量文件且有效变更 `<= 60` 行；或有效变更 `<= l0_max_lines`（默认 `8` 行，Revert 超限时收紧至 `4` 行）且不含 `NON_TRIVIAL_CODE_TOKENS`；
   - **增量模式风险不退化**：在增量提交中，PR 级风险取 `max(本轮增量风险, prev_state.pr_risk_tier)` 并合并历史 `pr_codeowners`，避免后推一行注释把高危 PR 标签错误降级。

| 风险等级 | 默认猎手角色 | `max_explore_steps` | Mode C 双猎手 | 独立安全专审 | Critic 审验模式 | PR 标签 & 建议审批 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`L0`** | `critic_primary`（轻量） | `0`（无工具单轮） | 关闭 | 关闭 | `none`（拦截 `low` / 折叠 `nit`） | `risk:low` · `0` 人 |
| **`L1`** | `hunter_primary` | `4`（可配置） | 关闭 | 命中攻击面时开启 | `mode_a_plus_high_b` | `risk:medium` · `1` 人 |
| **`L2`** | `hunter_primary` + `hunter_secondary` | `max(6, base)` | 文件级 L2 且双模型异构时开启 | 开启 | `mode_b_all`（全量双 Critic） | `risk:high` · `2` 人 + `CODEOWNERS` |

#### Node 3：`static_preflight`
调用 `static_analysis__run_static_preflight`（[static_analysis_server.py](src/code_review_agent/mcp_servers/static_analysis_server.py)）：
- **自动探测可用扫描器**（优先检索虚拟环境 `sys.prefix/bin`，其次系统 `PATH`，缺失不报错）：Python 内置 `ast` + `ruff` + `bandit` + 可选 `mypy`；C/C++ 内置不安全 API 扫描 + `cppcheck` + `clang-tidy`；外部通用 **SARIF v2.1.0**（Semgrep / CodeQL）。
- **精确对齐 `+` 新增行**：仅对新文件侧 `+` 行号生效；纯删除 Diff 严格返回空；Python AST 预先解析 `import` / `from X import Y as Z` 别名映射防绕过。
- **分层融合（Layered Fusion）**：高确定性项（`direct_findings`，标记 `deterministic=True`）直通下游并提示 LLM 勿重复报告；上下文待核实项（`static_clues`）经去重后注入 `review_file` 与 `security_auditor`。

#### Node 4 & 5：`fan_out_files` → `review_file` & `security_auditor`
通过 LangGraph `Send` 动态并发派发（并发度由 `asyncio.Semaphore(settings.max_concurrency)` 控制，默认 `4`）：

1. **`review_file`（单文件深度审查 + Mode C 双异构猎手）**：
   - **上下文预装配**：
     - 对 AST 支持语言提取符号，筛选与 Diff Hunk 重叠（`pad=3`）的 `touched_symbols`，为前 5 个符号预拉取跨仓 1 跳 `find_symbol_references`；
     - 调用 `git__read_diff_hunk_windows` 按 Hunk 扩展 `hunk_context_lines`（默认 `30` 行）并融合长度 `<= 200` 行的改动函数区间，合并间隔 `<= 8` 行的窗口，彻底解决 400 行硬编码截断；
     - 注入渐进式 `SkillRegistry.match_and_load(..., top_k=2)`、正向 `HybridKnowledgeBase.search(..., top_k=2)`，以及 **Phase 4 受信任 `pr_base_ref` 就近加载的仓库级 `REVIEW_RULES.md`/`CLAUDE.md`（`registry.load_repo_rules`）**。
   - **内层 Hybrid Tool Loop（`_hybrid_llm_review`）**：`max_explore_steps > 0` 时挂载 4 个只读工具，内置 Doom Loop Guard、末步强制 `tool_choice="none"` 收敛与 `llm_review_repair` JSON 自愈。
   - **Mode C 双异构猎手**：对文件级 `L2` 且 `has_distinct_dual_hunters()` 为真的文件，并发执行 `hunter_primary` 与 `hunter_secondary`，单路异常自动降级记入 `degraded_models`。
   - **AST + Hunk 作用域护栏 + Mode A 信息屏障**：越界未改动符号强制标 `scope="pre_existing"`；保存 `file_evidence` 时严格剥离 Hunter 思维链。
2. **`security_auditor`（独立阻断式安全专审 Pass）**：
   - 对非 `L0` 且满足 L2 / 安全路径 / 安全静态线索 / 26 类安全攻击面信号的文件并行派发（若非 L2 文件的安全信号已被 `static_preflight` 100% 直通覆盖则自动剪枝跳过）；
   - 优先选用 `hunter_secondary`，聚焦 Source→Sink 污点可达性、IDOR、SSRF、CI 命令注入与 C++ 下溢，产出打标 `category="security"` 与 `blocking_security=True`。

#### Node 6：`pr_cross_file_synthesizer`
- 对非 `L0` 且存在 `cross_file_refs` 或多文件相互提及文件名 Stem 的 PR，按跨文件引用数与改动符号数降序选取前 16 个文件，单次调用 `hunter_primary` 专查函数签名/返回值元组元数失配、异常契约冲突、C/C++ 头文件与调用方长度/空指针契约破坏及跨文件配置键名不一致；
- 若告警指向未在本次 PR 中改动的调用方文件，自动豁免单文件 Hunk 作用域护栏（`enable_scope_guard=False`）。

#### Node 7：`semantic_cluster_dedup`
对应 [semantic_dedup.py](src/code_review_agent/agent/semantic_dedup.py)：
1. **L1 基础规则过滤**：剔除 `category == "style"` 或 `confidence < settings.confidence_threshold`（默认 `0.75`）。
2. **第一级：AST 函数边界 + 跨文件调用边并查集分桶**：同文件按最内层 `function/method`（不按 `class`）或行距 `<= 5` 入桶；跨文件沿 `cross_file_refs` 直接调用边入桶，消除「定义处 + 调用处」双重告警。
3. **第二级：桶内根因语义细分（21 类词边界概念 + 单次批量 LLM 归并）**：同来源行距 `> 2` 禁止确定性盲并（保护同函数独立双缺陷）；异常自动回退确定性细分保证 0 丢失。
4. **独立支撑单元去重与 `solo_hunter` 标记**：按底层身份 `llm:{provider}:{model}` 与 `deterministic_static` 计数（杜绝单模型多节点自报伪装共识）；独立单元 `>= 2` 标 `ensemble_consensus=True`（置信度 `+0.04` 封顶 `0.99`），L2 双猎手覆盖文件上的单模型独报标 `solo_hunter=True`。

#### Node 8：`verifier`
对应 [graph.py](src/code_review_agent/agent/graph.py) 的 `verifier_node` 与 `_run_cross_model_verification`，集成了 Phase 1/2 异构交叉验证与 Phase 4 仓库豁免/负样本抑制双防线：

```mermaid
flowchart TD
    IN["clustered_findings"] --> EX0{"命中仓库规范 EXEMPT (受信任 base_ref · ±8 行局部窗口 · 非 blocking_security/deterministic)?"}
    EX0 -- "是" --> DROP_EX["仓库规范豁免丢弃 (fp_suppressed_count++)"]
    EX0 -- "否" --> D0{"deterministic=True 且 introduced 且 非 nit?"}
    D0 -- "是" --> KEEP_S["直通 verified_findings (0 Critic Token)"]
    D0 -- "否" --> D1{"L0 快速通道 (verification_mode=none)?"}
    D1 -- "是" --> L0["折叠 pre_existing/nit · 拦截 low · 放行其余"]
    D1 -- "否" --> D2{"scope=pre_existing 或 tier=nit?"}
    D2 -- "是" --> FOLD["归入 folded_findings (默认折叠展示)"]
    D2 -- "否" --> NEG["Phase 4 组织记忆注入: 负样本双索引 RAG (guard_signals 约束) + 仓库 REVIEW_RULES 上下文"]
    NEG --> D3{"L2 全量 / high / security / blocking_security / solo_hunter?"}

    D3 -- "否 (L1 常规 medium)" --> MA["Mode A: 异构单 Critic 批量核验 (证据截断时开放 ≤2 步 MCP)"]
    MA --> MAR["漏 ID 重试 1 次 → 仍缺失标 needs_manual_check 折叠"]

    D3 -- "是 (高危 / L2 / 独报)" --> MB["Mode B: 双异构 Critic 并发投票 (Seat#1 可达性/边界 vs Seat#2 影响度/去重)"]
    MB --> V2{"投票结果"}
    V2 -- "2 keep" --> K_B["mode_b_consensus 共识放行"]
    V2 -- "2 drop / fold" --> DF_B["共识证伪丢弃 (含负样本抑制) 或 折叠"]
    V2 -- "1:1 分歧" --> TB["Tie-Breaker 首席仲裁官 (附双方正反辩论理由 + 代码证据 + 负样本库)"]
    TB --> K_TB["终裁保留 / 拦截 / 折叠 (异常则 Fail-Closed 标 needs_manual_check)"]
```

- **局部 `±8` 行豁免隔离（`_extract_local_exempt_snippet`）**：校验仓库 `EXEMPT` 规则时仅提取告警行上下 8 行局部代码片段，杜绝同文件其他 Hunk 的豁免标记跨函数误压高危漏洞；且 `blocking_security=True` 或 `deterministic=True` 告警永不走快捷豁免。
- **负样本 + 仓库规则双注入**：进入 Critic 前，按候选告警批量检索全局 `knowledge_base/false_positive_patterns.md` 与目标仓库受信任 `pr_base_ref` 下的 `.code-review/false_positive_patterns.md`（`kb.match_negative_examples_for_candidates`），并注入涉及目录的仓库审查规范上下文（上限 `2400` 字符）。
- **按需 MCP 核验 & 跨文件反向证据重构**：仅在 `solo_hunter=True` 或证据截断时为 Critic 开放最多 `max_verify_steps=2` 步只读 MCP 工具；针对未改动上游调用方告警自动反向挂载被调变更文件的 Diff 与调用点上下文。

#### Node 9：`finding_lifecycle`（Phase 3 核心新增节点）
对应 [graph.py](src/code_review_agent/agent/graph.py) 的 `finding_lifecycle_node` 与 [lifecycle.py](src/code_review_agent/agent/lifecycle.py)，承担全 PR 告警状态机收敛：
1. **稳定指纹与跨文件对端注入**：调用 `enrich_findings_with_identity` 为每条 Verified / Folded 告警补齐所属 AST 符号 `symbol`、标准根因 `normalized_root_cause`、跨文件关联对端 `related_files` 与指纹 `finding_id`。
2. **`/dismiss` 授权与防自审护栏（`_can_apply_dismiss`）**：合并历史已豁免与本轮新收到的 `/dismiss` 指令；若目标为阻断级安全漏洞且操作人等于 `pr_author`（且 `allow_author_self_dismiss_security=False`），**拒绝豁免**并记入 `rejected_dismiss_directives` 与 `recheck_note`，保持阻断。
3. **遗留 `open_findings` 七分支精确收敛**：
   - `3a` 命中合法 `/dismiss` → 迁入 `dismissed_findings`；
   - `3b` `same_sha_recheck` 模式 → 零 Token 直接延续 `open`；
   - `3c` 本轮扫描再次检出同根因缺陷（`findings_match_same_issue`）→ 延续原 `finding_id`、`first_seen_sha`、`thread_id`/`comment_id`，杜绝重复行内评论；
   - `3d` `full` / `full_fallback_force_push` 且未重现 → 自动消警（`auto_resolved=True`）；
   - `3e` 增量模式下原文件已删除 → 零 Token 自动消警；
   - `3f` 增量模式下主文件及全部 `related_files` 均未修改 → 零 Token 延续 `open`（彻底杜绝推无关文件绕过门禁）；
   - `3g` 增量模式下主文件或跨文件对端已修改且未重报 → 调用 `reverify_open_finding` 执行三通道轻量复核（见第 5.1 节），确认实质修复则自动消警，否则平移更新行号并延续 `open`。
4. **门禁评估、3 轮自动修复熔断与状态落盘**：执行 `evaluate_gate_policy` 与 `evaluate_autofix_circuit_breaker`（`MAX_REVIEW_FIX_ROUNDS = 3`；本地 Hook 切换到新基准 Commit 且无原阻断延续时自动归零），生成压缩版 `lifecycle_state`（含最近 50 条 `resolved_findings`），并向 `ReviewTracer` 上报增量 Token 节省率与业务护栏快照。

#### Node 10：`pr_explainer`
对应 [explainer.py](src/code_review_agent/agent/explainer.py)：复用 `touched_symbols` 与 `cross_file_refs` 构建 `blast_radius`、`intent_summary` 与最多 3 条 `review_focus` 人工审批焦点，默认零 Token 确定性合成（`enable_llm_explainer=False`）。

---

## 4. 核心支撑模块实现细节

### 4.1 6 角色异构模型路由与采纳率自适应调优（[router.py](src/code_review_agent/llm/router.py)）

- **6 角色端点抽象（`ModelEndpoint`）**：
  - `hunter_primary`、`hunter_secondary`（Phase 2 Mode C，未单独配置时自动复用异构 `critic_primary`）、`critic_primary`、`critic_secondary`、`tie_breaker`、**`incremental_recheck`**（Phase 3 增量消警专用轻量路由，未单独配置时优先复用 `fast_llm_model` / `critic_primary`）。
- **三重家族识别（`infer_provider_family`）**：显式 `*_PROVIDER` → `vendor/` 前缀映射 → 模型名特征匹配 → `base_url` 域名特征匹配。
- **动态选角与防同源碰撞（`select_heterogeneous_critic_role`）**：核验前自动规避与产出该告警的 Hunter 同源的端点。
- **Phase 4 按线上采纳率动态自适应调优（`_apply_adaptive_acceptance_tuning`）**：
  - 当 `enable_adaptive_routing=True` 时，启动阶段自动加载 `feedback/model_performance.json`，按公式 $\text{quality\_score} = \text{finding\_acceptance\_rate} - 0.5 \times \text{fp\_dismiss\_rate}$ 评估各模型历史表现；
  - 仅在样本数 `>= 5` 且得分增益 `>= 0.08` 时触发调整：若 `hunter_secondary` 显著优于 `hunter_primary`，在严格守住 `hunter_primary.provider != critic_primary.provider` 红线的前提下晋升主力（必要时成对旋转 `critic_primary <-> critic_secondary`）；仅当存在独立 `critic_quality_score` 指标时才单独调整 Critic 主副角色，避免用 Hunter 采纳率误调 Critic。
- **降级链路与参数自愈**：`ROLE_FALLBACK_ORDER` 自动故障转移 + 单 Provider 退避重试（`same_endpoint_retries=1`）+ 针对不支持自定义 `temperature` / `response_format` 模型的进程级参数自动剥离黑名单。

### 4.2 MCP 客户端桥与三大 MCP Server

#### (1) `MCPToolHub`（[mcp_bridge.py](src/code_review_agent/agent/mcp_bridge.py)）
- 使用 `AsyncExitStack` 原子管理 `git`、`code_intel`、`static_analysis` 三个 `stdio` 子进程生命周期；
- OpenAI Function Calling Schema 隐藏 `repo_path` 并由服务端强制注入，杜绝 Prompt 注入路径穿越；
- 全局 `20.0s` RPC 超时、`8000` 字符输出截断、最大 `512` 项 PR 级内存缓存 + `_inflight` Single-Flight 并发去重（返回 `copy.deepcopy`）。

#### (2) `git-mcp`（[git_server.py](src/code_review_agent/mcp_servers/git_server.py)）
- 提供 **8 个只读工具**：
  - 采集与比对：`get_changed_files`（支持 `base..head`、`WORKTREE` 及 Phase 3 新增 **`STAGED`** 暂存区 `git diff --cached`）、`get_file_diff`、`get_recent_commits`；
  - 上下文读取：`read_file_lines`、`read_diff_hunk_windows`（解析 `@@ -a,b +c,d @@` + AST 符号边界 + `merge_line_windows(gap_tolerance=8)` 动态窗口）；
  - Phase 3 增量生命周期支撑：**`get_commit_status_changes`**（保留 `D` 删除与 `R` 重命名原路径）、**`resolve_commit_sha`**（解析完整 40 位 Commit SHA）、**`is_ancestor_commit`**（封装 `git merge-base --is-ancestor` 精准识别 Force-Push / Rebase）。
- 所有路径经 `_resolve_safe_file()` 防越界校验，`subprocess.run(["git", ...])` 禁用 shell 并设 `15s` 超时。

#### (3) `code-intel-mcp`（[code_intel_server.py](src/code_review_agent/mcp_servers/code_intel_server.py)）
- 提供 3 个工具：`extract_file_symbols`、`find_symbol_definition`、`find_symbol_references`。
- **Python + C/C++ 双语 AST**：基于 `tree-sitter-python` 与 `tree-sitter-cpp`，支持 C++ `namespace`、`class/struct` 定义体 vs 前置声明、`Class::method` 类外实现及 `.` / `::` 互查。
- **大仓毫秒级倒排索引引擎（`_RepoSymbolIndex`）**：全局缓存最多 `16` 个仓库索引，按 `(st_mtime_ns, st_size)` 增量同步 `token_to_files` 倒排表，仅对命中候选文件惰性构建 AST；显式栈遍历跳过注释/字符串与定义名本身，引用上下文向上扩 8 行、向下扩 4 行。在 `1100+` 文件大仓基准测试中，单次 `find_symbol_references` P95 耗时 `< 30ms`（远优于 `< 300ms` 目标）。

#### (4) `static-analysis-mcp`（[static_analysis_server.py](src/code_review_agent/mcp_servers/static_analysis_server.py)）
- 暴露 `run_static_preflight`，串联 Python 内置 AST、Ruff、Bandit、Mypy、C/C++ 内置规则、Cppcheck、Clang-Tidy 与外部 SARIF v2.1.0，经 `_dedup_static_items` 合并 `<= 2` 行同类别多扫描器重复命中并拼接复合 `rule_id`。

### 4.3 渐进式 Skill、仓库级规范发现与正/负样本双索引 Hybrid RAG

#### (1) `SkillRegistry` 与仓库级规范发现（[loader.py](src/code_review_agent/skills/loader.py)）
- **内置渐进式 Skill**：启动时仅解析 `skills/*.md` YAML Frontmatter，审查文件时按扩展名过滤 + `len(hits) * 2.0 + priority * 0.1` 惰性加载 Top-2 正文。
- **Phase 4 仓库级 `REVIEW_RULES.md` / `CLAUDE.md` 就近自动发现（`discover_repo_review_rules` / `discover_pr_repo_rules`）**：
  - **层级发现路径**：依次扫描仓库根候选（`.github/REVIEW_RULES.md`、`.claude/CLAUDE.md`、`CLAUDE.md`、`REVIEW_RULES.md`，`depth=0`）及沿目标文件各级父目录的 `CLAUDE.md` / `REVIEW_RULES.md`（`depth=1..N`）；
  - **受信任 `base_ref` 防投毒读取**：在 PR/Commit 审查中严格通过 `git ls-tree -z <pr_base_ref>` + `git show` 从受信任基准对象库读取规则，**拒绝 Git 符号链接（mode `120000`）与未授信 PR 工作区篡改**；本地 `WORKTREE`/`STAGED` 模式则强制校验 `resolve().is_relative_to(repo_root)`；
  - **结构化声明与双向层级覆盖（`_resolve_hierarchy_patterns`）**：支持 YAML Frontmatter（`forbidden_patterns` / `exempt_patterns` / `sensitive_paths`）及纯 Markdown 简写（`- FORBID: <token> => <说明>` / `- EXEMPT: <token> => <说明>`）；更深子目录的 `FORBID` 可覆盖上层 `EXEMPT`，反之亦然，同层级下专有 `REVIEW_RULES.md` 优先于通用 `CLAUDE.md`；
  - **智能预算分配**：默认总预算 `3600` 字符，按 `(depth, is_review_rules)` 降序分配；对冗长 `CLAUDE.md` 优先提取含审查/安全/架构红线关键词的章节，并按 Git blob SHA 或 `(mtime_ns, size)` 缓存解析结果。

#### (2) 正/负样本双索引 `HybridKnowledgeBase`（[knowledge_base.py](src/code_review_agent/rag/knowledge_base.py)）
- **正/负样本物理与索引双隔离**：
  - 正向子索引（`_pos_index`）：加载 `backend_standards.md`、`historical_bugs.md` 等，专供 Hunter 召回团队规范与历史线上故障；
  - 负样本子索引（`_neg_index`）：加载以 `false_positive*` / `negative_*` 命名的文件（默认 [false_positive_patterns.md](knowledge_base/false_positive_patterns.md)）及目标仓库受信任 `base_ref` 下的 `.code-review/false_positive_patterns.md`，独立计算 IDF 互不稀释，专供 Critic 抑制已确认高频误报。
- **双路混合检索核（`_HybridSubIndex`）**：代码感知分词（拆 `camelCase`/`snake_case` + 中文 Bigram）→ Okapi BM25（`k1=1.5, b=0.75`）+ 256 维 Blake2b 哈希 TF-IDF & 字符 3-gram（权重 `0.35`）余弦向量 → RRF（`RRF_K = 60`）融合重排（负样本检索对 `matched_root_cause` 额外加权 `+0.025`）。
- **负样本安全前置条件校验（`evaluate_negative_pattern_suppression`）**：每条负样本通过 `<!-- cra-fp-meta: {...} -->` 携带 `guard_signals` 与 `unsafe_counter_signals`；校验时**主动剔除 Diff `-` 删除行**，仅当目标代码/跨文件上下文真实存在至少 1 个 `guard_signals`、不含任何 `unsafe_counter_signals`、且候选告警的根因集合是负样本根因的子集（防止吞掉复合独立真漏洞）时才执行抑制。支持 `reload()` 热刷新索引。

### 4.4 全链路可观测性、增量省流与四大业务护栏（[tracer.py](src/code_review_agent/observability/tracer.py)）

- **工程与成本维度**：记录 `node`、`llm`、`critic`、`mcp_tool` 四类 Span；内置 30+ 模型家族真实费率表（支持 `MODEL_PRICING_JSON` 覆盖）输出 `cost_by_model`；追踪 `model_agreement_rate`、`tie_breaker_rate`、`static_interception_rate`、`provider_fallback_count`、`parse_errors`、`dual_hunter_files_count`、`semantic_merged_count`。
- **Phase 3 增量与生命周期维度**：记录 `review_mode`、`baseline_full_tokens`、`incremental_token_savings_ratio`、`incremental_recheck_count`、`auto_resolved_count`、`dismissed_count`、`carried_over_count`、`cumulative_resolved_count`、`fix_round`、`circuit_breaker_tripped`。
- **Phase 4 四大业务结果护栏 KPI 与周度观测看板（`aggregate_guardrail_metrics` + `render_guardrail_weekly_report`）**：

| 业务护栏指标 | 字段名 | 计算口径 | 目标 SLO |
| :--- | :--- | :--- | :---: |
| **告警采纳修复率** | `finding_acceptance_rate` | `accepted_fixed / (accepted_fixed + dismissed_fp + unfixed_open)` | `>= 70.0%` |
| **开发者误报豁免率** | `fp_dismiss_rate` | `dismissed_fp / (accepted_fixed + dismissed_fp + unfixed_open)` | `<= 15.0%` |
| **增量提交自动消警率** | `auto_resolved_rate` | `auto_resolved / followup_candidates` | `>= 60.0%` |
| **审查放行逃逸 Revert 率** | `escaped_revert_rate` | `escaped_revert_prs / passed_merged_prs` | `<= 2.0%` |

- **多源去重聚合与 Langfuse 双写**：优先消费 `feedback/pr_outcomes.jsonl`（自动过滤非审查 PR 与二次 Revert PR），无终态账本时按 `(repo, pr)` 会话对本地 `traces/trace_*.json` 聚合去重兜底，并按模块前缀（`extract_hotspot_module_prefix`，剔除 `src`/`app`/`lib` 等泛化源码根）输出 **分周 ISO 趋势、分模型采纳率质量榜单与 Revert 路径热点**；配置 Langfuse 后自动通过 `trace.score()` 上报五大核心指标。

---

## 5. Phase 3：持续增量审查、GitHub 深度集成与 Shift-Left 闭环

### 5.1 稳定指纹、行号平移与跨 Commit 自动消警（[lifecycle.py](src/code_review_agent/agent/lifecycle.py)）

1. **稳定 Finding 指纹**：
   $$\text{finding\_id} = \text{cra-}\operatorname{sha256}(\text{file} \mid \text{symbol} \mid \text{category} \mid \text{normalized\_root\_cause})_{[:16]}$$
   依赖 AST 函数限定名与 21 类标准缺陷概念簇（次选确定性 `rule_id` 或代码标识符），而非易变行号与 LLM 措辞，确保上方增删代码后指纹恒定且能区分同函数内不同独立缺陷。
2. **Unified Diff 行号精确平移（`translate_line_across_diff`）**：逐 Hunk 换算旧行号在最新提交中的偏移位置与是否被直接修改/删除，解决顶层 `<module>` 代码大幅下移后脱离旧读取窗口的问题。
3. **跨文件联动复核（`extract_related_files`）**：自动从跨文件契约告警的 `evidence` / `cross_file_refs` 提取对端调用方/定义方路径（最多 8 个），当仅修改对端文件（如修复调用方元组解包或 C++ 调用前长度校验）时同样触发增量复核并精准消警。
4. **遗留告警三通道复核（`reverify_open_finding`）**：
   - **通道 1（零 Token 确定性静态快检）**：对非跨文件 `deterministic=True` 告警（且非缺失外部 SARIF 的纯 SARIF 告警），对所属函数或全文范围重跑 `static_analysis__run_static_preflight`，原 `rule_id` 消失即 0 Token 消警；
   - **通道 2（Mock 确定性复核）**：内置 14 类安全/并发/可靠性模式与跨文件元组元数/C++ 长度上下界契约校验器；
   - **通道 3（`incremental_recheck` 轻量异构模型单轮复核）**：向轻量异构模型提供旧告警、主文件及跨文件对端增量 Diff 与最新代码窗口，单轮输出 `{"resolved", "updated_line", "reason"}`（JSON 解析失败则保守保留，遵循 Fail-Closed）。

### 5.2 GitHub PR 全生命周期联动（[github_pr.py](src/code_review_agent/integrations/github_pr.py)）

```mermaid
sequenceDiagram
    participant Dev as 开发者 / PR Event
    participant CI as GitHub Actions (ai-review)
    participant CLI as Code Review Agent CLI
    participant GH as GitHub REST v3 / GraphQL v4

    Dev->>CI: 1. PR opened / synchronize / `/dismiss` comment
    CI->>CLI: 隔离检出可信 _agent (base) + 待审 target_repo (head)
    CLI->>GH: fetch_pr_context_before_review (拉取 Summary 隐藏状态块 + 授权 /dismiss + 已有行内锚点)
    CLI->>CLI: 运行 10 节点状态机 (增量 Diff / 交叉审验 / finding_lifecycle)
    CLI->>GH: 1) post_inline_review (RIGHT 行映射 + ±5 吸附 + 422 降级，仅发新增项)
    CLI->>GH: 2) auto_resolve_threads (回复确认说明 + GraphQL resolveReviewThread)
    CLI->>GH: 3) upsert_summary_comment (按 <!-- code-review-agent-summary --> 幂等 PATCH)
    CLI->>GH: 4) sync_labels_and_reviewers (risk:low/medium/high + L2 请求 CODEOWNERS)
    CLI->>GH: 5) publish_check_run (AI Code Review Gate + 最多 50 条行级 Annotations)
    CLI->>CLI: 落盘 feedback/dismissed_findings.jsonl + 退出码 (0 通过 / 2 门禁阻断 / 3 熔断)
```

- **精准行内评论与 422 防护**：`parse_pr_diff_commentable_lines` 提取 PR Diff 右侧合法行集；`map_finding_to_inline_location` 支持精确匹配与 `<= 5` 行邻近吸附（附注原根因行号）；Hunk 外的跨文件告警自动归入 Review 顶层正文，遇到 HTTP 422 自动降级为摘要评论确保零丢漏；每条行内评论内嵌 `<!-- cra-finding-id: cra-... -->` 锚点防止增量 Push 重复刷屏。
- **单条滚动 Summary 与状态双通道持久化**：通过 `<!-- code-review-agent-summary -->` 幂等 `PATCH` 就地刷新，正文末尾内嵌压缩 JSON 状态块 `<!-- code-review-agent-state ... -->`，并支持 `--state-file` 本地/Artifact 同步落盘。
- **`/dismiss` 权限校验**：仅采信 `OWNER` / `MEMBER` / `COLLABORATOR`（`TRUSTED_DISMISS_ASSOCIATIONS`）发表的 `/dismiss [<finding_id>] <原因>` 指令；叠加 `finding_lifecycle` 的防 PR 作者自审阻断级安全漏洞校验。
- **治理与降级**：`resolve_pr_governance_actions` 自动清理过期风险标签、过滤 PR 作者本人与邮箱格式的 `CODEOWNERS` 后请求 `@user` 与 `@org/team-slug`；若 Fork PR 无 `checks:write` 权限（401/403），Check Run 优雅降级并由 CLI 非零退出码保障门禁。
- **终态反馈采集（`collect_pr_terminal_feedback`）**：在 PR 合并关闭时统计 `accepted_fixed_count`、`auto_resolved_count`、`dismissed_fp_count`、`unfixed_open_count`、`by_model` 分模型战绩、`touched_files` 全量变更文件，并扫描近期已合并 PR 检测精准匹配的线上 `Revert` 回滚（按 PR 号、8 位 `merge_commit_sha` 或精确标题匹配，过滤二次 Revert），写入 `feedback/pr_outcomes.jsonl`。

### 5.3 开发期 Shift-Left Hook 与 Auto-Fix 轮次熔断

- **三种开发期接入模式**（[install-hooks.sh](scripts/install-hooks.sh)、[.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)、[cli.py](src/code_review_agent/cli.py)）：
  - `--hook-mode pre-commit`：默认 `--base STAGED --fail-on blocking`，仅审查暂存区改动，毫秒级静态前置 + Fresh Context 拦截；支持 `SKIP_AI_REVIEW=1` 紧急逃生。
  - `--hook-mode pre-push`：默认对比上游跟踪分支 `@{u}..HEAD`，自动持久化状态至 `.git/cra_pre_push_state.json`，实现本地跨 Commit 增量消警。
  - `--hook-mode claude-code`：默认 `--base WORKTREE --fail-on blocking`，将人类日志全部重定向至 `stderr`，在 `stdout` 输出纯净 Claude Code Stop Hook JSON 控制协议。
- **Auto-Fix 熔断护栏（`MAX_REVIEW_FIX_ROUNDS = 3`）**：
  - 第 `1..2` 轮未收敛：CLI 常规模式返回 `exit_code = 2`，Claude Code Hook 模式返回 `{"decision": "block", "continue": true, ...}` 驱动 Agent 继续修复；
  - 第 `3` 轮仍存在未决阻断项：**触发熔断**，CLI 返回 `exit_code = 3` 并在 Markdown 顶部输出 `[!CAUTION]` 人工重构指引；Claude Code Hook 模式返回 `{"decision": "approve", "continue": false, "circuit_breaker_tripped": true, "stopReason": "..."}`，强制终止失控循环（防 Anthropic 一夜 50+ 轮 Runaway Loop）。

---

## 6. Phase 4：组织记忆、闭环数据飞轮与自适应校准

```mermaid
flowchart LR
    subgraph Online["线上研发与 PR 终态"]
        D["/dismiss 误报评论 (dismissed_findings.jsonl)"]
        R["Git Revert 故障回滚 (Revert commits / PRs)"]
        O["已合并 PR 终态账本 (pr_outcomes.jsonl & traces/)"]
    end

    subgraph Flywheel["Phase 4 数据飞轮管线 (feedback/flywheel.py)"]
        SNAP["1. 内存快照备份 (KB / Eval / JSONL / Skills)"]
        DI["2a. dismiss_ingestor.py (三分类审核 + 守护信号提炼)"]
        RA["2b. revert_analyzer.py (原快照还原 + 根因复盘)"]
        GATE["3. 回归评测发版门禁 (Recall>=95% · Prec>=85% · CleanFPR<=5%)"]
        RB["未达红线: 原子回滚 (exit_code=2)"]
        REL["通过门禁: 签发 release_manifest.json (SHA-256)"]
    end

    subgraph Memory["演进后的组织记忆与自适应策略"]
        FPKB["false_positive_patterns.md + Clean Trap 用例"]
        HBKB["historical_bugs.md + Bug 回归用例 (+可选 Skills)"]
        MP["model_performance.json -> ModelRouter 主力晋升"]
        RCAL["revert_calibration.json -> RiskClassifier 热点升 L2 & 阈值收紧"]
        DASH["guardrail_weekly_report.md (四大业务护栏周报)"]
    end

    D --> SNAP
    R --> SNAP
    O --> SNAP
    SNAP --> DI
    SNAP --> RA
    DI --> FPKB
    RA --> HBKB
    FPKB --> GATE
    HBKB --> GATE
    GATE -- "失败" --> RB
    GATE -- "通过" --> REL
    REL --> MP
    REL --> RCAL
    REL --> DASH
```

### 6.1 Dismiss 误报审核与负样本入库（[dismiss_ingestor.py](src/code_review_agent/feedback/dismiss_ingestor.py)）
- **三分类理由门控（`audit_dismiss_record`）**：
  - `rejected_low_quality`：拦截过短（`< 6` 字符）或 `ok`/`lgtm`/`ignore`/`人工豁免` 等占位敷衍词，或无法提取任何有效安全守护信号的记录；
  - `deferred_risk`：拦截包含 `fix later`/`next sprint`/`tech debt`/`下期`/`先合入`/`紧急上线` 等业务延期接受风险的记录（真问题绝不污染误报库）；
  - `confirmed_fp`：仅批准具备明确安全前置依据的真误报入库。
- **危险信号防污染过滤**：提炼 `guard_signals` 时通过 `HAZARDOUS_NON_GUARD_TOKENS` 拒绝将 `verify_signature`/`unlocked`/`shell`/`eval`/`pickle` 等危险 Sink 误当作安全守护信号，并按根因自动推导默认 `unsafe_counter_signals`。
- **留出集不可变保护（`_assert_not_locked_dataset`）**：写入评测集前强制检查同目录 `.lock` 文件，严禁向留出集（[holdout.json](eval/holdout.json)）自动回流样本。

### 6.2 Git `Revert` 漏报回溯管线（[revert_analyzer.py](src/code_review_agent/feedback/revert_analyzer.py)）
- **精准识别真实故障回滚（`scan_git_revert_commits`）**：扫描 Git 历史解析 `This reverts commit <sha>.` 与标题匹配，自动剔除 `Revert "Revert ..."` / `Reapply ...` 等二次回滚及原提交本身就是 Revert 的记录；
- **缺陷现场还原与复盘**：通过 `git diff orig_sha~1..orig_sha` 与 `git show` 还原前后代码快照，交由 Real LLM（或离线确定性 AST/Diff 分析器）产出 `RevertPostmortem`（根因机理、漏检原因、审查要点与关键词）；
- **四路幂等沉淀**：自动递增编号追加至 `knowledge_base/historical_bugs.md`（带 `cra-revert-meta` 防重）、可选追加检查要点至对应领域 `skills/*.md`、追加 Bug 回归用例至 `eval/dataset.json`、落盘 `feedback/revert_events.jsonl` 并联动回标 `feedback/pr_outcomes.jsonl` 中已放行 PR 的 `escaped_revert = True`。

### 6.3 闭环飞轮编排与原子回滚（[flywheel.py](src/code_review_agent/feedback/flywheel.py)）
- 串联「GitHub 终态拉取 → 内存快照（`false_positive_patterns.md`、`historical_bugs.md`、`dataset.json`、`revert_events.jsonl`、`pr_outcomes.jsonl` 及全部 `skills/*.md`）→ Dismiss 审核入库 → Revert 扫描回溯 → 多变体回归评测门禁 → 自适应校准落盘与发版」；
- 回归门禁默认红线：`Recall >= 95%`、`Precision >= 85%`、`Clean PR FPR <= 5%`。一旦任一指标退化，立即从内存快照**原子恢复全部已修改文件并删除本次新建的 Skill 文件**，返回 `promoted=False, rolled_back=True` 与非零退出码 `2`，阻断坏规则上线；通过则输出带各产物 SHA-256 校验值的 `release_manifest.json`、`model_performance.json`、`revert_calibration.json` 与 `guardrail_weekly_report.md`。

### 6.4 线上反馈自适应校准闭环
- **路由侧（[router.py](src/code_review_agent/llm/router.py)）**：`ModelRouter` 消费 `feedback/model_performance.json`，按线上采纳率与误报率综合分动态晋升最优主力模型，同时严守异构审验边界。
- **风险侧（[risk_classifier.py](src/code_review_agent/agent/risk_classifier.py)）**：`calibrate_risk_policy_from_feedback` 消费 `feedback/revert_calibration.json`（或实时账本）：
  - 凡逃逸 Revert 次数 `>= 2` 或（`>= 1` 且模块 Revert 率 `>= 10%`）的非泛化业务目录前缀（屏蔽 `src/`/`app/`/`lib/` 等顶层根），自动晋升为 `L2` 敏感路径；
  - 若全局 `escaped_revert_rate > 2%`（突破 SLO），自动收紧风险阈值：单文件 L2 阈值 `150 → 100` 行、PR 级 L2 阈值 `300 → 200` 行 / `8 → 5` 文件、L0 快速通道上限 `8 → 4` 行。

---

## 7. 配置项、CLI 与 CI/CD 集成

### 7.1 核心配置开关（[config.py](src/code_review_agent/config.py)）

| 阶段 | 配置项 / 环境变量 | 代码默认值 | 说明 |
| :---: | :--- | :---: | :--- |
| **基础 / P1** | `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `LLM_MODEL` / `FAST_LLM_MODEL` | `None` / `None` / `gpt-4o-mini` / `None` | 默认主/轻量模型配置；所有角色 Key 均为空时自动进入确定性 `Mock` 模式 |
| **P1–P3** | `HUNTER_PRIMARY_*` / `HUNTER_SECONDARY_*` / `CRITIC_PRIMARY_*` / `CRITIC_SECONDARY_*` / `TIE_BREAKER_*` / `INCREMENTAL_RECHECK_*` | 按角色继承/复用 | 6 角色独立 `MODEL`、`API_KEY`、`BASE_URL`、`PROVIDER` 覆盖 |
| **基础 / P1** | `CONFIDENCE_THRESHOLD` / `MAX_EXPLORE_STEPS` / `MAX_VERIFY_STEPS` / `MAX_CONCURRENCY` / `LLM_TIMEOUT_SECONDS` / `HUNK_CONTEXT_LINES` | `0.75` / `4` / `2` / `4` / `45.0` / `30` | L1 置信度门限、探索/核验步数、并发度、超时与动态 Hunk 上下文行数 |
| **P1** | `ENABLE_CRITIC` / `ENABLE_CROSS_MODEL` / `ENABLE_RISK_ROUTING` / `ENABLE_DYNAMIC_HUNK` / `ENABLE_PR_EXPLAINER` / `ENABLE_LLM_EXPLAINER` | 均为 `true`（仅 `LLM_EXPLAINER` 为 `false`） | Phase 1 核心能力开关（支持消融独立启停） |
| **P2** | `ENABLE_DUAL_HUNTER` / `ENABLE_SEMANTIC_DEDUP` / `ENABLE_SECURITY_PASS` / `ENABLE_CROSS_FILE_SYNTH` / `ENABLE_STATIC_PREFLIGHT` / `SARIF_REPORT_PATH` | 均为 `true` / `None` | Phase 2 五大核心能力开关与外部 SARIF v2.1.0 路径 |
| **P3** | `ENABLE_INCREMENTAL_REVIEW` / `FAIL_ON` / `MAX_REVIEW_FIX_ROUNDS` / `ALLOW_AUTHOR_SELF_DISMISS_SECURITY` | `true` / `none` / `3` / `false` | 跨 Commit 增量开关、阻断门禁策略（`blocking`/`security`/`none`）、自动修复熔断上限、是否允许作者自审安全豁免 |
| **P3** | `GITHUB_TOKEN` / `GITHUB_REPOSITORY` / `GITHUB_API_URL` | `None` / `None` / `https://api.github.com` | GitHub REST v3 & GraphQL v4 集成凭证与端点 |
| **P4** | `ENABLE_REPO_RULES` / `ENABLE_NEGATIVE_EXAMPLES` / `ENABLE_ADAPTIVE_ROUTING` / `ENABLE_REVERT_CALIBRATION` | 均为 `true` | Phase 4 仓库规范发现、负样本抑制、按采纳率自适应路由与按 Revert 率阈值校准开关 |
| **观测** | `SENSITIVE_PATH_PATTERNS` / `MODEL_PRICING_JSON` / `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` / `LANGFUSE_HOST` | 29 类默认 / 内置表 / `None` | 自定义敏感路径、自定义费率表与 Langfuse 全链路及业务 Score 上报 |

### 7.2 CLI、飞轮与周报命令行入口

- **主审查与 GitHub 门禁同步 CLI**（[cli.py](src/code_review_agent/cli.py) / `code-review-agent`）：
  ```bash
  # 1) CI PR 增量审查 + 行内评论 + 自动消警 + Check Run 阻断门禁
  uv run python -m code_review_agent.cli target_repo \
    --base "$BASE_SHA" --head "$HEAD_SHA" \
    --github-pr 42 --sync-github --fail-on blocking \
    --sarif preflight.sarif \
    --state-file .cra_review_state.json \
    --output-md review_report.md --output-json review_report.json

  # 2) 本地开发期 Shift-Left 自检（STAGED / WORKTREE / 人工豁免 / 自动修复轮次）
  uv run python -m code_review_agent.cli . --hook-mode pre-commit
  uv run python -m code_review_agent.cli . --base WORKTREE --dismiss "cra-a1b2c3d4:网关已统一验签" --auto-fix-round

  # 3) PR 合并关闭后采集终态业务反馈并输出护栏周报
  uv run python -m code_review_agent.cli . --mock --base HEAD --head HEAD \
    --github-pr 42 --collect-pr-feedback --guardrail-report guardrail_weekly_report.md
  ```
- **Phase 4 闭环数据飞轮 CLI**（[flywheel.py](src/code_review_agent/feedback/flywheel.py)）：
  ```bash
  uv run python -m code_review_agent.feedback.flywheel \
    --repo /path/to/target_repo --dataset eval/dataset.json \
    --github-repo owner/repo --github-prs 41,42 --output-dir feedback
  ```
- **独立业务护栏周报 CLI**（[tracer.py](src/code_review_agent/observability/tracer.py)）：
  ```bash
  uv run python -m code_review_agent.observability.tracer \
    --traces-dir traces --feedback-dir feedback \
    --output-md eval/phase4_guardrail_dashboard.md
  ```

### 7.3 GitHub Actions 三 Job 工程流水线（[.github/workflows/ai-code-review.yml](.github/workflows/ai-code-review.yml)）

1. **Job 1 — `ai-review`（`AI Code Review Gate`）**：
   - 触发于 `pull_request`（`opened` / `synchronize` / `reopened`）及携带 `/dismiss` 且 `author_association ∈ {OWNER, MEMBER, COLLABORATOR}` 的 `pull_request_review_comment` / `issue_comment`（自动屏蔽 `[bot]` 防死循环）；
   - **可信代码隔离检出**：将 Agent 自身从受信任 `base.sha` 检出到 `_agent/`，将待审 PR 代码检出到隔离目录 `target_repo/`（`fetch-depth: 0` 且 `persist-credentials: false`），杜绝恶意 PR 通过篡改 Agent 代码窃取 Secrets 或绕过审查；
   - 运行可选 Semgrep SARIF → 执行 CLI `--sync-github --fail-on blocking` → 写入 `GITHUB_STEP_SUMMARY` 并上传 `.cra_review_state.json`、`review_report.json` 与 `dismissed_findings.jsonl` Artifact。
2. **Job 2 — `collect-pr-feedback`**：触发于 `pull_request.closed` 且 `merged == true`，从受信任基线运行 `--collect-pr-feedback --guardrail-report`，采集终态采纳/误报/逃逸 Revert 账本并归档 `pr_outcomes.jsonl`。
3. **Job 3 — `data-flywheel`**：按每周一 `0 2 * * 1`（`schedule`）或 `workflow_dispatch` 定时执行 `code_review_agent.feedback.flywheel`，扫描全量历史 Revert 与 Dismiss 反馈，过回归门禁后产出周度护栏看板、`release_manifest.json` 与自适应校准配置。

---

## 8. 安全边界与工程容错护栏矩阵

| 风险 / 失效场景 | 对应防护机制 | 实现位置 |
| :--- | :--- | :--- |
| Prompt 注入诱导读取仓库外敏感文件 | OpenAI Schema 隐藏 `repo_path` + 服务端强制注入 + `_resolve_safe_file` 父目录越界拦截 | `mcp_bridge.py`, `git_server.py`, `code_intel_server.py` |
| 恶意 PR 篡改 CI 审查脚本或 `REVIEW_RULES.md` 投毒豁免 | Actions 分离检出可信 `_agent` (`base.sha`) 与待审 `target_repo` (`head.sha`)；仓库规范与仓内负样本强制通过 `git ls-tree`/`git show` 从 `pr_base_ref` 读取并拒绝符号链接 (`120000`)；修改规则文件强制升 `L2` | `ai-code-review.yml`, `loader.py`, `knowledge_base.py`, `graph.py` |
| 同文件无关 Hunk 的 `EXEMPT` 跨函数误压高危漏洞 | `_extract_local_exempt_snippet` 严格限定告警行 `±8` 行局部窗口；`blocking_security` 与 `deterministic` 告警永不走快捷豁免 | `graph.py` (`verifier_node`) |
| 负样本库误杀真实裸奔漏洞或吞掉复合独立缺陷 | `evaluate_negative_pattern_suppression` 剔除 `-` 删除行、强校验 `guard_signals` 存在且无 `unsafe_counter_signals`、并校验候选根因集合为负样本子集 | `knowledge_base.py` |
| PR 作者自审 `/dismiss` 绕过安全阻断或无权限路人刷指令 | GitHub Actions 与客户端双层校验 `OWNER/MEMBER/COLLABORATOR`；阻断级安全漏洞默认禁止 PR 作者本人自审豁免（`allow_author_self_dismiss_security=False`） | `ai-code-review.yml`, `github_pr.py`, `graph.py` |
| 开发者推送无关 Commit 或 Force-Push 绕过未决门禁 | `is_ancestor_commit` 识别 Force-Push/Rebase 自动回退全量重审；增量模式下未触及文件零 Token 延续 `open_findings`，绝不静默消警 | `git_server.py`, `graph.py`, `lifecycle.py` |
| 自动化修复代理陷入无限刷提交/烧 Token 死循环 | 状态机内置 `MAX_REVIEW_FIX_ROUNDS = 3` 熔断器，超限返回 `exit_code=3` 与 Claude Code `continue=False` 强制转交人工重构 | `config.py`, `lifecycle.py`, `graph.py`, `cli.py` |
| 敷衍/延期 `/dismiss` 污染负样本库或飞轮修改留出集 | `audit_dismiss_record` 过滤占位词与 `deferred_risk` 并剔除危险 Sink 词；`_assert_not_locked_dataset` 拒绝写入含 `.lock` 的留出集；飞轮回归退化时从内存快照原子回滚 KB/Eval/JSONL/Skills | `dismiss_ingestor.py`, `revert_analyzer.py`, `flywheel.py` |
| 泛化顶层目录（`src/`/`app/`）因单次 Revert 导致全仓误升 L2 | `extract_hotspot_module_prefix` 识别并跳过 `GENERIC_SOURCE_ROOTS` 下钻到二级模块前缀；热点晋升需 `reverted_prs >= 2` 或 `rate >= 10%` | `tracer.py`, `risk_classifier.py` |
| 模型陷入工具调用死循环 / 输出坏 JSON / Provider 故障 / Critic 漏 ID | Doom Loop Guard + 步数上限 `tool_choice="none"`；`llm_review_repair` JSON 自愈；`ROLE_FALLBACK_ORDER` + 退避重试 + `asyncio.gather(..., return_exceptions=True)`；漏 ID 补充重试，仍缺失则 Fail-Closed 标 `needs_manual_check` 折叠 | `graph.py`, `router.py` |
| 历史旧代码混入告警 / 跨文件与多模型重复告警 / 伪装共识 | 静态扫描限定 `+` 行 + LLM AST/Hunk `±15` 行护栏；AST 函数 + 跨文件调用边并查集聚类；按底层 `llm:{provider}:{model}` 计数独立支撑单元，L2 独报标 `solo_hunter=True` 强制升格 Mode B + MCP 复核 | `static_analysis_server.py`, `semantic_dedup.py`, `graph.py` |
| 大文件（>500 行）尾部截断 / GitHub 行内评论 422 / Fork PR 403 | `read_diff_hunk_windows` 动态窗口；PR Diff `RIGHT` 行号映射 + ±5 吸附 + 422 摘要降级；Check Run 401/403 权限不足时降级为 CLI 退出码阻断 | `git_server.py`, `github_pr.py` |

---

## 9. 自动化评测体系、量化表现与测试覆盖

### 9.1 6-Way 消融变体与多 Commit 增量评测设计（[runner.py](src/code_review_agent/eval/runner.py)）

评测引擎将每条 JSON 用例现场 `git init` 物化为真实多提交临时仓库，端到端走完整 MCP 链路，支持 **6 组架构变体同场消融** 及 **Phase 3 多 Commit 演进评测（`--incremental-dataset`）**：

| 消融变体 | 启用能力 | 对照目的 |
| :--- | :--- | :--- |
| `baseline_prompt` | 裸单轮 Diff Prompt（无 MCP/Skill/RAG/Critic） | 衡量无工程框架的纯模型基线 |
| `hybrid_no_critic` | LangGraph + Triage + MCP + Skill + RAG + L1 过滤 | 衡量上游上下文装配的召回与基础降噪 |
| `hybrid_full` | v0.1 基线（400 行硬窗口 + 同模型单批 Critic） | 衡量各阶段相对初版系统的真实增益 |
| `hybrid_cross_model` | Phase 1 全量（风险路由 + 动态 Hunk + Mode A/B 异构审验） | 衡量 Phase 1 异构交叉审验与动态窗口收益 |
| `hybrid_phase2` | Phase 2 全量（+静态前置 + Mode C 双猎手 + 安全专审 + 跨文件合成 + 两级语义聚类） | 衡量 Phase 2 全链路综合表现 |
| `hybrid_phase4` | Phase 4 全量（+仓库级 `REVIEW_RULES.md`/`CLAUDE.md` + `false_positive_patterns.md` 负样本抑制 + 自适应校准） | 衡量组织记忆与负样本抑制的独立增益 |

### 9.2 评测防过拟合与统计严谨性

- **全局最高命中一对一打分 + LLM-as-a-Judge**：先按关键词命中数降序贪心一对一归因，未命中项可选 `--llm-judge` 语义复判；复合告警覆盖多 Bug 允许复用而不误加 FP。
- **重复稳定性统计（`--repeats N`）**：输出均值 ± 标准差、min~max 区间及跨重复累计的 **Pooled** 指标。
- **SHA-256 留出集防篡改锁（[holdout.lock](eval/holdout.lock)）**：[holdout.json](eval/holdout.json)（15 个独立 PR：7 Bug PR / 8 Clean PR）锁定哈希，任何篡改触发 `_verify_dataset_lock` 拒绝运行，飞轮同样硬性禁止写入（详见 [HOLDOUT_PROTOCOL.md](eval/HOLDOUT_PROTOCOL.md)）。
- **离线双口径重打分（`--rescore`）**：在不重跑 LLM 前提下并列报告 **Strict（严格口径）** 与 **Adjudicated（裁决口径：干净 PR 永远严格计 FP）**。

### 9.3 实测量化表现摘要

1. **Phase 1 — 4-Way Real LLM 消融（16 PR 开发集，`hunter=deepseek-v4-pro` / `critic=k3.1-pro`，见 [eval_report.md](eval/eval_report.md)）**：
   - `baseline_prompt`：Recall `100.0%`、Precision `12.5%`、F1 `22.2%`、Clean FPR `100.0%`（77 条误报）；
   - `hybrid_full`（v0.1 同模型）：Recall `81.8%`、Precision `75.0%`、F1 `78.3%`、Clean FPR `14.3%`；
   - `hybrid_cross_model`（Phase 1）：Recall **`100.0%`**、Precision **`91.7%`**、F1 **`95.7%`**、Clean FPR **`0.0%`**（误报压降至 1 条）。
2. **Phase 2 — 3 次重复 Real LLM 稳定性评测（22 PR：13 Bug PR 共 17 Bug + 9 Clean/Trap PR，`deepseek-v4-pro` + `k3.1-pro`，见 [phase2_ablation.md](eval/phase2_ablation.md) 与 [eval_adjudicated.md](eval/eval_adjudicated.md)）**：

| 变体（3 次重复 Pooled 合并） | Pooled Recall | Strict Precision → Adjudicated | Strict F1 → Adjudicated | Clean FPR | 平均 Token/PR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `hybrid_cross_model` (Phase 1) | `92.2%` (47/51) | `95.9%` → **`100.0%`** | `94.0%` → **`95.9%`** | **`0.0%`** | `7,738 ± 668` |
| `hybrid_phase2` (Phase 2 全量) | **`96.1%`** (49/51) | `94.2%` → **`100.0%`** | **`95.2%`** → **`98.0%`** | **`0.0%`** | `10,758 ± 699` |

3. **留出集校准启示（15 PR 留出集，见 [CALIBRATION.md](eval/CALIBRATION.md)）**：在完全未见的新 PR 上，`hybrid_cross_model` 保持了更高的泛化召回（`95.2%` vs `hybrid_full` `85.7%`），并暴露出精确坐标去重下的跨文件重复告警噪声，直接驱动了 Phase 2 的 `semantic_cluster_dedup` 跨文件调用边去重设计。
4. **Phase 3 — 多 Commit 持续增量与自动消警评测（6 组演进 PR 共 15 次事件，其中 9 次后续增量事件，见 [phase3_incremental_report.md](eval/phase3_incremental_report.md)）**：

| 指标项 | Phase 2 全量重跑 (`full_rerun`) | Phase 3 增量闭环 (`incremental_lifecycle`) | 增益 / DoD 结论 |
| :--- | :---: | :---: | :---: |
| 后续 Push 平均 Token 消耗 | `4476.7` | **`1555.6`** | **节省 `65.2%`**（✅ 满足 `≥ 60%` DoD） |
| 跨 Commit 自动消警与延续准确率 | - | **`100.0%`** | ✅ 100% 精准消警且防无关提交绕过 |
| Check Run 阻断/放行门禁准确率 | - | **`100.0%`** | ✅ 红绿灯切换与 `/dismiss` 零扫描 Token 豁免零误差 |

5. **Phase 4 — 6-Way 组织记忆消融评测与业务护栏观测看板（24 PR 开发集：14 Bug PR 共 18 Bug + 10 Clean/Trap PR，见 [phase4_ablation.md](eval/phase4_ablation.md) 与 [phase4_guardrail_dashboard.md](eval/phase4_guardrail_dashboard.md)）**：

| 架构变体（确定性 Mock 6-Way 对照） | Recall | Precision | F1 Score | Clean FPR | TP / FN / FP |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `baseline_prompt` | `50.0%` | `45.0%` | `47.4%` | `100.0%` | 9 / 9 / 11 |
| `hybrid_full` (v0.1) | `72.2%` | `81.2%` | `76.5%` | `30.0%` | 13 / 5 / 3 |
| `hybrid_cross_model` (Phase 1) | `72.2%` | `92.9%` | `81.2%` | `10.0%` | 13 / 5 / 1 |
| `hybrid_phase2` (Phase 2) | `94.4%` | `94.4%` | `94.4%` | `10.0%` | 17 / 1 / 1 |
| **`hybrid_phase4` (Phase 4 全量)** | **`100.0%`** (`+5.6pp`) | **`100.0%`** (`+5.6pp`) | **`100.0%`** (`+5.6pp`) | **`0.0%`** (`-10.0pp`) | **18 / 0 / 0** |

> 增量用例验证：`bug_14_repo_review_rules_forbidden_pattern` 验证仓库级 `REVIEW_RULES.md` 无需改 Agent 代码即可捕获业务自定义禁令；`clean_10_gateway_verified_jwt_negative_trap` 验证负样本抑制库可精准拦截上游网关已验签场景的 JWT 误报而不影响 `bug_10` 真实漏洞检出。

### 9.4 单元测试与端到端闭环套件（52 项）

| 测试文件 | 数量 | 核心验证点 |
| :--- | :---: | :--- |
| [test_phase1.py](tests/test_phase1.py) | `10` | Provider 家族推断与异构校验、单点超时自动降级、并发隔离故障 Provider、Mode B 1:1 触发 Tie-breaker、Mode A 漏 ID 重试与 `needs_manual_check`、截断证据触发双席位 MCP、CODEOWNERS 与 L0/L1/L2 分级、500+ 行动态 Hunk 与作用域护栏、按模型计费、Mock 端到端全图字段 |
| [test_phase2.py](tests/test_phase2.py) | `10` | C++ Tree-sitter 符号/定义/跨文件引用与跳过注释字符串、`1100+` 文件大仓 P95 `< 300ms` 与增量同步、静态前置分层融合与 Hunk 过滤、SARIF v2.1.0 导入、纯删除 Diff 零误报与 import 别名追踪、跨文件调用边去重与独立双缺陷保护、L2 双猎手共识与 Solo-Hunter 强制 MCP 核验、短词边界防误并（`bug_10`）、双 Provider 防自证伪装共识、独立 `security_auditor` 与未改动调用方跨文件检测 |
| [test_phase3.py](tests/test_phase3.py) | `11` | Finding 稳定指纹跨行号平移不变性、隐藏状态块编解码与 `/dismiss` 反馈落盘、GitHub PR Diff 右侧行号精准映射与 422 容错降级、L2 `risk:high` 标签与 `CODEOWNERS` 自动请求（防自审）、GitHub REST+GraphQL 三步端到端闭环（首次红灯行内评论 → 增量修复自动消警关闭 Thread 且单条 Summary 无刷屏 → `/dismiss` 零扫描 Token 转绿灯）、文件删除消警与 Force-Push 回退、跨文件对端修复自动消警与顶层行号平移、`STAGED` Hook 自检、Claude Code Stop Hook 协议与 `MAX_REVIEW_FIX_ROUNDS = 3` 熔断护栏、防作者自审安全豁免、多 Commit 增量省 Token `65.2%`（`>= 60%` DoD） |
| [test_phase4.py](tests/test_phase4.py) | `11` | 仓库级 `REVIEW_RULES.md`/`CLAUDE.md` 受信任 `base_ref` 读取与层级就近覆盖（`FORBID`/`EXEMPT` 双向优先级）、同文件局部 `±8` 行豁免防连坐、Critic 子目录规范注入与负样本删行/短路安全校验、`/dismiss` 防误提危险信号与留出集锁保护、Git `Revert` 回溯（过滤二次 Revert）与 GitHub PR 终态加固、4 大业务护栏多轮去重周报与模块级路由/阈值校准、全闭环飞轮发版与 `skills/`+JSONL 原子回滚 |
| [test_eval_scorer.py](tests/test_eval_scorer.py) | `4` | 全局最高命中一对一分配、无关告警计 FP、干净 PR 永不豁免 `acceptable`、复合告警覆盖双 Bug 不加 FP |
| [test_robustness.py](tests/test_robustness.py) | `3` | 单 Provider 瞬时超时同端点退避重试、异构链不重复加同端点重试、持续 LLM 故障降级不崩溃 |
| [test_dataset_lock.py](tests/test_dataset_lock.py) | `3` | 留出集 SHA-256 锁校验通过与篡改拦截、无锁文件放行、仓库真实 `holdout.lock` 一致性 |

---

## 10. 演进状态总结

结合 [ROADMAP.md](ROADMAP.md)，**Phase 1 ~ Phase 4 四大阶段已全部落地并通过 52 项单元与端到端闭环回归验证**：系统已形成从「本地 Shift-Left Hook → 风险分层 10 节点多模型交叉审验 → 跨 Commit 增量收敛与 GitHub PR 门禁 → 线上 Dismiss/Revert 组织记忆飞轮与业务护栏自适应校准」的完整工程闭环。
