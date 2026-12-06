# Code Review Agent

> **架构状态**：已确认采用 **v0.5 目标架构**（[ARCHITECTURE.md](ARCHITECTURE.md)），新路线图按 **S0–S4 上线阶段**组织（[ROADMAP.md](ROADMAP.md)）。当前 `src/` 代码为 **v0.4 实现基线**（原 Phase 1–4 现状态为“已实现，待线上验证”，历史文档存档于 [docs/archive/ARCHITECTURE_v0.4.md](docs/archive/ARCHITECTURE_v0.4.md) 与 [docs/archive/ROADMAP_v0.4.md](docs/archive/ROADMAP_v0.4.md)），以下架构图与快速运行命令对应当前可运行的 v0.4 代码。

面向研发效能的 AI Code Review Agent 系统（当前 v0.4 基线已实现：风险分级路由与按 Revert 率自适应校准、确定性静态扫描前置层、L2 双异构模型并行猎杀与函数/跨文件语义聚类去重、独立安全专审与跨文件契约合成、Python/C++ Tree-sitter 大仓倒排索引、异构审验分离与按采纳率自适应调优、跨 Commit 增量审查与自动消警、GitHub PR 行内评论 + Check Run 阻断门禁、仓库级 `REVIEW_RULES.md`/`CLAUDE.md` 就近加载、`false_positive_patterns.md` 负样本抑制、`/dismiss` & 线上 `Revert` 自动回流闭环飞轮及 4 大业务结果护栏周报看板）。

## 架构概览

```mermaid
flowchart TD
    S(["START (PR / Push / STAGED / WORKTREE)"]) --> C["collect_diff (全量 base..head · 增量 last_sha..head · STAGED/WORKTREE)"]
    C --> T["triage_and_classify_risk (低价值跳过 + CODEOWNERS + L0/L1/L2 风险分级)"]
    T --> ST["static_preflight (Python AST / Ruff / Bandit / Cppcheck / SARIF 分层融合)"]
    ST -. "L0/L1 单模型 · L2 双异构猎手 (Mode C)" .-> R["review_file (动态 Hunk + Python/C++ AST + Skill + RAG)"]
    ST -. "L2 或敏感攻击面并行" .-> SEC["security_auditor (污点追踪独立安全专审, blocking_security=True)"]
    R --> XF["pr_cross_file_synthesizer (PR 级跨文件签名/返回值/长度契约检查)"]
    SEC --> XF
    XF --> CL["semantic_cluster_dedup (AST 函数级 + 跨文件调用边分桶 + 根因语义聚类去重)"]
    CL --> V["verifier (确定性静态直通 + Mode A/B 异构审验 + Solo-Hunter MCP 复核 + Tie-breaker)"]
    V --> LF["finding_lifecycle (稳定指纹 + 增量轻量复核自动消警 + /dismiss 豁免 + Auto-Fix 3轮熔断)"]
    LF --> EX["pr_explainer (改动意图 + Blast Radius 影响面 + 审批焦点)"]
    EX --> E(["PR Inline Review + 单条滚动 Summary + Check Run 门禁 + Trace/Feedback"])
```

### 核心模块
- **多模型路由与优雅降级**：[router.py](src/code_review_agent/llm/router.py)（支持 `hunter_primary` / `hunter_secondary` / `critic_primary` / `critic_secondary` / `tie_breaker` / `incremental_recheck` 6 角色异构配置、Mode C 双猎手检测与超时/429 自动故障转移）。
- **风险分级与 PR 治理联动**：[risk_classifier.py](src/code_review_agent/agent/risk_classifier.py)（综合敏感路径、高危代码信号、变更规模与 `CODEOWNERS` 输出 `L0/L1/L2`、自动同步 `risk:low` / `risk:medium` / `risk:high` 标签并在 `L2` 请求 `CODEOWNERS` 评审）。
- **三大 MCP Server**：
  - [git_server.py](src/code_review_agent/mcp_servers/git_server.py)：支持全量、增量 Commit、Force-Push 祖先检测、`STAGED` 暂存区、`WORKTREE` 工作区与 `read_diff_hunk_windows` 动态上下文窗口；
  - [code_intel_server.py](src/code_review_agent/mcp_servers/code_intel_server.py)：支持 **Python + C/C++ (`tree-sitter-cpp`)** AST 符号提取、定义查找与仓库级内存倒排词表加速（1100+ 文件大仓 P95 `< 30ms`）；
  - [static_analysis_server.py](src/code_review_agent/mcp_servers/static_analysis_server.py)：自动探测 `ruff` / `bandit` / `cppcheck` + 内置确定性规则 + **SARIF v2.1.0** 导入。
- **Finding 生命周期与熔断护栏**：[lifecycle.py](src/code_review_agent/agent/lifecycle.py)（稳定指纹 `finding_id = hash(file + symbol + category + normalized_root_cause)`、跨 Commit 轻量复核 Auto-Resolve、`/dismiss <原因>` 豁免落盘及 `MAX_REVIEW_FIX_ROUNDS = 3` 自动修复熔断）。
- **GitHub PR 深度集成与终态采集**：[github_pr.py](src/code_review_agent/integrations/github_pr.py)（Pull Request Review API 精准行内评论、锚点就地更新唯一顶部 Summary、GraphQL `resolveReviewThread` 自动消警、Check Run 阻断门禁，以及 `collect_pr_terminal_feedback` 采集已合并 PR 采纳/误报/逃逸 Revert 终态）。
- **组织记忆与数据飞轮闭环**：[loader.py](src/code_review_agent/skills/loader.py) + [knowledge_base.py](src/code_review_agent/rag/knowledge_base.py) + [feedback/](src/code_review_agent/feedback/)（按目录层级自动发现目标仓 `REVIEW_RULES.md`/`CLAUDE.md`、正负样本双索引隔离检索 `false_positive_patterns.md`、`/dismiss` 理由审核入库、`Revert` 漏报回溯及带回归评测门禁与失败原子回滚的 `flywheel.py`）。
- **开发期 Shift-Left Hooks**：[install-hooks.sh](scripts/install-hooks.sh) + [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml)（一键安装 `pre-commit` / `pre-push` / Claude Code Agent Hook）。
- **全链路业务护栏可观测性与多维评测**：[tracer.py](src/code_review_agent/observability/tracer.py) + [runner.py](src/code_review_agent/eval/runner.py)（聚合 `finding_acceptance_rate` / `fp_dismiss_rate` / `auto_resolved_rate` / `escaped_revert_rate` 四大业务护栏指标并输出分周趋势周报，支持 6-Way 消融评测与 `--incremental` 多 Commit 持续收敛基准）。

## 快速运行

```bash
cd code-review-agent
cp .env.example .env

# 1. 运行 Phase 1 ~ Phase 4 全量单元测试套件（52 项，含大仓基准、GitHub PR 三步演练与数据飞轮闭环）
uv run python -m unittest discover -s tests -v

# 2. 持续增量审查 + 阻断式门禁（自动发现目标仓 REVIEW_RULES.md / CLAUDE.md 并注入负样本抑制）
uv run python -m code_review_agent.cli . --base main --head HEAD \
  --fail-on blocking \
  --state-file .cra_review_state.json \
  --output-md review_report.md \
  --output-json review_report.json \
  --guardrail-report feedback/guardrail_weekly_report.md

# 3. 人工豁免误报告警（解除阻断并写入 feedback/dismissed_findings.jsonl）
uv run python -m code_review_agent.cli . --base main --head HEAD \
  --fail-on blocking \
  --state-file .cra_review_state.json \
  --dismiss "cra-xxxxxxxx:已由上游 @require_verified_gateway 完成验签"

# 4. 运行 Phase 4 数据飞轮闭环（Dismiss/Revert 采集 -> 知识库 & Eval 更新 -> 回归门禁 -> 发版清单）
uv run python -m code_review_agent.feedback.flywheel --repo . --mock

# 5. 单独生成业务结果护栏周度观测看板
uv run python -m code_review_agent.observability.tracer \
  --traces-dir traces --feedback-dir feedback \
  --output-md feedback/guardrail_weekly_report.md

# 6. 一键安装本地开发期 pre-commit / pre-push / Claude Code Hooks
bash scripts/install-hooks.sh . all

# 7. 运行 Phase 3 多 Commit 增量审查基准 & 6-Way 自动化消融评测
uv run python -m code_review_agent.eval.runner --incremental --mock
uv run python -m code_review_agent.eval.runner --llm-judge
uv run python -m code_review_agent.eval.runner --mock
```

> 目标架构（v0.5）见 [ARCHITECTURE.md](ARCHITECTURE.md)，S0–S4 迁移路线图见 [ROADMAP.md](ROADMAP.md)；当前代码对应的 v0.4 架构存档见 [docs/archive/ARCHITECTURE_v0.4.md](docs/archive/ARCHITECTURE_v0.4.md)；校准与留出集协议详见 [eval/CALIBRATION.md](eval/CALIBRATION.md) 与 [eval/HOLDOUT_PROTOCOL.md](eval/HOLDOUT_PROTOCOL.md)。
