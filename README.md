# Code Review Agent（Risk-Routed + Dual-Hunter Mode C + Security/Cross-File Pass + Static Preflight + Multi-Lang Tree-sitter + Hybrid RAG）

面向研发效能的 AI Code Review Agent 系统（已完成 **Phase 1 + Phase 2**：风险分级路由、确定性静态扫描前置层、L2 双异构模型并行猎杀与函数/跨文件语义聚类去重、独立安全专审与跨文件契约合成、Python/C++ Tree-sitter 大仓倒排索引与异构审验分离）。

## 架构概览

```mermaid
flowchart TD
    S(["START"]) --> C["collect_diff (git-mcp: Python / C/C++ / CI Workflow)"]
    C --> T["triage_and_classify_risk (低价值跳过 + CODEOWNERS + L0/L1/L2 风险分级)"]
    T --> ST["static_preflight (Python AST / Ruff / Bandit / Cppcheck / SARIF 分层融合)"]
    ST -. "L0/L1 单模型 · L2 双异构猎手 (Mode C)" .-> R["review_file (动态 Hunk + Python/C++ AST + Skill + RAG)"]
    ST -. "L2 或敏感攻击面并行" .-> SEC["security_auditor (污点追踪独立安全专审, blocking_security=True)"]
    R --> XF["pr_cross_file_synthesizer (PR 级跨文件签名/返回值/长度契约检查)"]
    SEC --> XF
    XF --> CL["semantic_cluster_dedup (AST 函数级 + 跨文件调用边分桶 + 根因语义聚类去重)"]
    CL --> V["verifier (确定性静态直通 + Mode A/B 异构审验 + Solo-Hunter MCP 复核 + Tie-breaker)"]
    V --> EX["pr_explainer (改动意图 + Blast Radius 影响面 + 审批焦点)"]
    EX --> E(["END (JSON / Markdown 报告 + Trace)"])
```

### 核心模块
- **多模型路由与优雅降级**：[router.py](src/code_review_agent/llm/router.py)（支持 `hunter_primary` / `hunter_secondary` / `critic_primary` / `critic_secondary` / `tie_breaker` 多 Provider 异构配置、Mode C 双猎手差异化检测、第三方异构 Critic 挑选与超时/429 自动故障转移）。
- **风险分级与 CODEOWNERS 路由**：[risk_classifier.py](src/code_review_agent/agent/risk_classifier.py)（综合敏感路径、高危代码信号、函数签名变更、变更规模与 `CODEOWNERS` 输出 `L0/L1/L2` 与 `recommended_human_approvals`）。
- **三大 MCP Server**：
  - [git_server.py](src/code_review_agent/mcp_servers/git_server.py)：含 `read_diff_hunk_windows` 动态上下文窗口，消除 400 行硬编码截断；
  - [code_intel_server.py](src/code_review_agent/mcp_servers/code_intel_server.py)：支持 **Python + C/C++ (`tree-sitter-cpp`)** AST 符号提取、定义查找与跨文件引用检索，内置**仓库级内存倒排词表 + 惰性 AST 缓存**（1100+ 文件仓库单次 `find_symbol_references` P95 `< 30ms`）；
  - [static_analysis_server.py](src/code_review_agent/mcp_servers/static_analysis_server.py)：自动探测 `ruff` / `bandit` / `cppcheck` + 内置确定性 Python/C++ AST 规则 + **SARIF v2.1.0** 报告导入，对齐 Diff Hunk 输出直通告警与上下文线索。
- **函数级与跨文件语义聚类去重**：[semantic_dedup.py](src/code_review_agent/agent/semantic_dedup.py)（结合 AST 函数边界与跨文件调用边消除多源/跨文件同根因重复告警，同时保护同函数内独立双缺陷，并对 L2 单猎手独报项强制升级异构 Critic + MCP 核验）。
- **多视角审查状态机与 PR Explainer**：[graph.py](src/code_review_agent/agent/graph.py) + [explainer.py](src/code_review_agent/agent/explainer.py)（集成 Mode C 双猎手、独立 `security_auditor`、`pr_cross_file_synthesizer`、Mode A/B 异构核验与变更导读）。
- **全链路可观测性**：[tracer.py](src/code_review_agent/observability/tracer.py)（按模型维度真实费率计费，统计 `model_agreement_rate`、`tie_breaker_rate`、`static_interception_rate` 与 `provider_fallback_count`）。
- **5-Way 自动化消融评测**：[dataset.json](eval/dataset.json)（22 个多文件 PR：覆盖大文件、`pre_existing` 陷阱、L2 隐蔽鉴权双缺陷、跨文件契约破坏、静态前置+安全专审及 C++ 跨文件陷阱）+ [runner.py](src/code_review_agent/eval/runner.py)（对比 `baseline_prompt` / `hybrid_no_critic` / `hybrid_full` / `hybrid_cross_model` / `hybrid_phase2`）。

## 快速运行

```bash
cd code-review-agent
cp .env.example .env

# 1. 运行 Phase 1 + Phase 2 全量单元测试套件（30 项，含 1100+ 文件大仓 <300ms 性能基准）
uv run python -m unittest discover -s tests -v

# 2. 审查最近一次提交并导出 Markdown / JSON 报告（可选接入外部 Semgrep/CodeQL SARIF）
uv run python -m code_review_agent.cli . --base HEAD~1 --head HEAD \
  --output-md review_report.md \
  --output-json review_report.json

# 3. 运行 5-Way 自动化消融评测（真实模型 + LLM-as-a-Judge）
uv run python -m code_review_agent.eval.runner --llm-judge

# 4. 离线 Mock 模式快速自检 5-Way 评测管线（22 PRs）
uv run python -m code_review_agent.eval.runner --mock

# 5. 重复评测（均值 ± 标准差）与离线 GT 裁决重打分
uv run python -m code_review_agent.eval.runner --llm-judge --variants hybrid_cross_model,hybrid_phase2 --repeats 3
uv run python -m code_review_agent.eval.runner --rescore
```

> Phase 1 校准与留出集协议详见 [eval/CALIBRATION.md](eval/CALIBRATION.md) 与 [eval/HOLDOUT_PROTOCOL.md](eval/HOLDOUT_PROTOCOL.md)。
