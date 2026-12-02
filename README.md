# Code Review Agent（LangGraph + MCP + Tree-sitter + Skill + Hybrid RAG + Critic）

面向研发效能的 AI Code Review Agent 系统。

## 架构概览

```mermaid
flowchart TD
    S(["START"]) --> C["collect_diff (git-mcp)"]
    C --> T["triage_files (跳过极小 __init__.py / 纯注释 / 空 Diff)"]
    T -. "Send 动态并发 + Semaphore 限流" .-> R["review_file (Hybrid 节点)"]
    subgraph Hybrid["review_file 节点内部"]
        SK["渐进式 Skill 路由"] --> L["受限 ReAct Loop (max_steps=4)"]
        KB["Hybrid RAG (BM25 + Dense Vector + RRF)"] --> L
        L <-->|"按需跨文件探索 + PR 级缓存"| MCP["Git MCP / Tree-sitter Code-Intel MCP"]
    end
    R --> V["verifier (L1 硬规则去重降噪 + L2 Critic LLM 反方证伪)"]
    V --> E(["END"])
```

### 核心模块
- **双 MCP Server**：[git_server.py](src/code_review_agent/mcp_servers/git_server.py)（Git Diff/读取/提交历史，带路径越界防护与截断）+ [code_intel_server.py](src/code_review_agent/mcp_servers/code_intel_server.py)（Tree-sitter Python AST 符号定义与跨文件引用）。
- **MCP Client Bridge**：[mcp_bridge.py](src/code_review_agent/agent/mcp_bridge.py)（动态 OpenAI Tool Schema 转换、`repo_path` 服务端安全注入、PR 级只读调用缓存）。
- **渐进式 Skill 体系**：`skills/` + [loader.py](src/code_review_agent/skills/loader.py)（启动仅加载 Frontmatter 元数据，按文件类型与 Diff 特征动态加载 Top-2 领域 Skill，内置并发安全、I/O 可靠性、安全校验与 C++/嵌入式控制 4 套 Skill）。
- **Hybrid RAG 知识库**：`knowledge_base/` + [knowledge_base.py](src/code_review_agent/rag/knowledge_base.py)（代码标识符感知分词 + Okapi BM25 + 本地稠密特征向量 + RRF 融合排序）。
- **Hybrid LangGraph + 两级 Verifier**：[graph.py](src/code_review_agent/agent/graph.py)（前置 Triage 过滤、并发限流、节点内按需 MCP 探索 Loop、L1 规则门控 + L2 对抗式 Critic LLM 证伪）。
- **CI/CD 集成**：[.github/workflows/ai-code-review.yml](.github/workflows/ai-code-review.yml)（PR 触发自动审查并回写 Markdown 报告）。

## 快速运行

```bash
cd code-review-agent
cp .env.example .env

# 审查最近一次提交并导出 Markdown / JSON 报告
uv run python -m code_review_agent.cli . --base HEAD~1 --head HEAD \
  --output-md review_report.md \
  --output-json review_report.json

# 关闭 L2 Critic（用于与完整版做消融实验对比）
uv run python -m code_review_agent.cli . --base HEAD~1 --head HEAD --no-critic
```
