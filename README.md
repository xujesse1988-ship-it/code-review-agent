# Code Review Agent（LangGraph + MCP + Tree-sitter）

面向研发效能的 AI Code Review Agent 系统（Week 1 骨架：双 MCP Server + AST 跨文件上下文 + LangGraph 并发审查流）。

## 架构概览

- **Git MCP Server** (`src/code_review_agent/mcp_servers/git_server.py`)：提供 `get_changed_files`、`get_file_diff`、`read_file_lines`、`get_recent_commits`（带路径越界防护与输出截断）。
- **Code-Intel MCP Server** (`src/code_review_agent/mcp_servers/code_intel_server.py`)：基于 **Tree-sitter Python AST** 提供 `extract_file_symbols`、`find_symbol_definition`、`find_symbol_references`（跳过注释/字符串，精准返回调用点与所在函数上下文）。
- **Hybrid 审查架构（LangGraph + 节点内按需 MCP 探索 Loop）** (`src/code_review_agent/agent/graph.py`)：
  - 外层由 LangGraph 编排 `collect_diff` → `Send` 动态并发 `review_file` → `verifier` 去重降噪 + `MemorySaver` Checkpointer；
  - 内层在每个 `review_file` 节点中嵌入受限步数（`MAX_EXPLORE_STEPS=4`）的 ReAct Loop，LLM 可按需调用 MCP 工具跨文件查阅被调函数定义、上游调用方、任意关联文件与提交历史（自动隐藏并服务端注入受信任 `repo_path`）。

## 快速运行

```bash
cd code-review-agent

# 如需使用真实模型，复制并配置 .env（不配置则自动运行 Mock 模式）
cp .env.example .env

# 审查任意 Git 仓库最近一次提交（HEAD~1..HEAD）
uv run python -m code_review_agent.cli /path/to/git/repo --base HEAD~1 --head HEAD

# 或审查工作区未提交的变更
uv run python -m code_review_agent.cli /path/to/git/repo --base WORKTREE
```
