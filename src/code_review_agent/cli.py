"""CLI 入口：对指定 Git 仓库的变更执行 MCP + LangGraph 端到端代码审查。"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from code_review_agent.agent.graph import build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.config import load_settings


async def run_review(repo_path: str, base_ref: str, head_ref: str) -> None:
    settings = load_settings()
    mode = "Mock" if settings.use_mock else f"Real LLM ({settings.llm_model})"
    print(f"=== Code Review Agent 启动（模式: {mode}）===")
    print(f"目标仓库: {Path(repo_path).resolve()} | 对比范围: {base_ref}..{head_ref}\n")

    async with MCPToolHub() as hub:
        print(f"[MCP Hub] 已挂载工具: {hub.tools_by_server}\n")
        app = build_review_graph(hub, settings)
        result = await app.ainvoke(
            {
                "repo_path": str(Path(repo_path).resolve()),
                "base_ref": base_ref,
                "head_ref": head_ref,
                "changed_files": [],
                "raw_findings": [],
                "verified_findings": [],
                "dropped_findings": [],
            },
            config={"configurable": {"thread_id": f"review-{base_ref}-{head_ref}"}},
        )

    print("\n--- 最终通过 Verifier 的高价值告警 ---")
    if not result["verified_findings"]:
        print("  (无高价值告警)")
    for item in result["verified_findings"]:
        print(
            f"  [{str(item.get('severity', 'info')).upper()} | conf={item.get('confidence')}] "
            f"{item.get('file')}:{item.get('line')} - {item.get('message')}"
        )

    print(f"\n--- 被 Verifier 拦截的噪声/重复告警 ({len(result['dropped_findings'])} 条) ---")
    for d in result["dropped_findings"]:
        print(f"  [DROPPED: {d.get('drop_reason')}] {d.get('file')}:{d.get('line')} - {d.get('message')}")


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Code Review Agent (LangGraph + MCP + Tree-sitter)")
    parser.add_argument("repo_path", help="目标 Git 仓库路径")
    parser.add_argument("--base", default="HEAD~1", help="基准 ref（默认 HEAD~1；传入 WORKTREE 可审查未提交改动）")
    parser.add_argument("--head", default="HEAD", help="目标 ref（默认 HEAD）")
    args = parser.parse_args()
    asyncio.run(run_review(args.repo_path, args.base, args.head))


if __name__ == "__main__":
    main()
