"""CLI 入口：对指定 Git 仓库变更执行 Week 2 完整 Hybrid + Skill + RAG + Critic 审查。"""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from code_review_agent.agent.graph import build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.config import load_settings
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry


def render_markdown_report(result: dict[str, Any], base_ref: str, head_ref: str) -> str:
    verified = result.get("verified_findings", [])
    dropped = result.get("dropped_findings", [])
    skipped = result.get("skipped_files", [])

    lines = [
        f"## AI Code Review Report (`{base_ref}..{head_ref}`)",
        "",
        f"- **通过 Verifier 高价值告警**：`{len(verified)}` 条",
        f"- **L1/L2 降噪拦截**：`{len(dropped)}` 条",
        f"- **前置 Triage 跳过文件**：`{len(skipped)}` 个",
        "",
    ]

    if not verified:
        lines.append("> 未发现高严重度生产级 Bug。")
    else:
        lines.append("### 高价值告警")
        for item in verified:
            sev = str(item.get("severity", "info")).upper()
            conf = item.get("confidence", "-")
            loc = f"`{item.get('file')}:{item.get('line')}`"
            msg = item.get("message", "")
            critic_note = item.get("critic_note")
            lines.append(f"- **[{sev} | conf={conf}]** {loc} — {msg}")
            if critic_note:
                lines.append(f"  - *Critic 复核*：{critic_note}")

    if dropped:
        lines.extend(["", "<details><summary>查看被 Verifier 拦截的噪声/误报告警</summary>", ""])
        for d in dropped:
            lines.append(
                f"- `[{d.get('drop_reason')}]` `{d.get('file')}:{d.get('line')}` — {d.get('message')}"
            )
        lines.extend(["", "</details>"])

    return "\n".join(lines) + "\n"


async def run_review(
    repo_path: str,
    base_ref: str,
    head_ref: str,
    no_critic: bool = False,
    output_json: str | None = None,
    output_md: str | None = None,
) -> dict[str, Any]:
    settings = load_settings()
    if no_critic:
        settings = replace(settings, enable_critic=False)

    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    tracer = ReviewTracer(
        trace_name="pr_code_review",
        metadata={"repo": str(Path(repo_path).resolve()), "base": base_ref, "head": head_ref},
    )
    mode = "Mock" if settings.use_mock else f"Real LLM ({settings.llm_model} | critic={settings.critic_model})"

    print(f"=== Code Review Agent 启动（模式: {mode} | Critic: {'ON' if settings.enable_critic else 'OFF'}）===")
    print(f"目标仓库: {Path(repo_path).resolve()} | 对比范围: {base_ref}..{head_ref}")
    print(f"[Skills] 已注册元数据: {registry.available_skills}")
    print(f"[KnowledgeBase] 已索引知识片段: {len(kb.chunks)} 条（BM25 + Dense Vector + RRF）\n")

    async with MCPToolHub() as hub:
        print(f"[MCP Hub] 已挂载工具: {hub.tools_by_server}\n")
        app = build_review_graph(hub, settings, skill_registry=registry, knowledge_base=kb, tracer=tracer)
        result = await app.ainvoke(
            {
                "repo_path": str(Path(repo_path).resolve()),
                "base_ref": base_ref,
                "head_ref": head_ref,
                "changed_files": [],
                "reviewable_files": [],
                "skipped_files": [],
                "file_diffs": {},
                "raw_findings": [],
                "verified_findings": [],
                "dropped_findings": [],
            },
            config={"configurable": {"thread_id": f"review-{base_ref}-{head_ref}"}},
        )
        print(f"\n[MCP Cache] 命中 {hub.cache_hits} / 总调用 {hub.total_calls}")

    trace_file = tracer.save(settings.traces_dir / f"trace_{tracer.trace_id}.json")
    ts = tracer.summary()
    print(
        f"[Trace Summary] id={ts['trace_id']} | duration={ts['total_duration_ms']}ms | "
        f"llm_calls={ts['llm_calls']} | tokens={ts['total_tokens']} (~${ts['estimated_cost_usd']}) | "
        f"parse_errors={ts['parse_errors']} | langfuse={ts['langfuse_enabled']} | saved={trace_file.name}"
    )

    print("\n--- 最终通过 Verifier 的高价值告警 ---")
    if not result["verified_findings"]:
        print("  (无高价值告警)")
    for item in result["verified_findings"]:
        print(
            f"  [{str(item.get('severity', 'info')).upper()} | conf={item.get('confidence')}] "
            f"{item.get('file')}:{item.get('line')} - {item.get('message')}"
        )
        if item.get("critic_note"):
            print(f"    -> Critic: {item['critic_note']}")

    print(f"\n--- 被 Verifier 拦截的噪声/重复/证伪告警 ({len(result['dropped_findings'])} 条) ---")
    for d in result["dropped_findings"]:
        print(f"  [DROPPED: {d.get('drop_reason')}] {d.get('file')}:{d.get('line')} - {d.get('message')}")

    if output_json:
        out_path = Path(output_json)
        out_path.write_text(
            json.dumps(
                {
                    "base_ref": base_ref,
                    "head_ref": head_ref,
                    "skipped_files": result["skipped_files"],
                    "verified_findings": result["verified_findings"],
                    "dropped_findings": result["dropped_findings"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"\n[Output] JSON 报告已写入: {out_path}")

    if output_md:
        md_path = Path(output_md)
        md_path.write_text(render_markdown_report(result, base_ref, head_ref), encoding="utf-8")
        print(f"[Output] Markdown 报告已写入: {md_path}")

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Code Review Agent (LangGraph + MCP + Tree-sitter + RAG + Critic)")
    parser.add_argument("repo_path", help="目标 Git 仓库路径")
    parser.add_argument("--base", default="HEAD~1", help="基准 ref（默认 HEAD~1；传入 WORKTREE 可审查未提交改动）")
    parser.add_argument("--head", default="HEAD", help="目标 ref（默认 HEAD）")
    parser.add_argument("--no-critic", action="store_true", help="关闭 L2 Critic LLM 二次证伪（用于消融对比）")
    parser.add_argument("--output-json", help="将结构化审查结果输出到 JSON 文件")
    parser.add_argument("--output-md", help="将 PR 评论格式 Markdown 报告输出到文件")
    args = parser.parse_args()
    asyncio.run(
        run_review(
            repo_path=args.repo_path,
            base_ref=args.base,
            head_ref=args.head,
            no_critic=args.no_critic,
            output_json=args.output_json,
            output_md=args.output_md,
        )
    )


if __name__ == "__main__":
    main()
