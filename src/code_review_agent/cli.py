"""CLI 入口：对指定 Git 仓库变更执行 Phase 1 风险分级 + 异构交叉审验 + PR Explainer 审查。"""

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
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

RISK_LABELS = {
    "L0": "L0（低风险/快速通道）",
    "L1": "L1（中风险/标准异构审验）",
    "L2": "L2（高风险/敏感路径双审仲裁）",
}


def render_markdown_report(result: dict[str, Any], base_ref: str, head_ref: str) -> str:
    verified = result.get("verified_findings", [])
    folded = result.get("folded_findings", [])
    dropped = result.get("dropped_findings", [])
    skipped = result.get("skipped_files", [])
    risk_tier = str(result.get("risk_tier", "L1"))
    approvals = int(result.get("recommended_human_approvals", 1))
    codeowners = result.get("codeowners") or []
    agreement_rate = float(result.get("model_agreement_rate", 1.0))
    tie_breaker_rate = float(result.get("tie_breaker_rate", 0.0))
    static_rate = float(result.get("static_interception_rate", 0.0))
    static_sum = result.get("static_summary") or {}
    dual_files = list(dict.fromkeys(result.get("l2_dual_hunter_files") or []))
    degraded = result.get("degraded_models") or []
    explainer = result.get("pr_explainer") or {}

    owners_suffix = f"（命中 CODEOWNERS: `{', '.join(codeowners)}`）" if codeowners else ""
    lines = [
        f"## AI Code Review Report (`{base_ref}..{head_ref}`)",
        "",
        f"- **风险等级 (`risk_tier`)**：`{RISK_LABELS.get(risk_tier, risk_tier)}`",
        f"- **建议人工审批人数 (`recommended_human_approvals`)**：`{approvals}` 人{owners_suffix}",
        f"- **异构模型共识率 (`model_agreement_rate`)**：`{agreement_rate * 100:.1f}%`（Tie-breaker 仲裁率: `{tie_breaker_rate * 100:.1f}%`）",
        f"- **确定性静态前置拦截率 (`static_interception_rate`)**：`{static_rate * 100:.1f}%`"
        + (
            f"（扫描器: `{', '.join(static_sum.get('available_scanners', []))}` | 直出 `{static_sum.get('direct_count', 0)}` 条 / 线索 `{static_sum.get('clues_count', 0)}` 条）"
            if static_sum.get("available_scanners")
            else ""
        ),
        f"- **审查结果统计**：有效告警 `{len(verified)}` 条 | 折叠项 `{len(folded)}` 条 | 降噪/聚类合并 `{len(dropped)}` 条 | 前置跳过文件 `{len(skipped)}` 个",
    ]
    if dual_files:
        lines.append(f"- **L2 双异构猎手覆盖文件 (`mode_c_dual_hunter`)**：`{', '.join(dual_files)}`")
    if degraded:
        lines.append(f"- **模型路由降级提示 (`degraded_models`)**：`{', '.join(degraded)}`")
    review_errors = result.get("review_errors") or []
    if review_errors:
        lines.append(
            f"- **⚠ 审查不完整**：`{len(review_errors)}` 处文件/Critic 调用失败已降级为人工复核（"
            + "; ".join(f"`{e.get('file') or e.get('stage')}`" for e in review_errors[:5])
            + "）"
        )
    lines.append("")

    if explainer:
        blast = explainer.get("blast_radius") or {}
        mod_syms = blast.get("modified_symbols") or []
        callers = blast.get("affected_callers") or []
        focus_list = explainer.get("review_focus") or []

        lines.extend(
            [
                "### PR Explainer（变更导读）",
                "",
                f"- **改动意图摘要**：{explainer.get('intent_summary', '无')}",
                f"- **Blast Radius 影响面**：涉及符号 `{len(mod_syms)}` 个"
                + (f"（{', '.join(f'`{s}`' for s in mod_syms[:5])}）" if mod_syms else "")
                + f"；关联跨文件调用点 `{len(callers)}` 处"
                + (f"（{', '.join(f'`{c}`' for c in callers[:4])}）" if callers else ""),
            ]
        )
        if focus_list:
            lines.append("- **人工审批焦点清单**：")
            for idx, item in enumerate(focus_list, start=1):
                lines.append(f"  {idx}. {item}")
        lines.append("")

    if not verified:
        lines.append("> 未发现本次变更引入的高价值生产级 Bug。")
    else:
        lines.append("### 高价值告警（Verified Findings）")
        lines.append("")
        for item in verified:
            sev = str(item.get("severity", "info")).upper()
            tier = item.get("tier", "non_blocking")
            scope = item.get("scope", "introduced")
            conf = item.get("confidence", "-")
            loc = f"`{item.get('file')}:{item.get('line')}`"
            msg = item.get("message", "")
            evidence = item.get("evidence")
            critic_note = item.get("critic_note")
            badges: list[str] = []
            if item.get("blocking_security"):
                badges.append("BLOCKING_SECURITY")
            if item.get("ensemble_consensus"):
                badges.append("ENSEMBLE_CONSENSUS")
            if item.get("cross_file"):
                badges.append("CROSS_FILE")
            if item.get("deterministic"):
                badges.append("STATIC_PREFLIGHT")
            badge_str = f" {' '.join(f'`{b}`' for b in badges)}" if badges else ""
            lines.append(f"- **[{sev} | tier={tier} | scope={scope} | conf={conf}]**{badge_str} {loc} — {msg}")
            if evidence:
                lines.append(f"  - *证据链*：{evidence}")
            if critic_note:
                lines.append(f"  - *交叉核验*：{critic_note}")

    if folded:
        lines.extend(
            [
                "",
                f"<details><summary>查看已折叠的历史遗留 / 细节建议 / 待人工复核项（{len(folded)} 条）</summary>",
                "",
            ]
        )
        for f in folded:
            badge = "NEEDS_MANUAL_CHECK" if f.get("needs_manual_check") else f"{f.get('scope', '-')}/{f.get('tier', '-')}"
            reason = f.get("fold_reason", "")
            lines.append(
                f"- `[{badge}]` `{f.get('file')}:{f.get('line')}` — {f.get('message')}"
                + (f" *({reason})*" if reason else "")
            )
        lines.extend(["", "</details>"])

    if dropped:
        lines.extend(["", f"<details><summary>查看被 Verifier 拦截的噪声/误报告警（{len(dropped)} 条）</summary>", ""])
        for d in dropped:
            lines.append(
                f"- `[{d.get('drop_reason')}]` `{d.get('file')}:{d.get('line')}` — {d.get('message')}"
            )
        lines.extend(["", "</details>"])

    return "\n".join(lines) + "\n"


def build_json_report(result: dict[str, Any], base_ref: str, head_ref: str) -> dict[str, Any]:
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "risk_tier": result.get("risk_tier", "L1"),
        "recommended_human_approvals": result.get("recommended_human_approvals", 1),
        "codeowners": result.get("codeowners", []),
        "model_agreement_rate": result.get("model_agreement_rate", 1.0),
        "tie_breaker_rate": result.get("tie_breaker_rate", 0.0),
        "static_interception_rate": result.get("static_interception_rate", 0.0),
        "static_summary": result.get("static_summary", {}),
        "l2_dual_hunter_files": list(dict.fromkeys(result.get("l2_dual_hunter_files") or [])),
        "provider_fallback_count": result.get("provider_fallback_count", 0),
        "degraded_models": result.get("degraded_models", []),
        "review_errors": result.get("review_errors", []),
        "pr_explainer": result.get("pr_explainer", {}),
        "skipped_files": result.get("skipped_files", []),
        "verified_findings": result.get("verified_findings", []),
        "folded_findings": result.get("folded_findings", []),
        "dropped_findings": result.get("dropped_findings", []),
    }


async def run_review(
    repo_path: str,
    base_ref: str,
    head_ref: str,
    no_critic: bool = False,
    no_cross_model: bool = False,
    sarif_path: str | None = None,
    output_json: str | None = None,
    output_md: str | None = None,
) -> dict[str, Any]:
    settings = load_settings()
    if no_critic:
        settings = replace(settings, enable_critic=False)
    if no_cross_model:
        settings = replace(settings, enable_cross_model=False)
    if sarif_path:
        settings = replace(settings, sarif_report_path=sarif_path)

    router = ModelRouter(settings)
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    tracer = ReviewTracer(
        trace_name="pr_code_review",
        metadata={"repo": str(Path(repo_path).resolve()), "base": base_ref, "head": head_ref},
    )
    roles_info = router.role_summary()
    mode = "Mock" if settings.use_mock else f"Real LLM ({roles_info['hunter_primary']} -> {roles_info['critic_primary']})"

    print(
        f"=== Code Review Agent 启动（模式: {mode} | Critic: {'ON' if settings.enable_critic else 'OFF'} | "
        f"Cross-Model: {'ON' if settings.enable_cross_model else 'OFF'}）==="
    )
    print(f"目标仓库: {Path(repo_path).resolve()} | 对比范围: {base_ref}..{head_ref}")
    if router.degraded_models:
        print(f"[ModelRouter] 异构降级提示: {router.degraded_models}")
    print(f"[Skills] 已注册元数据: {registry.available_skills}")
    print(f"[KnowledgeBase] 已索引知识片段: {len(kb.chunks)} 条（BM25 + Dense Vector + RRF）\n")

    async with MCPToolHub() as hub:
        print(f"[MCP Hub] 已挂载工具: {hub.tools_by_server}\n")
        app = build_review_graph(
            hub,
            settings,
            skill_registry=registry,
            knowledge_base=kb,
            tracer=tracer,
            router=router,
        )
        result = await app.ainvoke(
            {
                "repo_path": str(Path(repo_path).resolve()),
                "base_ref": base_ref,
                "head_ref": head_ref,
                "changed_files": [],
                "reviewable_files": [],
                "skipped_files": [],
                "file_diffs": {},
                "file_evidence": {},
                "raw_findings": [],
                "verified_findings": [],
                "folded_findings": [],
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
        f"agreement={ts['model_agreement_rate']*100:.1f}% | fallbacks={ts['provider_fallback_count']} | "
        f"parse_errors={ts['parse_errors']} | saved={trace_file.name}"
    )
    print(
        f"[Risk Summary] risk_tier={result.get('risk_tier')} | "
        f"recommended_human_approvals={result.get('recommended_human_approvals')} | "
        f"codeowners={result.get('codeowners')}"
    )

    explainer = result.get("pr_explainer") or {}
    if explainer:
        print(f"[PR Explainer] {explainer.get('intent_summary')}")

    print("\n--- 最终通过 Verifier 的高价值告警 ---")
    if not result["verified_findings"]:
        print("  (无高价值告警)")
    for item in result["verified_findings"]:
        print(
            f"  [{str(item.get('severity', 'info')).upper()} | tier={item.get('tier')} | conf={item.get('confidence')}] "
            f"{item.get('file')}:{item.get('line')} - {item.get('message')}"
        )
        if item.get("critic_note"):
            print(f"    -> Verifier: {item['critic_note']}")

    if result.get("folded_findings"):
        print(f"\n--- 已折叠项 (pre_existing / nit / manual_check: {len(result['folded_findings'])} 条) ---")
        for f in result["folded_findings"]:
            print(f"  [FOLDED: {f.get('fold_reason')}] {f.get('file')}:{f.get('line')} - {f.get('message')}")

    print(f"\n--- 被 Verifier 拦截的噪声/重复/证伪告警 ({len(result['dropped_findings'])} 条) ---")
    for d in result["dropped_findings"]:
        print(f"  [DROPPED: {d.get('drop_reason')}] {d.get('file')}:{d.get('line')} - {d.get('message')}")

    if output_json:
        out_path = Path(output_json)
        out_path.write_text(
            json.dumps(build_json_report(result, base_ref, head_ref), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"\n[Output] JSON 报告已写入: {out_path}")

    if output_md:
        md_path = Path(output_md)
        md_path.write_text(render_markdown_report(result, base_ref, head_ref), encoding="utf-8")
        print(f"[Output] Markdown 报告已写入: {md_path}")

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Code Review Agent (Risk-Routed Cross-Model Hybrid Pipeline)")
    parser.add_argument("repo_path", help="目标 Git 仓库路径")
    parser.add_argument("--base", default="HEAD~1", help="基准 ref（默认 HEAD~1；传入 WORKTREE 可审查未提交改动）")
    parser.add_argument("--head", default="HEAD", help="目标 ref（默认 HEAD）")
    parser.add_argument("--no-critic", action="store_true", help="关闭 L2 Critic LLM 二次证伪（用于消融对比）")
    parser.add_argument("--no-cross-model", action="store_true", help="退回同模型单批 Critic 基线（用于消融对比）")
    parser.add_argument("--sarif", help="可选导入外部静态扫描生成的 SARIF v2.1.0 报告路径（如 Semgrep / CodeQL）")
    parser.add_argument("--output-json", help="将结构化审查结果输出到 JSON 文件")
    parser.add_argument("--output-md", help="将 PR 评论格式 Markdown 报告输出到文件")
    args = parser.parse_args()
    asyncio.run(
        run_review(
            repo_path=args.repo_path,
            base_ref=args.base,
            head_ref=args.head,
            no_critic=args.no_critic,
            no_cross_model=args.no_cross_model,
            sarif_path=args.sarif,
            output_json=args.output_json,
            output_md=args.output_md,
        )
    )


if __name__ == "__main__":
    main()
