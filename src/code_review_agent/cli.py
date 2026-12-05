"""
CLI 入口：支持全量/跨 Commit 增量审查、阻断门禁（`--fail-on`）、人工豁免（`--dismiss`）、
Auto-Fix 轮次熔断护栏（`MAX_REVIEW_FIX_ROUNDS = 3`）、开发期 Hook 模式及 GitHub PR 一站式同步。
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import inspect
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any

from code_review_agent.agent.graph import build_review_graph
from code_review_agent.agent.lifecycle import (
    SUMMARY_COMMENT_MARKER,
    append_dismiss_feedback_log,
    load_lifecycle_state,
    parse_cli_dismiss_arg,
    save_lifecycle_state,
)
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.risk_classifier import risk_tier_to_pr_label
from code_review_agent.config import VALID_FAIL_ON_POLICIES, load_settings
from code_review_agent.integrations.github_pr import (
    GitHubPRClient,
    detect_github_env_context,
    get_local_pr_diff,
)
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import (
    ReviewTracer,
    aggregate_guardrail_metrics,
    render_guardrail_weekly_report,
)
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

RISK_LABELS = {
    "L0": "L0（低风险/快速通道）",
    "L1": "L1（中风险/标准异构审验）",
    "L2": "L2（高风险/敏感路径双审仲裁）",
}

REVIEW_MODE_LABELS = {
    "full": "全量审查 (Full PR Diff)",
    "incremental": "Commit 增量审查 (Incremental Diff)",
    "same_sha_recheck": "同 Commit 门禁/豁免复核 (0 代码扫描 Token)",
    "full_fallback_force_push": "全量重审 (检测到 Force-Push / Rebase)",
}


def render_markdown_report(result: dict[str, Any], base_ref: str, head_ref: str) -> str:
    verified = result.get("verified_findings", [])
    folded = result.get("folded_findings", [])
    dropped = result.get("dropped_findings", [])
    skipped = result.get("skipped_files", [])
    auto_resolved = result.get("auto_resolved_findings", [])
    dismissed = result.get("dismissed_findings", [])
    rejected_dismiss = result.get("rejected_dismiss_directives", [])
    new_findings = result.get("new_findings", [])
    carried_over = result.get("carried_over_findings", [])

    risk_tier = str(result.get("risk_tier", "L1"))
    pr_label = risk_tier_to_pr_label(risk_tier)
    approvals = int(result.get("recommended_human_approvals", 1))
    codeowners = result.get("codeowners") or []
    agreement_rate = float(result.get("model_agreement_rate", 1.0))
    tie_breaker_rate = float(result.get("tie_breaker_rate", 0.0))
    static_rate = float(result.get("static_interception_rate", 0.0))
    static_sum = result.get("static_summary") or {}
    dual_files = list(dict.fromkeys(result.get("l2_dual_hunter_files") or []))
    degraded = result.get("degraded_models") or []
    explainer = result.get("pr_explainer") or {}
    review_mode = str(result.get("review_mode") or "full")
    eff_base = str(result.get("effective_base_ref") or base_ref)
    head_sha = str(result.get("head_sha") or head_ref)
    savings_ratio = float(result.get("incremental_token_savings_ratio", 0.0))
    gate_res = result.get("gate_result") or {}
    cb_res = result.get("circuit_breaker") or {}

    owners_suffix = f"（命中 CODEOWNERS: `{', '.join(codeowners)}`）" if codeowners else ""
    range_display = f"{base_ref[:10]}..{head_sha[:10]}"
    if review_mode == "incremental":
        range_display += f" | 本轮增量 `{eff_base[:8]}..{head_sha[:8]}`"

    lines = [
        SUMMARY_COMMENT_MARKER,
        f"## AI Code Review Report (`{range_display}`)",
        "",
    ]

    if cb_res.get("tripped"):
        lines.extend(
            [
                "> [!CAUTION]",
                f"> **Auto-Fix 轮次熔断护栏已触发**：{cb_res.get('escalation_message')}",
                "",
            ]
        )

    lines.extend(
        [
            f"- **审查模式 (`review_mode`)**：`{REVIEW_MODE_LABELS.get(review_mode, review_mode)}`"
            + (f"（相比首轮全量节省 Token **`{savings_ratio * 100:.1f}%`**）" if savings_ratio > 0 else ""),
            f"- **风险等级 (`risk_tier`)**：`{RISK_LABELS.get(risk_tier, risk_tier)}` · 标签 `{pr_label}`",
            f"- **建议人工审批人数 (`recommended_human_approvals`)**：`{approvals}` 人{owners_suffix}",
        ]
    )

    if gate_res:
        g_icon = "✅ PASS" if gate_res.get("passed", True) else "❌ BLOCKED"
        lines.append(
            f"- **CI 门禁状态 (`check_gate`)**：**{g_icon}**（策略 `--fail-on {gate_res.get('fail_on', 'none')}` | "
            f"阻断项 `{gate_res.get('violated_count', 0)}` 条）"
        )

    lines.extend(
        [
            f"- **异构模型共识率 (`model_agreement_rate`)**：`{agreement_rate * 100:.1f}%`（Tie-breaker 仲裁率: `{tie_breaker_rate * 100:.1f}%`）",
            f"- **确定性静态前置拦截率 (`static_interception_rate`)**：`{static_rate * 100:.1f}%`"
            + (
                f"（扫描器: `{', '.join(static_sum.get('available_scanners', []))}` | 直出 `{static_sum.get('direct_count', 0)}` 条 / 线索 `{static_sum.get('clues_count', 0)}` 条）"
                if static_sum.get("available_scanners")
                else ""
            ),
            f"- **审查与生命周期统计**：当前未决告警 `{len(verified)}` 条"
            + (f"（本轮新增 `{len(new_findings)}` / 历史延续 `{len(carried_over)}`）" if (new_findings or carried_over) else "")
            + f" | 本轮自动消警 `{len(auto_resolved)}` 条 | 人工豁免 `{len(dismissed)}` 条"
            + f" | 折叠项 `{len(folded)}` 条 | 降噪/聚类合并 `{len(dropped)}` 条 | 前置跳过文件 `{len(skipped)}` 个",
        ]
    )
    if dual_files:
        lines.append(f"- **L2 双异构猎手覆盖文件 (`mode_c_dual_hunter`)**：`{', '.join(dual_files)}`")
    repo_rules = result.get("repo_rules_loaded") or []
    neg_hits = int(result.get("negative_examples_hits", 0) or 0)
    fp_sup = int(result.get("fp_suppressed_count", 0) or 0)
    if repo_rules or neg_hits or fp_sup:
        lines.append(
            "- **组织记忆与负样本抑制 (`org_memory`)**："
            + (f"加载仓库规范 `{', '.join(repo_rules)}` · " if repo_rules else "")
            + f"负样本召回 `{neg_hits}` 条 · 精准抑制误报 `{fp_sup}` 条"
        )
    adaptive_adj = result.get("adaptive_routing_adjustments") or []
    if adaptive_adj:
        lines.append(f"- **按采纳率自适应路由调优 (`adaptive_routing`)**：`{', '.join(adaptive_adj)}`")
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
        lines.append("> 未发现未决的高价值生产级 Bug。")
    else:
        lines.append("### 高价值未决告警（Open Verified Findings）")
        lines.append("")
        for item in verified:
            sev = str(item.get("severity", "info")).upper()
            tier = item.get("tier", "non_blocking")
            scope = item.get("scope", "introduced")
            conf = item.get("confidence", "-")
            fid = item.get("finding_id")
            loc = f"`{item.get('file')}:{item.get('line')}`"
            msg = item.get("message", "")
            evidence = item.get("evidence")
            critic_note = item.get("critic_note")
            recheck_note = item.get("recheck_note")

            badges: list[str] = []
            if fid:
                badges.append(f"id={fid}")
            if item.get("carried_over"):
                badges.append("CARRIED_OVER")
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
            if recheck_note:
                lines.append(f"  - *增量复核*：{recheck_note}")

    if auto_resolved:
        lines.extend(
            [
                "",
                f"<details><summary>查看本轮已自动消警的修复项（Auto-Resolved: {len(auto_resolved)} 条）</summary>",
                "",
            ]
        )
        for r in auto_resolved:
            lines.append(
                f"- ✅ `[{r.get('finding_id', '-')}]` `{r.get('file')}:{r.get('line')}` — {r.get('message')} "
                f"*({r.get('resolution_reason', '已修复')})*"
            )
        lines.extend(["", "</details>"])

    if dismissed:
        lines.extend(
            [
                "",
                f"<details><summary>查看已由开发者 `/dismiss` 豁免的告警（{len(dismissed)} 条）</summary>",
                "",
            ]
        )
        for d in dismissed:
            lines.append(
                f"- 🔕 `[{d.get('finding_id', '-')}]` `{d.get('file')}:{d.get('line')}` — {d.get('message')} "
                f"*(by @{d.get('dismissed_by', 'developer')}: {d.get('dismiss_reason', '人工豁免')})*"
            )
        lines.extend(["", "</details>"])

    if rejected_dismiss:
        lines.extend(
            [
                "",
                f"<details><summary>查看被拒绝的未授权/违规 `/dismiss` 请求（{len(rejected_dismiss)} 条）</summary>",
                "",
            ]
        )
        for rd in rejected_dismiss:
            lines.append(
                f"- 🚫 `[{rd.get('finding_id', '-')}]` by @{rd.get('dismissed_by', 'unknown')} — "
                f"{rd.get('rejection_reason', '权限校验未通过')}"
            )
        lines.extend(["", "</details>"])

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
    risk_tier = str(result.get("risk_tier", "L1"))
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "effective_base_ref": result.get("effective_base_ref", base_ref),
        "head_sha": result.get("head_sha", head_ref),
        "review_mode": result.get("review_mode", "full"),
        "risk_tier": risk_tier,
        "pr_label": risk_tier_to_pr_label(risk_tier),
        "recommended_human_approvals": result.get("recommended_human_approvals", 1),
        "codeowners": result.get("codeowners", []),
        "gate_result": result.get("gate_result", {}),
        "circuit_breaker": result.get("circuit_breaker", {}),
        "incremental_token_savings_ratio": result.get("incremental_token_savings_ratio", 0.0),
        "model_agreement_rate": result.get("model_agreement_rate", 1.0),
        "tie_breaker_rate": result.get("tie_breaker_rate", 0.0),
        "static_interception_rate": result.get("static_interception_rate", 0.0),
        "static_summary": result.get("static_summary", {}),
        "l2_dual_hunter_files": list(dict.fromkeys(result.get("l2_dual_hunter_files") or [])),
        "provider_fallback_count": result.get("provider_fallback_count", 0),
        "degraded_models": result.get("degraded_models", []),
        "repo_rules_loaded": result.get("repo_rules_loaded", []),
        "negative_examples_hits": result.get("negative_examples_hits", 0),
        "fp_suppressed_count": result.get("fp_suppressed_count", 0),
        "adaptive_routing_adjustments": result.get("adaptive_routing_adjustments", []),
        "business_guardrails": result.get("business_guardrails", {}),
        "review_errors": result.get("review_errors", []),
        "pr_explainer": result.get("pr_explainer", {}),
        "skipped_files": result.get("skipped_files", []),
        "verified_findings": result.get("verified_findings", []),
        "new_findings": result.get("new_findings", []),
        "carried_over_findings": result.get("carried_over_findings", []),
        "auto_resolved_findings": result.get("auto_resolved_findings", []),
        "dismissed_findings": result.get("dismissed_findings", []),
        "rejected_dismiss_directives": result.get("rejected_dismiss_directives", []),
        "folded_findings": result.get("folded_findings", []),
        "dropped_findings": result.get("dropped_findings", []),
        "lifecycle_state": result.get("lifecycle_state", {}),
        "github_sync": result.get("github_sync"),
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
    *,
    fail_on: str | None = None,
    state_file: str | None = None,
    no_incremental: bool = False,
    dismiss_args: list[str] | None = None,
    auto_fix_round: bool = False,
    fix_round: int | None = None,
    github_pr: int | None = None,
    github_repo: str | None = None,
    sync_github: bool = False,
    collect_pr_feedback: bool = False,
    guardrail_report_md: str | None = None,
    github_transport: Any | None = None,
    force_mock: bool = False,
    traces_dir: str | Path | None = None,
) -> dict[str, Any]:
    settings = load_settings()
    if force_mock:
        settings = replace(
            settings,
            openai_api_key=None,
            hunter_primary=replace(settings.hunter_primary, api_key=None),
            hunter_secondary=replace(settings.hunter_secondary, api_key=None),
            critic_primary=replace(settings.critic_primary, api_key=None),
            critic_secondary=replace(settings.critic_secondary, api_key=None),
            tie_breaker=replace(settings.tie_breaker, api_key=None),
            incremental_recheck=replace(settings.incremental_recheck, api_key=None),
        )
    if no_critic:
        settings = replace(settings, enable_critic=False)
    if no_cross_model:
        settings = replace(settings, enable_cross_model=False)
    if sarif_path:
        settings = replace(settings, sarif_report_path=sarif_path)
    if fail_on is not None:
        norm_policy = fail_on.strip().lower()
        if norm_policy not in VALID_FAIL_ON_POLICIES:
            raise ValueError(f"不支持的 --fail-on 策略: {fail_on}（可选: {VALID_FAIL_ON_POLICIES}）")
        settings = replace(settings, fail_on=norm_policy)
    if no_incremental:
        settings = replace(settings, enable_incremental_review=False)

    resolved_repo = Path(repo_path).resolve()
    temp_roots = {Path(tempfile.gettempdir()).resolve(), Path("/tmp").resolve()}
    is_temp_repo = any(resolved_repo.is_relative_to(tr) for tr in temp_roots)
    if traces_dir is not None:
        effective_traces_dir = Path(traces_dir)
    elif is_temp_repo:
        effective_traces_dir = resolved_repo / ".cra_traces"
    else:
        effective_traces_dir = settings.traces_dir
    settings = replace(settings, traces_dir=effective_traces_dir)

    # 1. 加载本地/CI 状态文件与 CLI `/dismiss` 指令
    lifecycle_state_in = load_lifecycle_state(state_file)
    dismiss_directives = [parse_cli_dismiss_arg(raw) for raw in (dismiss_args or [])]

    # 2. 若启用 GitHub 深度同步，优先从 PR 单条滚动 Summary 恢复最新状态并采集 Thread `/dismiss` 回复
    gh_ctx = detect_github_env_context()
    effective_gh_repo = github_repo or settings.github_repository or gh_ctx.get("repository")
    effective_pr_num = github_pr or gh_ctx.get("pr_number")
    pre_pr_ctx = None

    if sync_github:
        if not effective_gh_repo or not effective_pr_num:
            raise ValueError("--sync-github 需要指定 --github-repo (owner/repo) 与 --github-pr (PR 编号) 或处于 GitHub Actions PR 环境")
        if not settings.github_token and github_transport is None:
            raise ValueError("--sync-github 需要配置 GITHUB_TOKEN 环境变量")
        async with GitHubPRClient(
            repository=effective_gh_repo,
            token=settings.github_token or "mock-token",
            api_base=settings.github_api_base,
            transport=github_transport,
        ) as gh_client:
            pre_pr_ctx = await gh_client.fetch_pr_context_before_review(int(effective_pr_num))
            if pre_pr_ctx.lifecycle_state is not None:
                lifecycle_state_in = pre_pr_ctx.lifecycle_state
            if pre_pr_ctx.dismiss_directives:
                dismiss_directives.extend(pre_pr_ctx.dismiss_directives)

    router = ModelRouter(settings)
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    tracer = ReviewTracer(
        trace_name="pr_code_review",
        metadata={
            "repo": str(Path(repo_path).resolve()),
            "base": base_ref,
            "head": head_ref,
            "pr": effective_pr_num,
            "fail_on": settings.fail_on,
        },
    )
    roles_info = router.role_summary()
    mode = "Mock" if settings.use_mock else f"Real LLM ({roles_info['hunter_primary']} -> {roles_info['critic_primary']})"

    print(
        f"=== Code Review Agent 启动（模式: {mode} | Critic: {'ON' if settings.enable_critic else 'OFF'} | "
        f"Cross-Model: {'ON' if settings.enable_cross_model else 'OFF'} | "
        f"Incremental: {'ON' if settings.enable_incremental_review else 'OFF'} | Gate: {settings.fail_on}）==="
    )
    print(f"目标仓库: {Path(repo_path).resolve()} | 对比范围: {base_ref}..{head_ref}")
    if router.degraded_models:
        print(f"[ModelRouter] 异构降级提示: {router.degraded_models}")
    print(f"[Skills] 已注册元数据: {registry.available_skills}")
    print(
        f"[KnowledgeBase] 已索引正向规范: {len(kb.chunks)} 条 | "
        f"负样本抑制模式: {len(kb.negative_chunks)} 条（BM25 + Dense Vector + RRF）\n"
    )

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
                "pr_base_ref": base_ref,
                "head_ref": head_ref,
                "lifecycle_state_in": lifecycle_state_in or {},
                "pr_author": pre_pr_ctx.pr_author if pre_pr_ctx is not None else None,
                "dismiss_directives": dismiss_directives,
                "rejected_dismiss_directives": list(pre_pr_ctx.rejected_dismiss_directives)
                if pre_pr_ctx is not None
                else [],
                "is_auto_fix_round": auto_fix_round,
                **({"fix_round": fix_round} if fix_round is not None else {}),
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

    # 3. 渲染报告并同步至 GitHub PR（如开启 --sync-github）
    md_report = render_markdown_report(result, base_ref, head_ref)

    newly_dismissed = [d for d in (result.get("dismissed_findings") or []) if d.get("newly_dismissed")]
    if newly_dismissed and not sync_github:
        append_dismiss_feedback_log(
            settings.feedback_dir,
            newly_dismissed,
            repo_name=effective_gh_repo or Path(repo_path).resolve().name,
            pr_number=int(effective_pr_num) if effective_pr_num else None,
        )

    if sync_github and effective_gh_repo and effective_pr_num and pre_pr_ctx is not None:
        pr_diff = get_local_pr_diff(repo_path, base_ref, head_ref)
        async with GitHubPRClient(
            repository=effective_gh_repo,
            token=settings.github_token or "mock-token",
            api_base=settings.github_api_base,
            transport=github_transport,
        ) as gh_client:
            gh_sync_res = await gh_client.sync_review_outcome(
                pr_number=int(effective_pr_num),
                pre_ctx=pre_pr_ctx,
                result=result,
                summary_markdown=md_report,
                pr_unified_diff=pr_diff,
                feedback_dir=settings.feedback_dir,
            )
            result["github_sync"] = gh_sync_res
            print(
                f"[GitHub Sync] summary={gh_sync_res['summary']['action']} | "
                f"inline_posted={gh_sync_res['inline_review']['posted_inline']} | "
                f"threads_resolved={gh_sync_res['thread_resolution']['resolved_threads']} | "
                f"label={gh_sync_res['governance']['label']} | "
                f"check_run={gh_sync_res['check_run']['conclusion']}"
            )

    if state_file and result.get("lifecycle_state"):
        saved_state = save_lifecycle_state(state_file, result["lifecycle_state"])
        print(f"[Lifecycle State] 状态已持久化至: {saved_state}")

    if is_temp_repo and traces_dir is None:
        effective_traces_dir.mkdir(parents=True, exist_ok=True)
        gitignore_p = effective_traces_dir / ".gitignore"
        if not gitignore_p.exists():
            gitignore_p.write_text("*\n", encoding="utf-8")
    trace_file = tracer.save(effective_traces_dir / f"trace_{tracer.trace_id}.json")
    ts = tracer.summary()
    print(
        f"[Trace Summary] id={ts['trace_id']} | mode={ts['review_mode']} | duration={ts['total_duration_ms']}ms | "
        f"llm_calls={ts['llm_calls']} | tokens={ts['total_tokens']} (~${ts['estimated_cost_usd']}) | "
        f"savings={ts['incremental_token_savings_ratio']*100:.1f}% | "
        f"agreement={ts['model_agreement_rate']*100:.1f}% | saved={trace_file.name}"
    )
    print(
        f"[Risk & Gate] risk_tier={result.get('risk_tier')} ({risk_tier_to_pr_label(str(result.get('risk_tier', 'L1')))}) | "
        f"approvals={result.get('recommended_human_approvals')} | "
        f"gate={result.get('gate_result', {}).get('conclusion', 'success')} (fail_on={settings.fail_on})"
    )

    cb = result.get("circuit_breaker") or {}
    if cb.get("tripped"):
        print(f"[CIRCUIT BREAKER TRIPPED] {cb.get('escalation_message')}")

    explainer = result.get("pr_explainer") or {}
    if explainer:
        print(f"[PR Explainer] {explainer.get('intent_summary')}")

    print("\n--- 最终未决高价值告警 (Open Verified Findings) ---")
    if not result["verified_findings"]:
        print("  (无未决高价值告警)")
    for item in result["verified_findings"]:
        print(
            f"  [{str(item.get('severity', 'info')).upper()} | tier={item.get('tier')} | id={item.get('finding_id')}] "
            f"{item.get('file')}:{item.get('line')} - {item.get('message')}"
        )
        if item.get("critic_note"):
            print(f"    -> Verifier: {item['critic_note']}")

    if result.get("auto_resolved_findings"):
        print(f"\n--- 本轮自动消警项 (Auto-Resolved: {len(result['auto_resolved_findings'])} 条) ---")
        for r in result["auto_resolved_findings"]:
            print(f"  [RESOLVED: {r.get('finding_id')}] {r.get('file')}:{r.get('line')} - {r.get('resolution_reason')}")

    if result.get("dismissed_findings"):
        print(f"\n--- 已人工豁免项 (/dismiss: {len(result['dismissed_findings'])} 条) ---")
        for d in result["dismissed_findings"]:
            print(f"  [DISMISSED: {d.get('finding_id')}] {d.get('file')}:{d.get('line')} - {d.get('dismiss_reason')}")

    if result.get("folded_findings"):
        print(f"\n--- 已折叠项 (pre_existing / nit / manual_check: {len(result['folded_findings'])} 条) ---")
        for f in result["folded_findings"]:
            print(f"  [FOLDED: {f.get('fold_reason')}] {f.get('file')}:{f.get('line')} - {f.get('message')}")

    print(f"\n--- 被 Verifier 拦截的噪声/重复/证伪告警 ({len(result['dropped_findings'])} 条) ---")
    for d in result["dropped_findings"]:
        print(f"  [DROPPED: {d.get('drop_reason')}] {d.get('file')}:{d.get('line')} - {d.get('message')}")

    if output_json:
        out_path = Path(output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(build_json_report(result, base_ref, head_ref), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"\n[Output] JSON 报告已写入: {out_path}")

    if output_md:
        md_path = Path(output_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md_report, encoding="utf-8")
        print(f"[Output] Markdown 报告已写入: {md_path}")

    if collect_pr_feedback and effective_gh_repo and effective_pr_num:
        if not settings.github_token and github_transport is None:
            raise ValueError("--collect-pr-feedback 需要配置 GITHUB_TOKEN 环境变量")
        async with GitHubPRClient(
            repository=effective_gh_repo,
            token=settings.github_token or "mock-token",
            api_base=settings.github_api_base,
            transport=github_transport,
        ) as gh_client:
            fb_kwargs: dict[str, Any] = {"feedback_dir": settings.feedback_dir}
            fb_sig_params = inspect.signature(gh_client.collect_pr_terminal_feedback).parameters
            if "allow_author_self_dismiss_security" in fb_sig_params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in fb_sig_params.values()
            ):
                fb_kwargs["allow_author_self_dismiss_security"] = settings.allow_author_self_dismiss_security
            fb_outcome = await gh_client.collect_pr_terminal_feedback(
                int(effective_pr_num),
                **fb_kwargs,
            )
            result["terminal_pr_feedback"] = fb_outcome
            print(
                f"[Feedback Flywheel] 已采集 PR #{effective_pr_num} 终态: "
                f"accepted={fb_outcome['accepted_fixed_count']} | "
                f"dismissed={fb_outcome['dismissed_fp_count']} | "
                f"escaped_revert={fb_outcome['escaped_revert']}"
            )

    if guardrail_report_md:
        gm = aggregate_guardrail_metrics(traces_dir=effective_traces_dir, feedback_dir=settings.feedback_dir)
        gw_path = Path(guardrail_report_md)
        gw_path.parent.mkdir(parents=True, exist_ok=True)
        gw_path.write_text(render_guardrail_weekly_report(gm), encoding="utf-8")
        print(f"[Guardrail Dashboard] 业务护栏周报已写入: {gw_path}")

    # 计算最终 CLI 退出码：熔断返回 3，门禁拦截返回 2，正常通过返回 0
    gate_exit = int((result.get("gate_result") or {}).get("exit_code", 0))
    exit_code = 3 if cb.get("tripped") else gate_exit
    result["exit_code"] = exit_code
    return result


def build_claude_code_hook_payload(out: dict[str, Any]) -> dict[str, Any] | None:
    """
    按 Claude Code Stop Hook 标准 JSON 协议构造 stdout 控制载荷：
    - 未通过门禁且未达熔断上限（第 1~2 轮）：返回 `decision="block"` 要求 Agent 继续修复；
    - 连续达到 `MAX_REVIEW_FIX_ROUNDS = 3` 触发熔断：严禁再返回 `block`，改用 `continue=False` + `stopReason`
      强制中止自动化修复循环并输出人工接管提示。
    """
    if int(out.get("exit_code", 0)) == 0:
        return None

    cb = out.get("circuit_breaker") or {}
    tripped = bool(cb.get("tripped"))
    findings_brief = [
        {
            "finding_id": f.get("finding_id"),
            "file": f.get("file"),
            "line": f.get("line"),
            "severity": f.get("severity"),
            "message": f.get("message"),
        }
        for f in (out.get("verified_findings") or [])[:10]
    ]

    if tripped:
        escalation = str(cb.get("escalation_message") or "Auto-Fix 轮次已达上限，熔断护栏触发，请人工介入。")
        return {
            "decision": "approve",
            "continue": False,
            "circuit_breaker_tripped": True,
            "fix_round": cb.get("fix_round", 3),
            "max_review_fix_rounds": cb.get("max_review_fix_rounds", 3),
            "stopReason": escalation,
            "systemMessage": escalation,
            "findings": findings_brief,
        }

    cur_round = int(cb.get("fix_round", 0) or 0)
    max_rounds = int(cb.get("max_review_fix_rounds", 3) or 3)
    round_suffix = f"（自动修复轮次 {cur_round}/{max_rounds}）" if cur_round > 0 else ""
    return {
        "decision": "block",
        "continue": True,
        "circuit_breaker_tripped": False,
        "fix_round": cur_round,
        "max_review_fix_rounds": max_rounds,
        "reason": f"AI Code Review 拦截到 {len(out.get('verified_findings', []))} 条高危/阻断级问题{round_suffix}",
        "findings": findings_brief,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI Code Review Agent (Incremental Lifecycle + CI Gate + Cross-Model Hybrid Pipeline)"
    )
    parser.add_argument("repo_path", help="目标 Git 仓库路径")
    parser.add_argument(
        "--base",
        default=None,
        help="基准 ref（默认 HEAD~1；传入 WORKTREE 审查工作区改动，传入 STAGED 审查暂存区改动）",
    )
    parser.add_argument("--head", default="HEAD", help="目标 ref（默认 HEAD）")
    parser.add_argument("--no-critic", action="store_true", help="关闭 L2 Critic LLM 二次证伪（用于消融对比）")
    parser.add_argument("--no-cross-model", action="store_true", help="退回同模型单批 Critic 基线（用于消融对比）")
    parser.add_argument("--no-incremental", action="store_true", help="强制关闭跨 Commit 增量审查，退回全量对比")
    parser.add_argument("--mock", action="store_true", help="强制使用离线确定性 Mock 模式运行（用于本地自检与无外网演练）")
    parser.add_argument("--sarif", help="可选导入外部静态扫描生成的 SARIF v2.1.0 报告路径（如 Semgrep / CodeQL）")
    parser.add_argument(
        "--fail-on",
        choices=VALID_FAIL_ON_POLICIES,
        default=None,
        help="阻断门禁级别：blocking（阻断级告警返回非零退出码）、security（仅阻断级安全漏洞）、none（默认不阻断）",
    )
    parser.add_argument("--state-file", help="持久化/加载跨 Commit 生命周期状态的本地 JSON 路径")
    parser.add_argument(
        "--dismiss",
        action="append",
        default=[],
        help="人工豁免指定告警（可多次传入，格式：<finding_id>:<原因>）",
    )
    parser.add_argument(
        "--auto-fix-round",
        action="store_true",
        help="标记当前运行处于自动化修复循环中（连续达到 MAX_REVIEW_FIX_ROUNDS=3 未收敛将触发熔断）",
    )
    parser.add_argument("--fix-round", type=int, default=None, help="显式指定当前自动修复轮次编号")
    parser.add_argument(
        "--hook-mode",
        choices=("pre-commit", "pre-push", "claude-code"),
        default=None,
        help="开发期 Shift-Left Hook 快捷预设（自动对齐 STAGED/WORKTREE、本地状态缓存与阻断策略）",
    )
    parser.add_argument("--github-pr", type=int, default=None, help="关联的 GitHub Pull Request 编号")
    parser.add_argument("--github-repo", default=None, help="GitHub 仓库标识（格式 owner/repo）")
    parser.add_argument(
        "--sync-github",
        action="store_true",
        help="将行内评论、单条滚动 Summary、Thread 自动消警、风险标签与 Check Run 同步到 GitHub PR",
    )
    parser.add_argument(
        "--collect-pr-feedback",
        action="store_true",
        help="Phase 4：采集已合并/关闭 GitHub PR 的终态采纳、误报与逃逸 Revert 反馈至 feedback/",
    )
    parser.add_argument(
        "--guardrail-report",
        default=None,
        help="Phase 4：顺带生成研发业务护栏周度观测看板 Markdown 至指定路径",
    )
    parser.add_argument("--traces-dir", default=None, help="自定义本地 Trace JSON 输出目录")
    parser.add_argument("--output-json", help="将结构化审查结果输出到 JSON 文件")
    parser.add_argument("--output-md", help="将 PR 评论格式 Markdown 报告输出到文件")
    args = parser.parse_args()

    effective_base = args.base
    effective_fail_on = args.fail_on
    effective_state_file = args.state_file

    if args.hook_mode == "pre-commit":
        effective_base = effective_base or "STAGED"
        effective_fail_on = effective_fail_on or "blocking"
    elif args.hook_mode == "pre-push":
        effective_base = effective_base or "HEAD~1"
        effective_fail_on = effective_fail_on or "blocking"
        git_dir = Path(args.repo_path).resolve() / ".git"
        if effective_state_file is None and git_dir.is_dir():
            effective_state_file = str(git_dir / "cra_pre_push_state.json")
    elif args.hook_mode == "claude-code":
        effective_base = effective_base or "WORKTREE"
        effective_fail_on = effective_fail_on or "blocking"
    else:
        effective_base = effective_base or "HEAD~1"

    def _invoke() -> dict[str, Any]:
        return asyncio.run(
            run_review(
                repo_path=args.repo_path,
                base_ref=effective_base,
                head_ref=args.head,
                no_critic=args.no_critic,
                no_cross_model=args.no_cross_model,
                sarif_path=args.sarif,
                output_json=args.output_json,
                output_md=args.output_md,
                fail_on=effective_fail_on,
                state_file=effective_state_file,
                no_incremental=args.no_incremental,
                dismiss_args=args.dismiss,
                auto_fix_round=args.auto_fix_round,
                fix_round=args.fix_round,
                github_pr=args.github_pr,
                github_repo=args.github_repo,
                sync_github=args.sync_github,
                collect_pr_feedback=args.collect_pr_feedback,
                guardrail_report_md=args.guardrail_report,
                force_mock=args.mock,
                traces_dir=args.traces_dir,
            )
        )

    if args.hook_mode == "claude-code":
        # 将人类可读运行日志重定向到 stderr，保持 stdout 纯净输出 Claude Code Stop Hook JSON 协议对象
        with contextlib.redirect_stdout(sys.stderr):
            out = _invoke()
        hook_payload = build_claude_code_hook_payload(out)
        if hook_payload is not None:
            print(json.dumps(hook_payload, ensure_ascii=False), file=sys.stdout)
        sys.exit(0)

    out = _invoke()
    exit_code = int(out.get("exit_code", 0))
    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
