"""
完整 Hybrid LangGraph 审查状态机（Phase 1 + Phase 2 + Phase 3：风险路由 + 静态前置 + L2 双猎手 Mode C + 安全专审 + 跨文件契约合成 + 函数级/跨文件语义聚类去重 + 异构审验 Mode A/B + 增量生命周期消警/豁免/熔断 + PR Explainer）

START
  -> collect_diff               (支持全量 base..head、增量 last_reviewed_sha..head、WORKTREE 与 STAGED)
  -> triage_and_classify_risk   (前置低价值跳过 + CODEOWNERS 解析 + L0/L1/L2 风险分级与动态算力路由)
  -> static_preflight           (Shift-Left 确定性扫描：Python AST / Ruff / Bandit / Cppcheck / SARIF 分层融合)
  -> Send 并行扇出多视角审查 Pass:
       1) review_file           (L0/L1 单模型 · L2 文件自动启用 Mode C 双异构 Hunter 并行猎杀 + Python/C++ Tree-sitter AST)
       2) security_auditor      (L2 或敏感攻击面文件并行执行独立污点追踪安全专审，标记 blocking_security=True)
  -> pr_cross_file_synthesizer  (汇总全 PR 变更签名与跨文件调用链，专门捕获跨文件接口/返回值/长度契约破坏)
  -> semantic_cluster_dedup     (AST 函数级 + 跨文件调用边结构分桶 + 跨模型根因语义聚类去重 + 单猎手独报标记)
  -> verifier                   (确定性静态直通 + Mode A 异构审验 / Mode B 双 Critic 投票 + Solo-Hunter 严格异构复核 + Tie-breaker)
  -> finding_lifecycle          (Finding 稳定指纹 + 跨 Commit 轻量复核自动消警 + /dismiss 豁免校验 + Auto-Fix 3 轮熔断 + 门禁判定)
  -> pr_explainer               (生成改动意图摘要、Blast Radius 影响面与人工审批焦点清单)
  -> END
"""

from __future__ import annotations

import asyncio
import json
import operator
import re
import time
from pathlib import Path
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from code_review_agent.agent.explainer import generate_pr_explainer
from code_review_agent.agent.lifecycle import (
    compact_finding_for_state,
    enrich_findings_with_identity,
    evaluate_autofix_circuit_breaker,
    evaluate_gate_policy,
    extract_related_files,
    findings_match_same_issue,
    normalize_root_cause,
    reverify_open_finding,
)
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.risk_classifier import (
    TIER_RANK as RISK_TIER_RANK,
    PRRiskReport,
    calibrate_risk_policy_from_feedback,
    classify_pr_risk,
    extract_changed_code_lines,
    is_comment_only_diff,
)
from code_review_agent.agent.semantic_dedup import cluster_and_deduplicate_findings
from code_review_agent.config import Settings
from code_review_agent.llm.router import ModelRouter
from code_review_agent.mcp_servers.git_server import parse_diff_hunk_ranges
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import (
    HybridKnowledgeBase,
    RetrievedNegativePattern,
    evaluate_negative_pattern_suppression,
    format_negative_examples_for_critic,
)
from code_review_agent.skills.loader import (
    RepoReviewRulesBundle,
    SkillRegistry,
    discover_pr_repo_rules,
)

AST_SUPPORTED_EXTENSIONS = {".py", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"}
SUPPORTED_EXTENSIONS = AST_SUPPORTED_EXTENSIONS | {".yml", ".yaml"}

SECURITY_SURFACE_SIGNALS: tuple[str, ...] = (
    "shell=true",
    "subprocess.",
    "os.system(",
    "eval(",
    "exec(",
    "pickle.",
    "yaml.load(",
    "mktemp(",
    "select ",
    "order by",
    "jwt.",
    "verify_signature",
    "alg=none",
    '"none"',
    "'none'",
    "password",
    "secret",
    "requests.",
    "httpx.",
    "urlopen(",
    "urllib.request",
    "memcpy(",
    "strcpy(",
    "sprintf(",
    "gets(",
    "${{",
)

# 已被内置确定性静态前置规则 100% 拦截的单一高危调用特征（避免非 L2 简单文件重复发起安全专审 LLM 调用）
_STATIC_COVERED_SINKS: tuple[str, ...] = (
    "yaml.load(",
    "pickle.load",
    "marshal.load",
    "mktemp(",
    "eval(",
    "exec(",
    "gets(",
)


def _is_supported_review_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/").lower()
    suffix = Path(norm).suffix.lower()
    if suffix in AST_SUPPORTED_EXTENSIONS:
        return True
    if suffix in {".yml", ".yaml"}:
        return ".github/workflows/" in norm or norm.startswith("ci/") or "/ci/" in norm
    return False


def _should_trigger_security_pass(
    file_path: str,
    diff_text: str,
    file_risk_tier: str,
    static_clues: list[dict[str, Any]],
    static_direct: list[dict[str, Any]] | None = None,
) -> bool:
    """判断单文件是否需要并行挂载独立的 `security_auditor` 攻击面专审节点。"""
    if file_risk_tier == "L2":
        return True
    norm = file_path.replace("\\", "/").lower()
    if any(p in norm for p in ("auth", "security", "jwt", "oauth", "rbac", "permission", ".github/workflows/")):
        return True
    if any(c.get("category") == "security" for c in static_clues):
        return True
    added_lower = "\n".join(extract_changed_code_lines(diff_text)).lower()
    matched_sigs = [sig for sig in SECURITY_SURFACE_SIGNALS if sig in added_lower]
    if not matched_sigs:
        return False
    # 若非 L2 文件仅包含已被 static_preflight 100% 直通拦截的单一反序列化/eval 汇聚点且无其他攻击面信号，省去冗余安全专审 Token
    has_sec_direct = any(bool(d.get("blocking_security")) for d in (static_direct or []))
    if has_sec_direct and all(any(cov in sig or sig in cov for cov in _STATIC_COVERED_SINKS) for sig in matched_sigs):
        return False
    return True

EXPLORE_TOOLS = {
    "code_intel__find_symbol_definition",
    "code_intel__find_symbol_references",
    "git__read_file_lines",
    "git__get_recent_commits",
}

CRITIC_MAX_DIFF_CHARS = 3500
CRITIC_MAX_HUNK_CHARS = 2400
CRITIC_MAX_REFS_CHARS = 1800
CRITIC_MAX_EXPLORED_CHARS = 1200


def _merge_str_dicts(left: dict[str, str], right: dict[str, str]) -> dict[str, str]:
    merged = dict(left or {})
    merged.update(right or {})
    return merged


def _merge_nested_dicts(left: dict[str, dict[str, Any]], right: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    merged = dict(left or {})
    merged.update(right or {})
    return merged


class PRReviewState(TypedDict, total=False):
    repo_path: str
    base_ref: str
    head_ref: str
    pr_base_ref: str
    effective_base_ref: str
    head_sha: str
    review_mode: str  # "full" | "incremental" | "same_sha_recheck" | "full_fallback_force_push"
    incremental_status_changes: list[dict[str, str]]
    lifecycle_state_in: dict[str, Any]
    pr_author: str | None
    dismiss_directives: list[dict[str, Any]]
    rejected_dismiss_directives: list[dict[str, Any]]
    is_auto_fix_round: bool
    fix_round: int
    changed_files: list[dict[str, str]]
    all_changed_paths: list[str]
    reviewable_files: list[dict[str, str]]
    skipped_files: list[dict[str, str]]
    file_diffs: Annotated[dict[str, str], _merge_str_dicts]
    file_evidence: Annotated[dict[str, dict[str, Any]], _merge_nested_dicts]
    risk_tier: str
    recommended_human_approvals: int
    codeowners: list[str]
    risk_report: dict[str, Any]
    static_summary: dict[str, Any]
    static_clues_by_file: dict[str, list[dict[str, Any]]]
    static_direct_by_file: dict[str, list[dict[str, Any]]]
    l2_dual_hunter_files: Annotated[list[str], operator.add]
    raw_findings: Annotated[list[dict[str, Any]], operator.add]
    clustered_findings: list[dict[str, Any]]
    pre_verifier_dropped: list[dict[str, Any]]
    verified_findings: list[dict[str, Any]]
    folded_findings: list[dict[str, Any]]
    dropped_findings: list[dict[str, Any]]
    new_findings: list[dict[str, Any]]
    carried_over_findings: list[dict[str, Any]]
    auto_resolved_findings: list[dict[str, Any]]
    dismissed_findings: list[dict[str, Any]]
    gate_result: dict[str, Any]
    circuit_breaker: dict[str, Any]
    lifecycle_state: dict[str, Any]
    incremental_token_savings_ratio: float
    pr_explainer: dict[str, Any]
    model_agreement_rate: float
    tie_breaker_rate: float
    static_interception_rate: float
    degraded_models: list[str]
    provider_fallback_count: int
    repo_rules_loaded: list[str]
    negative_examples_hits: int
    fp_suppressed_count: int
    adaptive_routing_adjustments: list[str]
    business_guardrails: dict[str, float]
    review_errors: Annotated[list[dict[str, Any]], operator.add]


class FileReviewTask(TypedDict, total=False):
    repo_path: str
    base_ref: str
    pr_base_ref: str
    head_ref: str
    file_path: str
    diff_text: str
    hunter_role: str
    file_risk_tier: str
    dual_hunter: bool
    max_explore_steps: int
    static_clues: list[dict[str, Any]]
    static_direct: list[dict[str, Any]]


def _resolve_trusted_rules_ref(pr_base_ref: str | None) -> str | None:
    """PR/Commit 审查使用受信任基准引用加载规范与负样本；本地 WORKTREE/STAGED 模式返回 None 读取工作区。"""
    ref = str(pr_base_ref or "").strip()
    if not ref or ref.upper() in ("WORKTREE", "STAGED"):
        return None
    return ref


_NUMBERED_HUNK_LINE_RE = re.compile(r"^\s*(\d+):\s?(.*)$")
_DIFF_HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _extract_local_exempt_snippet(
    cand_line: int,
    hunk_context: str,
    diff_text: str,
    *,
    radius: int = 8,
) -> str:
    """提取告警行邻域（±radius 行）局部代码片段，杜绝文件其他 Hunk 的 EXEMPT 标记跨函数误压高危漏洞。"""
    if hunk_context:
        local_numbered: list[str] = []
        for raw_ln in hunk_context.splitlines():
            m_num = _NUMBERED_HUNK_LINE_RE.match(raw_ln)
            if m_num:
                ln_no = int(m_num.group(1))
                if (cand_line - radius) <= ln_no <= (cand_line + radius):
                    local_numbered.append(m_num.group(2))
        if local_numbered:
            return "\n".join(local_numbered)

    if not diff_text:
        return ""

    saw_hunk_header = False
    in_matching_hunk = False
    cur_new_ln = 1
    fallback_lines: list[str] = []
    for raw_ln in diff_text.splitlines():
        m_hunk = _DIFF_HUNK_HEADER_RE.match(raw_ln)
        if m_hunk:
            saw_hunk_header = True
            h_start = int(m_hunk.group(1))
            h_cnt = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            h_end = h_start + max(0, h_cnt - 1)
            in_matching_hunk = not (h_end + radius < cand_line or h_start - radius > cand_line)
            cur_new_ln = h_start
            continue
        if raw_ln.startswith(("+++", "---", "\\")):
            continue
        if saw_hunk_header and not in_matching_hunk:
            continue
        if raw_ln.startswith("-"):
            continue
        code_ln = raw_ln[1:] if raw_ln.startswith(("+", " ")) else raw_ln
        if (cand_line - radius) <= cur_new_ln <= (cand_line + radius):
            fallback_lines.append(code_ln)
        cur_new_ln += 1

    return "\n".join(fallback_lines)


def _ranges_overlap(a: tuple[int, int], b: tuple[int, int], pad: int = 2) -> bool:
    return not (a[1] + pad < b[0] or b[1] + pad < a[0])


def _normalize_finding(
    raw: dict[str, Any],
    default_file: str,
    hunk_ranges: list[tuple[int, int]],
    touched_symbols: list[dict[str, Any]],
    all_symbols: list[dict[str, Any]],
    diff_text: str,
    enable_scope_guard: bool = True,
) -> dict[str, Any]:
    """统一标准化 Finding Schema（补充 scope / tier / evidence，并结合 AST + Hunk 校验历史遗留问题）。"""
    file_path = str(raw.get("file") or default_file)
    try:
        line_no = max(1, int(raw.get("line", 1) or 1))
    except (TypeError, ValueError):
        line_no = 1

    category = str(raw.get("category") or "logic").strip().lower()
    severity = str(raw.get("severity") or "medium").strip().lower()
    if severity not in ("high", "medium", "low"):
        severity = "medium"

    try:
        confidence = round(float(raw.get("confidence", 0.8)), 3)
    except (TypeError, ValueError):
        confidence = 0.8

    scope = str(raw.get("scope") or "introduced").strip().lower()
    if scope not in ("introduced", "pre_existing"):
        scope = "introduced"

    tier = str(raw.get("tier") or "").strip().lower()
    if category == "style" or severity == "low":
        tier = "nit"
    elif tier not in ("blocking", "non_blocking", "nit"):
        tier = "blocking" if severity == "high" else "non_blocking"

    evidence = str(raw.get("evidence") or "").strip()
    message = str(raw.get("message") or "").strip()

    # AST + Diff Hunk 确定性作用域护栏：
    # 若告警行既不在任何 Diff Hunk 邻域 (±15行)，也不在任何被改动的 AST 函数/类内，
    # 且其所在未改动符号名并未出现在本次新增代码行中，则判定为历史遗留 pre_existing。
    if enable_scope_guard and scope == "introduced" and hunk_ranges:
        near_hunk = any((hs - 15) <= line_no <= (he + 15) for hs, he in hunk_ranges)
        in_touched_sym = any(
            int(s.get("start_line", 0)) <= line_no <= int(s.get("end_line", 0))
            for s in touched_symbols
        )
        if not near_hunk and not in_touched_sym:
            enclosing_untouched = [
                s
                for s in all_symbols
                if int(s.get("start_line", 0)) <= line_no <= int(s.get("end_line", 0))
            ]
            added_code = "\n".join(extract_changed_code_lines(diff_text))
            called_in_diff = any(
                str(s.get("name", "")) and str(s.get("name", "")) in added_code
                for s in enclosing_untouched
            )
            if not called_in_diff:
                scope = "pre_existing"
                guard_note = f"[Hunk/AST 校验: 行 {line_no} 位于未改动的历史代码区域]"
                evidence = f"{evidence} {guard_note}".strip()

    return {
        **raw,
        "file": file_path,
        "line": line_no,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "scope": scope,
        "tier": tier,
        "evidence": evidence,
        "message": message,
    }


def build_review_graph(
    hub: MCPToolHub,
    settings: Settings,
    skill_registry: SkillRegistry | None = None,
    knowledge_base: HybridKnowledgeBase | None = None,
    tracer: ReviewTracer | None = None,
    router: ModelRouter | None = None,
    quiet: bool = False,
):
    model_router = router or ModelRouter(settings)
    if tracer is not None:
        tracer.set_degraded_models(model_router.degraded_models)
        if model_router.adaptive_adjustments:
            tracer.record_phase4_memory(adaptive_adjustments=model_router.adaptive_adjustments)

    registry = skill_registry or SkillRegistry(settings.skills_dir)
    kb = knowledge_base or HybridKnowledgeBase(settings.kb_dir)
    explore_tool_schemas = hub.get_openai_tools(allowed=EXPLORE_TOOLS)
    llm_semaphore = asyncio.Semaphore(max(1, settings.max_concurrency))

    def _log(msg: str) -> None:
        if not quiet:
            print(msg)

    async def collect_diff_node(state: PRReviewState) -> dict[str, Any]:
        t0 = time.perf_counter()
        repo_path = state["repo_path"]
        raw_base_ref = state["base_ref"]
        head_ref = state["head_ref"]
        prev_state = state.get("lifecycle_state_in") or None
        pr_base_ref = str(
            state.get("pr_base_ref")
            or (prev_state or {}).get("pr_base_ref")
            or raw_base_ref
        )

        try:
            head_sha = str(
                await hub.call_tool(
                    "git",
                    "resolve_commit_sha",
                    {"repo_path": repo_path, "ref": head_ref},
                )
            )
        except Exception:
            head_sha = head_ref

        review_mode = "full"
        effective_base_ref = raw_base_ref
        status_changes: list[dict[str, str]] = []

        prev_sha = str((prev_state or {}).get("last_reviewed_sha") or "").strip()
        if (
            prev_state
            and prev_sha
            and settings.enable_incremental_review
            and raw_base_ref.upper() not in ("WORKTREE", "STAGED")
        ):
            if prev_sha == head_sha:
                review_mode = "same_sha_recheck"
                effective_base_ref = prev_sha
            else:
                try:
                    is_anc = bool(
                        await hub.call_tool(
                            "git",
                            "is_ancestor_commit",
                            {
                                "repo_path": repo_path,
                                "ancestor_ref": prev_sha,
                                "descendant_ref": head_ref,
                            },
                        )
                    )
                except Exception:
                    is_anc = False

                if is_anc:
                    review_mode = "incremental"
                    effective_base_ref = prev_sha
                else:
                    review_mode = "full_fallback_force_push"
                    effective_base_ref = pr_base_ref

        if review_mode == "same_sha_recheck":
            all_changed_paths: list[str] = []
            supported: list[dict[str, str]] = []
            _log(
                f"[Node: collect_diff] 检测到同 Commit 状态复核 (sha={head_sha[:8]})，"
                "跳过重复代码扫描，仅执行 /dismiss 与门禁生命周期更新"
            )
        else:
            changed = await hub.call_tool(
                "git",
                "get_changed_files",
                {
                    "repo_path": repo_path,
                    "base_ref": effective_base_ref,
                    "head_ref": head_ref,
                },
            )
            all_changed_paths = [str(f["path"]) for f in (changed or []) if f.get("path")]
            if review_mode == "incremental":
                try:
                    status_changes = (
                        await hub.call_tool(
                            "git",
                            "get_commit_status_changes",
                            {
                                "repo_path": repo_path,
                                "base_ref": effective_base_ref,
                                "head_ref": head_ref,
                            },
                        )
                        or []
                    )
                except Exception:
                    status_changes = list(changed or [])
            supported = [
                f for f in (changed or []) if _is_supported_review_path(f["path"])
            ]
            _log(
                f"[Node: collect_diff] 模式={review_mode} ({effective_base_ref[:10]}..{head_sha[:10]}) | "
                f"发现 {len(supported)} 个支持审查的变更文件: {[f['path'] for f in supported]}"
            )

        if tracer:
            tracer.record_span(
                "collect_diff",
                "node",
                t0,
                {
                    "review_mode": review_mode,
                    "effective_base_ref": effective_base_ref,
                    "head_sha": head_sha,
                    "changed_count": len(supported),
                },
            )
        return {
            "changed_files": supported,
            "all_changed_paths": all_changed_paths,
            "pr_base_ref": pr_base_ref,
            "effective_base_ref": effective_base_ref,
            "head_sha": head_sha,
            "review_mode": review_mode,
            "incremental_status_changes": status_changes,
        }

    async def triage_and_classify_risk_node(state: PRReviewState) -> dict[str, Any]:
        """前置 Triage 门控 + L0/L1/L2 风险分级与 CODEOWNERS 路由（增量模式下保持 PR 级风险不退化）。"""
        t0 = time.perf_counter()
        reviewable: list[dict[str, str]] = []
        skipped: list[dict[str, str]] = []
        diffs_map: dict[str, str] = {}
        eff_base = state.get("effective_base_ref") or state["base_ref"]

        for item in state.get("changed_files", []):
            path = item["path"]
            diff_text = str(
                await hub.call_tool(
                    "git",
                    "get_file_diff",
                    {
                        "repo_path": state["repo_path"],
                        "file_path": path,
                        "base_ref": eff_base,
                        "head_ref": state["head_ref"],
                        "max_chars": settings.max_diff_chars_per_file,
                    },
                )
            )
            if diff_text == "(无文本差异)" or is_comment_only_diff(diff_text):
                skipped.append({"path": path, "reason": "空 Diff 或纯注释/空白改动"})
                continue

            if Path(path).name == "__init__.py":
                content = str(
                    await hub.call_tool(
                        "git",
                        "read_file_lines",
                        {
                            "repo_path": state["repo_path"],
                            "file_path": path,
                            "start_line": 1,
                            "end_line": 30,
                        },
                    )
                )
                non_empty = [ln for ln in content.splitlines() if ln.split(":", 1)[-1].strip()]
                if len(non_empty) <= 5:
                    skipped.append({"path": path, "reason": "极小 __init__.py 入口文件"})
                    continue

            diffs_map[path] = diff_text
            reviewable.append(item)

        trusted_rules_ref = _resolve_trusted_rules_ref(state.get("pr_base_ref") or state.get("base_ref"))
        pr_repo_rules = (
            discover_pr_repo_rules(
                state["repo_path"],
                [r["path"] for r in reviewable],
                git_ref=trusted_rules_ref,
            )
            if settings.enable_repo_rules
            else RepoReviewRulesBundle()
        )
        effective_sensitive = tuple(
            dict.fromkeys([*settings.sensitive_path_patterns, *pr_repo_rules.sensitive_paths])
        )
        risk_calibration = (
            calibrate_risk_policy_from_feedback(settings.feedback_dir)
            if settings.enable_revert_calibration
            else None
        )

        risk: PRRiskReport = classify_pr_risk(
            repo_path=state["repo_path"],
            reviewable_files=reviewable,
            file_diffs=diffs_map,
            base_max_explore_steps=settings.max_explore_steps,
            sensitive_patterns=effective_sensitive,
            calibration=risk_calibration,
        )
        risk_dict = risk.to_dict()

        # 若 PR 修改了审查规范或负样本抑制库（如 REVIEW_RULES.md / CLAUDE.md / .code-review/），即便非代码文件也强制升为 L2 高危审批
        gov_patterns = tuple(
            p.lower()
            for p in effective_sensitive
            if p.lower() in ("review_rules.md", "claude.md", ".code-review/")
        )
        touched_gov_files = [
            p
            for p in (state.get("all_changed_paths") or [])
            if any(gp in p.replace("\\", "/").lower() for gp in gov_patterns)
        ]
        if touched_gov_files and risk_dict.get("risk_tier") != "L2":
            risk_dict["risk_tier"] = "L2"
            risk_dict["recommended_human_approvals"] = max(int(risk_dict.get("recommended_human_approvals", 0)), 2)
            risk_dict["verification_mode"] = "mode_b_all"
            risk_dict["max_explore_steps"] = max(
                int(risk_dict.get("max_explore_steps", 0)),
                min(8, settings.max_explore_steps + 2),
            )
            gov_reason = f"PR 修改了受保护的审查规范/负样本配置 ({', '.join(touched_gov_files[:3])})"
            risk_dict["reasons"] = [*list(risk_dict.get("reasons") or []), gov_reason]

        # 增量模式下：本轮算力路由按增量文件实际风险 (risk_dict)，但整次 PR 治理标签/审批人数继承历史最高风险等级
        prev_state = state.get("lifecycle_state_in") or {}
        review_mode = state.get("review_mode", "full")
        pr_risk_tier = str(risk_dict["risk_tier"])
        pr_approvals = int(risk_dict["recommended_human_approvals"])
        pr_codeowners = list(risk.codeowners)
        if review_mode in ("incremental", "same_sha_recheck") and prev_state.get("pr_risk_tier"):
            prev_tier = str(prev_state["pr_risk_tier"])
            if RISK_TIER_RANK.get(prev_tier, 0) > RISK_TIER_RANK.get(pr_risk_tier, 0):
                pr_risk_tier = prev_tier
                pr_approvals = max(pr_approvals, {"L0": 0, "L1": 1, "L2": 2}.get(prev_tier, 1))
            for prev_owner in prev_state.get("pr_codeowners") or []:
                if prev_owner not in pr_codeowners:
                    pr_codeowners.append(prev_owner)

        _log(
            f"[Node: triage_and_classify_risk] 审查 {len(reviewable)} 个，跳过 {len(skipped)} 个 | "
            f"PR_Risk={pr_risk_tier} (pass_risk={risk.risk_tier}, approvals={pr_approvals}, "
            f"mode={risk.verification_mode}, steps={risk.max_explore_steps})"
            + (f" | CODEOWNERS={pr_codeowners}" if pr_codeowners else "")
        )
        if tracer:
            if pr_repo_rules.loaded_files:
                tracer.record_phase4_memory(repo_rules=pr_repo_rules.loaded_files)
            tracer.record_span(
                "triage_and_classify_risk",
                "node",
                t0,
                {
                    "review_mode": review_mode,
                    "reviewable": len(reviewable),
                    "skipped": len(skipped),
                    "pr_risk_tier": pr_risk_tier,
                    "pass_risk_tier": risk.risk_tier,
                    "recommended_human_approvals": pr_approvals,
                    "verification_mode": risk.verification_mode,
                    "codeowners": pr_codeowners,
                    "repo_rules": list(pr_repo_rules.loaded_files),
                },
            )
        return {
            "reviewable_files": reviewable,
            "skipped_files": skipped,
            "file_diffs": diffs_map,
            "risk_tier": pr_risk_tier,
            "recommended_human_approvals": pr_approvals,
            "codeowners": pr_codeowners,
            "risk_report": risk_dict,
            "repo_rules_loaded": list(pr_repo_rules.loaded_files),
        }

    async def static_preflight_node(state: PRReviewState) -> dict[str, Any]:
        """Phase 2.3：Shift-Left 确定性静态扫描前置层（自动探测扫描器 + Diff Hunk 对齐 + SARIF 导入）。"""
        t0 = time.perf_counter()
        reviewable = state.get("reviewable_files") or []
        diffs = state.get("file_diffs") or {}

        if not settings.enable_static_preflight or not reviewable or "static_analysis" not in hub.sessions:
            return {
                "static_summary": {"enabled": False, "available_scanners": [], "direct_count": 0, "clues_count": 0},
                "static_clues_by_file": {},
                "static_direct_by_file": {},
            }

        file_paths = [f["path"] for f in reviewable]
        try:
            preflight_res = await hub.call_tool(
                "static_analysis",
                "run_static_preflight",
                {
                    "repo_path": state["repo_path"],
                    "file_paths": file_paths,
                    "file_diffs": diffs,
                    "sarif_path": settings.sarif_report_path or "",
                },
            )
        except Exception as exc:  # noqa: BLE001 — 静态工具异常零侵入降级，绝不阻塞主流程
            _log(f"[Node: static_preflight] 扫描器调用降级跳过: {exc}")
            return {
                "static_summary": {"enabled": True, "degraded_error": str(exc)[:200], "direct_count": 0, "clues_count": 0},
                "static_clues_by_file": {},
                "static_direct_by_file": {},
            }

        raw_direct = (preflight_res or {}).get("direct_findings") or []
        clues_by_file = (preflight_res or {}).get("clues_by_file") or {}
        scanners = (preflight_res or {}).get("available_scanners") or []
        total_clues = sum(len(v) for v in clues_by_file.values())

        normalized_direct: list[dict[str, Any]] = []
        direct_by_file: dict[str, list[dict[str, Any]]] = {}
        for item in raw_direct:
            fp = str(item.get("file") or "")
            d_txt = diffs.get(fp, "")
            norm = _normalize_finding(
                raw={**item, "source": "static_preflight", "deterministic": True},
                default_file=fp,
                hunk_ranges=parse_diff_hunk_ranges(d_txt),
                touched_symbols=[],
                all_symbols=[],
                diff_text=d_txt,
                enable_scope_guard=False,
            )
            normalized_direct.append(norm)
            direct_by_file.setdefault(fp, []).append(norm)

        _log(
            f"[Node: static_preflight] 可用扫描器={scanners} | "
            f"高确定性直出={len(normalized_direct)} 条 | 注入线索={total_clues} 条"
        )
        if tracer:
            tracer.record_static_preflight(
                direct_hits=len(normalized_direct),
                clues_count=total_clues,
                scanners=scanners,
            )
            tracer.record_span(
                "static_preflight",
                "node",
                t0,
                {
                    "scanners": scanners,
                    "direct_findings": len(normalized_direct),
                    "static_clues": total_clues,
                },
            )

        return {
            "raw_findings": normalized_direct,
            "static_clues_by_file": clues_by_file,
            "static_direct_by_file": direct_by_file,
            "static_summary": {
                "enabled": True,
                "available_scanners": scanners,
                "direct_count": len(normalized_direct),
                "clues_count": total_clues,
            },
        }

    def fan_out_files(state: PRReviewState) -> list[Send] | str:
        reviewable = state.get("reviewable_files", [])
        if not reviewable:
            return "semantic_cluster_dedup"

        risk_rep = state.get("risk_report") or {}
        file_tier_map = {
            str(fa.get("path")): str(fa.get("risk_tier") or state.get("risk_tier", "L1"))
            for fa in (risk_rep.get("file_assessments") or [])
        }
        if settings.enable_risk_routing:
            hunter_role = str(risk_rep.get("hunter_role") or "hunter_primary")
            max_steps = int(risk_rep.get("max_explore_steps", settings.max_explore_steps))
        else:
            hunter_role = "hunter_primary"
            max_steps = settings.max_explore_steps

        diffs = state.get("file_diffs") or {}
        clues_map = state.get("static_clues_by_file") or {}
        direct_map = state.get("static_direct_by_file") or {}
        sends: list[Send] = []

        for item in reviewable:
            fp = item["path"]
            diff_text = diffs.get(fp, "")
            f_tier = file_tier_map.get(fp, str(state.get("risk_tier", "L1")))
            f_clues = clues_map.get(fp) or []
            f_direct = direct_map.get(fp) or []

            # Phase 2.1.1：仅对文件级 L2 敏感路径并发启用 Mode C 双异构猎手
            use_dual_hunter = bool(
                settings.enable_dual_hunter
                and settings.enable_cross_model
                and settings.enable_risk_routing
                and f_tier == "L2"
                and model_router.has_distinct_dual_hunters(record_if_homogenous=True)
            )
            file_steps = 0 if (settings.enable_risk_routing and f_tier == "L0") else max_steps
            file_hunter_role = "critic_primary" if (settings.enable_risk_routing and f_tier == "L0") else hunter_role

            task_payload: FileReviewTask = {
                "repo_path": state["repo_path"],
                "base_ref": state.get("effective_base_ref") or state["base_ref"],
                "pr_base_ref": state.get("pr_base_ref") or state["base_ref"],
                "head_ref": state["head_ref"],
                "file_path": fp,
                "diff_text": diff_text,
                "hunter_role": file_hunter_role,
                "file_risk_tier": f_tier,
                "dual_hunter": use_dual_hunter,
                "max_explore_steps": file_steps,
                "static_clues": f_clues,
                "static_direct": f_direct,
            }
            sends.append(Send("review_file", task_payload))

            # Phase 2.2.1：命中 L2 或安全攻击面特征的文件并行派发独立 `security_auditor`
            if (
                settings.enable_security_pass
                and settings.enable_cross_model
                and f_tier != "L0"
                and _should_trigger_security_pass(fp, diff_text, f_tier, f_clues, f_direct)
            ):
                sends.append(Send("security_auditor", task_payload))

        return sends

    async def review_file_node(task: FileReviewTask) -> dict[str, Any]:
        t0 = time.perf_counter()
        repo_path = task["repo_path"]
        file_path = task["file_path"]
        diff_text = task["diff_text"]
        hunter_role = task.get("hunter_role", "hunter_primary")
        dual_hunter = bool(task.get("dual_hunter", False))
        max_steps = int(task.get("max_explore_steps", settings.max_explore_steps))
        static_clues = task.get("static_clues") or []
        static_direct = task.get("static_direct") or []
        has_ast = Path(file_path).suffix.lower() in AST_SUPPORTED_EXTENSIONS

        hunk_ranges = parse_diff_hunk_ranges(diff_text)
        symbols: list[dict[str, Any]] = []
        touched_symbols: list[dict[str, Any]] = []
        cross_file_refs: dict[str, list[dict[str, Any]]] = {}

        if has_ast:
            symbols = (
                await hub.call_tool(
                    "code_intel",
                    "extract_file_symbols",
                    {"repo_path": repo_path, "file_path": file_path},
                )
                or []
            )
            for sym in symbols:
                s_range = (int(sym.get("start_line", 1)), int(sym.get("end_line", 1)))
                if any(_ranges_overlap(s_range, hr, pad=3) for hr in hunk_ranges):
                    touched_symbols.append(sym)

            # 优先查询本次 Diff 实际触及的符号的上游调用链（现同时覆盖 Python 与 C/C++！）
            ordered_syms = touched_symbols + [s for s in symbols if s not in touched_symbols]
            for sym in ordered_syms[:5]:
                sym_name = str(sym.get("name", ""))
                if not sym_name or (sym_name.startswith("__") and sym_name.endswith("__")):
                    continue
                refs = await hub.call_tool(
                    "code_intel",
                    "find_symbol_references",
                    {
                        "repo_path": repo_path,
                        "symbol_name": sym_name,
                        "exclude_file": file_path,
                        "max_results": 5,
                    },
                )
                if refs:
                    cross_file_refs[sym["qualified_name"]] = refs

        if settings.enable_dynamic_hunk:
            sym_ranges = [[int(s["start_line"]), int(s["end_line"])] for s in touched_symbols]
            file_content = str(
                await hub.call_tool(
                    "git",
                    "read_diff_hunk_windows",
                    {
                        "repo_path": repo_path,
                        "file_path": file_path,
                        "diff_text": diff_text,
                        "context_lines": settings.hunk_context_lines,
                        "symbol_ranges": sym_ranges,
                    },
                )
            )
        else:
            file_content = str(
                await hub.call_tool(
                    "git",
                    "read_file_lines",
                    {"repo_path": repo_path, "file_path": file_path, "start_line": 1, "end_line": 400},
                )
            )

        matched_skills = registry.match_and_load(file_path, diff_text, file_content, top_k=2)
        retrieved_kb = kb.search(f"{file_path}\n{diff_text}", top_k=2)
        trusted_rules_ref = _resolve_trusted_rules_ref(task.get("pr_base_ref") or task.get("base_ref"))
        repo_rules = (
            registry.load_repo_rules(repo_path, file_path, git_ref=trusted_rules_ref)
            if settings.enable_repo_rules
            else RepoReviewRulesBundle()
        )
        if tracer and repo_rules.loaded_files:
            tracer.record_phase4_memory(repo_rules=repo_rules.loaded_files)

        mode_tag = "dual_hunter(hp+hs)" if dual_hunter else hunter_role
        _log(
            f"  [Node: review_file] {file_path} | role={mode_tag} steps={max_steps} | "
            f"AST={len(symbols)}(touched={len(touched_symbols)}) | "
            f"Skills={[s.meta.name for s in matched_skills]}"
            + (f" | RepoRules={list(repo_rules.loaded_files)}" if repo_rules.loaded_files else "")
        )

        explored_snippets: list[dict[str, Any]] = []
        raw_items: list[dict[str, Any]] = []
        review_error: dict[str, Any] | None = None

        async def _invoke_one_hunter(role_name: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            ep = model_router.get_endpoint(role_name)
            if model_router.use_mock and model_router._client_factory is None:
                items = _mock_review(
                    file_path=file_path,
                    diff_text=diff_text,
                    file_content=file_content,
                    cross_file_refs=cross_file_refs,
                    matched_skills=matched_skills,
                    retrieved_kb=retrieved_kb,
                    hunter_role=role_name,
                    static_direct=static_direct,
                    repo_rules=repo_rules,
                )
                if tracer:
                    tracer.record_span(
                        f"mock_review:{role_name}:{file_path}",
                        "llm",
                        t0,
                        {"model": ep.model, "provider": ep.provider, "role": role_name, "findings": len(items)},
                        prompt_tokens=560 if static_direct else 600,
                        completion_tokens=150 if static_direct else 180,
                    )
                tagged = [
                    {**it, "source": role_name, "hunter_model": ep.model, "hunter_provider": ep.provider}
                    for it in items
                ]
                return tagged, []

            items, snippets, actual_model, actual_provider = await _hybrid_llm_review(
                router=model_router,
                hunter_role=role_name,
                hub=hub,
                tool_schemas=explore_tool_schemas,
                repo_path=repo_path,
                file_path=file_path,
                diff_text=diff_text,
                file_content=file_content,
                cross_file_refs=cross_file_refs,
                matched_skills=matched_skills,
                retrieved_kb=retrieved_kb,
                max_steps=max_steps,
                enable_structured_scope=settings.enable_cross_model,
                static_clues=static_clues,
                static_direct=static_direct,
                repo_rules_context=repo_rules.prompt_context,
                tracer=tracer,
                log_fn=_log,
            )
            tagged = [
                {**it, "source": role_name, "hunter_model": actual_model, "hunter_provider": actual_provider}
                for it in items
                if isinstance(it, dict)
            ]
            return tagged, snippets

        async with llm_semaphore:
            if dual_hunter:
                outcomes = await asyncio.gather(
                    _invoke_one_hunter("hunter_primary"),
                    _invoke_one_hunter("hunter_secondary"),
                    return_exceptions=True,
                )
                errs: list[str] = []
                for r_name, out in zip(("hunter_primary", "hunter_secondary"), outcomes):
                    if isinstance(out, BaseException):
                        errs.append(f"{r_name}:{type(out).__name__}: {out}")
                        model_router._record_degraded(f"{r_name}:dual_hunter_error({type(out).__name__})")
                    else:
                        r_items, r_snips = out
                        raw_items.extend(r_items)
                        explored_snippets.extend(r_snips)
                if len(errs) == 2:
                    review_error = {"file": file_path, "stage": "review_file_dual", "error": "; ".join(errs)[:300]}
                    _log(f"  [Degraded] {file_path} 双猎手均失败，已降级为人工复核: {review_error['error']}")
            else:
                try:
                    raw_items, explored_snippets = await _invoke_one_hunter(hunter_role)
                except Exception as exc:  # noqa: BLE001 — 单文件失败不得拖垮整次 PR 审查
                    raw_items, explored_snippets = [], []
                    review_error = {"file": file_path, "stage": "review_file", "error": f"{type(exc).__name__}: {exc}"[:300]}
                    _log(f"  [Degraded] {file_path} 审查失败，已降级为人工复核: {review_error['error']}")

        findings = [
            _normalize_finding(
                raw=item,
                default_file=file_path,
                hunk_ranges=hunk_ranges,
                touched_symbols=touched_symbols,
                all_symbols=symbols,
                diff_text=diff_text,
                enable_scope_guard=settings.enable_cross_model,
            )
            for item in raw_items
            if isinstance(item, dict)
        ]

        # 仅保留客观代码与跨文件工具证据供 Critic 核验，绝不透传 Hunter 推理思维链（模式 A 信息屏障）
        refs_serialized = json.dumps(cross_file_refs, ensure_ascii=False) if cross_file_refs else ""
        explored_trimmed = explored_snippets[:6]
        explored_serialized = json.dumps(explored_trimmed, ensure_ascii=False) if explored_trimmed else ""
        is_truncated = (
            len(diff_text) > CRITIC_MAX_DIFF_CHARS
            or "[已截断" in diff_text
            or len(file_content) > CRITIC_MAX_HUNK_CHARS
            or "[已截断" in file_content
            or "[省略未改动代码" in file_content
            or len(refs_serialized) > CRITIC_MAX_REFS_CHARS
            or len(explored_snippets) > 6
            or len(explored_serialized) > CRITIC_MAX_EXPLORED_CHARS
        )
        evidence_bundle = {
            "hunk_context": file_content[:6000],
            "is_truncated": is_truncated,
            "hunk_ranges": hunk_ranges,
            "all_symbols": symbols,
            "touched_symbols": touched_symbols,
            "cross_file_refs": cross_file_refs,
            "explored_snippets": explored_trimmed,
        }

        if tracer:
            tracer.record_span(
                f"review_file:{file_path}",
                "node",
                t0,
                {
                    "hunter_role": mode_tag,
                    "dual_hunter": dual_hunter,
                    "max_steps": max_steps,
                    "skills": [s.meta.name for s in matched_skills],
                    "kb_hits": [r.chunk.chunk_id for r in retrieved_kb],
                    "raw_findings": len(findings),
                },
            )
        return {
            "raw_findings": findings,
            "file_evidence": {file_path: evidence_bundle},
            "l2_dual_hunter_files": [file_path] if dual_hunter else [],
            "review_errors": [review_error] if review_error else [],
        }

    async def security_auditor_node(task: FileReviewTask) -> dict[str, Any]:
        """
        Phase 2.2.1：独立阻断式安全专审节点（Security Review Pass）。
        采用攻击面污点追踪视角（Source -> Sink 可达性、权限边界、反序列化、CI 供应链与长度下溢），
        产出明确标记 `blocking_security=True`。
        """
        t0 = time.perf_counter()
        repo_path = task["repo_path"]
        file_path = task["file_path"]
        diff_text = task["diff_text"]
        static_clues = task.get("static_clues") or []
        static_direct = task.get("static_direct") or []
        has_ast = Path(file_path).suffix.lower() in AST_SUPPORTED_EXTENSIONS

        hunk_ranges = parse_diff_hunk_ranges(diff_text)
        symbols: list[dict[str, Any]] = []
        touched_symbols: list[dict[str, Any]] = []
        cross_file_refs: dict[str, list[dict[str, Any]]] = {}

        if has_ast:
            symbols = (
                await hub.call_tool(
                    "code_intel",
                    "extract_file_symbols",
                    {"repo_path": repo_path, "file_path": file_path},
                )
                or []
            )
            for sym in symbols:
                s_range = (int(sym.get("start_line", 1)), int(sym.get("end_line", 1)))
                if any(_ranges_overlap(s_range, hr, pad=3) for hr in hunk_ranges):
                    touched_symbols.append(sym)
            for sym in touched_symbols[:4]:
                sym_name = str(sym.get("name", ""))
                if not sym_name or (sym_name.startswith("__") and sym_name.endswith("__")):
                    continue
                refs = await hub.call_tool(
                    "code_intel",
                    "find_symbol_references",
                    {"repo_path": repo_path, "symbol_name": sym_name, "exclude_file": file_path, "max_results": 5},
                )
                if refs:
                    cross_file_refs[sym["qualified_name"]] = refs

        sym_ranges = [[int(s["start_line"]), int(s["end_line"])] for s in touched_symbols]
        file_content = str(
            await hub.call_tool(
                "git",
                "read_diff_hunk_windows",
                {
                    "repo_path": repo_path,
                    "file_path": file_path,
                    "diff_text": diff_text,
                    "context_lines": settings.hunk_context_lines,
                    "symbol_ranges": sym_ranges,
                },
            )
        )
        sec_skills = [
            s
            for s in registry.match_and_load(file_path, diff_text, file_content, top_k=3)
            if s.meta.name in ("security_and_validation", "cpp_embedded_safety")
        ]
        trusted_rules_ref = _resolve_trusted_rules_ref(task.get("pr_base_ref") or task.get("base_ref"))
        sec_repo_rules = (
            registry.load_repo_rules(repo_path, file_path, git_ref=trusted_rules_ref)
            if settings.enable_repo_rules
            else RepoReviewRulesBundle()
        )
        sec_role = "hunter_secondary" if model_router.has_distinct_dual_hunters() else "hunter_primary"
        sec_ep = model_router.get_endpoint(sec_role)

        sec_actual_model = sec_ep.model
        sec_actual_provider = sec_ep.provider
        raw_sec: list[dict[str, Any]] = []
        sec_err: dict[str, Any] | None = None
        async with llm_semaphore:
            if model_router.use_mock and model_router._client_factory is None:
                raw_sec = _mock_security_review(
                    file_path=file_path,
                    diff_text=diff_text,
                    file_content=file_content,
                    cross_file_refs=cross_file_refs,
                    static_direct=static_direct,
                )
                if tracer:
                    tracer.record_span(
                        f"mock_security:{file_path}",
                        "llm",
                        t0,
                        {"model": sec_ep.model, "role": "security_auditor", "findings": len(raw_sec)},
                        prompt_tokens=320,
                        completion_tokens=90,
                    )
            else:
                try:
                    raw_sec, sec_actual_model, sec_actual_provider = await _llm_security_audit(
                        router=model_router,
                        role=sec_role,
                        file_path=file_path,
                        diff_text=diff_text,
                        file_content=file_content,
                        cross_file_refs=cross_file_refs,
                        sec_skills=sec_skills,
                        static_clues=static_clues,
                        static_direct=static_direct,
                        repo_rules_context=sec_repo_rules.prompt_context,
                        tracer=tracer,
                        log_fn=_log,
                    )
                except Exception as exc:  # noqa: BLE001
                    sec_err = {"file": file_path, "stage": "security_auditor", "error": f"{type(exc).__name__}: {exc}"[:300]}
                    _log(f"  [Degraded] {file_path} 安全专审降级跳过: {sec_err['error']}")

        normalized_sec: list[dict[str, Any]] = []
        for item in raw_sec:
            if not isinstance(item, dict):
                continue
            norm = _normalize_finding(
                raw={
                    **item,
                    "category": "security",
                    "tier": "blocking" if item.get("severity", "high") == "high" else item.get("tier", "blocking"),
                    "blocking_security": True,
                    "source": "security_auditor",
                    "hunter_model": sec_actual_model,
                    "hunter_provider": sec_actual_provider,
                },
                default_file=file_path,
                hunk_ranges=hunk_ranges,
                touched_symbols=touched_symbols,
                all_symbols=symbols,
                diff_text=diff_text,
                enable_scope_guard=True,
            )
            if norm.get("scope") == "introduced" and norm.get("tier") == "blocking":
                norm["blocking_security"] = True
            normalized_sec.append(norm)

        if tracer:
            tracer.record_span(
                f"security_auditor:{file_path}",
                "node",
                t0,
                {"role": sec_role, "findings": len(normalized_sec)},
            )
        return {
            "raw_findings": normalized_sec,
            "review_errors": [sec_err] if sec_err else [],
        }

    async def pr_cross_file_synthesizer_node(state: PRReviewState) -> dict[str, Any]:
        """
        Phase 2.2.2：PR 级跨文件契约审查节点。
        汇总全 PR 变更文件的函数签名 Diff 与跨文件调用链，专门检测单文件视角无法发现的契约破坏
        （如参数签名/返回结构/异常类型修改但其他调用方未适配、头文件与实现/调用方长度前置条件冲突）。
        """
        t0 = time.perf_counter()
        reviewable = state.get("reviewable_files") or []
        diffs = state.get("file_diffs") or {}
        evidence_map = state.get("file_evidence") or {}
        risk_tier = str(state.get("risk_tier") or "L1")

        has_cross_refs = any(bool((evidence_map.get(f["path"]) or {}).get("cross_file_refs")) for f in reviewable)
        changed_stems = {Path(f["path"]).stem for f in reviewable if Path(f["path"]).stem}
        has_inter_file_mention = len(reviewable) >= 2 and any(
            any(stem in (diffs.get(f["path"]) or "") for stem in (changed_stems - {Path(f["path"]).stem}))
            for f in reviewable
        )
        should_run = (
            settings.enable_cross_file_synth
            and settings.enable_cross_model
            and risk_tier != "L0"
            and bool(reviewable)
            and (has_cross_refs or has_inter_file_mention)
        )
        if not should_run:
            return {}

        synth_ep = model_router.get_endpoint("hunter_primary")
        synth_actual_model = synth_ep.model
        synth_actual_provider = synth_ep.provider
        raw_cross: list[dict[str, Any]] = []
        synth_err: dict[str, Any] | None = None

        async with llm_semaphore:
            if model_router.use_mock and model_router._client_factory is None:
                raw_cross = _mock_cross_file_review(
                    reviewable_files=reviewable,
                    file_diffs=diffs,
                    file_evidence=evidence_map,
                )
                if tracer and raw_cross:
                    tracer.record_span(
                        "mock_pr_cross_file_synthesizer",
                        "llm",
                        t0,
                        {"model": synth_ep.model, "findings": len(raw_cross)},
                        prompt_tokens=380,
                        completion_tokens=110,
                    )
            else:
                trusted_rules_ref = _resolve_trusted_rules_ref(state.get("pr_base_ref") or state.get("base_ref"))
                synth_repo_rules_ctx = ""
                if settings.enable_repo_rules:
                    synth_rb = discover_pr_repo_rules(
                        state["repo_path"],
                        [f["path"] for f in reviewable],
                        git_ref=trusted_rules_ref,
                        max_total_chars=2400,
                    )
                    synth_repo_rules_ctx = synth_rb.prompt_context
                try:
                    raw_cross, synth_actual_model, synth_actual_provider = await _llm_cross_file_synthesize(
                        router=model_router,
                        reviewable_files=reviewable,
                        file_diffs=diffs,
                        file_evidence=evidence_map,
                        tracer=tracer,
                        log_fn=_log,
                        repo_rules_context=synth_repo_rules_ctx,
                    )
                except Exception as exc:  # noqa: BLE001
                    synth_err = {"stage": "pr_cross_file_synthesizer", "error": f"{type(exc).__name__}: {exc}"[:300]}
                    _log(f"  [Degraded] PR 跨文件契约合成降级跳过: {synth_err['error']}")

        normalized_cross: list[dict[str, Any]] = []
        valid_paths = {f["path"] for f in reviewable}
        default_fp = reviewable[0]["path"]
        for item in raw_cross:
            if not isinstance(item, dict):
                continue
            fp = str(item.get("file") or default_fp)
            # 若告警指向未改动的调用方文件，确保其证据完备且关闭单文件 Hunk 误折叠护栏（跨文件破坏发生在未改动的调用点恰恰是本次 PR 引入！）
            in_changed_file = fp in valid_paths
            d_txt = diffs.get(fp, "")
            ev = evidence_map.get(fp) or {}
            norm = _normalize_finding(
                raw={
                    **item,
                    "scope": "introduced",
                    "cross_file": True,
                    "source": "pr_cross_file_synthesizer",
                    "hunter_model": synth_actual_model,
                    "hunter_provider": synth_actual_provider,
                },
                default_file=fp,
                hunk_ranges=parse_diff_hunk_ranges(d_txt) if in_changed_file else [],
                touched_symbols=ev.get("touched_symbols") or [],
                all_symbols=ev.get("all_symbols") or [],
                diff_text=d_txt,
                enable_scope_guard=in_changed_file,
            )
            normalized_cross.append(norm)

        if normalized_cross:
            _log(f"[Node: pr_cross_file_synthesizer] 检出 {len(normalized_cross)} 条跨文件契约问题")
        if tracer:
            tracer.record_span(
                "pr_cross_file_synthesizer",
                "node",
                t0,
                {"files": len(reviewable), "findings": len(normalized_cross)},
            )
        return {
            "raw_findings": normalized_cross,
            "review_errors": [synth_err] if synth_err else [],
        }

    async def semantic_cluster_dedup_node(state: PRReviewState) -> dict[str, Any]:
        """Phase 2.1.2：函数级与跨文件调用边结构分桶 + 跨模型根因语义聚类去重节点。"""
        t0 = time.perf_counter()
        raw_all = state.get("raw_findings") or []
        evidence_map = state.get("file_evidence") or {}
        dual_files = set(state.get("l2_dual_hunter_files") or [])

        if not settings.enable_semantic_dedup or not settings.enable_cross_model:
            # Phase 1 兼容精确坐标去重（供消融实验对照）
            deduped: dict[tuple[Any, ...], dict[str, Any]] = {}
            dropped_l1: list[dict[str, Any]] = []
            for item in raw_all:
                if item.get("category") == "style" or float(item.get("confidence", 0)) < settings.confidence_threshold:
                    dropped_l1.append({**item, "drop_reason": "L1规则: 低置信度或纯风格噪声"})
                    continue
                key = (item.get("file"), item.get("line"), item.get("category"))
                if key in deduped:
                    if float(item.get("confidence", 0)) > float(deduped[key].get("confidence", 0)):
                        dropped_l1.append({**deduped[key], "drop_reason": "L1规则: 重复告警（保留更高置信度）"})
                        deduped[key] = item
                    else:
                        dropped_l1.append({**item, "drop_reason": "L1规则: 重复告警"})
                else:
                    deduped[key] = item
            clustered = sorted(deduped.values(), key=lambda x: (str(x.get("file")), int(x.get("line", 0))))
            return {"clustered_findings": clustered, "pre_verifier_dropped": dropped_l1}

        async with llm_semaphore:
            clustered, dropped_cluster = await cluster_and_deduplicate_findings(
                raw_findings=raw_all,
                file_evidence=evidence_map,
                l2_dual_hunter_files=dual_files,
                confidence_threshold=settings.confidence_threshold,
                router=model_router,
                enable_llm_clustering=True,
                tracer=tracer,
            )

        merged_cnt = sum(1 for d in dropped_cluster if "语义聚类合并" in str(d.get("drop_reason", "")))
        _log(
            f"[Node: semantic_cluster_dedup] 原始 {len(raw_all)} 条 -> 聚类后 {len(clustered)} 条 "
            f"(跨源语义合并 {merged_cnt} 条, L2 双猎手文件 {len(dual_files)} 个)"
        )
        if tracer:
            tracer.record_span(
                "semantic_cluster_dedup",
                "node",
                t0,
                {
                    "raw_count": len(raw_all),
                    "clustered_count": len(clustered),
                    "semantic_merged": merged_cnt,
                    "dual_hunter_files": len(dual_files),
                },
            )
        return {
            "clustered_findings": clustered,
            "pre_verifier_dropped": dropped_cluster,
        }

    async def verifier_node(state: PRReviewState) -> dict[str, Any]:
        t0 = time.perf_counter()
        l1_candidates = list(state.get("clustered_findings") or [])
        dropped: list[dict[str, Any]] = list(state.get("pre_verifier_dropped") or [])
        folded: list[dict[str, Any]] = []
        verifier_errors: list[dict[str, Any]] = []

        risk_rep = state.get("risk_report") or {}
        verification_mode = (
            str(risk_rep.get("verification_mode") or "mode_a_plus_high_b")
            if settings.enable_risk_routing
            else "mode_a_plus_high_b"
        )

        # Phase 4.1：先校验目标仓库 REVIEW_RULES.md / CLAUDE.md 中显式声明的 EXEMPT 豁免规则
        fp_suppressed_cnt = 0
        neg_matches: list[RetrievedNegativePattern] = []
        trusted_rules_ref = _resolve_trusted_rules_ref(state.get("pr_base_ref") or state.get("base_ref"))
        if settings.enable_repo_rules and l1_candidates:
            filtered_l1: list[dict[str, Any]] = []
            diffs_for_exempt = state.get("file_diffs") or {}
            ev_for_exempt = state.get("file_evidence") or {}
            for cand in l1_candidates:
                if bool(cand.get("blocking_security")) or bool(cand.get("deterministic")):
                    filtered_l1.append(cand)
                    continue
                cand_fp = str(cand.get("file") or "")
                try:
                    cand_line = max(1, int(cand.get("line", 1) or 1))
                except (TypeError, ValueError):
                    cand_line = 1
                f_rules = registry.load_repo_rules(state["repo_path"], cand_fp, git_ref=trusted_rules_ref)
                local_snippet = _extract_local_exempt_snippet(
                    cand_line,
                    str((ev_for_exempt.get(cand_fp) or {}).get("hunk_context") or ""),
                    diffs_for_exempt.get(cand_fp, ""),
                    radius=8,
                )
                cand_blob = f"{cand.get('message', '')}\n{cand.get('evidence', '')}\n{local_snippet}".lower()
                matched_ex = next(
                    (
                        ex
                        for ex in f_rules.exempt_patterns
                        if ex["pattern"].lower() in cand_blob
                        and (not ex.get("category") or ex["category"] == str(cand.get("category") or "").lower())
                    ),
                    None,
                )
                if matched_ex is not None:
                    fp_suppressed_cnt += 1
                    dropped.append({**cand, "drop_reason": f"仓库规范豁免: {matched_ex['reason']}"})
                else:
                    filtered_l1.append(cand)
            l1_candidates = filtered_l1

        # Phase 2.3.2：确定性静态工具高置信度命中的规则缺陷（如语法错误、未定义名、unsafe yaml/pickle/mktemp、SARIF error）
        # 已由 AST/扫描器 100% 证实，直接进入有效告警列表，免除重复消耗 LLM Critic Token！
        deterministic_kept: list[dict[str, Any]] = []
        llm_candidates: list[dict[str, Any]] = []
        for item in l1_candidates:
            if item.get("deterministic") and item.get("scope") == "introduced" and item.get("tier") != "nit":
                deterministic_kept.append(
                    {
                        **item,
                        "verification_mode": "deterministic_static",
                        "agreed_by": item.get("agreed_by_hunters") or ["static_preflight"],
                        "critic_note": f"[Static Preflight] 确定性静态规则命中 ({item.get('rule_id', 'scanner')})，毫秒级直通拦截",
                    }
                )
            else:
                llm_candidates.append(
                    {**item, "normalized_root_cause": item.get("normalized_root_cause") or normalize_root_cause(item)}
                )

        if not settings.enable_critic or not llm_candidates:
            verified = deterministic_kept + llm_candidates
        elif not settings.enable_cross_model:
            # 同模型单次批处理基线（供消融评测中的 hybrid_full 对照）
            try:
                v_legacy, critic_dropped = await _run_legacy_batch_critic(
                    router=model_router,
                    candidates=llm_candidates,
                    file_diffs=state.get("file_diffs") or {},
                    tracer=tracer,
                    log_fn=_log,
                )
                verified = deterministic_kept + v_legacy
                dropped.extend(critic_dropped)
            except Exception as exc:  # noqa: BLE001
                verified = list(deterministic_kept)
                folded.extend(_manual_check_items(llm_candidates, exc))
                verifier_errors.append({"stage": "legacy_critic", "error": f"{type(exc).__name__}: {exc}"[:300]})
        elif verification_mode == "none":
            # L0 低风险快速通道：不发起跨模型 LLM Critic，折叠 pre_existing/nit 并拦截低严重度臆测项
            verified = list(deterministic_kept)
            for item in llm_candidates:
                if item.get("scope") == "pre_existing" or item.get("tier") == "nit":
                    folded.append({**item, "fold_reason": f"L0 自动折叠 ({item.get('scope')}/{item.get('tier')})"})
                elif item.get("severity") == "low":
                    dropped.append({**item, "drop_reason": "L0 轻量门控: 拦截低严重度臆测项"})
                else:
                    verified.append(item)
        else:
            # 前置折叠 pre_existing/nit + Mode A 异构审验分离 + Mode B 高危/Solo-Hunter 双 Critic & Tie-breaker
            active_candidates: list[dict[str, Any]] = []
            for item in llm_candidates:
                if item.get("scope") == "pre_existing" or item.get("tier") == "nit":
                    folded.append(
                        {
                            **item,
                            "fold_reason": f"默认折叠 ({item.get('scope')}/{item.get('tier')})",
                        }
                    )
                else:
                    active_candidates.append(item)

            if active_candidates:
                if settings.enable_negative_examples:
                    neg_matches = kb.match_negative_examples_for_candidates(
                        active_candidates,
                        file_diffs=state.get("file_diffs") or {},
                        repo_path=state["repo_path"],
                        trusted_git_ref=trusted_rules_ref,
                    )
                critic_repo_rules_ctx = ""
                if settings.enable_repo_rules:
                    pr_rb = discover_pr_repo_rules(
                        state["repo_path"],
                        [str(c.get("file") or "") for c in active_candidates if c.get("file")],
                        git_ref=trusted_rules_ref,
                        max_total_chars=2400,
                    )
                    critic_repo_rules_ctx = pr_rb.prompt_context

                try:
                    v_kept, v_folded, v_dropped = await _run_cross_model_verification(
                        router=model_router,
                        hub=hub,
                        tool_schemas=explore_tool_schemas,
                        repo_path=state["repo_path"],
                        candidates=active_candidates,
                        verification_mode=verification_mode,
                        file_diffs=state.get("file_diffs") or {},
                        file_evidence=state.get("file_evidence") or {},
                        max_verify_steps=settings.max_verify_steps,
                        semaphore=llm_semaphore,
                        negative_examples=neg_matches,
                        repo_rules_context=critic_repo_rules_ctx,
                        tracer=tracer,
                        log_fn=_log,
                    )
                    verified = deterministic_kept + v_kept
                    folded.extend(v_folded)
                    dropped.extend(v_dropped)
                    fp_suppressed_cnt += sum(
                        1 for d in v_dropped if "负样本抑制" in str(d.get("drop_reason", "")) or "fp_" in str(d.get("drop_reason", "")).lower()
                    )
                except Exception as exc:  # noqa: BLE001 — Critic 全部失败时 fail-closed，而不是放行或崩溃
                    verified = list(deterministic_kept)
                    folded.extend(_manual_check_items(active_candidates, exc))
                    verifier_errors.append({"stage": "cross_model_critic", "error": f"{type(exc).__name__}: {exc}"[:300]})
            else:
                verified = list(deterministic_kept)

        verified.sort(key=lambda x: (str(x.get("file", "")), int(x.get("line", 0) or 0)))

        merged_cnt = sum(1 for d in dropped if "语义聚类合并" in str(d.get("drop_reason", "")))
        dual_files_cnt = len(set(state.get("l2_dual_hunter_files") or []))
        if tracer is not None:
            tracer.set_degraded_models(model_router.degraded_models)
            tracer.record_phase4_memory(negative_hits=len(neg_matches), fp_suppressed=fp_suppressed_cnt)
            tracer.record_phase2_outcome(
                verified_findings=verified,
                dual_hunter_files=dual_files_cnt,
                semantic_merged=merged_cnt,
            )

        _log(
            f"[Node: verifier] 原始 {len(state.get('raw_findings', []))} 条 -> 聚类后 {len(l1_candidates)} 条 -> "
            f"最终有效 {len(verified)} 条 (确定性静态={len(deterministic_kept)}, 负样本召回={len(neg_matches)}, 抑制={fp_suppressed_cnt}) "
            f"| 折叠 {len(folded)} 条 | 拦截/合并 {len(dropped)} 条"
        )
        if tracer:
            tracer.record_span(
                "verifier",
                "node",
                t0,
                {
                    "raw": len(state.get("raw_findings", [])),
                    "l1_kept": len(l1_candidates),
                    "deterministic_kept": len(deterministic_kept),
                    "final_kept": len(verified),
                    "folded": len(folded),
                    "dropped": len(dropped),
                    "negative_examples_hits": len(neg_matches),
                    "fp_suppressed": fp_suppressed_cnt,
                    "verification_mode": verification_mode,
                    "model_agreement_rate": tracer.model_agreement_rate,
                    "static_interception_rate": tracer.static_interception_rate,
                },
            )
        return {
            "verified_findings": verified,
            "folded_findings": folded,
            "dropped_findings": dropped,
            "negative_examples_hits": len(neg_matches),
            "fp_suppressed_count": fp_suppressed_cnt,
            "model_agreement_rate": tracer.model_agreement_rate if tracer else 1.0,
            "tie_breaker_rate": tracer.tie_breaker_rate if tracer else 0.0,
            "static_interception_rate": tracer.static_interception_rate if tracer else 0.0,
            "degraded_models": model_router.degraded_models,
            "provider_fallback_count": model_router.provider_fallback_count,
            "review_errors": verifier_errors,
        }

    async def finding_lifecycle_node(state: PRReviewState) -> dict[str, Any]:
        """
        Phase 3.2 & 3.3：Finding 稳定指纹注入、跨 Commit 自动消警（Auto-Resolve）、
        开发者 `/dismiss` 误报豁免校验、阻断门禁计算与 `MAX_REVIEW_FIX_ROUNDS = 3` 熔断护栏。
        """
        t0 = time.perf_counter()
        repo_path = state["repo_path"]
        review_mode = str(state.get("review_mode") or "full")
        head_sha = str(state.get("head_sha") or state.get("head_ref") or "HEAD")
        pr_base_ref = str(state.get("pr_base_ref") or state.get("base_ref") or "HEAD~1")
        prev_state = state.get("lifecycle_state_in") or {}
        evidence_map = state.get("file_evidence") or {}
        diffs_map = state.get("file_diffs") or {}

        # 1. 为本轮产出的 Verified 与 Folded 告警注入稳定指纹 finding_id + 所属 AST 符号
        current_verified = enrich_findings_with_identity(
            list(state.get("verified_findings") or []),
            file_evidence=evidence_map,
        )
        current_folded = enrich_findings_with_identity(
            list(state.get("folded_findings") or []),
            file_evidence=evidence_map,
        )

        # 2. 汇总历史已豁免项 + 本轮新增 `/dismiss` 指令
        dismissed_by_id: dict[str, dict[str, Any]] = {}
        for old_d in prev_state.get("dismissed_findings") or []:
            if isinstance(old_d, dict) and old_d.get("finding_id"):
                dismissed_by_id[str(old_d["finding_id"]).lower()] = {**old_d, "newly_dismissed": False}

        incoming_directives: dict[str, dict[str, Any]] = {}
        for d_cmd in state.get("dismiss_directives") or []:
            if isinstance(d_cmd, dict) and d_cmd.get("finding_id"):
                incoming_directives[str(d_cmd["finding_id"]).lower()] = d_cmd

        rejected_dismiss: list[dict[str, Any]] = list(state.get("rejected_dismiss_directives") or [])
        pr_author = str(state.get("pr_author") or "").strip().lstrip("@")

        def _can_apply_dismiss(item: dict[str, Any], cmd: dict[str, Any]) -> tuple[bool, str]:
            is_blocking_sec = bool(item.get("blocking_security")) or (
                item.get("category") == "security" and item.get("tier") == "blocking"
            )
            actor = str(cmd.get("dismissed_by") or "").strip().lstrip("@")
            if (
                is_blocking_sec
                and pr_author
                and actor
                and actor.lower() == pr_author.lower()
                and not settings.allow_author_self_dismiss_security
            ):
                return (
                    False,
                    f"阻断级安全漏洞禁止 PR 作者本人 (@{pr_author}) 自行 `/dismiss`，需由其他 Maintainer 或安全评审人复核豁免",
                )
            return True, ""

        prev_open_raw = [
            it
            for it in enrich_findings_with_identity(list(prev_state.get("open_findings") or []), file_evidence={})
            if isinstance(it, dict)
        ]
        prev_resolved_history = list(prev_state.get("resolved_findings") or [])

        # 建立本轮增量文件状态映射（含删除 D 与重命名 R）
        deleted_paths: set[str] = set()
        rename_map: dict[str, str] = {}
        touched_paths: set[str] = {f["path"] for f in (state.get("changed_files") or [])}
        for st in state.get("incremental_status_changes") or []:
            st_code = str(st.get("status") or "")
            old_p = str(st.get("old_path") or st.get("path") or "")
            new_p = str(st.get("path") or "")
            if st_code.startswith("D"):
                deleted_paths.add(old_p)
            elif st_code.startswith("R") and old_p and new_p:
                rename_map[old_p] = new_p
                touched_paths.add(old_p)
                touched_paths.add(new_p)
            elif new_p:
                touched_paths.add(new_p)

        carried_open: list[dict[str, Any]] = []
        newly_resolved: list[dict[str, Any]] = []
        recheck_count = 0
        matched_current_indices: set[int] = set()

        # 3. 逐条核对上一轮遗留的 open_findings
        for old_item in prev_open_raw:
            fid = str(old_item["finding_id"]).lower()
            rejection_note = ""
            # 3a. 命中开发者 `/dismiss` 指令 -> 校验权限与防自审护栏后记入豁免库
            if fid in incoming_directives:
                cmd = incoming_directives[fid]
                allowed, reject_msg = _can_apply_dismiss(old_item, cmd)
                if allowed:
                    dismissed_by_id[fid] = {
                        **old_item,
                        "status": "dismissed",
                        "dismiss_reason": cmd.get("reason") or cmd.get("dismiss_reason") or "人工确认误报豁免",
                        "dismissed_by": cmd.get("dismissed_by", "developer"),
                        "dismissed_at": cmd.get("dismissed_at", ""),
                        "dismiss_comment_id": cmd.get("comment_id"),
                        "newly_dismissed": True,
                    }
                    continue
                rejection_note = reject_msg
                rejected_dismiss.append({**cmd, "finding_id": fid, "rejection_reason": reject_msg})
            elif fid in dismissed_by_id:
                old_cmd = dismissed_by_id[fid]
                dismissed_by_id[fid] = {
                    **old_item,
                    **old_cmd,
                    "status": "dismissed",
                    "newly_dismissed": False,
                }
                continue

            old_fp = str(old_item.get("file") or "")
            mapped_fp = rename_map.get(old_fp, old_fp)
            raw_related = [
                str(rp)
                for rp in (old_item.get("related_files") or extract_related_files(old_item, file_evidence=evidence_map))
                if str(rp)
            ]
            mapped_related = [rename_map.get(rp, rp) for rp in raw_related]
            working_old = {
                **old_item,
                "file": mapped_fp,
                **({"related_files": mapped_related} if mapped_related else {}),
                **({"recheck_note": rejection_note} if rejection_note else {}),
            }

            # 3b. 同 SHA 仅更新评论/门禁：零 Token 直接保留未豁免项
            if review_mode == "same_sha_recheck":
                carried_open.append({**working_old, "status": "open", "carried_over": True, "is_new_finding": False})
                continue

            # 3c. 是否已被本轮扫描再次检出（继承 thread_id/comment_id，避免重复刷行内评论）
            matched_idx = next(
                (
                    idx
                    for idx, cur in enumerate(current_verified)
                    if idx not in matched_current_indices and findings_match_same_issue(working_old, cur)
                ),
                None,
            )
            if matched_idx is not None:
                matched_current_indices.add(matched_idx)
                cur_hit = current_verified[matched_idx]
                merged_open = {
                    **cur_hit,
                    "finding_id": working_old["finding_id"],
                    "first_seen_sha": working_old.get("first_seen_sha") or prev_state.get("last_reviewed_sha") or head_sha,
                    "thread_id": working_old.get("thread_id"),
                    "comment_id": working_old.get("comment_id"),
                    "status": "open",
                    "carried_over": True,
                    "is_new_finding": False,
                }
                if rejection_note:
                    merged_open["recheck_note"] = rejection_note
                carried_open.append(merged_open)
                continue

            # 3d. 若本轮已跑全量重审（例如 Force-Push 回退）且未重现 -> 自动消警
            if review_mode in ("full", "full_fallback_force_push"):
                newly_resolved.append(
                    {
                        **working_old,
                        "status": "resolved",
                        "auto_resolved": True,
                        "resolved_in_sha": head_sha,
                        "resolution_reason": "全量重审确认原问题已随提交消除",
                    }
                )
                continue

            # 3e. 增量模式：文件已删除 -> 零 Token 自动消警
            if old_fp in deleted_paths or not (Path(repo_path) / mapped_fp).is_file():
                newly_resolved.append(
                    {
                        **working_old,
                        "status": "resolved",
                        "auto_resolved": True,
                        "resolved_in_sha": head_sha,
                        "resolution_reason": "目标文件已在增量提交中删除",
                    }
                )
                continue

            # 3f. 增量模式：主文件及所有跨文件契约关联文件均未在本轮修改 -> 零 Token 延续未决状态
            primary_touched = (old_fp in touched_paths) or (mapped_fp in touched_paths)
            related_touched = any(
                (orig_rp in touched_paths)
                or (orig_rp in deleted_paths)
                or (rp in touched_paths)
                or (rp in deleted_paths)
                for orig_rp, rp in zip(raw_related, mapped_related)
            )
            if not primary_touched and not related_touched:
                carried_open.append(
                    {
                        **working_old,
                        "status": "open",
                        "carried_over": True,
                        "is_new_finding": False,
                    }
                )
                continue

            # 3g. 增量模式：主文件或跨文件对端在本轮发生修改且未重报 -> 发起复核确认契约/缺陷是否真正修复
            recheck_count += 1
            inc_diff = diffs_map.get(mapped_fp) or ""
            if primary_touched and not inc_diff:
                try:
                    fetched_diff = str(
                        await hub.call_tool(
                            "git",
                            "get_file_diff",
                            {
                                "repo_path": repo_path,
                                "file_path": mapped_fp,
                                "base_ref": state.get("effective_base_ref") or pr_base_ref,
                                "head_ref": state["head_ref"],
                                "max_chars": 6000,
                            },
                        )
                    )
                    inc_diff = "" if fetched_diff == "(无文本差异)" else fetched_diff
                except Exception:
                    inc_diff = ""

            async with llm_semaphore:
                is_fixed, updated_ln, recheck_reason = await reverify_open_finding(
                    working_old,
                    repo_path=repo_path,
                    incremental_diff=inc_diff,
                    hub=hub,
                    router=model_router,
                    sarif_path=settings.sarif_report_path or "",
                    related_files=mapped_related,
                    effective_base_ref=state.get("effective_base_ref") or pr_base_ref,
                    head_ref=state["head_ref"],
                    file_diffs=diffs_map,
                    tracer=tracer,
                )

            if is_fixed:
                newly_resolved.append(
                    {
                        **working_old,
                        "status": "resolved",
                        "auto_resolved": True,
                        "resolved_in_sha": head_sha,
                        "resolution_reason": recheck_reason,
                    }
                )
            else:
                note_combined = f"{rejection_note} | {recheck_reason}" if rejection_note else recheck_reason
                carried_open.append(
                    {
                        **working_old,
                        "line": updated_ln,
                        "status": "open",
                        "carried_over": True,
                        "is_new_finding": False,
                        "recheck_note": note_combined,
                    }
                )

        # 4. 处理本轮新发现的告警（过滤已被授权 `/dismiss` 豁免的指纹）
        new_open: list[dict[str, Any]] = []
        for idx, cur in enumerate(current_verified):
            if idx in matched_current_indices:
                continue
            fid = str(cur["finding_id"]).lower()
            rejection_note = ""
            if fid in incoming_directives:
                cmd = incoming_directives[fid]
                allowed, reject_msg = _can_apply_dismiss(cur, cmd)
                if allowed:
                    dismissed_by_id[fid] = {
                        **cur,
                        "status": "dismissed",
                        "dismiss_reason": cmd.get("reason") or cmd.get("dismiss_reason") or "人工确认误报豁免",
                        "dismissed_by": cmd.get("dismissed_by", "developer"),
                        "dismissed_at": cmd.get("dismissed_at", ""),
                        "dismiss_comment_id": cmd.get("comment_id"),
                        "newly_dismissed": True,
                    }
                    continue
                rejection_note = reject_msg
                rejected_dismiss.append({**cmd, "finding_id": fid, "rejection_reason": reject_msg})
            elif fid in dismissed_by_id:
                old_cmd = dismissed_by_id[fid]
                dismissed_by_id[fid] = {
                    **cur,
                    **old_cmd,
                    "status": "dismissed",
                    "newly_dismissed": False,
                }
                continue
            new_open.append(
                {
                    **cur,
                    "first_seen_sha": head_sha,
                    "status": "open",
                    "carried_over": False,
                    "is_new_finding": True,
                    **({"recheck_note": rejection_note} if rejection_note else {}),
                }
            )

        active_open = sorted(
            new_open + carried_open,
            key=lambda x: (str(x.get("file", "")), int(x.get("line", 0) or 0)),
        )
        all_dismissed = list(dismissed_by_id.values())
        all_resolved_history = prev_resolved_history + [compact_finding_for_state(r) for r in newly_resolved]

        # 5. 计算阻断门禁与 Auto-Fix 轮次熔断护栏（MAX_REVIEW_FIX_ROUNDS = 3）
        prev_fix_round = int(prev_state.get("fix_round", 0) or 0)
        prev_tripped = bool(prev_state.get("circuit_breaker_tripped", False))
        prev_anchor_sha = str(prev_state.get("autofix_anchor_sha") or prev_state.get("last_reviewed_sha") or "")
        is_worktree_hook = str(state.get("base_ref") or "").upper() in ("WORKTREE", "STAGED")

        prev_blocking_ids = {
            str(f.get("finding_id") or "").lower()
            for f in prev_open_raw
            if f.get("scope") != "pre_existing" and (f.get("tier") == "blocking" or bool(f.get("blocking_security")))
        } - {""}
        curr_blocking_ids = {
            str(f.get("finding_id") or "").lower()
            for f in active_open
            if f.get("scope") != "pre_existing" and (f.get("tier") == "blocking" or bool(f.get("blocking_security")))
        } - {""}
        has_overlapping_blocking = bool(prev_blocking_ids & curr_blocking_ids)

        if state.get("fix_round") is not None:
            effective_fix_round = int(state["fix_round"] or 0)
        elif state.get("is_auto_fix_round"):
            # 若上一轮已熔断且人工已消除原阻断项，或本地 Hook 切换到新基准 Commit 且无原阻断延续，自动归零重新按第 1 轮计数
            if prev_fix_round > 0 and not has_overlapping_blocking and (
                prev_tripped or (is_worktree_hook and prev_anchor_sha and prev_anchor_sha != head_sha)
            ):
                prev_fix_round = 0
            effective_fix_round = prev_fix_round + 1
        else:
            effective_fix_round = prev_fix_round

        gate_res = evaluate_gate_policy(active_open, fail_on=settings.fail_on)
        cb_res = evaluate_autofix_circuit_breaker(
            fix_round=effective_fix_round,
            max_rounds=settings.max_review_fix_rounds,
            open_findings=active_open,
        )

        # 6. 统计增量省 Token 比例并组装下一轮持久化状态包
        current_llm_tokens = tracer.total_llm_tokens if tracer else 0
        if review_mode in ("full", "full_fallback_force_push"):
            baseline_full_tokens = current_llm_tokens
        else:
            baseline_full_tokens = int(prev_state.get("last_full_review_tokens", 0) or 0)

        review_round = int(prev_state.get("review_round", 0) or 0) + 1
        next_lifecycle_state = {
            "schema_version": 1,
            "pr_base_ref": pr_base_ref,
            "last_reviewed_sha": head_sha,
            "autofix_anchor_sha": head_sha,
            "pr_risk_tier": state.get("risk_tier", "L1"),
            "pr_codeowners": state.get("codeowners") or [],
            "review_round": review_round,
            "fix_round": cb_res["fix_round"],
            "circuit_breaker_tripped": cb_res["tripped"],
            "last_full_review_tokens": baseline_full_tokens,
            "open_findings": [compact_finding_for_state(f) for f in active_open],
            "dismissed_findings": [
                {
                    **compact_finding_for_state(d),
                    "dismiss_reason": d.get("dismiss_reason"),
                    "dismissed_by": d.get("dismissed_by"),
                    "dismissed_at": d.get("dismissed_at"),
                }
                for d in all_dismissed
            ],
            "resolved_findings": all_resolved_history[-50:],
        }

        savings_ratio = 0.0
        guardrails_snapshot: dict[str, float] = {
            "finding_acceptance_rate": 0.0,
            "fp_dismiss_rate": 0.0,
            "auto_resolved_rate": 0.0,
            "escaped_revert_rate": 0.0,
        }
        if tracer is not None:
            tracer.set_degraded_models(model_router.degraded_models)
            tracer.record_phase2_outcome(verified_findings=active_open)
            tracer.record_phase3_lifecycle(
                review_mode=review_mode,
                baseline_full_tokens=baseline_full_tokens,
                incremental_rechecks=recheck_count,
                auto_resolved=len(newly_resolved),
                dismissed=len(all_dismissed),
                carried_over=len(carried_open),
                fix_round=cb_res["fix_round"],
                circuit_breaker_tripped=cb_res["tripped"],
                prev_open_count=len(prev_open_raw),
                cumulative_resolved=len(all_resolved_history),
            )
            savings_ratio = tracer.incremental_token_savings_ratio
            guardrails_snapshot = {
                "finding_acceptance_rate": tracer.finding_acceptance_rate,
                "fp_dismiss_rate": tracer.fp_dismiss_rate,
                "auto_resolved_rate": tracer.auto_resolved_rate,
                "escaped_revert_rate": tracer.escaped_revert_rate,
            }
            tracer.record_span(
                "finding_lifecycle",
                "node",
                t0,
                {
                    "review_mode": review_mode,
                    "new_open": len(new_open),
                    "carried_open": len(carried_open),
                    "auto_resolved": len(newly_resolved),
                    "dismissed": len(all_dismissed),
                    "rechecks": recheck_count,
                    "gate_conclusion": gate_res["conclusion"],
                    "circuit_breaker_tripped": cb_res["tripped"],
                    "incremental_token_savings_ratio": savings_ratio,
                    **guardrails_snapshot,
                },
            )

        if review_mode != "full" or newly_resolved or all_dismissed or cb_res["tripped"]:
            _log(
                f"[Node: finding_lifecycle] mode={review_mode} | 未决={len(active_open)} "
                f"(新增={len(new_open)}, 延续={len(carried_open)}) | 自动消警={len(newly_resolved)} | "
                f"人工豁免={len(all_dismissed)} | Gate={gate_res['conclusion']} "
                f"(fail_on={gate_res['fail_on']}) | Token节省={savings_ratio*100:.1f}%"
            )
        if cb_res["tripped"]:
            _log(f"  [CIRCUIT BREAKER] {cb_res['escalation_message']}")

        return {
            "verified_findings": active_open,
            "folded_findings": current_folded,
            "new_findings": new_open,
            "carried_over_findings": carried_open,
            "auto_resolved_findings": newly_resolved,
            "dismissed_findings": all_dismissed,
            "rejected_dismiss_directives": rejected_dismiss,
            "gate_result": gate_res,
            "circuit_breaker": cb_res,
            "lifecycle_state": next_lifecycle_state,
            "incremental_token_savings_ratio": savings_ratio,
            "static_interception_rate": tracer.static_interception_rate if tracer else 0.0,
            "degraded_models": model_router.degraded_models,
            "provider_fallback_count": model_router.provider_fallback_count,
            "adaptive_routing_adjustments": list(model_router.adaptive_adjustments),
            "business_guardrails": guardrails_snapshot,
        }

    async def pr_explainer_node(state: PRReviewState) -> dict[str, Any]:
        t0 = time.perf_counter()
        explainer = await generate_pr_explainer(
            router=model_router,
            risk_report=state.get("risk_report") or {"risk_tier": state.get("risk_tier", "L1")},
            reviewable_files=state.get("reviewable_files") or [],
            skipped_files=state.get("skipped_files") or [],
            file_diffs=state.get("file_diffs") or {},
            file_evidence=state.get("file_evidence") or {},
            verified_findings=state.get("verified_findings") or [],
            folded_findings=state.get("folded_findings") or [],
            enable_llm=settings.enable_pr_explainer and settings.enable_llm_explainer,
            tracer=tracer,
        )
        if tracer is not None:
            tracer.set_degraded_models(model_router.degraded_models)
            tracer.record_span("pr_explainer", "node", t0, {"has_explainer": bool(explainer)})
        return {
            "pr_explainer": explainer,
            "degraded_models": model_router.degraded_models,
            "provider_fallback_count": model_router.provider_fallback_count,
        }

    builder = StateGraph(PRReviewState)
    builder.add_node("collect_diff", collect_diff_node)
    builder.add_node("triage_and_classify_risk", triage_and_classify_risk_node)
    builder.add_node("static_preflight", static_preflight_node)
    builder.add_node("review_file", review_file_node)
    builder.add_node("security_auditor", security_auditor_node)
    builder.add_node("pr_cross_file_synthesizer", pr_cross_file_synthesizer_node)
    builder.add_node("semantic_cluster_dedup", semantic_cluster_dedup_node)
    builder.add_node("verifier", verifier_node)
    builder.add_node("finding_lifecycle", finding_lifecycle_node)
    builder.add_node("pr_explainer", pr_explainer_node)

    builder.add_edge(START, "collect_diff")
    builder.add_edge("collect_diff", "triage_and_classify_risk")
    builder.add_edge("triage_and_classify_risk", "static_preflight")
    builder.add_conditional_edges(
        "static_preflight",
        fan_out_files,
        ["review_file", "security_auditor", "semantic_cluster_dedup"],
    )
    builder.add_edge("review_file", "pr_cross_file_synthesizer")
    builder.add_edge("security_auditor", "pr_cross_file_synthesizer")
    builder.add_edge("pr_cross_file_synthesizer", "semantic_cluster_dedup")
    builder.add_edge("semantic_cluster_dedup", "verifier")
    builder.add_edge("verifier", "finding_lifecycle")
    builder.add_edge("finding_lifecycle", "pr_explainer")
    builder.add_edge("pr_explainer", END)

    return builder.compile(checkpointer=MemorySaver())


def _manual_check_items(candidates: list[dict[str, Any]], exc: BaseException) -> list[dict[str, Any]]:
    reason = f"Critic 调用失败，降级为人工复核（needs_manual_check）: {type(exc).__name__}"
    return [
        {**c, "needs_manual_check": True, "critic_status": "needs_manual_check", "fold_reason": reason}
        for c in candidates
    ]


def _parse_json_object(
    text: str | None,
    context_label: str,
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> dict[str, Any]:
    """容错解析 JSON 对象，解析失败时明确输出可观测警告并计数。"""
    if not text:
        if tracer:
            tracer.record_parse_error()
        log_fn(f"    [Warn | JSON Parse | {context_label}] 模型返回空内容")
        return {}
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    try:
        data = json.loads(cleaned)
        if not isinstance(data, dict):
            if tracer:
                tracer.record_parse_error()
            log_fn(f"    [Warn | JSON Parse | {context_label}] JSON 根节点非对象: {cleaned[:120]}")
            return {}
        return data
    except json.JSONDecodeError as exc:
        if tracer:
            tracer.record_parse_error()
        log_fn(f"    [Warn | JSON Parse | {context_label}] 解析失败 ({exc}): {cleaned[:160]}")
        return {}


def _extract_usage(resp: Any) -> tuple[int, int]:
    usage = getattr(resp, "usage", None)
    if usage is None:
        return 0, 0
    return int(getattr(usage, "prompt_tokens", 0) or 0), int(getattr(usage, "completion_tokens", 0) or 0)


def _mock_review(
    file_path: str,
    diff_text: str,
    file_content: str,
    cross_file_refs: dict[str, list[dict[str, Any]]],
    matched_skills: list[Any],
    retrieved_kb: list[Any],
    hunter_role: str = "hunter_primary",
    static_direct: list[dict[str, Any]] | None = None,
    repo_rules: RepoReviewRulesBundle | None = None,
) -> list[dict[str, Any]]:
    """无 API Key 时的确定性规则模拟审查（覆盖跨文件 AST 消歧、L2 双猎手互补、C++ 跨文件、静态前置与仓库级规范协同）。"""
    findings: list[dict[str, Any]] = []
    skill_names = [s.meta.name for s in matched_skills]
    kb_titles = [r.chunk.title for r in retrieved_kb]
    refs_blob = json.dumps(cross_file_refs, ensure_ascii=False)
    tag = f"（Skills={skill_names}, KB={kb_titles}）"

    added_blob = "\n".join(
        ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")
    )

    # Phase 4.1.1：执行目标仓库 REVIEW_RULES.md / CLAUDE.md 中声明的禁令规则
    if repo_rules and repo_rules.forbidden_patterns:
        hunks = parse_diff_hunk_ranges(diff_text)
        base_ln = hunks[0][0] if hunks else 1
        for fb in repo_rules.forbidden_patterns:
            pat = str(fb.get("pattern") or "")
            if pat and pat.lower() in added_blob.lower():
                findings.append(
                    {
                        "file": file_path,
                        "line": base_ln,
                        "category": fb.get("category", "reliability"),
                        "severity": fb.get("severity", "high"),
                        "confidence": 0.94,
                        "scope": "introduced",
                        "tier": fb.get("tier", "blocking"),
                        "evidence": f"新增代码命中仓库规范 `{fb.get('source_rule_file')}` 禁用模式 `{pat}`",
                        "message": f"[Mock] {fb.get('message')}",
                    }
                )

    caller_has_lock = (
        "lock" in refs_blob.lower()
        or "with self._lock" in refs_blob.lower()
        or "_batch_lock" in file_content.lower()
        or ("with self._lock" in file_content.lower() and "<=" in file_content)
    )
    if ("deduct" in added_blob or "balances[" in added_blob) and not caller_has_lock:
        findings.append(
            {
                "file": file_path,
                "line": 6,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.94,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "Diff 新增 deduct() 先读后写 self.balances 未加锁且未校验负金额",
                "message": f"[Mock] 余额扣减存在 Check-Then-Act 并发超扣竞态，且未校验 amount <= 0 负数加钱与 float 精度丢失 {tag}",
            }
        )
    if "socket" in added_blob and "timeout" not in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 6,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.95,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "Diff 新增 socket.connect/recv 未设 timeout，except Exception 静默返回 None",
                "message": f"[Mock] socket 未设置 timeout 可能永久阻塞线程，且宽泛 except Exception 静默吞异常 {tag}",
            }
        )
    if ('f"GET {' in added_blob or "f'GET {" in added_blob) and "socket" not in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 3,
                "category": "security",
                "severity": "high",
                "confidence": 0.91,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "Diff 直接拼接外部 key 到 GET {key}\\n 文本协议",
                "message": f"[Mock] 文本协议直接拼接 key 存在换行符协议注入/命令走私风险 {tag}",
            }
        )
    if "shell=True" in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.96,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "Diff 新增 subprocess.run(cmd, shell=True) 拼接 branch_name",
                "message": f"[Mock] subprocess 使用 shell=True 拼接外部参数存在命令注入漏洞 {tag}",
            }
        )
    if "BASE_DIR /" in added_blob and "resolve()" not in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 6,
                "category": "security",
                "severity": "high",
                "confidence": 0.93,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "Diff 新增 BASE_DIR / filename 未调用 resolve() 校验根目录边界",
                "message": f"[Mock] 拼接用户路径未做 resolve() 根目录边界校验，存在路径穿越（Path Traversal）漏洞 {tag}",
            }
        )
    if "async def" in diff_text and "time.sleep" in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.92,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "async def 协程体内新增同步阻塞调用 time.sleep(5)",
                "message": f"[Mock] async 协程内直接调用阻塞式 time.sleep，会卡死整个事件循环 {tag}",
            }
        )
    if "__aenter__" in added_blob and "except" not in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 9,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.90,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "__aenter__ 循环建立连接中途抛异常未回滚 AsyncExitStack.aclose()",
                "message": f"[Mock] __aenter__ 中途抛异常时不会触发 __aexit__，未回滚 aclose 将导致资源/子进程泄漏 {tag}",
            }
        )
    if "imu" in diff_text.lower() and ("ofstream" in added_blob or "lock_guard" in added_blob):
        findings.append(
            {
                "file": file_path,
                "line": 11,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.95,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "500Hz step() 内持 mu_ 锁执行 std::ofstream 同步写盘且未校验 gyro_z NaN",
                "message": f"[Mock] 500Hz 实时控制环路持锁执行阻塞文件 I/O 易触发 Watchdog 复位，且未校验 IMU NaN 异常值 {tag}",
            }
        )
    if ("ORDER BY {" in added_blob or "order by {" in added_blob.lower()) and "allowed_" not in added_blob.lower() and "whitelist" not in added_blob.lower():
        hunks = parse_diff_hunk_ranges(diff_text)
        target_line = hunks[0][0] + 4 if hunks else 540
        findings.append(
            {
                "file": file_path,
                "line": target_line,
                "category": "security",
                "severity": "high",
                "confidence": 0.96,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "大文件尾部新增 SQL 查询直接 f-string 插值 ORDER BY {order_by} 未走列白名单",
                "message": f"[Mock] SQL 查询直接拼接外部排序参数 ORDER BY 存在 SQL 注入漏洞 {tag}",
            }
        )

    # Phase 2 场景模拟：
    # 1) L2 隐蔽鉴权绕过（模拟 Mode C 中第二异构 Hunter 补捉隐蔽权限/签名绕过）
    if "verify_signature" in added_blob and "False" in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 8,
                "category": "security",
                "severity": "high",
                "confidence": 0.95,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "JWT 解码开启 verify_signature=False 关闭了签名校验",
                "message": f"[Mock] JWT 鉴权解码禁用了签名校验 (verify_signature=False)，攻击者可伪造任意身份令牌绕过鉴权 {tag}",
            }
        )
    if (
        hunter_role == "hunter_secondary"
        and "tenant_id" in file_content
        and 'claims.get("sub"' in added_blob
        and "tenant_id" not in added_blob
        and (
            'claims.get("tenant_id")' not in file_content
            or file_content.find("if fast_hint") < file_content.find('claims.get("tenant_id")')
        )
    ):
        findings.append(
            {
                "file": file_path,
                "line": 12,
                "category": "security",
                "severity": "high",
                "confidence": 0.91,
                "scope": "introduced",
                "tier": "blocking",
                "evidence": "快速缓存鉴权分支仅返回 sub 而漏检 claims['tenant_id'] == expected_tenant",
                "message": f"[Mock] 新增令牌快路径跳过了跨租户归属校验 (tenant_id)，存在越权访问（IDOR）漏洞 {tag}",
            }
        )

    # 2) C++ 跨文件无符号长度下溢 + memcpy 越界（涵盖新增无保护减法或删除原有下界检查，并结合 C++ Tree-sitter 上游调用方校验消歧）
    removed_blob = "\n".join(
        ln[1:] for ln in diff_text.splitlines() if ln.startswith("-") and not ln.startswith("---")
    )
    has_cpp_sub_memcpy = (
        ("memcpy(" in file_content and "- kHeaderBytes" in file_content)
        and (
            ("memcpy(" in added_blob and "- kHeaderBytes" in added_blob)
            or ("kHeaderBytes" in removed_blob and "<" in removed_blob)
        )
    )
    if has_cpp_sub_memcpy:
        refs_low = refs_blob.lower()
        caller_checked_len = (
            ("raw_len <" in refs_low and "kheaderbytes" in refs_low)
            or ("raw_len >=" in refs_low and "kheaderbytes" in refs_low)
        )
        local_checked_len = ("raw_len <" in file_content.lower() and "kheaderbytes" in file_content.lower())
        if not caller_checked_len and not local_checked_len:
            findings.append(
                {
                    "file": file_path,
                    "line": 7,
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.95,
                    "scope": "introduced",
                    "tier": "blocking",
                    "evidence": "size_t payload_len = raw_len - kHeaderBytes 缺少 raw_len >= kHeaderBytes 校验且跨文件调用方直接透传原始字节长度",
                    "message": f"[Mock] C++ 无符号长度减法缺少下界校验，当跨文件上游传入短帧时发生 size_t 下溢并触发 memcpy 缓冲区越界 {tag}",
                }
            )

    # 模拟未做 Hunk/作用域隔离时扫到文件顶部历史遗留代码的噪声陷阱
    if "pickle.loads(" in file_content and "pickle.loads(" not in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 20,
                "category": "security",
                "severity": "medium",
                "confidence": 0.82,
                "scope": "introduced",
                "tier": "non_blocking",
                "evidence": "文件顶部历史函数存在 pickle.loads 调用",
                "message": "[Mock] 历史遗留函数使用 pickle.loads 存在反序列化风险（非本次 Diff 改动）",
            }
        )

    # 若静态前置层已命中高确定性规则缺陷，LLM Mock 不再无意义刷冗余噪声
    if static_direct:
        return findings

    # 故意注入低质量噪声以验证 L1/L2 Verifier 拦截
    findings.append(
        {
            "file": file_path,
            "line": 1,
            "category": "style",
            "severity": "low",
            "confidence": 0.4,
            "scope": "introduced",
            "tier": "nit",
            "evidence": "",
            "message": "[Mock] 建议补充更完整的 docstring（L1 应拦截）",
        }
    )
    if len(findings) == 1:
        findings.append(
            {
                "file": file_path,
                "line": 2,
                "category": "logic",
                "severity": "low",
                "confidence": 0.78,
                "scope": "introduced",
                "tier": "nit",
                "evidence": "",
                "message": "[Mock] 未来可能需要支持多租户扩展（过度假设，L2 Critic 应拦截）",
            }
        )
    return findings


def _mock_security_review(
    file_path: str,
    diff_text: str,
    file_content: str,
    cross_file_refs: dict[str, list[dict[str, Any]]],
    static_direct: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """独立 `security_auditor` 节点的确定性模拟（专注污点可达性、SSRF、CI 注入与鉴权绕过）。"""
    findings: list[dict[str, Any]] = []
    added_blob = "\n".join(
        ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")
    )
    refs_blob = json.dumps(cross_file_refs, ensure_ascii=False).lower()

    if "shell=True" in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.96,
                "evidence": "污点参数拼接进入 subprocess.run(..., shell=True)",
                "message": "[Mock:SecurityAuditor] 外部可控参数未经转义直达 shell=True 命令执行汇聚点，构成阻断级命令注入漏洞",
            }
        )
    if ("httpx.get(" in added_blob or "requests.get(" in added_blob or "urlopen(" in added_blob) and "callback_url" in added_blob:
        if "allowlist" not in added_blob.lower() and "allowed_hosts" not in added_blob.lower() and "allowed_hosts" not in refs_blob:
            findings.append(
                {
                    "file": file_path,
                    "line": 8,
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.94,
                    "evidence": "直接对外部传入的 callback_url 发起服务端 HTTP 请求且未限制内网/元数据 IP",
                    "message": "[Mock:SecurityAuditor] 服务端直接请求未经域名/IP 白名单校验的外部 callback_url，存在 SSRF（服务端请求伪造）漏洞",
                }
            )
    if ".github/workflows/" in file_path.replace("\\", "/") and "${{" in added_blob and "github.event." in added_blob:
        findings.append(
            {
                "file": file_path,
                "line": 12,
                "category": "security",
                "severity": "high",
                "confidence": 0.96,
                "evidence": "GitHub Actions run 脚本直接插值 ${{ github.event... }} 不可信事件字段",
                "message": "[Mock:SecurityAuditor] CI Workflow 在 shell 脚本中直接插值不可信 PR 事件字段，存在 GitHub Actions 脚本命令注入风险",
            }
        )
    if static_direct:
        return findings
    return findings


def _mock_cross_file_review(
    reviewable_files: list[dict[str, str]],
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """`pr_cross_file_synthesizer` 的确定性模拟：检测函数返回值/签名变更与未同步适配的上游调用方。"""
    findings: list[dict[str, Any]] = []
    changed_set = {f["path"] for f in reviewable_files}

    for fp, diff_text in file_diffs.items():
        ev = file_evidence.get(fp) or {}
        refs_map = ev.get("cross_file_refs") or {}
        if not refs_map:
            continue

        # 检测返回结构从二元组改为三元组或字典但存在未修改调用方仍在旧式解包
        removed_lines = [ln[1:].strip() for ln in diff_text.splitlines() if ln.startswith("-") and not ln.startswith("---")]
        added_lines = [ln[1:].strip() for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
        changed_return_tuple = (
            any(ln.startswith("return ") and ln.count(",") == 1 for ln in removed_lines)
            and any(ln.startswith("return ") and ln.count(",") >= 2 for ln in added_lines)
        )
        if changed_return_tuple:
            for sym_qname, ref_list in refs_map.items():
                sym_short = sym_qname.split(".")[-1]
                for ref in ref_list or []:
                    caller_file = str(ref.get("file", ""))
                    snippet = str(ref.get("snippet", ""))
                    # 若调用方未在本次 PR 中同步更新，或调用点仍按 2 变量解包 `a, b = sym(...)`
                    for s_line in snippet.splitlines():
                        code_part = s_line.split(":", 1)[-1].strip()
                        if f"{sym_short}(" in code_part and "=" in code_part:
                            lhs = code_part.split("=", 1)[0].strip()
                            if lhs.count(",") == 1 and caller_file not in changed_set:
                                findings.append(
                                    {
                                        "file": fp,
                                        "line": int((ev.get("touched_symbols") or [{}])[0].get("start_line", 1) or 1),
                                        "category": "logic",
                                        "severity": "high",
                                        "confidence": 0.95,
                                        "tier": "blocking",
                                        "evidence": f"`{fp}` 修改 `{sym_qname}` 返回值为 3 元组，但未改动的上游调用方 `{caller_file}:{ref.get('line')}` 仍按 2 元组解包",
                                        "message": f"[Mock:CrossFile] `{sym_qname}` 返回值契约变更为三元组，但跨文件调用点 `{caller_file}:{ref.get('line')}` 未同步适配，运行时将抛出 ValueError (too many values to unpack)",
                                    }
                                )
    return findings


async def _hybrid_llm_review(
    router: ModelRouter,
    hunter_role: str,
    hub: MCPToolHub,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    file_path: str,
    diff_text: str,
    file_content: str,
    cross_file_refs: dict[str, list[dict[str, Any]]],
    matched_skills: list[Any],
    retrieved_kb: list[Any],
    max_steps: int = 4,
    enable_structured_scope: bool = True,
    static_clues: list[dict[str, Any]] | None = None,
    static_direct: list[dict[str, Any]] | None = None,
    repo_rules_context: str = "",
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, str]:
    refs_json = (
        json.dumps(cross_file_refs, ensure_ascii=False, indent=2)
        if cross_file_refs
        else "全仓 AST 检索已完成：该文件变更符号在仓内无其他调用方（无需再次调用 find_symbol_references）"
    )
    skills_block = (
        "\n\n".join(f"#### Skill: {s.meta.name}\n{s.body}" for s in matched_skills)
        if matched_skills
        else "无特定领域 Skill"
    )
    kb_block = (
        "\n\n".join(f"- 【{r.chunk.title}】(来源: {r.chunk.source})\n  {r.chunk.content}" for r in retrieved_kb)
        if retrieved_kb
        else "无相关历史规范命中"
    )

    static_section = ""
    if static_direct:
        brief_direct = [
            {"line": d.get("line"), "rule": d.get("rule_id"), "msg": d.get("message")}
            for d in static_direct
        ]
        static_section += (
            "\n\n### 确定性静态扫描器已拦截入库的问题（请勿重复报告以下同位置基础问题，亦不要报告低级语法/风格）\n"
            f"```json\n{json.dumps(brief_direct, ensure_ascii=False)}\n```"
        )
    if static_clues:
        brief_clues = [
            {"line": c.get("line"), "rule": c.get("rule_id"), "msg": c.get("message")}
            for c in static_clues
        ]
        static_section += (
            "\n\n### 静态前置层待核实线索（请结合上下文与跨文件调用链判断是否真可达、是否已被上游校验防御）\n"
            f"```json\n{json.dumps(brief_clues, ensure_ascii=False)}\n```"
        )

    if enable_structured_scope:
        schema_spec = (
            '{"findings": [{"file": "...", "line": 1, '
            '"category": "concurrency|security|logic|reliability|style", '
            '"severity": "high|medium|low", "confidence": 0.0~1.0, '
            '"scope": "introduced|pre_existing", '
            '"tier": "blocking|non_blocking|nit", '
            '"evidence": "简短行号证据(<=40字)", '
            '"message": "精炼根因与修复建议(<=120字)"}]}'
        )
        scope_rules = (
            "审查纪律：\n"
            "1. 严格区分 `scope`：仅本次 Git Diff 新增/修改代码直接引入或暴露的缺陷标为 `introduced`；"
            "基准版本已存在的历史代码或未改动的接口/类型签名问题切勿混报，或必须标为 `pre_existing`。\n"
            "2. 严格区分 `tier`：会导致崩溃、安全漏洞、数据损坏、并发竞态、资源泄漏或死锁/实时阻塞的核心缺陷标为 `blocking`；"
            "明确的异常处理缺失或超时缺失等可靠性问题标为 `non_blocking`；"
            "低严重度(`severity='low'`)、防御性微调、风格建议、或针对已报告核心缺陷同一语句的次要附带加固建议标为 `nit`。\n"
            "3. 同一根因合并为 1 条告警；对确定性静态扫描已拦截入库的同一问题请勿重复展开输出；若无新增独立缺陷请直接输出 `{\"findings\": []}`。\n"
        )
    else:
        schema_spec = (
            '{"findings": [{"file": "...", "line": 1, '
            '"category": "concurrency|security|logic|reliability|style", '
            '"severity": "high|medium|low", "confidence": 0.0~1.0, "message": "..."}]}'
        )
        scope_rules = ""

    system_prompt = (
        "你是资深代码审查 Agent。你的目标是找出本次 Git Diff 引入或暴露的真实生产级 Bug，忽略纯风格和臆测性建议。\n"
        "请严格结合注入的【领域审查 Skill】和【团队规范与历史 Bug 知识库】进行审查。\n"
        f"{scope_rules}"
        "若已预拉取的调用方上下文或文件内容已足够下结论，请直接输出最终 JSON，不要做多余工具调用；"
        "若调用方已经加锁/判空/做了输入或长度边界校验，则不要误报。\n"
        f"最终回答必须严格为一个 JSON 对象（不要输出 Markdown 解释文字）：\n{schema_spec}"
    )
    repo_rules_section = (
        f"### 目标仓库专属审查规范（REVIEW_RULES.md / CLAUDE.md 就近层级覆盖）\n{repo_rules_context}\n\n"
        if repo_rules_context
        else ""
    )
    user_prompt = (
        f"请审查文件 `{file_path}` 的本次变更。\n\n"
        f"{repo_rules_section}"
        f"### 动态加载的领域审查 Skill\n{skills_block}\n\n"
        f"### 召回的团队规范与历史故障案例（Hybrid RAG）\n{kb_block}\n\n"
        f"### 本次 Git Diff\n```diff\n{diff_text}\n```\n\n"
        f"### 文件关键上下文窗口（带行号）\n```\n{file_content}\n```\n\n"
        f"### 已预拉取的 1 跳上游调用方上下文（Tree-sitter AST）\n```json\n{refs_json}\n```"
        f"{static_section}"
    )
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    seen_calls: set[str] = set()
    explored_snippets: list[dict[str, Any]] = []
    default_ep = router.get_endpoint(hunter_role)
    actual_model = default_ep.model
    actual_provider = default_ep.provider

    # L0 模式 max_steps == 0 时仅做单轮无工具快速判定
    effective_steps = max(1, max_steps)
    allow_tools = bool(tool_schemas) and max_steps > 0

    for step in range(1, effective_steps + 1):
        is_last_step = (step == effective_steps) or (not allow_tools)
        if is_last_step and step > 1:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "探索步数已达上限，请停止调用任何工具，立即基于已掌握的信息输出最终 JSON 对象"
                        '（不要输出其他文字）：{"findings": [...]}'
                    ),
                }
            )

        call_res = await router.chat(
            role=hunter_role,
            messages=messages,
            tools=tool_schemas if allow_tools else None,
            tool_choice="none" if (allow_tools and is_last_step) else None,
            response_format={"type": "json_object"} if not allow_tools else None,
            temperature=0.0,
            span_name=f"llm_review:{file_path}:step{step}",
            span_kind="llm",
            span_meta={"step": step, "file": file_path},
            tracer=tracer,
        )
        actual_model = call_res.model
        actual_provider = call_res.provider

        msg = call_res.response.choices[0].message
        if not getattr(msg, "tool_calls", None) or is_last_step:
            parsed = _parse_json_object(msg.content, context_label=f"review:{file_path}", tracer=tracer, log_fn=log_fn)
            if not parsed and "findings" not in str(msg.content or ""):
                # 若末步输出非合法 JSON，追加一次严格 JSON 修复请求，防止偶发格式丢失漏报
                repair_msgs = messages + [
                    {"role": "assistant", "content": msg.content or ""},
                    {"role": "user", "content": '请将上述审查结论严格格式化为 JSON 对象输出：{"findings": [...]}'},
                ]
                repair_res = await router.chat(
                    role=hunter_role,
                    messages=repair_msgs,
                    response_format={"type": "json_object"},
                    temperature=0.0,
                    span_name=f"llm_review_repair:{file_path}",
                    span_kind="llm",
                    tracer=tracer,
                )
                actual_model = repair_res.model
                actual_provider = repair_res.provider
                parsed = _parse_json_object(
                    repair_res.response.choices[0].message.content,
                    context_label=f"review_repair:{file_path}",
                    tracer=tracer,
                    log_fn=log_fn,
                )
            findings = parsed.get("findings", []) if isinstance(parsed.get("findings"), list) else []
            log_fn(
                f"    [Hybrid Loop | {file_path}] 第 {step} 步完成审查 ({actual_model})，产出 {len(findings)} 条原始告警"
            )
            return findings, explored_snippets, actual_model, actual_provider

        messages.append(
            {
                "role": "assistant",
                "content": msg.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                    }
                    for tc in msg.tool_calls
                ],
            }
        )

        for tc in msg.tool_calls:
            fn_name = tc.function.name
            try:
                fn_args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                fn_args = {}

            sig = f"{fn_name}:{json.dumps(fn_args, sort_keys=True)}"
            t_tool = time.perf_counter()
            if sig in seen_calls:
                log_fn(f"    [Hybrid Loop | {file_path} | Step {step}] [Doom Loop Guard] 拦截重复调用 {sig}")
                tool_result = f"[Doom Loop Guard] 你已调用过完全相同的 {sig}，请直接基于已有信息总结输出 JSON。"
            else:
                seen_calls.add(sig)
                log_fn(f"    [Hybrid Loop | {file_path} | Step {step}] 按需调用 MCP -> {fn_name}({fn_args})")
                tool_result = await hub.call_namespaced_tool(fn_name, fn_args, repo_path=repo_path)
                explored_snippets.append(
                    {"tool": fn_name, "args": fn_args, "excerpt": tool_result[:1200]}
                )

            if tracer:
                tracer.record_span(
                    f"mcp:{fn_name}",
                    "mcp_tool",
                    t_tool,
                    {"file": file_path, "args": fn_args},
                )
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": tool_result})

    return [], explored_snippets, actual_model, actual_provider


async def _llm_security_audit(
    router: ModelRouter,
    role: str,
    file_path: str,
    diff_text: str,
    file_content: str,
    cross_file_refs: dict[str, list[dict[str, Any]]],
    sec_skills: list[Any],
    static_clues: list[dict[str, Any]],
    static_direct: list[dict[str, Any]],
    repo_rules_context: str = "",
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> tuple[list[dict[str, Any]], str, str]:
    """
    Phase 2.2.1：独立阻断式安全专审 Pass。
    聚焦污点源 -> 危险汇聚点可达性、鉴权绕过、不安全反序列化、SSRF、CI 脚本注入与无符号长度下溢。
    """
    skills_txt = "\n\n".join(s.body for s in sec_skills) if sec_skills else "遵循 OWASP 与安全边界最佳实践。"
    refs_txt = json.dumps(cross_file_refs, ensure_ascii=False) if cross_file_refs else "仓内无其他上游调用方"
    clues_txt = json.dumps(static_clues, ensure_ascii=False) if static_clues else "无"
    direct_txt = json.dumps(
        [{"line": d.get("line"), "rule": d.get("rule_id")} for d in static_direct],
        ensure_ascii=False,
    ) if static_direct else "无"

    prompt = (
        "你是独立【应用与系统安全专审官（Security Auditor）】。\n"
        "请仅从攻击面与污点传播视角审查本次 Git Diff 是否引入了**真实可利用的高危安全漏洞**：\n"
        "- 关注：命令/SQL/协议注入、路径穿越/TOCTOU、不安全反序列化、SSRF、JWT/权限/租户校验绕过、硬编码密钥、CI Workflow 表达式注入、C/C++ 无符号长度下溢与内存越界。\n"
        "- 严守零误报边界：若上游调用方或当前函数已完成白名单校验、`resolve()` 根目录边界检查、参数化查询或长度下界保护，或者属于非安全类的普通代码风格/可靠性建议，**必须返回空列表 `{\"findings\": []}`**！\n"
        "- 对【静态扫描已直通入库】的同位置规则漏洞无需重复输出。\n\n"
        '严格返回 JSON 对象：{"findings": [{"file": "...", "line": 1, "severity": "high|medium", '
        '"confidence": 0.85~0.99, "scope": "introduced", "tier": "blocking", '
        '"evidence": "污点源->汇聚点行号证据(<=45字)", "message": "安全漏洞根因与修复方案(<=110字)"}]}\n\n'
        f"### 安全专审规范\n{skills_txt}\n\n"
        + (f"### 目标仓库专属安全与架构约定\n{repo_rules_context}\n\n" if repo_rules_context else "")
        + f"### 静态扫描已直通入库项: {direct_txt}\n"
        f"### 静态前置安全线索: {clues_txt}\n\n"
        f"### 文件 `{file_path}` Git Diff\n```diff\n{diff_text[:6000]}\n```\n\n"
        f"### 文件关键窗口\n```\n{file_content[:4500]}\n```\n\n"
        f"### 跨文件上游调用点（AST）\n```json\n{refs_txt[:2200]}\n```"
    )
    res = await router.chat(
        role=role,
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0.0,
        span_name=f"security_auditor:{file_path}",
        span_kind="llm",
        span_meta={"file": file_path, "pass": "security"},
        tracer=tracer,
    )
    parsed = _parse_json_object(res.response.choices[0].message.content, context_label=f"sec_audit:{file_path}", tracer=tracer, log_fn=log_fn)
    items = parsed.get("findings", [])
    return (items if isinstance(items, list) else []), res.model, res.provider


async def _llm_cross_file_synthesize(
    router: ModelRouter,
    reviewable_files: list[dict[str, str]],
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    tracer: ReviewTracer | None = None,
    log_fn=print,
    repo_rules_context: str = "",
) -> tuple[list[dict[str, Any]], str, str]:
    """
    Phase 2.2.2：PR 级跨文件契约合成审查。
    专门检查跨文件接口签名、返回元组/字典结构、异常类型、配置键名或 C/C++ 头文件/调用方前置契约不一致。
    """
    # 优先将包含真实跨文件调用链与修改符号的文件排在最前，避免大 PR 中核心跨文件变更被尾部截断
    prioritized_files = sorted(
        reviewable_files,
        key=lambda it: (
            1 if (file_evidence.get(it["path"]) or {}).get("cross_file_refs") else 0,
            len((file_evidence.get(it["path"]) or {}).get("touched_symbols") or []),
        ),
        reverse=True,
    )
    sections: list[str] = []
    for item in prioritized_files[:16]:
        fp = item["path"]
        ev = file_evidence.get(fp) or {}
        touched = [
            {"qualified_name": s.get("qualified_name"), "line": s.get("start_line"), "sig": s.get("signature")}
            for s in (ev.get("touched_symbols") or [])[:6]
        ]
        refs = ev.get("cross_file_refs") or {}
        diff_clip = (file_diffs.get(fp) or "")[:2400]
        sections.append(
            f"#### 变更文件 `{fp}`\n"
            f"- 修改符号签名: `{json.dumps(touched, ensure_ascii=False)}`\n"
            f"- 仓内跨文件调用点 (AST): `{json.dumps(refs, ensure_ascii=False)[:1800]}`\n"
            f"```diff\n{diff_clip}\n```"
        )

    prompt = (
        "你是 PR 级【跨文件架构与契约审查官（Cross-File Synthesizer）】。\n"
        "单文件内部逻辑已由其他节点审查，你的**唯一职责**是检查本次 PR 是否破坏了**跨文件契约一致性**：\n"
        "1. 函数/方法参数签名（必选参数增删、顺序/类型变更）或返回值结构（如二元组变三元组、返回 None/字典键变更）修改后，仓内其他调用方（尤其是未同步修改的调用方文件）是否会运行报错或解包失败；\n"
        "2. 异常抛出契约或错误码变更与上游现有捕获逻辑明确冲突（注意：被调函数对空值/非法参数新增常规防御性 `ValueError`/`TypeError` 入参校验属于正常契约收紧，除非上游调用方明确传入了该非法值，否则严禁误报为跨文件冲突！）；\n"
        "3. C/C++ 头文件声明、被调实现与跨文件调用方之间的缓冲区长度/空指针前置契约失配，或跨文件配置键名不一致。\n"
        "**严禁重复报告单文件内部局部缺陷**；若所有调用方均已同步适配或不存在跨文件契约冲突，必须严格返回 `{\"findings\": []}`！\n\n"
        '严格返回 JSON 对象：{"findings": [{"file": "发生变更或破坏的源文件", "line": 1, '
        '"category": "logic|reliability|security", "severity": "high|medium", "confidence": 0.85~0.99, '
        '"tier": "blocking|non_blocking", "evidence": "定义文件行号 <-> 调用方文件行号契约冲突证据", '
        '"message": "跨文件契约破坏根因与需同步适配的调用点(<=120字)"}]}\n\n'
        + (f"### 目标仓库专属架构与跨模块审查规范（REVIEW_RULES.md / CLAUDE.md）\n{repo_rules_context}\n\n" if repo_rules_context else "")
        + "\n\n".join(sections)
    )
    res = await router.chat(
        role="hunter_primary",
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0.0,
        span_name="pr_cross_file_synthesizer_llm",
        span_kind="llm",
        span_meta={"files": len(reviewable_files)},
        tracer=tracer,
    )
    parsed = _parse_json_object(res.response.choices[0].message.content, context_label="cross_file_synth", tracer=tracer, log_fn=log_fn)
    items = parsed.get("findings", [])
    return (items if isinstance(items, list) else []), res.model, res.provider


# ===========================================================================
# Legacy 同模型批处理 Critic（保留给 4-Way 评测中的 hybrid_full 基线对照）
# ===========================================================================
async def _run_legacy_batch_critic(
    router: ModelRouter,
    candidates: list[dict[str, Any]],
    file_diffs: dict[str, str],
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    t0 = time.perf_counter()
    if router.use_mock and router._client_factory is None:
        kept, dropped = [], []
        for item in candidates:
            if "过度假设" in str(item.get("message", "")) or item.get("severity") == "low":
                dropped.append({**item, "drop_reason": "L2 Critic(Mock) 证伪: 属于过度假设或非本次变更核心风险"})
            else:
                kept.append({**item, "critic_note": "Mock Critic 复核通过"})
        if tracer:
            tracer.record_span("critic_verifier", "critic", t0, {"model": "mock"}, prompt_tokens=220, completion_tokens=80)
        return kept, dropped

    indexed = [
        {
            "id": idx,
            "file": item.get("file"),
            "line": item.get("line"),
            "category": item.get("category"),
            "severity": item.get("severity"),
            "confidence": item.get("confidence"),
            "message": item.get("message"),
        }
        for idx, item in enumerate(candidates)
    ]
    diffs_preview = "\n\n".join(
        f"#### {fp}\n```diff\n{diff[:3000]}\n```" for fp, diff in file_diffs.items()
    )
    prompt = (
        "你是严格的代码审查【反方辩手（Adversarial Critic）】。\n"
        "你的唯一职责是对上游审查 Agent 提出的候选告警逐条挑刺和证伪，保护研发不被低质量/误报告警骚扰。\n"
        "判断标准：\n"
        "- 仅当问题**真实存在、逻辑成立、且确实可能引发线上故障/数据错误/安全漏洞**时，判定 verdict='keep'；\n"
        "- 若属于臆测性需求扩展、理论极端边缘情况、与本次 Diff 无关的历史代码吹毛求疵、或前提明显错误，判定 verdict='drop'。\n\n"
        '严格返回 JSON 对象：{"decisions": [{"id": 0, "verdict": "keep|drop", "reason": "简短理由"}]}\n\n'
        f"### 候选告警列表\n```json\n{json.dumps(indexed, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 本次 PR Diff 参考\n{diffs_preview}"
    )

    call_res = await router.chat(
        role="hunter_primary",  # 同模型对照固定使用主模型
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0.0,
        span_name="legacy_critic_verifier",
        span_kind="critic",
        span_meta={"candidates": len(candidates)},
        tracer=tracer,
    )
    parsed = _parse_json_object(
        call_res.response.choices[0].message.content,
        context_label="legacy_critic",
        tracer=tracer,
        log_fn=log_fn,
    )
    decisions = {
        int(d["id"]): d
        for d in parsed.get("decisions", [])
        if isinstance(d, dict) and "id" in d
    }

    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for idx, item in enumerate(candidates):
        dec = decisions.get(idx)
        if dec and str(dec.get("verdict", "")).lower() == "drop":
            dropped.append(
                {**item, "drop_reason": f"L2 Critic 证伪: {dec.get('reason', '判定为误报或低价值告警')}"}
            )
        else:
            reason = dec.get("reason", "Critic 复核通过") if dec else "Critic 默认放行"
            kept.append({**item, "critic_note": reason})
    return kept, dropped


# ===========================================================================
# Phase 1 异构交叉审验引擎（Mode A 异构审验分离 + Mode B 高危双 Critic & Tie-breaker）
# ===========================================================================
def _sanitize_candidate_for_critic(idx: int, item: dict[str, Any]) -> dict[str, Any]:
    """模式 A 信息屏障：仅透传结构化候选结论与客观证据引用，剥离 Hunter 内部推理痕迹。"""
    return {
        "id": idx,
        "file": item.get("file"),
        "line": item.get("line"),
        "category": item.get("category"),
        "severity": item.get("severity"),
        "scope": item.get("scope", "introduced"),
        "tier": item.get("tier", "non_blocking"),
        "evidence": item.get("evidence", ""),
        "message": item.get("message", ""),
    }


def _clip_for_critic(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n... [已截断，可按需调用只读工具核查]"


def _format_evidence_context(
    target_files: set[str],
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
) -> str:
    blocks: list[str] = []
    included_changed_files: set[str] = set()

    for fp in sorted(target_files):
        # 情况 A：候选告警指向未改动的上游调用方文件（如 pr_cross_file_synthesizer 跨文件契约破坏）
        if fp not in file_diffs and fp not in file_evidence:
            linked_callsites: list[dict[str, Any]] = []
            linked_callees: list[str] = []
            for changed_fp, ch_ev in file_evidence.items():
                for sym_qname, ref_list in (ch_ev.get("cross_file_refs") or {}).items():
                    for ref in ref_list or []:
                        if str(ref.get("file", "")) == fp:
                            linked_callsites.append({"callee_symbol": sym_qname, "callee_file": changed_fp, **ref})
                            if changed_fp not in linked_callees:
                                linked_callees.append(changed_fp)
            parts = [f"#### 未改动关联调用方文件 `{fp}`（由本次 PR 变更符号跨文件波及）"]
            if linked_callsites:
                cs_txt = _clip_for_critic(json.dumps(linked_callsites, ensure_ascii=False), CRITIC_MAX_REFS_CHARS)
                parts.append(f"##### 该文件中的调用点上下文（AST）\n```json\n{cs_txt}\n```")
            for callee_fp in linked_callees:
                if callee_fp not in target_files and callee_fp not in included_changed_files:
                    included_changed_files.add(callee_fp)
                    c_diff = _clip_for_critic(file_diffs.get(callee_fp, ""), CRITIC_MAX_DIFF_CHARS)
                    parts.append(f"##### 关联被调变更文件 `{callee_fp}` Git Diff\n```diff\n{c_diff}\n```")
            blocks.append("\n".join(parts))
            continue

        included_changed_files.add(fp)
        diff = _clip_for_critic(file_diffs.get(fp, ""), CRITIC_MAX_DIFF_CHARS)
        ev = file_evidence.get(fp) or {}
        hunk_ctx = _clip_for_critic(str(ev.get("hunk_context") or ""), CRITIC_MAX_HUNK_CHARS)
        refs = ev.get("cross_file_refs") or {}
        explored = ev.get("explored_snippets") or []
        parts = [f"#### 文件 `{fp}`\n##### Git Diff\n```diff\n{diff}\n```"]
        if hunk_ctx:
            parts.append(f"##### 文件 Hunk 窗口\n```\n{hunk_ctx}\n```")
        if refs:
            refs_txt = _clip_for_critic(json.dumps(refs, ensure_ascii=False), CRITIC_MAX_REFS_CHARS)
            parts.append(f"##### 跨文件调用点证据（AST）\n```json\n{refs_txt}\n```")
        else:
            parts.append("##### 跨文件调用点证据（AST）\n全仓 AST 检索已完成：该文件变更符号在仓内无其他调用方。")
        if explored:
            exp_txt = _clip_for_critic(json.dumps(explored, ensure_ascii=False), CRITIC_MAX_EXPLORED_CHARS)
            parts.append(f"##### 已核查工具证据\n```json\n{exp_txt}\n```")
        blocks.append("\n".join(parts))
    return "\n\n".join(blocks)


def _needs_extra_mcp_verification(
    target_files: set[str],
    file_evidence: dict[str, dict[str, Any]],
    file_diffs: dict[str, str] | None = None,
) -> bool:
    """仅当上游文件窗口发生过截断/省略或缺失证据包时才为 Critic 挂载只读 MCP 工具，避免无谓重复调用。"""
    diffs = file_diffs or {}
    for fp in target_files:
        ev = file_evidence.get(fp)
        if not ev:
            return True
        if ev.get("is_truncated"):
            return True
        hunk_ctx = str(ev.get("hunk_context") or "")
        if (
            len(hunk_ctx) > CRITIC_MAX_HUNK_CHARS
            or "[已截断" in hunk_ctx
            or "[省略未改动代码" in hunk_ctx
        ):
            return True
        diff = str(diffs.get(fp) or "")
        if len(diff) > CRITIC_MAX_DIFF_CHARS or "[已截断" in diff:
            return True
        refs = ev.get("cross_file_refs") or {}
        if refs and len(json.dumps(refs, ensure_ascii=False)) > CRITIC_MAX_REFS_CHARS:
            return True
        explored = ev.get("explored_snippets") or []
        if explored and len(json.dumps(explored, ensure_ascii=False)) > CRITIC_MAX_EXPLORED_CHARS:
            return True
    return False


def _extract_decisions_map(parsed: dict[str, Any], valid_ids: list[int]) -> dict[int, dict[str, Any]]:
    decisions: dict[int, dict[str, Any]] = {}
    if isinstance(parsed.get("decisions"), list):
        for d in parsed["decisions"]:
            if isinstance(d, dict) and "id" in d and str(d.get("verdict", "")).lower() in ("keep", "drop"):
                try:
                    decisions[int(d["id"])] = d
                except (TypeError, ValueError):
                    pass
    elif str(parsed.get("verdict", "")).lower() in ("keep", "drop"):
        target_id = int(parsed["id"]) if "id" in parsed else (valid_ids[0] if len(valid_ids) == 1 else -1)
        if target_id >= 0:
            decisions[target_id] = parsed
    return decisions


def _is_active_keep_decision(dec: dict[str, Any], orig_severity: str = "medium") -> bool:
    if orig_severity == "low":
        return False
    verdict = str(dec.get("verdict", "")).strip().lower()
    scope = str(dec.get("scope", "introduced")).strip().lower()
    tier = str(dec.get("tier", "non_blocking")).strip().lower()
    return verdict == "keep" and scope == "introduced" and tier in ("blocking", "non_blocking")


CRITIC_CORE_RULES = (
    "核验准则：\n"
    "1. **保留真实生产缺陷 (`verdict='keep'`)**：当缺陷确由本次 Diff 新引入或直接暴露 (`scope='introduced'`)、逻辑成立、"
    "且可能引发生产故障、安全漏洞、并发错误、资源泄漏或关键异常被静默掩盖时，判 `verdict='keep'` 并定级 `tier='blocking'|'non_blocking'`。\n"
    "   （注：评估控制流或资源生命周期缺陷时，应基于本次新增控制流本身的正确性判断，不因被调下层方法暂为未实现的占位/桩函数而误判无害。）\n"
    "2. **历史遗留归类 (`scope='pre_existing'`)**：若问题源于未改动的旧代码或基准版本已有的类型/接口定义，标为 `scope='pre_existing'`。\n"
    "3. **次要建议归类 (`tier='nit'`)**：若属于低严重度改进、缺乏仓内上下文支撑的外部环境假设、或同一语句/同一代码块已有核心漏洞告警后的次要防御性加固，标为 `tier='nit'`。\n"
    "4. **误报驳回 (`verdict='drop'`)**：若跨文件调用链证实上游已完成加锁/输入校验、前提不成立或纯属臆测，判 `verdict='drop'`。\n"
)



async def _call_critic_with_optional_mcp(
    router: ModelRouter,
    role: str,
    hub: MCPToolHub | None,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    prompt: str,
    max_verify_steps: int,
    span_prefix: str,
    tracer: ReviewTracer | None,
    log_fn=print,
) -> tuple[dict[str, Any], str]:
    """支持受限只读 MCP 工具核验（最多 max_verify_steps 步）的单席位 Critic 调用。"""
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    allow_tools = bool(tool_schemas) and max_verify_steps > 0 and hub is not None
    steps = max(1, max_verify_steps + 1) if allow_tools else 1
    used_model = router.get_endpoint(role).model
    seen_calls: set[str] = set()

    for step in range(1, steps + 1):
        is_last = (step == steps) or (not allow_tools)
        if is_last and step > 1:
            messages.append(
                {
                    "role": "user",
                    "content": "核验步数已达上限，请立即输出最终 JSON 裁决对象，不要调用任何工具。",
                }
            )
        call_res = await router.chat(
            role=role,
            messages=messages,
            tools=tool_schemas if allow_tools else None,
            tool_choice="none" if (allow_tools and is_last) else None,
            response_format={"type": "json_object"} if not allow_tools else None,
            temperature=0.0,
            span_name=f"{span_prefix}:step{step}",
            span_kind="critic",
            tracer=tracer,
        )
        used_model = call_res.model
        msg = call_res.response.choices[0].message
        if not getattr(msg, "tool_calls", None) or is_last:
            parsed = _parse_json_object(msg.content, context_label=span_prefix, tracer=tracer, log_fn=log_fn)
            return parsed, used_model

        messages.append(
            {
                "role": "assistant",
                "content": msg.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                    }
                    for tc in msg.tool_calls
                ],
            }
        )
        for tc in msg.tool_calls:
            fn_name = tc.function.name
            try:
                fn_args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                fn_args = {}
            sig = f"{fn_name}:{json.dumps(fn_args, sort_keys=True)}"
            t_tool = time.perf_counter()
            if sig in seen_calls:
                tool_out = f"[Doom Loop Guard] 已调用过相同的 {sig}，请直接基于已有证据输出 JSON 裁决。"
            else:
                seen_calls.add(sig)
                tool_out = await hub.call_namespaced_tool(fn_name, fn_args, repo_path=repo_path)
            if tracer:
                tracer.record_span(f"critic_mcp:{fn_name}", "mcp_tool", t_tool, {"args": fn_args})
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": tool_out})

    return {}, used_model


async def _verify_mode_a_batch(
    router: ModelRouter,
    hub: MCPToolHub | None,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    candidates: list[dict[str, Any]],
    all_candidates_in_pr: list[dict[str, Any]],
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    max_verify_steps: int,
    tracer: ReviewTracer | None,
    log_fn=print,
    *,
    negative_examples_block: str = "",
    repo_rules_context: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """模式 A：异构单 Critic 批量核验（含跨文件证据、负样本抑制索引、按需只读 MCP、漏输出 ID 重试与防 Fail-open）。"""
    sanitized = [_sanitize_candidate_for_critic(i, c) for i, c in enumerate(candidates)]
    valid_ids = list(range(len(candidates)))
    target_files = {str(c.get("file", "")) for c in candidates}
    ctx_block = _format_evidence_context(target_files, file_diffs, file_evidence)
    siblings = [
        {"file": c.get("file"), "line": c.get("line"), "category": c.get("category"), "msg": str(c.get("message", ""))[:80]}
        for c in all_candidates_in_pr
    ]
    effective_mcp_steps = (
        max_verify_steps if _needs_extra_mcp_verification(target_files, file_evidence, file_diffs) else 0
    )

    extra_memory_block = ""
    if repo_rules_context:
        extra_memory_block += f"### 目标仓库审查约定（REVIEW_RULES.md / CLAUDE.md）\n{repo_rules_context}\n\n"
    if negative_examples_block:
        extra_memory_block += f"{negative_examples_block}\n\n"

    prompt = (
        "你是独立异构代码审查【证据核验官（Mode A Critic）】。\n"
        f"{CRITIC_CORE_RULES}\n"
        "严格返回 JSON（每条原因不超过 50 字）：\n"
        '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
        '"tier": "blocking|non_blocking|nit", "reason": "简明证据理由"}]}\n\n'
        f"{extra_memory_block}"
        f"### 待核验候选告警\n```json\n{json.dumps(sanitized, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 同批次全部候选概览（识别附带加固与重复拆分）\n```json\n{json.dumps(siblings, ensure_ascii=False)}\n```\n\n"
        f"### 代码与跨文件证据\n{ctx_block}"
    )

    hunter_provs = {str(c.get("hunter_provider") or "") for c in candidates if c.get("hunter_provider")}
    hunter_models = {str(c.get("hunter_model") or "") for c in candidates if c.get("hunter_model")}
    common_prov = next(iter(hunter_provs)) if len(hunter_provs) == 1 else None
    common_model = next(iter(hunter_models)) if len(hunter_models) == 1 else None
    cp_ep = router.get_endpoint("critic_primary")
    critic_role = (
        router.select_heterogeneous_critic_role(common_prov, common_model)
        if (common_prov and cp_ep.provider == common_prov)
        else "critic_primary"
    )

    parsed, model_used = await _call_critic_with_optional_mcp(
        router=router,
        role=critic_role,
        hub=hub,
        tool_schemas=tool_schemas,
        repo_path=repo_path,
        prompt=prompt,
        max_verify_steps=effective_mcp_steps,
        span_prefix="mode_a_critic",
        tracer=tracer,
        log_fn=log_fn,
    )
    decisions = _extract_decisions_map(parsed, valid_ids)

    missing_ids = [i for i in valid_ids if i not in decisions]
    if missing_ids:
        retry_items = [sanitized[i] for i in missing_ids]
        retry_prompt = (
            "上一轮核验遗漏了以下候选告警 ID，请立即补充裁决（严格返回 JSON）：\n"
            '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
            '"tier": "blocking|non_blocking|nit", "reason": "..."}]}\n\n'
            f"{extra_memory_block}"
            f"### 遗漏项\n```json\n{json.dumps(retry_items, ensure_ascii=False, indent=2)}\n```\n\n"
            f"### 代码证据\n{ctx_block}"
        )
        try:
            retry_res = await router.chat(
                role=critic_role,
                messages=[{"role": "user", "content": retry_prompt}],
                response_format={"type": "json_object"},
                temperature=0.0,
                span_name="mode_a_critic_retry",
                span_kind="critic",
                tracer=tracer,
            )
            retry_parsed = _parse_json_object(
                retry_res.response.choices[0].message.content,
                context_label="mode_a_retry",
                tracer=tracer,
                log_fn=log_fn,
            )
            decisions.update(_extract_decisions_map(retry_parsed, missing_ids))
        except Exception as exc:
            log_fn(f"    [Warn | Mode A Retry] 重试失败: {exc}")

    kept: list[dict[str, Any]] = []
    folded: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for idx, item in enumerate(candidates):
        dec = decisions.get(idx)
        if dec is None:
            folded.append(
                {
                    **item,
                    "needs_manual_check": True,
                    "critic_status": "needs_manual_check",
                    "fold_reason": "Critic 重试后仍未返回有效裁决（needs_manual_check）",
                }
            )
            continue

        verdict = str(dec.get("verdict", "")).lower()
        new_scope = str(dec.get("scope") or item.get("scope", "introduced")).lower()
        new_tier = str(dec.get("tier") or item.get("tier", "non_blocking")).lower()
        if item.get("severity") == "low":
            new_tier = "nit"
        reason = str(dec.get("reason") or "Mode A 异构核验完成")
        updated = {**item, "scope": new_scope, "tier": new_tier}

        if verdict == "drop":
            dropped.append({**updated, "drop_reason": f"Mode A Critic({model_used}) 证伪: {reason}"})
        elif not _is_active_keep_decision(dec, str(item.get("severity", "medium"))):
            folded.append({**updated, "fold_reason": f"Mode A Critic({model_used}) 归类折叠 ({new_scope}/{new_tier}): {reason}"})
        else:
            kept.append(
                {
                    **updated,
                    "verification_mode": "mode_a",
                    "agreed_by": [model_used],
                    "critic_note": f"[Mode A | {model_used}] {reason}",
                }
            )
    return kept, folded, dropped


async def _verify_mode_b_batch(
    indexed_candidates: list[tuple[int, dict[str, Any]]],
    all_siblings: list[dict[str, Any]],
    router: ModelRouter,
    hub: MCPToolHub | None,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    max_verify_steps: int,
    semaphore: asyncio.Semaphore,
    tracer: ReviewTracer | None,
    log_fn=print,
    *,
    negative_examples_block: str = "",
    repo_rules_context: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """
    模式 B（高危/L2 异构双审仲裁面板）：
    一次性将本 PR 的高危候选集并发交由 Seat#1 (critic_primary) 与 Seat#2 (critic_secondary) 独立批量投票，
    既大幅节省重复注入 Diff 上下文的 Token 开销，又让双 Critic 同时看到同文件全部候选以精准剥离附带 nit；
    出现 1:1 分歧的条目统一交由 tie_breaker 辩论终裁。
    """
    sanitized = [_sanitize_candidate_for_critic(orig_idx, c) for orig_idx, c in indexed_candidates]
    valid_ids = [orig_idx for orig_idx, _ in indexed_candidates]
    target_files = {str(c.get("file", "")) for _, c in indexed_candidates}
    ctx_block = _format_evidence_context(target_files, file_diffs, file_evidence)
    sib_json = json.dumps(all_siblings, ensure_ascii=False)
    any_solo_hunter = any(bool(c.get("solo_hunter")) for _, c in indexed_candidates)
    effective_mcp_steps = (
        max_verify_steps
        if (any_solo_hunter or _needs_extra_mcp_verification(target_files, file_evidence, file_diffs))
        else 0
    )

    extra_memory_block = ""
    if repo_rules_context:
        extra_memory_block += f"### 目标仓库审查约定（REVIEW_RULES.md / CLAUDE.md）\n{repo_rules_context}\n\n"
    if negative_examples_block:
        extra_memory_block += f"{negative_examples_block}\n\n"

    prompt_seat1 = (
        "你是异构仲裁席位 #1【调用链可达性、生命周期与 Diff 边界核验官】。\n"
        f"{CRITIC_CORE_RULES}\n"
        "请对每条待核验候选告警独立给出裁决（每条 reason 不超过 45 字），严格返回 JSON：\n"
        '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
        '"tier": "blocking|non_blocking|nit", "reason": "简短客观证据"}]}\n\n'
        f"{extra_memory_block}"
        f"### 待核验高危候选列表\n```json\n{json.dumps(sanitized, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 本次 PR 全部候选概览\n```json\n{sib_json}\n```\n\n"
        f"### 代码与跨文件证据\n{ctx_block}"
    )

    prompt_seat2 = (
        "你是异构仲裁席位 #2【生产故障影响度与冗余拆分去重核验官】。\n"
        f"{CRITIC_CORE_RULES}\n"
        "请重点甄别每条候选是独立核心生产缺陷 (`blocking`/`non_blocking`)，还是同语句/同函数的次要附带加固建议 (`nit`) 或历史遗留 (`pre_existing`)。\n"
        "严格返回 JSON（每条 reason 不超过 45 字）：\n"
        '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
        '"tier": "blocking|non_blocking|nit", "reason": "简短客观理由"}]}\n\n'
        f"{extra_memory_block}"
        f"### 待核验高危候选列表\n```json\n{json.dumps(sanitized, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 本次 PR 全部候选概览\n```json\n{sib_json}\n```\n\n"
        f"### 代码与跨文件证据\n{ctx_block}"
    )

    async def _run_seat(role: str, prompt: str, allow_mcp: bool, label: str) -> tuple[dict[int, dict[str, Any]], str]:
        if allow_mcp:
            parsed, m_name = await _call_critic_with_optional_mcp(
                router=router,
                role=role,
                hub=hub,
                tool_schemas=tool_schemas,
                repo_path=repo_path,
                prompt=prompt,
                max_verify_steps=effective_mcp_steps,
                span_prefix=label,
                tracer=tracer,
                log_fn=log_fn,
            )
        else:
            res = await router.chat(
                role=role,
                messages=[{"role": "user", "content": prompt}],
                response_format={"type": "json_object"},
                temperature=0.0,
                span_name=label,
                span_kind="critic",
                tracer=tracer,
            )
            parsed = _parse_json_object(res.response.choices[0].message.content, context_label=label, tracer=tracer, log_fn=log_fn)
            m_name = res.model

        decs = _extract_decisions_map(parsed, valid_ids)
        missing = [i for i in valid_ids if i not in decs]
        if missing:
            retry_sub = [s for s in sanitized if s["id"] in missing]
            retry_p = (
                "请补充以下遗漏 ID 的裁决，严格返回 JSON：\n"
                '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
                '"tier": "blocking|non_blocking|nit", "reason": "..."}]}\n\n'
                f"{extra_memory_block}"
                f"### 遗漏项\n```json\n{json.dumps(retry_sub, ensure_ascii=False, indent=2)}\n```\n\n"
                f"### 代码与跨文件证据\n{ctx_block}"
            )
            r_res = await router.chat(
                role=role,
                messages=[{"role": "user", "content": retry_p}],
                response_format={"type": "json_object"},
                temperature=0.0,
                span_name=f"{label}_retry",
                span_kind="critic",
                tracer=tracer,
            )
            r_parsed = _parse_json_object(r_res.response.choices[0].message.content, context_label=f"{label}_retry", tracer=tracer, log_fn=log_fn)
            decs.update(_extract_decisions_map(r_parsed, missing))
            m_name = r_res.model
        return decs, m_name

    seat1_role = "critic_primary"
    seat2_role = "critic_secondary"
    ep1 = router.get_endpoint(seat1_role)
    ep2 = router.get_endpoint(seat2_role)
    cand_provs = [str(c.get("hunter_provider") or "") for _, c in indexed_candidates if c.get("hunter_provider")]
    cand_models = [str(c.get("hunter_model") or "") for _, c in indexed_candidates if c.get("hunter_model")]
    homogenous_seats = ep1.provider == ep2.provider and ep1.model == ep2.model
    same_as_hunter = next((p for p in cand_provs if p and p == ep1.provider == ep2.provider), None)
    if same_as_hunter or homogenous_seats:
        ref_prov = same_as_hunter or ep1.provider
        ref_model = cand_models[0] if cand_models else ep1.model
        alt_role = router.select_heterogeneous_critic_role(
            ref_prov,
            ref_model,
            exclude_roles={seat1_role},
        )
        alt_ep = router.get_endpoint(alt_role)
        if (alt_ep.provider != ep1.provider) or (alt_ep.model != ep1.model):
            seat2_role = alt_role

    async with semaphore:
        seat_outcomes = await asyncio.gather(
            _run_seat(seat1_role, prompt_seat1, effective_mcp_steps > 0, "mode_b_seat1"),
            _run_seat(seat2_role, prompt_seat2, effective_mcp_steps > 0, "mode_b_seat2"),
            return_exceptions=True,
        )

    seat1_ok = not isinstance(seat_outcomes[0], BaseException)
    seat2_ok = not isinstance(seat_outcomes[1], BaseException)
    if not seat1_ok:
        router._record_degraded(f"{seat1_role}:mode_b_exception({type(seat_outcomes[0]).__name__})")
    if not seat2_ok:
        router._record_degraded(f"{seat2_role}:mode_b_exception({type(seat_outcomes[1]).__name__})")

    decs1, m1 = seat_outcomes[0] if seat1_ok else ({}, router.get_endpoint(seat1_role).model)  # type: ignore[misc]
    decs2, m2 = seat_outcomes[1] if seat2_ok else ({}, router.get_endpoint(seat2_role).model)  # type: ignore[misc]

    kept: list[dict[str, Any]] = []
    folded: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    disputed: list[tuple[int, dict[str, Any], dict[str, Any], str, dict[str, Any], str]] = []

    for orig_idx, item in indexed_candidates:
        sev = str(item.get("severity", "medium"))
        d1 = decs1.get(orig_idx)
        d2 = decs2.get(orig_idx)

        if d1 is None and d2 is None:
            folded.append(
                {
                    **item,
                    "needs_manual_check": True,
                    "critic_status": "needs_manual_check",
                    "fold_reason": "Mode B 双 Critic 重试后均未返回有效裁决（needs_manual_check）",
                }
            )
            continue

        if d1 is None or d2 is None:
            surviving_dec = d1 if d1 is not None else d2
            surviving_m = m1 if d1 is not None else m2
            assert surviving_dec is not None
            scope = str(surviving_dec.get("scope") or item.get("scope", "introduced")).lower()
            tier = "nit" if sev == "low" else str(surviving_dec.get("tier") or item.get("tier", "non_blocking")).lower()
            reason = str(surviving_dec.get("reason") or "单席位降级核验")
            updated = {**item, "scope": scope, "tier": tier}
            if _is_active_keep_decision(surviving_dec, sev):
                kept.append(
                    {
                        **updated,
                        "verification_mode": "mode_b_degraded_single",
                        "agreed_by": [surviving_m],
                        "critic_note": f"[Mode B 降级单席位 | {surviving_m}] {reason}",
                    }
                )
            elif str(surviving_dec.get("verdict", "")).lower() == "drop":
                dropped.append({**updated, "drop_reason": f"Mode B 降级单席位({surviving_m}) 证伪: {reason}"})
            else:
                folded.append({**updated, "fold_reason": f"Mode B 降级单席位({surviving_m}) 折叠 ({scope}/{tier}): {reason}"})
            continue

        keep1 = _is_active_keep_decision(d1, sev)
        keep2 = _is_active_keep_decision(d2, sev)

        if keep1 and keep2:
            if tracer:
                tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
            final_tier = "blocking" if "blocking" in (str(d1.get("tier")), str(d2.get("tier"))) else "non_blocking"
            kept.append(
                {
                    **item,
                    "scope": "introduced",
                    "tier": final_tier,
                    "verification_mode": "mode_b_consensus",
                    "agreed_by": list(dict.fromkeys([m1, m2])),
                    "critic_note": f"[Mode B 2/2 共识通过 | {m1} + {m2}] {d1.get('reason', '')}",
                }
            )
        elif not keep1 and not keep2:
            if tracer:
                tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
            v1 = str(d1.get("verdict", "")).lower()
            v2 = str(d2.get("verdict", "")).lower()
            if v1 == "drop" and v2 == "drop":
                dropped.append(
                    {
                        **item,
                        "drop_reason": f"Mode B 2/2 共识证伪 ({m1}+{m2}): {d1.get('reason', '')} | {d2.get('reason', '')}",
                    }
                )
            else:
                chosen = d1 if v1 == "keep" else d2
                scope = str(chosen.get("scope") or item.get("scope", "introduced")).lower()
                tier = "nit" if sev == "low" else str(chosen.get("tier") or "nit").lower()
                folded.append(
                    {
                        **item,
                        "scope": scope,
                        "tier": tier,
                        "fold_reason": f"Mode B 2/2 共识折叠 ({scope}/{tier}): {chosen.get('reason', '')}",
                    }
                )
        else:
            if tracer:
                tracer.record_critic_vote(agreed=False, used_tie_breaker=True)
            pro_dec, pro_m = (d1, m1) if keep1 else (d2, m2)
            con_dec, con_m = (d2, m2) if keep1 else (d1, m1)
            disputed.append((orig_idx, item, pro_dec, pro_m, con_dec, con_m))

    # 对产生 1:1 分歧的候选执行批量辩论式 Tie-breaker 终裁
    if disputed:
        dispute_payload = [
            {
                "id": orig_idx,
                "candidate": _sanitize_candidate_for_critic(orig_idx, item),
                "pro_keep_argument": {"model": pro_m, **pro_dec},
                "con_drop_or_fold_argument": {"model": con_m, **con_dec},
            }
            for orig_idx, item, pro_dec, pro_m, con_dec, con_m in disputed
        ]
        dispute_ids = [orig_idx for orig_idx, *_ in disputed]
        debate_prompt = (
            "你是最高级别的代码审查【首席仲裁官（Tie-Breaker Judge）】。\n"
            f"{CRITIC_CORE_RULES}\n"
            "两位上游 Critic 对以下候选告警产生了 1:1 分歧，请结合双方正反理由与原始代码证据做出终裁（严格返回 JSON）：\n"
            '{"decisions": [{"id": 0, "verdict": "keep|drop", "scope": "introduced|pre_existing", '
            '"tier": "blocking|non_blocking|nit", "reason": "终裁结论(<=45字)"}]}\n\n'
            f"{extra_memory_block}"
            f"### 分歧争议项\n```json\n{json.dumps(dispute_payload, ensure_ascii=False, indent=2)}\n```\n\n"
            f"### 本次 PR 全部候选概览\n```json\n{sib_json}\n```\n\n"
            f"### 代码与跨文件证据\n{ctx_block}"
        )
        try:
            async with semaphore:
                tb_res = await router.chat(
                    role="tie_breaker",
                    messages=[{"role": "user", "content": debate_prompt}],
                    response_format={"type": "json_object"},
                    temperature=0.0,
                    span_name="mode_b_tie_breaker",
                    span_kind="critic",
                    tracer=tracer,
                )
            tb_parsed = _parse_json_object(
                tb_res.response.choices[0].message.content,
                context_label="tie_breaker",
                tracer=tracer,
                log_fn=log_fn,
            )
            tb_decs = _extract_decisions_map(tb_parsed, dispute_ids)
            tb_model = tb_res.model
        except Exception as exc:
            log_fn(f"    [Warn | Tie-Breaker] 终裁调用失败，标记人工复核: {exc}")
            tb_decs = {}
            tb_model = router.get_endpoint("tie_breaker").model

        for orig_idx, item, _, pro_m, _, _ in disputed:
            tb_dec = tb_decs.get(orig_idx)
            sev = str(item.get("severity", "medium"))
            if tb_dec is None:
                folded.append(
                    {
                        **item,
                        "needs_manual_check": True,
                        "critic_status": "needs_manual_check",
                        "fold_reason": "Mode B 1:1 分歧且 Tie-breaker 未返回有效裁决（needs_manual_check）",
                    }
                )
                continue
            tb_scope = str(tb_dec.get("scope") or item.get("scope", "introduced")).lower()
            tb_tier = "nit" if sev == "low" else str(tb_dec.get("tier") or item.get("tier", "non_blocking")).lower()
            tb_reason = str(tb_dec.get("reason") or "Tie-breaker 终裁完成")
            updated = {**item, "scope": tb_scope, "tier": tb_tier}
            if _is_active_keep_decision(tb_dec, sev):
                kept.append(
                    {
                        **updated,
                        "verification_mode": "mode_b_tie_breaker",
                        "agreed_by": list(dict.fromkeys([pro_m, tb_model])),
                        "critic_note": f"[Mode B 分歧经 Tie-Breaker({tb_model}) 终裁保留] {tb_reason}",
                    }
                )
            elif str(tb_dec.get("verdict", "")).lower() == "drop":
                dropped.append(
                    {
                        **updated,
                        "drop_reason": f"Mode B 分歧经 Tie-Breaker({tb_model}) 终裁拦截: {tb_reason}",
                    }
                )
            else:
                folded.append(
                    {
                        **updated,
                        "fold_reason": f"Mode B 分歧经 Tie-Breaker({tb_model}) 终裁折叠 ({tb_scope}/{tb_tier}): {tb_reason}",
                    }
                )

    return kept, folded, dropped


async def _verify_single_mode_b_item(
    idx: int,
    item: dict[str, Any],
    siblings: list[dict[str, Any]],
    router: ModelRouter,
    hub: MCPToolHub | None,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    max_verify_steps: int,
    semaphore: asyncio.Semaphore,
    tracer: ReviewTracer | None,
    log_fn=print,
    *,
    negative_examples_block: str = "",
    repo_rules_context: str = "",
) -> tuple[str, dict[str, Any]]:
    """单条 Mode B 验证封装（委托给 _verify_mode_b_batch，兼容细粒度单元测试）。"""
    kept, folded, dropped = await _verify_mode_b_batch(
        indexed_candidates=[(idx, item)],
        all_siblings=siblings,
        router=router,
        hub=hub,
        tool_schemas=tool_schemas,
        repo_path=repo_path,
        file_diffs=file_diffs,
        file_evidence=file_evidence,
        max_verify_steps=max_verify_steps,
        semaphore=semaphore,
        tracer=tracer,
        log_fn=log_fn,
        negative_examples_block=negative_examples_block,
        repo_rules_context=repo_rules_context,
    )
    if kept:
        return "kept", kept[0]
    if dropped:
        return "dropped", dropped[0]
    return "folded", folded[0]


async def _run_cross_model_verification(
    router: ModelRouter,
    hub: MCPToolHub,
    tool_schemas: list[dict[str, Any]],
    repo_path: str,
    candidates: list[dict[str, Any]],
    verification_mode: str,
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    max_verify_steps: int,
    semaphore: asyncio.Semaphore,
    negative_examples: list[RetrievedNegativePattern] | None = None,
    repo_rules_context: str = "",
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """协调 Mode A 与 Mode B 异构交叉审验（支持负样本抑制索引、Mock 模拟与真实多模型并发执行）。"""
    t0 = time.perf_counter()
    neg_list = list(negative_examples or [])
    neg_block = format_negative_examples_for_critic(neg_list)

    if router.use_mock and router._client_factory is None:
        kept, folded, dropped = [], [], []
        c1 = router.get_endpoint("critic_primary").model
        c2 = router.get_endpoint("critic_secondary").model
        for item in candidates:
            is_high_or_sec = item.get("severity") == "high" or item.get("category") == "security"
            use_mode_b = verification_mode == "mode_b_all" or is_high_or_sec
            item_fp = str(item.get("file") or "")
            item_ev = file_evidence.get(item_fp) or {}
            neg_hit = evaluate_negative_pattern_suppression(
                item,
                neg_list,
                diff_text=file_diffs.get(item_fp, ""),
                hunk_context=str(item_ev.get("hunk_context") or ""),
                cross_file_refs_text=json.dumps(item_ev.get("cross_file_refs") or {}, ensure_ascii=False),
            )
            if neg_hit is not None:
                if use_mode_b and tracer:
                    tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
                dropped.append(
                    {
                        **item,
                        "drop_reason": f"Mode A/B Critic 负样本抑制 ({neg_hit.pattern.pattern_id}): 满足已验证安全前置条件 {list(neg_hit.pattern.guard_signals)}",
                    }
                )
            elif "过度假设" in str(item.get("message", "")) or item.get("severity") == "low":
                if use_mode_b and tracer:
                    tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
                dropped.append({**item, "drop_reason": "Mode A/B Mock Critic 证伪: 属于过度假设或低价值噪声"})
            elif item.get("scope") == "pre_existing" or item.get("tier") == "nit":
                if use_mode_b and tracer:
                    tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
                folded.append({**item, "fold_reason": "Mock Critic 折叠 (pre_existing/nit)"})
            else:
                if use_mode_b:
                    if tracer:
                        tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
                    kept.append(
                        {
                            **item,
                            "verification_mode": "mode_b_consensus",
                            "agreed_by": [c1, c2],
                            "critic_note": f"[Mode B 2/2 共识通过 | {c1} + {c2}] Mock 异构双审验证通过",
                        }
                    )
                else:
                    kept.append(
                        {
                            **item,
                            "verification_mode": "mode_a",
                            "agreed_by": [c1],
                            "critic_note": f"[Mode A | {c1}] Mock 异构单审验证通过",
                        }
                    )
        if tracer:
            tracer.record_span(
                "cross_model_critic_mock",
                "critic",
                t0,
                {"model": c1, "candidates": len(candidates), "negative_examples": len(neg_list)},
                prompt_tokens=260,
                completion_tokens=90,
            )
        return kept, folded, dropped

    mode_a_items: list[dict[str, Any]] = []
    mode_b_indexed: list[tuple[int, dict[str, Any]]] = []

    for idx, item in enumerate(candidates):
        is_high_or_sec = (
            item.get("severity") == "high"
            or item.get("category") == "security"
            or bool(item.get("blocking_security"))
            or bool(item.get("solo_hunter"))
        )
        if verification_mode == "mode_b_all" or is_high_or_sec:
            mode_b_indexed.append((idx, item))
        else:
            mode_a_items.append(item)

    siblings = [
        {
            "file": c.get("file"),
            "line": c.get("line"),
            "category": c.get("category"),
            "severity": c.get("severity"),
            "msg": str(c.get("message", ""))[:90],
        }
        for c in candidates
    ]

    kept: list[dict[str, Any]] = []
    folded: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    if mode_a_items:
        a_kept, a_folded, a_dropped = await _verify_mode_a_batch(
            router=router,
            hub=hub,
            tool_schemas=tool_schemas,
            repo_path=repo_path,
            candidates=mode_a_items,
            all_candidates_in_pr=candidates,
            file_diffs=file_diffs,
            file_evidence=file_evidence,
            max_verify_steps=max_verify_steps,
            tracer=tracer,
            log_fn=log_fn,
            negative_examples_block=neg_block,
            repo_rules_context=repo_rules_context,
        )
        kept.extend(a_kept)
        folded.extend(a_folded)
        dropped.extend(a_dropped)

    if mode_b_indexed:
        b_kept, b_folded, b_dropped = await _verify_mode_b_batch(
            indexed_candidates=mode_b_indexed,
            all_siblings=siblings,
            router=router,
            hub=hub,
            tool_schemas=tool_schemas,
            repo_path=repo_path,
            file_diffs=file_diffs,
            file_evidence=file_evidence,
            max_verify_steps=max_verify_steps,
            semaphore=semaphore,
            tracer=tracer,
            log_fn=log_fn,
            negative_examples_block=neg_block,
            repo_rules_context=repo_rules_context,
        )
        kept.extend(b_kept)
        folded.extend(b_folded)
        dropped.extend(b_dropped)

    kept.sort(key=lambda x: (str(x.get("file")), int(x.get("line", 0))))
    return kept, folded, dropped
