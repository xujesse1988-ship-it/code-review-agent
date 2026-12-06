"""v0.5 最小可评测核心 asyncio 流水线（对齐 ARCHITECTURE.md §4、§6、§7、§9 & ROADMAP.md §3.2）。

阶段契约（纯 asyncio 固定 DAG，无 LangGraph 间接层）：
1. assemble_pr_context   : 装配全 PR 视角上下文（受信任基线规则 + PR 意图 + Diff + 完整函数体 + 1 跳调用链 + 固定 Prefix Caching 布局）
2. run_reviewers         : 4 个关注点审查者（支持首请求预热 Prefix Cache）或 1 个通用强模型对照变体；缺 evidence/trigger_scenario 降为 T4（intent_mismatch 例外）
3. deduplicate_candidates: 粗分组 + light 模型一次判定（保留 sources 仅观测，不加分）
4. verify_candidates     : 单个独立验证者（全新上下文，不传审查者推理修辞，尝试证伪；失败/超时一律 uncertain/T4；refuted 进审计池）
5. finalize_run_record   : 按层级→严重度→置信度排序并应用评论上限，产出完整 Run Record 与审计池
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

from code_review_agent.agent.graph import _parse_json_object
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.v05.context_builder import assemble_pr_context
from code_review_agent.agent.v05.contracts import (
    CONCERNS,
    DEFAULT_S0_SUPPORTED_EXTENSIONS,
    EvidenceRef,
    Finding,
    PRContextBundle,
    PRShard,
    PublishDecision,
    V05ReviewResult,
    VerificationResult,
)
from code_review_agent.agent.v05.dedup import deduplicate_candidates
from code_review_agent.agent.v05.prompts import (
    REVIEWER_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
    build_concern_task_prompt,
    build_generalist_task_prompt,
    build_verifier_user_prompt,
)
from code_review_agent.config import Settings
from code_review_agent.llm.router import ModelRouterError, V05ModelRouter
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.skills.loader import SkillRegistry

# 仅允许纯解析器与只读 Git 工具（§4.2：审查进程内不调用第三方静态工具）
V05_READONLY_TOOLS: frozenset[str] = frozenset(
    {
        "git__read_file_lines",
        "code_intel__extract_file_symbols",
        "code_intel__find_symbol_definition",
        "code_intel__find_symbol_references",
    }
)


def _normalize_line_range(raw: Any, fallback_line: Any = None) -> list[int]:
    if isinstance(raw, (list, tuple)) and raw:
        nums: list[int] = []
        for x in raw[:2]:
            try:
                nums.append(max(1, int(x)))
            except (TypeError, ValueError):
                pass
        if len(nums) == 1:
            return [nums[0], nums[0]]
        if len(nums) >= 2:
            return [min(nums[0], nums[1]), max(nums[0], nums[1])]
    if fallback_line is not None:
        try:
            ln = max(1, int(fallback_line))
            return [ln, ln]
        except (TypeError, ValueError):
            pass
    return [1, 1]


def _normalize_evidence(raw_ev: Any) -> list[EvidenceRef]:
    refs: list[EvidenceRef] = []
    if isinstance(raw_ev, list):
        for item in raw_ev:
            if not isinstance(item, dict):
                continue
            fp = str(item.get("file") or "").strip()
            snippet = str(item.get("snippet") or "").strip()
            raw_lines = item.get("lines")
            lines: list[int] = []
            if isinstance(raw_lines, (list, tuple)):
                for x in raw_lines[:2]:
                    try:
                        lines.append(max(1, int(x)))
                    except (TypeError, ValueError):
                        pass
            elif isinstance(raw_lines, int):
                lines = [max(1, raw_lines)]
            ev = EvidenceRef(file=fp, lines=lines, snippet=snippet)
            if ev.is_valid():
                refs.append(ev)
    return refs


def _parse_candidate_findings(
    raw_items: Any,
    *,
    default_concern: str,
    id_counter: list[int],
) -> list[Finding]:
    if not isinstance(raw_items, list):
        return []
    findings: list[Finding] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        claim = str(item.get("claim") or item.get("message") or "").strip()
        file_path = str(item.get("file") or "").strip()
        if not claim or not file_path:
            continue

        id_counter[0] += 1
        concern = str(item.get("concern") or default_concern).strip().lower()
        if concern not in CONCERNS:
            concern = default_concern if default_concern in CONCERNS else "correctness"

        sev = str(item.get("severity") or "medium").strip().lower()
        if sev not in ("high", "medium", "low"):
            sev = "medium"

        scope = str(item.get("scope") or "introduced").strip().lower()
        if scope not in ("introduced", "exposed_preexisting"):
            scope = "introduced"

        try:
            conf = float(item.get("reviewer_confidence", 0.7))
        except (TypeError, ValueError):
            conf = 0.7
        conf = max(0.0, min(1.0, conf))

        is_intent = bool(item.get("is_intent_mismatch", False))
        trigger = str(item.get("trigger_scenario") or "").strip()
        evidence = _normalize_evidence(item.get("evidence"))
        line_range = _normalize_line_range(item.get("line_range"), item.get("line"))
        symbol = str(item.get("symbol") or "<module>").strip()

        findings.append(
            Finding(
                run_local_id=f"f-{id_counter[0]:03d}",
                concern=concern,
                file=file_path,
                line_range=line_range,
                symbol=symbol,
                claim=claim,
                trigger_scenario=trigger,
                evidence=evidence,
                severity=sev,
                scope=scope,
                reviewer_confidence=conf,
                sources=[concern],
                is_intent_mismatch=is_intent,
            )
        )
    return findings


async def _run_tool_loop(
    *,
    router: V05ModelRouter,
    role: str,
    messages: list[dict[str, Any]],
    hub: MCPToolHub,
    repo_path: str,
    max_steps: int,
    span_prefix: str,
    span_kind: str,
    span_meta: dict[str, Any],
    tracer: ReviewTracer | None,
) -> str:
    """运行受步数预算约束的只读工具调用循环，返回最终模型文本响应。"""
    openai_tools = hub.get_openai_tools(allowed=set(V05_READONLY_TOOLS))
    working_messages = list(messages)

    for step in range(max(1, max_steps + 1)):
        allow_tools = bool(openai_tools) and (step < max_steps)
        call_res = await router.chat(
            role=role,
            messages=working_messages,
            tools=openai_tools if allow_tools else None,
            tool_choice="auto" if allow_tools else None,
            response_format=None if allow_tools else {"type": "json_object"},
            temperature=0.0,
            span_name=f"{span_prefix}:step{step}",
            span_kind=span_kind,
            span_meta={**span_meta, "step": step},
            tracer=tracer,
        )
        choice = call_res.response.choices[0] if call_res.response.choices else None
        if choice is None:
            return "{}"
        msg = choice.message
        tool_calls = getattr(msg, "tool_calls", None) or []

        if not tool_calls or not allow_tools:
            return str(getattr(msg, "content", None) or "{}")

        # 将 assistant 工具调用消息写回局部循环上下文
        assistant_msg: dict[str, Any] = {
            "role": "assistant",
            "content": getattr(msg, "content", None) or "",
            "tool_calls": [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments,
                    },
                }
                for tc in tool_calls
            ],
        }
        working_messages.append(assistant_msg)

        max_calls_per_step = 4
        for idx, tc in enumerate(tool_calls):
            if idx >= max_calls_per_step:
                working_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": (
                            f"Skipped: 单步最多执行 {max_calls_per_step} 个工具调用，"
                            "请按需在下一步补充调用最关键的工具。"
                        ),
                    }
                )
                continue

            t_tool = time.perf_counter()
            tool_name = tc.function.name
            try:
                raw_args = tc.function.arguments or "{}"
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except (json.JSONDecodeError, TypeError):
                args = {}

            if tool_name not in V05_READONLY_TOOLS:
                tool_out = f"Error: 工具 {tool_name} 不在 v0.5 只读工具白名单内"
            else:
                tool_out = await hub.call_namespaced_tool(tool_name, args, repo_path=repo_path)

            if tracer is not None:
                tracer.record_span(
                    f"v05:mcp:{tool_name}",
                    "mcp_tool",
                    t_tool,
                    metadata={"tool": tool_name, "role": role, "step": step},
                )
            working_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": tool_out,
                }
            )

    return "{}"


def _mock_reviewer_findings(
    shard: PRShard,
    context: PRContextBundle,
    concern: str,
    id_counter: list[int],
) -> list[Finding]:
    """仅用于 --mock 管线连通性测试的确定性假审查器（不产出真实效果指标）。"""
    findings: list[Finding] = []
    for fp in shard.files:
        diff_text = context.file_diffs.get(fp, "")
        added_lines = [ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
        joined = "\n".join(added_lines)
        hunks = context.file_hunk_ranges.get(fp) or [(1, 1)]
        l_start, l_end = hunks[0]

        if concern in ("security", "generalist") and ("shell=True" in joined or "pickle.loads" in joined):
            id_counter[0] += 1
            findings.append(
                Finding(
                    run_local_id=f"f-{id_counter[0]:03d}",
                    concern="security",
                    file=fp,
                    line_range=[l_start, l_end],
                    symbol="<mock>",
                    claim="[mock] 检测到高危命令执行或反序列化调用",
                    trigger_scenario="外部可控输入传入新增调用时可触发任意代码执行",
                    evidence=[EvidenceRef(file=fp, lines=[l_start, l_end], snippet=joined[:180])],
                    severity="high",
                    scope="introduced",
                    reviewer_confidence=0.85,
                    sources=["security"],
                )
            )
        if concern in ("concurrency_resource", "generalist") and "time.sleep(" in joined and "async def" in joined:
            id_counter[0] += 1
            findings.append(
                Finding(
                    run_local_id=f"f-{id_counter[0]:03d}",
                    concern="concurrency_resource",
                    file=fp,
                    line_range=[l_start, l_end],
                    symbol="<mock>",
                    claim="[mock] 异步协程内调用同步阻塞 time.sleep",
                    trigger_scenario="并发请求进入该协程时将阻塞整个事件循环",
                    evidence=[EvidenceRef(file=fp, lines=[l_start, l_end], snippet=joined[:180])],
                    severity="medium",
                    scope="introduced",
                    reviewer_confidence=0.8,
                    sources=["concurrency_resource"],
                )
            )
    return findings


async def _run_single_reviewer(
    *,
    shard: PRShard,
    context: PRContextBundle,
    reviewer_label: str,
    task_prompt: str,
    router: V05ModelRouter,
    hub: MCPToolHub,
    max_explore_steps: int,
    id_counter: list[int],
    tracer: ReviewTracer | None,
) -> tuple[list[Finding], str | None]:
    t0 = time.perf_counter()
    if router.use_mock:
        mock_items = _mock_reviewer_findings(shard, context, reviewer_label, id_counter)
        if tracer is not None:
            tracer.record_span(
                f"v05:reviewer:{reviewer_label}",
                "node",
                t0,
                metadata={"shard": shard.shard_id, "candidates": len(mock_items), "mock": True},
            )
        return mock_items, None

    messages = [
        {"role": "system", "content": REVIEWER_SYSTEM_PROMPT},
        {"role": "user", "content": shard.shared_prefix_prompt},
        {"role": "user", "content": task_prompt},
    ]
    try:
        raw_text = await _run_tool_loop(
            router=router,
            role="reviewer",
            messages=messages,
            hub=hub,
            repo_path=context.repo_path,
            max_steps=max_explore_steps,
            span_prefix=f"v05:reviewer:{reviewer_label}:{shard.shard_id}",
            span_kind="llm",
            span_meta={"concern": reviewer_label, "shard": shard.shard_id},
            tracer=tracer,
        )
    except (ModelRouterError, Exception) as exc:  # noqa: BLE001
        err_msg = f"reviewer:{reviewer_label}({shard.shard_id}) 失败: {type(exc).__name__}: {exc}"
        if tracer is not None:
            tracer.record_span(
                f"v05:reviewer:{reviewer_label}",
                "node",
                t0,
                metadata={"shard": shard.shard_id, "error": err_msg[:200]},
            )
        return [], err_msg

    parsed = _parse_json_object(raw_text, context_label=f"v05_reviewer_{reviewer_label}", log_fn=lambda _: None)
    if not isinstance(parsed, dict) or "findings" not in parsed or not isinstance(parsed.get("findings"), list):
        if tracer is not None:
            tracer.record_parse_error()
        err_msg = f"reviewer:{reviewer_label}({shard.shard_id}) 输出解析失败: 缺少合法 JSON 对象或 findings 列表"
        if tracer is not None:
            tracer.record_span(
                f"v05:reviewer:{reviewer_label}",
                "node",
                t0,
                metadata={"shard": shard.shard_id, "error": err_msg[:200], "parse_error": True},
            )
        return [], err_msg

    default_concern = reviewer_label if reviewer_label in CONCERNS else "correctness"
    items = _parse_candidate_findings(
        parsed.get("findings"),
        default_concern=default_concern,
        id_counter=id_counter,
    )
    if tracer is not None:
        tracer.record_span(
            f"v05:reviewer:{reviewer_label}",
            "node",
            t0,
            metadata={"shard": shard.shard_id, "candidates": len(items)},
        )
    return items, None


async def _verify_single_candidate(
    finding: Finding,
    *,
    context: PRContextBundle,
    router: V05ModelRouter,
    hub: MCPToolHub,
    max_verify_steps: int,
    tracer: ReviewTracer | None,
) -> Finding:
    """
    独立验证单条候选（ARCHITECTURE.md §6.6 & §9）：
    - 新上下文，不包含审查者推理修辞；
    - 失败、超时或解析错误一律记为 `uncertain` / `T4`，绝不静默丢弃。
    """
    t0 = time.perf_counter()
    verifier_error: str | None = None
    if router.use_mock:
        verdict = "confirmed" if finding.has_valid_evidence() and finding.has_valid_trigger() else "uncertain"
        rationale = "[mock] 管线验证通过" if verdict == "confirmed" else "[mock] 证据不足"
    else:
        file_diff = context.file_diffs.get(finding.file, "")
        user_prompt = build_verifier_user_prompt(
            finding,
            file_diff=file_diff,
            pr_title=context.pr_title,
            pr_body=context.pr_body,
        )
        messages = [
            {"role": "system", "content": VERIFIER_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]
        try:
            raw_text = await _run_tool_loop(
                router=router,
                role="verifier",
                messages=messages,
                hub=hub,
                repo_path=context.repo_path,
                max_steps=max_verify_steps,
                span_prefix=f"v05:verifier:{finding.run_local_id}",
                span_kind="critic",
                span_meta={"finding_id": finding.run_local_id, "concern": finding.concern},
                tracer=tracer,
            )
            parsed = _parse_json_object(
                raw_text,
                context_label=f"v05_verifier_{finding.run_local_id}",
                log_fn=lambda _: None,
            )
            raw_verdict = str(parsed.get("verdict") or "").strip().lower() if isinstance(parsed, dict) else ""
            if raw_verdict not in ("confirmed", "refuted", "uncertain"):
                if tracer is not None:
                    tracer.record_parse_error()
                verdict = "uncertain"
                verifier_error = f"verifier:{finding.run_local_id} 解析失败: 输出缺失或 verdict 无效"
                rationale = "验证者输出缺失或格式无效，按 §9 降级为 uncertain"
            else:
                verdict = raw_verdict
                rationale = str(parsed.get("rationale") or "").strip()
        except Exception as exc:  # noqa: BLE001
            verdict = "uncertain"
            verifier_error = f"verifier:{finding.run_local_id} 调用失败: {type(exc).__name__}: {exc}"
            rationale = f"验证调用失败/超时 ({type(exc).__name__})，按 §9 降级为 uncertain"

    if verdict == "confirmed":
        finding.verification = VerificationResult(verdict="confirmed", evidence_tier="T3", rationale=rationale)
        finding.publish = PublishDecision(
            channel="summary_folded" if finding.is_intent_mismatch else "inline",
            blocking=False,
        )
    elif verdict == "refuted":
        finding.verification = VerificationResult(verdict="refuted", evidence_tier="T4", rationale=rationale)
        finding.publish = PublishDecision(channel="dropped_refuted", blocking=False)
    else:
        finding.verification = VerificationResult(
            verdict="uncertain",
            evidence_tier="T4",
            rationale=rationale,
            error=verifier_error,
        )
        finding.publish = PublishDecision(channel="summary_folded", blocking=False)

    if tracer is not None:
        tracer.record_v05_verification(finding.to_dict(), verdict, rationale, error=verifier_error)
        tracer.record_span(
            f"v05:verify:{finding.run_local_id}",
            "node",
            t0,
            metadata={
                "verdict": verdict,
                "evidence_tier": finding.verification.evidence_tier,
                "verifier_error": bool(verifier_error),
            },
        )
    return finding


async def run_v05_review(
    *,
    repo_path: str,
    base_ref: str,
    head_ref: str,
    hub: MCPToolHub,
    settings: Settings,
    skill_registry: SkillRegistry | None = None,
    tracer: ReviewTracer | None = None,
    router: V05ModelRouter | None = None,
    pr_title: str = "",
    pr_body: str = "",
    reviewer_mode: str | None = None,
    heterogeneous_verifier: bool | None = None,
    warmup_prefix_cache: bool | None = None,
    supported_extensions: frozenset[str] = DEFAULT_S0_SUPPORTED_EXTENSIONS,
) -> V05ReviewResult:
    """运行 v0.5 最小可评测核心完整流水线（纯 asyncio DAG）。"""
    run_id = uuid.uuid4().hex[:12]
    mode = (reviewer_mode or settings.v05_reviewer_mode or "concerns").strip().lower()
    if mode not in ("concerns", "generalist"):
        mode = "concerns"

    do_warmup = (
        settings.v05_warmup_prefix_cache
        if warmup_prefix_cache is None
        else bool(warmup_prefix_cache)
    )
    active_router = router or V05ModelRouter(settings, heterogeneous_verifier=heterogeneous_verifier)
    concerns_to_run = list(CONCERNS) if mode == "concerns" else ["generalist"]
    review_errors: list[str] = []

    # 阶段 1：上下文装配
    t_ctx = time.perf_counter()
    context = await assemble_pr_context(
        repo_path=repo_path,
        base_ref=base_ref,
        head_ref=head_ref,
        hub=hub,
        skill_registry=skill_registry,
        pr_title=pr_title,
        pr_body=pr_body,
        supported_extensions=supported_extensions,
        max_context_chars=settings.v05_max_context_chars,
        max_diff_chars_per_file=settings.max_diff_chars_per_file,
        hunk_context_lines=settings.hunk_context_lines,
    )
    if tracer is not None:
        tracer.record_phase4_memory(repo_rules=context.repo_rules_files)
        tracer.record_v05_coverage(
            reviewed_files=context.reviewed_files,
            unreviewed_files=[u.to_dict() for u in context.unreviewed_files],
            concerns_run=concerns_to_run,
        )
        tracer.record_span(
            "v05:assemble_context",
            "node",
            t_ctx,
            metadata={
                "reviewed_files": len(context.reviewed_files),
                "unreviewed_files": len(context.unreviewed_files),
                "shards": len(context.shards),
                "total_context_chars": context.total_context_chars,
            },
        )

    if not context.shards:
        run_record = {
            "run_id": run_id,
            "architecture": "v0.5",
            "reviewer_mode": mode,
            "heterogeneous_verifier": active_router.is_heterogeneous,
            "models": active_router.role_summary(),
            "base_ref": base_ref,
            "head_ref": head_ref,
            "coverage": {
                "reviewed_files": context.reviewed_files,
                "partially_reviewed_files": [],
                "unreviewed_files": [u.to_dict() for u in context.unreviewed_files],
                "coverage_ratio": tracer.v05_coverage_ratio if tracer else (0.0 if context.unreviewed_files else 1.0),
                "concern_completion_ratio": 1.0,
                "sharded": False,
                "shards_count": 0,
            },
            "concerns_run": concerns_to_run,
            "concerns_succeeded": list(concerns_to_run),
            "failed_concerns": [],
            "failed_reviewer_slots": [],
            "review_errors": review_errors,
            "verifier_errors": [],
            "t4_downgraded_count": 0,
            "dedup_merged_count": 0,
            "verifier_stats": {
                "attempted": 0,
                "total": 0,
                "confirmed": 0,
                "refuted": 0,
                "uncertain": 0,
                "errors": 0,
                "refutation_rate": 0.0,
                "uncertain_rate": 0.0,
            },
            "rejected_audit_pool": [],
        }
        return V05ReviewResult(
            published_findings=[],
            folded_findings=[],
            refuted_findings=[],
            run_record=run_record,
        )

    # 阶段 2：全 PR 关注点审查者（或单通用强模型对照）
    raw_candidates: list[Finding] = []
    id_counter = [0]
    first_reviewer_latency_ms = 0.0
    failed_reviewer_slots: list[dict[str, str]] = []
    shard_failed_concerns: dict[str, list[str]] = {}
    shard_succeeded_concerns: dict[str, list[str]] = {}
    total_reviewer_slots = 0
    succeeded_reviewer_slots = 0

    for shard in context.shards:
        shard_failed: list[str] = []
        shard_succeeded: list[str] = []

        if mode == "generalist":
            total_reviewer_slots += 1
            t_r0 = time.perf_counter()
            items, err = await _run_single_reviewer(
                shard=shard,
                context=context,
                reviewer_label="generalist",
                task_prompt=build_generalist_task_prompt(),
                router=active_router,
                hub=hub,
                max_explore_steps=settings.max_explore_steps,
                id_counter=id_counter,
                tracer=tracer,
            )
            first_reviewer_latency_ms = round((time.perf_counter() - t_r0) * 1000, 2)
            raw_candidates.extend(items)
            if err:
                review_errors.append(err)
                shard_failed.append("generalist")
                failed_reviewer_slots.append({"shard_id": shard.shard_id, "concern": "generalist", "error": err})
            else:
                shard_succeeded.append("generalist")
                succeeded_reviewer_slots += 1
        else:
            # 4 个关注点审查者：开启预热时先跑 correctness 预热前缀缓存，再并发跑其余 3 个（§6.2）
            if do_warmup and not active_router.use_mock:
                total_reviewer_slots += 1
                t_r0 = time.perf_counter()
                first_items, first_err = await _run_single_reviewer(
                    shard=shard,
                    context=context,
                    reviewer_label=CONCERNS[0],
                    task_prompt=build_concern_task_prompt(CONCERNS[0]),
                    router=active_router,
                    hub=hub,
                    max_explore_steps=settings.max_explore_steps,
                    id_counter=id_counter,
                    tracer=tracer,
                )
                first_reviewer_latency_ms = round((time.perf_counter() - t_r0) * 1000, 2)
                raw_candidates.extend(first_items)
                if first_err:
                    review_errors.append(first_err)
                    shard_failed.append(CONCERNS[0])
                    failed_reviewer_slots.append(
                        {"shard_id": shard.shard_id, "concern": CONCERNS[0], "error": first_err}
                    )
                else:
                    shard_succeeded.append(CONCERNS[0])
                    succeeded_reviewer_slots += 1
                remaining_concerns = CONCERNS[1:]
            else:
                remaining_concerns = CONCERNS

            if remaining_concerns:
                total_reviewer_slots += len(remaining_concerns)
                t_rem = time.perf_counter()
                batch_results = await asyncio.gather(
                    *(
                        _run_single_reviewer(
                            shard=shard,
                            context=context,
                            reviewer_label=c,
                            task_prompt=build_concern_task_prompt(c),
                            router=active_router,
                            hub=hub,
                            max_explore_steps=settings.max_explore_steps,
                            id_counter=id_counter,
                            tracer=tracer,
                        )
                        for c in remaining_concerns
                    )
                )
                if first_reviewer_latency_ms == 0.0:
                    first_reviewer_latency_ms = round((time.perf_counter() - t_rem) * 1000, 2)
                for c, (items, err) in zip(remaining_concerns, batch_results, strict=True):
                    raw_candidates.extend(items)
                    if err:
                        review_errors.append(err)
                        shard_failed.append(c)
                        failed_reviewer_slots.append({"shard_id": shard.shard_id, "concern": c, "error": err})
                    else:
                        shard_succeeded.append(c)
                        succeeded_reviewer_slots += 1

        shard_failed_concerns[shard.shard_id] = shard_failed
        shard_succeeded_concerns[shard.shard_id] = shard_succeeded

    # 按实际审查成功情况回写 coverage：任何存在关注点失败的分片文件均不得标为完全已审
    failed_concerns_set = {slot["concern"] for slot in failed_reviewer_slots}
    failed_concerns = [c for c in concerns_to_run if c in failed_concerns_set]
    concerns_succeeded = [c for c in concerns_to_run if c not in failed_concerns_set]

    final_reviewed_files: list[str] = []
    partially_reviewed_files: list[dict[str, Any]] = []
    final_unreviewed_files: list[dict[str, str]] = [u.to_dict() for u in context.unreviewed_files]
    for shard in context.shards:
        s_failed = shard_failed_concerns.get(shard.shard_id, [])
        s_ok = shard_succeeded_concerns.get(shard.shard_id, [])
        if not s_failed:
            final_reviewed_files.extend(shard.files)
        elif not s_ok:
            for fp in shard.files:
                final_unreviewed_files.append({"path": fp, "reason": "reviewer_failed"})
        else:
            reason = f"partial_reviewer_failed:{','.join(s_failed)}"
            for fp in shard.files:
                final_unreviewed_files.append({"path": fp, "reason": reason})
                partially_reviewed_files.append(
                    {
                        "path": fp,
                        "failed_concerns": list(s_failed),
                        "succeeded_concerns": list(s_ok),
                    }
                )

    total_tracked_files = len(final_reviewed_files) + len(final_unreviewed_files)
    final_coverage_ratio = round(len(final_reviewed_files) / total_tracked_files, 4) if total_tracked_files > 0 else 1.0
    concern_completion_ratio = (
        round(succeeded_reviewer_slots / total_reviewer_slots, 4) if total_reviewer_slots > 0 else 1.0
    )
    if tracer is not None:
        tracer.record_v05_coverage(
            reviewed_files=final_reviewed_files,
            unreviewed_files=final_unreviewed_files,
            concerns_run=concerns_to_run,
            failed_concerns=failed_concerns,
        )

    # 证据与 trigger_scenario 前置闸门（§6.4）：缺失不静默丢弃，直接降为 T4 并写入审计池
    eligible_candidates: list[Finding] = []
    downgraded_t4: list[Finding] = []

    for cand in raw_candidates:
        missing: list[str] = []
        if not cand.has_valid_evidence():
            missing.append("missing_evidence")
        if not cand.has_valid_trigger():
            missing.append("missing_trigger_scenario")

        if missing:
            reason = "+".join(missing)
            cand.downgrade_reason = reason
            cand.verification = VerificationResult(
                verdict="uncertain",
                evidence_tier="T4",
                rationale=f"前置门禁降为 T4（{reason}），未进入独立验证（§6.4 不静默丢弃）",
            )
            cand.publish = PublishDecision(channel="summary_folded", blocking=False)
            downgraded_t4.append(cand)
            if tracer is not None:
                tracer.record_v05_t4_downgrade(cand.to_dict(), reason)
        else:
            eligible_candidates.append(cand)

    # 阶段 3：简化去重（粗分组 + light 模型一次判定）
    deduped_candidates, dedup_merged_count = await deduplicate_candidates(
        eligible_candidates,
        router=active_router,
        tracer=tracer,
    )

    # 阶段 4：单个独立验证者（全新独立上下文，尝试证伪）
    sem = asyncio.Semaphore(max(1, settings.max_concurrency))

    async def _bounded_verify(cand: Finding) -> Finding:
        async with sem:
            return await _verify_single_candidate(
                cand,
                context=context,
                router=active_router,
                hub=hub,
                max_verify_steps=settings.max_verify_steps,
                tracer=tracer,
            )

    verified_all = list(await asyncio.gather(*(_bounded_verify(c) for c in deduped_candidates)))

    # 阶段 5：发布分级、评论上限排序与运行记录
    inline_candidates: list[Finding] = []
    folded: list[Finding] = list(downgraded_t4)
    refuted: list[Finding] = []

    for f in verified_all:
        if f.verification.verdict == "confirmed" and f.publish.channel == "inline":
            inline_candidates.append(f)
        elif f.verification.verdict == "refuted":
            refuted.append(f)
        else:
            folded.append(f)

    inline_candidates.sort(key=lambda f: f.sort_key(), reverse=True)
    max_comments = max(1, settings.v05_max_comments)
    published = inline_candidates[:max_comments]
    overflow = inline_candidates[max_comments:]
    for ov in overflow:
        ov.publish = PublishDecision(channel="summary_folded", blocking=False)
        folded.append(ov)

    verifier_errors = [f.verification.error for f in verified_all if f.verification.error]
    v_valid = [f for f in verified_all if not f.verification.error]
    v_total = len(v_valid)
    v_confirmed = sum(1 for f in v_valid if f.verification.verdict == "confirmed")
    v_refuted = sum(1 for f in v_valid if f.verification.verdict == "refuted")
    v_uncertain = sum(1 for f in v_valid if f.verification.verdict == "uncertain")

    run_record: dict[str, Any] = {
        "run_id": run_id,
        "architecture": "v0.5",
        "reviewer_mode": mode,
        "heterogeneous_verifier": active_router.is_heterogeneous,
        "warmup_prefix_cache": do_warmup,
        "models": active_router.role_summary(),
        "base_ref": base_ref,
        "head_ref": head_ref,
        "coverage": {
            "reviewed_files": final_reviewed_files,
            "partially_reviewed_files": partially_reviewed_files,
            "unreviewed_files": final_unreviewed_files,
            "coverage_ratio": final_coverage_ratio,
            "concern_completion_ratio": concern_completion_ratio,
            "sharded": context.sharded,
            "shards_count": len(context.shards),
            "total_context_chars": context.total_context_chars,
        },
        "repo_rules_loaded": context.repo_rules_files,
        "concerns_run": concerns_to_run,
        "concerns_succeeded": concerns_succeeded,
        "failed_concerns": failed_concerns,
        "failed_reviewer_slots": failed_reviewer_slots,
        "first_reviewer_latency_ms": first_reviewer_latency_ms,
        "raw_candidates_count": len(raw_candidates),
        "t4_downgraded_count": len(downgraded_t4),
        "dedup_merged_count": dedup_merged_count,
        "overflow_folded_count": len(overflow),
        "verifier_stats": {
            "attempted": len(verified_all),
            "total": v_total,
            "confirmed": v_confirmed,
            "refuted": v_refuted,
            "uncertain": v_uncertain,
            "errors": len(verifier_errors),
            "refutation_rate": round(v_refuted / v_total, 4) if v_total else 0.0,
            "uncertain_rate": round(v_uncertain / v_total, 4) if v_total else 0.0,
        },
        "prefix_cache": {
            "cached_prompt_tokens": tracer.cached_prompt_tokens if tracer else 0,
            "hit_rate": tracer.prefix_cache_hit_rate if tracer else 0.0,
        },
        "review_errors": review_errors,
        "verifier_errors": verifier_errors,
        "rejected_audit_pool": list(tracer.v05_rejected_audit_pool) if tracer else [],
    }

    return V05ReviewResult(
        published_findings=[f.to_dict() for f in published],
        folded_findings=[f.to_dict() for f in folded],
        refuted_findings=[f.to_dict() for f in refuted],
        run_record=run_record,
    )
