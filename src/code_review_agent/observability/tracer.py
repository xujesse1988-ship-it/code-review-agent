"""
全链路可观测性追踪器（Local Structured Trace + 按模型真实计费 + 异构共识率统计 + 可选 Langfuse 上报）

记录每次 PR 审查的完整 Span 轨迹：
- 节点耗时（collect_diff / triage_and_classify_risk / review_file / verifier / pr_explainer）
- 每次 LLM 调用的模型名、provider、prompt_tokens、completion_tokens、按模型费率成本与 JSON 解析异常
- Mode B 双 Critic 共识率（model_agreement_rate）、分歧仲裁率（tie_breaker_rate）与 Provider 降级统计（provider_fallback_count）
- 每次 MCP 工具调用的耗时与缓存命中情况
- 支持落盘 JSON Trace 文件，同时在配置了 LANGFUSE_PUBLIC_KEY/SECRET_KEY 且安装了 langfuse SDK 时自动双写上报。
"""

from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# 按模型家族/型号的每百万 Token 参考费率 (input_usd_per_1m, output_usd_per_1m)
# 注意：按最长前缀/子串优先匹配，覆盖主流 OpenAI / Anthropic / DeepSeek / Gemini / Qwen 模型
MODEL_PRICING_PER_1M_USD: tuple[tuple[str, tuple[float, float]], ...] = (
    ("mock", (0.0, 0.0)),
    ("deepseek-flash", (0.07, 0.28)),
    ("deepseek-reasoner", (0.55, 2.19)),
    ("deepseek-r1", (0.55, 2.19)),
    ("deepseek-v4-pro", (0.28, 1.10)),
    ("deepseek-chat", (0.27, 1.10)),
    ("deepseek", (0.27, 1.10)),
    ("k3.1-pro", (0.60, 2.50)),
    ("kimi", (0.60, 2.50)),
    ("moonshot", (0.60, 2.50)),
    ("gpt-4.1-nano", (0.10, 0.40)),
    ("gpt-4.1-mini", (0.40, 1.60)),
    ("gpt-4.1", (2.00, 8.00)),
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.00)),
    ("o3-mini", (1.10, 4.40)),
    ("o4-mini", (1.10, 4.40)),
    ("claude-3-5-haiku", (0.80, 4.00)),
    ("claude-haiku", (0.80, 4.00)),
    ("claude-sonnet-4", (3.00, 15.00)),
    ("claude-3-7-sonnet", (3.00, 15.00)),
    ("claude-3-5-sonnet", (3.00, 15.00)),
    ("claude-sonnet", (3.00, 15.00)),
    ("claude-opus", (15.00, 75.00)),
    ("gemini-2.5-flash", (0.15, 0.60)),
    ("gemini-2.0-flash", (0.10, 0.40)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("qwen-turbo", (0.05, 0.20)),
    ("qwen-flash", (0.05, 0.20)),
    ("qwen-plus", (0.40, 1.20)),
    ("qwen-max", (1.60, 6.40)),
)

DEFAULT_MODEL_RATE_PER_1M_USD: tuple[float, float] = (0.25, 1.00)


def resolve_model_rate_per_1m(model: str | None) -> tuple[float, float]:
    """解析指定模型的 (input_usd_per_1m, output_usd_per_1m) 费率，支持 MODEL_PRICING_JSON 覆盖。"""
    norm = (model or "unknown").strip().lower()
    raw_override = os.environ.get("MODEL_PRICING_JSON")
    if raw_override:
        try:
            overrides = json.loads(raw_override)
            if isinstance(overrides, dict):
                for key, pair in overrides.items():
                    if key.lower() in norm and isinstance(pair, (list, tuple)) and len(pair) == 2:
                        return float(pair[0]), float(pair[1])
        except (ValueError, TypeError):
            pass

    # 剥离 OpenRouter vendor/ 前缀做子串匹配
    short_name = norm.split("/", 1)[-1]
    for pattern, rate in MODEL_PRICING_PER_1M_USD:
        if pattern in short_name or pattern in norm:
            return rate
    return DEFAULT_MODEL_RATE_PER_1M_USD


def estimate_span_cost_usd(model: str | None, prompt_tokens: int, completion_tokens: int) -> float:
    in_rate, out_rate = resolve_model_rate_per_1m(model)
    return (prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000


@dataclass
class SpanRecord:
    span_id: str
    name: str
    kind: str  # "node" | "llm" | "mcp_tool" | "critic"
    start_ts: float
    end_ts: float
    duration_ms: float
    metadata: dict[str, Any] = field(default_factory=dict)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_prompt_tokens: int = 0
    estimated_cost_usd: float = 0.0


class ReviewTracer:
    """轻量全链路追踪器，内置按模型计费、异构共识率/分歧率统计与可选 Langfuse 适配器。"""

    def __init__(self, trace_name: str, metadata: dict[str, Any] | None = None) -> None:
        self.trace_id = uuid.uuid4().hex[:12]
        self.trace_name = trace_name
        self.metadata = metadata or {}
        self.started_at = time.perf_counter()
        self.spans: list[SpanRecord] = []
        self.parse_errors: int = 0

        # Phase 1: 异构仲裁与降级可观测指标
        self.dual_critic_total: int = 0
        self.dual_critic_agreed: int = 0
        self.tie_breaker_count: int = 0
        self.provider_fallback_count: int = 0
        self.fallback_events: list[dict[str, str]] = []
        self.degraded_models: list[str] = []

        # Phase 2: 静态前置拦截、双猎手并发与语义聚类统计
        self.static_direct_hits: int = 0
        self.static_clues_count: int = 0
        self.static_verified_hits: int = 0
        self.final_verified_total: int = 0
        self.dual_hunter_files_count: int = 0
        self.semantic_merged_count: int = 0
        self.available_scanners: list[str] = []

        # Phase 3: 持续增量审查、自动消警、人工豁免与熔断指标
        self.review_mode: str = "full"
        self.baseline_full_tokens: int = 0
        self.incremental_recheck_count: int = 0
        self.auto_resolved_count: int = 0
        self.dismissed_count: int = 0
        self.carried_over_count: int = 0
        self.fix_round: int = 0
        self.circuit_breaker_tripped: bool = False

        # Phase 4: 组织记忆（仓库规范/负样本抑制）与 4 大业务结果护栏指标
        self.repo_rules_loaded: list[str] = []
        self.negative_examples_hits: int = 0
        self.fp_suppressed_count: int = 0
        self.prev_open_count: int = 0
        self.cumulative_resolved_count: int = 0
        self.escaped_revert: bool = False
        self.adaptive_routing_adjustments: list[str] = []

        # v0.5 S0 观测指标（ARCHITECTURE.md §13.2：覆盖率、T4 降级、验证者驳回率与抽样审计池）
        self.v05_reviewed_files: list[str] = []
        self.v05_unreviewed_files: list[dict[str, str]] = []
        self.v05_concerns_run: list[str] = []
        self.v05_failed_concerns: list[str] = []
        self.v05_t4_downgraded_count: int = 0
        self.v05_t4_missing_evidence_count: int = 0
        self.v05_t4_missing_trigger_count: int = 0
        self.v05_verifier_total: int = 0
        self.v05_verifier_confirmed: int = 0
        self.v05_verifier_refuted: int = 0
        self.v05_verifier_uncertain: int = 0
        self.v05_verifier_errors: int = 0
        self.v05_rejected_audit_pool: list[dict[str, Any]] = []

        self._langfuse_client = self._init_langfuse()
        self._langfuse_trace = None
        if self._langfuse_client is not None:
            try:
                self._langfuse_trace = self._langfuse_client.trace(
                    id=self.trace_id,
                    name=self.trace_name,
                    metadata=self.metadata,
                )
            except Exception:
                self._langfuse_trace = None

    @staticmethod
    def _init_langfuse() -> Any | None:
        pub = os.environ.get("LANGFUSE_PUBLIC_KEY")
        sec = os.environ.get("LANGFUSE_SECRET_KEY")
        if not (pub and sec):
            return None
        try:
            from langfuse import Langfuse  # type: ignore[import-not-found]

            return Langfuse(
                public_key=pub,
                secret_key=sec,
                host=os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com"),
            )
        except Exception:
            return None

    @property
    def langfuse_enabled(self) -> bool:
        return self._langfuse_trace is not None

    def record_span(
        self,
        name: str,
        kind: str,
        start_ts: float,
        metadata: dict[str, Any] | None = None,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cached_prompt_tokens: int = 0,
    ) -> SpanRecord:
        end_ts = time.perf_counter()
        duration_ms = round((end_ts - start_ts) * 1000, 2)
        total_tokens = prompt_tokens + completion_tokens
        cached_tok = max(0, min(prompt_tokens, int(cached_prompt_tokens or 0)))
        meta = metadata or {}
        model_name = meta.get("model")
        span_cost = (
            round(estimate_span_cost_usd(model_name, prompt_tokens, completion_tokens), 8)
            if kind in ("llm", "critic")
            else 0.0
        )
        rec = SpanRecord(
            span_id=uuid.uuid4().hex[:8],
            name=name,
            kind=kind,
            start_ts=start_ts,
            end_ts=end_ts,
            duration_ms=duration_ms,
            metadata=meta,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cached_prompt_tokens=cached_tok,
            estimated_cost_usd=span_cost,
        )
        self.spans.append(rec)

        if self._langfuse_trace is not None:
            try:
                if kind in ("llm", "critic"):
                    self._langfuse_trace.generation(
                        name=name,
                        model=model_name,
                        metadata=meta,
                        usage={
                            "input": prompt_tokens,
                            "output": completion_tokens,
                            "total": total_tokens,
                        },
                    )
                else:
                    self._langfuse_trace.span(name=name, metadata=meta)
            except Exception:
                pass
        return rec

    def record_parse_error(self) -> None:
        self.parse_errors += 1

    def record_critic_vote(self, agreed: bool, used_tie_breaker: bool = False) -> None:
        """记录单条候选告警在双 Critic 仲裁中的一致性与 Tie-breaker 触发情况。"""
        self.dual_critic_total += 1
        if agreed:
            self.dual_critic_agreed += 1
        if used_tie_breaker:
            self.tie_breaker_count += 1

    def record_provider_fallback(
        self,
        role: str,
        failed_model: str,
        fallback_model: str,
        reason: str,
    ) -> None:
        self.provider_fallback_count += 1
        entry = f"{role}:{failed_model}->{fallback_model}({reason})"
        if entry not in self.degraded_models:
            self.degraded_models.append(entry)
        self.fallback_events.append(
            {
                "role": role,
                "failed_model": failed_model,
                "fallback_model": fallback_model,
                "reason": reason,
            }
        )

    def set_degraded_models(self, degraded: list[str]) -> None:
        for item in degraded:
            if item not in self.degraded_models:
                self.degraded_models.append(item)

    def record_static_preflight(
        self,
        direct_hits: int,
        clues_count: int,
        scanners: list[str] | None = None,
    ) -> None:
        self.static_direct_hits += max(0, int(direct_hits))
        self.static_clues_count += max(0, int(clues_count))
        for sc in scanners or []:
            if sc not in self.available_scanners:
                self.available_scanners.append(sc)

    def record_phase2_outcome(
        self,
        verified_findings: list[dict[str, Any]],
        dual_hunter_files: int = 0,
        semantic_merged: int = 0,
    ) -> None:
        self.final_verified_total = len(verified_findings)
        self.static_verified_hits = sum(
            1
            for f in verified_findings
            if f.get("deterministic") or "static_preflight" in (f.get("sources") or [])
        )
        self.dual_hunter_files_count = max(self.dual_hunter_files_count, int(dual_hunter_files))
        self.semantic_merged_count = max(self.semantic_merged_count, int(semantic_merged))

    def record_phase3_lifecycle(
        self,
        *,
        review_mode: str,
        baseline_full_tokens: int = 0,
        incremental_rechecks: int = 0,
        auto_resolved: int = 0,
        dismissed: int = 0,
        carried_over: int = 0,
        fix_round: int = 0,
        circuit_breaker_tripped: bool = False,
        prev_open_count: int = 0,
        cumulative_resolved: int = 0,
        escaped_revert: bool = False,
    ) -> None:
        self.review_mode = review_mode
        self.baseline_full_tokens = max(0, int(baseline_full_tokens))
        self.incremental_recheck_count = max(0, int(incremental_rechecks))
        self.auto_resolved_count = max(0, int(auto_resolved))
        self.dismissed_count = max(0, int(dismissed))
        self.carried_over_count = max(0, int(carried_over))
        self.fix_round = max(0, int(fix_round))
        self.circuit_breaker_tripped = bool(circuit_breaker_tripped)
        self.prev_open_count = max(0, int(prev_open_count))
        self.cumulative_resolved_count = max(int(cumulative_resolved), self.auto_resolved_count)
        self.escaped_revert = bool(escaped_revert)

    def record_phase4_memory(
        self,
        *,
        repo_rules: list[str] | tuple[str, ...] | None = None,
        negative_hits: int = 0,
        fp_suppressed: int = 0,
        adaptive_adjustments: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        """记录单次审查加载的仓库级规范文件、Critic 负样本召回数与误报抑制数。"""
        for rp in repo_rules or ():
            if rp and rp not in self.repo_rules_loaded:
                self.repo_rules_loaded.append(str(rp))
        self.negative_examples_hits += max(0, int(negative_hits))
        self.fp_suppressed_count += max(0, int(fp_suppressed))
        for adj in adaptive_adjustments or ():
            if adj and adj not in self.adaptive_routing_adjustments:
                self.adaptive_routing_adjustments.append(str(adj))

    def record_v05_coverage(
        self,
        *,
        reviewed_files: list[str] | tuple[str, ...],
        unreviewed_files: list[dict[str, str]] | tuple[dict[str, str], ...],
        concerns_run: list[str] | tuple[str, ...] = (),
        failed_concerns: list[str] | tuple[str, ...] = (),
    ) -> None:
        self.v05_reviewed_files = list(reviewed_files)
        self.v05_unreviewed_files = [dict(x) for x in unreviewed_files]
        self.v05_concerns_run = list(concerns_run)
        self.v05_failed_concerns = list(failed_concerns)

    def record_v05_t4_downgrade(
        self,
        candidate: dict[str, Any],
        reason: str,
    ) -> None:
        self.v05_t4_downgraded_count += 1
        if "evidence" in reason:
            self.v05_t4_missing_evidence_count += 1
        if "trigger_scenario" in reason:
            self.v05_t4_missing_trigger_count += 1
        self.v05_rejected_audit_pool.append(
            {
                "audit_reason": f"t4_downgrade:{reason}",
                "run_local_id": candidate.get("run_local_id", ""),
                "concern": candidate.get("concern", ""),
                "file": candidate.get("file", ""),
                "line_range": candidate.get("line_range", []),
                "symbol": candidate.get("symbol", ""),
                "claim": candidate.get("claim", ""),
                "trigger_scenario": candidate.get("trigger_scenario", ""),
                "evidence": candidate.get("evidence", []),
                "severity": candidate.get("severity", ""),
            }
        )

    def record_v05_verification(
        self,
        candidate: dict[str, Any],
        verdict: str,
        rationale: str = "",
        *,
        error: str | None = None,
    ) -> None:
        if error:
            self.v05_verifier_errors += 1
            return
        self.v05_verifier_total += 1
        norm = str(verdict or "uncertain").strip().lower()
        if norm == "confirmed":
            self.v05_verifier_confirmed += 1
        elif norm == "refuted":
            self.v05_verifier_refuted += 1
            self.v05_rejected_audit_pool.append(
                {
                    "audit_reason": "verifier_refuted",
                    "run_local_id": candidate.get("run_local_id", ""),
                    "concern": candidate.get("concern", ""),
                    "file": candidate.get("file", ""),
                    "line_range": candidate.get("line_range", []),
                    "symbol": candidate.get("symbol", ""),
                    "claim": candidate.get("claim", ""),
                    "trigger_scenario": candidate.get("trigger_scenario", ""),
                    "evidence": candidate.get("evidence", []),
                    "severity": candidate.get("severity", ""),
                    "verifier_rationale": rationale,
                }
            )
        else:
            self.v05_verifier_uncertain += 1

    @property
    def v05_coverage_ratio(self) -> float:
        total = len(self.v05_reviewed_files) + len(self.v05_unreviewed_files)
        if total <= 0:
            return 1.0
        return round(len(self.v05_reviewed_files) / total, 4)

    @property
    def v05_verifier_refutation_rate(self) -> float:
        if self.v05_verifier_total <= 0:
            return 0.0
        return round(self.v05_verifier_refuted / self.v05_verifier_total, 4)

    @property
    def v05_verifier_uncertain_rate(self) -> float:
        if self.v05_verifier_total <= 0:
            return 0.0
        return round(self.v05_verifier_uncertain / self.v05_verifier_total, 4)

    @property
    def cached_prompt_tokens(self) -> int:
        return sum(s.cached_prompt_tokens for s in self.spans if s.kind in ("llm", "critic"))

    @property
    def prefix_cache_hit_rate(self) -> float:
        prompt_total = sum(s.prompt_tokens for s in self.spans if s.kind in ("llm", "critic"))
        if prompt_total <= 0:
            return 0.0
        return round(self.cached_prompt_tokens / prompt_total, 4)

    @property
    def finding_acceptance_rate(self) -> float:
        """Phase 4.3 业务护栏：告警被代码提交实际修复的比例。"""
        resolved = max(self.cumulative_resolved_count, self.auto_resolved_count)
        total_tracked = resolved + self.dismissed_count + self.final_verified_total
        if total_tracked <= 0:
            return 0.0
        return round(min(1.0, resolved / total_tracked), 4)

    @property
    def fp_dismiss_rate(self) -> float:
        """Phase 4.3 业务护栏：告警被开发者标记误报（/dismiss）的比例。"""
        resolved = max(self.cumulative_resolved_count, self.auto_resolved_count)
        total_tracked = resolved + self.dismissed_count + self.final_verified_total
        if total_tracked <= 0:
            return 0.0
        return round(min(1.0, self.dismissed_count / total_tracked), 4)

    @property
    def auto_resolved_rate(self) -> float:
        """Phase 4.3 业务护栏：增量提交中遗留告警被自动确认修复消警的比例。"""
        denom = self.prev_open_count
        if denom <= 0:
            denom = self.auto_resolved_count + self.carried_over_count
        if denom <= 0:
            return 0.0
        return round(min(1.0, self.auto_resolved_count / denom), 4)

    @property
    def escaped_revert_rate(self) -> float:
        """Phase 4.3 业务护栏：单次审查维度是否发生放行后 Revert（多 PR 聚合趋势见 aggregate_guardrail_metrics）。"""
        return 1.0 if self.escaped_revert else 0.0

    @property
    def total_llm_tokens(self) -> int:
        return sum(s.total_tokens for s in self.spans if s.kind in ("llm", "critic"))

    @property
    def incremental_token_savings_ratio(self) -> float:
        """计算增量审查相对首轮全量审查的 Token 节省比例（0.0 ~ 1.0）。"""
        if self.review_mode not in ("incremental", "same_sha_recheck") or self.baseline_full_tokens <= 0:
            return 0.0
        saved = self.baseline_full_tokens - self.total_llm_tokens
        return round(max(0.0, min(1.0, saved / self.baseline_full_tokens)), 4)

    @property
    def static_interception_rate(self) -> float:
        if self.final_verified_total <= 0:
            return 0.0
        return round(self.static_verified_hits / self.final_verified_total, 4)

    @property
    def model_agreement_rate(self) -> float:
        if self.dual_critic_total == 0:
            return 1.0
        return round(self.dual_critic_agreed / self.dual_critic_total, 4)

    @property
    def tie_breaker_rate(self) -> float:
        if self.dual_critic_total == 0:
            return 0.0
        return round(self.tie_breaker_count / self.dual_critic_total, 4)

    def summary(self) -> dict[str, Any]:
        total_duration_ms = round((time.perf_counter() - self.started_at) * 1000, 2)
        llm_spans = [s for s in self.spans if s.kind in ("llm", "critic")]
        mcp_spans = [s for s in self.spans if s.kind == "mcp_tool"]
        prompt_tokens = sum(s.prompt_tokens for s in llm_spans)
        completion_tokens = sum(s.completion_tokens for s in llm_spans)
        total_tokens = prompt_tokens + completion_tokens

        cost_by_model: dict[str, dict[str, Any]] = {}
        total_cost = 0.0
        for sp in llm_spans:
            m = str(sp.metadata.get("model") or "unknown")
            bucket = cost_by_model.setdefault(
                m,
                {
                    "calls": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "estimated_cost_usd": 0.0,
                },
            )
            bucket["calls"] += 1
            bucket["prompt_tokens"] += sp.prompt_tokens
            bucket["completion_tokens"] += sp.completion_tokens
            bucket["total_tokens"] += sp.total_tokens
            sp_cost = estimate_span_cost_usd(m, sp.prompt_tokens, sp.completion_tokens)
            bucket["estimated_cost_usd"] = round(bucket["estimated_cost_usd"] + sp_cost, 6)
            total_cost += sp_cost

        return {
            "trace_id": self.trace_id,
            "trace_name": self.trace_name,
            "langfuse_enabled": self.langfuse_enabled,
            "total_duration_ms": total_duration_ms,
            "llm_calls": len(llm_spans),
            "mcp_tool_calls": len(mcp_spans),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
            "cached_prompt_tokens": self.cached_prompt_tokens,
            "prefix_cache_hit_rate": self.prefix_cache_hit_rate,
            "estimated_cost_usd": round(total_cost, 6),
            "cost_by_model": cost_by_model,
            "parse_errors": self.parse_errors,
            "dual_critic_total": self.dual_critic_total,
            "dual_critic_agreed": self.dual_critic_agreed,
            "model_agreement_rate": self.model_agreement_rate,
            "tie_breaker_rate": self.tie_breaker_rate,
            "provider_fallback_count": self.provider_fallback_count,
            "degraded_models": list(self.degraded_models),
            "static_direct_hits": self.static_direct_hits,
            "static_clues_count": self.static_clues_count,
            "static_verified_hits": self.static_verified_hits,
            "final_verified_total": self.final_verified_total,
            "static_interception_rate": self.static_interception_rate,
            "available_scanners": list(self.available_scanners),
            "dual_hunter_files_count": self.dual_hunter_files_count,
            "semantic_merged_count": self.semantic_merged_count,
            "review_mode": self.review_mode,
            "baseline_full_tokens": self.baseline_full_tokens,
            "incremental_token_savings_ratio": self.incremental_token_savings_ratio,
            "incremental_recheck_count": self.incremental_recheck_count,
            "auto_resolved_count": self.auto_resolved_count,
            "dismissed_count": self.dismissed_count,
            "carried_over_count": self.carried_over_count,
            "cumulative_resolved_count": self.cumulative_resolved_count,
            "fix_round": self.fix_round,
            "circuit_breaker_tripped": self.circuit_breaker_tripped,
            "repo_rules_loaded": list(self.repo_rules_loaded),
            "negative_examples_hits": self.negative_examples_hits,
            "fp_suppressed_count": self.fp_suppressed_count,
            "adaptive_routing_adjustments": list(self.adaptive_routing_adjustments),
            "finding_acceptance_rate": self.finding_acceptance_rate,
            "fp_dismiss_rate": self.fp_dismiss_rate,
            "auto_resolved_rate": self.auto_resolved_rate,
            "escaped_revert_rate": self.escaped_revert_rate,
            "v05_coverage_ratio": self.v05_coverage_ratio,
            "v05_reviewed_files_count": len(self.v05_reviewed_files),
            "v05_unreviewed_files_count": len(self.v05_unreviewed_files),
            "v05_concerns_run": list(self.v05_concerns_run),
            "v05_failed_concerns": list(self.v05_failed_concerns),
            "v05_t4_downgraded_count": self.v05_t4_downgraded_count,
            "v05_t4_missing_evidence_count": self.v05_t4_missing_evidence_count,
            "v05_t4_missing_trigger_count": self.v05_t4_missing_trigger_count,
            "v05_verifier_total": self.v05_verifier_total,
            "v05_verifier_confirmed": self.v05_verifier_confirmed,
            "v05_verifier_refuted": self.v05_verifier_refuted,
            "v05_verifier_uncertain": self.v05_verifier_uncertain,
            "v05_verifier_errors": self.v05_verifier_errors,
            "v05_verifier_refutation_rate": self.v05_verifier_refutation_rate,
            "v05_verifier_uncertain_rate": self.v05_verifier_uncertain_rate,
            "v05_rejected_audit_pool_count": len(self.v05_rejected_audit_pool),
        }

    def save(self, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        sum_dict = self.summary()
        payload = {
            "summary": sum_dict,
            "metadata": {
                "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                **self.metadata,
            },
            "fallback_events": self.fallback_events,
            "v05_rejected_audit_pool": self.v05_rejected_audit_pool,
            "spans": [asdict(s) for s in self.spans],
        }
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        if self._langfuse_client is not None:
            try:
                if self._langfuse_trace is not None:
                    for metric_key in (
                        "finding_acceptance_rate",
                        "fp_dismiss_rate",
                        "auto_resolved_rate",
                        "escaped_revert_rate",
                        "model_agreement_rate",
                    ):
                        self._langfuse_trace.score(name=metric_key, value=float(sum_dict.get(metric_key, 0.0)))
                self._langfuse_client.flush()
            except Exception:
                pass
        return output_path


# ===========================================================================
# Phase 4.3：跨 PR 业务护栏聚合器与周度观测趋势看板（Weekly Guardrail Dashboard）
# ===========================================================================
GENERIC_SOURCE_ROOTS: frozenset[str] = frozenset(
    {"src", "app", "lib", "pkg", "packages", "services", "modules", "internal", "cmd", "include"}
)


def extract_hotspot_module_prefix(file_path: str) -> str:
    """
    提取模块级路径前缀用于 Revert 热点统计，避免 `src/`、`app/` 等泛化源码根在单次 Revert 后将全仓升级为 L2。
    """
    norm = str(file_path or "").replace("\\", "/").strip()
    while norm.startswith("./") or norm.startswith("/"):
        norm = norm[2:] if norm.startswith("./") else norm[1:]
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return ""
    if len(parts) == 1:
        return "" if parts[0].lower() in GENERIC_SOURCE_ROOTS else parts[0]
    if parts[0].lower() in GENERIC_SOURCE_ROOTS:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _iso_week_bucket(iso_ts: str | None, fallback_epoch: float | None = None) -> str:
    import datetime as dt

    if iso_ts:
        try:
            cleaned = str(iso_ts).strip().replace("Z", "+00:00")
            parsed = dt.datetime.fromisoformat(cleaned)
            iso_y, iso_w, _ = parsed.isocalendar()
            return f"{iso_y}-W{iso_w:02d}"
        except ValueError:
            pass
    if fallback_epoch is not None:
        parsed_ep = dt.datetime.fromtimestamp(fallback_epoch, tz=dt.timezone.utc)
        iso_y, iso_w, _ = parsed_ep.isocalendar()
        return f"{iso_y}-W{iso_w:02d}"
    now = dt.datetime.now(dt.timezone.utc)
    iso_y, iso_w, _ = now.isocalendar()
    return f"{iso_y}-W{iso_w:02d}"


def _read_jsonl_safe(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not ln.strip():
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                rows.append(obj)
        except json.JSONDecodeError:
            continue
    return rows


def aggregate_guardrail_metrics(
    *,
    traces_dir: str | Path | None = None,
    feedback_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    聚合本地 Trace 轨迹与线上终态反馈（`pr_outcomes.jsonl` / `dismissed_findings.jsonl` / `revert_events.jsonl`），
    输出 Phase 4 核心业务结果护栏指标、分周趋势、分模型采纳率榜单及高 Revert 风险路径热点。
    """
    t_dir = Path(traces_dir) if traces_dir else None
    f_dir = Path(feedback_dir) if feedback_dir else None

    pr_outcomes = _read_jsonl_safe(f_dir / "pr_outcomes.jsonl") if f_dir else []
    dismiss_file = (f_dir / "dismissed_findings.jsonl") if f_dir else None
    dismiss_logs = _read_jsonl_safe(dismiss_file) if dismiss_file else []
    dismiss_mtime = dismiss_file.stat().st_mtime if (dismiss_file and dismiss_file.is_file()) else None
    revert_logs = _read_jsonl_safe(f_dir / "revert_events.jsonl") if f_dir else []

    trace_records: list[tuple[str, dict[str, Any], dict[str, Any], float]] = []
    if t_dir and t_dir.is_dir():
        for tf in sorted(t_dir.glob("trace_*.json")):
            try:
                raw = json.loads(tf.read_text(encoding="utf-8"))
                summ = raw.get("summary") or {}
                meta = raw.get("metadata") or {}
                if meta.get("is_test_trace") or str(summ.get("trace_name") or "").startswith(("test", "eval:")):
                    continue
                mtime = tf.stat().st_mtime
                wk = _iso_week_bucket(meta.get("recorded_at"), fallback_epoch=mtime)
                trace_records.append((wk, summ, meta, mtime))
            except (OSError, json.JSONDecodeError):
                continue

    # 1. 计算 4 大核心业务护栏分子/分母（优先使用准确的 PR 终态账本，辅以增量 Trace 兜底）
    period_buckets: dict[str, dict[str, float]] = {}

    def _ensure_bucket(wk: str) -> dict[str, float]:
        return period_buckets.setdefault(
            wk,
            {
                "prs": 0.0,
                "passed_merged_prs": 0.0,
                "escaped_revert_prs": 0.0,
                "accepted_fixed": 0.0,
                "dismissed_fp": 0.0,
                "unfixed_open": 0.0,
                "auto_resolved": 0.0,
                "followup_candidates": 0.0,
                "tokens_sum": 0.0,
                "cost_sum": 0.0,
                "traces_cnt": 0.0,
            },
        )

    model_perf: dict[str, dict[str, Any]] = {}
    path_revert_counts: dict[str, dict[str, int]] = {}

    accounted_dismiss_prs: set[int] = set()
    for out in pr_outcomes:
        if out.get("is_revert_pr") or out.get("was_reviewed") is False:
            continue
        wk = _iso_week_bucket(out.get("merged_at") or out.get("recorded_at"))
        b = _ensure_bucket(wk)
        b["prs"] += 1
        acc = int(out.get("accepted_fixed_count", 0) or 0)
        dis = int(out.get("dismissed_fp_count", 0) or 0)
        if dis > 0 and out.get("pr_number") is not None:
            try:
                accounted_dismiss_prs.add(int(out["pr_number"]))
            except (TypeError, ValueError):
                pass
        unf = int(out.get("unfixed_open_count", 0) or 0)
        auto_r = int(out.get("auto_resolved_count", acc) or 0)
        b["accepted_fixed"] += acc
        b["dismissed_fp"] += dis
        b["unfixed_open"] += unf
        b["auto_resolved"] += auto_r
        b["followup_candidates"] += auto_r + unf

        merged_passed = bool(out.get("merged", True) and out.get("review_passed", unf == 0))
        escaped = bool(out.get("escaped_revert", False))
        if merged_passed:
            b["passed_merged_prs"] += 1
            if escaped:
                b["escaped_revert_prs"] += 1

        seen_out_prefixes: set[str] = set()
        for fp in out.get("touched_files") or []:
            prefix = extract_hotspot_module_prefix(str(fp))
            if prefix and prefix not in seen_out_prefixes:
                seen_out_prefixes.add(prefix)
                p_stat = path_revert_counts.setdefault(prefix, {"total_prs": 0, "reverted_prs": 0})
                p_stat["total_prs"] += 1
                if escaped:
                    p_stat["reverted_prs"] += 1

        for m_name, m_counts in (out.get("by_model") or {}).items():
            if not isinstance(m_counts, dict):
                continue
            mp = model_perf.setdefault(str(m_name), {"accepted": 0, "dismissed": 0, "unfixed": 0})
            mp["accepted"] += int(m_counts.get("accepted", 0) or 0)
            mp["dismissed"] += int(m_counts.get("dismissed", 0) or 0)
            mp["unfixed"] += int(m_counts.get("unfixed", 0) or 0)

    # 补充独立采集到的 Revert 事件热点目录（若尚未体现在 pr_outcomes 中）
    recorded_revert_prs = {
        int(o.get("pr_number") or -1)
        for o in pr_outcomes
        if o.get("escaped_revert") and not o.get("is_revert_pr") and o.get("was_reviewed") is not False
    }
    for rev in revert_logs:
        rev_pr = int(rev.get("pr_number") or 0)
        if rev_pr and rev_pr in recorded_revert_prs:
            continue
        wk = _iso_week_bucket(rev.get("revert_date"))
        b = _ensure_bucket(wk)
        b["escaped_revert_prs"] += 1
        b["passed_merged_prs"] = max(b["passed_merged_prs"], b["escaped_revert_prs"])
        seen_rev_prefixes: set[str] = set()
        for fp in rev.get("changed_files") or []:
            prefix = extract_hotspot_module_prefix(str(fp))
            if prefix and prefix not in seen_rev_prefixes:
                seen_rev_prefixes.add(prefix)
                p_stat = path_revert_counts.setdefault(prefix, {"total_prs": 0, "reverted_prs": 0})
                p_stat["reverted_prs"] += 1
                p_stat["total_prs"] = max(p_stat["total_prs"], p_stat["reverted_prs"])

    # 合并 Trace 层的工程开销指标；当尚无 pr_outcomes 时按 PR/Repo 会话聚合生命周期计数兜底
    use_trace_lifecycle_fallback = len(pr_outcomes) == 0
    trace_sessions: dict[tuple[str, str], list[tuple[float, str, int, str, dict[str, Any], dict[str, Any]]]] = {}
    for idx, (wk, summ, meta, mtime) in enumerate(trace_records):
        b = _ensure_bucket(wk)
        b["traces_cnt"] += 1
        b["tokens_sum"] += float(summ.get("total_tokens", 0) or 0)
        b["cost_sum"] += float(summ.get("estimated_cost_usd", 0.0) or 0.0)
        if use_trace_lifecycle_fallback:
            sess_key = (
                str(meta.get("repo") or ""),
                str(meta.get("pr") or meta.get("base") or summ.get("trace_id") or f"trace_{idx}"),
            )
            trace_sessions.setdefault(sess_key, []).append(
                (mtime, str(meta.get("recorded_at") or ""), idx, wk, summ, meta)
            )

    if use_trace_lifecycle_fallback:
        for sess_items in trace_sessions.values():
            ordered = sorted(sess_items, key=lambda item: (item[0], item[1], item[2]))
            sum_ar = sum(int(r_summ.get("auto_resolved_count", 0) or 0) for _, _, _, _, r_summ, _ in ordered)
            max_cum_ar = max(
                (int(r_summ.get("cumulative_resolved_count", 0) or 0) for _, _, _, _, r_summ, _ in ordered),
                default=0,
            )
            ar = max(sum_ar, max_cum_ar)
            _, _, _, latest_wk, latest_summ, latest_meta = ordered[-1]
            ds = int(latest_summ.get("dismissed_count", 0) or 0)
            if ds > 0 and latest_meta.get("pr") is not None:
                try:
                    accounted_dismiss_prs.add(int(latest_meta["pr"]))
                except (TypeError, ValueError):
                    pass
            co = int(latest_summ.get("carried_over_count", 0) or 0)
            fv = int(latest_summ.get("final_verified_total", 0) or 0)
            sb = _ensure_bucket(latest_wk)
            sb["accepted_fixed"] += ar
            sb["dismissed_fp"] += ds
            sb["unfixed_open"] += fv
            sb["auto_resolved"] += ar
            sb["followup_candidates"] += ar + co
            sb["prs"] += 1
            if fv == 0:
                sb["passed_merged_prs"] += 1

    # 若 dismissed_findings.jsonl 条目多于当前分周累计值（如纯本地 CLI `--dismiss` 或缺失终态记录的 PR），
    # 在汇总与生成趋势前先将差额按各自的 dismissed_at 周桶归入 period_buckets，确保全局与分周趋势严格一致
    bucket_dis_sum = int(round(sum(b["dismissed_fp"] for b in period_buckets.values())))
    if len(dismiss_logs) > bucket_dis_sum:
        delta_dis = len(dismiss_logs) - bucket_dis_sum
        unattributed_dis: list[dict[str, Any]] = []
        attributed_dis: list[dict[str, Any]] = []
        for d in dismiss_logs:
            d_pr = None
            if d.get("pr_number") is not None:
                try:
                    d_pr = int(d["pr_number"])
                except (TypeError, ValueError):
                    d_pr = None
            if d_pr is None or d_pr not in accounted_dismiss_prs:
                unattributed_dis.append(d)
            else:
                attributed_dis.append(d)
        selected_dis = (unattributed_dis + attributed_dis[-delta_dis:])[:delta_dis]
        for d in selected_dis:
            d_wk = _iso_week_bucket(d.get("dismissed_at") or d.get("recorded_at"), fallback_epoch=dismiss_mtime)
            _ensure_bucket(d_wk)["dismissed_fp"] += 1

    total_acc = sum(b["accepted_fixed"] for b in period_buckets.values())
    total_dis = sum(b["dismissed_fp"] for b in period_buckets.values())
    total_unf = sum(b["unfixed_open"] for b in period_buckets.values())
    total_tracked = total_acc + total_dis + total_unf

    total_auto_res = sum(b["auto_resolved"] for b in period_buckets.values())
    total_followup_cand = sum(b["followup_candidates"] for b in period_buckets.values())
    total_passed_prs = sum(b["passed_merged_prs"] for b in period_buckets.values())
    total_escaped_prs = sum(b["escaped_revert_prs"] for b in period_buckets.values())

    finding_acceptance_rate = round(total_acc / total_tracked, 4) if total_tracked > 0 else 0.0
    terminal_acceptance_rate = round(total_acc / (total_acc + total_dis), 4) if (total_acc + total_dis) > 0 else 0.0
    fp_dismiss_rate = round(total_dis / total_tracked, 4) if total_tracked > 0 else 0.0
    auto_resolved_rate = round(min(1.0, total_auto_res / total_followup_cand), 4) if total_followup_cand > 0 else 0.0
    escaped_revert_rate = round(min(1.0, total_escaped_prs / total_passed_prs), 4) if total_passed_prs > 0 else 0.0

    # 分周趋势明细
    trend_by_period: list[dict[str, Any]] = []
    for wk in sorted(period_buckets.keys()):
        b = period_buckets[wk]
        w_tracked = b["accepted_fixed"] + b["dismissed_fp"] + b["unfixed_open"]
        w_acc_rate = round(b["accepted_fixed"] / w_tracked, 4) if w_tracked > 0 else 0.0
        w_fp_rate = round(b["dismissed_fp"] / w_tracked, 4) if w_tracked > 0 else 0.0
        w_ar_rate = (
            round(min(1.0, b["auto_resolved"] / b["followup_candidates"]), 4)
            if b["followup_candidates"] > 0
            else 0.0
        )
        w_rev_rate = (
            round(min(1.0, b["escaped_revert_prs"] / b["passed_merged_prs"]), 4)
            if b["passed_merged_prs"] > 0
            else 0.0
        )
        t_cnt = max(1.0, b["traces_cnt"])
        trend_by_period.append(
            {
                "period": wk,
                "prs": int(b["prs"]),
                "traces": int(b["traces_cnt"]),
                "finding_acceptance_rate": w_acc_rate,
                "fp_dismiss_rate": w_fp_rate,
                "auto_resolved_rate": w_ar_rate,
                "escaped_revert_rate": w_rev_rate,
                "avg_tokens": round(b["tokens_sum"] / t_cnt, 1) if b["traces_cnt"] > 0 else 0.0,
                "avg_cost_usd": round(b["cost_sum"] / t_cnt, 6) if b["traces_cnt"] > 0 else 0.0,
            }
        )

    # 分模型采纳率与质量得分榜单
    model_leaderboard: dict[str, dict[str, Any]] = {}
    for m_name, mp in sorted(model_perf.items()):
        m_tot = mp["accepted"] + mp["dismissed"] + mp["unfixed"]
        if m_tot <= 0:
            continue
        acc_r = round(mp["accepted"] / m_tot, 4)
        fp_r = round(mp["dismissed"] / m_tot, 4)
        q_score = round(acc_r - 0.5 * fp_r, 4)
        model_leaderboard[m_name] = {
            **mp,
            "total": m_tot,
            "finding_acceptance_rate": acc_r,
            "fp_dismiss_rate": fp_r,
            "quality_score": q_score,
        }

    # 路径 Revert 热点排行
    hotspot_paths: list[dict[str, Any]] = []
    for prefix, ps in sorted(path_revert_counts.items(), key=lambda kv: (-kv[1]["reverted_prs"], kv[0])):
        tot_p = max(1, ps["total_prs"])
        hotspot_paths.append(
            {
                "path_prefix": prefix,
                "reverted_prs": ps["reverted_prs"],
                "total_prs": ps["total_prs"],
                "revert_rate": round(ps["reverted_prs"] / tot_p, 4),
            }
        )

    return {
        "total_traces": len(trace_records),
        "total_pr_outcomes": len(pr_outcomes),
        "total_tracked_findings": int(total_tracked),
        "accepted_fixed_count": int(total_acc),
        "dismissed_fp_count": int(total_dis),
        "auto_resolved_count": int(total_auto_res),
        "passed_merged_prs": int(total_passed_prs),
        "escaped_revert_prs": int(total_escaped_prs),
        "finding_acceptance_rate": finding_acceptance_rate,
        "terminal_acceptance_rate": terminal_acceptance_rate,
        "fp_dismiss_rate": fp_dismiss_rate,
        "auto_resolved_rate": auto_resolved_rate,
        "escaped_revert_rate": escaped_revert_rate,
        "trend_by_period": trend_by_period,
        "model_performance": model_leaderboard,
        "path_revert_hotspots": hotspot_paths,
    }


def render_guardrail_weekly_report(metrics: dict[str, Any]) -> str:
    """渲染 Phase 4 研发效能业务护栏周度观测看板 Markdown。"""
    pct = lambda v: f"{float(v) * 100:.1f}%"  # noqa: E731
    acc = float(metrics.get("finding_acceptance_rate", 0.0))
    fp_r = float(metrics.get("fp_dismiss_rate", 0.0))
    ar_r = float(metrics.get("auto_resolved_rate", 0.0))
    rev_r = float(metrics.get("escaped_revert_rate", 0.0))

    lines = [
        "# AI Code Review Agent — 业务护栏可观测性周报（Guardrail Dashboard）",
        "",
        f"- **统计样本范围**：PR 终态记录 `{metrics.get('total_pr_outcomes', 0)}` 个 · 本地审查 Trace `{metrics.get('total_traces', 0)}` 条 · 累计追踪告警 `{metrics.get('total_tracked_findings', 0)}` 条",
        "",
        "## 1. 四大核心业务结果护栏指标（Business Guardrail KPIs）",
        "",
        "| 指标名称 | 字段标识 | 当前值 | 护栏目标 (SLO) | 状态 |",
        "| :--- | :--- | :---: | :---: | :---: |",
        f"| **告警采纳修复率** | `finding_acceptance_rate` | **`{pct(acc)}`** | `>= 70.0%` | {'🟢 达标' if acc >= 0.70 or metrics.get('total_tracked_findings', 0) == 0 else '🟡 关注'} |",
        f"| **开发者误报豁免率** | `fp_dismiss_rate` | **`{pct(fp_r)}`** | `<= 15.0%` | {'🟢 达标' if fp_r <= 0.15 else '🔴 偏高（建议运行飞轮沉淀负样本）'} |",
        f"| **增量提交自动消警率** | `auto_resolved_rate` | **`{pct(ar_r)}`** | `>= 60.0%` | {'🟢 达标' if ar_r >= 0.60 or metrics.get('auto_resolved_count', 0) == 0 else '🟡 关注'} |",
        f"| **审查放行逃逸 Revert 率** | `escaped_revert_rate` | **`{pct(rev_r)}`** | `<= 2.0%` | {'🟢 达标' if rev_r <= 0.02 else '🔴 超限（已触发 L2 风险阈值收紧）'} |",
        "",
        "## 2. 分周期核心护栏指标趋势（Weekly Trend）",
        "",
        "| 周期 (ISO Week) | PR 数 | Trace 数 | 采纳率 (`acceptance`) | 误报率 (`fp_dismiss`) | 自动消警率 (`auto_resolved`) | 逃逸回滚率 (`escaped_revert`) | 平均 Token/次 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    trends = metrics.get("trend_by_period") or []
    if not trends:
        lines.append("| - | 0 | 0 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0 |")
    else:
        for row in trends:
            lines.append(
                f"| `{row['period']}` | {row['prs']} | {row['traces']} | "
                f"**{pct(row['finding_acceptance_rate'])}** | {pct(row['fp_dismiss_rate'])} | "
                f"{pct(row['auto_resolved_rate'])} | {pct(row['escaped_revert_rate'])} | {row['avg_tokens']} |"
            )

    model_perf = metrics.get("model_performance") or {}
    if model_perf:
        lines.extend(
            [
                "",
                "## 3. 分模型采纳率与误报率排行榜（供 ModelRouter 自适应调优）",
                "",
                "| 模型标识 | 累计告警 | 采纳修复 | 误报 `/dismiss` | 采纳率 | 误报率 | 综合质量分 |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for m_name, mp in sorted(model_perf.items(), key=lambda kv: -kv[1]["quality_score"]):
            lines.append(
                f"| `{m_name}` | {mp['total']} | {mp['accepted']} | {mp['dismissed']} | "
                f"**{pct(mp['finding_acceptance_rate'])}** | {pct(mp['fp_dismiss_rate'])} | `{mp['quality_score']:+.3f}` |"
            )

    hotspots = [h for h in (metrics.get("path_revert_hotspots") or []) if h.get("reverted_prs", 0) > 0]
    if hotspots:
        lines.extend(
            [
                "",
                "## 4. 逃逸 Revert 路径热点（供 RiskClassifier 自动晋升 L2 敏感路径）",
                "",
                "| 路径前缀 | 逃逸 Revert PR 数 | 涉及总 PR 数 | 模块 Revert 率 |",
                "| :--- | :---: | :---: | :---: |",
            ]
        )
        for h in hotspots:
            raw_pref = str(h["path_prefix"]).rstrip("/")
            disp_pref = f"{raw_pref}/" if "." not in raw_pref else raw_pref
            lines.append(
                f"| `{disp_pref}` | **{h['reverted_prs']}** | {h['total_prs']} | `{pct(h['revert_rate'])}` |"
            )

    return "\n".join(lines) + "\n"


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="生成 AI Code Review 业务护栏可观测性周报")
    parser.add_argument("--traces-dir", default="traces", help="本地 Trace JSON 目录")
    parser.add_argument("--feedback-dir", default="feedback", help="终态反馈 JSONL 目录")
    parser.add_argument("--output-md", default=None, help="输出周报 Markdown 路径")
    parser.add_argument("--output-json", default=None, help="输出聚合指标 JSON 路径")
    args = parser.parse_args()

    metrics = aggregate_guardrail_metrics(traces_dir=args.traces_dir, feedback_dir=args.feedback_dir)
    md = render_guardrail_weekly_report(metrics)
    print(md)
    if args.output_md:
        out_p = Path(args.output_md)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
    if args.output_json:
        out_j = Path(args.output_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
