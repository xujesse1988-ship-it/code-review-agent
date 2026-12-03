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
    ) -> SpanRecord:
        end_ts = time.perf_counter()
        duration_ms = round((end_ts - start_ts) * 1000, 2)
        total_tokens = prompt_tokens + completion_tokens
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
        }

    def save(self, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summary(),
            "metadata": self.metadata,
            "fallback_events": self.fallback_events,
            "spans": [asdict(s) for s in self.spans],
        }
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        if self._langfuse_client is not None:
            try:
                self._langfuse_client.flush()
            except Exception:
                pass
        return output_path
