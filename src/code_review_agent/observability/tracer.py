"""
全链路可观测性追踪器（Local Structured Trace + 可选 Langfuse 上报）

记录每次 PR 审查的完整 Span 轨迹：
- 节点耗时（collect_diff / triage_files / review_file / verifier）
- 每次 LLM 调用的模型名、prompt_tokens、completion_tokens、latency_ms、是否发生 JSON 解析异常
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


class ReviewTracer:
    """轻量全链路追踪器，内置 Token/延迟聚合统计与可选 Langfuse 适配器。"""

    def __init__(self, trace_name: str, metadata: dict[str, Any] | None = None) -> None:
        self.trace_id = uuid.uuid4().hex[:12]
        self.trace_name = trace_name
        self.metadata = metadata or {}
        self.started_at = time.perf_counter()
        self.spans: list[SpanRecord] = []
        self.parse_errors: int = 0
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
        rec = SpanRecord(
            span_id=uuid.uuid4().hex[:8],
            name=name,
            kind=kind,
            start_ts=start_ts,
            end_ts=end_ts,
            duration_ms=duration_ms,
            metadata=metadata or {},
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )
        self.spans.append(rec)

        if self._langfuse_trace is not None:
            try:
                if kind in ("llm", "critic"):
                    self._langfuse_trace.generation(
                        name=name,
                        model=(metadata or {}).get("model"),
                        metadata=metadata or {},
                        usage={
                            "input": prompt_tokens,
                            "output": completion_tokens,
                            "total": total_tokens,
                        },
                    )
                else:
                    self._langfuse_trace.span(name=name, metadata=metadata or {})
            except Exception:
                pass
        return rec

    def record_parse_error(self) -> None:
        self.parse_errors += 1

    def summary(self) -> dict[str, Any]:
        total_duration_ms = round((time.perf_counter() - self.started_at) * 1000, 2)
        llm_spans = [s for s in self.spans if s.kind in ("llm", "critic")]
        mcp_spans = [s for s in self.spans if s.kind == "mcp_tool"]
        prompt_tokens = sum(s.prompt_tokens for s in llm_spans)
        completion_tokens = sum(s.completion_tokens for s in llm_spans)
        total_tokens = prompt_tokens + completion_tokens
        # 粗略成本估算（参考典型 flash/mini 模型均价: ~$0.15/1M in, ~$0.60/1M out）
        est_cost_usd = round((prompt_tokens * 0.15 + completion_tokens * 0.60) / 1_000_000, 6)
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
            "estimated_cost_usd": est_cost_usd,
            "parse_errors": self.parse_errors,
        }

    def save(self, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summary(),
            "metadata": self.metadata,
            "spans": [asdict(s) for s in self.spans],
        }
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        if self._langfuse_client is not None:
            try:
                self._langfuse_client.flush()
            except Exception:
                pass
        return output_path
