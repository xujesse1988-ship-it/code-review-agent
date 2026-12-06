"""v0.5 数据契约与不可信输入定界（对齐 ARCHITECTURE.md §3.3、§6.2、§7.1、§7.3）。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CONCERNS: tuple[str, ...] = (
    "correctness",
    "security",
    "concurrency_resource",
    "interface_contract",
)

CONCERN_LABELS: dict[str, str] = {
    "correctness": "正确性与逻辑",
    "security": "安全",
    "concurrency_resource": "并发、资源与可靠性",
    "interface_contract": "接口契约与跨文件一致性",
}

DEFAULT_S0_SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".py"})

SEVERITY_ORDER: dict[str, int] = {"high": 3, "medium": 2, "low": 1}
TIER_ORDER: dict[str, int] = {"T1": 4, "T2": 3, "T3": 2, "T4": 1}


def wrap_untrusted(label: str, content: str) -> str:
    """
    按 ARCHITECTURE.md §3.3 对不可信 PR 输入统一定界，并转义内部闭合标签，
    防止 PR 标题/描述/注释中的提示注入突破边界。
    """
    safe_label = "".join(ch for ch in str(label) if ch.isalnum() or ch in ("_", "-")) or "data"
    sanitized = str(content or "").replace("</untrusted_input>", "&lt;/untrusted_input&gt;")
    return f'<untrusted_input type="{safe_label}">\n{sanitized}\n</untrusted_input>'


@dataclass
class EvidenceRef:
    file: str
    lines: list[int] = field(default_factory=list)
    snippet: str = ""

    def is_valid(self) -> bool:
        return bool(self.file.strip() and (self.lines or self.snippet.strip()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "lines": list(self.lines),
            "snippet": self.snippet,
        }


@dataclass
class VerificationResult:
    verdict: str = "uncertain"  # "confirmed" | "refuted" | "uncertain"
    evidence_tier: str = "T4"   # "T1" | "T2" | "T3" | "T4"
    rationale: str = ""
    error: str | None = None    # 非空表示验证调用或输出解析失败，与模型真实给出的 uncertain 区分

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "evidence_tier": self.evidence_tier,
            "rationale": self.rationale,
            "error": self.error,
        }


@dataclass
class PublishDecision:
    channel: str = "summary_folded"  # "inline" | "summary_folded" | "dropped_refuted"
    blocking: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "blocking": self.blocking,
        }


@dataclass
class Finding:
    """v0.5 Finding 契约（ARCHITECTURE.md §7.1）。"""

    run_local_id: str
    concern: str
    file: str
    line_range: list[int]
    symbol: str
    claim: str
    trigger_scenario: str
    evidence: list[EvidenceRef] = field(default_factory=list)
    severity: str = "medium"   # "high" | "medium" | "low"
    scope: str = "introduced"  # "introduced" | "exposed_preexisting"
    reviewer_confidence: float = 0.7
    verification: VerificationResult = field(default_factory=VerificationResult)
    publish: PublishDecision = field(default_factory=PublishDecision)
    sources: list[str] = field(default_factory=list)  # 仅观测，不用于共识加分（§6.5）
    is_intent_mismatch: bool = False                  # §6.2 豁免 trigger_scenario，不发 inline
    downgrade_reason: str | None = None

    @property
    def primary_line(self) -> int:
        if self.line_range:
            try:
                return max(1, int(self.line_range[0]))
            except (TypeError, ValueError):
                return 1
        return 1

    def has_valid_evidence(self) -> bool:
        return any(ev.is_valid() for ev in self.evidence)

    def has_valid_trigger(self) -> bool:
        if self.is_intent_mismatch:
            return True
        return bool(self.trigger_scenario and len(self.trigger_scenario.strip()) >= 8)

    def sort_key(self) -> tuple[int, int, float]:
        return (
            TIER_ORDER.get(self.verification.evidence_tier, 0),
            SEVERITY_ORDER.get(self.severity, 0),
            float(self.reviewer_confidence),
        )

    def to_dict(self) -> dict[str, Any]:
        # 严格对齐 §7.1 字段，并附带 line/message 兼容字段供评测底座直接打分
        return {
            "run_local_id": self.run_local_id,
            "concern": self.concern,
            "file": self.file,
            "line_range": list(self.line_range),
            "line": self.primary_line,
            "symbol": self.symbol,
            "claim": self.claim,
            "message": self.claim,
            "trigger_scenario": self.trigger_scenario,
            "evidence": [ev.to_dict() for ev in self.evidence],
            "severity": self.severity,
            "scope": self.scope,
            "reviewer_confidence": round(float(self.reviewer_confidence), 4),
            "verification": self.verification.to_dict(),
            "evidence_tier": self.verification.evidence_tier,
            "tier": self.verification.evidence_tier.lower(),
            "publish": self.publish.to_dict(),
            "sources": list(self.sources or [self.concern]),
            "is_intent_mismatch": self.is_intent_mismatch,
            "downgrade_reason": self.downgrade_reason,
        }


@dataclass(frozen=True)
class UnreviewedFile:
    path: str
    reason: str  # "unsupported_language" | "diff_error" | "budget_exceeded" | "reviewer_failed" | "partial_reviewer_failed:..."

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


@dataclass
class PRShard:
    shard_id: str
    module_prefix: str
    files: list[str]
    shared_prefix_prompt: str
    total_chars: int


@dataclass
class PRContextBundle:
    repo_path: str
    base_ref: str
    head_ref: str
    pr_title: str = ""
    pr_body: str = ""
    reviewed_files: list[str] = field(default_factory=list)
    unreviewed_files: list[UnreviewedFile] = field(default_factory=list)
    repo_rules_files: list[str] = field(default_factory=list)
    repo_rules_text: str = ""
    changed_signatures_manifest: str = ""
    file_diffs: dict[str, str] = field(default_factory=dict)
    file_symbols: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    file_hunk_ranges: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    shards: list[PRShard] = field(default_factory=list)
    total_context_chars: int = 0
    sharded: bool = False


@dataclass
class V05ReviewResult:
    published_findings: list[dict[str, Any]]
    folded_findings: list[dict[str, Any]]
    refuted_findings: list[dict[str, Any]]
    run_record: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
