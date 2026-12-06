"""v0.5 最小可评测核心（S0.2）：asyncio 流水线、全 PR 按关注点分工、简化去重与独立验证。"""

from code_review_agent.agent.v05.context_builder import assemble_pr_context
from code_review_agent.agent.v05.contracts import (
    CONCERN_LABELS,
    CONCERNS,
    EvidenceRef,
    Finding,
    PRContextBundle,
    PRShard,
    PublishDecision,
    UnreviewedFile,
    V05ReviewResult,
    VerificationResult,
    wrap_untrusted,
)
from code_review_agent.agent.v05.dedup import deduplicate_candidates
from code_review_agent.agent.v05.pipeline import run_v05_review

__all__ = [
    "CONCERNS",
    "CONCERN_LABELS",
    "EvidenceRef",
    "Finding",
    "PRContextBundle",
    "PRShard",
    "PublishDecision",
    "UnreviewedFile",
    "V05ReviewResult",
    "VerificationResult",
    "assemble_pr_context",
    "deduplicate_candidates",
    "run_v05_review",
    "wrap_untrusted",
]
