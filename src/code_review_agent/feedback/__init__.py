"""
Phase 4 数据飞轮与组织记忆回流模块（Feedback Flywheel Package）：
1. `dismiss_ingestor.py`：开发者 `/dismiss` 误报审核、沉淀 `false_positive_patterns.md` 与自动合成 Eval Trap 用例；
2. `revert_analyzer.py`：扫描 Git 历史 `Revert "..."` 提交、回溯原 PR 漏检根因、沉淀 `historical_bugs.md` 与回归用例；
3. `flywheel.py`：端到端「线上采集 → 知识库 & Eval 增量更新 → 4/5-Way 回归评测门禁 → 自适应校准 & 发版清单」编排器。
"""

from code_review_agent.feedback.dismiss_ingestor import (
    DismissAuditDecision,
    audit_dismiss_record,
    ingest_dismissed_findings,
    load_dismissed_jsonl,
)
from code_review_agent.feedback.flywheel import FlywheelRunReport, run_data_flywheel
from code_review_agent.feedback.revert_analyzer import (
    RevertPostmortem,
    analyze_revert_commit,
    ingest_reverts_from_repo,
    scan_git_revert_commits,
)

__all__ = [
    "DismissAuditDecision",
    "FlywheelRunReport",
    "RevertPostmortem",
    "analyze_revert_commit",
    "audit_dismiss_record",
    "ingest_dismissed_findings",
    "ingest_reverts_from_repo",
    "load_dismissed_jsonl",
    "run_data_flywheel",
    "scan_git_revert_commits",
]
