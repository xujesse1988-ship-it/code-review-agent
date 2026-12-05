"""外部平台深度集成模块（GitHub PR Review API / Check Runs / GraphQL Thread Resolution）。"""

from code_review_agent.integrations.github_pr import (
    GitHubPRClient,
    PRPreReviewContext,
    map_finding_to_inline_location,
    parse_pr_diff_commentable_lines,
    render_inline_finding_comment,
)

__all__ = [
    "GitHubPRClient",
    "PRPreReviewContext",
    "map_finding_to_inline_location",
    "parse_pr_diff_commentable_lines",
    "render_inline_finding_comment",
]
