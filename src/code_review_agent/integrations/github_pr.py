"""
Phase 3.1 & 3.2：GitHub Pull Request 深度集成模块。

核心职责：
1. 状态恢复与 `/dismiss` 指令采集（`fetch_pr_context_before_review`）：
   - 从已有 `<!-- code-review-agent-summary -->` 单条顶部评论提取上一轮 `last_reviewed_sha` 与 `open_findings`；
   - 扫描 PR Review Thread 回复与顶部评论中的 `/dismiss <原因>` 指令，自动关联原告警 `finding_id`。
2. 精准行内评论（`post_inline_review`）：
   - 解析 PR Unified Diff 右侧（`RIGHT`）可挂载行号集合，将新增 Verified Finding 精准挂载到对应文件与 Diff 行；
   - 对落在 Hunk 邻域外的跨文件告警自动归入 Review 顶层摘要，并对 GitHub 422 异常提供降级兜底，彻底消除评论丢失或流水线报错；
   - 仅对本轮新出现的未评论告警发送行内评论，杜绝增量 Push 重复刷屏。
3. 单条滚动 Summary 就地更新（`upsert_summary_comment`）：
   - 通过隐藏锚点 `<!-- code-review-agent-summary -->` 执行幂等 `PATCH` 就地刷新（内嵌最新状态块）。
4. 自动消警与 Thread 关闭（`auto_resolve_threads`）：
   - 当增量提交修复缺陷或开发者回复 `/dismiss` 后，自动回复确认说明并调用 GitHub GraphQL `resolveReviewThread` 将对应讨论串标为 Resolved。
5. Check Run 门禁与治理联动（`publish_check_run` + `sync_labels_and_reviewers`）：
   - 发布 `AI Code Review Gate` Check Run（含红/绿灯结论与最多 50 条行级 Annotations）；
   - 自动同步 `risk:low` / `risk:medium` / `risk:high` 标签，命中 `L2` 时自动发起 `CODEOWNERS` Review 请求。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from code_review_agent.agent.lifecycle import (
    SUMMARY_COMMENT_MARKER,
    append_dismiss_feedback_log,
    embed_state_in_summary_markdown,
    extract_finding_id_from_comment,
    extract_state_from_summary_comment,
    format_inline_finding_marker,
    parse_dismiss_commands_from_text,
)
from code_review_agent.agent.risk_classifier import resolve_pr_governance_actions

DIFF_FILE_B_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")
TRUSTED_DISMISS_ASSOCIATIONS: frozenset[str] = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
REVERT_PR_TITLE_RE = re.compile(r'^revert\s+["“]?(.+?)["”]?\s*$', re.IGNORECASE)
REVERT_OF_REVERT_PR_TITLE_RE = re.compile(r'^(?:revert\s+["“\']?\s*revert\b|reapply\b)', re.IGNORECASE)
REVERT_PR_REF_RE = re.compile(r"(?:reverts?\s+(?:[\w.-]+/[\w.-]+)?#(\d+)|\(#(\d+)\))", re.IGNORECASE)
TRAILING_PR_TAG_RE = re.compile(r"\s*\(#\d+\)\s*$")


def append_pr_outcome_log(feedback_dir: Path, outcome: dict[str, Any]) -> Path:
    """
    Phase 4.2 / 4.3：持久化或幂等更新单个 PR 的终态业务结果记录（`feedback/pr_outcomes.jsonl`），
    用于统计 `finding_acceptance_rate`、`fp_dismiss_rate`、`auto_resolved_rate`、`escaped_revert_rate`、
    按模型采纳率与高 Revert 路径校准。
    """
    feedback_dir.mkdir(parents=True, exist_ok=True)
    log_path = feedback_dir / "pr_outcomes.jsonl"
    key = (str(outcome.get("repo") or ""), int(outcome.get("pr_number") or 0))

    records: list[dict[str, Any]] = []
    replaced = False
    if log_path.is_file():
        for raw_ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_ln.strip():
                continue
            try:
                rec = json.loads(raw_ln)
            except json.JSONDecodeError:
                continue
            rec_key = (str(rec.get("repo") or ""), int(rec.get("pr_number") or 0))
            if key[1] > 0 and rec_key == key:
                # 保留已知的 escaped_revert 标记（若后续已被 Revert 回溯命中，不被空值覆盖）
                merged_rec = {**rec, **outcome}
                if rec.get("escaped_revert") and "escaped_revert" not in outcome:
                    merged_rec["escaped_revert"] = True
                records.append(merged_rec)
                replaced = True
            else:
                records.append(rec)

    if not replaced:
        records.append(outcome)

    log_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )
    return log_path


@dataclass
class PRPreReviewContext:
    """审查启动前从 GitHub PR 拉取的历史状态、评论映射与人工豁免指令。"""

    pr_number: int
    pr_author: str | None = None
    base_sha: str | None = None
    head_sha: str | None = None
    existing_labels: list[str] = field(default_factory=list)
    summary_comment_id: int | None = None
    lifecycle_state: dict[str, Any] | None = None
    dismiss_directives: list[dict[str, Any]] = field(default_factory=list)
    rejected_dismiss_directives: list[dict[str, Any]] = field(default_factory=list)
    existing_comment_by_finding: dict[str, int] = field(default_factory=dict)


def parse_pr_diff_commentable_lines(unified_diff: str) -> dict[str, set[int]]:
    """
    解析整次 PR (`pr_base..head`) 的 unified diff，提取每个文件在 `RIGHT`（新文件侧）
    允许通过 GitHub Pull Request Review API 挂载行内评论的精确行号集合（含 `+` 新增行与 ` ` 上下文行）。
    """
    valid_map: dict[str, set[int]] = {}
    current_file: str | None = None
    curr_right_line: int | None = None

    for raw_line in unified_diff.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            curr_right_line = None
            continue
        if raw_line.startswith("+++ "):
            m_file = DIFF_FILE_B_RE.match(raw_line)
            current_file = m_file.group(1).strip() if m_file else None
            curr_right_line = None
            if current_file:
                valid_map.setdefault(current_file, set())
            continue
        if raw_line.startswith("--- "):
            continue

        m_hunk = DIFF_HUNK_RE.match(raw_line)
        if m_hunk:
            new_start = int(m_hunk.group(1))
            new_count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            curr_right_line = new_start if new_count > 0 else None
            continue

        if current_file is None or curr_right_line is None:
            continue

        if raw_line.startswith("+"):
            valid_map[current_file].add(curr_right_line)
            curr_right_line += 1
        elif raw_line.startswith(" "):
            valid_map[current_file].add(curr_right_line)
            curr_right_line += 1
        elif raw_line.startswith("-"):
            # 删除行不推进新文件侧行号
            continue
        elif raw_line.startswith("\\"):
            # "\ No newline at end of file"
            continue

    return valid_map


def get_local_pr_diff(repo_path: str | Path, base_ref: str, head_ref: str) -> str:
    """在本地检出仓库中获取 `base_ref..head_ref` 的完整 unified diff 用于行号对齐。"""
    proc = subprocess.run(
        ["git", "diff", "-U3", f"{base_ref}..{head_ref}"],
        cwd=str(Path(repo_path).resolve()),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def map_finding_to_inline_location(
    finding: dict[str, Any],
    valid_diff_lines: dict[str, set[int]],
    snap_distance: int = 5,
) -> tuple[int | None, bool]:
    """
    将 Finding 行号映射到 PR Diff 右侧合法评论行：
    - 精确落在 Diff Hunk 内 -> `(line, False)`；
    - 距离最近 Hunk 行 `<= snap_distance` -> `(nearest_line, True)`；
    - 未改动跨文件或远离 Diff Hunk -> `(None, False)`（转入 Review 顶层正文展示，杜绝 GitHub 422 报错）。
    """
    fp = str(finding.get("file") or "").replace("\\", "/").lstrip("./")
    line_no = max(1, int(finding.get("line", 1) or 1))
    valid_lines = valid_diff_lines.get(fp)
    if not valid_lines:
        return None, False
    if line_no in valid_lines:
        return line_no, False

    nearest = min(valid_lines, key=lambda v: (abs(v - line_no), v))
    if abs(nearest - line_no) <= snap_distance:
        return nearest, True
    return None, False


def render_inline_finding_comment(
    finding: dict[str, Any],
    *,
    snapped_from_line: int | None = None,
) -> str:
    """渲染挂载到 PR 具体代码行的结构化评论正文（含隐藏 `cra-finding-id` 追踪锚点）。"""
    fid = str(finding.get("finding_id") or "cra-unknown")
    sev = str(finding.get("severity") or "medium").upper()
    tier = str(finding.get("tier") or "non_blocking")
    cat = str(finding.get("category") or "logic")
    conf = finding.get("confidence", "-")
    sym = finding.get("symbol")

    badges: list[str] = [f"`{sev}`", f"`tier={tier}`", f"`{cat}`", f"`conf={conf}`"]
    if finding.get("blocking_security"):
        badges.append("`BLOCKING_SECURITY`")
    if finding.get("ensemble_consensus"):
        badges.append("`ENSEMBLE_CONSENSUS`")
    if finding.get("cross_file"):
        badges.append("`CROSS_FILE`")
    if finding.get("deterministic"):
        badges.append("`STATIC_PREFLIGHT`")

    lines = [
        format_inline_finding_marker(fid),
        f"**AI Code Review** {' '.join(badges)}",
        "",
    ]
    if snapped_from_line is not None:
        lines.append(f"> *注：根因位于 `{finding.get('file')}:{snapped_from_line}`（邻近当前 Diff Hunk）*")
        lines.append("")
    lines.append(str(finding.get("message") or ""))
    if sym and sym != "<module>":
        lines.append(f"- **所属符号**：`{sym}`")
    if finding.get("evidence"):
        lines.append(f"- **证据链**：{finding['evidence']}")
    if finding.get("critic_note"):
        lines.append(f"- **交叉核验**：{finding['critic_note']}")
    lines.extend(
        [
            "",
            f"<sub>指纹 `{fid}` · 推送修复 Commit 后将自动消警；若确认误报请直接在此 Thread 回复 `/dismiss <原因>` 解除阻断。</sub>",
        ]
    )
    return "\n".join(lines)


def detect_github_env_context() -> dict[str, Any]:
    """从 GitHub Actions 标准环境变量与 `GITHUB_EVENT_PATH` 自动解析仓库与 PR 元信息。"""
    repo = os.environ.get("GITHUB_REPOSITORY") or ""
    pr_number: int | None = None
    base_sha: str | None = None
    head_sha: str | None = None

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        try:
            payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
            if isinstance(payload.get("pull_request"), dict):
                pr_obj = payload["pull_request"]
                pr_number = int(pr_obj["number"])
                base_sha = (pr_obj.get("base") or {}).get("sha")
                head_sha = (pr_obj.get("head") or {}).get("sha")
            elif isinstance(payload.get("issue"), dict) and payload["issue"].get("pull_request"):
                pr_number = int(payload["issue"]["number"])
        except (OSError, ValueError, KeyError, TypeError):
            pass

    return {
        "repository": repo or None,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
    }


class GitHubPRClient:
    """
    轻量异步 GitHub REST v3 + GraphQL v4 客户端。
    支持注入 `httpx.AsyncBaseTransport` 以便在无外网环境下运行 100% 真实的协议级端到端演练测试。
    """

    def __init__(
        self,
        repository: str,
        token: str,
        *,
        api_base: str = "https://api.github.com",
        graphql_url: str | None = None,
        timeout_seconds: float = 25.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if "/" not in repository:
            raise ValueError(f"repository 格式必须为 'owner/repo'，实际收到: {repository!r}")
        self.repository = repository.strip()
        self.owner, self.repo = self.repository.split("/", 1)
        self.api_base = api_base.rstrip("/")
        self.graphql_url = graphql_url or (
            f"{self.api_base}/graphql" if not self.api_base.endswith("/v3") else f"{self.api_base[:-3]}/graphql"
        )
        self._client = httpx.AsyncClient(
            base_url=self.api_base,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "code-review-agent/0.3",
            },
            timeout=timeout_seconds,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> GitHubPRClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    # ------------------------------------------------------------------
    # 1. 审查前上下文拉取（历史状态 + /dismiss 评论扫描）
    # ------------------------------------------------------------------
    async def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        resp = await self._client.get(f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}")
        resp.raise_for_status()
        return resp.json()

    async def list_issue_comments(self, pr_number: int) -> list[dict[str, Any]]:
        comments: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = await self._client.get(
                f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/comments",
                params={"per_page": 100, "page": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not isinstance(batch, list) or not batch:
                break
            comments.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return comments

    async def list_review_comments(self, pr_number: int) -> list[dict[str, Any]]:
        comments: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = await self._client.get(
                f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/comments",
                params={"per_page": 100, "page": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not isinstance(batch, list) or not batch:
                break
            comments.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return comments

    async def fetch_pr_context_before_review(self, pr_number: int) -> PRPreReviewContext:
        pr_data = await self.get_pull_request(pr_number)
        issue_comments = await self.list_issue_comments(pr_number)
        review_comments = await self.list_review_comments(pr_number)

        summary_comment_id: int | None = None
        lifecycle_state: dict[str, Any] | None = None
        directives_by_fid: dict[str, dict[str, Any]] = {}
        rejected_directives: list[dict[str, Any]] = []

        # 查找最新的单条滚动 Summary Comment 并提取持久化状态与顶部 /dismiss <id> <reason>
        for ic in issue_comments:
            body = str(ic.get("body") or "")
            if SUMMARY_COMMENT_MARKER in body:
                summary_comment_id = int(ic["id"])
                parsed_st = extract_state_from_summary_comment(body)
                if parsed_st is not None:
                    lifecycle_state = parsed_st
                continue
            author = str((ic.get("user") or {}).get("login") or "developer")
            assoc = str(ic.get("author_association") or "").strip().upper()
            for cmd in parse_dismiss_commands_from_text(
                body,
                thread_finding_id=None,
                author=author,
                comment_id=ic.get("id"),
                created_at=ic.get("created_at"),
            ):
                cmd["author_association"] = assoc
                if assoc not in TRUSTED_DISMISS_ASSOCIATIONS:
                    rejected_directives.append(
                        {
                            **cmd,
                            "rejection_reason": (
                                f"评论者 @{author} 仓库身份为 `{assoc or 'NONE'}`，"
                                "仅允许 OWNER / MEMBER / COLLABORATOR 执行 `/dismiss` 解除门禁"
                            ),
                        }
                    )
                    continue
                directives_by_fid[cmd["finding_id"]] = cmd

        # 建立行内根评论 comment_id -> finding_id 索引，并解析 Thread 内回复的 `/dismiss <原因>`
        comment_id_to_fid: dict[int, str] = {}
        existing_comment_by_finding: dict[str, int] = {}
        for rc in review_comments:
            cid = int(rc["id"])
            fid = extract_finding_id_from_comment(rc.get("body"))
            if fid:
                comment_id_to_fid[cid] = fid
                existing_comment_by_finding[fid] = cid

        for rc in review_comments:
            body = str(rc.get("body") or "")
            if SUMMARY_COMMENT_MARKER in body or extract_finding_id_from_comment(body):
                continue
            reply_to = rc.get("in_reply_to_id")
            parent_fid = comment_id_to_fid.get(int(reply_to)) if reply_to is not None else None
            author = str((rc.get("user") or {}).get("login") or "developer")
            assoc = str(rc.get("author_association") or "").strip().upper()
            for cmd in parse_dismiss_commands_from_text(
                body,
                thread_finding_id=parent_fid,
                author=author,
                comment_id=rc.get("id"),
                created_at=rc.get("created_at"),
            ):
                cmd["author_association"] = assoc
                if assoc not in TRUSTED_DISMISS_ASSOCIATIONS:
                    rejected_directives.append(
                        {
                            **cmd,
                            "rejection_reason": (
                                f"评论者 @{author} 仓库身份为 `{assoc or 'NONE'}`，"
                                "仅允许 OWNER / MEMBER / COLLABORATOR 执行 `/dismiss` 解除门禁"
                            ),
                        }
                    )
                    continue
                directives_by_fid[cmd["finding_id"]] = cmd

        labels = [str(lbl.get("name")) for lbl in (pr_data.get("labels") or []) if lbl.get("name")]
        return PRPreReviewContext(
            pr_number=pr_number,
            pr_author=((pr_data.get("user") or {}).get("login")),
            base_sha=((pr_data.get("base") or {}).get("sha")),
            head_sha=((pr_data.get("head") or {}).get("sha")),
            existing_labels=labels,
            summary_comment_id=summary_comment_id,
            lifecycle_state=lifecycle_state,
            dismiss_directives=list(directives_by_fid.values()),
            rejected_dismiss_directives=rejected_directives,
            existing_comment_by_finding=existing_comment_by_finding,
        )

    # ------------------------------------------------------------------
    # 2. 单条滚动 Summary 就地更新（杜绝刷屏）
    # ------------------------------------------------------------------
    async def upsert_summary_comment(
        self,
        pr_number: int,
        markdown_body: str,
        lifecycle_state: dict[str, Any],
        *,
        existing_comment_id: int | None = None,
    ) -> dict[str, Any]:
        full_body = embed_state_in_summary_markdown(markdown_body, lifecycle_state)
        target_id = existing_comment_id
        if target_id is None:
            for ic in await self.list_issue_comments(pr_number):
                if SUMMARY_COMMENT_MARKER in str(ic.get("body") or ""):
                    target_id = int(ic["id"])
                    break

        if target_id is not None:
            resp = await self._client.patch(
                f"/repos/{self.owner}/{self.repo}/issues/comments/{target_id}",
                json={"body": full_body},
            )
            resp.raise_for_status()
            data = resp.json()
            return {"action": "updated", "comment_id": int(data["id"])}

        resp = await self._client.post(
            f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/comments",
            json={"body": full_body},
        )
        resp.raise_for_status()
        data = resp.json()
        return {"action": "created", "comment_id": int(data["id"])}

    # ------------------------------------------------------------------
    # 3. 精准行内 PR Review 评论挂载
    # ------------------------------------------------------------------
    async def post_inline_review(
        self,
        pr_number: int,
        commit_sha: str,
        open_findings: list[dict[str, Any]],
        valid_diff_lines: dict[str, set[int]],
        *,
        existing_comment_by_finding: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        already_commented = existing_comment_by_finding or {}
        to_post = [
            f
            for f in open_findings
            if str(f.get("finding_id") or "") not in already_commented
            and not f.get("comment_id")
        ]
        if not to_post:
            return {"posted_inline": 0, "posted_out_of_diff": 0, "review_id": None, "comment_map": {}}

        inline_payloads: list[dict[str, Any]] = []
        out_of_diff_blocks: list[str] = []

        for f in to_post:
            orig_line = int(f.get("line", 1) or 1)
            mapped_line, snapped = map_finding_to_inline_location(f, valid_diff_lines)
            if mapped_line is not None:
                inline_payloads.append(
                    {
                        "path": str(f.get("file") or "").replace("\\", "/").lstrip("./"),
                        "line": mapped_line,
                        "side": "RIGHT",
                        "body": render_inline_finding_comment(
                            f,
                            snapped_from_line=orig_line if snapped else None,
                        ),
                    }
                )
            else:
                out_of_diff_blocks.append(
                    f"- **`{f.get('file')}:{orig_line}`** (`{f.get('finding_id')}`) — {f.get('message')}"
                )

        review_body = ""
        if out_of_diff_blocks:
            review_body = (
                "### 跨文件 / Diff Hunk 外关联告警（未改动调用方位置）\n\n"
                + "\n".join(out_of_diff_blocks)
            )
        elif inline_payloads:
            review_body = f"AI Code Review 本轮检出 `{len(inline_payloads)}` 条新增高价值行内告警。"

        payload: dict[str, Any] = {
            "commit_id": commit_sha,
            "event": "COMMENT",
            "body": review_body,
            "comments": inline_payloads,
        }

        resp = await self._client.post(
            f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/reviews",
            json=payload,
        )
        if resp.status_code == 422 and inline_payloads:
            # 容错降级：若远端 Diff 行号因特殊空白差异无法挂载，退化为顶层 Review 摘要而不弄挂 CI
            fallback_lines = [review_body] if review_body else []
            fallback_lines.append("### 行内位置降级汇总")
            for c in inline_payloads:
                fallback_lines.append(f"- **`{c['path']}:{c['line']}`**\n\n{c['body']}")
            resp = await self._client.post(
                f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/reviews",
                json={"commit_id": commit_sha, "event": "COMMENT", "body": "\n\n".join(fallback_lines)},
            )
            resp.raise_for_status()
            r_data = resp.json()
            return {
                "posted_inline": 0,
                "posted_out_of_diff": len(to_post),
                "degraded_422": True,
                "review_id": r_data.get("id"),
                "comment_map": {},
            }

        resp.raise_for_status()
        r_data = resp.json()

        # 刷新获取刚创建的 review comment IDs 以便写回持久化状态
        new_comment_map: dict[str, int] = {}
        try:
            for rc in await self.list_review_comments(pr_number):
                fid = extract_finding_id_from_comment(rc.get("body"))
                if fid:
                    new_comment_map[fid] = int(rc["id"])
        except Exception:
            pass

        return {
            "posted_inline": len(inline_payloads),
            "posted_out_of_diff": len(out_of_diff_blocks),
            "review_id": r_data.get("id"),
            "comment_map": new_comment_map,
        }

    # ------------------------------------------------------------------
    # 4. 自动消警 & /dismiss 关闭 GitHub Review Threads (GraphQL)
    # ------------------------------------------------------------------
    async def auto_resolve_threads(
        self,
        pr_number: int,
        *,
        auto_resolved_findings: list[dict[str, Any]],
        dismissed_findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        newly_dismissed = [d for d in dismissed_findings if d.get("newly_dismissed", True)]
        if not auto_resolved_findings and not newly_dismissed:
            return {"resolved_threads": 0, "replied_comments": 0}

        reason_by_fid: dict[str, str] = {}
        for r in auto_resolved_findings:
            fid = str(r.get("finding_id") or "").lower()
            if fid:
                sha_short = str(r.get("resolved_in_sha") or "")[:8]
                reason_by_fid[fid] = (
                    f"✅ **Auto-Resolved**：已在最新提交 `{sha_short}` 中确认修复并自动消警"
                    f"（{r.get('resolution_reason', '复核通过')}）。"
                )
        for d in newly_dismissed:
            fid = str(d.get("finding_id") or "").lower()
            if fid:
                reason_by_fid[fid] = (
                    f"🔕 **Dismissed**：已由 @{d.get('dismissed_by', 'developer')} 标记误报/豁免并解除门禁阻断"
                    f"（原因：{d.get('dismiss_reason', '人工豁免')}）。"
                )

        if not reason_by_fid:
            return {"resolved_threads": 0, "replied_comments": 0}

        # 1) 查询 GraphQL Review Threads 找到未关闭的对应讨论串
        query = """
        query($owner: String!, $repo: String!, $pr: Int!) {
          repository(owner: $owner, name: $repo) {
            pullRequest(number: $pr) {
              reviewThreads(first: 100) {
                nodes {
                  id
                  isResolved
                  comments(first: 5) {
                    nodes {
                      databaseId
                      body
                    }
                  }
                }
              }
            }
          }
        }
        """
        resolved_threads = 0
        replied_comments = 0
        replied_fids: set[str] = set()

        try:
            gql_resp = await self._client.post(
                self.graphql_url,
                json={
                    "query": query,
                    "variables": {"owner": self.owner, "repo": self.repo, "pr": pr_number},
                },
            )
            if gql_resp.status_code == 200:
                gql_data = gql_resp.json()
                threads = (
                    (((gql_data.get("data") or {}).get("repository") or {}).get("pullRequest") or {})
                    .get("reviewThreads", {})
                    .get("nodes")
                    or []
                )
                for th in threads:
                    if th.get("isResolved"):
                        continue
                    c_nodes = ((th.get("comments") or {}).get("nodes")) or []
                    if not c_nodes:
                        continue
                    root_body = str(c_nodes[0].get("body") or "")
                    fid = extract_finding_id_from_comment(root_body)
                    if not fid or fid not in reason_by_fid:
                        continue

                    root_db_id = c_nodes[0].get("databaseId")
                    if root_db_id:
                        rep = await self._client.post(
                            f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/comments/{root_db_id}/replies",
                            json={"body": reason_by_fid[fid]},
                        )
                        if rep.status_code < 300:
                            replied_comments += 1
                            replied_fids.add(fid)

                    mut = """
                    mutation($threadId: ID!) {
                      resolveReviewThread(input: {threadId: $threadId}) {
                        thread { id isResolved }
                      }
                    }
                    """
                    m_resp = await self._client.post(
                        self.graphql_url,
                        json={"query": mut, "variables": {"threadId": th["id"]}},
                    )
                    if m_resp.status_code == 200 and not (m_resp.json().get("errors")):
                        resolved_threads += 1
        except Exception:
            pass

        # 2) 若部分告警未走 GraphQL 回复成功，但存在 REST comment_id，则补充回复说明
        for item in [*auto_resolved_findings, *newly_dismissed]:
            fid = str(item.get("finding_id") or "").lower()
            cid = item.get("comment_id")
            if fid in reason_by_fid and fid not in replied_fids and cid:
                try:
                    rep = await self._client.post(
                        f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/comments/{int(cid)}/replies",
                        json={"body": reason_by_fid[fid]},
                    )
                    if rep.status_code < 300:
                        replied_comments += 1
                        replied_fids.add(fid)
                except Exception:
                    pass

        return {"resolved_threads": resolved_threads, "replied_comments": replied_comments}

    # ------------------------------------------------------------------
    # 5. PR 风险标签同步 & L2 CODEOWNERS Review 请求
    # ------------------------------------------------------------------
    async def sync_labels_and_reviewers(
        self,
        pr_number: int,
        *,
        risk_tier: str,
        codeowners: list[str] | None = None,
        pr_author: str | None = None,
        existing_labels: list[str] | None = None,
    ) -> dict[str, Any]:
        gov = resolve_pr_governance_actions(risk_tier, codeowners, pr_author=pr_author)
        target_label = gov["target_label"]
        spec = gov["label_spec"]

        # 确保仓库存在目标风险标签（已存在返回 422 直接忽略）
        await self._client.post(
            f"/repos/{self.owner}/{self.repo}/labels",
            json={
                "name": target_label,
                "color": spec["color"],
                "description": spec["description"],
            },
        )

        # 清理过期的其他风险等级标签
        for stale in gov["stale_labels"]:
            if existing_labels is None or stale in existing_labels:
                await self._client.delete(
                    f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/labels/{stale}"
                )

        # 打上当前风险标签
        lbl_resp = await self._client.post(
            f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/labels",
            json={"labels": [target_label]},
        )
        applied_label = target_label if lbl_resp.status_code < 300 else None

        requested_users: list[str] = []
        requested_teams: list[str] = []
        if gov["request_codeowners_review"]:
            req_payload: dict[str, Any] = {}
            if gov["requested_reviewers"]:
                req_payload["reviewers"] = gov["requested_reviewers"]
            if gov["requested_team_reviewers"]:
                req_payload["team_reviewers"] = gov["requested_team_reviewers"]
            rev_resp = await self._client.post(
                f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/requested_reviewers",
                json=req_payload,
            )
            if rev_resp.status_code < 300:
                requested_users = list(gov["requested_reviewers"])
                requested_teams = list(gov["requested_team_reviewers"])

        return {
            "label": applied_label,
            "requested_reviewers": requested_users,
            "requested_team_reviewers": requested_teams,
        }

    # ------------------------------------------------------------------
    # 6. 发布 GitHub Check Run 阻断门禁（含行级 Annotations）
    # ------------------------------------------------------------------
    async def publish_check_run(
        self,
        head_sha: str,
        *,
        gate_result: dict[str, Any],
        open_findings: list[dict[str, Any]],
        risk_tier: str,
        check_name: str = "AI Code Review Gate",
    ) -> dict[str, Any]:
        conclusion = str(gate_result.get("conclusion") or "success")
        policy = str(gate_result.get("fail_on") or "blocking")
        violated_cnt = int(gate_result.get("violated_count", 0))

        if conclusion == "failure":
            title = f"阻断拦截：存在 {violated_cnt} 条未解决高危/阻断级告警 (policy={policy}, risk={risk_tier})"
        else:
            title = f"门禁通过：未发现阻断级代码缺陷 (open={len(open_findings)}, policy={policy}, risk={risk_tier})"

        annotations: list[dict[str, Any]] = []
        for f in open_findings[:50]:
            is_blk = f.get("tier") == "blocking" or bool(f.get("blocking_security"))
            level = "failure" if is_blk else ("warning" if f.get("severity") == "medium" else "notice")
            line_no = max(1, int(f.get("line", 1) or 1))
            annotations.append(
                {
                    "path": str(f.get("file") or "").replace("\\", "/").lstrip("./"),
                    "start_line": line_no,
                    "end_line": line_no,
                    "annotation_level": level,
                    "title": f"[{str(f.get('severity', 'medium')).upper()} | {f.get('category')}] {f.get('finding_id')}",
                    "message": str(f.get("message") or "")[:500],
                }
            )

        summary_md = (
            f"- **门禁策略 (`--fail-on`)**: `{policy}`\n"
            f"- **门禁结论**: `{conclusion.upper()}`\n"
            f"- **风险等级**: `{risk_tier}`\n"
            f"- **当前未决告警**: `{len(open_findings)}` 条（其中触发门禁阻断 `{violated_cnt}` 条）\n"
        )
        resp = await self._client.post(
            f"/repos/{self.owner}/{self.repo}/check-runs",
            json={
                "name": check_name,
                "head_sha": head_sha,
                "status": "completed",
                "conclusion": conclusion,
                "output": {
                    "title": title,
                    "summary": summary_md,
                    "annotations": annotations,
                },
            },
        )
        if resp.status_code in (401, 403):
            # Fork PR 或只读 Token 无 checks:write 权限时平滑降级，交由 CLI 非零退出码阻断 Actions Job
            return {
                "published": False,
                "degraded_permission": True,
                "status_code": resp.status_code,
                "conclusion": conclusion,
            }
        resp.raise_for_status()
        data = resp.json()
        return {
            "published": True,
            "check_run_id": data.get("id"),
            "conclusion": conclusion,
            "annotations_count": len(annotations),
        }

    # ------------------------------------------------------------------
    # 7. 一站式闭环同步入口
    # ------------------------------------------------------------------
    async def sync_review_outcome(
        self,
        *,
        pr_number: int,
        pre_ctx: PRPreReviewContext,
        result: dict[str, Any],
        summary_markdown: str,
        pr_unified_diff: str,
        feedback_dir: Path | None = None,
    ) -> dict[str, Any]:
        head_sha = str(result.get("head_sha") or pre_ctx.head_sha or "")
        open_findings = list(result.get("verified_findings") or [])
        auto_resolved = list(result.get("auto_resolved_findings") or [])
        dismissed = list(result.get("dismissed_findings") or [])
        lifecycle_state = dict(result.get("lifecycle_state") or {})
        gate_result = dict(result.get("gate_result") or {"conclusion": "success", "fail_on": "blocking", "violated_count": 0})
        risk_tier = str(result.get("risk_tier") or "L1")
        codeowners = list(result.get("codeowners") or [])

        valid_diff_lines = parse_pr_diff_commentable_lines(pr_unified_diff)

        # 1) 先发送新增行内评论并把生成的 comment_id 回填进持久化状态
        inline_res = await self.post_inline_review(
            pr_number=pr_number,
            commit_sha=head_sha,
            open_findings=open_findings,
            valid_diff_lines=valid_diff_lines,
            existing_comment_by_finding=pre_ctx.existing_comment_by_finding,
        )
        cmap = {**pre_ctx.existing_comment_by_finding, **(inline_res.get("comment_map") or {})}
        for st_item in lifecycle_state.get("open_findings") or []:
            fid = str(st_item.get("finding_id") or "")
            if fid in cmap:
                st_item["comment_id"] = cmap[fid]

        # 2) 自动消警或豁免对应的旧 Review Threads
        resolve_res = await self.auto_resolve_threads(
            pr_number=pr_number,
            auto_resolved_findings=auto_resolved,
            dismissed_findings=dismissed,
        )

        # 3) 就地更新单条顶部滚动 Summary（内嵌回填了 comment_id 的最新状态块）
        summary_res = await self.upsert_summary_comment(
            pr_number=pr_number,
            markdown_body=summary_markdown,
            lifecycle_state=lifecycle_state,
            existing_comment_id=pre_ctx.summary_comment_id,
        )

        # 4) 同步 PR 风险标签并在 L2 时请求 CODEOWNERS 评审
        gov_res = await self.sync_labels_and_reviewers(
            pr_number=pr_number,
            risk_tier=risk_tier,
            codeowners=codeowners,
            pr_author=pre_ctx.pr_author,
            existing_labels=pre_ctx.existing_labels,
        )

        # 5) 发布 Check Run 门禁状态与行级 Annotations
        check_res = await self.publish_check_run(
            head_sha=head_sha,
            gate_result=gate_result,
            open_findings=open_findings,
            risk_tier=risk_tier,
        )

        # 6) 落盘新增 `/dismiss` 误报反馈记录供 Phase 4 飞轮消费
        newly_dismissed = [d for d in dismissed if d.get("newly_dismissed")]
        if feedback_dir and newly_dismissed:
            append_dismiss_feedback_log(
                feedback_dir,
                newly_dismissed,
                repo_name=self.repository,
                pr_number=pr_number,
            )

        return {
            "summary": summary_res,
            "inline_review": inline_res,
            "thread_resolution": resolve_res,
            "governance": gov_res,
            "check_run": check_res,
        }

    # ------------------------------------------------------------------
    # 8. Phase 4：线上 PR 终态反馈采集（采纳修复 / 误报豁免 / 合并后 Revert 追踪）
    # ------------------------------------------------------------------
    async def list_closed_pull_requests(self, max_prs: int = 30) -> list[dict[str, Any]]:
        """拉取近期已关闭/已合并的 PR 列表，用于检测线上终态与 `Revert "..."` 回滚关联。"""
        resp = await self._client.get(
            f"/repos/{self.owner}/{self.repo}/pulls",
            params={"state": "closed", "sort": "updated", "direction": "desc", "per_page": min(100, max(1, max_prs))},
        )
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else []

    async def list_pull_request_files(self, pr_number: int) -> list[str]:
        """拉取指定 PR 的全部变更文件名列表；非 200 状态或网络异常时平滑返回空列表。"""
        try:
            files: list[str] = []
            page = 1
            while page <= 5:
                params: dict[str, Any] = {"per_page": 100}
                if page > 1:
                    params["page"] = page
                resp = await self._client.get(
                    f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/files",
                    params=params,
                )
                if resp.status_code != 200:
                    return files
                batch = resp.json()
                if not isinstance(batch, list) or not batch:
                    break
                for item in batch:
                    if isinstance(item, dict) and item.get("filename"):
                        norm_fp = str(item["filename"]).replace("\\", "/").lstrip("./")
                        if norm_fp and norm_fp not in files:
                            files.append(norm_fp)
                if len(batch) < 100:
                    break
                page += 1
            return files
        except Exception:
            return []

    async def collect_pr_terminal_feedback(
        self,
        pr_number: int,
        *,
        feedback_dir: Path | None = None,
        check_revert_prs: bool = True,
        allow_author_self_dismiss_security: bool = False,
    ) -> dict[str, Any]:
        """
        采集已合并/关闭 PR 的终态审查反馈（对齐 Roadmap Phase 4 模块地图 `github_pr.py`: 采集终态反馈）：
        1. 提取 PR Summary 持久化状态中的 `resolved_findings`（被提交实际修复）、`dismissed_findings`（开发者标记误报）与残余 `open_findings`；
        2. 补齐合并前最后一刻评论串中尚未同步的 `/dismiss` 指令（严格拦截 PR 作者本人自审豁免阻断级安全漏洞）；
        3. 区分真实经过审查的 PR（`was_reviewed`）与未接入审查的历史 PR，检查是否存在精准匹配的线上 `Revert` 回滚；
        4. 自动落盘至 `feedback/dismissed_findings.jsonl` 与 `feedback/pr_outcomes.jsonl`。
        """
        pr_data = await self.get_pull_request(pr_number)
        pre_ctx = await self.fetch_pr_context_before_review(pr_number)
        was_reviewed = pre_ctx.lifecycle_state is not None
        st = dict(pre_ctx.lifecycle_state or {})

        open_list = list(st.get("open_findings") or [])
        resolved_list = list(st.get("resolved_findings") or [])
        dismissed_map: dict[str, dict[str, Any]] = {
            str(d.get("finding_id") or "").lower(): dict(d)
            for d in (st.get("dismissed_findings") or [])
            if isinstance(d, dict) and d.get("finding_id")
        }

        newly_captured_dismiss: list[dict[str, Any]] = []
        remaining_open: list[dict[str, Any]] = []
        late_cmd_map = {str(c.get("finding_id") or "").lower(): c for c in pre_ctx.dismiss_directives}
        pr_author_norm = str(pre_ctx.pr_author or "").strip().lstrip("@").lower()

        for item in open_list:
            fid = str(item.get("finding_id") or "").lower()
            if fid in late_cmd_map and fid not in dismissed_map:
                cmd = late_cmd_map[fid]
                is_blocking_sec = bool(item.get("blocking_security")) or (
                    item.get("category") == "security" and item.get("tier") == "blocking"
                )
                dismisser_norm = str(cmd.get("dismissed_by") or "").strip().lstrip("@").lower()
                if (
                    is_blocking_sec
                    and pr_author_norm
                    and dismisser_norm == pr_author_norm
                    and not allow_author_self_dismiss_security
                ):
                    remaining_open.append(item)
                    continue
                rec = {
                    **item,
                    "status": "dismissed",
                    "dismiss_reason": cmd.get("reason") or "合并前人工标记豁免",
                    "dismissed_by": cmd.get("dismissed_by", "developer"),
                    "dismissed_at": cmd.get("dismissed_at", ""),
                    "newly_dismissed": True,
                }
                dismissed_map[fid] = rec
                newly_captured_dismiss.append(rec)
            elif fid not in dismissed_map:
                remaining_open.append(item)

        all_dismissed = list(dismissed_map.values())
        merged = bool(pr_data.get("merged") or pr_data.get("merged_at"))
        merge_sha = str(pr_data.get("merge_commit_sha") or "")
        pr_title = str(pr_data.get("title") or "")
        pr_title_clean = pr_title.strip()
        is_revert_pr = bool(REVERT_PR_TITLE_RE.match(pr_title_clean)) and not bool(
            REVERT_OF_REVERT_PR_TITLE_RE.match(pr_title_clean)
        )

        reverted_by_pr: int | None = None
        if merged and not is_revert_pr and check_revert_prs:
            for cand_pr in await self.list_closed_pull_requests(max_prs=30):
                if not (cand_pr.get("merged") or cand_pr.get("merged_at")):
                    continue
                cand_num = int(cand_pr.get("number") or 0)
                if cand_num == pr_number:
                    continue
                cand_title = str(cand_pr.get("title") or "").strip()
                cand_body = str(cand_pr.get("body") or "")
                if REVERT_OF_REVERT_PR_TITLE_RE.match(cand_title):
                    continue
                m_rev_title = REVERT_PR_TITLE_RE.match(cand_title)
                if not m_rev_title and "this reverts commit" not in cand_body.lower():
                    continue
                ref_nums = {
                    int(m.group(1) or m.group(2))
                    for m in REVERT_PR_REF_RE.finditer(f"{cand_title}\n{cand_body}")
                    if (m.group(1) or m.group(2))
                }
                sha_matched = bool(
                    merge_sha and len(merge_sha) >= 7 and merge_sha[:8].lower() in cand_body.lower()
                )
                title_matched = False
                if not ref_nums and m_rev_title and len(pr_title_clean) >= 6:
                    reverted_inner = TRAILING_PR_TAG_RE.sub("", m_rev_title.group(1).strip()).strip(' "\'“”')
                    title_matched = reverted_inner.lower() == pr_title_clean.lower()

                if pr_number in ref_nums or sha_matched or title_matched:
                    reverted_by_pr = cand_num
                    break

        review_passed = bool(was_reviewed and len(remaining_open) == 0)
        escaped_revert = bool(merged and review_passed and reverted_by_pr is not None)

        # 统计各模型产出的告警采纳/误报表现（供 Phase 4 ModelRouter 动态调优）与变更文件全集
        pr_changed_files = await self.list_pull_request_files(pr_number)
        by_model: dict[str, dict[str, int]] = {}
        touched_files_set: set[str] = set(pr_changed_files)
        for bucket_name, items in (
            ("accepted", resolved_list),
            ("dismissed", all_dismissed),
            ("unfixed", remaining_open),
        ):
            for it in items:
                if it.get("file"):
                    touched_files_set.add(str(it["file"]).replace("\\", "/").lstrip("./"))
                m_name = str(it.get("hunter_model") or "")
                if m_name:
                    m_stat = by_model.setdefault(m_name, {"accepted": 0, "dismissed": 0, "unfixed": 0})
                    m_stat[bucket_name] += 1

        accepted_cnt = len(resolved_list)
        dismissed_cnt = len(all_dismissed)
        unfixed_cnt = len(remaining_open)
        total_findings = accepted_cnt + dismissed_cnt + unfixed_cnt

        outcome = {
            "repo": self.repository,
            "pr_number": pr_number,
            "pr_title": pr_title,
            "pr_author": pre_ctx.pr_author,
            "was_reviewed": was_reviewed,
            "merged": merged,
            "merged_at": pr_data.get("merged_at"),
            "merge_commit_sha": merge_sha or None,
            "risk_tier": st.get("pr_risk_tier") or "L1",
            "review_rounds": int(st.get("review_round", 1) or 1) if was_reviewed else 0,
            "accepted_fixed_count": accepted_cnt,
            "auto_resolved_count": sum(1 for r in resolved_list if r.get("auto_resolved", True)),
            "dismissed_fp_count": dismissed_cnt,
            "unfixed_open_count": unfixed_cnt,
            "total_tracked_findings": total_findings,
            "review_passed": review_passed,
            "is_revert_pr": is_revert_pr,
            "reverted_by_pr": reverted_by_pr,
            "escaped_revert": escaped_revert,
            "touched_files": sorted(touched_files_set),
            "by_model": by_model,
        }

        if feedback_dir is not None:
            if all_dismissed:
                append_dismiss_feedback_log(
                    feedback_dir,
                    all_dismissed,
                    repo_name=self.repository,
                    pr_number=pr_number,
                )
            append_pr_outcome_log(feedback_dir, outcome)

        return outcome

