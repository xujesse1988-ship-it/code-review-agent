"""
Phase 3 全面单元测试与 GitHub PR 端到端闭环演练套件：
1. Finding 稳定指纹与状态编解码：跨 Commit 行号平移不变性、同函数双独立缺陷区分、Summary 隐藏状态块往返、`/dismiss` 解析与反馈飞轮落盘；
2. GitHub PR Diff 评论行映射与风险治理：精准提取 RIGHT 侧可评论行、422 降级兜底、`risk:low/medium/high` 标签切换与 L2 `CODEOWNERS` 自动请求（排除作者自审）；
3. GitHub PR 端到端三步演练（对齐 Roadmap Phase 3 DoD）：
   - Step 1：首次提交含高危缺陷 -> 行内精准评论 + `risk:high` 标签 + `CODEOWNERS` 请求 + Check Run 红灯阻断 (`exit_code=2`)；
   - Step 2：后续提交分步修复缺陷 -> 仅跑增量审查、GraphQL 自动消警旧评论 Thread、Check Run 转绿灯 (`exit_code=0`)，且 PR 顶部始终仅保留 1 条滚动 Summary；
   - Step 3：开发者在评论串回复 `/dismiss <原因>` -> 0 代码扫描 Token 解除阻断、关闭 Thread 并落盘 `dismissed_findings.jsonl`；
4. 增量审查边界防御：修改无关文件无法绕过门禁、文件删除零 Token 自动消警、Force-Push 自动回退全量重审；
5. Shift-Left 开发期接入与 Auto-Fix 熔断护栏：`--base STAGED` 暂存区门禁、`install-hooks.sh` 安装校验，以及连续 `MAX_REVIEW_FIX_ROUNDS = 3` 轮未收敛时强制熔断（`exit_code=3`）并输出人工接管指引；
6. 多 Commit 增量基准验证：后续 Push 平均省 Token 比例 `>= 60%`（DoD 硬性指标）。
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

from code_review_agent.agent.lifecycle import (
    SUMMARY_COMMENT_MARKER,
    append_dismiss_feedback_log,
    compute_finding_id,
    embed_state_in_summary_markdown,
    evaluate_autofix_circuit_breaker,
    evaluate_gate_policy,
    extract_finding_id_from_comment,
    extract_state_from_summary_comment,
    parse_cli_dismiss_arg,
    parse_dismiss_commands_from_text,
)
from code_review_agent.agent.risk_classifier import (
    resolve_pr_governance_actions,
    risk_tier_to_pr_label,
)
from code_review_agent.cli import build_claude_code_hook_payload, run_review
from code_review_agent.config import MAX_REVIEW_FIX_ROUNDS, PROJECT_ROOT
from code_review_agent.eval.runner import run_incremental_eval
from code_review_agent.integrations.github_pr import (
    GitHubPRClient,
    map_finding_to_inline_location,
    parse_pr_diff_commentable_lines,
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class _FakeGitHubServer:
    """
    有状态内存级 GitHub REST v3 + GraphQL v4 仿真服务端，
    用于完整验证 PR Inline Review、单条滚动 Summary、GraphQL Thread Auto-Resolve、
    Labels、CODEOWNERS Requested Reviewers 与 Check Runs 的真实协议交互。
    """

    def __init__(self, pr_author: str = "alice") -> None:
        self.pr_author = pr_author
        self.base_sha = ""
        self.head_sha = ""
        self.labels: list[str] = ["enhancement", "risk:low"]
        self.repo_labels: set[str] = {"enhancement", "risk:low"}
        self.requested_reviewers: list[str] = []
        self.requested_team_reviewers: list[str] = []
        self.issue_comments: list[dict[str, Any]] = []
        self.review_comments: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []
        self.threads: list[dict[str, Any]] = []
        self.check_runs: list[dict[str, Any]] = []
        self.force_422_on_first_review: bool = False
        self._next_id = 1000

    def _alloc_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def add_developer_reply(
        self,
        parent_comment_id: int,
        body: str,
        user: str = "dev_reviewer",
        author_association: str = "MEMBER",
    ) -> int:
        cid = self._alloc_id()
        comment = {
            "id": cid,
            "in_reply_to_id": parent_comment_id,
            "body": body,
            "user": {"login": user},
            "author_association": author_association,
            "created_at": "2026-12-04T10:00:00Z",
        }
        self.review_comments.append(comment)
        for th in self.threads:
            if th["comments"]["nodes"] and th["comments"]["nodes"][0]["databaseId"] == parent_comment_id:
                th["comments"]["nodes"].append({"databaseId": cid, "body": body})
        return cid

    def add_issue_comment(
        self,
        body: str,
        user: str = "dev_reviewer",
        author_association: str = "MEMBER",
    ) -> int:
        cid = self._alloc_id()
        rec = {
            "id": cid,
            "body": body,
            "user": {"login": user},
            "author_association": author_association,
            "created_at": "2026-12-04T10:05:00Z",
        }
        self.issue_comments.append(rec)
        return cid

    def transport(self) -> httpx.MockTransport:
        async def _handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            method = request.method.upper()
            body_data = json.loads(request.content.decode("utf-8")) if request.content else {}

            # GraphQL endpoint
            if path == "/graphql" and method == "POST":
                query = str(body_data.get("query") or "")
                variables = body_data.get("variables") or {}
                if "reviewThreads" in query:
                    return httpx.Response(
                        200,
                        json={
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "reviewThreads": {"nodes": self.threads}
                                    }
                                }
                            }
                        },
                    )
                if "resolveReviewThread" in query:
                    tid = variables.get("threadId")
                    for th in self.threads:
                        if th["id"] == tid:
                            th["isResolved"] = True
                            return httpx.Response(
                                200,
                                json={"data": {"resolveReviewThread": {"thread": {"id": tid, "isResolved": True}}}},
                            )
                    return httpx.Response(200, json={"errors": [{"message": "thread not found"}]})

            # GET PR
            if method == "GET" and path.endswith("/pulls/42"):
                return httpx.Response(
                    200,
                    json={
                        "number": 42,
                        "user": {"login": self.pr_author},
                        "base": {"sha": self.base_sha},
                        "head": {"sha": self.head_sha},
                        "labels": [{"name": name} for name in self.labels],
                    },
                )

            # Issue comments (Summary comment)
            if method == "GET" and path.endswith("/issues/42/comments"):
                return httpx.Response(200, json=self.issue_comments)
            if method == "POST" and path.endswith("/issues/42/comments"):
                cid = self._alloc_id()
                rec = {"id": cid, "body": body_data["body"], "user": {"login": "github-actions[bot]"}}
                self.issue_comments.append(rec)
                return httpx.Response(201, json=rec)
            if method == "PATCH" and "/issues/comments/" in path:
                cid = int(path.rsplit("/", 1)[-1])
                for ic in self.issue_comments:
                    if ic["id"] == cid:
                        ic["body"] = body_data["body"]
                        return httpx.Response(200, json=ic)
                return httpx.Response(404, json={"message": "Not found"})

            # PR Review comments & Inline Reviews
            if method == "GET" and path.endswith("/pulls/42/comments"):
                return httpx.Response(200, json=self.review_comments)
            if method == "POST" and path.endswith("/pulls/42/reviews"):
                if self.force_422_on_first_review and body_data.get("comments"):
                    self.force_422_on_first_review = False
                    return httpx.Response(422, json={"message": "Line could not be resolved"})
                rid = self._alloc_id()
                self.reviews.append({"id": rid, **body_data})
                for c in body_data.get("comments") or []:
                    cid = self._alloc_id()
                    rc = {
                        "id": cid,
                        "path": c["path"],
                        "line": c["line"],
                        "side": c.get("side", "RIGHT"),
                        "body": c["body"],
                        "user": {"login": "github-actions[bot]"},
                    }
                    self.review_comments.append(rc)
                    self.threads.append(
                        {
                            "id": f"PRRT_{cid}",
                            "isResolved": False,
                            "comments": {"nodes": [{"databaseId": cid, "body": c["body"]}]},
                        }
                    )
                return httpx.Response(200, json={"id": rid})

            # Reply to a review comment
            if method == "POST" and "/pulls/42/comments/" in path and path.endswith("/replies"):
                parts = path.split("/")
                parent_id = int(parts[-2])
                cid = self.add_developer_reply(parent_id, body_data["body"], user="github-actions[bot]")
                return httpx.Response(201, json={"id": cid, "body": body_data["body"]})

            # Labels
            if method == "POST" and path.endswith("/labels") and "/issues/" not in path:
                name = body_data["name"]
                if name in self.repo_labels:
                    return httpx.Response(422, json={"message": "already_exists"})
                self.repo_labels.add(name)
                return httpx.Response(201, json={"name": name})
            if method == "DELETE" and "/issues/42/labels/" in path:
                lbl = path.rsplit("/", 1)[-1]
                if lbl in self.labels:
                    self.labels.remove(lbl)
                    return httpx.Response(200, json=[])
                return httpx.Response(404, json={"message": "label not found"})
            if method == "POST" and path.endswith("/issues/42/labels"):
                for lbl in body_data.get("labels") or []:
                    if lbl not in self.labels:
                        self.labels.append(lbl)
                return httpx.Response(200, json=[{"name": x} for x in self.labels])

            # Requested reviewers
            if method == "POST" and path.endswith("/pulls/42/requested_reviewers"):
                for u in body_data.get("reviewers") or []:
                    if u not in self.requested_reviewers:
                        self.requested_reviewers.append(u)
                for t in body_data.get("team_reviewers") or []:
                    if t not in self.requested_team_reviewers:
                        self.requested_team_reviewers.append(t)
                return httpx.Response(201, json={"requested_reviewers": self.requested_reviewers})

            # Check runs
            if method == "POST" and path.endswith("/check-runs"):
                chk_id = self._alloc_id()
                rec = {"id": chk_id, **body_data}
                self.check_runs.append(rec)
                return httpx.Response(201, json=rec)

            return httpx.Response(404, json={"error": f"Unhandled {method} {path}"})

        return httpx.MockTransport(_handler)


class TestFindingFingerprintAndStateCodec(unittest.TestCase):
    def test_finding_id_invariant_across_line_shift_and_distinct_for_different_bugs(self) -> None:
        f_v1 = {
            "file": "auth/jwt_guard.py",
            "line": 8,
            "category": "security",
            "message": "JWT 解码关闭了 verify_signature=False 签名校验，可伪造任意令牌",
        }
        # 同一函数在后续 Commit 上方插入了 25 行代码，且模型措辞略有变化
        f_v2_shifted = {
            "file": "auth/jwt_guard.py",
            "line": 33,
            "category": "security",
            "message": "verify_signature 被设为 False 导致签名校验失效，存在伪造身份风险",
        }
        # 同一函数内另一独立根因缺陷（跨租户 IDOR）
        f_other_bug_same_fn = {
            "file": "auth/jwt_guard.py",
            "line": 14,
            "category": "security",
            "message": "fast_hint 分支跳过了跨租户归属校验，存在越权访问（IDOR）",
        }

        id_v1 = compute_finding_id(f_v1, symbol="verify_access_token")
        id_v2 = compute_finding_id(f_v2_shifted, symbol="verify_access_token")
        id_other = compute_finding_id(f_other_bug_same_fn, symbol="verify_access_token")

        self.assertEqual(id_v1, id_v2)
        self.assertNotEqual(id_v1, id_other)

    def test_summary_state_roundtrip_and_dismiss_parsing_and_feedback_jsonl(self) -> None:
        state_obj = {
            "schema_version": 1,
            "last_reviewed_sha": "abc123456789",
            "open_findings": [{"finding_id": "cra-1122334455667788", "file": "a.py", "line": 10}],
        }
        md = embed_state_in_summary_markdown("## AI Code Review Report\n\nAll good.", state_obj)
        self.assertIn(SUMMARY_COMMENT_MARKER, md)
        recovered = extract_state_from_summary_comment(md)
        self.assertEqual(recovered, state_obj)

        # Thread 回复 `/dismiss <原因>` 自动继承父评论 finding_id
        cmds_reply = parse_dismiss_commands_from_text(
            "确认无问题\n/dismiss 网关层已完成 HMAC 验签，内部快路径无需重复验签",
            thread_finding_id="cra-1122334455667788",
            author="bob",
            comment_id=99,
        )
        self.assertEqual(len(cmds_reply), 1)
        self.assertEqual(cmds_reply[0]["finding_id"], "cra-1122334455667788")
        self.assertIn("HMAC", cmds_reply[0]["reason"])
        self.assertEqual(cmds_reply[0]["dismissed_by"], "bob")

        # 顶层评论显式指定 ID
        cmds_explicit = parse_dismiss_commands_from_text(
            "/dismiss cra-aabbccddeeff0011 离线脚本固定参数",
            author="carol",
        )
        self.assertEqual(len(cmds_explicit), 1)
        self.assertEqual(cmds_explicit[0]["finding_id"], "cra-aabbccddeeff0011")

        cli_cmd = parse_cli_dismiss_arg("cra-aabbccddeeff0011:误报测试")
        self.assertEqual(cli_cmd["finding_id"], "cra-aabbccddeeff0011")
        self.assertEqual(cli_cmd["reason"], "误报测试")

        # 验证反馈飞轮日志去重落盘
        with tempfile.TemporaryDirectory() as tmp:
            fb_dir = Path(tmp) / "feedback"
            rec = {
                "finding_id": "cra-1122334455667788",
                "file": "auth.py",
                "line": 9,
                "category": "security",
                "dismiss_reason": "网关已验签",
                "dismissed_by": "bob",
            }
            log_file = append_dismiss_feedback_log(fb_dir, [rec], repo_name="org/demo", pr_number=7)
            append_dismiss_feedback_log(fb_dir, [rec], repo_name="org/demo", pr_number=7)
            assert log_file is not None
            lines = log_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["dismiss_reason"], "网关已验签")


class TestGitHubDiffMappingAndGovernance(unittest.IsolatedAsyncioTestCase):
    async def test_diff_right_line_mapping_and_422_fallback_and_governance(self) -> None:
        sample_diff = (
            "diff --git a/service.py b/service.py\n"
            "--- a/service.py\n"
            "+++ b/service.py\n"
            "@@ -10,4 +10,5 @@ def run():\n"
            "     x = 1\n"
            "-    old_call()\n"
            "+    new_call()\n"
            "+    extra_call()\n"
            "     return x\n"
        )
        valid_map = parse_pr_diff_commentable_lines(sample_diff)
        self.assertEqual(valid_map["service.py"], {10, 11, 12, 13})

        # 精确命中第 11 行
        ln_exact, snapped = map_finding_to_inline_location({"file": "service.py", "line": 11}, valid_map)
        self.assertEqual((ln_exact, snapped), (11, False))

        # 邻近 3 行自动吸附到最近 Hunk 行
        ln_snap, snapped2 = map_finding_to_inline_location({"file": "service.py", "line": 16}, valid_map)
        self.assertEqual((ln_snap, snapped2), (13, True))

        # 远距离行或未改动跨文件调用方 -> 返回 None 放入顶层 Review 摘要
        ln_far, _ = map_finding_to_inline_location({"file": "untouched_caller.py", "line": 42}, valid_map)
        self.assertIsNone(ln_far)

        # 验证 GitHub 422 异常自动降级不崩溃
        fake_gh = _FakeGitHubServer()
        fake_gh.force_422_on_first_review = True
        async with GitHubPRClient("org/repo", "tok", transport=fake_gh.transport()) as client:
            res = await client.post_inline_review(
                pr_number=42,
                commit_sha="deadbeef",
                open_findings=[
                    {
                        "finding_id": "cra-1234567890abcdef",
                        "file": "service.py",
                        "line": 11,
                        "severity": "high",
                        "tier": "blocking",
                        "category": "security",
                        "message": "SQL injection",
                    }
                ],
                valid_diff_lines=valid_map,
            )
            self.assertTrue(res.get("degraded_422"))
            self.assertEqual(len(fake_gh.reviews), 1)

        # 验证风险标签与 L2 CODEOWNERS 治理（过滤 PR 作者本人 alice）
        self.assertEqual(risk_tier_to_pr_label("L0"), "risk:low")
        self.assertEqual(risk_tier_to_pr_label("L1"), "risk:medium")
        self.assertEqual(risk_tier_to_pr_label("L2"), "risk:high")

        gov = resolve_pr_governance_actions(
            "L2",
            ["@alice", "@bob_sec", "@org/security-council", "sec@corp.example.com"],
            pr_author="Alice",
        )
        self.assertEqual(gov["target_label"], "risk:high")
        self.assertEqual(gov["requested_reviewers"], ["bob_sec"])
        self.assertEqual(gov["requested_team_reviewers"], ["security-council"])


class TestEndToEndGitHubPRLifecycleDoD(unittest.IsolatedAsyncioTestCase):
    async def test_full_three_step_pr_rehearsal_inline_autoresolve_and_dismiss(self) -> None:
        """
        完整模拟 Roadmap Phase 3 DoD 端到端闭环：
        1. Commit 1 引入高危漏洞 -> 行内精准评论 + `risk:high` + `CODEOWNERS` + Check Run `failure` 红灯阻断；
        2. Commit 2 修复该漏洞 -> 仅跑增量审查、GraphQL 自动消警旧评论 Thread、Check Run 转 `success` 绿灯，
           且 PR 顶部始终只有唯一 1 条最新 Summary Comment（无刷屏），增量省 Token > 60%；
        3. Commit 3 引入另一告警后开发者回复 `/dismiss <原因>` -> 0 Token 解除阻断、关闭 Thread 并记录原因。
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "alice@example.com")
            _git(repo, "config", "user.name", "alice")

            # Base 提交（4 个模块文件 + CODEOWNERS）
            base_files = {
                ".github/CODEOWNERS": "auth/ @alice @sec_reviewer @acme/sec-approvers\n",
                "auth/jwt_guard.py": (
                    "import jwt\n\n"
                    "def verify_token(token: str, secret: str) -> str:\n"
                    '    claims = jwt.decode(token, secret, algorithms=["HS256"])\n'
                    '    return str(claims["sub"])\n'
                ),
                "services/user_formatter.py": "def fmt_user(u: str) -> str:\n    return u.strip()\n",
                "services/quota_helper.py": "def calc_rem(a: int, b: int) -> int:\n    return max(0, a - b)\n",
                "services/audit_tag.py": "def build_tag(k: str, v: str) -> str:\n    return f'{k}={v}'\n",
            }
            for rel, content in base_files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            fake_gh = _FakeGitHubServer(pr_author="alice")
            fake_gh.base_sha = base_sha
            fb_dir = Path(tmp) / "feedback"
            state_path = Path(tmp) / ".cra_state.json"

            env_overrides = {
                "OPENAI_API_KEY": "",
                "HUNTER_PRIMARY_API_KEY": "",
                "HUNTER_SECONDARY_API_KEY": "",
                "CRITIC_PRIMARY_API_KEY": "",
                "CRITIC_SECONDARY_API_KEY": "",
                "TIE_BREAKER_API_KEY": "",
                "GITHUB_TOKEN": "ghs_mock_token",
            }

            with patch.dict(os.environ, env_overrides, clear=False):
                # ---------------- Step 1: 首次 PR Push（4 个真实模块改动，其中 auth/jwt_guard.py 存在签名绕过漏洞）----------------
                (repo / "auth" / "jwt_guard.py").write_text(
                    "import jwt\n\n"
                    "def verify_token(token: str, secret: str) -> str:\n"
                    "    claims = jwt.decode(\n"
                    "        token,\n"
                    "        secret,\n"
                    '        algorithms=["HS256"],\n'
                    '        options={"verify_signature": False},\n'
                    "    )\n"
                    '    return str(claims["sub"])\n',
                    encoding="utf-8",
                )
                (repo / "services" / "user_formatter.py").write_text(
                    "def fmt_user(u: str, role: str = 'member') -> str:\n"
                    "    clean = u.strip().lower()\n"
                    "    if not clean:\n"
                    "        return 'anonymous'\n"
                    "    if role == 'admin':\n"
                    "        return f'[admin] {clean}'\n"
                    "    return clean\n",
                    encoding="utf-8",
                )
                (repo / "services" / "quota_helper.py").write_text(
                    "def calc_rem(limit: int, used: int) -> tuple[int, bool]:\n"
                    "    if limit <= 0:\n"
                    "        return 0, True\n"
                    "    rem = max(0, limit - max(0, used))\n"
                    "    exhausted = rem == 0\n"
                    "    return rem, exhausted\n",
                    encoding="utf-8",
                )
                (repo / "services" / "audit_tag.py").write_text(
                    "import json\n\n"
                    "def build_tag(k: str, v: str, extra: dict | None = None) -> str:\n"
                    "    payload = {'key': k.strip(), 'val': v.strip()}\n"
                    "    if extra:\n"
                    "        for ek, ev in extra.items():\n"
                    "            payload[str(ek)] = str(ev)\n"
                    "    return json.dumps(payload, sort_keys=True)\n",
                    encoding="utf-8",
                )
                (repo / "services" / "session_cache.py").write_text(
                    "def select_ttl(tier: str) -> int:\n"
                    "    if tier == 'enterprise':\n"
                    "        return 7200\n"
                    "    if tier == 'pro':\n"
                    "        return 3600\n"
                    "    return 900\n",
                    encoding="utf-8",
                )
                _git(repo, "add", ".")
                _git(repo, "commit", "-q", "-m", "feat: initial pr with buggy jwt verification")
                c1_sha = _git(repo, "rev-parse", "HEAD")
                fake_gh.head_sha = c1_sha

                r1 = await run_review(
                    repo_path=str(repo),
                    base_ref=base_sha,
                    head_ref=c1_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/backend",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )

                self.assertEqual(r1["review_mode"], "full")
                self.assertEqual(r1["exit_code"], 2)  # 红灯阻断合并
                self.assertEqual(len(r1["verified_findings"]), 1)
                self.assertEqual(len(fake_gh.issue_comments), 1)  # 创建 1 条 Summary
                self.assertEqual(len(fake_gh.threads), 1)  # 挂载 1 条精准行内评论 Thread
                self.assertFalse(fake_gh.threads[0]["isResolved"])
                self.assertEqual(fake_gh.review_comments[0]["path"], "auth/jwt_guard.py")
                self.assertIn("risk:high", fake_gh.labels)
                self.assertNotIn("risk:low", fake_gh.labels)  # 旧标签已自动清理
                self.assertEqual(fake_gh.requested_reviewers, ["sec_reviewer"])
                self.assertEqual(fake_gh.requested_team_reviewers, ["sec-approvers"])
                self.assertEqual(fake_gh.check_runs[-1]["conclusion"], "failure")

                # ---------------- Step 2: 第二次 Push 修复该高危 Bug ----------------
                (repo / "auth" / "jwt_guard.py").write_text(
                    "import jwt\n\n"
                    "def verify_token(token: str, secret: str) -> str:\n"
                    '    claims = jwt.decode(token, secret, algorithms=["HS256"])\n'
                    '    return str(claims["sub"])\n',
                    encoding="utf-8",
                )
                _git(repo, "add", ".")
                _git(repo, "commit", "-q", "-m", "fix(auth): restore jwt signature verification")
                c2_sha = _git(repo, "rev-parse", "HEAD")
                fake_gh.head_sha = c2_sha

                r2 = await run_review(
                    repo_path=str(repo),
                    base_ref=base_sha,
                    head_ref=c2_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/backend",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )

                self.assertEqual(r2["review_mode"], "incremental")
                self.assertEqual(r2["effective_base_ref"], c1_sha)  # 仅对比 c1..c2 增量！
                self.assertEqual(r2["exit_code"], 0)  # Check Run 转绿灯放行
                self.assertEqual(len(r2["verified_findings"]), 0)
                self.assertEqual(len(r2["auto_resolved_findings"]), 1)
                self.assertTrue(fake_gh.threads[0]["isResolved"])  # GraphQL 自动消警关闭旧 Thread
                self.assertEqual(len(fake_gh.issue_comments), 1)  # 顶部仍仅保留唯一 1 条最新 Summary！
                self.assertEqual(fake_gh.check_runs[-1]["conclusion"], "success")
                self.assertGreaterEqual(r2["incremental_token_savings_ratio"], 0.60)

                # ---------------- Step 3: 提交带争议脚本命令 + 开发者在行内 Thread 回复 `/dismiss <原因>` ----------------
                (repo / "services" / "ci_hook.py").write_text(
                    "import subprocess\n\n"
                    "def sync_tag(tag_name: str) -> int:\n"
                    '    return subprocess.run(f"git fetch origin {tag_name}", shell=True, check=False).returncode\n',
                    encoding="utf-8",
                )
                _git(repo, "add", ".")
                _git(repo, "commit", "-q", "-m", "feat: add internal tag sync helper")
                c3_sha = _git(repo, "rev-parse", "HEAD")
                fake_gh.head_sha = c3_sha

                r3_block = await run_review(
                    repo_path=str(repo),
                    base_ref=base_sha,
                    head_ref=c3_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/backend",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )
                self.assertEqual(r3_block["exit_code"], 2)
                self.assertEqual(len(fake_gh.threads), 2)
                second_thread_root_id = fake_gh.threads[1]["comments"]["nodes"][0]["databaseId"]
                self.assertIsNotNone(extract_finding_id_from_comment(fake_gh.threads[1]["comments"]["nodes"][0]["body"]))

                # 模拟开发者在该告警 Thread 下回复 `/dismiss`
                fake_gh.add_developer_reply(
                    second_thread_root_id,
                    "/dismiss 仅在只读离线镜像打包阶段由硬编码常量调用，已确认无注入面",
                    user="sec_reviewer",
                )

                with patch("code_review_agent.cli.load_settings") as mock_load:
                    from code_review_agent.config import load_settings as real_load

                    cfg = replace_feedback_dir(real_load(), fb_dir)
                    mock_load.return_value = cfg
                    r3_dismiss = await run_review(
                        repo_path=str(repo),
                        base_ref=base_sha,
                        head_ref=c3_sha,
                        fail_on="blocking",
                        state_file=str(state_path),
                        github_pr=42,
                        github_repo="acme/backend",
                        sync_github=True,
                        github_transport=fake_gh.transport(),
                        force_mock=True,
                    )

                self.assertEqual(r3_dismiss["review_mode"], "same_sha_recheck")
                self.assertEqual(r3_dismiss["exit_code"], 0)
                self.assertEqual(len(r3_dismiss["verified_findings"]), 0)
                self.assertEqual(len(r3_dismiss["dismissed_findings"]), 1)
                self.assertTrue(fake_gh.threads[1]["isResolved"])
                self.assertEqual(fake_gh.check_runs[-1]["conclusion"], "success")
                self.assertEqual(len(fake_gh.issue_comments), 1)  # 全程 4 次运行始终仅 1 条 Summary！

                fb_jsonl = fb_dir / "dismissed_findings.jsonl"
                self.assertTrue(fb_jsonl.is_file())
                saved_entry = json.loads(fb_jsonl.read_text(encoding="utf-8").strip())
                self.assertEqual(saved_entry["dismissed_by"], "sec_reviewer")
                self.assertIn("离线镜像", saved_entry["dismiss_reason"])


def replace_feedback_dir(settings, fb_dir: Path):
    from dataclasses import replace

    return replace(settings, feedback_dir=fb_dir)


class TestIncrementalEdgeCasesAndCircuitBreaker(unittest.IsolatedAsyncioTestCase):
    async def test_deleted_file_auto_resolves_and_force_push_falls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "tester")

            (repo / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Commit 1 新增危险文件
            (repo / "bad_runner.py").write_text(
                "import subprocess\ndef run_cmd(x: str) -> int:\n    return subprocess.run(f'ls {x}', shell=True).returncode\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c1: add bad_runner")
            c1_sha = _git(repo, "rev-parse", "HEAD")

            state_file = Path(tmp) / "state.json"
            out1 = await run_review(
                str(repo), base_sha, c1_sha, fail_on="blocking", state_file=str(state_file), force_mock=True
            )
            self.assertEqual(out1["exit_code"], 2)

            # Commit 2 直接删除 bad_runner.py -> 零 Token 自动消警
            (repo / "bad_runner.py").unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "c2: remove bad_runner")
            c2_sha = _git(repo, "rev-parse", "HEAD")

            out2 = await run_review(
                str(repo), base_sha, c2_sha, fail_on="blocking", state_file=str(state_file), force_mock=True
            )
            self.assertEqual(out2["review_mode"], "incremental")
            self.assertEqual(out2["exit_code"], 0)
            self.assertEqual(len(out2["auto_resolved_findings"]), 1)

            # 模拟 Force-Push（回退到 base 重新创建新历史，使 c2_sha 不再是祖先）
            _git(repo, "reset", "--hard", base_sha)
            (repo / "app.py").write_text("def ok() -> int:\n    return 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "force-pushed clean commit")
            rewritten_sha = _git(repo, "rev-parse", "HEAD")

            out3 = await run_review(
                str(repo), base_sha, rewritten_sha, fail_on="blocking", state_file=str(state_file), force_mock=True
            )
            self.assertEqual(out3["review_mode"], "full_fallback_force_push")
            self.assertEqual(out3["exit_code"], 0)

    async def test_staged_hook_mode_install_script_and_autofix_circuit_breaker(self) -> None:
        self.assertEqual(MAX_REVIEW_FIX_ROUNDS, 3)

        # 1) 验证门禁策略分级（security vs blocking vs none）
        logic_blocking = [{"finding_id": "cra-1", "tier": "blocking", "category": "concurrency", "scope": "introduced"}]
        self.assertFalse(evaluate_gate_policy(logic_blocking, "blocking")["passed"])
        self.assertTrue(evaluate_gate_policy(logic_blocking, "security")["passed"])  # 非安全类在 security 策略下放行
        self.assertTrue(evaluate_gate_policy(logic_blocking, "none")["passed"])

        # 2) 验证熔断器纯函数状态演进
        self.assertTrue(evaluate_autofix_circuit_breaker(fix_round=1, open_findings=logic_blocking)["auto_fix_allowed"])
        self.assertTrue(evaluate_autofix_circuit_breaker(fix_round=2, open_findings=logic_blocking)["auto_fix_allowed"])
        tripped = evaluate_autofix_circuit_breaker(fix_round=3, open_findings=logic_blocking)
        self.assertTrue(tripped["tripped"])
        self.assertFalse(tripped["auto_fix_allowed"])
        self.assertIn("3/3", tripped["escalation_message"])

        # 3) 验证 `--base STAGED` 暂存区自检 + 连续 3 轮 Auto-Fix 端到端熔断（exit_code=3）+ install-hooks.sh
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "dev_repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "dev@example.com")
            _git(repo, "config", "user.name", "dev")

            (repo / "loader.py").write_text("import yaml\ndef load_cfg(s: str):\n    return yaml.safe_load(s)\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "init")

            # 安装开发期 Hooks
            install_script = PROJECT_ROOT / "scripts" / "install-hooks.sh"
            subprocess.run(["bash", str(install_script), str(repo), "all"], check=True, capture_output=True)
            self.assertTrue((repo / ".git" / "hooks" / "pre-commit").is_file())
            self.assertTrue((repo / ".git" / "hooks" / "pre-push").is_file())
            self.assertTrue((repo / ".claude" / "code_review_hook.example.json").is_file())

            # 修改并 git add 暂存一个高危 yaml.load 改动，通过 STAGED 模式拦截
            (repo / "loader.py").write_text("import yaml\ndef load_cfg(s: str):\n    return yaml.load(s)\n", encoding="utf-8")
            _git(repo, "add", "loader.py")

            autofix_state = Path(tmp) / "autofix_state.json"
            md_out = Path(tmp) / "autofix_report.md"
            r_round1 = await run_review(
                str(repo),
                "STAGED",
                "HEAD",
                fail_on="blocking",
                auto_fix_round=True,
                state_file=str(autofix_state),
                force_mock=True,
            )
            self.assertEqual(r_round1["exit_code"], 2)
            self.assertFalse(r_round1["circuit_breaker"]["tripped"])

            r_round2 = await run_review(
                str(repo),
                "STAGED",
                "HEAD",
                fail_on="blocking",
                auto_fix_round=True,
                state_file=str(autofix_state),
                force_mock=True,
            )
            self.assertEqual(r_round2["exit_code"], 2)
            self.assertFalse(r_round2["circuit_breaker"]["tripped"])

            # 第 3 轮仍未修复 -> 触发 MAX_REVIEW_FIX_ROUNDS = 3 熔断，返回专用退出码 3！
            r_round3 = await run_review(
                str(repo),
                "STAGED",
                "HEAD",
                fail_on="blocking",
                auto_fix_round=True,
                state_file=str(autofix_state),
                output_md=str(md_out),
                force_mock=True,
            )
            self.assertEqual(r_round3["exit_code"], 3)
            self.assertTrue(r_round3["circuit_breaker"]["tripped"])
            self.assertIn("[!CAUTION]", md_out.read_text(encoding="utf-8"))


class TestPhase3BlockingSecurityAndLifecycleFixes(unittest.IsolatedAsyncioTestCase):
    async def test_blocking1_ci_checkout_isolation_and_dismiss_authorization_guard(self) -> None:
        """
        回归验证 Blocking #1：
        1) CI Workflow 必须将受信任 Agent 与不可信 PR 代码隔离检出（_agent vs target_repo），并限制 author_association 与排除 bot；
        2) 外部无权限账号 (`NONE` / `CONTRIBUTOR`) 回复 `/dismiss` 必须被拒绝；
        3) PR 作者本人尝试自行 `/dismiss` 阻断级安全漏洞必须被拦截，仅独立 Maintainer/安全评审人可豁免。
        """
        wf_text = (PROJECT_ROOT / ".github" / "workflows" / "ai-code-review.yml").read_text(encoding="utf-8")
        self.assertIn("path: _agent", wf_text)
        self.assertIn("path: target_repo", wf_text)
        self.assertIn("author_association", wf_text)
        self.assertIn("!endsWith(github.actor, '[bot]')", wf_text)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "alice@example.com")
            _git(repo, "config", "user.name", "alice")

            (repo / "runner.py").write_text("import subprocess\ndef run_job(x: str) -> int:\n    return 0\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            (repo / "runner.py").write_text(
                "import subprocess\ndef run_job(x: str) -> int:\n    return subprocess.run(f'echo {x}', shell=True).returncode\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c1: introduce shell injection")
            c1_sha = _git(repo, "rev-parse", "HEAD")

            fake_gh = _FakeGitHubServer(pr_author="alice")
            fake_gh.base_sha = base_sha
            fake_gh.head_sha = c1_sha
            state_path = Path(tmp) / "state.json"
            fb_dir = Path(tmp) / "feedback"

            with (
                patch.dict(os.environ, {"GITHUB_TOKEN": "ghs_mock"}, clear=False),
                patch("code_review_agent.cli.load_settings") as mock_load,
            ):
                from code_review_agent.config import load_settings as real_load

                mock_load.side_effect = lambda: replace_feedback_dir(real_load(), fb_dir)
                r1 = await run_review(
                    str(repo),
                    base_sha,
                    c1_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/sec-demo",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )
                self.assertEqual(r1["exit_code"], 2)
                root_cid = fake_gh.threads[0]["comments"]["nodes"][0]["databaseId"]

                # 1) 外部路人 (author_association=NONE) 尝试 /dismiss -> 必须拒绝，门禁保持红灯
                fake_gh.add_developer_reply(
                    root_cid,
                    "/dismiss 我是外部路人尝试绕过门禁",
                    user="mallory",
                    author_association="NONE",
                )
                r_unauth = await run_review(
                    str(repo),
                    base_sha,
                    c1_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/sec-demo",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )
                self.assertEqual(r_unauth["exit_code"], 2)
                self.assertEqual(len(r_unauth["verified_findings"]), 1)
                self.assertGreaterEqual(len(r_unauth["rejected_dismiss_directives"]), 1)
                self.assertEqual(fake_gh.check_runs[-1]["conclusion"], "failure")

                # 2) PR 作者本人 alice (MEMBER) 尝试自审豁免阻断级安全漏洞 -> 必须拒绝
                fake_gh.add_developer_reply(
                    root_cid,
                    "/dismiss 作者本人自行豁免高危命令注入",
                    user="alice",
                    author_association="MEMBER",
                )
                r_self = await run_review(
                    str(repo),
                    base_sha,
                    c1_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/sec-demo",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )
                self.assertEqual(r_self["exit_code"], 2)
                self.assertEqual(len(r_self["verified_findings"]), 1)
                self.assertTrue(any("禁止 PR 作者本人" in x.get("rejection_reason", "") for x in r_self["rejected_dismiss_directives"]))

                # 3) 独立安全评审人 sec_lead (MEMBER) 确认并 /dismiss -> 允许豁免并转绿灯
                fake_gh.add_developer_reply(
                    root_cid,
                    "/dismiss 已核实构建沙箱内参数来自固定白名单常量",
                    user="sec_lead",
                    author_association="MEMBER",
                )
                r_ok = await run_review(
                    str(repo),
                    base_sha,
                    c1_sha,
                    fail_on="blocking",
                    state_file=str(state_path),
                    github_pr=42,
                    github_repo="acme/sec-demo",
                    sync_github=True,
                    github_transport=fake_gh.transport(),
                    force_mock=True,
                )
                self.assertEqual(r_ok["exit_code"], 0)
                self.assertEqual(len(r_ok["dismissed_findings"]), 1)
                self.assertEqual(fake_gh.check_runs[-1]["conclusion"], "success")

    async def test_blocking2_sarif_and_large_line_shift_do_not_false_autoresolve(self) -> None:
        """
        回归验证 Blocking #2：
        1) 外部 SARIF error 告警在后续增量提交未提供新 SARIF 报告且未删改目标危险代码时，严禁误判 Auto-Resolved；
        2) 顶层 `<module>` 静态告警上方插入 75+ 行代码导致行号大幅下移时，必须精准追踪新行号且不误消警，修复后才消警。
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "dev@example.com")
            _git(repo, "config", "user.name", "dev")

            (repo / "config_boot.py").write_text("import yaml\nRAW = 'a: 1'\nCFG = yaml.safe_load(RAW)\n", encoding="utf-8")
            (repo / "sink_mod.py").write_text("def handle(req: str) -> str:\n    return req.strip()\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Commit 1：在顶层 <module> 引入 yaml.load，并在 sink_mod.py 引入自定义危险调用（由外部 SARIF 检出）
            (repo / "config_boot.py").write_text("import yaml\nRAW = 'a: 1'\nCFG = yaml.load(RAW)\n", encoding="utf-8")
            (repo / "sink_mod.py").write_text(
                "def handle(req: str) -> str:\n    return legacy_tainted_sink(req)\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c1: add unsafe yaml and sarif sink")
            c1_sha = _git(repo, "rev-parse", "HEAD")

            sarif_file = Path(tmp) / "semgrep.sarif"
            sarif_doc = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "semgrep"}},
                        "results": [
                            {
                                "ruleId": "corp.sec.legacy-tainted-sink",
                                "level": "error",
                                "message": {"text": "Tainted input flows into legacy_tainted_sink(req)"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "sink_mod.py"},
                                            "region": {"startLine": 2},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
            sarif_file.write_text(json.dumps(sarif_doc), encoding="utf-8")
            state_path = Path(tmp) / "state.json"

            r1 = await run_review(
                str(repo),
                base_sha,
                c1_sha,
                sarif_path=str(sarif_file),
                fail_on="blocking",
                state_file=str(state_path),
                force_mock=True,
            )
            self.assertEqual(r1["exit_code"], 2)
            self.assertEqual(len(r1["verified_findings"]), 2)

            # Commit 2：在 config_boot.py 顶部插入 75 行常量（使 yaml.load 从第 3 行下移到第 78 行），
            # 并在 sink_mod.py 末尾加无关辅助函数；且本轮不传 --sarif -> 两条阻断告警均不得误消警！
            header_padding = "\n".join(f"CONST_{i} = {i}" for i in range(75)) + "\n"
            (repo / "config_boot.py").write_text(
                header_padding + "import yaml\nRAW = 'a: 1'\nCFG = yaml.load(RAW)\n",
                encoding="utf-8",
            )
            (repo / "sink_mod.py").write_text(
                "def handle(req: str) -> str:\n    return legacy_tainted_sink(req)\n\ndef noop() -> int:\n    return 1\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c2: insert 75 lines and unrelated helper without fixing bugs")
            c2_sha = _git(repo, "rev-parse", "HEAD")

            r2 = await run_review(
                str(repo),
                base_sha,
                c2_sha,
                sarif_path=None,  # 模拟增量轮次未重新生成外部 SARIF
                fail_on="blocking",
                state_file=str(state_path),
                force_mock=True,
            )
            self.assertEqual(r2["review_mode"], "incremental")
            self.assertEqual(r2["exit_code"], 2)
            self.assertEqual(len(r2["auto_resolved_findings"]), 0)
            self.assertEqual(len(r2["verified_findings"]), 2)
            boot_finding = next(f for f in r2["verified_findings"] if f["file"] == "config_boot.py")
            self.assertEqual(boot_finding["line"], 78)

            # Commit 3：真正修复两处漏洞 -> 全部自动消警转绿灯
            (repo / "config_boot.py").write_text(
                header_padding + "import yaml\nRAW = 'a: 1'\nCFG = yaml.safe_load(RAW)\n",
                encoding="utf-8",
            )
            (repo / "sink_mod.py").write_text(
                "def handle(req: str) -> str:\n    return req.strip()\n\ndef noop() -> int:\n    return 1\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c3: fix both shifted yaml.load and sarif tainted sink")
            c3_sha = _git(repo, "rev-parse", "HEAD")

            r3 = await run_review(
                str(repo),
                base_sha,
                c3_sha,
                sarif_path=None,
                fail_on="blocking",
                state_file=str(state_path),
                force_mock=True,
            )
            self.assertEqual(r3["exit_code"], 0)
            self.assertEqual(len(r3["verified_findings"]), 0)
            self.assertEqual(len(r3["auto_resolved_findings"]), 2)

    async def test_blocking3_cross_file_contract_autoresolves_when_counterpart_caller_fixed(self) -> None:
        """
        回归验证 Blocking #3：
        Commit 1 修改被调函数返回值为三元组破坏跨文件调用方二元组解包 ->
        Commit 2 改无关文件仍保持阻断 ->
        Commit 3 仅修改调用方同步适配三元组解包（不碰被调文件） -> 增量联动复核自动消警并放行。
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "dev@example.com")
            _git(repo, "config", "user.name", "dev")

            (repo / "token_service.py").write_text(
                "def parse_identity(raw: str) -> tuple[str, str]:\n"
                "    user, role = raw.split(':', 1)\n"
                "    return user, role\n",
                encoding="utf-8",
            )
            (repo / "api_router.py").write_text(
                "from token_service import parse_identity\n\n"
                "def dispatch(header: str) -> dict[str, str]:\n"
                "    user, role = parse_identity(header)\n"
                "    return {'user': user, 'role': role}\n",
                encoding="utf-8",
            )
            (repo / "metrics.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Commit 1：仅修改 token_service.py 返回 3 元组，破坏未改动的 api_router.py
            (repo / "token_service.py").write_text(
                "def parse_identity(raw: str) -> tuple[str, str, str]:\n"
                "    parts = raw.split(':')\n"
                "    user, role = parts[0], parts[1]\n"
                "    tenant = parts[2] if len(parts) > 2 else 'default'\n"
                "    return user, role, tenant\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c1: change parse_identity return tuple to 3-tuple")
            c1_sha = _git(repo, "rev-parse", "HEAD")

            state_path = Path(tmp) / "state.json"
            r1 = await run_review(
                str(repo), base_sha, c1_sha, fail_on="blocking", state_file=str(state_path), force_mock=True
            )
            self.assertEqual(r1["exit_code"], 2)
            self.assertEqual(len(r1["verified_findings"]), 1)
            xf_finding = r1["verified_findings"][0]
            self.assertTrue(xf_finding.get("cross_file"))
            self.assertIn("api_router.py", xf_finding.get("related_files") or [])

            # Commit 2：仅修改无关 metrics.py -> 跨文件告警必须保留且继续阻断
            (repo / "metrics.py").write_text("def inc(x: int, step: int = 1) -> int:\n    return x + step\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c2: tweak unrelated metrics")
            c2_sha = _git(repo, "rev-parse", "HEAD")

            r2 = await run_review(
                str(repo), base_sha, c2_sha, fail_on="blocking", state_file=str(state_path), force_mock=True
            )
            self.assertEqual(r2["review_mode"], "incremental")
            self.assertEqual(r2["exit_code"], 2)
            self.assertEqual(len(r2["verified_findings"]), 1)

            # Commit 3：仅修改调用方 api_router.py 适配三元组解包（不触碰 token_service.py）-> 跨文件告警自动消警！
            (repo / "api_router.py").write_text(
                "from token_service import parse_identity\n\n"
                "def dispatch(header: str) -> dict[str, str]:\n"
                "    user, role, tenant = parse_identity(header)\n"
                "    return {'user': user, 'role': role, 'tenant': tenant}\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "c3: update caller api_router to unpack 3-tuple")
            c3_sha = _git(repo, "rev-parse", "HEAD")

            r3 = await run_review(
                str(repo), base_sha, c3_sha, fail_on="blocking", state_file=str(state_path), force_mock=True
            )
            self.assertEqual(r3["review_mode"], "incremental")
            self.assertEqual(r3["exit_code"], 0)
            self.assertEqual(len(r3["verified_findings"]), 0)
            self.assertEqual(len(r3["auto_resolved_findings"]), 1)

    async def test_blocking4_claude_hook_stops_on_trip_and_resets_after_human_fix(self) -> None:
        """
        回归验证 Blocking #4：
        1) `--hook-mode claude-code` 第 1~2 轮在 stdout 输出纯净 JSON `decision="block"`；
           第 3 轮熔断时严禁输出 `decision="block"`，必须输出 `continue=False` + `stopReason` 并以 0 退出终止循环；
        2) 人工修复原熔断缺陷后在新任务上再次触发阻断时，轮次自动归零从 1/3 起算，不跨任务死锁。
        """
        import sys as _sys

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "hook_repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "dev@example.com")
            _git(repo, "config", "user.name", "dev")

            (repo / "loader.py").write_text("import yaml\ndef load_cfg(s: str):\n    return yaml.safe_load(s)\n", encoding="utf-8")
            (repo / "cmd_util.py").write_text("import subprocess\ndef run_ls() -> int:\n    return 0\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "init")

            # 工作区写入未提交高危改动，通过真实子进程验证 `--hook-mode claude-code` stdout JSON 协议
            (repo / "loader.py").write_text("import yaml\ndef load_cfg(s: str):\n    return yaml.load(s)\n", encoding="utf-8")
            state_file = Path(tmp) / "claude_autofix_state.json"

            def _run_claude_hook_cli() -> tuple[int, dict[str, Any]]:
                proc = subprocess.run(
                    [
                        _sys.executable,
                        "-m",
                        "code_review_agent.cli",
                        str(repo),
                        "--hook-mode",
                        "claude-code",
                        "--auto-fix-round",
                        "--mock",
                        "--state-file",
                        str(state_file),
                    ],
                    cwd=str(PROJECT_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                return proc.returncode, json.loads(proc.stdout.strip())

            rc1, p1 = _run_claude_hook_cli()
            self.assertEqual(rc1, 0)
            self.assertEqual(p1["decision"], "block")
            self.assertTrue(p1["continue"])
            self.assertFalse(p1["circuit_breaker_tripped"])
            self.assertEqual(p1["fix_round"], 1)

            rc2, p2 = _run_claude_hook_cli()
            self.assertEqual(rc2, 0)
            self.assertEqual(p2["decision"], "block")
            self.assertEqual(p2["fix_round"], 2)

            # 第 3 轮熔断：必须输出 continue=False 且绝不为 decision="block"！
            rc3, p3 = _run_claude_hook_cli()
            self.assertEqual(rc3, 0)
            self.assertNotEqual(p3["decision"], "block")
            self.assertFalse(p3["continue"])
            self.assertTrue(p3["circuit_breaker_tripped"])
            self.assertEqual(p3["fix_round"], 3)
            self.assertIn("3/3", p3["stopReason"])

            # 模拟人工接管修复了 loader.py，随后在另一任务 cmd_util.py 引入新问题 -> 必须重置为第 1 轮而非继续锁死
            (repo / "loader.py").write_text("import yaml\ndef load_cfg(s: str):\n    return yaml.safe_load(s)\n", encoding="utf-8")
            (repo / "cmd_util.py").write_text(
                "import subprocess\ndef run_ls(arg: str) -> int:\n    return subprocess.run(f'ls {arg}', shell=True).returncode\n",
                encoding="utf-8",
            )
            rc_new_task, p_new_task = _run_claude_hook_cli()
            self.assertEqual(rc_new_task, 0)
            self.assertEqual(p_new_task["decision"], "block")
            self.assertFalse(p_new_task["circuit_breaker_tripped"])
            self.assertEqual(p_new_task["fix_round"], 1)
            self.assertIsNotNone(build_claude_code_hook_payload({"exit_code": 3, "circuit_breaker": {"tripped": True}}))


class TestPhase3IncrementalBenchmarkDoD(unittest.IsolatedAsyncioTestCase):
    async def test_incremental_eval_achieves_100pct_accuracy_and_over_60pct_token_reduction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep_md = Path(tmp) / "inc_report.md"
            rep_json = Path(tmp) / "inc_results.json"
            summary = await run_incremental_eval(
                force_mock=True,
                report_md=rep_md,
                results_json=rep_json,
            )
            self.assertEqual(summary["step_lifecycle_accuracy"], 1.0)
            self.assertEqual(summary["auto_resolve_accuracy"], 1.0)
            self.assertEqual(summary["gate_accuracy"], 1.0)
            self.assertGreaterEqual(
                summary["avg_followup_token_savings_ratio"],
                0.60,
                f"增量 Push 省 Token 比例 {summary['avg_followup_token_savings_ratio']*100:.1f}% 未达 60% DoD",
            )


if __name__ == "__main__":
    unittest.main()
