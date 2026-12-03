"""
Phase 1 全面单元测试套件：
1. ModelRouter 异构家族识别、同源单 Key 降级标记、单一 Provider 超时/限流/5xx 自动切换；
2. Mode B 双异构 Critic 共识、1:1 分歧触发 Tie-breaker 辩论终裁、漏输出 ID 重试与防 Fail-open (needs_manual_check)；
3. RiskClassifier L0/L1/L2 风险分级与 CODEOWNERS 后置覆盖解析；
4. 大文件 (>500 行) Diff Hunk 动态上下文窗口与 pre_existing 作用域护栏；
5. ReviewTracer 按模型真实计费、共识率统计及 CLI JSON/Markdown 报告结构完整性。
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from code_review_agent.agent.graph import (
    _needs_extra_mcp_verification,
    _normalize_finding,
    _verify_mode_a_batch,
    _verify_single_mode_b_item,
    build_review_graph,
)
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.risk_classifier import (
    classify_pr_risk,
    match_codeowners,
    parse_codeowners,
)
from code_review_agent.cli import build_json_report, render_markdown_report
from code_review_agent.config import RoleModelSpec, Settings
from code_review_agent.llm.router import ModelEndpoint, ModelRouter, infer_provider_family
from code_review_agent.mcp_servers.git_server import (
    parse_diff_hunk_ranges,
    read_diff_hunk_windows,
)
from code_review_agent.observability.tracer import ReviewTracer


def _fake_completion(content: str, prompt_tokens: int = 120, completion_tokens: int = 45) -> Any:
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=None))],
        usage=SimpleNamespace(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens),
    )


class _StubCompletions:
    def __init__(self, handler):
        self._handler = handler

    async def create(self, **kwargs):
        return await self._handler(**kwargs)


class _StubClient:
    def __init__(self, handler):
        self.chat = SimpleNamespace(completions=_StubCompletions(handler))


class TestModelRouterAndFallback(unittest.IsolatedAsyncioTestCase):
    def test_provider_family_inference_and_heterogeneity(self) -> None:
        self.assertEqual(infer_provider_family("anthropic/claude-sonnet-4", "https://openrouter.ai/api/v1"), "anthropic")
        self.assertEqual(infer_provider_family("openai/gpt-4.1-mini", "https://openrouter.ai/api/v1"), "openai")
        self.assertEqual(infer_provider_family("deepseek-flash", "https://api.deepseek.com"), "deepseek")
        self.assertEqual(infer_provider_family("google/gemini-2.5-flash", "https://openrouter.ai/api/v1"), "google")

        hetero_settings = Settings(
            openai_api_key="sk-or-test",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            critic_secondary=RoleModelSpec(model="google/gemini-2.5-flash"),
            tie_breaker=RoleModelSpec(model="anthropic/claude-sonnet-4"),
        )
        router = ModelRouter(hetero_settings)
        self.assertTrue(router.is_heterogeneous)
        self.assertEqual(router.degraded_models, [])

        homo_settings = Settings(
            openai_api_key="sk-single",
            openai_base_url="https://api.deepseek.com",
            llm_model="deepseek-flash",
        )
        homo_router = ModelRouter(homo_settings)
        self.assertFalse(homo_router.is_heterogeneous)
        self.assertTrue(any("homogenous_fallback" in d for d in homo_router.degraded_models))

    async def test_single_provider_timeout_graceful_fallback(self) -> None:
        """DoD: 单一 Provider 不可用/超时场景下，自动切换备用模型且记录 fallback 指标。"""
        settings = Settings(
            openai_api_key="sk-shared",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            hunter_secondary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            critic_primary=RoleModelSpec(model="google/gemini-2.5-flash"),
            llm_timeout_seconds=0.2,
        )

        def factory(ep: ModelEndpoint) -> _StubClient:
            async def handler(**kwargs):
                if ep.model == "deepseek/deepseek-chat":
                    raise TimeoutError("simulated upstream timeout")
                return _fake_completion('{"findings": []}')

            return _StubClient(handler)

        tracer = ReviewTracer("test_fallback")
        router = ModelRouter(settings, client_factory=factory)
        res = await router.chat(
            role="hunter_primary",
            messages=[{"role": "user", "content": "hi"}],
            tracer=tracer,
        )
        self.assertEqual(res.model, "openai/gpt-4.1-mini")
        self.assertEqual(res.degraded_from, "deepseek/deepseek-chat")
        self.assertEqual(router.provider_fallback_count, 1)
        self.assertEqual(tracer.provider_fallback_count, 1)
        self.assertTrue(any("runtime_fallback" in d for d in router.degraded_models))

    async def test_parallel_chat_isolates_dead_provider(self) -> None:
        """并发双路调用中若一路彻底失败，asyncio.gather(return_exceptions=True) 隔离异常不阻塞全局。"""
        settings = Settings(
            openai_api_key="sk-shared",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            critic_secondary=RoleModelSpec(model="anthropic/claude-3-5-haiku"),
        )

        def factory(ep: ModelEndpoint) -> _StubClient:
            async def handler(**kwargs):
                if "claude" in ep.model or "deepseek" in ep.model or (kwargs.get("messages", [{}])[0].get("content") == "fail_all"):
                    raise TimeoutError("provider down")
                return _fake_completion('{"verdict": "keep"}')

            return _StubClient(handler)

        router = ModelRouter(settings, client_factory=factory)
        outcomes = await router.parallel_chat(
            [
                {"role": "critic_primary", "messages": [{"role": "user", "content": "ok"}]},
                {"role": "critic_secondary", "messages": [{"role": "user", "content": "fail_all"}]},
            ]
        )
        self.assertEqual(len(outcomes), 2)
        self.assertFalse(isinstance(outcomes[0], BaseException))
        self.assertTrue(isinstance(outcomes[1], BaseException))
        self.assertTrue(any("parallel_degraded" in d for d in router.degraded_models))


class TestModeBVerificationAndAntiFailOpen(unittest.IsolatedAsyncioTestCase):
    async def test_mode_b_split_triggers_tie_breaker(self) -> None:
        settings = Settings(
            openai_api_key="sk-test",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            critic_secondary=RoleModelSpec(model="google/gemini-2.5-flash"),
            tie_breaker=RoleModelSpec(model="anthropic/claude-sonnet-4"),
            max_verify_steps=0,
        )

        def factory(ep: ModelEndpoint) -> _StubClient:
            async def handler(**kwargs):
                if ep.model == "openai/gpt-4.1-mini":
                    return _fake_completion(
                        '{"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "SQL injection reachable"}'
                    )
                if ep.model == "google/gemini-2.5-flash":
                    return _fake_completion(
                        '{"id": 0, "verdict": "drop", "scope": "introduced", "tier": "nit", "reason": "thought internal only"}'
                    )
                # tie_breaker decides keep
                return _fake_completion(
                    '{"verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Confirmed external query param"}'
                )

            return _StubClient(handler)

        router = ModelRouter(settings, client_factory=factory)
        tracer = ReviewTracer("test_tie_breaker")
        candidate = {
            "file": "repo.py",
            "line": 42,
            "category": "security",
            "severity": "high",
            "confidence": 0.92,
            "scope": "introduced",
            "tier": "blocking",
            "evidence": "ORDER BY f-string",
            "message": "SQL injection in ORDER BY",
        }
        bucket, out_item = await _verify_single_mode_b_item(
            idx=0,
            item=candidate,
            siblings=[candidate],
            router=router,
            hub=None,  # type: ignore[arg-type]
            tool_schemas=[],
            repo_path=".",
            file_diffs={"repo.py": "@@ -40,2 +40,4 @@\n+sql = f'SELECT * ORDER BY {col}'"},
            file_evidence={},
            max_verify_steps=0,
            semaphore=asyncio.Semaphore(2),
            tracer=tracer,
            log_fn=lambda _: None,
        )
        self.assertEqual(bucket, "kept")
        self.assertEqual(out_item["verification_mode"], "mode_b_tie_breaker")
        self.assertEqual(tracer.model_agreement_rate, 0.0)
        self.assertEqual(tracer.tie_breaker_rate, 1.0)

    async def test_mode_a_missing_id_retries_then_marks_needs_manual_check(self) -> None:
        settings = Settings(
            openai_api_key="sk-test",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            max_verify_steps=0,
        )
        call_count = 0

        def factory(ep: ModelEndpoint) -> _StubClient:
            async def handler(**kwargs):
                nonlocal call_count
                call_count += 1
                # Always omit id=1 to verify anti-fail-open protection
                return _fake_completion(
                    '{"decisions": [{"id": 0, "verdict": "keep", "scope": "introduced", "tier": "non_blocking", "reason": "valid"}]}'
                )

            return _StubClient(handler)

        router = ModelRouter(settings, client_factory=factory)
        cands = [
            {"file": "a.py", "line": 10, "category": "reliability", "severity": "medium", "confidence": 0.85, "message": "m0"},
            {"file": "a.py", "line": 20, "category": "logic", "severity": "medium", "confidence": 0.80, "message": "m1"},
        ]
        kept, folded, dropped = await _verify_mode_a_batch(
            router=router,
            hub=None,  # type: ignore[arg-type]
            tool_schemas=[],
            repo_path=".",
            candidates=cands,
            all_candidates_in_pr=cands,
            file_diffs={"a.py": "@@ -8,5 +8,15 @@"},
            file_evidence={},
            max_verify_steps=0,
            tracer=None,
            log_fn=lambda _: None,
        )
        self.assertEqual(call_count, 2)  # initial + 1 retry
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(dropped), 0)
        self.assertEqual(len(folded), 1)
        self.assertTrue(folded[0].get("needs_manual_check"))
        self.assertEqual(folded[0].get("critic_status"), "needs_manual_check")

    async def test_critic_mcp_triggered_on_truncated_or_windowed_evidence_for_both_seats(self) -> None:
        """回归验证：文件窗口超长截断或含省略区间时，Mode B 双席位均可按需调用只读 MCP 工具核验。"""
        # 小文件完整上下文无需额外 MCP
        self.assertFalse(
            _needs_extra_mcp_verification(
                {"small.py"},
                {"small.py": {"hunk_context": "1: def ok():\n2:     return 1", "is_truncated": False}},
                {"small.py": "@@ -1,1 +1,2 @@\n+    return 1"},
            )
        )
        # 即使 hunk_context 被切到前 6000 字符（无尾部 [已截断 标记），超 2400 字符或含 [省略未改动代码 仍触发 MCP
        sliced_6000 = ("x = 1\n" * 1200)[:6000]
        self.assertTrue(
            _needs_extra_mcp_verification(
                {"large.py"},
                {"large.py": {"hunk_context": sliced_6000}},
                {"large.py": "@@ -500,2 +500,4 @@"},
            )
        )
        self.assertTrue(
            _needs_extra_mcp_verification(
                {"windowed.py"},
                {"windowed.py": {"hunk_context": "... [省略未改动代码 1..520 行] ...\n521: pass"}},
            )
        )

        settings = Settings(
            openai_api_key="sk-test",
            openai_base_url="https://openrouter.ai/api/v1",
            llm_model="deepseek/deepseek-chat",
            critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
            critic_secondary=RoleModelSpec(model="google/gemini-2.5-flash"),
            max_verify_steps=2,
        )
        tools_seen_by_model: dict[str, bool] = {}
        steps_by_model: dict[str, int] = {}
        mcp_calls: list[tuple[str, dict[str, Any]]] = []

        class _FakeHub:
            async def call_namespaced_tool(self, fn_name: str, fn_args: dict[str, Any], repo_path: str) -> str:
                mcp_calls.append((fn_name, fn_args))
                return "10: ALLOWED_COLS = {'id', 'created_at'}"

        def factory(ep: ModelEndpoint) -> _StubClient:
            async def handler(**kwargs):
                steps_by_model[ep.model] = steps_by_model.get(ep.model, 0) + 1
                if steps_by_model[ep.model] == 1:
                    tools_seen_by_model[ep.model] = bool(kwargs.get("tools"))
                    tc = SimpleNamespace(
                        id="call_1",
                        function=SimpleNamespace(
                            name="git__read_file_lines",
                            arguments='{"file_path": "repo.py", "start_line": 1, "end_line": 20}',
                        ),
                    )
                    return SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tc]))],
                        usage=SimpleNamespace(prompt_tokens=80, completion_tokens=20),
                    )
                return _fake_completion(
                    '{"decisions": [{"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "verified via MCP"}]}'
                )

            return _StubClient(handler)

        router = ModelRouter(settings, client_factory=factory)
        tool_schemas = [{"type": "function", "function": {"name": "git__read_file_lines", "parameters": {"type": "object"}}}]
        candidate = {
            "file": "repo.py",
            "line": 540,
            "category": "security",
            "severity": "high",
            "confidence": 0.93,
            "scope": "introduced",
            "tier": "blocking",
            "evidence": "ORDER BY f-string",
            "message": "SQL injection in ORDER BY",
        }
        bucket, out_item = await _verify_single_mode_b_item(
            idx=0,
            item=candidate,
            siblings=[candidate],
            router=router,
            hub=_FakeHub(),  # type: ignore[arg-type]
            tool_schemas=tool_schemas,
            repo_path=".",
            file_diffs={"repo.py": "@@ -538,2 +538,4 @@\n+sql = f'SELECT * ORDER BY {col}'"},
            file_evidence={"repo.py": {"hunk_context": "... [省略未改动代码 1..500 行] ...\n540: sql = ..."}},
            max_verify_steps=2,
            semaphore=asyncio.Semaphore(2),
            tracer=None,
            log_fn=lambda _: None,
        )
        self.assertEqual(bucket, "kept")
        self.assertEqual(out_item["verification_mode"], "mode_b_consensus")
        self.assertTrue(tools_seen_by_model.get("openai/gpt-4.1-mini"))
        self.assertTrue(tools_seen_by_model.get("google/gemini-2.5-flash"))
        self.assertEqual(len(mcp_calls), 2)


class TestRiskClassifierHunkAndEndToEnd(unittest.IsolatedAsyncioTestCase):
    def test_codeowners_and_l0_l1_l2_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            gh = repo / ".github"
            gh.mkdir()
            (gh / "CODEOWNERS").write_text(
                "*\t@general-devs\n/billing/\t@payments-sec @finance-lead\n*.cpp\t@robotics-rt\n",
                encoding="utf-8",
            )
            rules = parse_codeowners(repo)
            owners, pat = match_codeowners("billing/ledger.py", rules)
            self.assertEqual(owners, ["@payments-sec", "@finance-lead"])
            self.assertEqual(pat, "/billing/")

            # L0: empty reviewable files
            r0 = classify_pr_risk(repo, [], {})
            self.assertEqual(r0.risk_tier, "L0")
            self.assertEqual(r0.recommended_human_approvals, 0)
            self.assertEqual(r0.max_explore_steps, 0)

            # L1: standard socket module
            r1 = classify_pr_risk(
                repo,
                [{"path": "net/client.py", "status": "M"}],
                {"net/client.py": "@@ -1,3 +1,8 @@\n+if ready:\n+    sock.connect((h, p))\n"},
            )
            self.assertEqual(r1.risk_tier, "L1")
            self.assertEqual(r1.recommended_human_approvals, 1)

            # L2: billing sensitive path + CODEOWNERS
            r2 = classify_pr_risk(
                repo,
                [{"path": "billing/ledger.py", "status": "M"}],
                {"billing/ledger.py": "@@ -1,2 +1,5 @@\n+self.balances[u] -= amt\n"},
            )
            self.assertEqual(r2.risk_tier, "L2")
            self.assertEqual(r2.recommended_human_approvals, 2)
            self.assertEqual(r2.max_explore_steps, 6)
            self.assertIn("@payments-sec", r2.codeowners)

            # 回归验证：短小无分支但含文件读取 I/O (Path.read_text) 的变更不得误入 L0 免审级
            r_file_io = classify_pr_risk(
                repo,
                [{"path": "storage/reader.py", "status": "M"}],
                {
                    "storage/reader.py": (
                        "@@ -3,2 +3,3 @@\n"
                        "+    target = root_dir / name\n"
                        '+    return target.read_text(encoding="utf-8")\n'
                    )
                },
            )
            self.assertEqual(r_file_io.risk_tier, "L1")
            self.assertEqual(r_file_io.recommended_human_approvals, 1)
            self.assertEqual(r_file_io.verification_mode, "mode_a_plus_high_b")

            # 对照：真正极小无分支且无任何 I/O 的纯算术/属性赋值改动仍保持 L0
            r_trivial = classify_pr_risk(
                repo,
                [{"path": "utils/math_ext.py", "status": "M"}],
                {"utils/math_ext.py": "@@ -1,2 +1,2 @@\n-    return a + b\n+    return a + b + offset\n"},
            )
            self.assertEqual(r_trivial.risk_tier, "L0")

    def test_dynamic_hunk_window_over_500_lines_and_scope_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lines = [f"x_{i} = {i}" for i in range(1, 621)]
            lines[559] = "def tail_handler(user_sort: str):"
            lines[560] = '    return f"SELECT * FROM t ORDER BY {user_sort}"'
            (repo / "big_service.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

            diff_text = "@@ -558,3 +559,4 @@\n+def tail_handler(user_sort: str):\n+    return f\"SELECT * FROM t ORDER BY {user_sort}\"\n"
            hunks = parse_diff_hunk_ranges(diff_text)
            self.assertEqual(hunks, [(559, 562)])

            window_text = read_diff_hunk_windows(
                repo_path=str(repo),
                file_path="big_service.py",
                diff_text=diff_text,
                context_lines=30,
                symbol_ranges=[[560, 565]],
            )
            self.assertIn("560: def tail_handler", window_text)
            self.assertIn("561:     return f\"SELECT * FROM t ORDER BY {user_sort}\"", window_text)
            self.assertNotIn("\n10: x_10 = 10\n", window_text)

            # Scope guard: line 20 in untouched function is auto-tagged pre_existing
            norm = _normalize_finding(
                raw={"file": "big_service.py", "line": 20, "category": "security", "severity": "high", "message": "old issue"},
                default_file="big_service.py",
                hunk_ranges=[(559, 562)],
                touched_symbols=[{"name": "tail_handler", "start_line": 560, "end_line": 562}],
                all_symbols=[
                    {"name": "legacy_fn", "start_line": 15, "end_line": 30},
                    {"name": "tail_handler", "start_line": 560, "end_line": 562},
                ],
                diff_text=diff_text,
                enable_scope_guard=True,
            )
            self.assertEqual(norm["scope"], "pre_existing")

    def test_tracer_per_model_pricing(self) -> None:
        tracer = ReviewTracer("pricing_test")
        tracer.record_span("s1", "llm", 0.0, {"model": "deepseek-flash"}, prompt_tokens=1_000_000, completion_tokens=0)
        tracer.record_span("s2", "critic", 0.0, {"model": "claude-sonnet-4"}, prompt_tokens=1_000_000, completion_tokens=0)
        tracer.record_critic_vote(agreed=True, used_tie_breaker=False)
        tracer.record_critic_vote(agreed=False, used_tie_breaker=True)
        summary = tracer.summary()

        self.assertAlmostEqual(summary["cost_by_model"]["deepseek-flash"]["estimated_cost_usd"], 0.07, places=4)
        self.assertAlmostEqual(summary["cost_by_model"]["claude-sonnet-4"]["estimated_cost_usd"], 3.00, places=4)
        self.assertAlmostEqual(summary["estimated_cost_usd"], 3.07, places=4)
        self.assertEqual(summary["model_agreement_rate"], 0.5)
        self.assertEqual(summary["tie_breaker_rate"], 0.5)

    async def test_end_to_end_graph_and_report_fields_in_mock_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
            (repo / "CODEOWNERS").write_text("ci_runner.py @sec-team\n", encoding="utf-8")
            (repo / "ci_runner.py").write_text("import subprocess\ndef run(b: str):\n    return 0\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=repo, check=True)

            (repo / "ci_runner.py").write_text(
                "import subprocess\ndef run(b: str):\n    cmd = f'git checkout {b}'\n    return subprocess.run(cmd, shell=True).returncode\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "head"], cwd=repo, check=True)

            settings = Settings(openai_api_key=None, openai_base_url=None, llm_model="mock")
            tracer = ReviewTracer("e2e_mock")
            async with MCPToolHub() as hub:
                app = build_review_graph(hub, settings, tracer=tracer, quiet=True)
                result = await app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "t-e2e"}},
                )

            json_rep = build_json_report(result, "HEAD~1", "HEAD")
            md_rep = render_markdown_report(result, "HEAD~1", "HEAD")

            self.assertEqual(json_rep["risk_tier"], "L2")
            self.assertEqual(json_rep["recommended_human_approvals"], 2)
            self.assertIn("@sec-team", json_rep["codeowners"])
            self.assertIn("model_agreement_rate", json_rep)
            self.assertIn("pr_explainer", json_rep)
            self.assertTrue(json_rep["pr_explainer"]["intent_summary"])
            self.assertEqual(len(json_rep["verified_findings"]), 1)

            self.assertIn("risk_tier", md_rep)
            self.assertIn("recommended_human_approvals", md_rep)
            self.assertIn("model_agreement_rate", md_rep)
            self.assertIn("PR Explainer", md_rep)


if __name__ == "__main__":
    unittest.main()
