"""健壮性回归测试：复现留出集首轮中断（单 Provider 一次超时拖垮整轮评测）并验证修复。"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from code_review_agent.agent.graph import build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.cli import build_json_report, render_markdown_report
from code_review_agent.config import Settings
from code_review_agent.llm.router import ModelEndpoint, ModelRouter

SINGLE_PROVIDER = Settings(
    openai_api_key="sk-single",
    openai_base_url="https://api.deepseek.com",
    llm_model="deepseek-flash",
)


def _completion(content: str):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=None))],
        usage=SimpleNamespace(prompt_tokens=5, completion_tokens=5),
    )


def _factory(behaviour):
    def factory(ep: ModelEndpoint):
        return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=behaviour)))

    return factory


class TestSingleProviderRetry(unittest.IsolatedAsyncioTestCase):
    async def test_transient_timeout_is_retried_on_same_endpoint(self) -> None:
        calls = {"n": 0}

        async def flaky(**kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("simulated hung TLS read")
            return _completion('{"findings": []}')

        router = ModelRouter(SINGLE_PROVIDER, client_factory=_factory(flaky), retry_backoff_seconds=0)
        res = await router.chat(role="hunter_primary", messages=[{"role": "user", "content": "x"}])
        self.assertEqual(calls["n"], 2)
        self.assertEqual(res.model, "deepseek-flash")
        self.assertEqual(router.provider_fallback_count, 1)

    async def test_heterogeneous_chain_does_not_add_same_endpoint_retry(self) -> None:
        router = ModelRouter(
            Settings(
                openai_api_key="sk",
                openai_base_url="https://openrouter.ai/api/v1",
                llm_model="deepseek/deepseek-chat",
                fast_llm_model="openai/gpt-4.1-mini",
            ),
            client_factory=_factory(None),
        )
        chain = router._candidate_chain("hunter_primary")
        self.assertEqual(len(chain), len({(e.model, e.provider) for e in chain}))


class TestGracefulDegradation(unittest.IsolatedAsyncioTestCase):
    async def test_persistent_llm_failure_degrades_instead_of_crashing(self) -> None:
        async def always_timeout(**kwargs):
            raise TimeoutError("provider down")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            run = lambda *a: subprocess.run(list(a), cwd=repo, check=True, capture_output=True)  # noqa: E731
            run("git", "init", "-q")
            run("git", "config", "user.email", "t@t.local")
            run("git", "config", "user.name", "T")
            (repo / "svc.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
            run("git", "add", ".")
            run("git", "commit", "-q", "-m", "base")
            (repo / "svc.py").write_text(
                "import subprocess\n\ndef f(x):\n    if x:\n        return subprocess.run(x, shell=True)\n    return None\n",
                encoding="utf-8",
            )
            run("git", "add", ".")
            run("git", "commit", "-q", "-m", "head")

            router = ModelRouter(SINGLE_PROVIDER, client_factory=_factory(always_timeout), retry_backoff_seconds=0)
            async with MCPToolHub() as hub:
                app = build_review_graph(hub, SINGLE_PROVIDER, router=router, quiet=True)
                result = await app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "degrade"}},
                )

        errors = result.get("review_errors") or []
        self.assertTrue(errors, "LLM 全部失败时应记录 review_errors 而不是抛异常")
        self.assertEqual(errors[0]["file"], "svc.py")
        self.assertEqual(result["verified_findings"], [])
        self.assertEqual(build_json_report(result, "a", "b")["review_errors"], errors)
        self.assertIn("审查不完整", render_markdown_report(result, "a", "b"))


if __name__ == "__main__":
    unittest.main()
