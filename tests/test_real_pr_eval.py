"""S0 真实 Python PR 采集器与评测底座的单元测试（覆盖 git 回溯、留出集锁、worktree 隔离与人工裁决闭环）。"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from code_review_agent.eval.real_pr_collector import (
    collect_from_local_repo,
    extract_keywords,
    is_production_python_file,
    stratified_split,
)
from code_review_agent.eval.real_pr_runner import (
    _effective_bug_keywords,
    _file_matches_bug,
    _rule_match_score,
    apply_adjudications_offline,
    checkout_pr_worktree,
    register_backend,
    run_real_pr_eval,
    score_real_pr_case,
)
from code_review_agent.eval.real_pr_schema import (
    repo_slug_tokens,
    validate_real_pr_dataset,
    verify_dataset_lock,
    write_dataset_lock,
)


def _git(repo: Path, args: list[str], *, date: str = "2026-06-01T12:00:00Z") -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _build_realistic_repo(root: Path) -> dict[str, Any]:
    """构造一个包含 fix 回溯、revert 回溯、干净特性提交与文档噪声提交的多提交真实 git 仓库。"""
    repo = root / "sample_py_repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-q"])
    _git(repo, ["config", "user.email", "dev@example.com"])
    _git(repo, ["config", "user.name", "Sample Dev"])

    pkg = repo / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "client.py").write_text(
        "import socket\n\nclass HttpClient:\n    def ping(self) -> bool:\n        return True\n",
        encoding="utf-8",
    )
    (pkg / "cache.py").write_text(
        "class MemoryCache:\n    def __init__(self) -> None:\n        self._store: dict[str, str] = {}\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-01-01T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "chore: initial scaffold"], date="2026-01-01T10:00:00Z")

    # 1) 引入 Bug A：fetch 方法未设置 socket timeout
    (pkg / "client.py").write_text(
        "import socket\n\n"
        "class HttpClient:\n"
        "    def ping(self) -> bool:\n"
        "        return True\n\n"
        "    def fetch(self, host: str, port: int, payload: bytes) -> bytes:\n"
        "        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        sock.connect((host, port))\n"
        "        sock.sendall(payload)\n"
        "        data = sock.recv(4096)\n"
        "        sock.close()\n"
        "        return data\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-10T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "feat: add tcp fetch helper (#101)"], date="2026-06-10T10:00:00Z")
    bug_a_sha = _git(repo, ["rev-parse", "HEAD"])

    # 2) 引入 Bug B：随后将被 revert 的缓存批量写入
    (pkg / "cache.py").write_text(
        "class MemoryCache:\n"
        "    def __init__(self) -> None:\n"
        "        self._store: dict[str, str] = {}\n\n"
        "    def set_many(self, items: dict[str, str]) -> int:\n"
        "        count = 0\n"
        "        for k, v in items.items():\n"
        "            self._store[k] = v\n"
        "            count += 1\n"
        "        return count\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-12T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "feat: add cache set_many (#102)"], date="2026-06-12T10:00:00Z")
    bug_b_sha = _git(repo, ["rev-parse", "HEAD"])

    # 3) 干净特性提交 C1
    (pkg / "metrics.py").write_text(
        "class Counter:\n"
        "    def __init__(self) -> None:\n"
        "        self.value = 0\n\n"
        "    def inc(self, delta: int = 1) -> int:\n"
        "        if delta < 0:\n"
        "            raise ValueError('delta must be non-negative')\n"
        "        self.value += delta\n"
        "        return self.value\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-15T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "feat: add counter metric (#103)"], date="2026-06-15T10:00:00Z")
    clean_c1_sha = _git(repo, ["rev-parse", "HEAD"])

    # 4) 干净特性提交 C2
    (pkg / "formatter.py").write_text(
        "def format_header(name: str, value: str) -> str:\n"
        "    cleaned_name = name.strip()\n"
        "    cleaned_value = value.strip()\n"
        "    if '\\n' in cleaned_name or '\\r' in cleaned_name:\n"
        "        raise ValueError('invalid header name')\n"
        "    if '\\n' in cleaned_value or '\\r' in cleaned_value:\n"
        "        raise ValueError('invalid header value')\n"
        "    return f'{cleaned_name}: {cleaned_value}'\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-16T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "feat: add strict header formatter (#104)"], date="2026-06-16T10:00:00Z")
    clean_c2_sha = _git(repo, ["rev-parse", "HEAD"])

    # 5) 事后修复 Bug A：添加 timeout 与 finally close（用于 git blame 回溯）
    (pkg / "client.py").write_text(
        "import socket\n\n"
        "class HttpClient:\n"
        "    def ping(self) -> bool:\n"
        "        return True\n\n"
        "    def fetch(self, host: str, port: int, payload: bytes, timeout: float = 5.0) -> bytes:\n"
        "        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "        sock.settimeout(timeout)\n"
        "        try:\n"
        "            sock.connect((host, port))\n"
        "            sock.sendall(payload)\n"
        "            return sock.recv(4096)\n"
        "        finally:\n"
        "            sock.close()\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-20T10:00:00Z")
    _git(
        repo,
        ["commit", "-q", "-m", "fix: set socket timeout and close safely in fetch (#105)"],
        date="2026-06-20T10:00:00Z",
    )

    # 6) 事后回滚 Bug B（用于 revert 回溯）
    (pkg / "cache.py").write_text(
        "class MemoryCache:\n    def __init__(self) -> None:\n        self._store: dict[str, str] = {}\n",
        encoding="utf-8",
    )
    _git(repo, ["add", "."], date="2026-06-22T10:00:00Z")
    _git(
        repo,
        [
            "commit",
            "-q",
            "-m",
            'Revert "feat: add cache set_many (#102)"',
            "-m",
            f"This reverts commit {bug_b_sha}.",
        ],
        date="2026-06-22T10:00:00Z",
    )

    # 7) 文档/测试噪声提交（应被过滤）
    (repo / "tests").mkdir()
    (repo / "tests" / "test_metrics.py").write_text("def test_noop():\n    assert True\n", encoding="utf-8")
    _git(repo, ["add", "."], date="2026-06-25T10:00:00Z")
    _git(repo, ["commit", "-q", "-m", "fix: typo in tests (#106)"], date="2026-06-25T10:00:00Z")

    return {
        "repo": repo,
        "bug_a_sha": bug_a_sha,
        "bug_b_sha": bug_b_sha,
        "clean_shas": {clean_c1_sha, clean_c2_sha},
    }


class TestRealPREval(unittest.TestCase):
    def test_production_python_file_filter(self) -> None:
        self.assertTrue(is_production_python_file("httpx/_client.py"))
        self.assertTrue(is_production_python_file("src/fastapi/routing.py"))
        self.assertFalse(is_production_python_file("tests/test_client.py"))
        self.assertFalse(is_production_python_file("pkg/foo_test.py"))
        self.assertFalse(is_production_python_file("docs/examples/demo.py"))
        self.assertFalse(is_production_python_file("README.md"))

    def test_collector_backtracks_fix_and_revert_and_samples_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _build_realistic_repo(Path(tmp))
            cases = collect_from_local_repo(
                fixture["repo"],
                "demo/sample",
                since="2026-06-01",
                intro_since="2026-06-01",
                max_bugs=10,
                max_clean=10,
                seed=7,
            )
            dicts = [c.to_dict() for c in cases]
            self.assertEqual(validate_real_pr_dataset(dicts), [])

            bugs = [c for c in dicts if not c["is_clean_pr"]]
            cleans = [c for c in dicts if c["is_clean_pr"]]
            bug_shas = {c["head_sha"] for c in bugs}
            clean_shas = {c["head_sha"] for c in cleans}

            self.assertIn(fixture["bug_a_sha"], bug_shas)
            self.assertIn(fixture["bug_b_sha"], bug_shas)
            self.assertEqual(clean_shas, fixture["clean_shas"])
            self.assertTrue(bug_shas.isdisjoint(clean_shas))

            methods = {c["head_sha"]: c["backtrack"]["method"] for c in bugs}
            self.assertEqual(methods[fixture["bug_a_sha"]], "blame_fix")
            self.assertEqual(methods[fixture["bug_b_sha"]], "revert")

            dev, holdout = stratified_split(dicts, holdout_ratio=0.5, seed=7)
            self.assertTrue(len(dev) >= 2 and len(holdout) >= 2)
            self.assertTrue({c["id"] for c in dev}.isdisjoint({c["id"] for c in holdout}))

            ho_path = Path(tmp) / "holdout.json"
            ho_path.write_text(json.dumps(holdout, indent=2), encoding="utf-8")
            write_dataset_lock(ho_path)
            self.assertIsNotNone(verify_dataset_lock(ho_path))
            ho_path.write_text(json.dumps(holdout), encoding="utf-8")
            with self.assertRaises(SystemExit):
                verify_dataset_lock(ho_path)

    def test_runner_worktree_adjudication_and_mock_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture = _build_realistic_repo(tmp_path)
            cases = [
                c.to_dict()
                for c in collect_from_local_repo(
                    fixture["repo"],
                    "demo/sample",
                    since="2026-06-01",
                    intro_since="2026-06-01",
                    max_bugs=10,
                    max_clean=10,
                    seed=7,
                )
            ]
            ds_path = tmp_path / "dev.json"
            ds_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8")

            # 验证 worktree 检出与退出清理
            with checkout_pr_worktree(fixture["repo"], fixture["bug_a_sha"], tmp_path, "wt_check") as wt:
                self.assertTrue((wt / "pkg" / "client.py").exists())
                content = (wt / "pkg" / "client.py").read_text(encoding="utf-8")
                self.assertNotIn("settimeout", content)
            self.assertFalse((tmp_path / "wt_check").exists())

            # 注册一个轻量确定性测试后端，模拟：命中 Bug A + 额外报一条真实隐患 + Clean PR 零告警
            async def _stub_backend(wt, case, hub, settings, tracer, registry, kb):
                if case["head_sha"] == fixture["bug_a_sha"]:
                    return (
                        [
                            {
                                "file": "pkg/client.py",
                                "line": 9,
                                "severity": "high",
                                "concern": "concurrency_resource",
                                "claim": "socket.connect in fetch lacks settimeout and leaks fd on error",
                            },
                            {
                                "file": "pkg/client.py",
                                "line": 11,
                                "severity": "medium",
                                "concern": "correctness",
                                "claim": "single recv(4096) may return truncated response frame",
                            },
                        ],
                        {"folded_count": 1, "uncertain_or_t4_count": 1, "review_errors": []},
                    )
                return [], {"folded_count": 0, "uncertain_or_t4_count": 0, "review_errors": []}

            register_backend("test_stub_s0", _stub_backend)
            out_dir = tmp_path / "results"
            payload = asyncio.run(
                run_real_pr_eval(
                    dataset_path=ds_path,
                    repo_overrides={"demo/sample": fixture["repo"]},
                    variants=["test_stub_s0"],
                    repeats=2,
                    force_mock=True,
                    out_dir=out_dir,
                )
            )

            self.assertEqual(payload["test_tier"], "pipeline_mock_only")
            st = payload["stats"]["test_stub_s0"]
            # 2 个 Bug PR 中命中 1 个（Bug A），重复 2 次共 TP=2, FN=2 -> Recall = 0.5
            self.assertAlmostEqual(st["known_bug_recall_mean"], 0.5)
            self.assertEqual(st["tp_known_total"], 2)
            self.assertEqual(st["fn_known_total"], 2)
            self.assertEqual(st["clean_pr_fpr_mean"], 0.0)
            self.assertEqual(st["adj_pending_total"], 2)

            # 导出的人工裁决队列应包含未命中已知标签的那条 recv 截断告警
            queue_path = out_dir / "adjudication_queue.json"
            queue = json.loads(queue_path.read_text(encoding="utf-8"))
            self.assertEqual(len(queue["items"]), 1)
            queue["items"][0]["verdict"] = "tp_other_real_bug"
            queue_path.write_text(json.dumps(queue, ensure_ascii=False, indent=2), encoding="utf-8")

            # 离线应用人工裁决后，裁决精确率应从 50% 提升至 100%
            adj_md = out_dir / "s0_report_adjudicated.md"
            adj_stats = asyncio.run(
                apply_adjudications_offline(out_dir / "s0_results.json", ds_path, queue_path, adj_md)
            )
            self.assertAlmostEqual(adj_stats["test_stub_s0"]["adjudicated_precision_mean"], 1.0)
            self.assertTrue(adj_md.exists())
            self.assertIn("PIPELINE TEST ONLY", adj_md.read_text(encoding="utf-8"))

    def test_v04_backend_runs_over_real_git_worktree_in_mock_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture = _build_realistic_repo(tmp_path)
            cases = [
                c.to_dict()
                for c in collect_from_local_repo(
                    fixture["repo"],
                    "demo/sample",
                    since="2026-06-01",
                    intro_since="2026-06-01",
                    max_bugs=1,
                    max_clean=1,
                    seed=7,
                )
            ]
            ds_path = tmp_path / "dev.json"
            ds_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8")
            out_dir = tmp_path / "v04_out"
            payload = asyncio.run(
                run_real_pr_eval(
                    dataset_path=ds_path,
                    repo_overrides={"demo/sample": fixture["repo"]},
                    variants=["v04_phase4"],
                    repeats=1,
                    force_mock=True,
                    out_dir=out_dir,
                )
            )
            self.assertEqual(payload["test_tier"], "pipeline_mock_only")
            self.assertEqual(payload["stats"]["v04_phase4"]["case_errors_total"], 0)
            self.assertTrue((out_dir / "s0_report.md").exists())

    def test_known_bug_matching_rejects_noise_keywords_basename_and_unconfirmed_rules(self) -> None:
        # 1. 复现评审问题：仓库名、路径片段、trailer 与泛化词不得充当命中依据
        aio_bug = {
            "bug_id": "aio-libs__aiohttp__bug__pr11634__cde03b98__gt1",
            "file": "aiohttp/client.py",
            "files": ["aiohttp/client.py"],
            "lines": [593, 594, 595, 596, 597, 598, 599, 600],
            "description": "Fix loading netrc when NETRC env var is not set",
            "keywords": [
                "netrc", "auth", "aiohttp", "client", "data", "bool",
                "authored", "com", "pre", "bot", "_trust_env",
            ],
            "fix_diff_excerpt": "- if auth is None and os.environ.get('NETRC'):\n+ if auth is None:",
        }
        cleaned_kws = _effective_bug_keywords(aio_bug, repo="aio-libs/aiohttp")
        for noise in ("aiohttp", "client", "data", "bool", "authored", "com", "pre", "bot"):
            self.assertNotIn(noise, cleaned_kws)
        self.assertIn("netrc", cleaned_kws)

        vague_finding = {
            "file": "aiohttp/client.py",
            "line": 595,
            "claim": "aiohttp 中 data 变量在异常路径下可能未被正确处理",
        }
        self.assertEqual(_rule_match_score(vague_finding, aio_bug, repo="aio-libs/aiohttp"), 0)

        # 2. 禁止仅比对文件名（basename）
        base_bug = {
            "bug_id": "celery__celery__bug__pr1__deadbeef__gt1",
            "file": "celery/backends/base.py",
            "files": ["celery/backends/base.py"],
            "lines": [100],
            "keywords": ["chord", "errback"],
        }
        self.assertFalse(_file_matches_bug("base.py", base_bug))
        self.assertFalse(_file_matches_bug("celery/worker/base.py", base_bug))
        self.assertTrue(_file_matches_bug("celery/backends/base.py", base_bug))
        self.assertTrue(_file_matches_bug("backends/base.py", base_bug))

        # 3. 无 LLM Judge 时，行号远离 blame 位置即使命中多个有效关键词也不自动算 TP
        case = {
            "id": "aio-libs__aiohttp__bug__pr11634__cde03b98",
            "repo": "aio-libs/aiohttp",
            "head_sha": "cde03b98",
            "pr_title": "Fix netrc",
            "is_clean_pr": False,
            "expected_bugs": [aio_bug],
        }
        far_finding = {
            "file": "aiohttp/client.py",
            "line": 20,
            "claim": "netrc auth and _trust_env mishandled",
        }
        near_finding = {
            "file": "aiohttp/client.py",
            "line": 596,
            "claim": "netrc auth skipped when NETRC env var unset",
        }
        sc_far, _ = asyncio.run(score_real_pr_case("v05_test", case, [far_finding]))
        self.assertEqual(sc_far["tp_known"], 0)

        sc_near, _ = asyncio.run(score_real_pr_case("v05_test", case, [near_finding]))
        self.assertEqual(sc_near["tp_known"], 1)

        # 4. 开启 LLM Judge 时，规则命中绝不跳过 Judge 复核
        judge_calls = {"count": 0}

        def _make_fake_judge(matched: bool):
            async def _create(**_kwargs):
                judge_calls["count"] += 1
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps({"matched": matched})))]
                )

            return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=_create)))

        sc_judge_no, _ = asyncio.run(
            score_real_pr_case(
                "v05_test",
                case,
                [near_finding],
                judge_client=_make_fake_judge(False),
                judge_model="judge-test",
            )
        )
        self.assertEqual(judge_calls["count"], 1)
        self.assertEqual(sc_judge_no["tp_known"], 0)

        sc_judge_yes, _ = asyncio.run(
            score_real_pr_case(
                "v05_test",
                case,
                [far_finding],
                judge_client=_make_fake_judge(True),
                judge_model="judge-test",
            )
        )
        self.assertEqual(judge_calls["count"], 2)
        self.assertEqual(sc_judge_yes["tp_known"], 1)

        # 5. collector extract_keywords 也会过滤 trailer、diff 头、仓库名与路径片段
        extracted = extract_keywords(
            "Fix netrc loading\nCo-authored-by: pre-commit-ci[bot] <123+bot@users.noreply.github.com>\n"
            "diff --git a/aiohttp/client.py b/aiohttp/client.py\n+ if _trust_env and netrc:\n",
            repo_slug="aio-libs/aiohttp",
            file_paths=["aiohttp/client.py"],
        )
        for noise in ("aiohttp", "client", "authored", "bot", "users", "noreply", "github", "com", "diff"):
            self.assertNotIn(noise, extracted)
        self.assertIn("netrc", extracted)
        self.assertIn("_trust_env", extracted)

    def test_failed_and_review_error_cases_excluded_from_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture = _build_realistic_repo(tmp_path)
            cases = [
                c.to_dict()
                for c in collect_from_local_repo(
                    fixture["repo"],
                    "demo/sample",
                    since="2026-06-01",
                    intro_since="2026-06-01",
                    max_bugs=10,
                    max_clean=10,
                    seed=7,
                )
            ]
            ds_path = tmp_path / "dev.json"
            ds_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8")

            clean_shas = sorted(fixture["clean_shas"])
            crash_clean_sha, flagged_clean_sha = clean_shas[0], clean_shas[1]

            async def _flaky_backend(wt, case, hub, settings, tracer, registry, kb):
                sha = case["head_sha"]
                if sha == crash_clean_sha:
                    # 干净 PR 抛异常：不得按 findings=[] 压低 clean_pr_fpr
                    raise RuntimeError("simulated api crash")
                if sha == flagged_clean_sha:
                    # 另一条正常干净 PR 报误报 -> 剔除异常用例后 clean_pr_fpr 应为 1.0 而非 0.5
                    return (
                        [{"file": "pkg/metrics.py", "line": 5, "claim": "false positive"}],
                        {"review_errors": [], "verifier_errors": []},
                    )
                if sha == fixture["bug_b_sha"]:
                    # Bug B 审查者失败：应被剔除而非按 FN 记入有效用例
                    return [], {"review_errors": ["reviewer:correctness failed"], "failed_concerns": ["correctness"]}
                # Bug A 正常命中
                return (
                    [
                        {
                            "file": "pkg/client.py",
                            "line": 9,
                            "claim": "socket.connect in fetch lacks settimeout and close",
                        }
                    ],
                    {"review_errors": [], "verifier_errors": ["verifier:f-001 timeout"]},
                )

            register_backend("test_flaky_s0", _flaky_backend)
            out_dir = tmp_path / "flaky_out"
            payload = asyncio.run(
                run_real_pr_eval(
                    dataset_path=ds_path,
                    repo_overrides={"demo/sample": fixture["repo"]},
                    variants=["test_flaky_s0"],
                    repeats=1,
                    force_mock=True,
                    out_dir=out_dir,
                )
            )
            st = payload["stats"]["test_flaky_s0"]
            # 共 4 条用例，2 条失败被剔除，有效用例 2 条（1 Bug 命中 + 1 Clean 误报）
            self.assertEqual(st["total_cases_total"], 4)
            self.assertEqual(st["valid_cases_total"], 2)
            self.assertEqual(st["failed_cases_total"], 2)
            self.assertEqual(len(st["failed_case_ids"]), 2)
            self.assertEqual(st["case_errors_total"], 1)
            self.assertEqual(st["review_errors_total"], 1)
            self.assertEqual(st["verifier_errors_total"], 1)
            self.assertAlmostEqual(st["clean_pr_fpr_mean"], 1.0)
            self.assertAlmostEqual(st["known_bug_recall_mean"], 1.0)
            report_md = (out_dir / "s0_report.md").read_text(encoding="utf-8")
            self.assertIn("失败用例已从主指标剔除", report_md)

    def test_repo_slug_tokens_filtered_even_when_absent_from_file_path(self) -> None:
        # 仓库名不出现在文件路径中时，也必须按 `-` `/` `_` 切开后剔除（此前整串被当成一个词元）
        self.assertTrue({"aio", "libs", "aiohttp", "aio_libs"} <= repo_slug_tokens("aio-libs/aiohttp"))
        self.assertTrue({"aio", "libs", "aiohttp"} <= repo_slug_tokens("aio-libs__aiohttp"))
        self.assertTrue({"pydantic", "pydantic_ai"} <= repo_slug_tokens("pydantic/pydantic-ai"))

        bug = {
            "bug_id": "aio-libs__aiohttp__bug__pr1__abcdef12__gt1",
            "files": ["src/client.py"],
            "keywords": ["aiohttp", "aio", "libs", "aio_libs", "frame"],
        }
        self.assertEqual(_effective_bug_keywords(bug, repo="aio-libs/aiohttp"), ["frame"])
        # 未传 repo 时从 bug_id 回推仓库名
        self.assertEqual(_effective_bug_keywords(bug), ["frame"])

        extracted = extract_keywords(
            "Fix frame decoding in aiohttp aio libs aio_libs", repo_slug="aio-libs/aiohttp", file_paths=["src/client.py"]
        )
        for noise in ("aiohttp", "aio", "libs", "aio_libs"):
            self.assertNotIn(noise, extracted)
        self.assertIn("frame", extracted)

    def test_paired_comparison_uses_same_case_set_across_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture = _build_realistic_repo(tmp_path)
            cases = [
                c.to_dict()
                for c in collect_from_local_repo(
                    fixture["repo"],
                    "demo/sample",
                    since="2026-06-01",
                    intro_since="2026-06-01",
                    max_bugs=10,
                    max_clean=10,
                    seed=7,
                )
            ]
            ds_path = tmp_path / "dev.json"
            ds_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8")
            id_by_sha = {c["head_sha"]: c["id"] for c in cases}

            clean_shas = sorted(fixture["clean_shas"])
            flagged_clean_sha, quiet_clean_sha = clean_shas[0], clean_shas[1]
            bug_a_hit = [{"file": "pkg/client.py", "line": 9, "claim": "socket.connect in fetch lacks settimeout and close"}]

            async def _variant_a(wt, case, hub, settings, tracer, registry, kb):
                sha = case["head_sha"]
                if sha == fixture["bug_b_sha"]:
                    raise RuntimeError("variant A crashes on bug B")
                if sha == fixture["bug_a_sha"]:
                    return bug_a_hit, {"review_errors": []}
                if sha == flagged_clean_sha:
                    return [{"file": "pkg/metrics.py", "line": 5, "claim": "false positive"}], {"review_errors": []}
                return [], {"review_errors": []}

            async def _variant_b(wt, case, hub, settings, tracer, registry, kb):
                if case["head_sha"] == flagged_clean_sha:
                    return [], {"review_errors": ["reviewer:security failed"], "failed_concerns": ["security"]}
                return [], {"review_errors": []}

            register_backend("test_paired_a", _variant_a)
            register_backend("test_paired_b", _variant_b)
            out_dir = tmp_path / "paired_out"
            payload = asyncio.run(
                run_real_pr_eval(
                    dataset_path=ds_path,
                    repo_overrides={"demo/sample": fixture["repo"]},
                    variants=["test_paired_a", "test_paired_b"],
                    repeats=1,
                    force_mock=True,
                    out_dir=out_dir,
                )
            )

            # A 在 bug B 崩溃、B 在 flagged clean 上失败 -> 两个变体都只在 {bug A, quiet clean} 上比较
            expected_paired = {id_by_sha[fixture["bug_a_sha"]], id_by_sha[quiet_clean_sha]}
            self.assertEqual(set(payload["paired_case_ids"]), expected_paired)

            st_a = payload["stats"]["test_paired_a"]
            st_b = payload["stats"]["test_paired_b"]
            for st in (st_a, st_b):
                self.assertEqual(st["paired_case_count"], 2)
                self.assertEqual(st["valid_cases_total"], 2)
                self.assertEqual(st["total_cases_total"], 4)
                self.assertEqual(st["failed_cases_total"], 1)
                self.assertAlmostEqual(st["failure_rate_mean"], 0.25)

            # 配对口径：A 自身成功的 flagged clean 也被剔除，FPR 为 0 而不是按 A 自己的 3 条成功用例算出的 0.5
            self.assertEqual(st_a["own_valid_cases_total"], 3)
            self.assertAlmostEqual(st_a["known_bug_recall_mean"], 1.0)
            self.assertAlmostEqual(st_a["clean_pr_fpr_mean"], 0.0)
            self.assertAlmostEqual(st_b["known_bug_recall_mean"], 0.0)

            # 含失败用例口径：A 崩溃的 bug B 计为漏报 -> 1/2；B 在两个 bug 上都没命中 -> 0
            self.assertAlmostEqual(st_a["known_bug_recall_all_runs_mean"], 0.5)
            self.assertAlmostEqual(st_b["known_bug_recall_all_runs_mean"], 0.0)

            report_md = (out_dir / "s0_report.md").read_text(encoding="utf-8")
            self.assertIn("主指标为配对口径", report_md)
            self.assertIn("运行可靠性", report_md)

            # 离线回填裁决时沿用同一配对口径
            stats_offline = asyncio.run(
                apply_adjudications_offline(
                    out_dir / "s0_results.json",
                    ds_path,
                    tmp_path / "no_adjudications.json",
                    tmp_path / "offline.md",
                )
            )
            self.assertEqual(stats_offline["test_paired_a"]["valid_cases_total"], 2)
            self.assertAlmostEqual(stats_offline["test_paired_a"]["clean_pr_fpr_mean"], 0.0)


if __name__ == "__main__":
    unittest.main()
