"""
Phase 2 全面单元测试与性能基准套件：
1. Code-Intel 多语言扩展：C/C++ Tree-sitter AST 符号提取、跨文件定义与引用检索（跳过注释/字符串/原型声明）；
2. 大仓索引加速基准：1100+ 文件仓库中 `find_symbol_references` 单次 P95 耗时 `< 300ms` 及增量文件修改即时生效；
3. Shift-Left 静态前置层：Python AST + Ruff + Bandit 分层融合、Diff Hunk 历史噪声过滤、SARIF v2.1.0 导入及确定性告警零 Critic Token 直通；
4. Mode C 双异构猎手与函数级/跨文件语义聚类去重：
   - 同函数双模型命中合并（重复率 0%）与高共识提权；
   - 单猎手独报 (`solo_hunter=True`) 强制挂载只读 MCP 送异构双 Critic 严格复核（召回优于单模型且拦截独报幻觉）；
   - 跨文件「定义处 + 调用处」同根因告警自动合并，且同函数内不同独立根因不误吞；
5. 独立 `security_auditor` (`blocking_security=True`) 与 `pr_cross_file_synthesizer` 跨文件未改动调用方契约破坏检出。
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from code_review_agent.agent.graph import _format_evidence_context, build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.semantic_dedup import _extract_concepts, cluster_and_deduplicate_findings
from code_review_agent.config import RoleModelSpec, Settings
from code_review_agent.llm.router import ModelEndpoint, ModelRouter
from code_review_agent.mcp_servers.code_intel_server import (
    clear_repo_index_cache,
    extract_file_symbols,
    find_symbol_definition,
    find_symbol_references,
)
from code_review_agent.mcp_servers.static_analysis_server import (
    parse_sarif_report,
    run_static_preflight,
)
from code_review_agent.observability.tracer import ReviewTracer


def _fake_completion(content: str, prompt_tokens: int = 100, completion_tokens: int = 40) -> Any:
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


def _init_git_repo(repo: Path, base_files: dict[str, str], head_files: dict[str, str]) -> None:
    run = lambda *a: subprocess.run(list(a), cwd=repo, check=True, capture_output=True)  # noqa: E731
    run("git", "init", "-q")
    run("git", "config", "user.email", "p2@test.local")
    run("git", "config", "user.name", "Phase2 Tester")
    for rel, txt in base_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    run("git", "add", ".")
    run("git", "commit", "-q", "-m", "base")
    for rel, txt in head_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    run("git", "add", ".")
    run("git", "commit", "-q", "-m", "head")


class TestCppCodeIntelAndLargeRepoIndex(unittest.TestCase):
    def test_cpp_ast_symbols_definitions_and_references_skip_comments_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "include").mkdir()
            (repo / "src").mkdir()
            (repo / "include" / "motor_ctrl.hpp").write_text(
                "#pragma once\n"
                "namespace robotics {\n"
                "struct TorqueCmd { float nm; };\n"
                "class MotorController {\n"
                "public:\n"
                "    bool apply_torque(const TorqueCmd& cmd);\n"
                "};\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src" / "motor_ctrl.cpp").write_text(
                '#include "motor_ctrl.hpp"\n'
                "namespace robotics {\n"
                "bool MotorController::apply_torque(const TorqueCmd& cmd) {\n"
                "    // apply_torque in comment should be ignored\n"
                '    const char* metric = "apply_torque";\n'
                "    return cmd.nm >= -10.0f && cmd.nm <= 10.0f;\n"
                "}\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src" / "flight_loop.cpp").write_text(
                '#include "motor_ctrl.hpp"\n'
                "#include <cmath>\n"
                "bool step_attitude(robotics::MotorController& ctrl, float raw_nm) {\n"
                "    if (!std::isfinite(raw_nm)) {\n"
                "        return false;\n"
                "    }\n"
                "    robotics::TorqueCmd cmd{raw_nm};\n"
                "    return ctrl.apply_torque(cmd);\n"
                "}\n",
                encoding="utf-8",
            )

            clear_repo_index_cache()
            hdr_syms = extract_file_symbols(str(repo), "include/motor_ctrl.hpp")
            hdr_names = {s["qualified_name"] for s in hdr_syms}
            self.assertIn("robotics::TorqueCmd", hdr_names)
            self.assertIn("robotics::MotorController", hdr_names)
            self.assertIn("robotics::MotorController::apply_torque", hdr_names)

            cpp_syms = extract_file_symbols(str(repo), "src/motor_ctrl.cpp")
            self.assertEqual(len(cpp_syms), 1)
            self.assertEqual(cpp_syms[0]["qualified_name"], "robotics::MotorController::apply_torque")

            defs = find_symbol_definition(str(repo), "MotorController::apply_torque")
            self.assertGreaterEqual(len(defs), 1)
            # 优先返回 .cpp 完整函数定义而非 .hpp 头文件原型声明
            self.assertEqual(defs[0]["file"], "src/motor_ctrl.cpp")

            refs = find_symbol_references(str(repo), "apply_torque", exclude_file="src/motor_ctrl.cpp")
            self.assertEqual(len(refs), 1)
            self.assertEqual(refs[0]["file"], "src/flight_loop.cpp")
            self.assertEqual(refs[0]["line"], 8)
            self.assertEqual(refs[0]["enclosing_symbol"], "step_attitude")
            # 验证向上 8 行上下文包含调用前 std::isfinite 守卫
            self.assertIn("std::isfinite", refs[0]["snippet"])

    def test_large_repo_1100_files_p95_latency_under_300ms_and_incremental_sync(self) -> None:
        """DoD: 1000+ 文件仓库中 `find_symbol_references` 单次 P95 耗时 < 300ms，且文件修改增量同步。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # 生成 1000 个 Python 文件 + 105 个 C++ 文件（共 1105 个源文件）
            for i in range(1000):
                pkg = repo / f"service_{i // 100}"
                pkg.mkdir(exist_ok=True)
                (pkg / f"handler_{i}.py").write_text(
                    f"def compute_metric_{i}(val: int) -> int:\n    return val * 2 + {i}\n",
                    encoding="utf-8",
                )
            cpp_dir = repo / "embedded"
            cpp_dir.mkdir()
            for j in range(104):
                (cpp_dir / f"sensor_{j}.cpp").write_text(
                    f"int read_channel_{j}(int raw) {{ return raw + {j}; }}\n",
                    encoding="utf-8",
                )
            (cpp_dir / "hub.cpp").write_text(
                "int read_channel_42(int raw);\nint poll_all() { return read_channel_42(7); }\n",
                encoding="utf-8",
            )

            clear_repo_index_cache()
            durations_ms: list[float] = []
            # 第 1 次含冷启动全仓扫描建索引，后续 24 次测增量同步 + 倒排检索
            targets = ["read_channel_42"] + [f"compute_metric_{k * 40}" for k in range(24)]
            for sym in targets:
                t0 = time.perf_counter()
                res = find_symbol_references(str(repo), sym)
                durations_ms.append((time.perf_counter() - t0) * 1000.0)
                if sym == "read_channel_42":
                    self.assertEqual(len(res), 1)
                    self.assertEqual(res[0]["file"], "embedded/hub.cpp")

            sorted_ms = sorted(durations_ms)
            p95_ms = sorted_ms[int(len(sorted_ms) * 0.95)]
            self.assertLess(
                p95_ms,
                300.0,
                f"1105 文件仓库 P95 耗时 {p95_ms:.2f}ms 超过 300ms DoD 阈值",
            )

            # 验证增量修改文件后缓存立即失效并检出新引用
            caller_py = repo / "service_0" / "handler_0.py"
            caller_py.write_text(
                "from service_1.handler_120 import compute_metric_120\n"
                "def compute_metric_0(val: int) -> int:\n"
                "    return compute_metric_120(val) + 1\n",
                encoding="utf-8",
            )
            new_refs = find_symbol_references(
                str(repo),
                "compute_metric_120",
                exclude_file="service_1/handler_120.py",
            )
            self.assertGreaterEqual(len(new_refs), 1)
            self.assertTrue(all(r["file"] == "service_0/handler_0.py" for r in new_refs))


class TestStaticPreflightAndSarif(unittest.IsolatedAsyncioTestCase):
    def test_static_preflight_layered_fusion_and_hunk_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # 第 3 行包含未改动的历史 pickle.loads（不在 hunk 50..54 内，必须被过滤！）
            filler = "\n".join(f"CONST_{i} = {i}" for i in range(1, 48))
            code = (
                "import pickle\nimport yaml\n"
                "def old_legacy(b: bytes):\n    return pickle.loads(b)\n"
                f"{filler}\n"
                "def load_hook(raw: str, tags=[]):\n"
                "    return yaml.load(raw)\n"
            )
            (repo / "loader.py").write_text(code, encoding="utf-8")
            diff_text = (
                "@@ -51,0 +52,2 @@\n"
                "+def load_hook(raw: str, tags=[]):\n"
                "+    return yaml.load(raw)\n"
            )
            res = run_static_preflight(str(repo), ["loader.py"], {"loader.py": diff_text})
            self.assertIn("python_ast", res["available_scanners"])

            # 历史第 4 行的 pickle.loads 不得混入
            for item in res["direct_findings"] + res["static_clues"]:
                self.assertGreaterEqual(item["line"], 50)

            # 新增 yaml.load 命中唯一 1 条高确定性 direct_finding（多扫描器已自动合并去重）
            yaml_hits = [d for d in res["direct_findings"] if d["category"] == "security"]
            self.assertEqual(len(yaml_hits), 1)
            self.assertTrue(yaml_hits[0]["deterministic"])
            self.assertTrue(yaml_hits[0]["blocking_security"])

            # 新增可变默认参数 `tags=[]` 进入 static_clues
            self.assertTrue(any("MUTABLE" in c["rule_id"] or "B006" in c["rule_id"] for c in res["static_clues"]))

    def test_sarif_v2_1_0_import_and_diff_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "api.py").write_text("x = 1\n" * 30, encoding="utf-8")
            sarif_doc = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep"}},
                        "results": [
                            {
                                "ruleId": "python.security.sql-injection",
                                "level": "error",
                                "message": {"text": "Confirmed tainted SQL sink"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "api.py"},
                                            "region": {"startLine": 20},
                                        }
                                    }
                                ],
                            },
                            {
                                "ruleId": "python.lang.audit.hardcoded-timeout",
                                "level": "warning",
                                "message": {"text": "Check timeout configuration"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "api.py"},
                                            "region": {"startLine": 22},
                                        }
                                    }
                                ],
                            },
                            {
                                "ruleId": "python.old.outside-hunk",
                                "level": "error",
                                "message": {"text": "Old untouched line"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "api.py"},
                                            "region": {"startLine": 2},
                                        }
                                    }
                                ],
                            },
                        ],
                    }
                ],
            }
            sarif_file = repo / "semgrep.sarif"
            sarif_file.write_text(json.dumps(sarif_doc), encoding="utf-8")

            direct, clues = parse_sarif_report(
                sarif_path=sarif_file,
                repo=repo,
                target_files={"api.py"},
                hunks_map={"api.py": [(19, 24)]},
            )
            self.assertEqual(len(direct), 1)
            self.assertEqual(direct[0]["line"], 20)
            self.assertTrue(direct[0]["blocking_security"])
            self.assertEqual(len(clues), 1)
            self.assertEqual(clues[0]["line"], 22)

    def test_pure_deletion_diff_no_false_introduced_and_import_alias_tracking(self) -> None:
        """回归验证：纯删除注释的 Diff Hunk 绝不把相邻历史 pickle.loads 误判为新增直通漏洞；且支持导入别名检测。"""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "legacy.py").write_text(
                "import pickle\n"
                "def restore(b: bytes):\n"
                "    return pickle.loads(b)\n",
                encoding="utf-8",
            )
            pure_delete_diff = (
                "@@ -2,4 +2,3 @@\n"
                " def restore(b: bytes):\n"
                "     return pickle.loads(b)\n"
                "-    # obsolete comment deleted\n"
            )
            res_del = run_static_preflight(str(repo), ["legacy.py"], {"legacy.py": pure_delete_diff})
            self.assertEqual(res_del["direct_findings"], [])
            # 仅 Python 文件参与扫描时，不得将未执行的 cpp_builtin 等扫描器混入 available_scanners
            self.assertNotIn("cpp_builtin", res_del["available_scanners"])

            (repo / "aliased.py").write_text(
                "from yaml import load as unsafe_yaml_load\n"
                "def parse_cfg(raw: str):\n"
                "    return unsafe_yaml_load(raw)\n",
                encoding="utf-8",
            )
            alias_diff = (
                "@@ -1,1 +1,3 @@\n"
                "+from yaml import load as unsafe_yaml_load\n"
                "+def parse_cfg(raw: str):\n"
                "+    return unsafe_yaml_load(raw)\n"
            )
            res_alias = run_static_preflight(str(repo), ["aliased.py"], {"aliased.py": alias_diff})
            self.assertEqual(len(res_alias["direct_findings"]), 1)
            self.assertTrue(res_alias["direct_findings"][0]["blocking_security"])


class TestModeCDualHunterAndSemanticClusterDedup(unittest.IsolatedAsyncioTestCase):
    async def test_cross_file_caller_callee_dedup_and_distinct_root_cause_preservation(self) -> None:
        settings = Settings(openai_api_key=None, openai_base_url=None, llm_model="mock")
        router = ModelRouter(settings)

        # 1) 跨文件同根因（定义处 tagging.py + 调用处 tag_api.py 各报一次可变默认参数）+ 同函数另一独立超时问题
        raw_findings = [
            {
                "file": "tagging.py",
                "line": 4,
                "category": "logic",
                "severity": "medium",
                "confidence": 0.88,
                "scope": "introduced",
                "tier": "non_blocking",
                "source": "hunter_primary",
                "hunter_model": "m1",
                "hunter_provider": "p1",
                "evidence": "def attach_tags(item, tags=[]): tags.append('new')",
                "message": "函数 attach_tags 使用可变默认参数列表 tags=[]，多次调用会发生跨请求状态串号",
            },
            {
                "file": "tag_api.py",
                "line": 11,
                "category": "logic",
                "severity": "medium",
                "confidence": 0.84,
                "scope": "introduced",
                "tier": "non_blocking",
                "source": "hunter_secondary",
                "hunter_model": "m2",
                "hunter_provider": "p2",
                "evidence": "attach_tags(payload) 未显式传 tags，共享可变默认参数",
                "message": "调用 attach_tags 时触发其可变默认参数列表状态串号缺陷",
            },
            {
                "file": "tagging.py",
                "line": 7,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.91,
                "scope": "introduced",
                "tier": "blocking",
                "source": "hunter_primary",
                "hunter_model": "m1",
                "hunter_provider": "p1",
                "evidence": "socket.connect 未设置 timeout",
                "message": "远端同步审计连接未设置 timeout 超时，网络故障时永久阻塞工作线程",
            },
        ]
        file_evidence = {
            "tagging.py": {
                "all_symbols": [
                    {"name": "attach_tags", "qualified_name": "attach_tags", "kind": "function", "start_line": 4, "end_line": 9}
                ],
                "cross_file_refs": {
                    "attach_tags": [
                        {"file": "tag_api.py", "line": 11, "enclosing_symbol": "handle_post", "snippet": "11: attach_tags(payload)"}
                    ]
                },
            },
            "tag_api.py": {
                "all_symbols": [
                    {"name": "handle_post", "qualified_name": "handle_post", "kind": "function", "start_line": 8, "end_line": 14}
                ],
                "cross_file_refs": {},
            },
        }

        clustered, dropped = await cluster_and_deduplicate_findings(
            raw_findings=raw_findings,
            file_evidence=file_evidence,
            l2_dual_hunter_files=set(),
            confidence_threshold=0.75,
            router=router,
            enable_llm_clustering=False,
        )
        # 跨文件可变默认参数合并为 1 条（锚定在定义处 tagging.py），同函数内独立的 timeout 缺陷保留为第 2 条！
        self.assertEqual(len(clustered), 2)
        self.assertEqual(len(dropped), 1)
        mut_item = next(c for c in clustered if "默认参数" in c["message"])
        self.assertEqual(mut_item["file"], "tagging.py")
        self.assertTrue(mut_item["ensemble_consensus"])
        self.assertIn("tag_api.py:11", mut_item["evidence"])

    async def test_l2_dual_hunter_consensus_and_solo_hunter_mcp_strict_verification(self) -> None:
        """
        DoD: L2 双异构猎手并行猎杀经函数级语义聚类去重后：
        - 双猎手共同命中合并为 1 条（重复率 0%）并标记 ensemble_consensus=True；
        - 单猎手独报（1 真 1 假）强制送异构双 Critic（挂载只读 MCP 工具）严格复核，保留真隐蔽漏洞、拦截独报幻觉！
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(
                repo,
                base_files={
                    "billing/ledger_service.py": (
                        "class LedgerService:\n"
                        "    def __init__(self, balances: dict[str, int]):\n"
                        "        self.balances = balances\n"
                        "    def transfer(self, src: str, dst: str, amount: int) -> bool:\n"
                        "        return False\n"
                    )
                },
                head_files={
                    "billing/ledger_service.py": (
                        "class LedgerService:\n"
                        "    def __init__(self, balances: dict[str, int]):\n"
                        "        self.balances = balances\n"
                        "    def transfer(self, src: str, dst: str, amount: int) -> bool:\n"
                        "        if self.balances.get(src, 0) < amount:\n"
                        "            return False\n"
                        "        self.balances[src] -= amount\n"
                        "        self.balances[dst] = self.balances.get(dst, 0) + amount\n"
                        "        return True\n"
                    )
                },
            )

            settings = Settings(
                openai_api_key="sk-test",
                openai_base_url="https://openrouter.ai/api/v1",
                llm_model="deepseek/deepseek-chat",
                hunter_primary=RoleModelSpec(model="deepseek/deepseek-chat"),
                hunter_secondary=RoleModelSpec(model="anthropic/claude-sonnet-4"),
                critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
                critic_secondary=RoleModelSpec(model="google/gemini-2.5-flash"),
                tie_breaker=RoleModelSpec(model="anthropic/claude-sonnet-4"),
                enable_security_pass=False,
                enable_cross_file_synth=False,
                enable_static_preflight=False,
                max_explore_steps=1,
                max_verify_steps=2,
            )

            critic_saw_mcp_tools: list[bool] = []

            def factory(ep: ModelEndpoint) -> _StubClient:
                async def handler(**kwargs):
                    prompt_blob = json.dumps(kwargs.get("messages", []), ensure_ascii=False)
                    # 语义聚类器调用：按 category=='concurrency' 合并双猎手同根因告警 (id=0 与 id=2)，其余保持独立
                    if "跨模型语义去重器" in prompt_blob:
                        return _fake_completion('{"clusters": [{"bucket_id": 0, "groups": [[0, 2], [3], [1]]}]}')

                    # Hunter #1 (deepseek): 报并发竞态 (line 5) + 1 条虚构幻觉 (line 8)
                    if ep.model == "deepseek/deepseek-chat":
                        return _fake_completion(
                            json.dumps(
                                {
                                    "findings": [
                                        {
                                            "file": "billing/ledger_service.py",
                                            "line": 5,
                                            "category": "concurrency",
                                            "severity": "high",
                                            "confidence": 0.92,
                                            "scope": "introduced",
                                            "tier": "blocking",
                                            "evidence": "line 5-7 无锁读写 balances",
                                            "message": "transfer 存在 Check-Then-Act 并发超扣竞态风险",
                                        },
                                        {
                                            "file": "billing/ledger_service.py",
                                            "line": 8,
                                            "category": "logic",
                                            "severity": "medium",
                                            "confidence": 0.81,
                                            "scope": "introduced",
                                            "tier": "non_blocking",
                                            "evidence": "dict.get",
                                            "message": "虚构幻觉：Python dict.get 在键不存在时会抛 KeyError",
                                        },
                                    ]
                                },
                                ensure_ascii=False,
                            )
                        )

                    # Hunter #2 (claude): 报同一并发竞态 (line 7，不同行号但同函数!) + 独报负数转账漏洞 (line 6)
                    if ep.model == "anthropic/claude-sonnet-4":
                        return _fake_completion(
                            json.dumps(
                                {
                                    "findings": [
                                        {
                                            "file": "billing/ledger_service.py",
                                            "line": 7,
                                            "category": "concurrency",
                                            "severity": "high",
                                            "confidence": 0.90,
                                            "scope": "introduced",
                                            "tier": "blocking",
                                            "evidence": "balances[src] -= amount 未加互斥锁",
                                            "message": "多线程下余额先判后扣缺少锁保护导致并发竞态超扣",
                                        },
                                        {
                                            "file": "billing/ledger_service.py",
                                            "line": 6,
                                            "category": "security",
                                            "severity": "high",
                                            "confidence": 0.89,
                                            "scope": "introduced",
                                            "tier": "blocking",
                                            "evidence": "amount < 0 时 src 反而增加、dst 减少",
                                            "message": "未校验 amount <= 0，传入负数金额可逆向盗刷他人账户余额",
                                        },
                                    ]
                                },
                                ensure_ascii=False,
                            )
                        )

                    # 双异构 Critic 核验：验证因存在 solo_hunter 告警，Critic 被强制挂载了只读 MCP 工具！
                    critic_saw_mcp_tools.append(bool(kwargs.get("tools")))
                    return _fake_completion(
                        json.dumps(
                            {
                                "decisions": [
                                    {"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Confirmed race condition"},
                                    {"id": 1, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Confirmed negative amount theft"},
                                    {"id": 2, "verdict": "drop", "scope": "introduced", "tier": "nit", "reason": "False claim: dict.get returns default"},
                                ]
                            }
                        )
                    )

                return _StubClient(handler)

            router = ModelRouter(settings, client_factory=factory)
            tracer = ReviewTracer("test_mode_c_dual_hunter")
            async with MCPToolHub() as hub:
                app = build_review_graph(hub, settings, tracer=tracer, router=router, quiet=True)
                result = await app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "t-mode-c"}},
                )

            verified = result["verified_findings"]
            # 期望：竞态 2 合 1（0 重复）+ 独报真漏洞保留 = 共 2 条（优于任一单模型的 1 条真漏洞，且虚构幻觉被拦截！）
            self.assertEqual(len(verified), 2)
            race_item = next(f for f in verified if f["category"] == "concurrency")
            neg_item = next(f for f in verified if f["category"] == "security")
            self.assertTrue(race_item["ensemble_consensus"])
            self.assertFalse(race_item["solo_hunter"])
            self.assertEqual(set(race_item["sources"]), {"hunter_primary", "hunter_secondary"})

            self.assertTrue(neg_item["solo_hunter"])
            self.assertFalse(neg_item["ensemble_consensus"])
            # 验证因包含 solo_hunter 项，即使小文件未截断，Critic 席位也获得了只读 MCP 核验权限
            self.assertTrue(any(critic_saw_mcp_tools))

    async def test_bug10_dual_bugs_not_swallowed_by_word_substring_or_subset_union(self) -> None:
        """
        回归验证（Audit High #1）：
        1) `tenant_id` 不得子串误命中 `nan_validation`，`verify_signature` 不得误命中 `contract_mismatch`；
        2) 同函数内第 8 行 JWT 签名绕过（顺带提及伪造 sub/tenant_id）与第 11 行 fast_hint 跨租户越权必须保持为 2 条独立告警。
        """
        sig_item = {
            "file": "auth/jwt_guard.py",
            "line": 8,
            "category": "security",
            "severity": "high",
            "confidence": 0.96,
            "scope": "introduced",
            "tier": "blocking",
            "source": "hunter_primary",
            "hunter_model": "deepseek-v4-pro",
            "hunter_provider": "deepseek",
            "evidence": 'options={"verify_signature": False}',
            "message": "禁用签名校验且允许 alg=none，攻击者可伪造任意 sub/tenant_id 的 JWT 绕过身份认证",
        }
        idor_item = {
            "file": "auth/jwt_guard.py",
            "line": 11,
            "category": "security",
            "severity": "high",
            "confidence": 0.94,
            "scope": "introduced",
            "tier": "blocking",
            "source": "hunter_primary",
            "hunter_model": "deepseek-v4-pro",
            "hunter_provider": "deepseek",
            "evidence": 'if fast_hint and claims.get("sub"):',
            "message": "fast_hint 默认 True 提前返回 sub，跳过 tenant_id 归属校验导致跨租户越权(IDOR)",
        }
        sig_secondary = {
            **sig_item,
            "source": "hunter_secondary",
            "hunter_model": "k3.1-pro",
            "hunter_provider": "kimi",
        }
        idor_secondary = {
            **idor_item,
            "source": "hunter_secondary",
            "hunter_model": "k3.1-pro",
            "hunter_provider": "kimi",
        }

        c_sig = _extract_concepts(sig_item)
        c_idor = _extract_concepts(idor_item)
        self.assertNotIn("nan_validation", c_sig | c_idor)
        self.assertNotIn("contract_mismatch", c_sig | c_idor)
        self.assertEqual(c_sig, {"auth_sig_bypass"})
        self.assertEqual(c_idor, {"authz_idor"})

        settings = Settings(openai_api_key=None, openai_base_url=None, llm_model="mock")
        router = ModelRouter(settings)
        file_evidence = {
            "auth/jwt_guard.py": {
                "all_symbols": [
                    {
                        "name": "verify_bearer_token",
                        "qualified_name": "verify_bearer_token",
                        "kind": "function",
                        "start_line": 5,
                        "end_line": 14,
                    }
                ]
            }
        }
        clustered, dropped = await cluster_and_deduplicate_findings(
            raw_findings=[sig_item, idor_item, sig_secondary, idor_secondary],
            file_evidence=file_evidence,
            l2_dual_hunter_files={"auth/jwt_guard.py"},
            confidence_threshold=0.75,
            router=router,
            enable_llm_clustering=False,
        )
        self.assertEqual(len(clustered), 2)
        self.assertEqual(len(dropped), 2)
        lines = sorted(c["line"] for c in clustered)
        self.assertEqual(lines, [8, 11])
        self.assertTrue(all(c["ensemble_consensus"] for c in clustered))

    async def test_two_provider_solo_hunter_no_fake_consensus_and_hetero_critic_wired(self) -> None:
        """
        回归验证（Audit High #2）：
        1) 同一底层模型在 hunter_secondary 与 security_auditor 重复输出不得伪造 ensemble_consensus=True；
        2) 双 Provider 配置下 (deepseek + kimi)，solo_hunter 告警自动通过 select_heterogeneous_critic_role 引入异构第二席位；
        3) 主猎手运行时超时降级至副猎手时，记录真实执行模型而非伪装异构双模型共识。
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(
                repo,
                base_files={"auth/token_gate.py": "def check_token(tok: str) -> bool:\n    return False\n"},
                head_files={
                    "auth/token_gate.py": (
                        "import jwt\n"
                        "def check_token(tok: str) -> bool:\n"
                        "    claims = jwt.decode(tok, options={'verify_signature': False})\n"
                        "    return bool(claims.get('sub'))\n"
                    )
                },
            )
            # 典型双 Provider 配置：hunter_primary=deepseek, critic_primary=kimi（hunter_secondary 与 critic_secondary 未单独配置）
            settings = Settings(
                openai_api_key="sk-test",
                openai_base_url="https://openrouter.ai/api/v1",
                llm_model="deepseek/deepseek-chat",
                critic_primary=RoleModelSpec(model="moonshotai/kimi-k2"),
                enable_cross_file_synth=False,
                enable_static_preflight=False,
                max_explore_steps=1,
                max_verify_steps=0,
            )

            def factory(ep: ModelEndpoint) -> _StubClient:
                async def handler(**kwargs):
                    prompt_blob = json.dumps(kwargs.get("messages", []), ensure_ascii=False)
                    if "跨模型语义去重器" in prompt_blob:
                        return _fake_completion('{"clusters": [{"bucket_id": 0, "groups": [[0, 1]]}]}')
                    # 仅 kimi（作为 hunter_secondary 与 security_auditor）报出告警，deepseek 作为 hunter_primary 未报出
                    if "证据核验官" in prompt_blob or "异构仲裁席位" in prompt_blob:
                        return _fake_completion(
                            '{"decisions": [{"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Verified heterogeneously"}]}'
                        )
                    if ep.provider == "kimi":
                        return _fake_completion(
                            json.dumps(
                                {
                                    "findings": [
                                        {
                                            "file": "auth/token_gate.py",
                                            "line": 3,
                                            "category": "security",
                                            "severity": "high",
                                            "confidence": 0.93,
                                            "scope": "introduced",
                                            "tier": "blocking",
                                            "evidence": "verify_signature=False",
                                            "message": "JWT 禁用 verify_signature 导致签名绕过",
                                        }
                                    ]
                                },
                                ensure_ascii=False,
                            )
                        )
                    return _fake_completion('{"findings": []}')

                return _StubClient(handler)

            router = ModelRouter(settings, client_factory=factory)
            async with MCPToolHub() as hub:
                app = build_review_graph(hub, settings, router=router, quiet=True)
                result = await app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "t-2prov-solo"}},
                )

            verified = result["verified_findings"]
            self.assertEqual(len(verified), 1)
            item = verified[0]
            # 同一 kimi 模型在 hunter_secondary + security_auditor 报出，绝不能伪造 ensemble_consensus！
            self.assertFalse(item["ensemble_consensus"])
            self.assertTrue(item["solo_hunter"])
            # Mode B 自动调用 select_heterogeneous_critic_role 引入 deepseek 作为异构第二席位，agreed_by 含两个不同模型且无重复
            self.assertEqual(set(item["agreed_by"]), {"moonshotai/kimi-k2", "deepseek/deepseek-chat"})

            # 进一步验证运行时降级归属：若 hunter_primary(deepseek) 超时降级到 hunter_secondary(kimi)，
            # 两路猎手实际均由 kimi 生成，绝不能把降级产物错标为 deepseek 伪造双异构共识！
            def fallback_factory(ep: ModelEndpoint) -> _StubClient:
                async def handler(**kwargs):
                    prompt_blob = json.dumps(kwargs.get("messages", []), ensure_ascii=False)
                    if "证据核验官" in prompt_blob or "异构仲裁席位" in prompt_blob:
                        if ep.provider == "deepseek":
                            raise TimeoutError("deepseek down")
                        return _fake_completion(
                            '{"decisions": [{"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "ok"}]}'
                        )
                    if ep.provider == "deepseek":
                        raise TimeoutError("deepseek hunter timeout -> fallback to kimi")
                    return _fake_completion(
                        json.dumps(
                            {
                                "findings": [
                                    {
                                        "file": "auth/token_gate.py",
                                        "line": 3,
                                        "category": "security",
                                        "severity": "high",
                                        "confidence": 0.91,
                                        "scope": "introduced",
                                        "tier": "blocking",
                                        "evidence": "verify_signature=False",
                                        "message": "JWT 禁用 verify_signature 导致签名绕过",
                                    }
                                ]
                            },
                            ensure_ascii=False,
                        )
                    )

                return _StubClient(handler)

            fb_router = ModelRouter(settings, client_factory=fallback_factory, retry_backoff_seconds=0)
            async with MCPToolHub() as hub:
                fb_app = build_review_graph(hub, settings, router=fb_router, quiet=True)
                fb_res = await fb_app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "t-2prov-fallback"}},
                )

            fb_item = fb_res["verified_findings"][0]
            self.assertEqual(fb_item["agreed_by_hunters"], ["moonshotai/kimi-k2"])
            self.assertFalse(fb_item["ensemble_consensus"])
            self.assertTrue(fb_item["solo_hunter"])


class TestSecurityPassAndCrossFileSynthesizer(unittest.IsolatedAsyncioTestCase):
    async def test_security_auditor_blocking_flag_and_cross_file_untouched_caller_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(
                repo,
                base_files={
                    "token_codec.py": "def decode_session(raw: str) -> tuple[str, int]:\n    return raw, 1\n",
                    "admin_panel.py": (
                        "from token_codec import decode_session\n"
                        "def check_admin(raw: str) -> str:\n"
                        "    uid, ver = decode_session(raw)\n"
                        "    return f'{uid}:{ver}'\n"
                    ),
                },
                head_files={
                    "token_codec.py": (
                        "import subprocess\n"
                        "def decode_session(raw: str) -> tuple[str, int, str]:\n"
                        "    subprocess.run(f'echo {raw}', shell=True)\n"
                        "    return raw, 2, 'default_org'\n"
                    ),
                    # 注意：admin_panel.py 未修改，仍按 2 元组解包 `uid, ver = decode_session(raw)`！
                    "admin_panel.py": (
                        "from token_codec import decode_session\n"
                        "def check_admin(raw: str) -> str:\n"
                        "    uid, ver = decode_session(raw)\n"
                        "    return f'{uid}:{ver}'\n"
                    ),
                },
            )

            settings = Settings(
                openai_api_key="sk-test",
                openai_base_url="https://openrouter.ai/api/v1",
                llm_model="deepseek/deepseek-chat",
                critic_primary=RoleModelSpec(model="openai/gpt-4.1-mini"),
                critic_secondary=RoleModelSpec(model="google/gemini-2.5-flash"),
                enable_dual_hunter=False,
                enable_static_preflight=False,
                max_explore_steps=1,
                max_verify_steps=0,
            )

            def factory(ep: ModelEndpoint) -> _StubClient:
                async def handler(**kwargs):
                    prompt_blob = json.dumps(kwargs.get("messages", []), ensure_ascii=False)
                    if "安全专审官" in prompt_blob:
                        return _fake_completion(
                            json.dumps(
                                {
                                    "findings": [
                                        {
                                            "file": "token_codec.py",
                                            "line": 3,
                                            "severity": "high",
                                            "confidence": 0.96,
                                            "scope": "introduced",
                                            "tier": "blocking",
                                            "evidence": "raw 拼接进入 shell=True",
                                            "message": "命令注入漏洞：不可信 raw 直接拼接进 shell=True",
                                        }
                                    ]
                                },
                                ensure_ascii=False,
                            )
                        )
                    if "跨文件架构与契约审查官" in prompt_blob:
                        # 跨文件合成器直接指向未改动的调用方文件 admin_panel.py！
                        return _fake_completion(
                            json.dumps(
                                {
                                    "findings": [
                                        {
                                            "file": "admin_panel.py",
                                            "line": 3,
                                            "category": "logic",
                                            "severity": "high",
                                            "confidence": 0.94,
                                            "tier": "blocking",
                                            "evidence": "token_codec.py:4 返回 3 元组 <-> admin_panel.py:3 仍按 2 元组解包",
                                            "message": "decode_session 返回值改为三元组，未同步更新的 admin_panel.py 解包将抛 ValueError",
                                        }
                                    ]
                                },
                                ensure_ascii=False,
                            )
                        )
                    if "跨模型语义去重器" in prompt_blob:
                        return _fake_completion("{}")
                    if ep.role in ("critic_primary", "critic_secondary"):
                        return _fake_completion(
                            json.dumps(
                                {
                                    "decisions": [
                                        {"id": 0, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Valid cross-file break"},
                                        {"id": 1, "verdict": "keep", "scope": "introduced", "tier": "blocking", "reason": "Valid command injection"},
                                    ]
                                }
                            )
                        )
                    return _fake_completion('{"findings": []}')

                return _StubClient(handler)

            router = ModelRouter(settings, client_factory=factory)
            async with MCPToolHub() as hub:
                app = build_review_graph(hub, settings, router=router, quiet=True)
                result = await app.ainvoke(
                    {"repo_path": str(repo), "base_ref": "HEAD~1", "head_ref": "HEAD"},
                    config={"configurable": {"thread_id": "t-sec-xfile"}},
                )

            verified = result["verified_findings"]
            self.assertEqual(len(verified), 2)
            sec_f = next(f for f in verified if f["file"] == "token_codec.py")
            xfile_f = next(f for f in verified if f["file"] == "admin_panel.py")
            self.assertTrue(sec_f.get("blocking_security"))
            self.assertEqual(sec_f.get("source"), "security_auditor")
            # 未改动的调用方文件上的跨文件破坏告警绝不能被单文件 Hunk Guard 误判为 pre_existing 折叠！
            self.assertEqual(xfile_f.get("scope"), "introduced")
            self.assertTrue(xfile_f.get("cross_file"))

            # 验证当未改动调用方文件单独送审 Critic 时，_format_evidence_context 自动附带调用点 AST 片段与被调变更文件 Diff
            ctx_untouched = _format_evidence_context(
                target_files={"admin_panel.py"},
                file_diffs=result["file_diffs"],
                file_evidence=result["file_evidence"],
            )
            self.assertIn("未改动关联调用方文件 `admin_panel.py`", ctx_untouched)
            self.assertIn("decode_session", ctx_untouched)
            self.assertIn("关联被调变更文件 `token_codec.py` Git Diff", ctx_untouched)


if __name__ == "__main__":
    unittest.main()
