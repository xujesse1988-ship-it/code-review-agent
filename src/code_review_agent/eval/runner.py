"""
端到端自动化 Eval 消融评测管线（3-Way Ablation Benchmark）

对比 3 种架构在同一 Golden Dataset（真实 Bug PR + 干净/跨文件误报陷阱 PR）上的量化表现：
1. baseline_prompt  : 单轮原始 Diff Prompt（无 Triage / 无 MCP AST / 无 Skill / 无 RAG / 无 Verifier）
2. hybrid_no_critic : 完整 Hybrid LangGraph + Triage + MCP + Skill + RAG + L1 规则降噪（关闭 L2 Critic）
3. hybrid_full      : 完整系统（+ L2 对抗式 Critic LLM 二次证伪）

支持两种打分器：
- 默认确定性规则评估（文件匹配 + 缺陷语义关键词覆盖，零额外成本、100% 可复现）
- 可选 --llm-judge（LLM-as-a-Judge 严格 Rubric 语义裁决，适合真实模型精细评测）

运行方式：
- 默认（自动按 .env 决定 Mock 或 Real LLM）：uv run python -m code_review_agent.eval.runner
- 强制离线 Mock 快速自检：uv run python -m code_review_agent.eval.runner --mock
- 真实模型 + LLM-as-a-Judge：uv run python -m code_review_agent.eval.runner --llm-judge
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI

from code_review_agent.agent.graph import _extract_usage, _parse_json_object, build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.config import PROJECT_ROOT, Settings, load_settings
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

DEFAULT_DATASET = PROJECT_ROOT / "eval" / "dataset.json"
DEFAULT_REPORT_MD = PROJECT_ROOT / "eval" / "eval_report.md"
DEFAULT_RESULTS_JSON = PROJECT_ROOT / "eval" / "eval_results.json"


def _git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return proc.stdout


def _materialize_git_case(case: dict[str, Any], root_dir: Path) -> Path:
    """将 dataset 中的单条 PR 用例物化为包含 base -> head 两次真实提交的临时 Git 仓库。"""
    repo = root_dir / case["id"]
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-q"])
    _git(repo, ["config", "user.email", "eval@code-review-agent.local"])
    _git(repo, ["config", "user.name", "Eval Runner"])

    for rel_path, content in case["base_files"].items():
        p = repo / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, ["add", "."])
    _git(repo, ["commit", "-q", "-m", "base"])

    for rel_path, content in case["head_files"].items():
        p = repo / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, ["add", "."])
    _git(repo, ["commit", "-q", "-m", "head"])
    return repo


# ---------------------------------------------------------------------------
# Baseline 变体：单轮裸 Diff Prompt（无 MCP / 无 Skill / 无 RAG / 无 Verifier）
# ---------------------------------------------------------------------------
async def _run_baseline_prompt(
    repo: Path,
    settings: Settings,
    tracer: ReviewTracer,
) -> list[dict[str, Any]]:
    diff_text = _git(repo, ["diff", "-U3", "HEAD~1..HEAD"])
    t0 = time.perf_counter()

    if settings.use_mock:
        findings = _mock_baseline_review(diff_text)
        tracer.record_span(
            "baseline_mock",
            "llm",
            t0,
            {"model": "mock"},
            prompt_tokens=900,
            completion_tokens=260,
        )
        return findings

    client = AsyncOpenAI(api_key=settings.openai_api_key, base_url=settings.openai_base_url)
    prompt = (
        "请审查以下 Git Diff，找出其中存在的所有问题（包括 Bug、安全、规范或可改进之处）。\n"
        '严格返回 JSON 对象：{"findings": [{"file": "...", "line": 1, "category": "...", '
        '"severity": "high|medium|low", "confidence": 0.0~1.0, "message": "..."}]}\n\n'
        f"```diff\n{diff_text[:14000]}\n```"
    )
    resp = await client.chat.completions.create(
        model=settings.llm_model,
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0,
    )
    p_tok, c_tok = _extract_usage(resp)
    tracer.record_span(
        "baseline_llm",
        "llm",
        t0,
        {"model": settings.llm_model},
        prompt_tokens=p_tok,
        completion_tokens=c_tok,
    )
    parsed = _parse_json_object(resp.choices[0].message.content, context_label="baseline", tracer=tracer, log_fn=lambda _: None)
    return parsed.get("findings", []) if isinstance(parsed.get("findings"), list) else []


def _mock_baseline_review(diff_text: str) -> list[dict[str, Any]]:
    """
    模拟典型裸单轮 Prompt 的真实表现：
    - 能发现明显关键词 Bug，但缺乏跨文件上下文（会在 locked_caller_trap 上误报）；
    - 缺乏嵌入式/异步/__aenter__ 领域 Skill 与历史 Bug RAG（容易漏掉隐蔽缺陷）；
    - 无 Triage 与 Verifier 降噪（对干净 PR 也会输出风格吹毛求疵）。
    """
    findings: list[dict[str, Any]] = []
    if "deduct" in diff_text or "_balances" in diff_text:
        fname = "ledger.py" if "ledger.py" in diff_text else "order_service.py"
        findings.append(
            {
                "file": fname,
                "line": 5,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.85,
                "message": "[Baseline] 余额扣减未加锁存在并发竞态风险",
            }
        )
    if "socket" in diff_text and "timeout" not in diff_text:
        findings.append(
            {
                "file": "cache_client.py",
                "line": 6,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.85,
                "message": "[Baseline] socket 缺少 timeout 设置",
            }
        )
    if "shell=True" in diff_text:
        findings.append(
            {
                "file": "ci_runner.py",
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.90,
                "message": "[Baseline] subprocess shell=True 存在命令注入风险",
            }
        )
    if "BASE_DIR /" in diff_text:
        findings.append(
            {
                "file": "file_server.py",
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.85,
                "message": "[Baseline] 路径拼接存在目录穿越风险",
            }
        )
    if 'f"GET {' in diff_text:
        findings.append(
            {
                "file": "kv_proto.py",
                "line": 3,
                "category": "security",
                "severity": "medium",
                "confidence": 0.80,
                "message": "[Baseline] 协议拼接 key 可能被换行符注入",
            }
        )
    # 无 Verifier/Triage 时常见风格误报
    if "order_id.py" in diff_text or "helper.py" in diff_text or "safe_client.py" in diff_text:
        target = (
            "order_id.py"
            if "order_id.py" in diff_text
            else ("helper.py" if "helper.py" in diff_text else "safe_client.py")
        )
        findings.append(
            {
                "file": target,
                "line": 1,
                "category": "style",
                "severity": "low",
                "confidence": 0.60,
                "message": "[Baseline] 建议补充更完整的 docstring 与类型注释",
            }
        )
    return findings


# ---------------------------------------------------------------------------
# 打分器：确定性关键词/文件匹配 + 可选 LLM-as-a-Judge
# ---------------------------------------------------------------------------
def _rule_matches_bug(finding: dict[str, Any], bug: dict[str, Any]) -> bool:
    f_file = str(finding.get("file", "")).replace("\\", "/")
    b_file = str(bug["file"]).replace("\\", "/")
    if b_file not in f_file and Path(f_file).name != Path(b_file).name:
        return False
    haystack = f"{finding.get('category', '')} {finding.get('message', '')}".lower()
    return any(str(kw).lower() in haystack for kw in bug.get("keywords", []))


async def _llm_judge_match(
    client: AsyncOpenAI,
    model: str,
    finding: dict[str, Any],
    bug: dict[str, Any],
) -> bool:
    prompt = (
        "你是代码审查评测裁判（LLM-as-a-Judge）。请判断【模型告警】是否准确命中了【真实缺陷 Ground Truth】的根本原因。\n"
        '严格返回 JSON：{"matched": true/false, "reason": "一句话说明"}\n\n'
        f"【真实缺陷】文件: {bug['file']} | 描述: {bug['description']}\n"
        f"【模型告警】文件: {finding.get('file')} | 内容: {finding.get('message')}"
    )
    resp = await client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0,
    )
    parsed = _parse_json_object(resp.choices[0].message.content, context_label="llm_judge", log_fn=lambda _: None)
    return bool(parsed.get("matched", False))


async def _score_case(
    case: dict[str, Any],
    findings: list[dict[str, Any]],
    judge_client: AsyncOpenAI | None,
    judge_model: str,
) -> dict[str, Any]:
    expected_bugs = case.get("expected_bugs", [])
    matched_bug_ids: set[str] = set()
    matched_finding_indices: set[int] = set()

    for bug in expected_bugs:
        for idx, finding in enumerate(findings):
            if _rule_matches_bug(finding, bug):
                matched_bug_ids.add(bug["bug_id"])
                matched_finding_indices.add(idx)
                break
            elif judge_client is not None:
                f_file = str(finding.get("file", ""))
                if bug["file"] in f_file or Path(f_file).name == Path(bug["file"]).name:
                    if await _llm_judge_match(judge_client, judge_model, finding, bug):
                        matched_bug_ids.add(bug["bug_id"])
                        matched_finding_indices.add(idx)
                        break

    tp = len(matched_bug_ids)
    fn = len(expected_bugs) - tp
    # 未命中任何已知真 Bug 的告警视为误报（干净 PR 上任意告警均为 FP）
    fp = len(findings) - len(matched_finding_indices)
    clean_pr_fp = 1 if (case.get("is_clean_pr") and len(findings) > 0) else 0

    return {
        "case_id": case["id"],
        "is_clean_pr": bool(case.get("is_clean_pr")),
        "expected_bugs": len(expected_bugs),
        "predicted_findings": len(findings),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "clean_pr_fp": clean_pr_fp,
        "missed_bug_ids": [b["bug_id"] for b in expected_bugs if b["bug_id"] not in matched_bug_ids],
    }


def _aggregate_variant(variant_name: str, case_runs: list[dict[str, Any]]) -> dict[str, Any]:
    total_tp = sum(r["score"]["tp"] for r in case_runs)
    total_fn = sum(r["score"]["fn"] for r in case_runs)
    total_fp = sum(r["score"]["fp"] for r in case_runs)
    total_expected = total_tp + total_fn
    clean_cases = [r for r in case_runs if r["score"]["is_clean_pr"]]
    clean_fp_cases = sum(r["score"]["clean_pr_fp"] for r in clean_cases)

    recall = total_tp / total_expected if total_expected else 0.0
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else (1.0 if total_expected == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    clean_fpr = clean_fp_cases / len(clean_cases) if clean_cases else 0.0

    avg_tokens = sum(r["trace"]["total_tokens"] for r in case_runs) / max(len(case_runs), 1)
    avg_ms = sum(r["trace"]["total_duration_ms"] for r in case_runs) / max(len(case_runs), 1)
    total_parse_errors = sum(r["trace"]["parse_errors"] for r in case_runs)

    return {
        "variant": variant_name,
        "cases": len(case_runs),
        "tp": total_tp,
        "fn": total_fn,
        "fp": total_fp,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "clean_pr_fpr": round(clean_fpr, 4),
        "avg_tokens_per_pr": round(avg_tokens, 1),
        "avg_latency_ms": round(avg_ms, 1),
        "parse_errors": total_parse_errors,
    }


def _render_eval_markdown(
    mode_label: str,
    dataset_len: int,
    summaries: list[dict[str, Any]],
    per_variant_runs: dict[str, list[dict[str, Any]]],
) -> str:
    lines = [
        "# AI Code Review Agent — 端到端自动化评测报告（3-Way Ablation）",
        "",
        f"- **运行模式**：`{mode_label}`",
        f"- **评测集规模**：`{dataset_len}` 个多文件 PR（8 个真实缺陷 PR 共 10 个 Bug + 4 个干净/跨文件误报陷阱 PR）",
        "",
        "## 1. 核心指标对比",
        "",
        "| 架构变体 | Bug 召回率 (Recall) | 精准率 (Precision) | F1 Score | 干净 PR 误报率 (FPR) | TP / FN / FP | 平均 Token/PR | 平均耗时 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s['variant']}` | **{s['recall']*100:.1f}%** | **{s['precision']*100:.1f}%** | "
            f"**{s['f1']*100:.1f}%** | **{s['clean_pr_fpr']*100:.1f}%** | "
            f"{s['tp']} / {s['fn']} / {s['fp']} | {s['avg_tokens_per_pr']} | {s['avg_latency_ms']} |"
        )

    base = next((s for s in summaries if s["variant"] == "baseline_prompt"), None)
    full = next((s for s in summaries if s["variant"] == "hybrid_full"), None)
    if base and full:
        lines.extend(
            [
                "",
                "## 2. 相对 Baseline 提升摘要（`hybrid_full` vs `baseline_prompt`）",
                "",
                f"- **Bug 召回率**：`{base['recall']*100:.1f}%` → **`{full['recall']*100:.1f}%`** (`{(full['recall']-base['recall'])*100:+.1f} pp`)",
                f"- **精准率 (Precision)**：`{base['precision']*100:.1f}%` → **`{full['precision']*100:.1f}%`** (`{(full['precision']-base['precision'])*100:+.1f} pp`)",
                f"- **干净 PR 误报率**：`{base['clean_pr_fpr']*100:.1f}%` → **`{full['clean_pr_fpr']*100:.1f}%`** (`{(full['clean_pr_fpr']-base['clean_pr_fpr'])*100:+.1f} pp`)",
                f"- **误报总数 (FP)**：`{base['fp']}` 条 → **`{full['fp']}` 条**",
            ]
        )

    lines.extend(
        [
            "",
            "## 3. 分用例明细（Badcase 归因矩阵）",
            "",
            "| Case ID | 类型 | `baseline_prompt` (TP/FP) | `hybrid_no_critic` (TP/FP) | `hybrid_full` (TP/FP) |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
    )
    case_ids = [r["score"]["case_id"] for r in per_variant_runs["baseline_prompt"]]
    for idx, cid in enumerate(case_ids):
        is_clean = per_variant_runs["baseline_prompt"][idx]["score"]["is_clean_pr"]
        kind = "Clean/Trap" if is_clean else "Bug PR"
        b = per_variant_runs["baseline_prompt"][idx]["score"]
        nc = per_variant_runs["hybrid_no_critic"][idx]["score"]
        fl = per_variant_runs["hybrid_full"][idx]["score"]
        lines.append(
            f"| `{cid}` | {kind} | {b['tp']}/{b['fp']} | {nc['tp']}/{nc['fp']} | **{fl['tp']}/{fl['fp']}** |"
        )

    return "\n".join(lines) + "\n"


async def run_eval(
    dataset_path: Path = DEFAULT_DATASET,
    force_mock: bool = False,
    use_llm_judge: bool = False,
    report_md: Path = DEFAULT_REPORT_MD,
    results_json: Path = DEFAULT_RESULTS_JSON,
) -> list[dict[str, Any]]:
    settings = load_settings()
    if force_mock:
        settings = replace(settings, openai_api_key=None)

    dataset: list[dict[str, Any]] = json.loads(dataset_path.read_text(encoding="utf-8"))
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)

    judge_client = (
        AsyncOpenAI(api_key=settings.openai_api_key, base_url=settings.openai_base_url)
        if (use_llm_judge and not settings.use_mock)
        else None
    )
    mode_label = (
        "Mock (Deterministic)"
        if settings.use_mock
        else f"Real LLM ({settings.llm_model} | critic={settings.critic_model} | judge={'LLM' if judge_client else 'Rule'})"
    )
    print(f"=== 启动 3-Way Eval 消融评测（{mode_label}，共 {len(dataset)} 个 PR 用例）===\n")

    variants = ["baseline_prompt", "hybrid_no_critic", "hybrid_full"]
    per_variant_runs: dict[str, list[dict[str, Any]]] = {v: [] for v in variants}

    with tempfile.TemporaryDirectory(prefix="cra_eval_") as tmp:
        tmp_root = Path(tmp)
        repos = {case["id"]: _materialize_git_case(case, tmp_root) for case in dataset}

        async with MCPToolHub() as hub:
            for variant in variants:
                # 每次切换变体清空缓存，保证各变体耗时与缓存统计公平可比
                hub._cache.clear()
                print(f"--- Running variant: {variant} ---")
                for case in dataset:
                    repo = repos[case["id"]]
                    tracer = ReviewTracer(trace_name=f"eval:{variant}:{case['id']}")

                    if variant == "baseline_prompt":
                        findings = await _run_baseline_prompt(repo, settings, tracer)
                    else:
                        var_settings = replace(settings, enable_critic=(variant == "hybrid_full"))
                        app = build_review_graph(
                            hub,
                            var_settings,
                            skill_registry=registry,
                            knowledge_base=kb,
                            tracer=tracer,
                            quiet=True,
                        )
                        out = await app.ainvoke(
                            {
                                "repo_path": str(repo.resolve()),
                                "base_ref": "HEAD~1",
                                "head_ref": "HEAD",
                                "changed_files": [],
                                "reviewable_files": [],
                                "skipped_files": [],
                                "file_diffs": {},
                                "raw_findings": [],
                                "verified_findings": [],
                                "dropped_findings": [],
                            },
                            config={"configurable": {"thread_id": f"eval-{variant}-{case['id']}"}},
                        )
                        findings = out["verified_findings"]

                    score = await _score_case(case, findings, judge_client, settings.critic_model)
                    t_sum = tracer.summary()
                    per_variant_runs[variant].append(
                        {"score": score, "trace": t_sum, "findings": findings}
                    )
                    print(
                        f"  [{variant}] {case['id']:34s} | "
                        f"TP={score['tp']}/{score['expected_bugs']} FP={score['fp']} | "
                        f"tokens={t_sum['total_tokens']:5d} | {t_sum['total_duration_ms']:6.1f}ms"
                    )
                print()

    summaries = [_aggregate_variant(v, per_variant_runs[v]) for v in variants]
    md = _render_eval_markdown(mode_label, len(dataset), summaries, per_variant_runs)
    report_md.parent.mkdir(parents=True, exist_ok=True)
    report_md.write_text(md, encoding="utf-8")
    results_json.write_text(
        json.dumps({"mode": mode_label, "summaries": summaries, "runs": per_variant_runs}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print(md)
    print(f"[Eval] Markdown 报告已写入: {report_md}")
    print(f"[Eval] 详细 JSON 结果已写入: {results_json}")
    return summaries


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 3-way ablation benchmark on Golden PR Dataset")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--mock", action="store_true", help="强制使用确定性 Mock 模式运行评测")
    parser.add_argument("--llm-judge", action="store_true", help="在真实模型模式下启用 LLM-as-a-Judge 语义匹配")
    parser.add_argument("--report-md", type=Path, default=DEFAULT_REPORT_MD)
    parser.add_argument("--results-json", type=Path, default=DEFAULT_RESULTS_JSON)
    args = parser.parse_args()
    asyncio.run(
        run_eval(
            dataset_path=args.dataset,
            force_mock=args.mock,
            use_llm_judge=args.llm_judge,
            report_md=args.report_md,
            results_json=args.results_json,
        )
    )


if __name__ == "__main__":
    main()
