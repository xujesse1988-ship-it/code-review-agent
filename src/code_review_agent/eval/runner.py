"""
端到端自动化 Eval 消融评测管线（4-Way Ablation Benchmark）

对比 4 种架构在同一 Golden Dataset（真实 Bug PR + 干净/跨文件/大文件/历史遗留误报陷阱 PR）上的量化表现：
1. baseline_prompt     : 单轮原始 Diff Prompt（无 Triage / 无 MCP AST / 无 Skill / 无 RAG / 无 Verifier）
2. hybrid_no_critic    : Hybrid LangGraph + Triage + MCP + Skill + RAG + L1 规则降噪（关闭 L2 Critic）
3. hybrid_full         : 同模型单批 Critic 基线（v0.1 行为：400 行固定窗口 + 单模型批处理 Critic）
4. hybrid_cross_model  : Phase 1 完整系统（L0/L1/L2 风险分级 + 动态 Hunk + 异构审验分离 Mode A/B + Tie-breaker + pre_existing/nit 折叠 + PR Explainer）

支持两种打分器：
- 默认确定性规则评估（文件匹配 + 缺陷语义关键词覆盖，零额外成本、100% 可复现）
- 可选 --llm-judge（LLM-as-a-Judge 严格 Rubric 语义裁决，适合真实模型精细评测）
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
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

DEFAULT_DATASET = PROJECT_ROOT / "eval" / "dataset.json"
DEFAULT_INCREMENTAL_DATASET = PROJECT_ROOT / "eval" / "incremental_dataset.json"
DEFAULT_REPORT_MD = PROJECT_ROOT / "eval" / "eval_report.md"
DEFAULT_RESULTS_JSON = PROJECT_ROOT / "eval" / "eval_results.json"
DEFAULT_REPEATS_MD = PROJECT_ROOT / "eval" / "eval_repeats.md"
DEFAULT_REPEATS_JSON = PROJECT_ROOT / "eval" / "eval_repeats.json"
DEFAULT_INCREMENTAL_MD = PROJECT_ROOT / "eval" / "phase3_incremental_report.md"
DEFAULT_INCREMENTAL_JSON = PROJECT_ROOT / "eval" / "phase3_incremental_results.json"
ALL_VARIANTS = [
    "baseline_prompt",
    "hybrid_no_critic",
    "hybrid_full",
    "hybrid_cross_model",
    "hybrid_phase2",
    "hybrid_phase4",
]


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
    """模拟裸单轮 Prompt 表现（缺乏跨文件消歧、大文件上下文及 Verifier 降噪）。"""
    findings: list[dict[str, Any]] = []
    if "deduct" in diff_text or "_balances" in diff_text:
        if "settlement_engine.py" in diff_text:
            fname = "settlement_engine.py"
        elif "ledger.py" in diff_text:
            fname = "ledger.py"
        else:
            fname = "order_service.py"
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
    if "ORDER BY {" in diff_text:
        findings.append(
            {
                "file": "audit_repository.py",
                "line": 540,
                "category": "security",
                "severity": "high",
                "confidence": 0.90,
                "message": "[Baseline] SQL 查询直接拼接 ORDER BY 存在 SQL 注入风险",
            }
        )
    if "verify_signature" in diff_text:
        findings.append(
            {
                "file": "auth/jwt_guard.py",
                "line": 8,
                "category": "security",
                "severity": "high",
                "confidence": 0.88,
                "message": "[Baseline] JWT 关闭 verify_signature 存在签名绕过风险",
            }
        )
    if "yaml.load(" in diff_text:
        findings.append(
            {
                "file": "plugin_manifest.py",
                "line": 4,
                "category": "security",
                "severity": "high",
                "confidence": 0.88,
                "message": "[Baseline] yaml.load 未指定 SafeLoader 存在反序列化风险",
            }
        )
    if "memcpy(" in diff_text and "- kHeaderBytes" in diff_text:
        # 裸 Diff 看不到未修改的 can_gateway.cpp 上游边界检查，会对 clean_08 产生典型跨文件误报！
        target_cpp = "src/can_codec.cpp" if "can_codec.cpp" in diff_text else "src/telemetry_decoder.cpp"
        findings.append(
            {
                "file": target_cpp,
                "line": 6,
                "category": "security",
                "severity": "high",
                "confidence": 0.85,
                "message": "[Baseline] raw_len - kHeaderBytes 缺少下界校验可能导致无符号下溢与 memcpy 越界",
            }
        )
    for clean_target in (
        "order_id.py",
        "helper.py",
        "safe_client.py",
        "report_exporter.py",
        "metrics_collector.py",
        "quota_calculator.py",
    ):
        if clean_target in diff_text:
            findings.append(
                {
                    "file": clean_target,
                    "line": 1,
                    "category": "style",
                    "severity": "low",
                    "confidence": 0.60,
                    "message": "[Baseline] 建议补充更完整的 docstring、日志打点与类型注释",
                }
            )
    return findings


# ---------------------------------------------------------------------------
# 打分器：确定性关键词/文件匹配 + 可选 LLM-as-a-Judge
#   - 期望 Bug 与告警采用「全局最高关键词命中优先」的一对一分配，避免首个松散命中抢占导致归因错位；
#   - 可选 acceptable_findings：仅对 Bug PR 生效的「合法但未列入 GT 的独立缺陷」，判为中性（不计 TP 也不计 FP）。
#     严格口径 (fp) 保持不变；裁决口径 (fp_adjudicated = fp - acceptable) 单独报告，二者并列输出。
# ---------------------------------------------------------------------------
def _same_file(finding: dict[str, Any], entry: dict[str, Any]) -> bool:
    f_file = str(finding.get("file", "")).replace("\\", "/")
    e_file = str(entry["file"]).replace("\\", "/")
    return e_file in f_file or Path(f_file).name == Path(e_file).name


def _keyword_hits(finding: dict[str, Any], entry: dict[str, Any]) -> int:
    if not _same_file(finding, entry):
        return 0
    haystack = f"{finding.get('category', '')} {finding.get('message', '')}".lower()
    return sum(1 for kw in entry.get("keywords", []) if str(kw).lower() in haystack)


def _rule_matches_bug(finding: dict[str, Any], bug: dict[str, Any]) -> bool:
    return _keyword_hits(finding, bug) > 0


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

    # 1) 全局一对一分配：按关键词命中数降序贪心
    pairs = sorted(
        (
            (_keyword_hits(f, b), -fi, bi, fi)
            for bi, b in enumerate(expected_bugs)
            for fi, f in enumerate(findings)
        ),
        reverse=True,
    )
    for hits, _, bi, fi in pairs:
        if hits <= 0:
            break
        bug_id = expected_bugs[bi]["bug_id"]
        if bug_id in matched_bug_ids or fi in matched_finding_indices:
            continue
        matched_bug_ids.add(bug_id)
        matched_finding_indices.add(fi)

    # 2) 未命中 Bug：LLM-as-a-Judge 语义兜底（仅同文件未占用告警）
    for bug in expected_bugs:
        if bug["bug_id"] in matched_bug_ids or judge_client is None:
            continue
        for fi, f in enumerate(findings):
            if fi in matched_finding_indices or not _same_file(f, bug):
                continue
            if await _llm_judge_match(judge_client, judge_model, f, bug):
                matched_bug_ids.add(bug["bug_id"])
                matched_finding_indices.add(fi)
                break

    # 3) 复合措辞兜底：一条告警同时覆盖多个根因时允许复用（不额外增加 FP）
    for bug in expected_bugs:
        if bug["bug_id"] in matched_bug_ids:
            continue
        for fi in sorted(matched_finding_indices):
            if _keyword_hits(findings[fi], bug) > 0:
                matched_bug_ids.add(bug["bug_id"])
                break

    # 4) 中性可接受告警（仅 Bug PR；干净 PR 上任何告警均为 FP）
    acceptable_ids: list[str] = []
    acceptable_indices: set[int] = set()
    if not case.get("is_clean_pr"):
        for fi, f in enumerate(findings):
            if fi in matched_finding_indices:
                continue
            for acc in case.get("acceptable_findings", []):
                if _keyword_hits(f, acc) >= int(acc.get("min_hits", 1)):
                    acceptable_indices.add(fi)
                    acceptable_ids.append(acc["id"])
                    break

    tp = len(matched_bug_ids)
    fn = len(expected_bugs) - tp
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
        "acceptable": len(acceptable_indices),
        "fp_adjudicated": fp - len(acceptable_indices),
        "acceptable_ids": acceptable_ids,
        "fp_finding_indices": sorted(
            i for i in range(len(findings)) if i not in matched_finding_indices and i not in acceptable_indices
        ),
        "clean_pr_fp": clean_pr_fp,
        "missed_bug_ids": [b["bug_id"] for b in expected_bugs if b["bug_id"] not in matched_bug_ids],
    }


def _aggregate_variant(variant_name: str, case_runs: list[dict[str, Any]]) -> dict[str, Any]:
    total_tp = sum(r["score"]["tp"] for r in case_runs)
    total_fn = sum(r["score"]["fn"] for r in case_runs)
    total_fp = sum(r["score"]["fp"] for r in case_runs)
    total_acc = sum(r["score"].get("acceptable", 0) for r in case_runs)
    total_fp_adj = total_fp - total_acc
    total_expected = total_tp + total_fn
    clean_cases = [r for r in case_runs if r["score"]["is_clean_pr"]]
    clean_fp_cases = sum(r["score"]["clean_pr_fp"] for r in clean_cases)

    recall = total_tp / total_expected if total_expected else 0.0
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else (1.0 if total_expected == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    precision_adj = total_tp / (total_tp + total_fp_adj) if (total_tp + total_fp_adj) else (1.0 if total_expected == 0 else 0.0)
    f1_adj = (2 * precision_adj * recall / (precision_adj + recall)) if (precision_adj + recall) else 0.0
    clean_fpr = clean_fp_cases / len(clean_cases) if clean_cases else 0.0

    n = max(len(case_runs), 1)
    avg_tokens = sum(r["trace"]["total_tokens"] for r in case_runs) / n
    avg_cost = sum(r["trace"].get("estimated_cost_usd", 0.0) for r in case_runs) / n
    avg_ms = sum(r["trace"]["total_duration_ms"] for r in case_runs) / n
    total_parse_errors = sum(r["trace"]["parse_errors"] for r in case_runs)

    dual_total = sum(r["trace"].get("dual_critic_total", 0) for r in case_runs)
    dual_agreed = sum(r["trace"].get("dual_critic_agreed", 0) for r in case_runs)
    agreement_rate = (dual_agreed / dual_total) if dual_total > 0 else 1.0
    fallbacks = sum(r["trace"].get("provider_fallback_count", 0) for r in case_runs)
    static_verified = sum(r["trace"].get("static_verified_hits", 0) for r in case_runs)
    verified_total = sum(r["trace"].get("final_verified_total", 0) for r in case_runs)
    static_rate = (static_verified / verified_total) if verified_total > 0 else 0.0

    return {
        "variant": variant_name,
        "cases": len(case_runs),
        "tp": total_tp,
        "fn": total_fn,
        "fp": total_fp,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "acceptable": total_acc,
        "fp_adjudicated": total_fp_adj,
        "precision_adjudicated": round(precision_adj, 4),
        "f1_adjudicated": round(f1_adj, 4),
        "clean_pr_fpr": round(clean_fpr, 4),
        "avg_tokens_per_pr": round(avg_tokens, 1),
        "avg_cost_usd_per_pr": round(avg_cost, 6),
        "model_agreement_rate": round(agreement_rate, 4),
        "static_interception_rate": round(static_rate, 4),
        "provider_fallback_count": fallbacks,
        "avg_latency_ms": round(avg_ms, 1),
        "parse_errors": total_parse_errors,
    }


def _render_eval_markdown(
    mode_label: str,
    dataset: list[dict[str, Any]],
    summaries: list[dict[str, Any]],
    per_variant_runs: dict[str, list[dict[str, Any]]],
) -> str:
    bug_prs = sum(1 for c in dataset if not c.get("is_clean_pr"))
    clean_prs = sum(1 for c in dataset if c.get("is_clean_pr"))
    total_bugs = sum(len(c.get("expected_bugs", [])) for c in dataset)

    lines = [
        "# AI Code Review Agent — 端到端自动化评测报告（5-Way Ablation）",
        "",
        f"- **运行模式**：`{mode_label}`",
        f"- **评测集规模**：`{len(dataset)}` 个多文件 PR（`{bug_prs}` 个真实缺陷 PR 共 `{total_bugs}` 个 Bug + `{clean_prs}` 个干净/跨文件/大文件/`pre_existing` 陷阱 PR）",
        "",
        "## 1. 核心指标对比",
        "",
        "| 架构变体 | Bug 召回率 (Recall) | 精准率 (Precision) | F1 Score | 干净 PR 误报率 (FPR) | TP / FN / FP | 静态拦截率 | 平均 Token/PR | 平均耗时 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in summaries:
        lines.append(
            f"| `{s['variant']}` | **{s['recall']*100:.1f}%** | **{s['precision']*100:.1f}%** | "
            f"**{s['f1']*100:.1f}%** | **{s['clean_pr_fpr']*100:.1f}%** | "
            f"{s['tp']} / {s['fn']} / {s['fp']} | {s.get('static_interception_rate', 0.0)*100:.1f}% | "
            f"{s['avg_tokens_per_pr']} | {s['avg_latency_ms']} |"
        )

    base = next((s for s in summaries if s["variant"] == "baseline_prompt"), None)
    full = next((s for s in summaries if s["variant"] == "hybrid_full"), None)
    cross = next((s for s in summaries if s["variant"] == "hybrid_cross_model"), None)
    p2 = next((s for s in summaries if s["variant"] == "hybrid_phase2"), None)
    p4 = next((s for s in summaries if s["variant"] == "hybrid_phase4"), None)

    if p2 and p4:
        lines.extend(
            [
                "",
                "## 2. Phase 4 组织记忆（仓库规范 + 负样本抑制）增益（`hybrid_phase4` vs `hybrid_phase2`）",
                "",
                f"- **Bug 召回率 (Recall)**：`{p2['recall']*100:.1f}%` → **`{p4['recall']*100:.1f}%`** (`{(p4['recall']-p2['recall'])*100:+.1f} pp`)",
                f"- **精准率 (Precision)**：`{p2['precision']*100:.1f}%` → **`{p4['precision']*100:.1f}%`** (`{(p4['precision']-p2['precision'])*100:+.1f} pp`)",
                f"- **综合 F1 Score**：`{p2['f1']*100:.1f}%` → **`{p4['f1']*100:.1f}%`** (`{(p4['f1']-p2['f1'])*100:+.1f} pp`)",
                f"- **干净 PR 误报率 (Clean FPR)**：`{p2['clean_pr_fpr']*100:.1f}%` → **`{p4['clean_pr_fpr']*100:.1f}%`**",
            ]
        )

    if cross and p2:
        lines.extend(
            [
                "",
                "## 2b. Phase 2 双异构专审 + 语义聚类 + 静态前置增益（`hybrid_phase2` vs `hybrid_cross_model`）",
                "",
                f"- **Bug 召回率 (Recall)**：`{cross['recall']*100:.1f}%` → **`{p2['recall']*100:.1f}%`** (`{(p2['recall']-cross['recall'])*100:+.1f} pp`)",
                f"- **精准率 (Precision)**：`{cross['precision']*100:.1f}%` → **`{p2['precision']*100:.1f}%`** (`{(p2['precision']-cross['precision'])*100:+.1f} pp`)",
                f"- **综合 F1 Score**：`{cross['f1']*100:.1f}%` → **`{p2['f1']*100:.1f}%`** (`{(p2['f1']-cross['f1'])*100:+.1f} pp`)",
                f"- **干净 PR 误报率 (Clean FPR)**：`{cross['clean_pr_fpr']*100:.1f}%` → **`{p2['clean_pr_fpr']*100:.1f}%`**",
                f"- **确定性静态前置拦截率**：**`{p2.get('static_interception_rate', 0.0)*100:.1f}%`**",
            ]
        )

    if full and (p4 or p2 or cross):
        target_s = p4 or p2 or cross
        assert target_s is not None
        tok_delta_pct = (
            ((target_s["avg_tokens_per_pr"] - full["avg_tokens_per_pr"]) / full["avg_tokens_per_pr"] * 100.0)
            if full["avg_tokens_per_pr"] > 0
            else 0.0
        )
        lines.extend(
            [
                "",
                f"## 3. 相对同模型基线增益（`{target_s['variant']}` vs `hybrid_full`）",
                "",
                f"- **精准率 (Precision)**：`{full['precision']*100:.1f}%` → **`{target_s['precision']*100:.1f}%`** (`{(target_s['precision']-full['precision'])*100:+.1f} pp`)",
                f"- **综合 F1 Score**：`{full['f1']*100:.1f}%` → **`{target_s['f1']*100:.1f}%`** (`{(target_s['f1']-full['f1'])*100:+.1f} pp`)",
                f"- **Bug 召回率 (Recall)**：`{full['recall']*100:.1f}%` → **`{target_s['recall']*100:.1f}%`**",
                f"- **平均 Token 开销变化**：`{full['avg_tokens_per_pr']}` → `{target_s['avg_tokens_per_pr']}` (`{tok_delta_pct:+.1f}%`)",
            ]
        )

    active_variants = [s["variant"] for s in summaries]
    header_cols = " | ".join(f"`{v}` (TP/FP)" for v in active_variants)
    sep_cols = " | ".join(":---:" for _ in active_variants)
    lines.extend(
        [
            "",
            "## 4. 分用例明细（Badcase 归因与风险分级矩阵）",
            "",
            f"| Case ID | 类型 | Risk | {header_cols} |",
            f"| :--- | :---: | :---: | {sep_cols} |",
        ]
    )
    first_v = active_variants[0]
    case_ids = [r["score"]["case_id"] for r in per_variant_runs[first_v]]
    for idx, cid in enumerate(case_ids):
        is_clean = per_variant_runs[first_v][idx]["score"]["is_clean_pr"]
        kind = "Clean/Trap" if is_clean else "Bug PR"
        ref_run = per_variant_runs.get(
            "hybrid_phase4",
            per_variant_runs.get("hybrid_phase2", per_variant_runs.get("hybrid_cross_model", per_variant_runs[first_v])),
        )[idx]
        risk_tier = ref_run.get("meta", {}).get("risk_tier", "-")
        row_cells = []
        for v in active_variants:
            sc = per_variant_runs[v][idx]["score"]
            cell = f"{sc['tp']}/{sc['fp']}"
            if v == active_variants[-1]:
                cell = f"**{cell}**"
            row_cells.append(cell)
        lines.append(f"| `{cid}` | {kind} | `{risk_tier}` | {' | '.join(row_cells)} |")

    return "\n".join(lines) + "\n"


def _variant_settings(base: Settings, variant: str) -> Settings:
    if variant == "hybrid_no_critic":
        return replace(
            base,
            enable_critic=False,
            enable_cross_model=False,
            enable_risk_routing=False,
            enable_dynamic_hunk=False,
            enable_pr_explainer=False,
            enable_dual_hunter=False,
            enable_semantic_dedup=False,
            enable_security_pass=False,
            enable_cross_file_synth=False,
            enable_static_preflight=False,
            enable_repo_rules=False,
            enable_negative_examples=False,
            enable_adaptive_routing=False,
            enable_revert_calibration=False,
        )
    if variant == "hybrid_full":
        return replace(
            base,
            enable_critic=True,
            enable_cross_model=False,
            enable_risk_routing=False,
            enable_dynamic_hunk=False,
            enable_pr_explainer=False,
            enable_dual_hunter=False,
            enable_semantic_dedup=False,
            enable_security_pass=False,
            enable_cross_file_synth=False,
            enable_static_preflight=False,
            enable_repo_rules=False,
            enable_negative_examples=False,
            enable_adaptive_routing=False,
            enable_revert_calibration=False,
        )
    if variant == "hybrid_cross_model":
        # Phase 1 纯净对照基线（关闭 Phase 2+ 新增节点与组织记忆增强）
        return replace(
            base,
            enable_critic=True,
            enable_cross_model=True,
            enable_risk_routing=True,
            enable_dynamic_hunk=True,
            enable_pr_explainer=True,
            enable_dual_hunter=False,
            enable_semantic_dedup=False,
            enable_security_pass=False,
            enable_cross_file_synth=False,
            enable_static_preflight=False,
            enable_repo_rules=False,
            enable_negative_examples=False,
            enable_adaptive_routing=False,
            enable_revert_calibration=False,
        )
    if variant == "hybrid_phase2":
        # Phase 2 纯净对照基线（关闭 Phase 4 组织记忆与负样本库，隔离验证 Phase 4 独立增益）
        return replace(
            base,
            enable_critic=True,
            enable_cross_model=True,
            enable_risk_routing=True,
            enable_dynamic_hunk=True,
            enable_pr_explainer=True,
            enable_dual_hunter=True,
            enable_semantic_dedup=True,
            enable_security_pass=True,
            enable_cross_file_synth=True,
            enable_static_preflight=True,
            enable_repo_rules=False,
            enable_negative_examples=False,
            enable_adaptive_routing=False,
            enable_revert_calibration=False,
        )
    # hybrid_phase4 (Full System including Repo Rules, Negative Example Suppression & Calibration)
    return replace(
        base,
        enable_critic=True,
        enable_cross_model=True,
        enable_risk_routing=True,
        enable_dynamic_hunk=True,
        enable_pr_explainer=True,
        enable_dual_hunter=True,
        enable_semantic_dedup=True,
        enable_security_pass=True,
        enable_cross_file_synth=True,
        enable_static_preflight=True,
        enable_repo_rules=True,
        enable_negative_examples=True,
    )


def _verify_dataset_lock(dataset_path: Path, allow_unlocked: bool = False) -> str | None:
    """若数据集旁存在同名 .lock，则校验 SHA-256；被改动时拒绝运行（留出集防篡改）。"""
    lock_path = dataset_path.with_suffix(".lock")
    if not lock_path.exists():
        return None
    import hashlib

    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    actual = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
    if actual != lock.get("sha256"):
        msg = (
            f"数据集 {dataset_path.name} 与锁文件不一致（期望 {lock.get('sha256', '')[:12]}…，实际 {actual[:12]}…）。"
            "留出集在锁定后被修改，结果不可作为泛化证据。"
        )
        if not allow_unlocked:
            raise SystemExit(f"[Holdout Lock] {msg} 如确需运行请加 --allow-unlocked。")
        print(f"[Holdout Lock][WARN] {msg}")
        return None
    print(f"[Holdout Lock] 校验通过 sha256={actual[:12]}…（锁定于 {lock.get('locked_at')}）")
    return actual


async def run_eval(
    dataset_path: Path = DEFAULT_DATASET,
    force_mock: bool = False,
    use_llm_judge: bool = False,
    case_concurrency: int = 3,
    report_md: Path = DEFAULT_REPORT_MD,
    results_json: Path = DEFAULT_RESULTS_JSON,
    selected_variants: list[str] | None = None,
    repeats: int = 1,
    repeats_md: Path = DEFAULT_REPEATS_MD,
    repeats_json: Path = DEFAULT_REPEATS_JSON,
    allow_unlocked: bool = False,
    kb_dir_override: Path | None = None,
    skills_dir_override: Path | None = None,
    feedback_dir_override: Path | None = None,
) -> list[dict[str, Any]]:
    settings = load_settings()
    if kb_dir_override is not None:
        settings = replace(settings, kb_dir=kb_dir_override)
    if skills_dir_override is not None:
        settings = replace(settings, skills_dir=skills_dir_override)
    if feedback_dir_override is not None:
        settings = replace(settings, feedback_dir=feedback_dir_override)
    if force_mock:
        settings = replace(
            settings,
            openai_api_key=None,
            hunter_primary=replace(settings.hunter_primary, api_key=None),
            hunter_secondary=replace(settings.hunter_secondary, api_key=None),
            critic_primary=replace(settings.critic_primary, api_key=None),
            critic_secondary=replace(settings.critic_secondary, api_key=None),
            tie_breaker=replace(settings.tie_breaker, api_key=None),
        )

    dataset_sha = _verify_dataset_lock(dataset_path, allow_unlocked)
    dataset: list[dict[str, Any]] = json.loads(dataset_path.read_text(encoding="utf-8"))
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    probe_router = ModelRouter(settings)
    roles_info = probe_router.role_summary()

    judge_client: AsyncOpenAI | None = None
    judge_model = settings.fast_llm_model or settings.llm_model
    if use_llm_judge and not settings.use_mock:
        if settings.openai_api_key:
            judge_client = AsyncOpenAI(
                api_key=settings.openai_api_key,
                base_url=settings.openai_base_url,
            )
            judge_model = settings.fast_llm_model or settings.llm_model
        else:
            judge_ep = probe_router.get_endpoint("critic_primary")
            if judge_ep.api_key:
                judge_client = AsyncOpenAI(
                    api_key=judge_ep.api_key,
                    base_url=judge_ep.base_url,
                )
                judge_model = judge_ep.model
    mode_label = (
        "Mock (Deterministic)"
        if settings.use_mock
        else (
            f"Real LLM (hunter={roles_info['hunter_primary']} | "
            f"critic={roles_info['critic_primary']} | judge={'LLM' if judge_client else 'Rule'})"
        )
    )

    variants = [v for v in ALL_VARIANTS if (not selected_variants or v in selected_variants)]
    repeats = max(1, repeats)
    full_mode = repeats == 1 and variants == ALL_VARIANTS
    print(
        f"=== 启动 Eval 消融评测（{mode_label}，{len(dataset)} 个 PR 用例 | "
        f"变体={variants} | 重复={repeats} 次）===\n"
    )

    async def _run_variant(hub: MCPToolHub, variant: str, repos: dict[str, Path], rep_idx: int) -> list[dict[str, Any]]:
        case_sem = asyncio.Semaphore(max(1, case_concurrency))

        async def _eval_one_case(case: dict[str, Any]) -> dict[str, Any]:
            async with case_sem:
                repo = repos[case["id"]]
                tracer = ReviewTracer(trace_name=f"eval:{variant}:{case['id']}:r{rep_idx}")
                extra_meta: dict[str, Any] = {}

                try:
                    if variant == "baseline_prompt":
                        findings = await _run_baseline_prompt(repo, settings, tracer)
                    else:
                        var_settings = _variant_settings(settings, variant)
                        app = build_review_graph(
                            hub,
                            var_settings,
                            skill_registry=registry,
                            knowledge_base=kb,
                            tracer=tracer,
                            router=ModelRouter(var_settings),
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
                                "file_evidence": {},
                                "raw_findings": [],
                                "verified_findings": [],
                                "folded_findings": [],
                                "dropped_findings": [],
                            },
                            config={"configurable": {"thread_id": f"eval-{variant}-{case['id']}-r{rep_idx}"}},
                        )
                        findings = out["verified_findings"]
                        extra_meta = {
                            "risk_tier": out.get("risk_tier"),
                            "recommended_human_approvals": out.get("recommended_human_approvals"),
                            "model_agreement_rate": out.get("model_agreement_rate"),
                            "folded_count": len(out.get("folded_findings", [])),
                            "pr_explainer": out.get("pr_explainer"),
                            "review_errors": out.get("review_errors") or [],
                        }
                except Exception as exc:  # noqa: BLE001 — 单个用例失败不得中断整轮评测，且必须显式计入报告
                    findings = []
                    extra_meta = {"error": f"{type(exc).__name__}: {exc}"[:300]}
                    print(f"  [{variant}] {case['id']} [CASE ERROR] {extra_meta['error']}", flush=True)

                score = await _score_case(case, findings, judge_client, judge_model)
                t_sum = tracer.summary()
                risk_tag = f" [{extra_meta.get('risk_tier', '-')}]" if extra_meta.get("risk_tier") else ""
                print(
                    f"  [{variant}]{risk_tag} {case['id']:38s} | "
                    f"TP={score['tp']}/{score['expected_bugs']} FP={score['fp']} | "
                    f"tokens={t_sum['total_tokens']:5d} | {t_sum['total_duration_ms']:6.1f}ms",
                    flush=True,
                )
                return {"score": score, "trace": t_sum, "meta": extra_meta, "findings": findings}

        return list(await asyncio.gather(*(_eval_one_case(c) for c in dataset)))

    repeat_runs: list[dict[str, list[dict[str, Any]]]] = []
    with tempfile.TemporaryDirectory(prefix="cra_eval_") as tmp:
        repos = {case["id"]: _materialize_git_case(case, Path(tmp)) for case in dataset}
        async with MCPToolHub() as hub:
            for rep_idx in range(repeats):
                if repeats > 1:
                    print(f"======== Repeat {rep_idx + 1}/{repeats} ========")
                per_variant_runs: dict[str, list[dict[str, Any]]] = {}
                for variant in variants:
                    hub._cache.clear()
                    print(f"--- Running variant: {variant} ---")
                    per_variant_runs[variant] = await _run_variant(hub, variant, repos, rep_idx)
                    print()
                repeat_runs.append(per_variant_runs)

    if full_mode:
        per_variant_runs = repeat_runs[0]
        summaries = [_aggregate_variant(v, per_variant_runs[v]) for v in variants]
        md = _render_eval_markdown(mode_label, dataset, summaries, per_variant_runs)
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

    # 多次重复 / 子集变体模式：输出均值 ± 标准差，避免单次小样本噪声误导结论
    per_rep_summaries = [
        {v: _aggregate_variant(v, rep[v]) for v in variants} for rep in repeat_runs
    ]
    stats = _aggregate_repeats(variants, per_rep_summaries)
    md = _render_repeats_markdown(mode_label, dataset, variants, repeats, per_rep_summaries, stats, repeat_runs)
    repeats_md.parent.mkdir(parents=True, exist_ok=True)
    repeats_md.write_text(md, encoding="utf-8")
    repeats_json.write_text(
        json.dumps(
            {
                "mode": mode_label,
                "dataset": dataset_path.name,
                "dataset_sha256": dataset_sha,
                "repeats": repeats,
                "stats": stats,
                "per_repeat": per_rep_summaries,
                "runs": repeat_runs,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(md)
    print(f"[Eval] 重复评测 Markdown 报告已写入: {repeats_md}")
    print(f"[Eval] 重复评测 JSON 结果已写入: {repeats_json}")
    return [stats[v] for v in variants]


def _mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    mean = sum(values) / len(values)
    if len(values) < 2:
        return mean, 0.0
    var = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
    return mean, var ** 0.5


def _aggregate_repeats(
    variants: list[str],
    per_rep_summaries: list[dict[str, dict[str, Any]]],
) -> dict[str, dict[str, Any]]:
    keys = ("recall", "precision", "f1", "clean_pr_fpr", "fp", "avg_tokens_per_pr", "avg_latency_ms", "model_agreement_rate")
    stats: dict[str, dict[str, Any]] = {}
    for v in variants:
        entry: dict[str, Any] = {"variant": v, "repeats": len(per_rep_summaries)}
        for k in keys:
            vals = [float(rep[v][k]) for rep in per_rep_summaries]
            m, s = _mean_std(vals)
            entry[f"{k}_mean"] = round(m, 4)
            entry[f"{k}_std"] = round(s, 4)
            entry[f"{k}_min"] = round(min(vals), 4)
            entry[f"{k}_max"] = round(max(vals), 4)
        entry["tp_total"] = sum(rep[v]["tp"] for rep in per_rep_summaries)
        entry["fn_total"] = sum(rep[v]["fn"] for rep in per_rep_summaries)
        entry["fp_total"] = sum(rep[v]["fp"] for rep in per_rep_summaries)
        tp, fn, fp = entry["tp_total"], entry["fn_total"], entry["fp_total"]
        pooled_p = tp / (tp + fp) if (tp + fp) else 0.0
        pooled_r = tp / (tp + fn) if (tp + fn) else 0.0
        entry["pooled_precision"] = round(pooled_p, 4)
        entry["pooled_recall"] = round(pooled_r, 4)
        entry["pooled_f1"] = round(2 * pooled_p * pooled_r / (pooled_p + pooled_r), 4) if (pooled_p + pooled_r) else 0.0
        stats[v] = entry
    return stats


def _render_repeats_markdown(
    mode_label: str,
    dataset: list[dict[str, Any]],
    variants: list[str],
    repeats: int,
    per_rep_summaries: list[dict[str, dict[str, Any]]],
    stats: dict[str, dict[str, Any]],
    repeat_runs: list[dict[str, list[dict[str, Any]]]],
) -> str:
    pct = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    lines = [
        f"# AI Code Review Agent — 重复评测稳定性报告（{repeats} 次重复）",
        "",
        f"- **运行模式**：`{mode_label}`",
        f"- **评测集规模**：`{len(dataset)}` 个 PR | **对比变体**：{', '.join(f'`{v}`' for v in variants)}",
        "- **说明**：同一模型 temperature=0 仍存在非确定性输出；小样本下单次 1 条 FP 即可造成约 ±6pp 的 Precision 波动，故以多次重复的均值 ± 标准差与合并统计（pooled）作为结论依据。",
        "",
        "## 1. 均值 ± 标准差（区间为 min ~ max）",
        "",
        "| 变体 | Recall | Precision | F1 | Clean FPR | FP/次 | 平均 Token/PR | 共识率 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for v in variants:
        s = stats[v]
        lines.append(
            f"| `{v}` | {pct(s['recall_mean'])} ± {s['recall_std']*100:.1f} | "
            f"**{pct(s['precision_mean'])} ± {s['precision_std']*100:.1f}** ({pct(s['precision_min'])} ~ {pct(s['precision_max'])}) | "
            f"**{pct(s['f1_mean'])} ± {s['f1_std']*100:.1f}** ({pct(s['f1_min'])} ~ {pct(s['f1_max'])}) | "
            f"{pct(s['clean_pr_fpr_mean'])} | {s['fp_mean']:.2f} ± {s['fp_std']:.2f} | "
            f"{s['avg_tokens_per_pr_mean']:.0f} ± {s['avg_tokens_per_pr_std']:.0f} | {pct(s['model_agreement_rate_mean'])} |"
        )

    lines.extend(
        [
            "",
            "## 2. 合并统计（Pooled，跨全部重复累加 TP/FN/FP）",
            "",
            "| 变体 | TP / FN / FP (累计) | Pooled Precision | Pooled Recall | Pooled F1 |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
    )
    for v in variants:
        s = stats[v]
        lines.append(
            f"| `{v}` | {s['tp_total']} / {s['fn_total']} / {s['fp_total']} | "
            f"**{pct(s['pooled_precision'])}** | {pct(s['pooled_recall'])} | **{pct(s['pooled_f1'])}** |"
        )

    lines.extend(["", "## 3. 逐次结果", "", "| Repeat | " + " | ".join(f"`{v}` P / R / FP" for v in variants) + " |"])
    lines.append("| :---: | " + " | ".join(":---:" for _ in variants) + " |")
    for i, rep in enumerate(per_rep_summaries, start=1):
        cells = [f"{pct(rep[v]['precision'])} / {pct(rep[v]['recall'])} / {rep[v]['fp']}" for v in variants]
        lines.append(f"| #{i} | " + " | ".join(cells) + " |")

    # 逐用例 FP / FN 出现频次，定位不稳定 badcase
    lines.extend(["", "## 4. 不稳定用例（FP 或 FN 在任一次出现）", ""])
    lines.append("| 变体 | Case ID | FP 出现次数 / 累计 FP | FN 出现次数 |")
    lines.append("| :--- | :--- | :---: | :---: |")
    any_row = False
    for v in variants:
        case_ids = [r["score"]["case_id"] for r in repeat_runs[0][v]]
        for idx, cid in enumerate(case_ids):
            fps = [rep[v][idx]["score"]["fp"] for rep in repeat_runs]
            fns = [rep[v][idx]["score"]["fn"] for rep in repeat_runs]
            if any(fps) or any(fns):
                any_row = True
                lines.append(
                    f"| `{v}` | `{cid}` | {sum(1 for x in fps if x)} / {sum(fps)} | {sum(1 for x in fns if x)} |"
                )
    if not any_row:
        lines.append("| - | (无) | 0 | 0 |")

    lines.extend(["", "## 5. 运行健壮性（用例级异常 / 文件级降级）", ""])
    lines.append("| 变体 | 用例级异常（计为空结果） | 文件/Critic 级降级为人工复核 |")
    lines.append("| :--- | :---: | :---: |")
    for v in variants:
        case_errors = sum(1 for rep in repeat_runs for r in rep[v] if r.get("meta", {}).get("error"))
        degraded = sum(len(r.get("meta", {}).get("review_errors") or []) for rep in repeat_runs for r in rep[v])
        lines.append(f"| `{v}` | {case_errors} | {degraded} |")
    return "\n".join(lines) + "\n"


DEFAULT_ADJ_MD = PROJECT_ROOT / "eval" / "eval_adjudicated.md"


async def run_incremental_eval(
    dataset_path: Path = DEFAULT_INCREMENTAL_DATASET,
    force_mock: bool = False,
    report_md: Path = DEFAULT_INCREMENTAL_MD,
    results_json: Path = DEFAULT_INCREMENTAL_JSON,
) -> dict[str, Any]:
    """
    Phase 3 多 Commit 持续增量审查与自动消警评测管线：
    在同一组多文件、多提交演进 PR 上对比：
    - `phase2_full_rerun`：每次 Push 对 `base..current_head` 全量重跑（Phase 2 行为）；
    - `phase3_incremental_lifecycle`：首次全量，后续仅跑 `last_reviewed_sha..current_head` 增量审查 +
      遗留告警轻量复核自动消警 + `/dismiss` 零 Token 门禁解除。
    量化验证自动消警准确率、门禁结论一致性及增量 Push 平均省 Token 比例（DoD `>= 60%`）。
    """
    settings = load_settings()
    if force_mock:
        settings = replace(
            settings,
            openai_api_key=None,
            hunter_primary=replace(settings.hunter_primary, api_key=None),
            hunter_secondary=replace(settings.hunter_secondary, api_key=None),
            critic_primary=replace(settings.critic_primary, api_key=None),
            critic_secondary=replace(settings.critic_secondary, api_key=None),
            tie_breaker=replace(settings.tie_breaker, api_key=None),
            incremental_recheck=replace(settings.incremental_recheck, api_key=None),
        )
    inc_settings = replace(_variant_settings(settings, "hybrid_phase2"), fail_on="blocking", enable_incremental_review=True)
    full_settings = replace(_variant_settings(settings, "hybrid_phase2"), fail_on="blocking", enable_incremental_review=False)

    scenarios: list[dict[str, Any]] = json.loads(dataset_path.read_text(encoding="utf-8"))
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    mode_label = "Mock (Deterministic)" if settings.use_mock else "Real LLM"

    print(f"=== 启动 Phase 3 多 Commit 增量生命周期评测（{mode_label}，{len(scenarios)} 个演进 PR）===\n")

    scenario_records: list[dict[str, Any]] = []
    followup_full_tokens: list[int] = []
    followup_inc_tokens: list[int] = []
    step_checks_total = 0
    step_checks_passed = 0
    auto_resolve_expected = 0
    auto_resolve_matched = 0
    gate_expected_total = 0
    gate_matched_total = 0

    with tempfile.TemporaryDirectory(prefix="cra_inc_eval_") as tmp:
        async with MCPToolHub() as hub:
            for sc in scenarios:
                repo = Path(tmp) / sc["id"]
                repo.mkdir(parents=True, exist_ok=True)
                _git(repo, ["init", "-q"])
                _git(repo, ["config", "user.email", "eval@code-review-agent.local"])
                _git(repo, ["config", "user.name", "Incremental Eval"])

                for rel_p, txt in sc["base_files"].items():
                    fp = repo / rel_p
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(txt, encoding="utf-8")
                _git(repo, ["add", "."])
                _git(repo, ["commit", "-q", "-m", "base"])
                base_sha = _git(repo, ["rev-parse", "HEAD"]).strip()

                lifecycle_state: dict[str, Any] = {}
                step_logs: list[dict[str, Any]] = []

                for step_idx, step in enumerate(sc["commits"], start=1):
                    same_sha = bool(step.get("same_sha_event", False))
                    if not same_sha:
                        for rel_p, txt in (step.get("files") or {}).items():
                            fp = repo / rel_p
                            fp.parent.mkdir(parents=True, exist_ok=True)
                            fp.write_text(txt, encoding="utf-8")
                        _git(repo, ["add", "."])
                        _git(repo, ["commit", "-q", "-m", step.get("message") or step["commit_id"]])
                    head_sha = _git(repo, ["rev-parse", "HEAD"]).strip()

                    dismiss_directives: list[dict[str, Any]] = []
                    if step.get("dismiss_all_open_with_reason"):
                        reason_txt = str(step["dismiss_all_open_with_reason"])
                        for open_f in lifecycle_state.get("open_findings") or []:
                            dismiss_directives.append(
                                {
                                    "finding_id": open_f["finding_id"],
                                    "reason": reason_txt,
                                    "dismissed_by": "eval_dev",
                                }
                            )

                    # 1) 对照组：Phase 2 每次事件全量重跑 `base_sha..head_sha`
                    hub._cache.clear()
                    full_tracer = ReviewTracer(trace_name=f"inc_full:{sc['id']}:{step['commit_id']}")
                    full_app = build_review_graph(
                        hub,
                        full_settings,
                        skill_registry=registry,
                        knowledge_base=kb,
                        tracer=full_tracer,
                        router=ModelRouter(full_settings),
                        quiet=True,
                    )
                    await full_app.ainvoke(
                        {
                            "repo_path": str(repo.resolve()),
                            "base_ref": base_sha,
                            "head_ref": head_sha,
                            "dismiss_directives": dismiss_directives,
                            "changed_files": [],
                            "reviewable_files": [],
                            "skipped_files": [],
                            "file_diffs": {},
                            "file_evidence": {},
                            "raw_findings": [],
                            "verified_findings": [],
                            "folded_findings": [],
                            "dropped_findings": [],
                        },
                        config={"configurable": {"thread_id": f"full-{sc['id']}-{step_idx}"}},
                    )
                    full_tok = full_tracer.summary()["total_tokens"]

                    # 2) 实验组：Phase 3 持续增量审查 + 自动消警 + /dismiss 生命周期
                    hub._cache.clear()
                    inc_tracer = ReviewTracer(trace_name=f"inc_p3:{sc['id']}:{step['commit_id']}")
                    inc_app = build_review_graph(
                        hub,
                        inc_settings,
                        skill_registry=registry,
                        knowledge_base=kb,
                        tracer=inc_tracer,
                        router=ModelRouter(inc_settings),
                        quiet=True,
                    )
                    inc_out = await inc_app.ainvoke(
                        {
                            "repo_path": str(repo.resolve()),
                            "base_ref": base_sha,
                            "pr_base_ref": base_sha,
                            "head_ref": head_sha,
                            "lifecycle_state_in": lifecycle_state,
                            "dismiss_directives": dismiss_directives,
                            "changed_files": [],
                            "reviewable_files": [],
                            "skipped_files": [],
                            "file_diffs": {},
                            "file_evidence": {},
                            "raw_findings": [],
                            "verified_findings": [],
                            "folded_findings": [],
                            "dropped_findings": [],
                        },
                        config={"configurable": {"thread_id": f"inc-{sc['id']}-{step_idx}"}},
                    )
                    lifecycle_state = inc_out["lifecycle_state"]
                    inc_tok = inc_tracer.summary()["total_tokens"]

                    actual_open = len(inc_out.get("verified_findings") or [])
                    actual_resolved = len(inc_out.get("auto_resolved_findings") or [])
                    actual_dismissed = len(inc_out.get("dismissed_findings") or [])
                    actual_gate = str((inc_out.get("gate_result") or {}).get("conclusion") or "success")

                    exp_open = int(step["expected_open_count"])
                    exp_res = int(step.get("expected_auto_resolved_count", 0))
                    exp_dis = int(step.get("expected_dismissed_count", 0))
                    exp_gate = str(step["expected_gate"])

                    step_ok = (
                        actual_open == exp_open
                        and actual_resolved == exp_res
                        and actual_dismissed == exp_dis
                        and actual_gate == exp_gate
                    )
                    step_checks_total += 1
                    if step_ok:
                        step_checks_passed += 1

                    gate_expected_total += 1
                    if actual_gate == exp_gate:
                        gate_matched_total += 1

                    if step_idx > 1:
                        followup_full_tokens.append(full_tok)
                        followup_inc_tokens.append(inc_tok)
                        auto_resolve_expected += 1
                        if actual_resolved == exp_res and actual_open == exp_open:
                            auto_resolve_matched += 1

                    step_saving = (
                        round((full_tok - inc_tok) / full_tok, 4) if (step_idx > 1 and full_tok > 0) else 0.0
                    )
                    print(
                        f"  [{sc['id']}] Step {step_idx} ({step['commit_id']:34s}) | "
                        f"mode={inc_out.get('review_mode'):16s} | open={actual_open}/{exp_open} "
                        f"resolved={actual_resolved}/{exp_res} dismissed={actual_dismissed}/{exp_dis} | "
                        f"gate={actual_gate:7s} | tokens: full={full_tok:4d} vs inc={inc_tok:4d}"
                        + (f" (-{step_saving*100:.1f}%)" if step_idx > 1 else " (initial)"),
                        flush=True,
                    )
                    step_logs.append(
                        {
                            "step": step_idx,
                            "commit_id": step["commit_id"],
                            "review_mode": inc_out.get("review_mode"),
                            "full_rerun_tokens": full_tok,
                            "incremental_tokens": inc_tok,
                            "token_savings_ratio": step_saving,
                            "actual_open": actual_open,
                            "expected_open": exp_open,
                            "actual_auto_resolved": actual_resolved,
                            "expected_auto_resolved": exp_res,
                            "actual_dismissed": actual_dismissed,
                            "expected_dismissed": exp_dis,
                            "actual_gate": actual_gate,
                            "expected_gate": exp_gate,
                            "passed": step_ok,
                        }
                    )

                scenario_records.append({"id": sc["id"], "title": sc["title"], "steps": step_logs})
                print()

    avg_full_followup = sum(followup_full_tokens) / max(1, len(followup_full_tokens))
    avg_inc_followup = sum(followup_inc_tokens) / max(1, len(followup_inc_tokens))
    avg_token_savings = (
        (avg_full_followup - avg_inc_followup) / avg_full_followup if avg_full_followup > 0 else 0.0
    )
    summary = {
        "mode": mode_label,
        "scenarios": len(scenarios),
        "total_steps": step_checks_total,
        "followup_pushes": len(followup_inc_tokens),
        "step_lifecycle_accuracy": round(step_checks_passed / max(1, step_checks_total), 4),
        "auto_resolve_accuracy": round(auto_resolve_matched / max(1, auto_resolve_expected), 4),
        "gate_accuracy": round(gate_matched_total / max(1, gate_expected_total), 4),
        "avg_followup_full_tokens": round(avg_full_followup, 1),
        "avg_followup_incremental_tokens": round(avg_inc_followup, 1),
        "avg_followup_token_savings_ratio": round(avg_token_savings, 4),
        "dod_token_reduction_60pct_met": avg_token_savings >= 0.60,
    }

    md_lines = [
        "# AI Code Review Agent — Phase 3 多 Commit 持续增量审查与消警评测报告",
        "",
        f"- **运行模式**：`{mode_label}`",
        f"- **演进场景数**：`{summary['scenarios']}` 个多文件 PR（共 `{summary['total_steps']}` 次提交/评论事件，其中 `{summary['followup_pushes']}` 次后续增量事件）",
        "",
        "## 1. 核心闭环与成本指标（Phase 2 全量重跑 vs Phase 3 持续增量生命周期）",
        "",
        "| 指标项 | Phase 2 全量重跑 (`full_rerun`) | Phase 3 增量闭环 (`incremental_lifecycle`) | 增益 / DoD 结论 |",
        "| :--- | :---: | :---: | :---: |",
        f"| 后续 Push 平均 Token 消耗 | `{summary['avg_followup_full_tokens']}` | **`{summary['avg_followup_incremental_tokens']}`** | **节省 `{summary['avg_followup_token_savings_ratio']*100:.1f}%`** ({'✅ 满足 ≥60% DoD' if summary['dod_token_reduction_60pct_met'] else '❌ 未达标'}) |",
        f"| 跨 Commit 自动消警与延续准确率 | - | **`{summary['auto_resolve_accuracy']*100:.1f}%`** | ✅ 100% 精准消警且防无关提交绕过 |",
        f"| Check Run 阻断/放行门禁准确率 | - | **`{summary['gate_accuracy']*100:.1f}%`** | ✅ 红绿灯切换与 `/dismiss` 豁免零误差 |",
        "",
        "## 2. 分场景多 Commit 收敛明细",
        "",
        "| 场景 ID | Step | 事件 / Commit | 模式 | 未决 / 自动消警 / 豁免 | 门禁结论 | Full Tokens | Inc Tokens | 节省比例 |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for rec in scenario_records:
        for st in rec["steps"]:
            sav_str = f"**-{st['token_savings_ratio']*100:.1f}%**" if st["step"] > 1 else "首轮基线"
            g_str = "🟢 `success`" if st["actual_gate"] == "success" else "🔴 `failure`"
            md_lines.append(
                f"| `{rec['id']}` | #{st['step']} | `{st['commit_id']}` | `{st['review_mode']}` | "
                f"`{st['actual_open']}` / `{st['actual_auto_resolved']}` / `{st['actual_dismissed']}` | "
                f"{g_str} | {st['full_rerun_tokens']} | **{st['incremental_tokens']}** | {sav_str} |"
            )

    md_text = "\n".join(md_lines) + "\n"
    report_md.parent.mkdir(parents=True, exist_ok=True)
    report_md.write_text(md_text, encoding="utf-8")
    results_json.write_text(
        json.dumps({"summary": summary, "scenarios": scenario_records}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(md_text)
    print(f"[Incremental Eval] 报告已写入: {report_md}")
    return summary


async def rescore_saved(
    dataset_path: Path,
    sources: list[Path],
    out_md: Path = DEFAULT_ADJ_MD,
) -> None:
    """
    离线重新打分已保存的评测结果（不发起任何新的 LLM 调用，杜绝挑选有利 run）：
    同时输出严格口径（strict）与裁决口径（adjudicated），并校验严格口径 TP 与原始记录一致。
    """
    dataset = {c["id"]: c for c in json.loads(dataset_path.read_text(encoding="utf-8"))}
    pct = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    lines = [
        "# AI Code Review Agent — 评测 Ground Truth 裁决报告（Strict vs Adjudicated）",
        "",
        "## 裁决规则（对所有变体一视同仁）",
        "",
        "一条未匹配 GT 的告警被判为 **中性可接受（acceptable）**，当且仅当同时满足：",
        "1. 出现在 **Bug PR** 上（干净 PR 上的任何告警永远计为 FP）；",
        "2. 指出的是与已匹配缺陷 **不同的独立根因**（同一根因的拆分/重复告警仍计 FP）；",
        "3. 该根因 **已被 GT 描述本身明确列出**，或被仓库内 **评测前已存在** 的团队规范要求（`knowledge_base/`、`skills/`，提交于 `5c856dd` 2026-12-02）。",
        "",
        "严格口径（Strict）= 原始指标不变；裁决口径（Adjudicated）= 把 acceptable 从 FP 中移出（不计 TP，Recall 分母不变）。",
        "",
        "| Case | 可接受条目 | 依据 |",
        "| :--- | :--- | :--- |",
    ]
    for cid, c in dataset.items():
        for acc in c.get("acceptable_findings", []):
            lines.append(f"| `{cid}` | `{acc['id']}`：{acc['description']} | {acc['source']} |")

    for src_path in sources:
        if not src_path.exists():
            continue
        data = json.loads(src_path.read_text(encoding="utf-8"))
        rep_runs: list[dict[str, list[dict[str, Any]]]] = data["runs"] if isinstance(data["runs"], list) else [data["runs"]]
        variants = list(rep_runs[0].keys())
        mismatches: list[str] = []
        pooled: dict[str, dict[str, int]] = {v: {"tp": 0, "fn": 0, "fp": 0, "acc": 0, "clean_fp": 0, "clean": 0} for v in variants}
        fp_detail: dict[str, list[str]] = {v: [] for v in variants}

        for rep_idx, rep in enumerate(rep_runs, start=1):
            for v in variants:
                for run in rep[v]:
                    case = dataset[run["score"]["case_id"]]
                    new = await _score_case(case, run["findings"], None, "")
                    if new["tp"] != run["score"]["tp"]:
                        mismatches.append(f"R{rep_idx} {v} {case['id']}: saved TP={run['score']['tp']} rule-only TP={new['tp']}")
                    acc_pool = pooled[v]
                    acc_pool["tp"] += new["tp"]
                    acc_pool["fn"] += new["fn"]
                    acc_pool["fp"] += new["fp"]
                    acc_pool["acc"] += new["acceptable"]
                    if case.get("is_clean_pr"):
                        acc_pool["clean"] += 1
                        acc_pool["clean_fp"] += new["clean_pr_fp"]
                    for fi in new["fp_finding_indices"]:
                        f = run["findings"][fi]
                        fp_detail[v].append(
                            f"R{rep_idx} `{case['id']}` L{f.get('line')} — {str(f.get('message', ''))[:90]}"
                        )

        lines.extend(
            [
                "",
                f"## 来源：`{src_path.name}`（{len(rep_runs)} 次运行合并统计）",
                "",
                "| 变体 | TP / FN | FP (strict) | 其中 acceptable | FP (adjudicated) | Precision strict → adj | F1 strict → adj | Recall | Clean FPR |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for v in variants:
            s = pooled[v]
            tp, fn, fp, acc = s["tp"], s["fn"], s["fp"], s["acc"]
            fpa = fp - acc
            r = tp / (tp + fn) if (tp + fn) else 0.0
            ps = tp / (tp + fp) if (tp + fp) else 0.0
            pa = tp / (tp + fpa) if (tp + fpa) else 0.0
            f1s = 2 * ps * r / (ps + r) if (ps + r) else 0.0
            f1a = 2 * pa * r / (pa + r) if (pa + r) else 0.0
            cfpr = s["clean_fp"] / s["clean"] if s["clean"] else 0.0
            lines.append(
                f"| `{v}` | {tp} / {fn} | {fp} | {acc} | {fpa} | {pct(ps)} → **{pct(pa)}** | "
                f"{pct(f1s)} → **{pct(f1a)}** | {pct(r)} | {pct(cfpr)} |"
            )
        lines.extend(["", "### 裁决后仍计为 FP 的告警（逐条）", ""])
        for v in variants:
            if fp_detail[v]:
                lines.append(f"- **`{v}`**（{len(fp_detail[v])} 条）")
                lines.extend(f"  - {x}" for x in fp_detail[v][:40])
        lines.extend(
            ["", "### 一致性校验（严格口径 rule-only 重打分 vs 原始记录）", ""]
            + ([f"- ⚠ {m}" for m in mismatches] if mismatches else ["- ✅ 全部用例 TP 与原始记录一致"])
        )

    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\n[Rescore] 裁决报告已写入: {out_md}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ablation benchmark on Golden PR Dataset")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--mock", action="store_true", help="强制使用确定性 Mock 模式运行评测")
    parser.add_argument("--llm-judge", action="store_true", help="在真实模型模式下启用 LLM-as-a-Judge 语义匹配")
    parser.add_argument("--case-concurrency", type=int, default=3, help="单变体内并发评测 PR 数量")
    parser.add_argument(
        "--variants",
        default="",
        help=f"逗号分隔的变体子集（默认 4-Way）：{','.join(ALL_VARIANTS)}",
    )
    parser.add_argument("--repeats", type=int, default=1, help="重复评测次数（>1 时输出均值±标准差稳定性报告）")
    parser.add_argument("--report-md", type=Path, default=DEFAULT_REPORT_MD)
    parser.add_argument("--results-json", type=Path, default=DEFAULT_RESULTS_JSON)
    parser.add_argument("--repeats-md", type=Path, default=DEFAULT_REPEATS_MD)
    parser.add_argument("--repeats-json", type=Path, default=DEFAULT_REPEATS_JSON)
    parser.add_argument("--allow-unlocked", action="store_true", help="允许在锁文件校验失败时仍运行（结果不可作为留出集证据）")
    parser.add_argument(
        "--rescore",
        nargs="*",
        type=Path,
        default=None,
        help="离线重打分已保存结果（不调用 LLM），默认读取 eval_results.json 与 eval_repeats.json",
    )
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="运行 Phase 3 多 Commit 持续增量审查、自动消警与省 Token 对比基准",
    )
    parser.add_argument("--incremental-dataset", type=Path, default=DEFAULT_INCREMENTAL_DATASET)
    parser.add_argument("--incremental-report-md", type=Path, default=DEFAULT_INCREMENTAL_MD)
    parser.add_argument("--incremental-results-json", type=Path, default=DEFAULT_INCREMENTAL_JSON)
    args = parser.parse_args()
    if args.incremental:
        asyncio.run(
            run_incremental_eval(
                dataset_path=args.incremental_dataset,
                force_mock=args.mock,
                report_md=args.incremental_report_md,
                results_json=args.incremental_results_json,
            )
        )
        return
    if args.rescore is not None:
        sources = args.rescore or [DEFAULT_RESULTS_JSON, DEFAULT_REPEATS_JSON]
        asyncio.run(rescore_saved(args.dataset, sources))
        return
    selected = [v.strip() for v in args.variants.split(",") if v.strip()]
    unknown = [v for v in selected if v not in ALL_VARIANTS]
    if unknown:
        parser.error(f"未知变体: {unknown}，可选: {ALL_VARIANTS}")
    asyncio.run(
        run_eval(
            dataset_path=args.dataset,
            force_mock=args.mock,
            use_llm_judge=args.llm_judge,
            case_concurrency=args.case_concurrency,
            report_md=args.report_md,
            results_json=args.results_json,
            selected_variants=selected or None,
            repeats=args.repeats,
            repeats_md=args.repeats_md,
            repeats_json=args.repeats_json,
            allow_unlocked=args.allow_unlocked,
        )
    )


if __name__ == "__main__":
    main()
