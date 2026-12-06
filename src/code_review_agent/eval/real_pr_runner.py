"""S0 真实开源 Python PR 评测底座（git worktree 隔离执行 + v0.4/v0.5 可插拔后端 + 人工裁决队列 + 置信区间报告）。

遵循 ARCHITECTURE.md §12–§13：
- 严格区分管线测试（--mock，不产出效果指标）与真实离线评测（真实模型 + 真实 PR）；
- 通过 git worktree 在真实仓库的 base_sha..head_sha 上零拷贝隔离执行，保留完整跨文件上下文；
- 考虑回溯标注不完备性：区分“命中已知回溯缺陷（Known-Bug Recall）”与“需人工抽样裁决的额外告警（Adjudication Queue）”；
- 输出精确、召回、成本/噪声三类互相牵制指标，多次重复时报告均值与 95% 置信区间；
- 固化模型版本、代码 commit、数据集 SHA-256，支持对留出集 .lock 强制校验。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import re
import subprocess
import tempfile
from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI

from code_review_agent.agent.graph import _parse_json_object, build_review_graph
from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.v05.pipeline import run_v05_review
from code_review_agent.config import PROJECT_ROOT, Settings, load_settings
from code_review_agent.eval.real_pr_schema import (
    DEFAULT_DEV_DATASET,
    DEFAULT_REPOS_DIR,
    DEFAULT_S0_RESULTS_DIR,
    compute_sha256,
    load_adjudications,
    repo_slug_tokens,
    validate_real_pr_dataset,
    verify_dataset_lock,
)
from code_review_agent.eval.runner import _variant_settings
from code_review_agent.llm.router import ModelRouter, V05ModelRouter
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

BackendFn = Callable[
    [Path, dict[str, Any], MCPToolHub, Settings, ReviewTracer, SkillRegistry, HybridKnowledgeBase],
    Awaitable[tuple[list[dict[str, Any]], dict[str, Any]]],
]

_BACKENDS: dict[str, BackendFn] = {}

# 95% t-distribution critical values for df = 1..15 (df > 15 falls back to z = 1.96)
_T_CRIT_95: dict[int, float] = {
    1: 12.706,
    2: 4.303,
    3: 3.182,
    4: 2.776,
    5: 2.571,
    6: 2.447,
    7: 2.365,
    8: 2.306,
    9: 2.262,
    10: 2.228,
    11: 2.201,
    12: 2.179,
    13: 2.160,
    14: 2.145,
    15: 2.131,
}


def register_backend(name: str, fn: BackendFn) -> None:
    """注册评测后端（供 S0.2 接入 v0.5 变体而无需改动评测底座）。"""
    _BACKENDS[name] = fn


def list_backends() -> list[str]:
    return list(_BACKENDS.keys())


def _make_v04_backend(v04_variant: str) -> BackendFn:
    async def _run(
        worktree: Path,
        case: dict[str, Any],
        hub: MCPToolHub,
        settings: Settings,
        tracer: ReviewTracer,
        registry: SkillRegistry,
        kb: HybridKnowledgeBase,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        var_settings = _variant_settings(settings, v04_variant)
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
                "repo_path": str(worktree.resolve()),
                "base_ref": case["base_sha"],
                "head_ref": case["head_sha"],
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
            config={"configurable": {"thread_id": f"s0-{v04_variant}-{case['id']}"}},
        )
        findings = out.get("verified_findings") or []
        folded = out.get("folded_findings") or []
        meta = {
            "architecture": "v0.4",
            "v04_variant": v04_variant,
            "risk_tier": out.get("risk_tier"),
            "folded_count": len(folded),
            "dropped_count": len(out.get("dropped_findings") or []),
            "uncertain_or_t4_count": sum(
                1 for f in folded if str(f.get("tier", "")) in {"needs_manual_check", "t4"}
            ),
            "review_errors": out.get("review_errors") or [],
            "coverage": {
                "changed_files": len(out.get("changed_files") or []),
                "reviewable_files": len(out.get("reviewable_files") or []),
                "skipped_files": len(out.get("skipped_files") or []),
            },
        }
        return findings, meta

    return _run


for _alias, _v04 in (
    ("v04_phase4", "hybrid_phase4"),
    ("v04_phase2", "hybrid_phase2"),
    ("v04_cross_model", "hybrid_cross_model"),
    ("v04_full", "hybrid_full"),
):
    register_backend(_alias, _make_v04_backend(_v04))


def _make_v05_backend(
    *,
    reviewer_mode: str,
    heterogeneous_verifier: bool,
    warmup_prefix_cache: bool = True,
) -> BackendFn:
    async def _run(
        worktree: Path,
        case: dict[str, Any],
        hub: MCPToolHub,
        settings: Settings,
        tracer: ReviewTracer,
        registry: SkillRegistry,
        _kb: HybridKnowledgeBase,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        result = await run_v05_review(
            repo_path=str(worktree.resolve()),
            base_ref=case["base_sha"],
            head_ref=case["head_sha"],
            hub=hub,
            settings=settings,
            skill_registry=registry,
            tracer=tracer,
            pr_title=str(case.get("pr_title") or ""),
            pr_body=str(case.get("pr_body") or ""),
            reviewer_mode=reviewer_mode,
            heterogeneous_verifier=heterogeneous_verifier,
            warmup_prefix_cache=warmup_prefix_cache,
        )
        rr = result.run_record
        meta = {
            "architecture": "v0.5",
            "reviewer_mode": reviewer_mode,
            "heterogeneous_verifier": rr.get("heterogeneous_verifier", heterogeneous_verifier),
            "warmup_prefix_cache": warmup_prefix_cache,
            "models": rr.get("models", {}),
            "folded_count": len(result.folded_findings),
            "dropped_count": len(result.refuted_findings),
            "uncertain_or_t4_count": sum(
                1
                for f in result.folded_findings
                if str(f.get("evidence_tier") or f.get("tier") or "").upper() == "T4"
            ),
            "t4_downgraded_count": int(rr.get("t4_downgraded_count") or 0),
            "dedup_merged_count": int(rr.get("dedup_merged_count") or 0),
            "verifier_stats": rr.get("verifier_stats") or {},
            "prefix_cache": rr.get("prefix_cache") or {},
            "review_errors": rr.get("review_errors") or [],
            "failed_concerns": rr.get("failed_concerns") or [],
            "verifier_errors": rr.get("verifier_errors") or [],
            "coverage": rr.get("coverage") or {},
            "rejected_audit_pool": rr.get("rejected_audit_pool") or [],
        }
        return result.published_findings, meta

    return _run


for _v05_name, _v05_cfg in (
    ("v05_concerns_same", {"reviewer_mode": "concerns", "heterogeneous_verifier": False, "warmup_prefix_cache": True}),
    ("v05_concerns_same_nowarmup", {"reviewer_mode": "concerns", "heterogeneous_verifier": False, "warmup_prefix_cache": False}),
    ("v05_concerns_hetero", {"reviewer_mode": "concerns", "heterogeneous_verifier": True, "warmup_prefix_cache": True}),
    ("v05_generalist_same", {"reviewer_mode": "generalist", "heterogeneous_verifier": False, "warmup_prefix_cache": False}),
    ("v05_generalist_hetero", {"reviewer_mode": "generalist", "heterogeneous_verifier": True, "warmup_prefix_cache": False}),
):
    register_backend(_v05_name, _make_v05_backend(**_v05_cfg))


def _resolve_repo_path(case: dict[str, Any], repos_dir: Path, repo_overrides: dict[str, Path]) -> Path:
    slug = str(case["repo"])
    if slug in repo_overrides:
        return repo_overrides[slug]
    dir_name = slug.replace("/", "__")
    cand = repos_dir / dir_name
    if (cand / ".git").exists():
        return cand
    raise FileNotFoundError(
        f"未找到仓库缓存 {cand}（case={case['id']}, repo={slug}）。"
        "请先运行 real_pr_collector 克隆仓库，或通过 --local-repo owner/repo=/path 指定。"
    )


@contextmanager
def checkout_pr_worktree(repo_path: Path, head_sha: str, worktree_root: Path, name: str):
    """使用 git worktree 在临时目录无拷贝检出 head_sha，退出时强制清理。"""
    wt_path = worktree_root / name
    proc = subprocess.run(
        ["git", "worktree", "add", "--detach", "--quiet", str(wt_path), head_sha],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git worktree add 失败 ({repo_path}@{head_sha}): {proc.stderr.strip()}")
    try:
        yield wt_path
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(wt_path)],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )


_KEYWORD_NOISE_WORDS: frozenset[str] = frozenset(
    {
        # commit trailers / git / email / url
        "co", "authored", "signed", "off", "reviewed", "acked", "tested", "reported",
        "suggested", "helped", "bot", "pre", "commit", "commits", "users", "noreply",
        "github", "gitlab", "com", "org", "net", "http", "https", "www", "git",
        "diff", "index", "dev", "null", "merge", "pull", "branch", "cherry", "picked",
        "reverts", "revert", "pr", "issue", "issues", "fix", "fixes", "fixed", "bug",
        # generic python types / identifiers / stopwords / generic paths
        "bool", "str", "int", "float", "bytes", "list", "dict", "set", "tuple",
        "any", "object", "type", "types", "data", "value", "values", "item", "items",
        "key", "keys", "name", "names", "args", "kwargs", "result", "results",
        "res", "ret", "get", "put", "add", "del", "len", "new", "old", "init",
        "test", "tests", "check", "checks", "from", "into", "with", "without",
        "when", "where", "that", "this", "only", "also", "more", "some", "each",
        "all", "non", "not", "pass", "raise", "except", "try", "finally", "else",
        "elif", "while", "for", "return", "yield", "async", "await", "lambda",
        "default", "optional", "union", "var", "obj", "tmp", "err", "exc", "msg",
        "info", "debug", "warn", "warning", "error", "errors", "code", "file",
        "files", "line", "lines", "call", "calls", "called", "none", "true", "false",
        "self", "cls", "def", "class", "import", "python", "change", "update",
        "remove", "use", "using", "used", "make", "avoid", "ensure", "lib", "src",
        "core", "utils", "base", "abc", "internal", "_internal", "common", "helper",
        "helpers", "its", "one", "they", "same", "other", "still", "again", "instead",
        "otherwise", "never", "after", "run", "handling",
    }
)
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _norm_path(p: str) -> str:
    return p.replace("\\", "/").lstrip("./").lower()


def _file_matches_bug(finding_file: str, bug: dict[str, Any]) -> bool:
    """严格路径匹配：支持精确相对路径与带目录层级的多段后缀匹配，禁止仅比对文件名。"""
    ff = _norm_path(finding_file)
    targets = [_norm_path(f) for f in (bug.get("files") or [bug.get("file", "")]) if f]
    if not ff or not targets:
        return False
    for tf in targets:
        if ff == tf:
            return True
        if "/" in tf and ff.endswith("/" + tf):
            return True
        if "/" in ff and tf.endswith("/" + ff):
            return True
    return False


def _effective_bug_keywords(bug: dict[str, Any], *, repo: str = "") -> list[str]:
    """过滤掉仓库名、路径片段、commit trailer 及泛化词后的有效技术关键词。"""
    excluded: set[str] = set(_KEYWORD_NOISE_WORDS)

    repo_str = repo.strip()
    if not repo_str:
        bid = str(bug.get("bug_id") or "")
        if "__bug__" in bid:
            repo_str = bid.split("__bug__", 1)[0]
    excluded |= repo_slug_tokens(repo_str)

    for fp in (bug.get("files") or [bug.get("file", "")]):
        norm = _norm_path(str(fp or ""))
        for part in norm.split("/"):
            if not part:
                continue
            excluded.add(part)
            if part.endswith(".py"):
                excluded.add(part[:-3])

    out: list[str] = []
    seen: set[str] = set()
    for raw_k in bug.get("keywords", []) or []:
        k = str(raw_k or "").strip().lower()
        if not k or k in seen or k in excluded or k.isdigit() or _HEX_SHA_RE.match(k):
            continue
        seen.add(k)
        out.append(k)
    return out


def _finding_line_span(finding: dict[str, Any]) -> tuple[int, int] | None:
    lr = finding.get("line_range")
    if isinstance(lr, (list, tuple)) and lr:
        nums: list[int] = []
        for x in lr[:2]:
            try:
                v = int(x)
                if v > 0:
                    nums.append(v)
            except (TypeError, ValueError):
                pass
        if nums:
            return (min(nums), max(nums))
    ln = finding.get("line")
    if isinstance(ln, int) and ln > 0:
        return (ln, ln)
    return None


def _lines_near_bug(finding: dict[str, Any], bug: dict[str, Any], *, tol: int = 12) -> bool:
    bug_lines: list[int] = []
    for bl in bug.get("lines") or []:
        try:
            v = int(bl)
            if v > 0:
                bug_lines.append(v)
        except (TypeError, ValueError):
            pass
    if not bug_lines:
        return False
    span = _finding_line_span(finding)
    if span is None:
        return False
    f_start, f_end = span
    return any(f_start - tol <= bl <= f_end + tol for bl in bug_lines)


def _keyword_in_text(keyword: str, msg_lower: str) -> bool:
    return re.search(rf"(?<![a-z0-9_]){re.escape(keyword)}(?![a-z0-9_])", msg_lower) is not None


def _rule_match_score(finding: dict[str, Any], bug: dict[str, Any], *, repo: str = "") -> int:
    """计算单条 finding 与回溯已知缺陷的规则候选匹配分（0 表示不构成候选）。"""
    if not _file_matches_bug(str(finding.get("file", "")), bug):
        return 0
    msg = (
        str(finding.get("message", ""))
        + " "
        + str(finding.get("claim", ""))
        + " "
        + str(finding.get("trigger_scenario", ""))
        + " "
        + str(finding.get("suggestion", ""))
    ).lower()
    keywords = _effective_bug_keywords(bug, repo=repo)
    kw_hits = sum(1 for k in keywords if _keyword_in_text(k, msg))
    line_near = _lines_near_bug(finding, bug)

    if line_near:
        if not keywords:
            return 2
        if kw_hits >= 1:
            return kw_hits + 2
        return 0

    # 行号不接近（或无行号信息）时，仅当命中 ≥2 个清洗后的技术关键词才作为 Judge 候选，绝不单独判为 TP
    if kw_hits >= 2:
        return kw_hits
    return 0


async def _llm_match_bug(
    finding: dict[str, Any],
    bug: dict[str, Any],
    client: AsyncOpenAI,
    model: str,
) -> bool:
    """使用修复提交描述与 fix_diff_excerpt 作为依据，由 LLM-as-a-Judge 裁定是否命中已知缺陷。"""
    prompt = (
        "你是代码审查评测裁判。请判断下面这条审查告警是否指出了事后修复提交所解决的**同一个缺陷根因**。\n"
        "严格返回 JSON：{\"matched\": true|false, \"reason\": \"一句话理由\"}\n\n"
        f"## 已知缺陷（事后修复回溯）\n"
        f"- 描述：{bug.get('description', '')}\n"
        f"- 受影响文件：{bug.get('files') or [bug.get('file')]}\n"
        f"- 修复 Diff 摘录：\n```diff\n{str(bug.get('fix_diff_excerpt', ''))[:1800]}\n```\n\n"
        f"## 待评告警\n"
        f"- 文件：{finding.get('file')} 行号：{finding.get('line') or finding.get('line_range')}\n"
        f"- 结论：{finding.get('claim') or finding.get('message', '')}\n"
        f"- 触发路径：{finding.get('trigger_scenario', '')}\n"
    )
    try:
        resp = await client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0,
        )
        parsed = _parse_json_object(resp.choices[0].message.content, context_label="s0_judge", log_fn=lambda _: None)
        return bool(parsed.get("matched"))
    except Exception:  # noqa: BLE001
        return False


def make_adjudication_id(variant: str, case_id: str, finding: dict[str, Any]) -> str:
    msg = str(finding.get("claim") or finding.get("message") or "").strip()[:160]
    raw = f"{variant}|{case_id}|{finding.get('file', '')}|{finding.get('line') or finding.get('line_range')}|{msg}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


async def score_real_pr_case(
    variant: str,
    case: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    judge_client: AsyncOpenAI | None = None,
    judge_model: str = "",
    adjudications: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    评估单条真实 PR 用例：
    1. 对 Bug PR 计算已知回溯缺陷的召回（TP / FN）；
    2. 对未命中已知缺陷的额外告警生成人工裁决条目（如已有人工裁决则同步计算裁决口径）。
    """
    adj_map = adjudications or {}
    expected_bugs: list[dict[str, Any]] = list(case.get("expected_bugs") or [])
    matched_bug_ids: set[str] = set()
    matched_finding_indices: set[int] = set()

    if not case.get("is_clean_pr") and expected_bugs:
        repo_slug = str(case.get("repo") or "")
        if judge_client is not None:
            # 启用 LLM Judge 时，规则分仅作候选排序，所有同文件候选均须经 Judge 确认根因才算 TP
            for bug in expected_bugs:
                bid = bug["bug_id"]
                if bid in matched_bug_ids:
                    continue
                same_file_candidates: list[tuple[int, int, int]] = []
                for fi, f in enumerate(findings):
                    if fi in matched_finding_indices:
                        continue
                    if not _file_matches_bug(str(f.get("file", "")), bug):
                        continue
                    sc = _rule_match_score(f, bug, repo=repo_slug)
                    near = 1 if _lines_near_bug(f, bug) else 0
                    same_file_candidates.append((sc, near, fi))
                same_file_candidates.sort(key=lambda x: (-x[0], -x[1], x[2]))
                for _sc, _near, fi in same_file_candidates:
                    if await _llm_match_bug(findings[fi], bug, judge_client, judge_model):
                        matched_bug_ids.add(bid)
                        matched_finding_indices.add(fi)
                        break
        else:
            # 无 LLM Judge 时，规则命中仅当候选，必须同时满足行号接近 blame 位置才计为 TP
            scored_pairs: list[tuple[int, int, int]] = []
            for fi, f in enumerate(findings):
                for bi, bug in enumerate(expected_bugs):
                    if not _lines_near_bug(f, bug):
                        continue
                    sc = _rule_match_score(f, bug, repo=repo_slug)
                    if sc > 0:
                        scored_pairs.append((sc, fi, bi))
            scored_pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
            for _sc, fi, bi in scored_pairs:
                bid = expected_bugs[bi]["bug_id"]
                if bid in matched_bug_ids or fi in matched_finding_indices:
                    continue
                matched_bug_ids.add(bid)
                matched_finding_indices.add(fi)

    extra_items: list[dict[str, Any]] = []
    adj_tp_other = 0
    adj_fp = 0
    adj_nit = 0
    adj_pending = 0
    adj_tp_known_override = 0

    for fi, f in enumerate(findings):
        if fi in matched_finding_indices:
            continue
        aid = make_adjudication_id(variant, case["id"], f)
        existing = adj_map.get(aid)
        verdict = existing["verdict"] if existing else "pending"
        notes = existing.get("notes", "") if existing else ""

        if verdict == "tp_known":
            adj_tp_known_override += 1
        elif verdict == "tp_other_real_bug":
            adj_tp_other += 1
        elif verdict == "fp":
            adj_fp += 1
        elif verdict == "nit_or_style":
            adj_nit += 1
        else:
            adj_pending += 1

        extra_items.append(
            {
                "adjudication_id": aid,
                "variant": variant,
                "case_id": case["id"],
                "repo": case["repo"],
                "head_sha": case["head_sha"],
                "pr_title": case["pr_title"],
                "is_clean_pr": bool(case.get("is_clean_pr")),
                "backtrack_fix_message": (case.get("backtrack") or {}).get("fix_message", ""),
                "file": f.get("file", ""),
                "line": f.get("line") or f.get("line_range"),
                "severity": f.get("severity", ""),
                "concern": f.get("concern") or f.get("category", ""),
                "message": f.get("claim") or f.get("message", ""),
                "trigger_scenario": f.get("trigger_scenario", ""),
                "verdict": verdict,
                "notes": notes,
            }
        )

    tp_known = len(matched_bug_ids)
    fn_known = len(expected_bugs) - tp_known
    extra_count = len(extra_items)
    clean_pr_flagged = 1 if (case.get("is_clean_pr") and len(findings) > 0) else 0

    score = {
        "case_id": case["id"],
        "repo": case["repo"],
        "is_clean_pr": bool(case.get("is_clean_pr")),
        "expected_bugs": len(expected_bugs),
        "total_findings": len(findings),
        "tp_known": tp_known,
        "fn_known": fn_known,
        "extra_unmatched": extra_count,
        "clean_pr_flagged": clean_pr_flagged,
        "adj_tp_known_override": adj_tp_known_override,
        "adj_tp_other_real_bug": adj_tp_other,
        "adj_fp": adj_fp,
        "adj_nit": adj_nit,
        "adj_pending": adj_pending,
        "matched_bug_ids": sorted(matched_bug_ids),
    }
    return score, extra_items


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    idx = (len(xs) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return xs[lo]
    return xs[lo] + (xs[hi] - xs[lo]) * (idx - lo)


def _mean_std_ci95(values: list[float]) -> tuple[float, float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0, 0.0
    mean = sum(values) / n
    if n == 1:
        return mean, 0.0, 0.0
    var = sum((x - mean) ** 2 for x in values) / (n - 1)
    std = math.sqrt(var)
    t_crit = _T_CRIT_95.get(n - 1, 1.96)
    half_width = t_crit * std / math.sqrt(n)
    return mean, std, half_width


def _run_failure_reasons(meta: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if meta.get("error"):
        reasons.append(f"case_error:{meta['error']}")
    for err in meta.get("review_errors") or []:
        reasons.append(f"review_error:{err}")
    if not (meta.get("review_errors") or []) and (meta.get("failed_concerns") or []):
        reasons.append(f"failed_concerns:{','.join(str(c) for c in meta['failed_concerns'])}")
    return reasons


def _is_failed_run(run: dict[str, Any]) -> bool:
    if run.get("failed"):
        return True
    if (run.get("score") or {}).get("excluded_due_to_error"):
        return True
    return bool(_run_failure_reasons(run.get("meta") or {}))


def _run_case_id(run: dict[str, Any]) -> str:
    return str((run.get("score") or {}).get("case_id") or "")


def compute_paired_case_ids(
    all_repeat_runs: list[dict[str, list[dict[str, Any]]]],
    variants: list[str],
) -> set[str]:
    """
    配对比较口径：只保留**所有变体在所有重复中均成功**的用例。

    各变体失败的用例不同（关注点模式每分片 4 个审查者，比通用模式更容易至少失败一个；
    v0.4 把 critic 失败也计入 review_errors），按各自成功用例算指标会让变体间分母不同、
    且系统性剔除大 PR 等难样本。取全局交集后，主表每个数字都基于同一批 PR。
    """
    paired: set[str] | None = None
    for rep in all_repeat_runs:
        for v in variants:
            ok = {_run_case_id(r) for r in rep.get(v, []) if not _is_failed_run(r)}
            paired = ok if paired is None else paired & ok
    return paired or set()


def aggregate_single_repeat(
    variant: str,
    runs: list[dict[str, Any]],
    *,
    paired_case_ids: set[str] | None = None,
) -> dict[str, Any]:
    """
    汇总单个变体单次重复的指标。

    - 质量 / 成本主指标：只算成功用例，传入 `paired_case_ids` 时再限定到配对用例集；
    - 可靠性指标（失败率、含失败用例召回、全部运行的 Token/花费、异常计数）：按全部运行计算，
      避免失败运行的成本与漏报从报告中消失。
    """
    failed_runs = [r for r in runs if _is_failed_run(r)]
    own_valid_runs = [r for r in runs if not _is_failed_run(r)]
    if paired_case_ids is None:
        valid_runs = own_valid_runs
    else:
        valid_runs = [r for r in own_valid_runs if _run_case_id(r) in paired_case_ids]

    n_all = len(runs)
    tp_all = sum(int(r["score"]["tp_known"]) for r in runs)
    fn_all = sum(int(r["score"]["fn_known"]) for r in runs)
    tokens_all = sum(int(r["trace"].get("total_tokens", 0)) for r in runs)
    cost_all = sum(float(r["trace"].get("estimated_cost_usd", 0.0)) for r in runs)

    tp_known = sum(r["score"]["tp_known"] for r in valid_runs)
    fn_known = sum(r["score"]["fn_known"] for r in valid_runs)
    extra = sum(r["score"]["extra_unmatched"] for r in valid_runs)
    total_findings = sum(r["score"]["total_findings"] for r in valid_runs)

    adj_tp_known_ov = sum(r["score"]["adj_tp_known_override"] for r in valid_runs)
    adj_tp_other = sum(r["score"]["adj_tp_other_real_bug"] for r in valid_runs)
    adj_fp = sum(r["score"]["adj_fp"] for r in valid_runs)
    adj_nit = sum(r["score"]["adj_nit"] for r in valid_runs)
    adj_pending = sum(r["score"]["adj_pending"] for r in valid_runs)

    clean_cases = sum(1 for r in valid_runs if r["score"]["is_clean_pr"])
    clean_flagged = sum(r["score"]["clean_pr_flagged"] for r in valid_runs)
    n_valid = len(valid_runs)
    n_denom = max(1, n_valid)

    known_recall = tp_known / (tp_known + fn_known) if (tp_known + fn_known) else 0.0
    strict_known_precision = tp_known / total_findings if total_findings else 0.0

    # 裁决口径精确率：仅在存在已裁决样本时统计 (known TP + 裁定为真缺陷) / (known TP + 已裁定条目)
    adj_tp_total = tp_known + adj_tp_known_ov + adj_tp_other
    adj_denom = adj_tp_total + adj_fp + adj_nit
    adjudicated_precision = (adj_tp_total / adj_denom) if (adj_denom > 0 and (adj_tp_known_ov + adj_tp_other + adj_fp + adj_nit) > 0) else None

    latencies = [float(r["trace"].get("total_duration_ms", 0.0)) for r in valid_runs]
    tokens = [int(r["trace"].get("total_tokens", 0)) for r in valid_runs]
    costs = [float(r["trace"].get("estimated_cost_usd", 0.0)) for r in valid_runs]
    prompt_tok_sum = sum(int(r["trace"].get("prompt_tokens", 0)) for r in valid_runs)
    cached_tok_sum = sum(int(r["trace"].get("cached_prompt_tokens", 0)) for r in valid_runs)
    v_total = sum(int((r.get("meta", {}).get("verifier_stats") or {}).get("total", 0)) for r in valid_runs)
    v_refuted = sum(int((r.get("meta", {}).get("verifier_stats") or {}).get("refuted", 0)) for r in valid_runs)
    v_uncertain = sum(int((r.get("meta", {}).get("verifier_stats") or {}).get("uncertain", 0)) for r in valid_runs)
    v_errors = sum(
        len(r.get("meta", {}).get("verifier_errors") or [])
        or int((r.get("meta", {}).get("verifier_stats") or {}).get("errors", 0))
        for r in runs
    )

    return {
        "variant": variant,
        "cases": n_valid,
        "own_valid_cases": len(own_valid_runs),
        "total_cases": n_all,
        "failed_cases": len(failed_runs),
        "failed_case_ids": [_run_case_id(r) for r in failed_runs],
        "failure_rate": round(len(failed_runs) / n_all, 4) if n_all else 0.0,
        "known_bug_recall_all_runs": round(tp_all / (tp_all + fn_all), 4) if (tp_all + fn_all) else 0.0,
        "avg_tokens_per_pr_all_runs": round(tokens_all / n_all, 1) if n_all else 0.0,
        "avg_cost_usd_per_pr_all_runs": round(cost_all / n_all, 5) if n_all else 0.0,
        "total_cost_usd_all_runs": round(cost_all, 5),
        "tp_known": tp_known,
        "fn_known": fn_known,
        "total_findings": total_findings,
        "extra_unmatched": extra,
        "known_bug_recall": round(known_recall, 4),
        "strict_known_precision": round(strict_known_precision, 4),
        "adjudicated_precision": round(adjudicated_precision, 4) if adjudicated_precision is not None else None,
        "adj_tp_other_real_bug": adj_tp_other,
        "adj_fp": adj_fp,
        "adj_nit": adj_nit,
        "adj_pending": adj_pending,
        "clean_pr_fpr": round(clean_flagged / clean_cases, 4) if clean_cases else 0.0,
        "clean_cases": clean_cases,
        "clean_flagged": clean_flagged,
        "avg_comments_per_pr": round(total_findings / n_denom, 2) if n_valid else 0.0,
        "avg_tokens_per_pr": round(sum(tokens) / n_denom, 1) if n_valid else 0.0,
        "avg_cost_usd_per_pr": round(sum(costs) / n_denom, 5) if n_valid else 0.0,
        "p50_latency_ms": round(_percentile(latencies, 0.50), 1),
        "p95_latency_ms": round(_percentile(latencies, 0.95), 1),
        "prefix_cache_hit_rate": round(cached_tok_sum / prompt_tok_sum, 4) if prompt_tok_sum > 0 else 0.0,
        "verifier_refutation_rate": round(v_refuted / v_total, 4) if v_total > 0 else 0.0,
        "verifier_uncertain_rate": round(v_uncertain / v_total, 4) if v_total > 0 else 0.0,
        "t4_downgraded_total": sum(int(r.get("meta", {}).get("t4_downgraded_count") or 0) for r in valid_runs),
        "audit_pool_total": sum(len(r.get("meta", {}).get("rejected_audit_pool") or []) for r in valid_runs),
        "case_errors": sum(1 for r in runs if (r.get("meta") or {}).get("error")),
        "review_errors": sum(len((r.get("meta") or {}).get("review_errors") or []) for r in runs),
        "verifier_errors": v_errors,
        "folded_total": sum(int(r.get("meta", {}).get("folded_count") or 0) for r in valid_runs),
        "uncertain_or_t4_total": sum(int(r.get("meta", {}).get("uncertain_or_t4_count") or 0) for r in valid_runs),
    }


def aggregate_repeats(
    variants: list[str],
    per_rep_summaries: list[dict[str, dict[str, Any]]],
    *,
    paired_case_ids: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}
    metric_keys = (
        "failure_rate",
        "known_bug_recall_all_runs",
        "avg_tokens_per_pr_all_runs",
        "avg_cost_usd_per_pr_all_runs",
        "known_bug_recall",
        "strict_known_precision",
        "clean_pr_fpr",
        "avg_comments_per_pr",
        "avg_tokens_per_pr",
        "avg_cost_usd_per_pr",
        "p50_latency_ms",
        "p95_latency_ms",
        "prefix_cache_hit_rate",
        "verifier_refutation_rate",
        "verifier_uncertain_rate",
    )
    for v in variants:
        reps = [rep[v] for rep in per_rep_summaries]
        entry: dict[str, Any] = {"variant": v, "repeats": len(reps)}
        for k in metric_keys:
            vals = [float(r.get(k, 0.0)) for r in reps]
            mean, std, ci95 = _mean_std_ci95(vals)
            entry[f"{k}_mean"] = round(mean, 4)
            entry[f"{k}_std"] = round(std, 4)
            entry[f"{k}_ci95"] = round(ci95, 4)

        adj_vals = [float(r["adjudicated_precision"]) for r in reps if r.get("adjudicated_precision") is not None]
        if adj_vals:
            m, s, ci = _mean_std_ci95(adj_vals)
            entry["adjudicated_precision_mean"] = round(m, 4)
            entry["adjudicated_precision_ci95"] = round(ci, 4)
        else:
            entry["adjudicated_precision_mean"] = None
            entry["adjudicated_precision_ci95"] = None

        entry["paired_case_count"] = len(paired_case_ids) if paired_case_ids is not None else None
        entry["valid_cases_total"] = sum(r["cases"] for r in reps)
        entry["own_valid_cases_total"] = sum(r.get("own_valid_cases", r["cases"]) for r in reps)
        entry["total_cases_total"] = sum(r.get("total_cases", r["cases"]) for r in reps)
        entry["total_cost_usd_all_runs"] = round(sum(r.get("total_cost_usd_all_runs", 0.0) for r in reps), 5)
        entry["failed_cases_total"] = sum(r.get("failed_cases", 0) for r in reps)
        entry["failed_case_ids"] = sorted({cid for r in reps for cid in (r.get("failed_case_ids") or []) if cid})
        entry["tp_known_total"] = sum(r["tp_known"] for r in reps)
        entry["fn_known_total"] = sum(r["fn_known"] for r in reps)
        entry["extra_unmatched_total"] = sum(r["extra_unmatched"] for r in reps)
        entry["adj_pending_total"] = sum(r["adj_pending"] for r in reps)
        entry["case_errors_total"] = sum(r["case_errors"] for r in reps)
        entry["review_errors_total"] = sum(r["review_errors"] for r in reps)
        entry["verifier_errors_total"] = sum(r.get("verifier_errors", 0) for r in reps)
        entry["folded_total"] = sum(r["folded_total"] for r in reps)
        entry["uncertain_or_t4_total"] = sum(r["uncertain_or_t4_total"] for r in reps)
        entry["t4_downgraded_total"] = sum(r.get("t4_downgraded_total", 0) for r in reps)
        entry["audit_pool_total"] = sum(r.get("audit_pool_total", 0) for r in reps)
        stats[v] = entry
    return stats


def _current_code_sha() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return proc.stdout.strip() or "unknown"


def render_s0_report_markdown(
    *,
    dataset_path: Path,
    dataset_sha: str,
    dataset: list[dict[str, Any]],
    variants: list[str],
    repeats: int,
    stats: dict[str, dict[str, Any]],
    is_mock_pipeline_test: bool,
    model_info: dict[str, Any],
    code_sha: str,
    paired_case_ids: set[str] | None = None,
) -> str:
    bug_prs = sum(1 for c in dataset if not c.get("is_clean_pr"))
    clean_prs = sum(1 for c in dataset if c.get("is_clean_pr"))

    def _fmt_pct(mean: float, ci: float) -> str:
        if repeats > 1:
            return f"{mean*100:.1f}% ± {ci*100:.1f}%"
        return f"{mean*100:.1f}%"

    lines = [
        "# S0 真实开源 Python PR 评测报告",
        "",
    ]
    if is_mock_pipeline_test:
        lines.extend(
            [
                "> **⚠️ 仅管线测试（PIPELINE TEST ONLY — MOCK MODE）**：依据 ARCHITECTURE.md §12.3，Mock 模式只用于验证评测管线与 worktree 流程正确性，以下数值**不代表审查效果指标**。",
                "",
            ]
        )

    lines.extend(
        [
            f"- **测试分层**：`{'pipeline_mock_only' if is_mock_pipeline_test else 'offline_real_eval'}`",
            f"- **代码版本**：`{code_sha}`",
            f"- **数据集**：`{dataset_path.name}`（`sha256={dataset_sha[:12]}…`，共 `{len(dataset)}` 个真实 PR：`{bug_prs}` Bug + `{clean_prs}` Clean）",
            f"- **重复次数**：`{repeats}`",
            f"- **模型版本记录**：`{json.dumps(model_info, ensure_ascii=False)}`",
            "",
            "## 1. 三类核心指标（§13.1：召回 / 精确 / 成本与噪声）",
            "",
        ]
    )
    if paired_case_ids is not None:
        paired_bug = sum(1 for c in dataset if c["id"] in paired_case_ids and not c.get("is_clean_pr"))
        paired_clean = sum(1 for c in dataset if c["id"] in paired_case_ids and c.get("is_clean_pr"))
        n_paired = paired_bug + paired_clean
        if n_paired == 0:
            lines.append(
                "> **⚠️ 配对用例集为空**：没有任何用例在所有变体、所有重复中都成功，下表主指标没有意义，请先看第 2 节的失败情况。"
            )
        else:
            share = n_paired / len(dataset) * 100 if dataset else 0.0
            lines.append(
                f"> **主指标为配对口径**：只统计所有变体在所有重复中均成功的 `{n_paired}` 个用例"
                f"（`{paired_bug}` Bug + `{paired_clean}` Clean，占数据集 {share:.0f}%），"
                "保证各变体基于同一批 PR 比较；各变体自身的失败率与含失败用例的结果见第 2 节。"
            )
        lines.append("")
    lines.extend(
        [
            "| 后端变体 | 已知缺陷召回 (Recall, 95% CI) | 严格精确率 (Known-only) | 人工裁决精确率 | 干净 PR 误报率 | 评论/PR | p50 / p95 时延 (ms) | 平均 Token/PR | 均价 (USD/PR) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for v in variants:
        s = stats[v]
        adj_str = (
            _fmt_pct(s["adjudicated_precision_mean"], s["adjudicated_precision_ci95"] or 0.0)
            if s["adjudicated_precision_mean"] is not None
            else f"待裁决 (`{s['adj_pending_total']}` 条)"
        )
        lines.append(
            f"| `{v}` | **{_fmt_pct(s['known_bug_recall_mean'], s['known_bug_recall_ci95'])}** "
            f"| {_fmt_pct(s['strict_known_precision_mean'], s['strict_known_precision_ci95'])} "
            f"| {adj_str} "
            f"| {_fmt_pct(s['clean_pr_fpr_mean'], s['clean_pr_fpr_ci95'])} "
            f"| {s['avg_comments_per_pr_mean']:.2f} "
            f"| {s['p50_latency_ms_mean']:.0f} / {s['p95_latency_ms_mean']:.0f} "
            f"| {s['avg_tokens_per_pr_mean']:.0f} "
            f"| ${s['avg_cost_usd_per_pr_mean']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 2. 运行可靠性（全部运行口径，含失败用例）",
            "",
            "| 后端变体 | 失败率 | 失败 / 总运行 | 含失败召回（失败计为漏报） | 平均 Token/PR | 均价 (USD/PR) | 总花费 (USD) | Case/Review/Verifier 异常 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    failed_notes: list[str] = []
    for v in variants:
        s = stats[v]
        total_cnt = s.get("total_cases_total", len(dataset) * repeats)
        lines.append(
            f"| `{v}` | {_fmt_pct(s.get('failure_rate_mean', 0.0), s.get('failure_rate_ci95', 0.0))} "
            f"| {s.get('failed_cases_total', 0)} / {total_cnt} "
            f"| {_fmt_pct(s.get('known_bug_recall_all_runs_mean', 0.0), s.get('known_bug_recall_all_runs_ci95', 0.0))} "
            f"| {s.get('avg_tokens_per_pr_all_runs_mean', 0.0):.0f} "
            f"| ${s.get('avg_cost_usd_per_pr_all_runs_mean', 0.0):.4f} "
            f"| ${s.get('total_cost_usd_all_runs', 0.0):.4f} "
            f"| {s['case_errors_total']} / {s['review_errors_total']} / {s.get('verifier_errors_total', 0)} |"
        )
        if s.get("failed_cases_total", 0) > 0:
            ids_preview = ", ".join(f"`{cid}`" for cid in (s.get("failed_case_ids") or [])[:10])
            failed_notes.append(f"`{v}` 失败 `{s['failed_cases_total']}` 次（{ids_preview}）")

    if failed_notes:
        lines.extend(
            [
                "",
                "> **⚠️ 失败用例已从主指标剔除**：任一变体在任一重复中失败的用例，会从所有变体的第 1、3 节指标中一并剔除；"
                + "；".join(failed_notes)
                + "。本节的含失败召回与花费仍计入这些运行。",
            ]
        )

    lines.extend(
        [
            "",
            "## 3. 观测指标（§13.2 只观测、不设目标；与第 1 节同一用例口径）",
            "",
            "| 后端变体 | 主指标用例 / 总运行 | Known TP / FN | 额外告警 | 待裁决 | 折叠 / T4 降级 | Prefix 缓存命中率 | 验证驳回 / 不确定率 | 审计池 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for v in variants:
        s = stats[v]
        valid_cnt = s.get("valid_cases_total", len(dataset) * repeats)
        total_cnt = s.get("total_cases_total", len(dataset) * repeats)
        lines.append(
            f"| `{v}` | {valid_cnt} / {total_cnt} | {s['tp_known_total']} / {s['fn_known_total']} | {s['extra_unmatched_total']} "
            f"| {s['adj_pending_total']} | {s['folded_total']} / {s.get('t4_downgraded_total', 0)} "
            f"| {s.get('prefix_cache_hit_rate_mean', 0.0)*100:.1f}% "
            f"| {s.get('verifier_refutation_rate_mean', 0.0)*100:.1f}% / {s.get('verifier_uncertain_rate_mean', 0.0)*100:.1f}% "
            f"| {s.get('audit_pool_total', 0)} |"
        )

    lines.extend(
        [
            "",
            "> **标注不完备性提示（§12.1）**：严格精确率只把命中事后回溯 bug 的告警计为 TP，属于精确率下界；请对同目录导出的 `adjudication_queue.json` 抽样填写人工裁决（`tp_other_real_bug` / `fp` / `nit_or_style`），再用 `--apply-adjudications` 重新汇总裁决口径精确率。",
            "",
        ]
    )
    return "\n".join(lines)


def render_adjudication_markdown(items: list[dict[str, Any]]) -> str:
    lines = [
        "# S0 额外告警人工抽样裁决清单",
        "",
        "请在 `adjudication_queue.json` 中为抽样条目填写 `verdict`：",
        "- `tp_other_real_bug`：真实存在的其他缺陷（回溯标签未覆盖）",
        "- `tp_known`：实为已知回溯缺陷但规则/裁判漏匹配",
        "- `fp`：误报",
        "- `nit_or_style`：风格/琐碎建议（非实质缺陷）",
        "",
        "| ID | 变体 | Case | Clean? | 位置 | 告警摘要 | 当前裁决 |",
        "| :--- | :--- | :--- | :---: | :--- | :--- | :---: |",
    ]
    for it in items:
        msg = str(it.get("message", "")).replace("\n", " ").replace("|", "/")[:90]
        loc = f"`{it.get('file')}:{it.get('line')}`"
        lines.append(
            f"| `{it['adjudication_id']}` | `{it['variant']}` | `{it['case_id']}` "
            f"| {'Y' if it['is_clean_pr'] else 'N'} | {loc} | {msg} | `{it['verdict']}` |"
        )
    return "\n".join(lines) + "\n"


async def run_real_pr_eval(
    *,
    dataset_path: Path = DEFAULT_DEV_DATASET,
    repos_dir: Path = DEFAULT_REPOS_DIR,
    repo_overrides: dict[str, Path] | None = None,
    variants: list[str] | None = None,
    repeats: int = 1,
    case_concurrency: int = 2,
    force_mock: bool = False,
    use_llm_judge: bool = False,
    allow_unlocked: bool = False,
    adjudications_path: Path | None = None,
    out_dir: Path = DEFAULT_S0_RESULTS_DIR,
    limit: int | None = None,
    progress: bool = False,
) -> dict[str, Any]:
    verify_dataset_lock(dataset_path, allow_unlocked=allow_unlocked)
    dataset_sha = compute_sha256(dataset_path)
    dataset: list[dict[str, Any]] = json.loads(dataset_path.read_text(encoding="utf-8"))
    errors = validate_real_pr_dataset(dataset)
    if errors:
        raise SystemExit("[S0 Eval] 数据集校验失败:\n" + "\n".join(f"  - {e}" for e in errors[:20]))
    if limit is not None and limit > 0:
        dataset = dataset[:limit]

    selected = variants or ["v04_phase4"]
    unknown = [v for v in selected if v not in _BACKENDS]
    if unknown:
        raise ValueError(f"未知后端变体: {unknown}，可用: {list_backends()}")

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
            v05_reviewer=replace(settings.v05_reviewer, api_key=None),
            v05_verifier=replace(settings.v05_verifier, api_key=None),
            v05_light=replace(settings.v05_light, api_key=None),
        )

    is_mock = settings.use_mock
    registry = SkillRegistry(settings.skills_dir)
    kb = HybridKnowledgeBase(settings.kb_dir)
    probe_router = ModelRouter(settings)
    if is_mock:
        model_info: dict[str, Any] = {"mode": "mock_pipeline_test"}
    else:
        model_info = {}
        if any(v.startswith("v04_") for v in selected):
            model_info["v04"] = probe_router.role_summary()
        if any(v.startswith("v05_") and "hetero" not in v for v in selected):
            model_info["v05_same"] = V05ModelRouter(settings, heterogeneous_verifier=False).role_summary()
        if any(v.startswith("v05_") and "hetero" in v for v in selected):
            model_info["v05_hetero"] = V05ModelRouter(settings, heterogeneous_verifier=True).role_summary()

    judge_client: AsyncOpenAI | None = None
    judge_model = settings.fast_llm_model or settings.llm_model
    if use_llm_judge and not is_mock:
        if settings.openai_api_key:
            judge_client = AsyncOpenAI(api_key=settings.openai_api_key, base_url=settings.openai_base_url)
        else:
            ep = probe_router.get_endpoint("critic_primary")
            if ep.api_key:
                judge_client = AsyncOpenAI(api_key=ep.api_key, base_url=ep.base_url)
                judge_model = ep.model

    adjudications = load_adjudications(adjudications_path)
    overrides = repo_overrides or {}
    repeats = max(1, repeats)

    all_repeat_runs: list[dict[str, list[dict[str, Any]]]] = []
    adjudication_items_by_id: dict[str, dict[str, Any]] = {}
    audit_pool_items: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cra_s0_wt_") as wt_root_str:
        wt_root = Path(wt_root_str)
        async with MCPToolHub() as hub:
            for rep_idx in range(repeats):
                per_variant: dict[str, list[dict[str, Any]]] = {}
                for variant in selected:
                    hub._cache.clear()
                    backend = _BACKENDS[variant]
                    sem = asyncio.Semaphore(max(1, case_concurrency))
                    completed = 0
                    total_cases = len(dataset)

                    async def _run_case(case: dict[str, Any], idx: int) -> dict[str, Any]:
                        nonlocal completed
                        async with sem:
                            tracer = ReviewTracer(trace_name=f"s0:{variant}:{case['id']}:r{rep_idx}")
                            repo_path = _resolve_repo_path(case, repos_dir, overrides)
                            wt_name = f"r{rep_idx}_{variant}_{idx}_{case['head_sha'][:8]}"
                            findings: list[dict[str, Any]] = []
                            meta: dict[str, Any] = {}
                            try:
                                with checkout_pr_worktree(repo_path, case["head_sha"], wt_root, wt_name) as wt:
                                    findings, meta = await backend(wt, case, hub, settings, tracer, registry, kb)
                            except Exception as exc:  # noqa: BLE001
                                meta = {"error": f"{type(exc).__name__}: {exc}"[:300]}

                            failure_reasons = _run_failure_reasons(meta)
                            is_failed = bool(failure_reasons)
                            if meta.get("error"):
                                # 配对主指标会剔除该用例；“含失败用例”口径下崩溃即视为全部漏报
                                score = {
                                    "case_id": case["id"],
                                    "repo": case["repo"],
                                    "is_clean_pr": bool(case.get("is_clean_pr")),
                                    "expected_bugs": len(case.get("expected_bugs") or []),
                                    "total_findings": 0,
                                    "tp_known": 0,
                                    "fn_known": len(case.get("expected_bugs") or []),
                                    "extra_unmatched": 0,
                                    "clean_pr_flagged": 0,
                                    "adj_tp_known_override": 0,
                                    "adj_tp_other_real_bug": 0,
                                    "adj_fp": 0,
                                    "adj_nit": 0,
                                    "adj_pending": 0,
                                    "matched_bug_ids": [],
                                    "excluded_due_to_error": True,
                                }
                                extra_items = []
                            else:
                                score, extra_items = await score_real_pr_case(
                                    variant,
                                    case,
                                    findings,
                                    judge_client=judge_client,
                                    judge_model=judge_model,
                                    adjudications=adjudications,
                                )
                                if is_failed:
                                    score["excluded_due_to_error"] = True

                            if not is_failed:
                                for item in extra_items:
                                    adjudication_items_by_id.setdefault(item["adjudication_id"], item)
                                for ap in meta.get("rejected_audit_pool") or []:
                                    audit_pool_items.append(
                                        {
                                            "repeat": rep_idx,
                                            "variant": variant,
                                            "case_id": case["id"],
                                            "repo": case["repo"],
                                            "is_clean_pr": bool(case.get("is_clean_pr")),
                                            **ap,
                                        }
                                    )
                            t_sum = tracer.summary()
                            completed += 1
                            if progress:
                                status_tag = " [FAILED/EXCLUDED]" if is_failed else ""
                                print(
                                    f"[S0 Eval] r{rep_idx + 1}/{repeats} {variant} "
                                    f"[{completed}/{total_cases}] {case['id']}{status_tag} -> "
                                    f"findings={len(findings)} tp={score['tp_known']}/{score['expected_bugs']} "
                                    f"tok={t_sum['total_tokens']} ({t_sum['total_duration_ms']:.0f}ms)",
                                    flush=True,
                                )
                            return {
                                "score": score,
                                "trace": t_sum,
                                "meta": meta,
                                "findings": findings,
                                "failed": is_failed,
                                "failure_reasons": failure_reasons,
                            }

                    per_variant[variant] = list(
                        await asyncio.gather(*(_run_case(c, i) for i, c in enumerate(dataset)))
                    )
                all_repeat_runs.append(per_variant)

    paired_case_ids = compute_paired_case_ids(all_repeat_runs, selected)
    per_rep_summaries = [
        {v: aggregate_single_repeat(v, rep[v], paired_case_ids=paired_case_ids) for v in selected}
        for rep in all_repeat_runs
    ]
    stats = aggregate_repeats(selected, per_rep_summaries, paired_case_ids=paired_case_ids)
    code_sha = _current_code_sha()

    out_dir.mkdir(parents=True, exist_ok=True)
    report_md = render_s0_report_markdown(
        dataset_path=dataset_path,
        dataset_sha=dataset_sha,
        dataset=dataset,
        variants=selected,
        repeats=repeats,
        stats=stats,
        is_mock_pipeline_test=is_mock,
        model_info=model_info,
        code_sha=code_sha,
        paired_case_ids=paired_case_ids,
    )
    results_payload = {
        "test_tier": "pipeline_mock_only" if is_mock else "offline_real_eval",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "code_sha": code_sha,
        "dataset": str(dataset_path),
        "dataset_sha256": dataset_sha,
        "model_info": model_info,
        "variants": selected,
        "repeats": repeats,
        "paired_case_ids": sorted(paired_case_ids),
        "stats": stats,
        "per_repeat": per_rep_summaries,
        "runs": all_repeat_runs,
    }
    adj_items = sorted(adjudication_items_by_id.values(), key=lambda x: (x["variant"], x["case_id"], x["adjudication_id"]))

    (out_dir / "s0_report.md").write_text(report_md, encoding="utf-8")
    (out_dir / "s0_results.json").write_text(json.dumps(results_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "adjudication_queue.json").write_text(
        json.dumps({"items": adj_items}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "adjudication_queue.md").write_text(render_adjudication_markdown(adj_items), encoding="utf-8")
    (out_dir / "rejected_audit_pool.json").write_text(
        json.dumps({"items": audit_pool_items}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return results_payload


async def apply_adjudications_offline(
    results_json_path: Path,
    dataset_path: Path,
    adjudications_path: Path,
    out_md_path: Path,
) -> dict[str, dict[str, Any]]:
    """不重新调用模型，将人工裁决结果合并回已保存的 s0_results.json 并重算精确率报告。"""
    saved = json.loads(results_json_path.read_text(encoding="utf-8"))
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in dataset}
    adjudications = load_adjudications(adjudications_path)

    variants: list[str] = saved["variants"]
    per_rep_summaries: list[dict[str, dict[str, Any]]] = []
    # 失败判定不依赖裁决结果，直接按保存的运行重算配对用例集
    paired_case_ids = compute_paired_case_ids(saved["runs"], variants)

    for rep in saved["runs"]:
        rep_summary: dict[str, dict[str, Any]] = {}
        for v in variants:
            updated_runs: list[dict[str, Any]] = []
            for run in rep[v]:
                if _is_failed_run(run):
                    updated_runs.append(run)
                    continue
                cid = run["score"]["case_id"]
                case = by_id[cid]
                new_score, _ = await score_real_pr_case(v, case, run["findings"], adjudications=adjudications)
                updated_runs.append({**run, "score": new_score})
            rep_summary[v] = aggregate_single_repeat(v, updated_runs, paired_case_ids=paired_case_ids)
        per_rep_summaries.append(rep_summary)

    stats = aggregate_repeats(variants, per_rep_summaries, paired_case_ids=paired_case_ids)
    md = render_s0_report_markdown(
        dataset_path=dataset_path,
        dataset_sha=saved.get("dataset_sha256", compute_sha256(dataset_path)),
        dataset=dataset,
        variants=variants,
        repeats=len(saved["runs"]),
        stats=stats,
        is_mock_pipeline_test=(saved.get("test_tier") == "pipeline_mock_only"),
        model_info=saved.get("model_info", {}),
        code_sha=saved.get("code_sha", "unknown"),
        paired_case_ids=paired_case_ids,
    )
    out_md_path.write_text(md, encoding="utf-8")
    return stats


def _parse_local_repos(specs: list[str]) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for spec in specs:
        if "=" not in spec:
            raise ValueError(f"--local-repo 需使用 owner/repo=/path 格式，收到: {spec}")
        slug, p = spec.split("=", 1)
        out[slug.strip()] = Path(p).resolve()
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="S0 真实开源 Python PR 评测运行器")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DEV_DATASET)
    parser.add_argument("--repos-dir", type=Path, default=DEFAULT_REPOS_DIR)
    parser.add_argument("--local-repo", action="append", default=[], help="覆盖仓库本地路径，格式 owner/repo=/abs/path")
    parser.add_argument("--variants", default="v04_phase4", help=f"逗号分隔的后端变体，可选：{','.join(list_backends())}")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--case-concurrency", type=int, default=2)
    parser.add_argument("--mock", action="store_true", help="仅做管线连通性测试（不产出真实效果指标）")
    parser.add_argument("--llm-judge", action="store_true", help="在真实评测模式下启用 LLM 裁判比对 fix_diff")
    parser.add_argument("--allow-unlocked", action="store_true")
    parser.add_argument("--adjudications", type=Path, default=None, help="已有的人工裁决 JSON 文件")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_S0_RESULTS_DIR)
    parser.add_argument("--limit", type=int, default=None, help="仅运行前 N 条样本（用于快速冒烟，留出集评测请勿截断）")
    parser.add_argument("--progress", action="store_true", help="逐条打印评测实时进度")
    parser.add_argument(
        "--apply-adjudications",
        nargs=2,
        metavar=("RESULTS_JSON", "ADJUDICATIONS_JSON"),
        default=None,
        help="离线将人工裁决应用到已保存结果并重写报告",
    )
    args = parser.parse_args()

    if args.apply_adjudications:
        res_p, adj_p = Path(args.apply_adjudications[0]), Path(args.apply_adjudications[1])
        out_md = res_p.parent / "s0_report_adjudicated.md"
        asyncio.run(apply_adjudications_offline(res_p, args.dataset, adj_p, out_md))
        print(f"[S0 Eval] 人工裁决报告已写入: {out_md}")
        return

    variants = [v.strip() for v in args.variants.split(",") if v.strip()]
    overrides = _parse_local_repos(args.local_repo)
    res = asyncio.run(
        run_real_pr_eval(
            dataset_path=args.dataset,
            repos_dir=args.repos_dir,
            repo_overrides=overrides,
            variants=variants,
            repeats=args.repeats,
            case_concurrency=args.case_concurrency,
            force_mock=args.mock,
            use_llm_judge=args.llm_judge,
            allow_unlocked=args.allow_unlocked,
            adjudications_path=args.adjudications,
            out_dir=args.out_dir,
            limit=args.limit,
            progress=args.progress,
        )
    )
    print((args.out_dir / "s0_report.md").read_text(encoding="utf-8"))
    print(f"[S0 Eval] 结果与人工裁决队列已写入: {args.out_dir} (tier={res['test_tier']})")


if __name__ == "__main__":
    main()
