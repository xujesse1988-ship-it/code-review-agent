"""v0.5 简化去重模块（对齐 ARCHITECTURE.md §6.5 & ROADMAP.md §3.2）。

设计要点：
1. 先按位置（同文件 + 符号或行号临近）与跨文件证据符号重叠进行粗分组；
2. 对含 ≥ 2 条候选的桶，由 `light` 模型一次性判定同根因合并；
3. 合并后保留全部来源关注点（`sources`）仅用于观测，**绝不作为共识加分依据**。
"""

from __future__ import annotations

import re
import time
from typing import Any

from code_review_agent.agent.graph import _parse_json_object
from code_review_agent.agent.v05.contracts import SEVERITY_ORDER, EvidenceRef, Finding
from code_review_agent.agent.v05.prompts import (
    DEDUP_SYSTEM_PROMPT,
    build_dedup_user_prompt,
)
from code_review_agent.llm.router import V05ModelRouter
from code_review_agent.observability.tracer import ReviewTracer

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}|[\u4e00-\u9fff]{2,}")


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _norm_file(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").lower()


def _norm_symbol(symbol: str) -> str:
    s = str(symbol or "").strip().lower()
    if s in ("", "<module>", "module", "unknown"):
        return ""
    return s.split(".")[-1]


def _line_span(f: Finding) -> tuple[int, int]:
    if not f.line_range:
        return (1, 1)
    start = int(f.line_range[0])
    end = int(f.line_range[-1]) if len(f.line_range) >= 2 else start
    return (min(start, end), max(start, end))


def _lines_close(a: Finding, b: Finding, tol: int = 8) -> bool:
    sa, ea = _line_span(a)
    sb, eb = _line_span(b)
    return not (ea + tol < sb or eb + tol < sa)


def _evidence_files(f: Finding) -> set[str]:
    files = {_norm_file(f.file)}
    for ev in f.evidence:
        if ev.file:
            files.add(_norm_file(ev.file))
    return files


def _coarse_buckets(candidates: list[Finding]) -> list[list[int]]:
    """按文件/符号/临近行号与跨文件证据重叠构建粗分组。"""
    n = len(candidates)
    if n <= 1:
        return [[i] for i in range(n)]

    uf = _UnionFind(n)
    for i in range(n):
        fi = candidates[i]
        file_i = _norm_file(fi.file)
        sym_i = _norm_symbol(fi.symbol)
        ev_files_i = _evidence_files(fi)
        for j in range(i + 1, n):
            fj = candidates[j]
            # intent_mismatch 属于独立候选类型（§6.2），不与运行时缺陷候选混合分桶
            if fi.is_intent_mismatch != fj.is_intent_mismatch:
                continue
            file_j = _norm_file(fj.file)
            sym_j = _norm_symbol(fj.symbol)
            if file_i == file_j:
                if (sym_i and sym_i == sym_j) or _lines_close(fi, fj, tol=8):
                    uf.union(i, j)
            elif sym_i and sym_i == sym_j and (file_i in _evidence_files(fj) or file_j in ev_files_i):
                uf.union(i, j)

    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(uf.find(i), []).append(i)
    return list(groups.values())


def _fallback_merge_bucket(indices: list[int], candidates: list[Finding]) -> list[list[int]]:
    """Mock 模式或 light 模型失败时的确定性保守去重：仅合并极高相似度的同位重复。"""
    if len(indices) <= 1:
        return [indices]

    def _tokens(f: Finding) -> set[str]:
        blob = f"{f.claim} {f.trigger_scenario}".lower()
        return set(_TOKEN_RE.findall(blob))

    uf = _UnionFind(len(indices))
    for a in range(len(indices)):
        fa = candidates[indices[a]]
        ta = _tokens(fa)
        for b in range(a + 1, len(indices)):
            fb = candidates[indices[b]]
            if _norm_file(fa.file) != _norm_file(fb.file):
                continue
            if not _lines_close(fa, fb, tol=5):
                continue
            tb = _tokens(fb)
            if not ta or not tb:
                continue
            jaccard = len(ta & tb) / max(1, len(ta | tb))
            if jaccard >= 0.45:
                uf.union(a, b)

    grouped: dict[int, list[int]] = {}
    for pos, orig_idx in enumerate(indices):
        grouped.setdefault(uf.find(pos), []).append(orig_idx)
    return list(grouped.values())


def _merge_finding_group(group: list[Finding]) -> Finding:
    """
    合并指向同一根因的候选：
    - 选严重度/证据最充分的代表项；
    - 汇总去重后的 evidence 与全部来源 concern（sources 仅观测，不提高 reviewer_confidence！）。
    """
    if len(group) == 1:
        single = group[0]
        if not single.sources:
            single.sources = [single.concern]
        return single

    ranked = sorted(
        group,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 0),
            len(f.evidence),
            len(f.trigger_scenario or ""),
        ),
        reverse=True,
    )
    rep = ranked[0]

    merged_sources: list[str] = []
    merged_evidence: list[EvidenceRef] = []
    seen_ev: set[tuple[str, tuple[int, ...]]] = set()

    for f in ranked:
        for src in (f.sources or [f.concern]):
            if src and src not in merged_sources:
                merged_sources.append(src)
        for ev in f.evidence:
            key = (_norm_file(ev.file), tuple(ev.lines))
            if key not in seen_ev:
                seen_ev.add(key)
                merged_evidence.append(ev)

    return Finding(
        run_local_id=rep.run_local_id,
        concern=rep.concern,
        file=rep.file,
        line_range=list(rep.line_range),
        symbol=rep.symbol,
        claim=rep.claim,
        trigger_scenario=rep.trigger_scenario,
        evidence=merged_evidence,
        severity=rep.severity,
        scope=rep.scope,
        # 严格遵守 ARCHITECTURE.md §6.5：不做共识加分，保持代表项原始置信度
        reviewer_confidence=rep.reviewer_confidence,
        verification=rep.verification,
        publish=rep.publish,
        sources=merged_sources,
        is_intent_mismatch=rep.is_intent_mismatch,
        downgrade_reason=rep.downgrade_reason,
    )


def _validate_partition(raw_groups: Any, expected_indices: list[int]) -> list[list[int]] | None:
    if not isinstance(raw_groups, list):
        return None
    expected_set = set(expected_indices)
    seen: set[int] = set()
    cleaned: list[list[int]] = []
    for g in raw_groups:
        if not isinstance(g, list):
            return None
        sub: list[int] = []
        for item in g:
            if not isinstance(item, int) or item not in expected_set or item in seen:
                return None
            seen.add(item)
            sub.append(item)
        if sub:
            cleaned.append(sub)
    if seen != expected_set:
        return None
    return cleaned


async def deduplicate_candidates(
    candidates: list[Finding],
    *,
    router: V05ModelRouter,
    tracer: ReviewTracer | None = None,
) -> tuple[list[Finding], int]:
    """
    执行 v0.5 两步简化去重：
    返回 `(deduped_findings, merged_count)`。
    """
    if len(candidates) <= 1:
        for c in candidates:
            if not c.sources:
                c.sources = [c.concern]
        return list(candidates), 0

    t0 = time.perf_counter()
    buckets = _coarse_buckets(candidates)
    multi_buckets: dict[str, list[int]] = {}
    singleton_indices: list[int] = []

    for bi, idxs in enumerate(buckets):
        if len(idxs) == 1:
            singleton_indices.append(idxs[0])
        else:
            multi_buckets[f"b{bi}"] = idxs

    resolved_groups: list[list[int]] = [[i] for i in singleton_indices]

    if multi_buckets:
        llm_partitions: dict[str, list[list[int]]] = {}
        if not router.use_mock:
            payload = {
                bid: [
                    {
                        "idx": idx,
                        "concern": candidates[idx].concern,
                        "file": candidates[idx].file,
                        "line_range": candidates[idx].line_range,
                        "symbol": candidates[idx].symbol,
                        "claim": candidates[idx].claim,
                        "trigger_scenario": candidates[idx].trigger_scenario,
                    }
                    for idx in idxs
                ]
                for bid, idxs in multi_buckets.items()
            }
            try:
                res = await router.chat(
                    role="light",
                    messages=[
                        {"role": "system", "content": DEDUP_SYSTEM_PROMPT},
                        {"role": "user", "content": build_dedup_user_prompt(payload)},
                    ],
                    response_format={"type": "json_object"},
                    temperature=0.0,
                    span_name="v05:dedup:light",
                    span_kind="llm",
                    span_meta={"bucket_count": len(multi_buckets)},
                    tracer=tracer,
                )
                content = res.response.choices[0].message.content if res.response.choices else ""
                parsed = _parse_json_object(
                    content,
                    context_label="v05_dedup",
                    log_fn=lambda _: None,
                )
                raw_buckets = parsed.get("buckets") if isinstance(parsed, dict) else None
                if isinstance(raw_buckets, dict):
                    for bid, idxs in multi_buckets.items():
                        valid = _validate_partition(raw_buckets.get(bid), idxs)
                        if valid is not None:
                            llm_partitions[bid] = valid
            except Exception:  # noqa: BLE001
                if tracer is not None:
                    tracer.record_parse_error()

        for bid, idxs in multi_buckets.items():
            partition = llm_partitions.get(bid)
            if partition is None:
                partition = _fallback_merge_bucket(idxs, candidates)
            resolved_groups.extend(partition)

    # 按首元素原始顺序保持稳定排序
    resolved_groups.sort(key=lambda g: min(g))
    deduped = [_merge_finding_group([candidates[i] for i in grp]) for grp in resolved_groups]
    merged_count = len(candidates) - len(deduped)

    if tracer is not None:
        tracer.semantic_merged_count += max(0, merged_count)
        tracer.record_span(
            "v05:dedup",
            "node",
            t0,
            metadata={
                "input_count": len(candidates),
                "output_count": len(deduped),
                "merged_count": merged_count,
                "multi_buckets": len(multi_buckets),
            },
        )
    return deduped, merged_count
