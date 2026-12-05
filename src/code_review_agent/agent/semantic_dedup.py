"""
两级跨模型语义聚类去重与融合引擎（Function-Level & Cross-File Semantic Cluster Deduplicator）

实现 Phase 2.1.2 核心能力（替代 Phase 1 的 `(file, line, category)` 精确坐标去重）：
1. 第一级 — 结构与调用图分桶（Structural & Call-Edge Bucketing）：
   - 同文件函数级分桶：复用 `code_intel` 提取的 AST 函数/方法行号区间 `(start_line, end_line)`，将同一文件 + 同一函数内（或行号相差 `<= 5` 行）来自不同模型/专审节点的候选告警归入同一候选桶；
   - 跨文件调用边分桶：利用 `cross_file_refs` 调用链，将被调函数定义处与上游调用点处针对同一符号的关联告警归入同一候选桶，消除「定义处报一次 + 调用处又报一次」的跨文件同根因重复噪声。
2. 第二级 — 根因语义聚类与融合（Semantic Root-Cause Merging）：
   - 对含 `>= 2` 条候选的桶，精准区分「同一根因的多源重复表述」与「同一函数内相互独立的多个真实缺陷」（避免误吞双缺陷）；
   - 支持零成本概念指纹聚类（Mock / 确定性同源合并）+ 轻量异构模型单批语义归并（Real LLM 模式）；
   - 合并指向同一根因的告警，汇总 `agreed_by`、`sources` 与完整证据链。
3. 防误报爆炸决策（Ensemble Consensus vs Solo-Hunter Guard）：
   - 双异构模型（或静态确定性规则 + 模型）共同命中：标记 `ensemble_consensus=True` 并提权置信度；
   - L2 双猎手模式下仅单模型独报的告警：标记 `solo_hunter=True`，禁止直接放行，强制交由异构 Critic（带只读 MCP 核验）严格复核。
"""

from __future__ import annotations

import json
import re
from typing import Any

from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
TIER_RANK = {"nit": 1, "non_blocking": 2, "blocking": 3}

# 常见缺陷根因语义概念簇（用于确定性根因对齐与 LLM 聚类降级兜底，不含任何评测集特定文件名）
ROOT_CAUSE_CONCEPTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("cmd_injection", ("shell=true", "command injection", "命令注入", "os.system", "subprocess")),
    ("sql_injection", ("sql injection", "sql 注入", "sql注入", "order by", "拼接 sql", "raw sql")),
    ("path_traversal", ("path traversal", "路径穿越", "目录穿越", "resolve()", "directory traversal")),
    ("deserialization", ("pickle", "yaml.load", "safeloader", "反序列化", "deserializ", "marshal.loads")),
    ("toctou_temp", ("toctou", "mktemp", "symlink", "符号链接", "临时文件竞态")),
    ("proto_smuggling", ("crlf", "换行符", "协议注入", "命令走私", "smuggling", "header injection")),
    ("ssrf", ("ssrf", "服务端请求伪造", "内网地址", "metadata")),
    ("race_condition", ("race condition", "check-then-act", "并发竞态", "并发超扣", "未加锁", "data race", "临界区")),
    ("negative_amount", ("负数", "<= 0", "< 0", "negative", "反向加钱")),
    ("float_precision", ("float", "decimal", "浮点精度", "精度丢失")),
    ("missing_timeout", ("timeout", "超时", "永久阻塞", "无限等待")),
    ("swallow_exception", ("except exception", "bare except", "吞异常", "静默", "swallow", "finally")),
    ("event_loop_block", ("time.sleep", "事件循环", "event loop", "阻塞协程", "blocking call in async")),
    ("resource_leak", ("__aenter__", "aclose", "资源泄漏", "连接泄漏", "子进程泄漏", "resource leak", "memory leak")),
    ("rt_blocking_io", ("watchdog", "ofstream", "实时控制", "持锁", "刷盘", "blocking i/o")),
    ("nan_validation", ("nan", "isnan", "isfinite", "传感器异常")),
    ("buffer_overflow", ("underflow", "overflow", "下溢", "缓冲区溢出", "越界", "out-of-bounds", "memcpy", "strcpy", "gets(")),
    ("auth_sig_bypass", ("verify_signature", "签名校验", "伪造任意", "伪造令牌", "伪造身份", "alg=none")),
    ("authz_idor", ("跨租户", "越权访问", "越权", "idor", "fast_hint", "租户归属", "租户校验", "归属校验")),
    ("mutable_default", ("mutable default", "可变默认参数", "默认参数", "b006", "状态串号")),
    (
        "contract_mismatch",
        (
            "函数签名",
            "接口签名",
            "参数签名",
            "返回签名",
            "契约",
            "参数不匹配",
            "返回值",
            "二元组",
            "三元组",
            "arity",
            "unpack",
            "too many values",
            "not enough values",
        ),
    ),
    ("timezone_naive", ("timezone", "utc", "fromtimestamp", "naive datetime", "时区")),
)

_ASCII_WORD_KW_RE = re.compile(r"^[a-z0-9_]+$")


def _compile_kw_matcher(kw: str) -> re.Pattern[str] | None:
    """对纯英文/数字短词使用词边界匹配，防止 'nan' 误命中 'tenant_id'、'utc' 误命中 'outcome' 等子串污染。"""
    if _ASCII_WORD_KW_RE.match(kw):
        return re.compile(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])")
    return None


_COMPILED_CONCEPTS: tuple[tuple[str, tuple[tuple[str, re.Pattern[str] | None], ...]], ...] = tuple(
    (cid, tuple((kw, _compile_kw_matcher(kw)) for kw in kws))
    for cid, kws in ROOT_CAUSE_CONCEPTS
)

IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
BOILERPLATE_TAG_RE = re.compile(r"（Skills=.*\]）")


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


def resolve_enclosing_function(
    line_no: int,
    symbols: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """找到包含指定行号的最内层函数/方法符号（优先 function/method，跨度最小优先）。"""
    matches: list[tuple[int, int, dict[str, Any]]] = []
    for sym in symbols:
        kind = str(sym.get("kind") or "")
        start = int(sym.get("start_line", 0) or 0)
        end = int(sym.get("end_line", 0) or 0)
        if start <= line_no <= end:
            is_fn_rank = 0 if kind in ("function", "method") else 1
            span = max(0, end - start)
            matches.append((is_fn_rank, span, sym))
    if not matches:
        return None
    matches.sort(key=lambda t: (t[0], t[1]))
    best = matches[0][2]
    # 仅将函数/方法作为同桶单元（避免整个超大 class 把不同方法全部合并到一桶）
    if best.get("kind") in ("function", "method"):
        return best
    return None


def _strip_boilerplate(text: str) -> str:
    return BOILERPLATE_TAG_RE.sub("", text)


def _extract_concepts(item: dict[str, Any]) -> set[str]:
    msg = _strip_boilerplate(str(item.get("message", "")))
    blob = f"{item.get('category', '')} {msg} {item.get('evidence', '')} {item.get('rule_id', '')}".lower()
    matched: set[str] = set()
    for concept_id, kw_specs in _COMPILED_CONCEPTS:
        for kw, pat in kw_specs:
            if (pat.search(blob) is not None) if pat is not None else (kw in blob):
                matched.add(concept_id)
                break
    return matched


def _extract_code_tokens(item: dict[str, Any]) -> set[str]:
    msg = _strip_boilerplate(str(item.get("message", "")))
    blob = f"{msg} {item.get('evidence', '')}"
    stop = {
        "the", "and", "for", "with", "from", "this", "that", "file", "line",
        "def", "return", "none", "true", "false", "mock", "static", "high",
        "medium", "low", "blocking", "introduced", "security", "logic", "reliability",
    }
    return {t.lower() for t in IDENTIFIER_RE.findall(blob) if t.lower() not in stop}


def _are_cross_file_call_linked(
    a: dict[str, Any],
    b: dict[str, Any],
    file_evidence: dict[str, dict[str, Any]],
) -> bool:
    """检查两条不同文件的候选告警是否处于直接 AST 调用链两端且讨论同一符号/概念。"""
    fa, fb = str(a.get("file", "")), str(b.get("file", ""))
    if not fa or not fb or fa == fb:
        return False

    concepts_a = _extract_concepts(a)
    concepts_b = _extract_concepts(b)
    tokens_a = _extract_code_tokens(a)
    tokens_b = _extract_code_tokens(b)
    has_semantic_link = bool(concepts_a & concepts_b) or len(tokens_a & tokens_b) >= 2
    is_cross_synth = "pr_cross_file_synthesizer" in (a.get("source"), b.get("source"))
    if not (has_semantic_link or is_cross_synth):
        return False

    def _calls(callee_item: dict[str, Any], caller_item: dict[str, Any]) -> bool:
        callee_file = str(callee_item.get("file", ""))
        caller_file = str(caller_item.get("file", ""))
        ev = file_evidence.get(callee_file) or {}
        refs_map = ev.get("cross_file_refs") or {}
        callee_sym = str(callee_item.get("_enclosing_qname") or "")
        callee_short = callee_sym.split("::")[-1].split(".")[-1] if callee_sym else ""

        for sym_qname, ref_list in refs_map.items():
            ref_short = sym_qname.split("::")[-1].split(".")[-1]
            # 若 callee 告警位于某符号内，优先要求引用就是该符号（或跨文件合成器显式指出）
            if callee_short and ref_short != callee_short and not is_cross_synth:
                continue
            for ref in ref_list or []:
                if str(ref.get("file", "")) != caller_file:
                    continue
                ref_line = int(ref.get("line", 0) or 0)
                caller_line = int(caller_item.get("line", 0) or 0)
                caller_enc = str(caller_item.get("_enclosing_qname") or "")
                ref_enc = str(ref.get("enclosing_symbol") or "")
                if abs(ref_line - caller_line) <= 15 or (caller_enc and caller_enc == ref_enc):
                    return True
        return False

    return _calls(a, b) or _calls(b, a)


def build_structural_buckets(
    candidates: list[dict[str, Any]],
    file_evidence: dict[str, dict[str, Any]],
    line_proximity: int = 5,
) -> list[list[int]]:
    """
    第一级分桶：将同一文件同一 AST 函数内、同文件行距 <= 5、或跨文件直接调用边的候选归为同一结构桶。
    """
    n = len(candidates)
    if n == 0:
        return []

    # 预标注每条告警所属的最内层 AST 函数
    for item in candidates:
        fp = str(item.get("file", ""))
        ev = file_evidence.get(fp) or {}
        all_syms = ev.get("all_symbols") or ev.get("touched_symbols") or []
        fn_sym = resolve_enclosing_function(int(item.get("line", 1) or 1), all_syms)
        item["_enclosing_qname"] = str(fn_sym["qualified_name"]) if fn_sym else ""

    uf = _UnionFind(n)
    for i in range(n):
        ci = candidates[i]
        fi = str(ci.get("file", ""))
        li = int(ci.get("line", 1) or 1)
        qi = str(ci.get("_enclosing_qname") or "")
        for j in range(i + 1, n):
            cj = candidates[j]
            fj = str(cj.get("file", ""))
            lj = int(cj.get("line", 1) or 1)
            qj = str(cj.get("_enclosing_qname") or "")
            if fi == fj:
                if (qi and qi == qj) or abs(li - lj) <= line_proximity:
                    uf.union(i, j)
            else:
                if _are_cross_file_call_linked(ci, cj, file_evidence):
                    uf.union(i, j)

    groups_map: dict[int, list[int]] = {}
    for idx in range(n):
        root = uf.find(idx)
        groups_map.setdefault(root, []).append(idx)
    return list(groups_map.values())


def _deterministic_subcluster_bucket(
    bucket_indices: list[int],
    candidates: list[dict[str, Any]],
) -> list[list[int]]:
    """
    确定性根因细分：在同一结构桶内，合并指向同一根因的多源/跨文件告警，同时保留相互独立的不同根因。
    """
    m = len(bucket_indices)
    if m <= 1:
        return [bucket_indices]

    uf = _UnionFind(m)
    concepts = [_extract_concepts(candidates[idx]) for idx in bucket_indices]
    tokens = [_extract_code_tokens(candidates[idx]) for idx in bucket_indices]

    for a in range(m):
        ca = candidates[bucket_indices[a]]
        for b in range(a + 1, m):
            cb = candidates[bucket_indices[b]]
            same_file = ca.get("file") == cb.get("file")
            close_line = abs(int(ca.get("line", 1)) - int(cb.get("line", 1))) <= 2
            diff_source = (
                ca.get("source") != cb.get("source")
                or ca.get("hunter_model") != cb.get("hunter_model")
            )

            # 护栏 0：同一节点且同一模型在单次输出中刻意拆分的非同位置（行距 > 2）告警，
            # 视为模型明确识别出的独立问题，禁止确定性盲目吞并。
            if not diff_source and same_file and not close_line:
                continue

            shared_concepts = concepts[a] & concepts[b]

            # 情况 1：双方均命中明确根因概念
            if concepts[a] and concepts[b]:
                # 精确同概念集（涵盖同文件不同模型与跨文件定义处+调用处同根因） -> 合并
                if concepts[a] == concepts[b]:
                    uf.union(a, b)
                    continue
                # 不同来源在同一文件同一位置 (±2 行) 对同一核心概念的复合表述 -> 合并
                if shared_concepts and same_file and close_line and diff_source:
                    uf.union(a, b)
                    continue
                # 其余（包括互不重叠概念，或不同行上的子集/多概念混合）绝不通过 issubset 传递误并！
                continue

            # 情况 2：同文件极近行（<= 2 行）且同 category 且来自不同来源（如双 Hunter 或 Static + Hunter）
            if same_file and close_line and ca.get("category") == cb.get("category") and diff_source:
                uf.union(a, b)
                continue

            # 情况 3：跨来源且词汇高度重合（Jaccard >= 0.45，避免同函数仅因共享 3 个变量名而误并独立缺陷）
            if diff_source:
                inter = tokens[a] & tokens[b]
                union_sz = len(tokens[a] | tokens[b])
                jaccard = (len(inter) / union_sz) if union_sz else 0.0
                if jaccard >= 0.45:
                    uf.union(a, b)

    sub_map: dict[int, list[int]] = {}
    for pos, orig_idx in enumerate(bucket_indices):
        r = uf.find(pos)
        sub_map.setdefault(r, []).append(orig_idx)
    return list(sub_map.values())


def _parse_cluster_json(text: str | None) -> dict[str, Any]:
    if not text:
        return {}
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        s, e = cleaned.find("{"), cleaned.rfind("}")
        if s != -1 and e != -1 and e > s:
            cleaned = cleaned[s : e + 1]
    try:
        data = json.loads(cleaned)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


async def _llm_subcluster_buckets(
    multi_buckets: list[list[int]],
    candidates: list[dict[str, Any]],
    router: ModelRouter,
    tracer: ReviewTracer | None = None,
) -> list[list[int]]:
    """
    单次批量调用轻量模型对所有多候选结构桶做根因语义聚类；
    任何异常或遗漏自动回退确定性细分，保证 100% 完备且不丢告警。
    """
    payload_buckets = []
    for b_id, indices in enumerate(multi_buckets):
        payload_buckets.append(
            {
                "bucket_id": b_id,
                "items": [
                    {
                        "id": idx,
                        "file": candidates[idx].get("file"),
                        "line": candidates[idx].get("line"),
                        "category": candidates[idx].get("category"),
                        "source": candidates[idx].get("source", "hunter"),
                        "message": str(candidates[idx].get("message", ""))[:140],
                    }
                    for idx in indices
                ],
            }
        )

    prompt = (
        "你是代码审查【跨模型语义去重器】。以下每个 bucket 包含落在同一函数或跨文件直接调用链上的多条候选告警。\n"
        "请判断每个 bucket 内的条目哪些指向**完全相同的根本原因**（修复同一处根因即可同时消除，例如不同模型对同一漏洞的重复报告，或在函数定义处与调用处对同一缺陷的重复报告），将它们归入同一子数组；\n"
        "若同一函数内存在**相互独立的不同缺陷**（例如：缺少超时 vs 异常吞吐、并发竞态 vs 负数未校验），必须保持在各自独立的子数组中，严禁合并不同根因！\n"
        '严格返回 JSON 对象：{"clusters": [{"bucket_id": 0, "groups": [[0, 1], [2]]}]}\n\n'
        f"```json\n{json.dumps(payload_buckets, ensure_ascii=False, indent=2)}\n```"
    )

    try:
        res = await router.chat(
            role="critic_primary",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.0,
            span_name="semantic_cluster_dedup_llm",
            span_kind="critic",
            span_meta={"buckets": len(multi_buckets)},
            tracer=tracer,
        )
        parsed = _parse_cluster_json(res.response.choices[0].message.content)
        raw_clusters = {
            int(c["bucket_id"]): c.get("groups", [])
            for c in parsed.get("clusters", [])
            if isinstance(c, dict) and "bucket_id" in c
        }
    except Exception:
        raw_clusters = {}

    final_groups: list[list[int]] = []
    for b_id, indices in enumerate(multi_buckets):
        valid_set = set(indices)
        llm_groups = raw_clusters.get(b_id)
        if not isinstance(llm_groups, list) or not llm_groups:
            final_groups.extend(_deterministic_subcluster_bucket(indices, candidates))
            continue

        seen: set[int] = set()
        accepted: list[list[int]] = []
        for g in llm_groups:
            if not isinstance(g, list):
                continue
            clean_g = [int(x) for x in g if isinstance(x, int) and x in valid_set and x not in seen]
            if clean_g:
                seen.update(clean_g)
                accepted.append(clean_g)

        # 补齐任何被模型遗漏的 ID
        for leftover in indices:
            if leftover not in seen:
                accepted.append([leftover])
        final_groups.extend(accepted)

    return final_groups


def _merge_cluster_items(
    group_indices: list[int],
    candidates: list[dict[str, Any]],
    l2_dual_hunter_files: set[str],
    file_evidence: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    将指向同一根因的多条候选融合为 1 条主告警，并返回 (merged_item, absorbed_duplicates)。
    """
    items = [candidates[i] for i in group_indices]

    # 代表项选择优先级：
    # 1) 若跨文件合并（定义处 + 调用处），优先保留被调用定义处（根因所在文件）而非外层调用处；
    # 2) LLM 深度告警描述通常比纯静态规则号更丰富，优先取高严重度 + 非纯静态模板描述为主体，同时融合静态证据；
    files_in_group = {str(it.get("file", "")) for it in items}
    callee_files: set[str] = set()
    if len(files_in_group) > 1:
        for fp in files_in_group:
            refs_map = (file_evidence.get(fp) or {}).get("cross_file_refs") or {}
            for ref_list in refs_map.values():
                if any(str(r.get("file", "")) in files_in_group for r in (ref_list or [])):
                    callee_files.add(fp)

    def _anchor_score(it: dict[str, Any]) -> tuple[int, int, int, float]:
        in_callee = 1 if (not callee_files or str(it.get("file", "")) in callee_files) else 0
        non_static_msg = 0 if it.get("source") == "static_preflight" else 1
        sev_r = SEVERITY_RANK.get(str(it.get("severity", "medium")), 2)
        conf = float(it.get("confidence", 0.8) or 0.8)
        return (in_callee, sev_r, non_static_msg, conf)

    ordered = sorted(items, key=_anchor_score, reverse=True)
    primary = dict(ordered[0])
    absorbed = ordered[1:]

    # 聚合来源、模型家族与证据链
    sources: list[str] = []
    agreed_models: list[str] = []
    distinct_backing_units: set[str] = set()
    evidences: list[str] = []

    max_sev = max((str(it.get("severity", "medium")) for it in items), key=lambda s: SEVERITY_RANK.get(s, 2))
    max_tier = max((str(it.get("tier", "non_blocking")) for it in items), key=lambda t: TIER_RANK.get(t, 2))
    max_conf = max(float(it.get("confidence", 0.8) or 0.8) for it in items)
    blocking_sec = any(bool(it.get("blocking_security")) for it in items)
    is_deterministic = any(bool(it.get("deterministic")) for it in items)

    # 若安全专审参与合并或任一成员标记为 security，保留安全属性与阻断标记
    has_security = any(it.get("category") == "security" for it in items)
    final_category = "security" if (blocking_sec or (has_security and primary.get("category") == "security")) else primary.get("category", "logic")

    for it in ordered:
        src = str(it.get("source") or "hunter_primary")
        if src not in sources:
            sources.append(src)

        if it.get("deterministic"):
            tag = f"static:{it.get('tool', 'scanner')}"
            if tag not in agreed_models:
                agreed_models.append(tag)
            distinct_backing_units.add("deterministic_static")
        else:
            m_name = str(it.get("hunter_model") or src)
            m_prov = str(it.get("hunter_provider") or m_name)
            if m_name not in agreed_models:
                agreed_models.append(m_name)
            # 按真实底层模型身份 (provider + model) 计数独立支撑单元，防止同一模型在多个节点自证伪装共识
            distinct_backing_units.add(f"llm:{m_prov}:{m_name}")

        ev_txt = str(it.get("evidence") or "").strip()
        if ev_txt and ev_txt not in evidences:
            evidences.append(ev_txt)

    # 跨文件合并时在证据链中记录受影响的关联调用方位置
    cross_locs = [
        f"{it.get('file')}:{it.get('line')}"
        for it in absorbed
        if it.get("file") != primary.get("file")
    ]
    if cross_locs:
        evidences.append(f"关联跨文件调用点: {', '.join(dict.fromkeys(cross_locs))}")

    ensemble_consensus = len(distinct_backing_units) >= 2
    if ensemble_consensus:
        max_conf = min(0.99, round(max_conf + 0.04, 3))

    primary_file = str(primary.get("file", ""))
    is_cross_file = any(bool(it.get("cross_file")) for it in items) or len(files_in_group) > 1
    merged_related: list[str] = []
    for f_cand in sorted(files_in_group - {primary_file}):
        if f_cand and f_cand not in merged_related:
            merged_related.append(f_cand)
    for it in items:
        for rf in it.get("related_files") or []:
            rf_str = str(rf or "").strip()
            if rf_str and rf_str != primary_file and rf_str not in merged_related:
                merged_related.append(rf_str)

    in_dual_hunter_file = primary_file in l2_dual_hunter_files
    # 防误报爆炸核心标记：在 L2 双异构猎手文件上，若仅被单个 Hunter 独报（无第二模型或静态工具佐证），标记 solo_hunter=True
    solo_hunter = bool(in_dual_hunter_file and not ensemble_consensus and not is_deterministic)

    primary.pop("_enclosing_qname", None)
    merged = {
        **primary,
        "category": final_category,
        "severity": max_sev,
        "tier": max_tier,
        "confidence": max_conf,
        "evidence": " | ".join(evidences)[:360],
        "sources": sources,
        "agreed_by": list(agreed_models),
        "agreed_by_hunters": agreed_models,
        "ensemble_consensus": ensemble_consensus,
        "solo_hunter": solo_hunter,
        "deterministic": is_deterministic,
        "cross_file": is_cross_file,
    }
    if merged_related:
        merged["related_files"] = merged_related[:8]
    if blocking_sec:
        merged["blocking_security"] = True

    dropped_dups = [
        {
            **{k: v for k, v in dup.items() if k != "_enclosing_qname"},
            "drop_reason": f"语义聚类合并至 {merged['file']}:{merged['line']} (sources={sources})",
        }
        for dup in absorbed
    ]
    return merged, dropped_dups


async def cluster_and_deduplicate_findings(
    raw_findings: list[dict[str, Any]],
    file_evidence: dict[str, dict[str, Any]],
    l2_dual_hunter_files: set[str],
    confidence_threshold: float,
    router: ModelRouter,
    enable_llm_clustering: bool = True,
    tracer: ReviewTracer | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    执行 L1 基础阈值过滤 + 两级结构/跨文件分桶 + 语义聚类合并。
    返回 `(clustered_candidates, dropped_findings)`。
    """
    filtered: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for item in raw_findings:
        if item.get("category") == "style" or float(item.get("confidence", 0) or 0) < confidence_threshold:
            dropped.append({**item, "drop_reason": "L1规则: 低置信度或纯风格噪声"})
            continue
        filtered.append(dict(item))

    if not filtered:
        return [], dropped

    buckets = build_structural_buckets(filtered, file_evidence, line_proximity=5)
    single_groups: list[list[int]] = []
    multi_buckets_for_llm: list[list[int]] = []
    det_groups: list[list[int]] = []

    use_llm = (
        enable_llm_clustering
        and not (router.use_mock and router._client_factory is None)
    )

    for b in buckets:
        if len(b) == 1:
            single_groups.append(b)
        elif not use_llm:
            det_groups.extend(_deterministic_subcluster_bucket(b, filtered))
        else:
            # 仅当桶内无同源拆分（每个来源至多 1 条）且所有条目精确命中同一非空确定概念集时，才免调 LLM 聚类
            source_keys = {(filtered[i].get("source"), filtered[i].get("hunter_model")) for i in b}
            concept_sets = [_extract_concepts(filtered[i]) for i in b]
            all_exact_same_concept = bool(concept_sets[0]) and all(cs == concept_sets[0] for cs in concept_sets)
            if len(source_keys) == len(b) and all_exact_same_concept:
                pre_sub = _deterministic_subcluster_bucket(b, filtered)
                if len(pre_sub) == 1:
                    det_groups.extend(pre_sub)
                    continue
            multi_buckets_for_llm.append(b)

    llm_groups: list[list[int]] = []
    if multi_buckets_for_llm:
        llm_groups = await _llm_subcluster_buckets(
            multi_buckets=multi_buckets_for_llm,
            candidates=filtered,
            router=router,
            tracer=tracer,
        )

    all_root_cause_groups = single_groups + det_groups + llm_groups
    clustered: list[dict[str, Any]] = []

    for grp in all_root_cause_groups:
        merged_item, absorbed_dups = _merge_cluster_items(
            group_indices=grp,
            candidates=filtered,
            l2_dual_hunter_files=l2_dual_hunter_files,
            file_evidence=file_evidence,
        )
        clustered.append(merged_item)
        dropped.extend(absorbed_dups)

    clustered.sort(key=lambda x: (str(x.get("file", "")), int(x.get("line", 0) or 0)))
    return clustered, dropped
