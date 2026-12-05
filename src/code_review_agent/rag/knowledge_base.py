"""
混合检索代码规范、历史 Bug 与误报负样本知识库（Hybrid RAG: BM25 + Dense Vector + RRF Fusion）

工程特性：
1. 零外部向量库依赖，开箱即用、可复现（支持后续平滑替换 Qdrant/Milvus）；
2. 代码感知分词器：拆解 snake_case / camelCase 标识符 + 中文二元词组（bigram），兼顾代码关键词与中文规范语义；
3. 双路召回 + RRF 融合：
   - 稀疏召回：Okapi BM25（精准命中专有函数名/错误类型/术语）
   - 稠密召回：256 维字符 n-gram + token 哈希 TF-IDF 余弦向量（捕捉局部词形与近似表达）
   - 融合重排：Reciprocal Rank Fusion (RRF) + 最低相关性门限过滤，防止无关知识污染 Prompt
4. Phase 4.1.2 正/负样本双索引隔离：
   - 正向知识库（`backend_standards.md` / `historical_bugs.md`）注入 Hunter 辅助召回；
   - 负样本抑制库（`false_positive_patterns.md`）独立索引并按候选告警特征检索注入 Critic，
     结合安全前置条件（`guard_signals` vs `unsafe_counter_signals`）精准抑制同类误报而不误伤真实裸奔漏洞。
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VECTOR_DIM = 256
RRF_K = 60
NEGATIVE_FILE_PREFIXES: tuple[str, ...] = ("false_positive", "negative_")
FP_META_COMMENT_RE = re.compile(r"<!--\s*cra-fp-meta:\s*(\{.*?\})\s*-->", re.DOTALL)


@dataclass(frozen=True)
class KnowledgeChunk:
    chunk_id: str
    source: str
    title: str
    content: str


@dataclass(frozen=True)
class RetrievedChunk:
    chunk: KnowledgeChunk
    rrf_score: float
    bm25_score: float
    vector_score: float


@dataclass(frozen=True)
class NegativePatternChunk:
    chunk_id: str
    source: str
    title: str
    content: str
    pattern_id: str = ""
    category: str = ""
    root_cause: str = ""
    guard_signals: tuple[str, ...] = ()
    unsafe_counter_signals: tuple[str, ...] = ()


@dataclass(frozen=True)
class RetrievedNegativePattern:
    pattern: NegativePatternChunk
    rrf_score: float
    bm25_score: float
    vector_score: float
    matched_root_cause: bool = False


def _tokenize(text: str) -> list[str]:
    """面向中英混合 + 代码标识符的分词器。"""
    tokens: list[str] = []
    # 1. 英文与代码标识符（拆 camelCase 和 snake_case）
    for raw in re.findall(r"[A-Za-z][A-Za-z0-9_]*", text):
        lower_full = raw.lower()
        tokens.append(lower_full)
        # 拆 snake_case 与 camelCase 子词
        parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|\d+", raw)
        for p in parts:
            lp = p.lower()
            if len(lp) >= 2 and lp != lower_full:
                tokens.append(lp)

    # 2. 中文字符 bigram（适合无外部 jieba 依赖的精准中文检索）
    for seg in re.findall(r"[\u4e00-\u9fff]+", text):
        if len(seg) == 1:
            tokens.append(seg)
        else:
            for i in range(len(seg) - 1):
                tokens.append(seg[i : i + 2])
    return tokens


def _hash_bucket(feature: str, dim: int = VECTOR_DIM) -> int:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=4).digest()
    return int.from_bytes(digest, "big") % dim


def _cosine_sim(v1: list[float], v2: list[float]) -> float:
    return sum(a * b for a, b in zip(v1, v2))


def _is_negative_kb_file(path: Path) -> bool:
    stem_low = path.stem.lower()
    return any(stem_low.startswith(pref) for pref in NEGATIVE_FILE_PREFIXES)


def _parse_negative_sections_from_text(
    text: str,
    *,
    source_name: str = "false_positive_patterns.md",
    stem: str = "false_positive_patterns",
) -> list[NegativePatternChunk]:
    if not text.strip():
        return []
    sections = re.split(r"(?m)^##\s+", text)
    items: list[NegativePatternChunk] = []
    for idx, sec in enumerate(sections[1:], start=1):
        lines = sec.strip().splitlines()
        if not lines:
            continue
        title = lines[0].strip()
        raw_body = "\n".join(lines[1:]).strip()
        if not raw_body:
            continue

        meta: dict[str, Any] = {}
        m_meta = FP_META_COMMENT_RE.search(raw_body)
        if m_meta:
            try:
                parsed = json.loads(m_meta.group(1))
                if isinstance(parsed, dict):
                    meta = parsed
            except json.JSONDecodeError:
                meta = {}
        clean_body = FP_META_COMMENT_RE.sub("", raw_body).strip()
        if not clean_body:
            continue

        pid = str(meta.get("pattern_id") or f"{stem}#{idx}").strip()
        guards = tuple(str(g).strip().lower() for g in (meta.get("guard_signals") or []) if str(g).strip())
        counters = tuple(
            str(c).strip().lower() for c in (meta.get("unsafe_counter_signals") or []) if str(c).strip()
        )
        items.append(
            NegativePatternChunk(
                chunk_id=f"{stem}#{idx}",
                source=source_name,
                title=title,
                content=clean_body,
                pattern_id=pid,
                category=str(meta.get("category") or "").strip().lower(),
                root_cause=str(meta.get("root_cause") or "").strip().lower(),
                guard_signals=guards,
                unsafe_counter_signals=counters,
            )
        )
    return items


def _parse_negative_sections_from_markdown(md_file: Path) -> list[NegativePatternChunk]:
    if not md_file.is_file():
        return []
    text = md_file.read_text(encoding="utf-8", errors="replace")
    return _parse_negative_sections_from_text(text, source_name=md_file.name, stem=md_file.stem)


def _read_local_repo_fp_text(repo_root: Path, trusted_git_ref: str | None) -> str:
    """读取目标仓库内自定义 `.code-review/false_positive_patterns.md`（PR 审查时强制从受信任基准引用读取）。"""
    rel_fp = ".code-review/false_positive_patterns.md"
    if trusted_git_ref is not None:
        clean_ref = str(trusted_git_ref).strip()
    else:
        clean_ref = ""

    if clean_ref and clean_ref.upper() not in ("WORKTREE", "STAGED") and (repo_root / ".git").exists():
        if clean_ref.startswith("-"):
            return ""
        try:
            ls_proc = subprocess.run(
                ["git", "ls-tree", "-z", clean_ref, "--", rel_fp],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if ls_proc.returncode != 0 or not ls_proc.stdout:
                return ""
            entry = ls_proc.stdout.split("\0")[0]
            if "\t" not in entry:
                return ""
            meta_fields = entry.split("\t", 1)[0].split()
            if len(meta_fields) < 3 or meta_fields[0] not in ("100644", "100755") or meta_fields[1] != "blob":
                return ""
            show_proc = subprocess.run(
                ["git", "show", f"{clean_ref}:{rel_fp}"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            return show_proc.stdout if show_proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    local_fp = repo_root / ".code-review" / "false_positive_patterns.md"
    try:
        if local_fp.exists() and local_fp.is_file() and local_fp.resolve().is_relative_to(repo_root):
            return local_fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return ""


class _HybridSubIndex:
    """内部通用 BM25 + 256 维哈希 TF-IDF 稠密向量检索核（供正样本与负样本各自独立计算 IDF 与排序）。"""

    def __init__(self, texts: list[str]) -> None:
        self.n_docs = len(texts)
        self.chunk_tokens: list[list[str]] = []
        self.doc_freqs: Counter[str] = Counter()
        self.avg_doc_len: float = 0.0
        self.chunk_vectors: list[list[float]] = []

        if not texts:
            return

        for txt in texts:
            toks = _tokenize(txt)
            self.chunk_tokens.append(toks)
            for unique_tok in set(toks):
                self.doc_freqs[unique_tok] += 1
        self.avg_doc_len = sum(len(t) for t in self.chunk_tokens) / len(self.chunk_tokens)
        for toks in self.chunk_tokens:
            self.chunk_vectors.append(self.embed_tokens(toks))

    def idf(self, term: str) -> float:
        df = self.doc_freqs.get(term, 0)
        return math.log((self.n_docs - df + 0.5) / (df + 0.5) + 1.0)

    def embed_tokens(self, tokens: list[str]) -> list[float]:
        vec = [0.0] * VECTOR_DIM
        counts = Counter(tokens)
        for tok, tf in counts.items():
            weight = (1.0 + math.log(tf)) * self.idf(tok)
            vec[_hash_bucket(f"t:{tok}")] += weight
            if len(tok) >= 3:
                for i in range(len(tok) - 2):
                    vec[_hash_bucket(f"g:{tok[i : i + 3]}")] += weight * 0.35
        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0:
            vec = [x / norm for x in vec]
        return vec

    def bm25_scores(self, query_tokens: list[str], k1: float = 1.5, b: float = 0.75) -> list[float]:
        scores: list[float] = []
        unique_q = set(query_tokens)
        for doc_toks in self.chunk_tokens:
            tf_map = Counter(doc_toks)
            doc_len = len(doc_toks) or 1
            score = 0.0
            for q in unique_q:
                tf = tf_map.get(q, 0)
                if tf == 0:
                    continue
                term_idf = self.idf(q)
                denom = tf + k1 * (1.0 - b + b * doc_len / max(self.avg_doc_len, 1.0))
                score += term_idf * (tf * (k1 + 1.0)) / denom
            scores.append(score)
        return scores

    def score_all(self, query: str) -> list[tuple[int, float, float, float]]:
        if self.n_docs == 0 or not query.strip():
            return []
        q_tokens = _tokenize(query)
        if not q_tokens:
            return []

        bm25 = self.bm25_scores(q_tokens)
        q_vec = self.embed_tokens(q_tokens)
        vec_sims = [_cosine_sim(q_vec, dv) for dv in self.chunk_vectors]

        bm25_order = sorted(range(self.n_docs), key=lambda i: bm25[i], reverse=True)
        vec_order = sorted(range(self.n_docs), key=lambda i: vec_sims[i], reverse=True)
        bm25_rank = {doc_idx: rank + 1 for rank, doc_idx in enumerate(bm25_order)}
        vec_rank = {doc_idx: rank + 1 for rank, doc_idx in enumerate(vec_order)}

        out: list[tuple[int, float, float, float]] = []
        for idx in range(self.n_docs):
            rrf = (1.0 / (RRF_K + bm25_rank[idx])) + (1.0 / (RRF_K + vec_rank[idx]))
            out.append((idx, rrf, bm25[idx], vec_sims[idx]))
        return out


class HybridKnowledgeBase:
    """加载 knowledge_base/*.md 并提供正向规范检索（Hunter）与误报负样本抑制检索（Critic）。"""

    def __init__(
        self,
        kb_dir: Path,
        *,
        extra_negative_files: list[Path] | None = None,
    ) -> None:
        self.kb_dir = kb_dir
        self._extra_negative_files = list(extra_negative_files or [])
        self.chunks: list[KnowledgeChunk] = []
        self.negative_chunks: list[NegativePatternChunk] = []
        self._pos_index = _HybridSubIndex([])
        self._neg_index = _HybridSubIndex([])
        self._repo_neg_cache: dict[tuple[str, str], tuple[list[NegativePatternChunk], _HybridSubIndex]] = {}

        self._load_and_index()

    def reload(self) -> None:
        """热重载知识库（供 Phase 4 反馈飞轮更新 Markdown 后即时刷新内存索引）。"""
        self.chunks.clear()
        self.negative_chunks.clear()
        self._repo_neg_cache.clear()
        self._load_and_index()

    def _load_and_index(self) -> None:
        if self.kb_dir.is_dir():
            for md_file in sorted(self.kb_dir.glob("*.md")):
                if _is_negative_kb_file(md_file):
                    self.negative_chunks.extend(_parse_negative_sections_from_markdown(md_file))
                    continue

                text = md_file.read_text(encoding="utf-8", errors="replace")
                sections = re.split(r"(?m)^##\s+", text)
                for idx, sec in enumerate(sections[1:], start=1):
                    lines = sec.strip().splitlines()
                    if not lines:
                        continue
                    title = lines[0].strip()
                    body = "\n".join(lines[1:]).strip()
                    if not body:
                        continue
                    self.chunks.append(
                        KnowledgeChunk(
                            chunk_id=f"{md_file.stem}#{idx}",
                            source=md_file.name,
                            title=title,
                            content=body,
                        )
                    )

        for extra_neg in self._extra_negative_files:
            if extra_neg.is_file():
                self.negative_chunks.extend(_parse_negative_sections_from_markdown(extra_neg))

        self._pos_index = _HybridSubIndex([f"{c.title}\n{c.content}" for c in self.chunks])
        self._neg_index = _HybridSubIndex(
            [
                f"{n.title}\n{n.category} {n.root_cause} {' '.join(n.guard_signals)}\n{n.content}"
                for n in self.negative_chunks
            ]
        )

    def search(
        self,
        query: str,
        top_k: int = 3,
        min_bm25: float = 0.5,
        min_vec: float = 0.08,
    ) -> list[RetrievedChunk]:
        """执行正向规范与历史故障双路召回，并通过 RRF 融合排序返回 Top-K 知识片段。"""
        scored = self._pos_index.score_all(query)
        fused: list[RetrievedChunk] = []
        for idx, rrf, bm25_val, vec_val in scored:
            if bm25_val < min_bm25 and vec_val < min_vec:
                continue
            fused.append(
                RetrievedChunk(
                    chunk=self.chunks[idx],
                    rrf_score=round(rrf, 5),
                    bm25_score=round(bm25_val, 3),
                    vector_score=round(vec_val, 3),
                )
            )
        fused.sort(key=lambda r: (r.rrf_score, r.bm25_score), reverse=True)
        return fused[:top_k]

    @staticmethod
    def _build_neg_sub_index(neg_chunks: list[NegativePatternChunk]) -> _HybridSubIndex:
        return _HybridSubIndex(
            [
                f"{n.title}\n{n.category} {n.root_cause} {' '.join(n.guard_signals)}\n{n.content}"
                for n in neg_chunks
            ]
        )

    @staticmethod
    def _search_negative_with_index(
        query: str,
        neg_chunks: list[NegativePatternChunk],
        neg_index: _HybridSubIndex,
        *,
        category: str | None = None,
        root_cause: str | None = None,
        top_k: int = 3,
        min_bm25: float = 0.6,
        min_vec: float = 0.09,
    ) -> list[RetrievedNegativePattern]:
        if not neg_chunks:
            return []

        norm_cat = (category or "").strip().lower()
        norm_rc = (root_cause or "").strip().lower()
        rc_parts = {p for p in norm_rc.split("+") if p and not p.startswith(("msg:", "tok:"))}

        scored = neg_index.score_all(query)
        score_map = {idx: (rrf, bm25_val, vec_val) for idx, rrf, bm25_val, vec_val in scored}

        fused: list[RetrievedNegativePattern] = []
        for idx, pat in enumerate(neg_chunks):
            rrf, bm25_val, vec_val = score_map.get(idx, (0.0, 0.0, 0.0))
            pat_rc_parts = {p for p in pat.root_cause.split("+") if p}
            rc_hit = bool(
                (norm_rc and pat.root_cause and norm_rc == pat.root_cause)
                or (rc_parts and pat_rc_parts and (rc_parts & pat_rc_parts))
            )
            cat_conflict = bool(norm_cat and pat.category and norm_cat != pat.category and not rc_hit)
            if cat_conflict and bm25_val < 3.0:
                continue
            if not rc_hit and bm25_val < min_bm25 and vec_val < min_vec:
                continue

            boosted_rrf = rrf + (0.025 if rc_hit else 0.0) + (0.004 if (norm_cat and pat.category == norm_cat) else 0.0)
            fused.append(
                RetrievedNegativePattern(
                    pattern=pat,
                    rrf_score=round(boosted_rrf, 5),
                    bm25_score=round(bm25_val, 3),
                    vector_score=round(vec_val, 3),
                    matched_root_cause=rc_hit,
                )
            )

        fused.sort(key=lambda r: (1 if r.matched_root_cause else 0, r.rrf_score, r.bm25_score), reverse=True)
        return fused[:top_k]

    def search_negative_examples(
        self,
        query: str,
        *,
        category: str | None = None,
        root_cause: str | None = None,
        top_k: int = 3,
        min_bm25: float = 0.6,
        min_vec: float = 0.09,
    ) -> list[RetrievedNegativePattern]:
        """
        Phase 4.1.2：面向 Critic 的误报负样本混合检索。
        支持结合候选告警的 `category` 与 `normalized_root_cause` 精准提权匹配高频误报模式。
        """
        return self._search_negative_with_index(
            query,
            self.negative_chunks,
            self._neg_index,
            category=category,
            root_cause=root_cause,
            top_k=top_k,
            min_bm25=min_bm25,
            min_vec=min_vec,
        )

    def match_negative_examples_for_candidates(
        self,
        candidates: list[dict[str, Any]],
        file_diffs: dict[str, str] | None = None,
        *,
        repo_path: str | Path | None = None,
        trusted_git_ref: str | None = None,
        top_k_per_candidate: int = 2,
        max_total_patterns: int = 5,
    ) -> list[RetrievedNegativePattern]:
        """为一批进入 Verifier 的候选告警去重召回最相关的负样本抑制规则（兼顾仓内自定义 `.code-review/false_positive_patterns.md`）。"""
        active_neg_chunks = self.negative_chunks
        active_neg_index = self._neg_index

        if repo_path:
            try:
                repo_root = Path(repo_path).expanduser().resolve()
                if repo_root.is_dir():
                    local_fp_text = _read_local_repo_fp_text(repo_root, trusted_git_ref)
                    if local_fp_text.strip():
                        fp_sha = hashlib.sha256(local_fp_text.encode("utf-8")).hexdigest()
                        cache_key = (str(repo_root), fp_sha)
                        cached_pair = self._repo_neg_cache.get(cache_key)
                        if cached_pair is not None:
                            active_neg_chunks, active_neg_index = cached_pair
                        else:
                            repo_neg_chunks = _parse_negative_sections_from_text(
                                local_fp_text,
                                source_name=".code-review/false_positive_patterns.md",
                                stem="repo_false_positive_patterns",
                            )
                            if repo_neg_chunks:
                                active_neg_chunks = [*self.negative_chunks, *repo_neg_chunks]
                                active_neg_index = self._build_neg_sub_index(active_neg_chunks)
                            self._repo_neg_cache[cache_key] = (active_neg_chunks, active_neg_index)
            except OSError:
                pass

        if not active_neg_chunks or not candidates:
            return []

        diffs = file_diffs or {}
        by_pid: dict[str, RetrievedNegativePattern] = {}
        for cand in candidates:
            fp = str(cand.get("file") or "")
            cat = str(cand.get("category") or "")
            rc = str(cand.get("normalized_root_cause") or "")
            diff_clip = (diffs.get(fp) or "")[:800]
            q = f"{fp} {cat} {rc}\n{cand.get('message', '')}\n{cand.get('evidence', '')}\n{diff_clip}"
            hits = self._search_negative_with_index(
                q,
                active_neg_chunks,
                active_neg_index,
                category=cat,
                root_cause=rc,
                top_k=top_k_per_candidate,
            )
            for h in hits:
                pid = h.pattern.pattern_id or h.pattern.chunk_id
                prev = by_pid.get(pid)
                if prev is None or (h.matched_root_cause, h.rrf_score) > (prev.matched_root_cause, prev.rrf_score):
                    by_pid[pid] = h

        merged = sorted(
            by_pid.values(),
            key=lambda r: (1 if r.matched_root_cause else 0, r.rrf_score, r.bm25_score),
            reverse=True,
        )
        return merged[:max_total_patterns]


def format_negative_examples_for_critic(matches: list[RetrievedNegativePattern]) -> str:
    """将召回的负样本格式化为注入 Mode A / Mode B / Tie-breaker Critic 的防误报指引块。"""
    if not matches:
        return ""
    lines = [
        "### 团队已确认高频误报负样本库（Negative Examples — Phase 4 组织记忆）",
        "注意：**仅当待核验告警命中某条误报模式、且当前代码或跨文件调用链确实满足其「安全前置条件」时**，判 `verdict='drop'` 并引用该模式 ID；若代码中安全前置防御缺失（确属真实裸奔漏洞），必须保留 `verdict='keep'`！",
        "",
    ]
    for m in matches:
        p = m.pattern
        guard_hint = f" | 必需安全前置信号: `{', '.join(p.guard_signals)}`" if p.guard_signals else ""
        lines.append(f"- **[{p.pattern_id}] {p.title}**（来源: `{p.source}`{guard_hint}）")
        for body_ln in p.content.splitlines():
            if body_ln.strip():
                lines.append(f"  {body_ln.strip()}")
    return "\n".join(lines)


def evaluate_negative_pattern_suppression(
    candidate: dict[str, Any],
    matches: list[RetrievedNegativePattern],
    *,
    diff_text: str = "",
    hunk_context: str = "",
    cross_file_refs_text: str = "",
) -> RetrievedNegativePattern | None:
    """
    确定性负样本安全校验（用于离线 Mock Critic 模拟及高确定性已验证豁免）：
    当且仅当同时满足：
    1) 负样本与候选告警共享明确 `root_cause`（或高关键词重合）；
    2) 负样本定义了非空 `guard_signals`，且至少 1 个安全前置信号真实出现在当前代码/Diff/跨文件调用链中；
    3) 负样本定义的 `unsafe_counter_signals` 未出现在本次新增危险代码中；
    才返回命中的负样本以执行安全抑制，杜绝误杀真实漏洞。
    """
    if not matches:
        return None

    non_deleted_lines: list[str] = []
    added_lines: list[str] = []
    for ln in diff_text.splitlines():
        if ln.startswith("+++") or ln.startswith("---") or ln.startswith("@@") or ln.startswith("\\"):
            continue
        if ln.startswith("-"):
            continue
        if ln.startswith("+"):
            stripped_plus = ln[1:]
            added_lines.append(stripped_plus)
            non_deleted_lines.append(stripped_plus)
        elif ln.startswith(" "):
            non_deleted_lines.append(ln[1:])
        else:
            non_deleted_lines.append(ln)

    non_deleted_diff = "\n".join(non_deleted_lines)
    guard_ctx_low = f"{non_deleted_diff}\n{hunk_context}\n{cross_file_refs_text}\n{candidate.get('evidence', '')}".lower()
    added_low = "\n".join(added_lines).lower()
    cand_text_low = f"{candidate.get('message', '')} {candidate.get('evidence', '')}".lower()
    hazard_ctx_low = f"{added_low}\n{cand_text_low}\n{non_deleted_diff.lower()}\n{hunk_context.lower()}"

    cand_rc = str(candidate.get("normalized_root_cause") or "").strip().lower()
    cand_rc_parts = {p for p in cand_rc.split("+") if p and not p.startswith(("msg:", "tok:", "rule:"))}

    for m in matches:
        p = m.pattern
        if not p.guard_signals:
            continue
        pat_rc_parts = {x for x in p.root_cause.split("+") if x}
        if cand_rc_parts and pat_rc_parts and not cand_rc_parts.issubset(pat_rc_parts):
            # 若候选告警包含负样本未覆盖的独立附加根因（如竞态之外还含负金额漏洞），严禁整条静默吞掉
            continue
        if not m.matched_root_cause:
            # 若未显式对齐 root_cause，要求标题/正文核心词与告警高度重合且 BM25 显著命中
            if m.bm25_score < 2.2:
                continue
        has_guard = any(g in guard_ctx_low for g in p.guard_signals)
        if not has_guard:
            continue
        has_counter_hazard = any(c in hazard_ctx_low for c in p.unsafe_counter_signals)
        if has_counter_hazard:
            continue
        return m
    return None

