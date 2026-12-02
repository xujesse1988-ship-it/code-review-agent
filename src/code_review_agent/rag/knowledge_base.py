"""
混合检索代码规范与历史 Bug 知识库（Hybrid RAG: BM25 + Dense Vector + RRF Fusion）

工程特性：
1. 零外部向量库依赖，开箱即用、可复现（支持后续平滑替换 Qdrant/Milvus）；
2. 代码感知分词器：拆解 snake_case / camelCase 标识符 + 中文二元词组（bigram），兼顾代码关键词与中文规范语义；
3. 双路召回 + RRF 融合：
   - 稀疏召回：Okapi BM25（精准命中专有函数名/错误类型/术语）
   - 稠密召回：256 维字符 n-gram + token 哈希 TF-IDF 余弦向量（捕捉局部词形与近似表达）
   - 融合重排：Reciprocal Rank Fusion (RRF) + 最低相关性门限过滤，防止无关知识污染 Prompt
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

VECTOR_DIM = 256
RRF_K = 60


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


class HybridKnowledgeBase:
    """加载 knowledge_base/*.md 并提供 BM25 + 向量 + RRF 混合检索。"""

    def __init__(self, kb_dir: Path) -> None:
        self.kb_dir = kb_dir
        self.chunks: list[KnowledgeChunk] = []
        self._chunk_tokens: list[list[str]] = []
        self._doc_freqs: Counter[str] = Counter()
        self._avg_doc_len: float = 0.0
        self._chunk_vectors: list[list[float]] = []

        self._load_and_index()

    def _load_and_index(self) -> None:
        if not self.kb_dir.is_dir():
            return

        for md_file in sorted(self.kb_dir.glob("*.md")):
            text = md_file.read_text(encoding="utf-8")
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

        if not self.chunks:
            return

        # 1. 构建 BM25 倒排统计
        for chunk in self.chunks:
            toks = _tokenize(f"{chunk.title}\n{chunk.content}")
            self._chunk_tokens.append(toks)
            for unique_tok in set(toks):
                self._doc_freqs[unique_tok] += 1
        self._avg_doc_len = sum(len(t) for t in self._chunk_tokens) / len(self._chunk_tokens)

        # 2. 构建稠密特征向量（TF-IDF 加权 + 字符 3-gram 哈希投影）
        for toks in self._chunk_tokens:
            self._chunk_vectors.append(self._embed_tokens(toks))

    def _idf(self, term: str) -> float:
        n_docs = len(self.chunks)
        df = self._doc_freqs.get(term, 0)
        return math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)

    def _embed_tokens(self, tokens: list[str]) -> list[float]:
        vec = [0.0] * VECTOR_DIM
        counts = Counter(tokens)
        for tok, tf in counts.items():
            weight = (1.0 + math.log(tf)) * self._idf(tok)
            vec[_hash_bucket(f"t:{tok}")] += weight
            if len(tok) >= 3:
                for i in range(len(tok) - 2):
                    vec[_hash_bucket(f"g:{tok[i : i + 3]}")] += weight * 0.35
        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0:
            vec = [x / norm for x in vec]
        return vec

    def _bm25_scores(self, query_tokens: list[str], k1: float = 1.5, b: float = 0.75) -> list[float]:
        scores: list[float] = []
        unique_q = set(query_tokens)
        for doc_toks in self._chunk_tokens:
            tf_map = Counter(doc_toks)
            doc_len = len(doc_toks) or 1
            score = 0.0
            for q in unique_q:
                tf = tf_map.get(q, 0)
                if tf == 0:
                    continue
                idf = self._idf(q)
                denom = tf + k1 * (1.0 - b + b * doc_len / max(self._avg_doc_len, 1.0))
                score += idf * (tf * (k1 + 1.0)) / denom
            scores.append(score)
        return scores

    def search(self, query: str, top_k: int = 3, min_bm25: float = 0.5, min_vec: float = 0.08) -> list[RetrievedChunk]:
        """执行 BM25 + 向量双路召回，并通过 RRF 融合排序返回 Top-K 知识片段。"""
        if not self.chunks or not query.strip():
            return []

        q_tokens = _tokenize(query)
        if not q_tokens:
            return []

        bm25 = self._bm25_scores(q_tokens)
        q_vec = self._embed_tokens(q_tokens)
        vec_sims = [_cosine_sim(q_vec, dv) for dv in self._chunk_vectors]

        bm25_order = sorted(range(len(self.chunks)), key=lambda i: bm25[i], reverse=True)
        vec_order = sorted(range(len(self.chunks)), key=lambda i: vec_sims[i], reverse=True)

        bm25_rank = {doc_idx: rank + 1 for rank, doc_idx in enumerate(bm25_order)}
        vec_rank = {doc_idx: rank + 1 for rank, doc_idx in enumerate(vec_order)}

        fused: list[RetrievedChunk] = []
        for idx, chunk in enumerate(self.chunks):
            # 过滤两路均无明显相关性的噪声文档
            if bm25[idx] < min_bm25 and vec_sims[idx] < min_vec:
                continue
            rrf = (1.0 / (RRF_K + bm25_rank[idx])) + (1.0 / (RRF_K + vec_rank[idx]))
            fused.append(
                RetrievedChunk(
                    chunk=chunk,
                    rrf_score=round(rrf, 5),
                    bm25_score=round(bm25[idx], 3),
                    vector_score=round(vec_sims[idx], 3),
                )
            )

        fused.sort(key=lambda r: (r.rrf_score, r.bm25_score), reverse=True)
        return fused[:top_k]
