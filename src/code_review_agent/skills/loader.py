"""
渐进式披露 Skill 注册与路由引擎 + 仓库级审查规范自动发现（Phase 4.1.1）

设计思路：
1. 启动时仅解析各 Skill Markdown 文件的 YAML Frontmatter 元数据（name/description/extensions/keywords/priority），
   不将全部规范正文一次性加载进 Prompt，避免上下文膨胀与注意力稀释；
2. 审查具体文件时，根据文件后缀 + Diff 文本内容做轻量级匹配打分，按需加载 Top-K（默认 2 个）Skill 正文注入 Prompt；
3. Phase 4.1.1 组织记忆扩展：按目标仓库目录层级自动发现 `REVIEW_RULES.md` / `CLAUDE.md`，
   支持根级基线与子目录就近覆盖、符号链接越界防护、可选结构化规则（禁令/豁免/敏感路径）解析及 mtime 缓存，
   无需修改 Agent 代码即可适配不同业务仓与 Monorepo 子模块。
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT_RULE_CANDIDATES: tuple[str, ...] = (
    ".github/REVIEW_RULES.md",
    ".claude/CLAUDE.md",
    "CLAUDE.md",
    "REVIEW_RULES.md",
)
SUBDIR_RULE_FILENAMES: tuple[str, ...] = (
    "CLAUDE.md",
    "REVIEW_RULES.md",
)
_REVIEW_RELEVANT_HEADING_KEYWORDS: tuple[str, ...] = (
    "review",
    "rule",
    "security",
    "safety",
    "concurren",
    "style",
    "convention",
    "forbid",
    "prohibit",
    "ban",
    "must",
    "never",
    "architecture",
    "invariant",
    "exception",
    "exempt",
    "false positive",
    "审查",
    "规范",
    "红线",
    "禁止",
    "严禁",
    "必须",
    "安全",
    "并发",
    "架构",
    "约束",
    "豁免",
    "误报",
)


@dataclass(frozen=True)
class SkillMeta:
    name: str
    description: str
    extensions: tuple[str, ...]
    keywords: tuple[str, ...]
    priority: int
    path: Path


@dataclass(frozen=True)
class MatchedSkill:
    meta: SkillMeta
    score: float
    matched_keywords: tuple[str, ...]
    body: str


@dataclass(frozen=True)
class RepoRuleDoc:
    rel_path: str
    depth: int  # 0 表示仓库根目录，>0 表示子目录层级（越大越贴近目标文件）
    kind: str  # "review_rules" | "claude_md"
    body: str
    forbidden_patterns: tuple[dict[str, Any], ...] = ()
    exempt_patterns: tuple[dict[str, Any], ...] = ()
    sensitive_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoReviewRulesBundle:
    """目标仓库按目录层级聚合后的审查规范包。"""

    loaded_files: tuple[str, ...] = ()
    prompt_context: str = ""
    forbidden_patterns: tuple[dict[str, Any], ...] = ()
    exempt_patterns: tuple[dict[str, Any], ...] = ()
    sensitive_paths: tuple[str, ...] = ()

    @property
    def has_rules(self) -> bool:
        return bool(self.loaded_files and (self.prompt_context or self.forbidden_patterns or self.exempt_patterns))


_REPO_DOC_CACHE: dict[tuple[Any, ...], RepoRuleDoc] = {}


def _should_use_git_ref(repo_root: Path, git_ref: str | None) -> str | None:
    if git_ref is None:
        return None
    clean_ref = str(git_ref).strip()
    if not clean_ref or clean_ref.upper() in ("WORKTREE", "STAGED"):
        return None
    if not (repo_root / ".git").exists():
        return None
    return clean_ref


def _extract_relevant_claude_md_excerpt(body: str, max_chars: int) -> str:
    """当根级 CLAUDE.md 过长（含大量构建/发布命令）时，优先提取与代码审查/架构红线相关的章节。"""
    cleaned = body.strip()
    if len(cleaned) <= max_chars:
        return cleaned

    sections = re.split(r"(?m)^(#{1,3}\s+.+)$", cleaned)
    if len(sections) <= 1:
        return cleaned[:max_chars].rstrip() + "\n... [已按预算截断]"

    preamble = sections[0].strip()
    prioritized: list[str] = []
    others: list[str] = []
    for idx in range(1, len(sections), 2):
        heading = sections[idx].strip()
        sec_body = sections[idx + 1].strip() if idx + 1 < len(sections) else ""
        block = f"{heading}\n{sec_body}".strip()
        h_low = heading.lower()
        if any(kw in h_low for kw in _REVIEW_RELEVANT_HEADING_KEYWORDS):
            prioritized.append(block)
        else:
            others.append(block)

    ordered = prioritized + ([preamble] if preamble else []) + others
    collected: list[str] = []
    used = 0
    for blk in ordered:
        if not blk:
            continue
        if used + len(blk) + 2 <= max_chars:
            collected.append(blk)
            used += len(blk) + 2
        else:
            rem = max_chars - used
            if rem > 120:
                collected.append(blk[:rem].rstrip() + "\n... [已按预算截断]")
            break
    return "\n\n".join(collected).strip()


def _parse_repo_rule_raw(raw: str, rel_path: str, depth: int) -> RepoRuleDoc:
    meta_dict, body = SkillRegistry._split_frontmatter(raw)

    forbidden: list[dict[str, Any]] = []
    for item in meta_dict.get("forbidden_patterns") or []:
        if isinstance(item, dict) and item.get("pattern"):
            forbidden.append(
                {
                    "pattern": str(item["pattern"]),
                    "category": str(item.get("category") or "reliability").strip().lower(),
                    "severity": str(item.get("severity") or "high").strip().lower(),
                    "tier": str(item.get("tier") or "blocking").strip().lower(),
                    "message": str(
                        item.get("message")
                        or f"违反仓库审查规范 ({rel_path}): 禁止使用 `{item['pattern']}`"
                    ),
                    "source_rule_file": rel_path,
                    "depth": depth,
                }
            )
        elif isinstance(item, str) and item.strip():
            pat = item.strip()
            forbidden.append(
                {
                    "pattern": pat,
                    "category": "reliability",
                    "severity": "high",
                    "tier": "blocking",
                    "message": f"违反仓库审查规范 ({rel_path}): 禁止使用 `{pat}`",
                    "source_rule_file": rel_path,
                    "depth": depth,
                }
            )

    exempt: list[dict[str, Any]] = []
    for item in meta_dict.get("exempt_patterns") or []:
        if isinstance(item, dict) and item.get("pattern"):
            exempt.append(
                {
                    "pattern": str(item["pattern"]),
                    "category": str(item.get("category") or "").strip().lower(),
                    "reason": str(item.get("reason") or f"命中仓库级规范 ({rel_path}) 明确豁免约定"),
                    "source_rule_file": rel_path,
                    "depth": depth,
                }
            )
        elif isinstance(item, str) and item.strip():
            exempt.append(
                {
                    "pattern": item.strip(),
                    "category": "",
                    "reason": f"命中仓库级规范 ({rel_path}) 明确豁免约定",
                    "source_rule_file": rel_path,
                    "depth": depth,
                }
            )

    sens_paths = tuple(
        str(p).strip()
        for p in (meta_dict.get("sensitive_paths") or [])
        if str(p).strip()
    )

    # 支持纯 Markdown 列表简写语法：`- FORBID: <token> => <说明>` / `- EXEMPT: <token> => <说明>`
    for raw_ln in body.splitlines():
        ln = raw_ln.strip().lstrip("-*").strip()
        m_forbid = re.match(r"^FORBID\s*:\s*`?([^`=]+?)`?\s*(?:=>|—|:)\s*(.+)$", ln, re.IGNORECASE)
        if m_forbid:
            pat = m_forbid.group(1).strip()
            desc = m_forbid.group(2).strip()
            if pat and not any(f["pattern"] == pat for f in forbidden):
                forbidden.append(
                    {
                        "pattern": pat,
                        "category": "security" if any(k in desc.lower() for k in ("安全", "注入", "鉴权", "密钥", "auth", "sec")) else "reliability",
                        "severity": "high",
                        "tier": "blocking",
                        "message": f"[仓库规范 {rel_path}] {desc}",
                        "source_rule_file": rel_path,
                        "depth": depth,
                    }
                )
            continue
        m_exempt = re.match(r"^EXEMPT\s*:\s*`?([^`=]+?)`?\s*(?:=>|—|:)\s*(.+)$", ln, re.IGNORECASE)
        if m_exempt:
            pat = m_exempt.group(1).strip()
            desc = m_exempt.group(2).strip()
            if pat and not any(e["pattern"] == pat for e in exempt):
                exempt.append(
                    {
                        "pattern": pat,
                        "category": "",
                        "reason": f"[仓库规范 {rel_path}] {desc}",
                        "source_rule_file": rel_path,
                        "depth": depth,
                    }
                )

    kind = "review_rules" if "review_rules" in Path(rel_path).name.lower() else "claude_md"
    return RepoRuleDoc(
        rel_path=rel_path,
        depth=depth,
        kind=kind,
        body=body.strip(),
        forbidden_patterns=tuple(forbidden),
        exempt_patterns=tuple(exempt),
        sensitive_paths=sens_paths,
    )


def _parse_repo_rule_file(abs_path: Path, rel_path: str, depth: int) -> RepoRuleDoc:
    stat = abs_path.stat()
    cache_key = (str(abs_path), stat.st_mtime_ns, stat.st_size)
    cached = _REPO_DOC_CACHE.get(cache_key)
    if cached is not None and cached.rel_path == rel_path and cached.depth == depth:
        return cached

    raw = abs_path.read_text(encoding="utf-8", errors="replace")
    doc = _parse_repo_rule_raw(raw, rel_path=rel_path, depth=depth)
    _REPO_DOC_CACHE[cache_key] = doc
    return doc


def _discover_git_repo_rule_docs(
    repo_root: Path,
    clean_fp: str,
    clean_ref: str,
) -> list[RepoRuleDoc]:
    """严格从受信任 Git 引用（如 pr_base_ref）的对象库读取规则文件，绝不回退读取未授信工作区。"""
    if clean_ref.startswith("-"):
        return []

    candidates: list[tuple[str, int]] = [(rel_cand, 0) for rel_cand in REPO_ROOT_RULE_CANDIDATES]
    if clean_fp:
        rel_parts = Path(clean_fp).parts[:-1]
        cur_parts: list[str] = []
        for depth_idx, part in enumerate(rel_parts, start=1):
            if part in ("", ".", ".."):
                break
            cur_parts.append(part)
            for fname in SUBDIR_RULE_FILENAMES:
                candidates.append(("/".join([*cur_parts, fname]), depth_idx))

    try:
        ls_proc = subprocess.run(
            ["git", "ls-tree", "-z", clean_ref, "--", *[rel for rel, _ in candidates]],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except OSError:
        return []
    except subprocess.SubprocessError:
        return []

    if ls_proc.returncode != 0 or not ls_proc.stdout:
        return []

    blob_map: dict[str, str] = {}
    for entry in ls_proc.stdout.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta_part, rel_p = entry.split("\t", 1)
        meta_fields = meta_part.split()
        if len(meta_fields) < 3:
            continue
        mode, obj_type, blob_sha = meta_fields[0], meta_fields[1], meta_fields[2]
        # 仅接受普通文件 blob，拒绝 Git 内提交的符号链接 (120000) 或子模块/目录
        if mode in ("100644", "100755") and obj_type == "blob":
            blob_map[rel_p] = blob_sha

    discovered: list[RepoRuleDoc] = []
    seen_rel: set[str] = set()
    for rel_posix, depth in candidates:
        if rel_posix in seen_rel or rel_posix not in blob_map:
            continue
        seen_rel.add(rel_posix)
        blob_sha = blob_map[rel_posix]
        cache_key = (str(repo_root), clean_ref, rel_posix, blob_sha)
        cached = _REPO_DOC_CACHE.get(cache_key)
        if cached is not None:
            discovered.append(cached)
            continue

        try:
            show_proc = subprocess.run(
                ["git", "show", f"{clean_ref}:{rel_posix}"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if show_proc.returncode != 0:
            continue

        raw = show_proc.stdout
        content_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        doc = _parse_repo_rule_raw(raw, rel_path=rel_posix, depth=depth)
        _REPO_DOC_CACHE[cache_key] = doc
        _REPO_DOC_CACHE[(str(repo_root), clean_ref, rel_posix, content_sha)] = doc
        discovered.append(doc)

    return discovered


def _is_safe_repo_file(candidate: Path, repo_root: Path) -> bool:
    try:
        if not candidate.exists() or not candidate.is_file():
            return False
        resolved = candidate.resolve()
        return resolved.is_relative_to(repo_root)
    except OSError:
        return False


def _discover_fs_repo_rule_docs(repo_root: Path, clean_fp: str) -> list[RepoRuleDoc]:
    discovered: list[RepoRuleDoc] = []
    seen_resolved: set[Path] = set()

    # 1. 根目录候选
    for rel_cand in REPO_ROOT_RULE_CANDIDATES:
        cand = repo_root / rel_cand
        if _is_safe_repo_file(cand, repo_root):
            res = cand.resolve()
            if res not in seen_resolved:
                seen_resolved.add(res)
                discovered.append(_parse_repo_rule_file(res, rel_cand, depth=0))

    # 2. 沿文件路径逐级向下扫描子目录候选
    if clean_fp:
        rel_parts = Path(clean_fp).parts[:-1]  # 去掉文件名，保留各级父目录
        cur_dir = repo_root
        for depth_idx, part in enumerate(rel_parts, start=1):
            if part in ("", ".", ".."):
                break
            cur_dir = cur_dir / part
            try:
                if not cur_dir.is_dir() or not cur_dir.resolve().is_relative_to(repo_root):
                    break
            except OSError:
                break
            for fname in SUBDIR_RULE_FILENAMES:
                cand = cur_dir / fname
                if _is_safe_repo_file(cand, repo_root):
                    res = cand.resolve()
                    if res not in seen_resolved:
                        seen_resolved.add(res)
                        rel_str = res.relative_to(repo_root).as_posix()
                        discovered.append(_parse_repo_rule_file(res, rel_str, depth=depth_idx))

    return discovered


def _select_rule_doc_excerpts(discovered: list[RepoRuleDoc], max_total_chars: int) -> dict[str, str]:
    """按就近优先级分配字符预算：(depth 越大越优先, review_rules 优先于 claude_md)。"""
    priority_order = sorted(
        discovered,
        key=lambda d: (d.depth, 1 if d.kind == "review_rules" else 0),
        reverse=True,
    )
    selected_excerpts: dict[str, str] = {}
    remaining = max(400, int(max_total_chars))

    for doc in priority_order:
        if not doc.body or remaining <= 80:
            continue
        per_doc_cap = min(remaining, 2200 if doc.kind == "review_rules" else 1600)
        excerpt = (
            _extract_relevant_claude_md_excerpt(doc.body, per_doc_cap)
            if doc.kind == "claude_md"
            else (doc.body if len(doc.body) <= per_doc_cap else doc.body[:per_doc_cap].rstrip() + "\n... [已按预算截断]")
        )
        if excerpt:
            selected_excerpts[doc.rel_path] = excerpt
            remaining -= len(excerpt)
    return selected_excerpts


def _resolve_hierarchy_patterns(
    discovered: list[RepoRuleDoc],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """
    按根 -> 子目录层级顺序解析 FORBID / EXEMPT 冲突覆盖：
    - 更深子目录 (depth = d2) 声明 FORBID: pat 时，移除所有更浅层 (depth < d2) 同名 EXEMPT/FORBID；
    - 更深子目录 (depth = d2) 声明 EXEMPT: pat 时，移除所有更浅层 (depth < d2) 同名 FORBID/EXEMPT；
    - 同层级下专有 `REVIEW_RULES.md` 优先于通用 `CLAUDE.md`。
    """
    ordered_docs = sorted(
        enumerate(discovered),
        key=lambda pair: (pair[1].depth, 1 if pair[1].kind == "review_rules" else 0, pair[0]),
    )
    all_forbidden: list[dict[str, Any]] = []
    all_exempt: list[dict[str, Any]] = []
    all_sens: list[str] = []

    def _doc_kind_rank(src_rel: str) -> int:
        return 1 if "review_rules" in Path(src_rel).name.lower() else 0

    for _, doc in ordered_docs:
        d2 = doc.depth
        cur_rank = (d2, 1 if doc.kind == "review_rules" else 0)

        for fb in doc.forbidden_patterns:
            norm_pat = str(fb.get("pattern") or "").strip().lower()
            if not norm_pat:
                continue
            all_exempt = [
                ex
                for ex in all_exempt
                if not (
                    str(ex.get("pattern") or "").strip().lower() == norm_pat
                    and (int(ex.get("depth", 0)), _doc_kind_rank(str(ex.get("source_rule_file") or ""))) < cur_rank
                )
            ]
            all_forbidden = [
                prev_fb
                for prev_fb in all_forbidden
                if not (
                    str(prev_fb.get("pattern") or "").strip().lower() == norm_pat
                    and (int(prev_fb.get("depth", 0)), _doc_kind_rank(str(prev_fb.get("source_rule_file") or ""))) <= cur_rank
                )
            ]
            all_forbidden.append(fb)

        for ex in doc.exempt_patterns:
            norm_pat = str(ex.get("pattern") or "").strip().lower()
            if not norm_pat:
                continue
            all_forbidden = [
                fb
                for fb in all_forbidden
                if not (
                    str(fb.get("pattern") or "").strip().lower() == norm_pat
                    and (int(fb.get("depth", 0)), _doc_kind_rank(str(fb.get("source_rule_file") or ""))) < cur_rank
                )
            ]
            all_exempt = [
                prev_ex
                for prev_ex in all_exempt
                if not (
                    str(prev_ex.get("pattern") or "").strip().lower() == norm_pat
                    and (int(prev_ex.get("depth", 0)), _doc_kind_rank(str(prev_ex.get("source_rule_file") or ""))) <= cur_rank
                )
            ]
            all_exempt.append(ex)

        for sp in doc.sensitive_paths:
            if sp not in all_sens:
                all_sens.append(sp)

    return all_forbidden, all_exempt, all_sens


def discover_repo_review_rules(
    repo_path: str | Path,
    file_path: str = "",
    *,
    git_ref: str | None = None,
    max_total_chars: int = 3600,
) -> RepoReviewRulesBundle:
    """
    按目录层级就近发现目标仓库自带的 `REVIEW_RULES.md` / `CLAUDE.md`：
    1. 收集根级规范（`.github/REVIEW_RULES.md`, `.claude/CLAUDE.md`, `CLAUDE.md`, `REVIEW_RULES.md`）
       与从根到目标文件所在子目录沿途每一级的 `CLAUDE.md` / `REVIEW_RULES.md`；
    2. 当传入受信任 `git_ref` 且为 Git 仓库时，严格仅从 `git_ref` 读取（防 PR 工作区规则篡改投毒）；
       否则执行 `resolve().is_relative_to(repo_root)` 防止恶意符号链接读取仓外宿主机文件；
    3. 按「子目录距离最近优先 + `REVIEW_RULES.md` 专有审查规范优先于通用 `CLAUDE.md`」分配上下文预算，
       最终按根 -> 子目录层级顺序拼装，明确标注下层规则覆盖上层冲突项。
    """
    try:
        repo_root = Path(repo_path).expanduser().resolve()
    except OSError:
        return RepoReviewRulesBundle()
    if not repo_root.is_dir():
        return RepoReviewRulesBundle()

    clean_fp = str(file_path or "").replace("\\", "/").strip().lstrip("/")
    clean_git_ref = _should_use_git_ref(repo_root, git_ref)
    if clean_git_ref is not None:
        discovered = _discover_git_repo_rule_docs(repo_root, clean_fp, clean_git_ref)
    else:
        discovered = _discover_fs_repo_rule_docs(repo_root, clean_fp)

    if not discovered:
        return RepoReviewRulesBundle()

    selected_excerpts = _select_rule_doc_excerpts(discovered, max_total_chars)
    all_forbidden, all_exempt, all_sens = _resolve_hierarchy_patterns(discovered)

    # 输出时按根 -> 子目录自然层级排列，便于 LLM 理解基线约定与子模块特化覆盖
    blocks: list[str] = []
    for doc in discovered:
        if doc.rel_path in selected_excerpts:
            scope_tag = "仓库全局规范" if doc.depth == 0 else f"子目录就近规范 (depth={doc.depth}，冲突时优先于上层)"
            blocks.append(f"#### `{doc.rel_path}`（{scope_tag}）\n{selected_excerpts[doc.rel_path]}")

    return RepoReviewRulesBundle(
        loaded_files=tuple(d.rel_path for d in discovered),
        prompt_context="\n\n".join(blocks).strip(),
        forbidden_patterns=tuple(all_forbidden),
        exempt_patterns=tuple(all_exempt),
        sensitive_paths=tuple(all_sens),
    )


def discover_pr_repo_rules(
    repo_path: str | Path,
    file_paths: list[str] | None = None,
    *,
    git_ref: str | None = None,
    max_total_chars: int = 3600,
) -> RepoReviewRulesBundle:
    """聚合整次 PR 触及的所有目录层级的敏感路径声明、就近覆盖后的禁令/豁免规则与审查规范上下文。"""
    try:
        repo_root = Path(repo_path).expanduser().resolve()
    except OSError:
        return RepoReviewRulesBundle()
    if not repo_root.is_dir():
        return RepoReviewRulesBundle()

    clean_git_ref = _should_use_git_ref(repo_root, git_ref)
    root_docs = (
        _discover_git_repo_rule_docs(repo_root, "", clean_git_ref)
        if clean_git_ref is not None
        else _discover_fs_repo_rule_docs(repo_root, "")
    )

    docs_by_rel: dict[str, RepoRuleDoc] = {d.rel_path: d for d in root_docs}
    loaded: list[str] = [d.rel_path for d in root_docs]
    _, _, root_sens = _resolve_hierarchy_patterns(root_docs)
    sens: list[str] = list(root_sens)

    per_dir_doc_chains: list[list[RepoRuleDoc]] = []
    seen_dirs: set[str] = set()
    for raw_fp in file_paths or []:
        clean_fp = str(raw_fp or "").replace("\\", "/").strip().lstrip("/")
        if not clean_fp:
            continue
        parent_str = str(Path(clean_fp).parent).replace("\\", "/")
        if parent_str in seen_dirs:
            continue
        seen_dirs.add(parent_str)
        chain = (
            _discover_git_repo_rule_docs(repo_root, clean_fp, clean_git_ref)
            if clean_git_ref is not None
            else _discover_fs_repo_rule_docs(repo_root, clean_fp)
        )
        per_dir_doc_chains.append(chain)
        for doc in chain:
            if doc.rel_path not in docs_by_rel:
                docs_by_rel[doc.rel_path] = doc
            if doc.rel_path not in loaded:
                loaded.append(doc.rel_path)
            for sp in doc.sensitive_paths:
                if sp not in sens:
                    sens.append(sp)

    if not docs_by_rel:
        return RepoReviewRulesBundle()

    forbidden: list[dict[str, Any]] = []
    exempt: list[dict[str, Any]] = []
    chains_to_aggregate = per_dir_doc_chains if per_dir_doc_chains else [root_docs]
    for chain in chains_to_aggregate:
        ch_forbid, ch_exempt, ch_sens = _resolve_hierarchy_patterns(chain)
        for sp in ch_sens:
            if sp not in sens:
                sens.append(sp)
        for fb in ch_forbid:
            if fb not in forbidden:
                forbidden.append(fb)
        for ex in ch_exempt:
            if ex not in exempt:
                exempt.append(ex)

    all_unique_docs = list(docs_by_rel.values())
    selected_excerpts = _select_rule_doc_excerpts(all_unique_docs, max_total_chars)
    ordered_for_prompt = sorted(all_unique_docs, key=lambda d: (d.depth, d.rel_path))
    blocks: list[str] = []
    for doc in ordered_for_prompt:
        if doc.rel_path in selected_excerpts:
            scope_tag = "仓库全局规范" if doc.depth == 0 else f"子目录就近规范 (depth={doc.depth}，冲突时优先于上层)"
            blocks.append(f"#### `{doc.rel_path}`（{scope_tag}）\n{selected_excerpts[doc.rel_path]}")

    return RepoReviewRulesBundle(
        loaded_files=tuple(loaded),
        prompt_context="\n\n".join(blocks).strip(),
        forbidden_patterns=tuple(forbidden),
        exempt_patterns=tuple(exempt),
        sensitive_paths=tuple(sens),
    )


class SkillRegistry:
    """扫描 skills/ 目录，仅缓存元数据，按需加载匹配 Skill 的完整正文，并提供仓库级规范就近加载。"""

    def __init__(self, skills_dir: Path) -> None:
        self.skills_dir = skills_dir
        self._metas: list[SkillMeta] = []
        self._repo_bundle_cache: dict[tuple[str, str, str, int], RepoReviewRulesBundle] = {}
        self._repo_bundle_state: dict[tuple[str, str, str, int], Any] = {}
        self._load_metadata()

    def reload(self) -> None:
        self._metas.clear()
        self._repo_bundle_cache.clear()
        self._repo_bundle_state.clear()
        _REPO_DOC_CACHE.clear()
        self._load_metadata()

    def _load_metadata(self) -> None:
        if not self.skills_dir.is_dir():
            return
        for md_file in sorted(self.skills_dir.glob("*.md")):
            raw = md_file.read_text(encoding="utf-8")
            meta_dict, _ = self._split_frontmatter(raw)
            if not meta_dict or "name" not in meta_dict:
                continue
            self._metas.append(
                SkillMeta(
                    name=str(meta_dict["name"]),
                    description=str(meta_dict.get("description", "")),
                    extensions=tuple(str(e).lower() for e in meta_dict.get("extensions", [])),
                    keywords=tuple(str(k).lower() for k in meta_dict.get("keywords", [])),
                    priority=int(meta_dict.get("priority", 5)),
                    path=md_file,
                )
            )

    @staticmethod
    def _split_frontmatter(text: str) -> tuple[dict, str]:
        match = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.DOTALL)
        if not match:
            return {}, text
        try:
            parsed = yaml.safe_load(match.group(1)) or {}
        except yaml.YAMLError:
            return {}, text
        return parsed if isinstance(parsed, dict) else {}, match.group(2).strip()

    @property
    def available_skills(self) -> list[str]:
        return [m.name for m in self._metas]

    @staticmethod
    def _compute_bundle_state_token(repo_root: Path, clean_fp: str, clean_git_ref: str | None) -> Any:
        if clean_git_ref is not None:
            git_entry = repo_root / ".git"
            git_dir = git_entry if git_entry.is_dir() else None
            head_file = git_dir / "HEAD" if git_dir is not None else git_entry
            try:
                head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
                ref_sha = ""
                if git_dir is not None and head_txt.startswith("ref:"):
                    ref_rel = head_txt.split(":", 1)[1].strip()
                    ref_file = git_dir / ref_rel
                    if ref_file.is_file():
                        ref_sha = ref_file.read_text(encoding="utf-8", errors="replace").strip()
                return ("git", clean_git_ref, head_txt, ref_sha)
            except OSError:
                return ("git", clean_git_ref)

        fs_sigs: list[tuple[str, int, int]] = []
        for rel_cand in REPO_ROOT_RULE_CANDIDATES:
            cand = repo_root / rel_cand
            try:
                if cand.is_file():
                    st = cand.stat()
                    fs_sigs.append((rel_cand, st.st_mtime_ns, st.st_size))
            except OSError:
                pass
        if clean_fp:
            cur = repo_root
            rel_parts: list[str] = []
            for part in Path(clean_fp).parts[:-1]:
                if part in ("", ".", ".."):
                    break
                cur = cur / part
                rel_parts.append(part)
                for fname in SUBDIR_RULE_FILENAMES:
                    cand = cur / fname
                    try:
                        if cand.is_file():
                            st = cand.stat()
                            fs_sigs.append(("/".join([*rel_parts, fname]), st.st_mtime_ns, st.st_size))
                    except OSError:
                        pass
        return ("fs", tuple(fs_sigs))

    def load_repo_rules(
        self,
        repo_path: str | Path,
        file_path: str = "",
        *,
        git_ref: str | None = None,
        max_total_chars: int = 3600,
    ) -> RepoReviewRulesBundle:
        """按文件路径就近加载目标仓库内的 `REVIEW_RULES.md` / `CLAUDE.md` 规范。"""
        try:
            repo_root = Path(repo_path).expanduser().resolve()
        except OSError:
            return RepoReviewRulesBundle()
        if not repo_root.is_dir():
            return RepoReviewRulesBundle()

        clean_fp = str(file_path or "").replace("\\", "/").strip().lstrip("/")
        cache_key = (str(repo_root), file_path, str(git_ref or ""), int(max_total_chars))
        clean_git_ref = _should_use_git_ref(repo_root, git_ref)
        state_token = self._compute_bundle_state_token(repo_root, clean_fp, clean_git_ref)
        cached = self._repo_bundle_cache.get(cache_key)
        if cached is not None and self._repo_bundle_state.get(cache_key) == state_token:
            return cached

        bundle = discover_repo_review_rules(
            repo_root,
            file_path,
            git_ref=git_ref,
            max_total_chars=max_total_chars,
        )
        self._repo_bundle_cache[cache_key] = bundle
        self._repo_bundle_state[cache_key] = state_token
        return bundle

    def match_and_load(
        self,
        file_path: str,
        diff_text: str,
        code_text: str = "",
        top_k: int = 2,
    ) -> list[MatchedSkill]:
        """按文件扩展名 + 变更代码关键词匹配最相关的 Skill，并按需读取其正文。"""
        ext = Path(file_path).suffix.lower()
        haystack = f"{file_path}\n{diff_text}\n{code_text}".lower()

        scored: list[tuple[float, SkillMeta, list[str]]] = []
        for meta in self._metas:
            if meta.extensions and ext and ext not in meta.extensions:
                continue
            hits = [kw for kw in meta.keywords if kw in haystack]
            if not hits:
                continue
            # 命中关键词数量 + 优先级微调
            score = len(hits) * 2.0 + meta.priority * 0.1
            scored.append((score, meta, hits))

        scored.sort(key=lambda x: x[0], reverse=True)
        results: list[MatchedSkill] = []
        for score, meta, hits in scored[:top_k]:
            _, body = self._split_frontmatter(meta.path.read_text(encoding="utf-8"))
            results.append(
                MatchedSkill(
                    meta=meta,
                    score=round(score, 2),
                    matched_keywords=tuple(hits[:6]),
                    body=body,
                )
            )
        return results

