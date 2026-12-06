"""S0 真实开源 Python PR 数据集采集器（基于 git fix/revert 回溯 + 干净 PR 对照抽样 + 分层切分与留出集锁定）。

遵循 ARCHITECTURE.md §12.1：
- 缺陷 PR 通过 bugfix / revert commit 回溯到引入它的提交/PR；
- 干净 PR 从同一时间窗与规模分布中随机抽样，并排除被后续 fix blame 或 revert 的提交；
- 优先选取模型知识截止日期之后的 PR（--intro-since）以降低数据污染；
- 一次性切分并 SHA-256 锁定留出集（holdout.json + holdout.lock）。
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from code_review_agent.eval.real_pr_schema import (
    DEFAULT_DEV_DATASET,
    DEFAULT_HOLDOUT_DATASET,
    DEFAULT_PYTHON_REPOS,
    DEFAULT_REAL_PR_DIR,
    DEFAULT_REPOS_DIR,
    RealPRCase,
    RepoTarget,
    compute_sha256,
    validate_real_pr_dataset,
    write_dataset_lock,
)

REVERT_SHA_RE = re.compile(r"This reverts commit ([0-9a-f]{7,40})", re.IGNORECASE)
PR_NUM_RE = re.compile(r"\(#(\d+)\)")
HUNK_OLD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

FIX_SUBJECT_RE = re.compile(
    r"\b(fix|fixes|bugfix|hotfix|bug|crash|leak|race|deadlock|regression|"
    r"prevent|avoid|without raising|incorrect|invalid|wrong|broken|missing|fail|failure|"
    r"security|cve|xss|ssrf|injection|overflow|bypass|corrupt|hang|dos)\b",
    re.IGNORECASE,
)
NON_BUG_NOISE_RE = re.compile(
    r"\b(typo|typos|doc|docs|docstring|readme|changelog|release|bump|version|"
    r"lint|ruff|flake8|mypy|pyright|typing|type hint|type annotation|type annotations|"
    r"format|formatting|reformat|black|isort|whitespace|quotes|"
    r"ci|workflow|github actions|pre-commit|test|tests|pytest|spelling|comment|comments)\b",
    re.IGNORECASE,
)
CLEAN_EXCLUDE_RE = re.compile(
    r"\b(fix|fixes|fixed|revert|bug|hotfix|crash|security|cve|release|bump|version|chore|docs|ci|test)\b",
    re.IGNORECASE,
)

STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "without", "when", "where", "from", "that", "this",
        "into", "only", "also", "more", "some", "each", "all", "non", "not", "are", "was",
        "were", "have", "has", "had", "does", "did", "can", "will", "should", "use",
        "using", "used", "make", "avoid", "ensure", "fix", "fixes", "fixed", "bug",
        "issue", "issues", "error", "errors", "code", "file", "files", "line", "lines",
        "call", "calls", "called", "return", "none", "true", "false", "self", "cls",
        "def", "class", "import", "python", "pr", "commit", "commits", "revert", "reverts",
        "change", "update", "add", "remove", "its", "one", "they", "same", "other",
        "still", "again", "instead", "otherwise", "never", "after", "run", "handling",
        # commit trailers / git / email / url noise
        "co", "authored", "signed", "off", "reviewed", "acked", "tested", "reported",
        "suggested", "helped", "bot", "pre", "users", "noreply", "github", "gitlab",
        "com", "org", "net", "http", "https", "www", "git", "diff", "index", "dev",
        "null", "merge", "pull", "branch", "cherry", "picked",
        # generic python types / identifiers / path names
        "bool", "str", "int", "float", "bytes", "list", "dict", "set", "tuple", "any",
        "object", "type", "types", "data", "value", "values", "item", "items", "key",
        "keys", "name", "names", "args", "kwargs", "result", "results", "res", "ret",
        "get", "put", "del", "len", "new", "old", "init", "test", "tests", "check",
        "checks", "pass", "raise", "except", "try", "finally", "else", "elif", "while",
        "yield", "async", "await", "lambda", "default", "optional", "union", "var",
        "obj", "tmp", "err", "exc", "msg", "info", "debug", "warn", "warning",
        "lib", "src", "core", "utils", "base", "abc", "internal", "_internal", "common",
        "helper", "helpers",
    }
)

COMMIT_TRAILER_RE = re.compile(
    r"^\s*(?:co-authored-by|signed-off-by|reviewed-by|acked-by|tested-by|"
    r"reported-by|suggested-by|helped-by|fixes|closes|resolves|see-also)\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)
EMAIL_OR_URL_RE = re.compile(r"<[^>]+>|https?://\S+", re.IGNORECASE)
DIFF_HEADER_RE = re.compile(
    r"^(?:diff --git .*|index [0-9a-f]+\.\.[0-9a-f]+.*|--- .*|\+\+\+ .*|@@ .* @@)$",
    re.MULTILINE,
)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")

CONCERN_RULES: dict[str, tuple[str, ...]] = {
    "security": (
        "auth", "jwt", "token", "csrf", "xss", "ssrf", "cors", "cookie", "tls", "ssl",
        "cert", "redirect", "header", "inject", "sanitiz", "escape", "path", "traversal",
        "secret", "password", "permission", "cve", "smuggl", "crlf", "host", "url",
    ),
    "concurrency_resource": (
        "async", "await", "lock", "mutex", "race", "deadlock", "thread", "pool", "socket",
        "timeout", "cancel", "stream", "close", "leak", "fd", "buffer", "queue", "task",
        "event loop", "connection", "retry", "backoff", "semaphore",
    ),
    "interface_contract": (
        "schema", "signature", "param", "parameter", "header", "response", "request",
        "model", "serializ", "deserializ", "compat", "breaking", "contract", "api",
        "field", "alias", "validate", "validation", "encoder", "decoder", "protocol",
    ),
}


def _git(repo: Path, args: list[str], *, timeout: int = 60, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )
    return proc.stdout


def is_production_python_file(rel_path: str) -> bool:
    """过滤出核心 Python 生产源码（排除测试、文档、基准脚本与示例）。"""
    p = rel_path.replace("\\", "/").lstrip("./")
    if not p.endswith(".py"):
        return False
    parts = [part.lower() for part in p.split("/")]
    excluded_dirs = {
        "test", "tests", "testing", "docs", "doc", "examples", "example",
        "benchmarks", "benchmark", "scripts", "tools", "docs_src", "migrations",
    }
    if any(part in excluded_dirs for part in parts[:-1]):
        return False
    fname = parts[-1]
    if fname.startswith("test_") or fname.endswith("_test.py") or fname in {"conftest.py", "setup.py"}:
        return False
    return True


def infer_concerns(text: str, files: list[str]) -> list[str]:
    """根据提交信息与改动路径粗推断 v0.5 关注点标签（供分层抽样与人工复核）。"""
    haystack = (text + " " + " ".join(files)).lower()
    matched = [
        concern
        for concern, terms in CONCERN_RULES.items()
        if any(term in haystack for term in terms)
    ]
    if not matched:
        matched.append("correctness")
    elif "correctness" not in matched and len(matched) == 1:
        matched.append("correctness")
    return matched


def extract_keywords(
    text: str,
    *,
    limit: int = 12,
    repo_slug: str = "",
    file_paths: list[str] | tuple[str, ...] = (),
) -> list[str]:
    """从修复提交描述与 diff 摘录中提取代表性技术关键词（剔除 trailer、diff 头、仓库名与路径片段）。"""
    cleaned = COMMIT_TRAILER_RE.sub(" ", text)
    cleaned = EMAIL_OR_URL_RE.sub(" ", cleaned)
    cleaned = DIFF_HEADER_RE.sub(" ", cleaned)

    excluded: set[str] = set(STOPWORDS)
    if repo_slug:
        for tok in re.findall(r"[a-z0-9_]+", repo_slug.lower().replace("-", "_").replace("/", "_")):
            excluded.add(tok)
    for fp in file_paths:
        norm = str(fp).replace("\\", "/").lower()
        for part in norm.split("/"):
            if not part:
                continue
            excluded.add(part)
            if part.endswith(".py"):
                excluded.add(part[:-3])

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", cleaned.lower())
    counts: Counter[str] = Counter()
    for tok in tokens:
        if tok in excluded or tok.isdigit() or HEX_SHA_RE.match(tok):
            continue
        counts[tok] += 1
    return [tok for tok, _ in counts.most_common(limit)]


def ensure_repo_clone(
    target: RepoTarget,
    repos_dir: Path,
    *,
    shallow_since: str | None = None,
    depth: int | None = None,
    update: bool = False,
) -> Path:
    """克隆、加深或更新目标开源仓库到 repos_dir/<owner>__<repo>。"""
    repos_dir.mkdir(parents=True, exist_ok=True)
    dest = repos_dir / target.dir_name
    if (dest / ".git").exists():
        if depth and depth > 0 and update:
            cnt_proc = subprocess.run(
                ["git", "rev-list", "--count", "HEAD"],
                cwd=str(dest),
                capture_output=True,
                text=True,
                timeout=30,
            )
            cur_depth = int(cnt_proc.stdout.strip()) if cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit() else 0
            if cur_depth < depth:
                subprocess.run(
                    ["git", "fetch", "--quiet", f"--depth={depth}", "origin"],
                    cwd=str(dest),
                    check=False,
                    timeout=300,
                )
        elif update:
            subprocess.run(
                ["git", "fetch", "--quiet", "origin"],
                cwd=str(dest),
                check=False,
                timeout=180,
            )
        return dest

    # 不使用 --filter=blob:none，避免 git blame 时逐个 blob 触发远程按需拉取
    cmd = ["git", "clone", "--quiet", "--single-branch"]
    if depth and depth > 0:
        cmd.extend(["--depth", str(depth)])
    elif shallow_since:
        cmd.extend(["--shallow-since", shallow_since])
    cmd.extend([target.clone_url, str(dest)])

    last_err = ""
    for attempt in range(2):
        if dest.exists():
            import shutil
            shutil.rmtree(dest, ignore_errors=True)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode == 0:
            return dest
        last_err = proc.stderr.strip()
        if attempt == 0 and (shallow_since or depth) and "shallow" in last_err.lower():
            cmd = ["git", "clone", "--quiet", "--single-branch", target.clone_url, str(dest)]
    raise RuntimeError(f"git clone 失败 ({target.slug}): {last_err}")


def _commit_meta(repo: Path, sha: str) -> dict[str, Any] | None:
    """读取单个提交的父提交、日期、标题与正文。"""
    fmt = "%H%x1f%P%x1f%aI%x1f%s%x1f%b"
    proc = subprocess.run(
        ["git", "show", "-s", f"--format={fmt}", sha],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    parts = proc.stdout.rstrip("\r\n").split("\x1f")
    if len(parts) < 5:
        return None
    full_sha, parents_str, date_iso, subject, body = parts[:5]
    parents = [p for p in parents_str.strip().split() if p]
    if not parents:
        return None  # 跳过 root commit
    pr_match = PR_NUM_RE.search(subject)
    return {
        "sha": full_sha,
        "base_sha": parents[0],
        "parents": parents,
        "date": date_iso.strip(),
        "subject": subject.strip(),
        "body": body.strip(),
        "pr_number": int(pr_match.group(1)) if pr_match else None,
    }


def _commit_diff_stats(repo: Path, base_sha: str, head_sha: str) -> dict[str, Any]:
    """统计 base_sha..head_sha 的全文件与生产 Python 文件变更规模。"""
    raw = _git(repo, ["diff", "--numstat", base_sha, head_sha])
    all_files: list[str] = []
    py_files: list[str] = []
    added = 0
    deleted = 0
    py_added = 0
    py_deleted = 0
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        a_str, d_str, path = parts[0], parts[1], parts[2]
        if "=>" in path:
            # rename syntax: dir/{old => new} or old => new
            path = re.sub(r"\{[^}]*=>\s*([^}]+)\}", r"\1", path)
            if "=>" in path:
                path = path.split("=>")[-1].strip()
        a = int(a_str) if a_str.isdigit() else 0
        d = int(d_str) if d_str.isdigit() else 0
        all_files.append(path)
        added += a
        deleted += d
        if is_production_python_file(path):
            py_files.append(path)
            py_added += a
            py_deleted += d
    return {
        "all_files": all_files,
        "py_files": py_files,
        "files": len(all_files),
        "py_file_count": len(py_files),
        "added": added,
        "deleted": deleted,
        "py_added": py_added,
        "py_deleted": py_deleted,
    }


def _extract_deleted_hunks(repo: Path, base_sha: str, head_sha: str, py_files: list[str]) -> dict[str, list[tuple[int, int]]]:
    """提取修复提交在每个生产 Python 文件中修改/删除的旧文件行号区间（用于 git blame 回溯）。"""
    if not py_files:
        return {}
    diff_text = _git(repo, ["diff", "-U0", base_sha, head_sha, "--", *py_files])
    ranges_by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
    current_file: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("--- a/"):
            current_file = line[6:].strip()
        elif line.startswith("--- /dev/null"):
            current_file = None
        elif line.startswith("@@ ") and current_file:
            m = HUNK_OLD_RE.match(line)
            if not m:
                continue
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            if old_count > 0 and old_start > 0:
                ranges_by_file[current_file].append((old_start, old_start + old_count - 1))
            elif old_count == 0 and old_start > 0:
                # 纯新增防御检查/边界判断的 fix：回溯紧邻的上下行，定位缺失检查的原引入提交
                ranges_by_file[current_file].append((old_start, old_start + 1))
    return dict(ranges_by_file)


def _blame_introducing_commits(
    repo: Path,
    fix_base_sha: str,
    ranges_by_file: dict[str, list[tuple[int, int]]],
    *,
    max_hunks: int = 8,
) -> tuple[Counter[str], dict[str, dict[str, list[int]]]]:
    """对修复提交修改的旧行执行 git blame，返回各候选引入提交的命中行数与文件行号映射。"""
    sha_counts: Counter[str] = Counter()
    sha_lines: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    hunk_budget = max_hunks

    for rel_file, intervals in ranges_by_file.items():
        for start, end in intervals:
            if hunk_budget <= 0:
                return sha_counts, {k: dict(v) for k, v in sha_lines.items()}
            hunk_budget -= 1
            proc = subprocess.run(
                [
                    "git",
                    "blame",
                    "--porcelain",
                    "-w",
                    "-L",
                    f"{start},{end}",
                    fix_base_sha,
                    "--",
                    rel_file,
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                continue
            for bline in proc.stdout.splitlines():
                parts = bline.split()
                if len(parts) >= 3 and len(parts[0]) == 40 and all(c in "0123456789abcdef" for c in parts[0]):
                    cand_sha = parts[0]
                    orig_line = int(parts[1]) if parts[1].isdigit() else start
                    sha_counts[cand_sha] += 1
                    if orig_line not in sha_lines[cand_sha][rel_file]:
                        sha_lines[cand_sha][rel_file].append(orig_line)
    return sha_counts, {k: dict(v) for k, v in sha_lines.items()}


def _fix_diff_excerpt(repo: Path, base_sha: str, head_sha: str, py_files: list[str], max_chars: int = 2400) -> str:
    if not py_files:
        return ""
    diff_text = _git(repo, ["diff", "-U3", base_sha, head_sha, "--", *py_files])
    return diff_text[:max_chars]


def _parse_iso_date(date_str: str) -> datetime:
    dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _fetch_github_pr(slug: str, pr_number: int, token: str | None) -> tuple[str, str] | None:
    """可选：通过 GitHub REST API 拉取 PR 标题与正文（失败时静默回退到 git commit message）。"""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "code-review-agent-s0-collector"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/repos/{slug}/pulls/{pr_number}"
    try:
        resp = httpx.get(url, headers=headers, timeout=15.0)
        if resp.status_code != 200:
            return None
        data = resp.json()
        return str(data.get("title") or "").strip(), str(data.get("body") or "").strip()[:3000]
    except Exception:  # noqa: BLE001
        return None


def collect_from_local_repo(
    repo_path: Path,
    repo_slug: str,
    *,
    repo_url: str | None = None,
    since: str,
    intro_since: str | None = None,
    max_bugs: int = 12,
    max_clean: int = 12,
    min_py_lines: int = 4,
    max_py_lines: int = 500,
    max_py_files: int = 15,
    min_blame_dominance: float = 0.5,
    clean_ratio: float | None = None,
    seed: int = 42,
    fetch_pr_metadata: bool = False,
    github_token: str | None = None,
    max_commits_scan: int = 1200,
) -> list[RealPRCase]:
    """从单个本地 git 仓库回溯采集真实 Bug PR 与干净对照 PR。"""
    intro_cutoff = _parse_iso_date(intro_since or since)
    actual_url = repo_url or f"https://github.com/{repo_slug}.git"

    log_raw = _git(
        repo_path,
        [
            "log",
            "--first-parent",
            f"--since={since}",
            f"-n{max_commits_scan}",
            "--format=%H",
        ],
    )
    commits = [line.strip() for line in log_raw.splitlines() if line.strip()]

    tainted_shas: set[str] = set()
    bug_cases: list[RealPRCase] = []
    seen_intro_shas: set[str] = set()

    # 第一遍：识别 revert 与 bugfix 提交，回溯引入缺陷的提交并记录所有 tainted_shas
    for sha in commits:
        meta = _commit_meta(repo_path, sha)
        if not meta:
            continue
        subject = meta["subject"]
        full_msg = f"{subject}\n{meta['body']}"
        is_revert = subject.lower().startswith("revert ") or bool(REVERT_SHA_RE.search(full_msg))
        is_fix = bool(FIX_SUBJECT_RE.search(subject)) and not bool(NON_BUG_NOISE_RE.search(subject))

        if not (is_revert or is_fix):
            continue

        fix_stats = _commit_diff_stats(repo_path, meta["base_sha"], sha)
        fix_py_files = fix_stats["py_files"]
        fix_py_lines = fix_stats["py_added"] + fix_stats["py_deleted"]
        if not fix_py_files or fix_py_lines < 1 or fix_py_lines > max_py_lines:
            continue

        intro_sha: str | None = None
        blamed_lines_map: dict[str, list[int]] = {}
        method = "blame_fix"

        if is_revert:
            method = "revert"
            m = REVERT_SHA_RE.search(full_msg)
            if m:
                rev_cand = m.group(1)
                resolved = subprocess.run(
                    ["git", "rev-parse", "--verify", f"{rev_cand}^{{commit}}"],
                    cwd=str(repo_path),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if resolved.returncode == 0:
                    intro_sha = resolved.stdout.strip()
                    tainted_shas.add(intro_sha)
                    blamed_lines_map = {f: [] for f in fix_py_files}
        else:
            deleted_hunks = _extract_deleted_hunks(repo_path, meta["base_sha"], sha, fix_py_files)
            if deleted_hunks:
                sha_counts, sha_lines = _blame_introducing_commits(repo_path, meta["base_sha"], deleted_hunks)
                tainted_shas.update(sha_counts.keys())
                total_blamed = sum(sha_counts.values())
                if total_blamed > 0:
                    top_sha, top_cnt = sha_counts.most_common(1)[0]
                    if top_sha != sha and (top_cnt / total_blamed) >= min_blame_dominance:
                        intro_sha = top_sha
                        blamed_lines_map = sha_lines.get(top_sha, {})

        tainted_shas.add(sha)
        if not intro_sha or intro_sha in seen_intro_shas or len(bug_cases) >= max_bugs:
            continue

        intro_meta = _commit_meta(repo_path, intro_sha)
        if not intro_meta:
            continue
        if _parse_iso_date(intro_meta["date"]) < intro_cutoff:
            continue

        intro_stats = _commit_diff_stats(repo_path, intro_meta["base_sha"], intro_sha)
        intro_py_files = intro_stats["py_files"]
        intro_py_lines = intro_stats["py_added"] + intro_stats["py_deleted"]
        if (
            not intro_py_files
            or len(intro_py_files) > max_py_files
            or intro_py_lines < min_py_lines
            or intro_py_lines > max_py_lines
        ):
            continue

        # 确认被修复/blame 的生产文件确实在引入提交中修改过
        overlapping_files = [f for f in blamed_lines_map if f in intro_py_files] or [
            f for f in fix_py_files if f in intro_py_files
        ]
        if not overlapping_files:
            continue

        seen_intro_shas.add(intro_sha)
        pr_title = intro_meta["subject"]
        pr_body = intro_meta["body"][:2500]
        if fetch_pr_metadata and intro_meta["pr_number"]:
            fetched = _fetch_github_pr(repo_slug, intro_meta["pr_number"], github_token)
            if fetched:
                pr_title, pr_body = fetched

        fix_excerpt = _fix_diff_excerpt(repo_path, meta["base_sha"], sha, overlapping_files)
        keywords = extract_keywords(
            f"{subject}\n{meta['body']}\n{fix_excerpt}",
            repo_slug=repo_slug,
            file_paths=overlapping_files,
        )
        concerns = infer_concerns(f"{subject} {meta['body']} {pr_title}", overlapping_files)
        slug_safe = repo_slug.replace("/", "__")
        pr_tag = f"pr{intro_meta['pr_number']}" if intro_meta["pr_number"] else "commit"
        case_id = f"{slug_safe}__bug__{pr_tag}__{intro_sha[:8]}"

        expected_bugs = [
            {
                "bug_id": f"{case_id}__gt1",
                "file": overlapping_files[0],
                "files": overlapping_files,
                "lines": blamed_lines_map.get(overlapping_files[0], [])[:10],
                "description": (
                    f"[回溯修复 {sha[:8]}] {subject}"
                    + (f"（影响文件: {', '.join(overlapping_files)}）" if len(overlapping_files) > 1 else "")
                ),
                "keywords": keywords,
                "fix_sha": sha,
                "fix_diff_excerpt": fix_excerpt,
            }
        ]

        bug_cases.append(
            RealPRCase(
                id=case_id,
                repo=repo_slug,
                repo_url=actual_url,
                base_sha=intro_meta["base_sha"],
                head_sha=intro_sha,
                intro_date=intro_meta["date"],
                is_clean_pr=False,
                pr_number=intro_meta["pr_number"],
                pr_title=pr_title,
                pr_body=pr_body,
                changed_py_files=intro_py_files,
                diff_stats={
                    "files": intro_stats["files"],
                    "py_files": intro_stats["py_file_count"],
                    "added": intro_stats["added"],
                    "deleted": intro_stats["deleted"],
                    "py_added": intro_stats["py_added"],
                    "py_deleted": intro_stats["py_deleted"],
                },
                concern_hints=concerns,
                backtrack={
                    "method": method,
                    "fix_sha": sha,
                    "fix_date": meta["date"],
                    "fix_pr_number": meta["pr_number"],
                    "fix_message": subject,
                    "blamed_files": overlapping_files,
                    "blamed_lines": {f: blamed_lines_map.get(f, [])[:10] for f in overlapping_files},
                    "fix_diff_excerpt": fix_excerpt,
                },
                expected_bugs=expected_bugs,
            )
        )

    # 第二遍：抽样干净 PR（同一时间窗、相似规模，且未被任何后续 fix blame 或 revert）
    clean_candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for sha in commits:
        if sha in tainted_shas or sha in seen_intro_shas:
            continue
        meta = _commit_meta(repo_path, sha)
        if not meta:
            continue
        if _parse_iso_date(meta["date"]) < intro_cutoff:
            continue
        if CLEAN_EXCLUDE_RE.search(meta["subject"]):
            continue
        stats = _commit_diff_stats(repo_path, meta["base_sha"], sha)
        py_lines = stats["py_added"] + stats["py_deleted"]
        if (
            not stats["py_files"]
            or len(stats["py_files"]) > max_py_files
            or py_lines < min_py_lines
            or py_lines > max_py_lines
        ):
            continue
        clean_candidates.append((meta, stats))

    rng = random.Random(f"{seed}:{repo_slug}")
    rng.shuffle(clean_candidates)
    if clean_ratio is not None and clean_ratio > 0:
        clean_target = min(max_clean, max(2, round(len(bug_cases) * clean_ratio))) if bug_cases else min(max_clean, 2)
    else:
        clean_target = max_clean
    clean_cases: list[RealPRCase] = []
    slug_safe = repo_slug.replace("/", "__")
    for meta, stats in clean_candidates[:clean_target]:
        pr_title = meta["subject"]
        pr_body = meta["body"][:2500]
        if fetch_pr_metadata and meta["pr_number"]:
            fetched = _fetch_github_pr(repo_slug, meta["pr_number"], github_token)
            if fetched:
                pr_title, pr_body = fetched
        pr_tag = f"pr{meta['pr_number']}" if meta["pr_number"] else "commit"
        case_id = f"{slug_safe}__clean__{pr_tag}__{meta['sha'][:8]}"
        clean_cases.append(
            RealPRCase(
                id=case_id,
                repo=repo_slug,
                repo_url=actual_url,
                base_sha=meta["base_sha"],
                head_sha=meta["sha"],
                intro_date=meta["date"],
                is_clean_pr=True,
                pr_number=meta["pr_number"],
                pr_title=pr_title,
                pr_body=pr_body,
                changed_py_files=stats["py_files"],
                diff_stats={
                    "files": stats["files"],
                    "py_files": stats["py_file_count"],
                    "added": stats["added"],
                    "deleted": stats["deleted"],
                    "py_added": stats["py_added"],
                    "py_deleted": stats["py_deleted"],
                },
                concern_hints=infer_concerns(pr_title, stats["py_files"]),
                backtrack=None,
                expected_bugs=[],
            )
        )

    return bug_cases + clean_cases


def stratified_split(
    cases: list[dict[str, Any]],
    *,
    holdout_ratio: float = 0.30,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按 (repo, is_clean_pr) 分层确定性切分开发集与留出集，确保两者零重叠。"""
    buckets: dict[tuple[str, bool], list[dict[str, Any]]] = defaultdict(list)
    for c in cases:
        buckets[(str(c["repo"]), bool(c["is_clean_pr"]))].append(c)

    rng = random.Random(seed)
    dev: list[dict[str, Any]] = []
    holdout: list[dict[str, Any]] = []
    for key in sorted(buckets.keys()):
        items = list(buckets[key])
        rng.shuffle(items)
        if len(items) <= 1 or holdout_ratio <= 0:
            dev.extend(items)
            continue
        n_hold = max(1, round(len(items) * holdout_ratio))
        if n_hold >= len(items):
            n_hold = len(items) - 1
        holdout.extend(items[:n_hold])
        dev.extend(items[n_hold:])

    dev.sort(key=lambda x: x["id"])
    holdout.sort(key=lambda x: x["id"])
    return dev, holdout


def render_manifest_markdown(
    dev: list[dict[str, Any]],
    holdout: list[dict[str, Any]],
    *,
    since: str,
    intro_since: str,
    seed: int,
    holdout_sha256: str | None,
) -> str:
    all_cases = dev + holdout
    by_repo: dict[str, dict[str, int]] = defaultdict(lambda: {"dev_bug": 0, "dev_clean": 0, "ho_bug": 0, "ho_clean": 0})
    concerns: Counter[str] = Counter()
    dates = [c["intro_date"][:10] for c in all_cases if c.get("intro_date")]

    for c in dev:
        by_repo[c["repo"]]["dev_clean" if c["is_clean_pr"] else "dev_bug"] += 1
        concerns.update(c.get("concern_hints", []))
    for c in holdout:
        by_repo[c["repo"]]["ho_clean" if c["is_clean_pr"] else "ho_bug"] += 1
        concerns.update(c.get("concern_hints", []))

    lines = [
        "# S0 真实开源 Python PR 评测集清单（Manifest）",
        "",
        f"- **扫描起始日期 (`--since`)**：`{since}`",
        f"- **引入提交防污染截止 (`--intro-since`)**：`{intro_since}`",
        f"- **样本实际日期区间**：`{min(dates) if dates else '-'}` ～ `{max(dates) if dates else '-'}`",
        f"- **随机种子**：`{seed}`",
        f"- **开发集 (`dev.json`)**：`{len(dev)}` 个 PR（Bug: `{sum(not c['is_clean_pr'] for c in dev)}` / Clean: `{sum(c['is_clean_pr'] for c in dev)}`）",
        f"- **留出集 (`holdout.json`)**：`{len(holdout)}` 个 PR（Bug: `{sum(not c['is_clean_pr'] for c in holdout)}` / Clean: `{sum(c['is_clean_pr'] for c in holdout)}`），`sha256={holdout_sha256[:12] if holdout_sha256 else 'unlocked'}…`",
        "",
        "## 1. 分仓库样本分布",
        "",
        "| 开源仓库 | Dev Bug | Dev Clean | Holdout Bug | Holdout Clean | 合计 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for repo in sorted(by_repo.keys()):
        d = by_repo[repo]
        total = sum(d.values())
        lines.append(f"| `{repo}` | {d['dev_bug']} | {d['dev_clean']} | {d['ho_bug']} | {d['ho_clean']} | **{total}** |")

    lines.extend(
        [
            "",
            "## 2. 关注点粗分布（按 `concern_hints` 统计，单 PR 可命中多个）",
            "",
        ]
    )
    for k, v in concerns.most_common():
        lines.append(f"- `{k}`: `{v}`")

    lines.extend(
        [
            "",
            "## 3. 使用与隔离纪律（ARCHITECTURE.md §12.1）",
            "",
            "1. **只看开发集调优**：日常调试、提示词与检查清单编写只允许查看 `dev.json`；严禁查阅 `holdout.json` 具体代码与描述。",
            "2. **标注不完备性**：回溯得到的 Bug PR 仅保证标注了事后被修复的那一处缺陷，不能假定不存在其他真实问题；离线评测中未命中已知标签的额外告警须导出至裁决队列经人工抽样判定后再计入精确率。",
            "3. **留出集一次性封存**：`holdout.lock` 已锁定 `holdout.json` 的 SHA-256，仅在 S0 里程碑最终判定时运行。",
            "",
        ]
    )
    return "\n".join(lines)


def _resolve_targets(repos_arg: str) -> list[RepoTarget]:
    if not repos_arg.strip():
        return list(DEFAULT_PYTHON_REPOS)
    by_slug = {r.slug: r for r in DEFAULT_PYTHON_REPOS}
    out: list[RepoTarget] = []
    for raw in repos_arg.split(","):
        slug = raw.strip()
        if not slug:
            continue
        if slug in by_slug:
            out.append(by_slug[slug])
        else:
            out.append(RepoTarget(slug=slug, default_branch="main", focus_concerns=("correctness",), rationale="自定义 Python 仓"))
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="采集公开开源 Python 仓库近期真实 PR 构建 S0 评测集")
    parser.add_argument(
        "--repos",
        default="",
        help="逗号分隔的 GitHub 仓库 owner/repo（默认使用内置 5 个 Python 试点仓）",
    )
    parser.add_argument(
        "--local-repo",
        action="append",
        default=[],
        help="直接使用已有本地仓库，格式 owner/repo=/abs/path（可多次指定，适合离线或测试）",
    )
    parser.add_argument("--repos-dir", type=Path, default=DEFAULT_REPOS_DIR)
    parser.add_argument("--since", default="2025-07-01", help="扫描 bugfix/revert 的起始日期（YYYY-MM-DD）")
    parser.add_argument("--intro-since", default="", help="缺陷引入提交的最早日期（防数据污染，默认同 --since）")
    parser.add_argument("--depth", type=int, default=1000, help="浅克隆深度（默认 1000 个近期提交；设为 0 则改用 --shallow-days）")
    parser.add_argument("--shallow-days", type=int, default=240, help="当 --depth=0 时回溯 --since 之前额外保留的天数")
    parser.add_argument("--update-repos", action="store_true", help="对已缓存仓库执行 git fetch / deepen")
    parser.add_argument("--clone-workers", type=int, default=3, help="并行克隆与扫描的仓库数")
    parser.add_argument("--max-bugs-per-repo", type=int, default=15)
    parser.add_argument("--max-clean-per-repo", type=int, default=15)
    parser.add_argument(
        "--clean-ratio",
        type=float,
        default=1.0,
        help="每仓干净 PR 相对 Bug PR 的配比（默认 1.0 保持约 1:1 均衡；设为 0 则取满 --max-clean-per-repo）",
    )
    parser.add_argument("--holdout-ratio", type=float, default=0.30)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--fetch-pr-metadata", action="store_true", help="尝试通过 GitHub REST API 补充 PR 标题和正文")
    parser.add_argument("--dev-out", type=Path, default=DEFAULT_DEV_DATASET)
    parser.add_argument("--holdout-out", type=Path, default=DEFAULT_HOLDOUT_DATASET)
    parser.add_argument("--manifest-out", type=Path, default=DEFAULT_REAL_PR_DIR / "DATASET_MANIFEST.md")
    parser.add_argument("--no-lock", action="store_true", help="不生成 holdout.lock（仅调试用）")
    args = parser.parse_args()

    intro_since = args.intro_since or args.since
    since_dt = _parse_iso_date(args.since)
    shallow_since = (since_dt - timedelta(days=max(30, args.shallow_days))).strftime("%Y-%m-%d")
    gh_token = os.getenv("GITHUB_TOKEN") or None

    all_cases: list[dict[str, Any]] = []

    if args.local_repo:
        for spec in args.local_repo:
            if "=" not in spec:
                parser.error(f"--local-repo 需使用 owner/repo=/path 格式，收到: {spec}")
            slug, path_str = spec.split("=", 1)
            local_path = Path(path_str).resolve()
            cases = collect_from_local_repo(
                local_path,
                slug.strip(),
                since=args.since,
                intro_since=intro_since,
                max_bugs=args.max_bugs_per_repo,
                max_clean=args.max_clean_per_repo,
                seed=args.seed,
                fetch_pr_metadata=args.fetch_pr_metadata,
                github_token=gh_token,
            )
            print(f"[Collector] {slug}: 采集到 {len(cases)} 个 PR（Bug={sum(not c.is_clean_pr for c in cases)}, Clean={sum(c.is_clean_pr for c in cases)}）")
            all_cases.extend(c.to_dict() for c in cases)
    else:
        targets = _resolve_targets(args.repos)
        ratio_opt = args.clean_ratio if args.clean_ratio and args.clean_ratio > 0 else None

        def _process_target(target: RepoTarget) -> list[dict[str, Any]]:
            mode_desc = f"depth={args.depth}" if args.depth > 0 else f"shallow_since={shallow_since}"
            print(f"[Collector] 准备仓库 {target.slug} ({mode_desc}) ...", flush=True)
            try:
                repo_path = ensure_repo_clone(
                    target,
                    args.repos_dir,
                    shallow_since=None if args.depth > 0 else shallow_since,
                    depth=args.depth if args.depth > 0 else None,
                    update=args.update_repos,
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[Collector][WARN] 跳过仓库 {target.slug}：{exc}", flush=True)
                return []
            print(f"[Collector] {target.slug} 就绪，开始回溯扫描 ...", flush=True)
            cases = collect_from_local_repo(
                repo_path,
                target.slug,
                repo_url=target.clone_url,
                since=args.since,
                intro_since=intro_since,
                max_bugs=args.max_bugs_per_repo,
                max_clean=args.max_clean_per_repo,
                clean_ratio=ratio_opt,
                seed=args.seed,
                fetch_pr_metadata=args.fetch_pr_metadata,
                github_token=gh_token,
            )
            print(
                f"[Collector] {target.slug}: 采集到 {len(cases)} 个 PR "
                f"(Bug={sum(not c.is_clean_pr for c in cases)}, Clean={sum(c.is_clean_pr for c in cases)})",
                flush=True,
            )
            return [c.to_dict() for c in cases]

        workers = max(1, min(args.clone_workers, len(targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_process_target, t): t for t in targets}
            for fut in as_completed(futures):
                all_cases.extend(fut.result())

    errors = validate_real_pr_dataset(all_cases)
    if errors:
        raise SystemExit("[Collector] 数据集校验失败:\n" + "\n".join(f"  - {e}" for e in errors[:20]))

    dev, holdout = stratified_split(all_cases, holdout_ratio=args.holdout_ratio, seed=args.seed)
    args.dev_out.parent.mkdir(parents=True, exist_ok=True)
    args.holdout_out.parent.mkdir(parents=True, exist_ok=True)
    args.dev_out.write_text(json.dumps(dev, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.holdout_out.write_text(json.dumps(holdout, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    holdout_sha: str | None = None
    if not args.no_lock and holdout:
        lock_path = write_dataset_lock(
            args.holdout_out,
            extra={
                "since": args.since,
                "intro_since": intro_since,
                "seed": args.seed,
                "count": len(holdout),
                "bug_count": sum(not c["is_clean_pr"] for c in holdout),
                "clean_count": sum(c["is_clean_pr"] for c in holdout),
                "dev_sha256": compute_sha256(args.dev_out),
            },
        )
        holdout_sha = compute_sha256(args.holdout_out)
        print(f"[Collector] 留出集已锁定: {lock_path} (sha256={holdout_sha[:12]}…)")

    manifest = render_manifest_markdown(
        dev,
        holdout,
        since=args.since,
        intro_since=intro_since,
        seed=args.seed,
        holdout_sha256=holdout_sha,
    )
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(manifest, encoding="utf-8")
    print(f"[Collector] 完成: dev={len(dev)} ({args.dev_out}), holdout={len(holdout)} ({args.holdout_out})")
    print(f"[Collector] 清单已写入: {args.manifest_out}")


if __name__ == "__main__":
    main()
