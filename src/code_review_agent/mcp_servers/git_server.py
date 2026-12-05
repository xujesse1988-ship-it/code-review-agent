"""
MCP Server #1: Git MCP Server

提供只读、安全的 Git 信息检索工具（防路径穿越、防命令注入、带输出截断）：
- get_changed_files: 获取两个 ref 之间（或工作区）的变更文件列表
- get_file_diff: 获取指定文件的 unified diff
- read_file_lines: 按行号分页读取文件内容
- read_diff_hunk_windows: 解析 unified diff hunk 区间并结合 AST 函数边界动态拉取上下文窗口（修复大文件硬编码截断）
- get_recent_commits: 获取文件最近提交记录（辅助判断修改背景与热点）
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("git-mcp")

GIT_TIMEOUT_SECONDS = 15
HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _resolve_repo(repo_path: str) -> Path:
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise ValueError(f"仓库目录不存在: {repo}")
    return repo


def _resolve_safe_file(repo: Path, file_path: str) -> Path:
    target = (repo / file_path).resolve()
    if target != repo and repo not in target.parents:
        raise ValueError(f"非法路径越界访问: {file_path}")
    if not target.is_file():
        raise FileNotFoundError(f"文件不存在: {file_path}")
    return target


def _run_git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} 失败: {proc.stderr.strip()}")
    return proc.stdout


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    return f"{text[:max_chars]}\n... [已截断，省略 {omitted} 字符]"


def parse_diff_hunk_ranges(diff_text: str) -> list[tuple[int, int]]:
    """
    从 unified diff 解析新文件侧的 hunk 行号区间 [(start_line, end_line), ...]（1-based 闭区间）。
    """
    ranges: list[tuple[int, int]] = []
    for line in diff_text.splitlines():
        m = HUNK_HEADER_RE.match(line)
        if not m:
            continue
        new_start = int(m.group(1))
        new_count = int(m.group(2)) if m.group(2) is not None else 1
        if new_count <= 0:
            start = max(1, new_start)
            end = start
        else:
            start = max(1, new_start)
            end = max(start, new_start + new_count - 1)
        ranges.append((start, end))
    return ranges


def merge_line_windows(
    raw_windows: list[tuple[int, int]],
    total_lines: int,
    gap_tolerance: int = 8,
) -> list[tuple[int, int]]:
    """将多个上下游窗口裁剪至 [1, total_lines] 并合并重叠或紧邻区间。"""
    if total_lines <= 0:
        return []
    clamped = []
    for s, e in raw_windows:
        cs = max(1, min(total_lines, int(s)))
        ce = max(cs, min(total_lines, int(e)))
        clamped.append((cs, ce))
    if not clamped:
        return [(1, min(total_lines, 200))]

    clamped.sort(key=lambda x: (x[0], x[1]))
    merged: list[tuple[int, int]] = [clamped[0]]
    for curr_s, curr_e in clamped[1:]:
        prev_s, prev_e = merged[-1]
        if curr_s <= prev_e + gap_tolerance:
            merged[-1] = (prev_s, max(prev_e, curr_e))
        else:
            merged.append((curr_s, curr_e))
    return merged


@mcp.tool()
def get_changed_files(
    repo_path: str,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
) -> list[dict[str, str]]:
    """获取变更文件列表。支持 WORKTREE（工作区对比 HEAD）与 STAGED（暂存区 git diff --cached）。"""
    repo = _resolve_repo(repo_path)
    upper_base = base_ref.upper()
    if upper_base == "WORKTREE":
        out = _run_git(repo, ["diff", "--name-status", "HEAD"])
    elif upper_base == "STAGED":
        out = _run_git(repo, ["diff", "--cached", "--name-status"])
    else:
        out = _run_git(repo, ["diff", "--name-status", f"{base_ref}..{head_ref}"])

    results: list[dict[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0].strip()
        # 处理重命名（R100 old new）取新路径
        path = parts[-1].strip()
        if status.startswith("D"):
            continue  # 已删除文件不参与代码审查
        results.append({"path": path, "status": status})
    return results


@mcp.tool()
def get_commit_status_changes(
    repo_path: str,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
) -> list[dict[str, str]]:
    """获取包含已删除（D）与重命名（R）原路径的完整文件状态变更，用于增量审查自动消警。"""
    repo = _resolve_repo(repo_path)
    upper_base = base_ref.upper()
    if upper_base == "WORKTREE":
        out = _run_git(repo, ["diff", "--name-status", "HEAD"])
    elif upper_base == "STAGED":
        out = _run_git(repo, ["diff", "--cached", "--name-status"])
    else:
        out = _run_git(repo, ["diff", "--name-status", f"{base_ref}..{head_ref}"])

    entries: list[dict[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0].strip()
        if status.startswith("R") and len(parts) >= 3:
            entries.append({"status": status, "old_path": parts[1].strip(), "path": parts[2].strip()})
        else:
            p = parts[-1].strip()
            entries.append({"status": status, "old_path": p, "path": p})
    return entries


@mcp.tool()
def resolve_commit_sha(
    repo_path: str,
    ref: str = "HEAD",
) -> str:
    """将 Git ref 解析为完整 40 位 Commit SHA（WORKTREE / STAGED 原样返回）。"""
    upper = ref.strip().upper()
    if upper in ("WORKTREE", "STAGED"):
        return upper
    repo = _resolve_repo(repo_path)
    return _run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).strip()


@mcp.tool()
def is_ancestor_commit(
    repo_path: str,
    ancestor_ref: str,
    descendant_ref: str = "HEAD",
) -> bool:
    """检查 ancestor_ref 是否为 descendant_ref 的合法祖先提交（识别 Force-Push / Rebase）。"""
    if not ancestor_ref or ancestor_ref.upper() in ("WORKTREE", "STAGED"):
        return False
    repo = _resolve_repo(repo_path)
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor_ref, descendant_ref],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )
    return proc.returncode == 0


@mcp.tool()
def get_file_diff(
    repo_path: str,
    file_path: str,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    max_chars: int = 12000,
) -> str:
    """获取单个文件的 unified diff（默认上下文 3 行，带截断保护）。"""
    repo = _resolve_repo(repo_path)
    _resolve_safe_file(repo, file_path)
    upper_base = base_ref.upper()
    if upper_base == "WORKTREE":
        diff = _run_git(repo, ["diff", "-U3", "HEAD", "--", file_path])
    elif upper_base == "STAGED":
        diff = _run_git(repo, ["diff", "--cached", "-U3", "--", file_path])
    else:
        diff = _run_git(repo, ["diff", "-U3", f"{base_ref}..{head_ref}", "--", file_path])
    return _truncate(diff, max_chars) if diff.strip() else "(无文本差异)"


@mcp.tool()
def read_file_lines(
    repo_path: str,
    file_path: str,
    start_line: int = 1,
    end_line: int = 150,
    max_chars: int = 12000,
) -> str:
    """按行号范围读取仓库文件内容，返回带行号的文本。"""
    repo = _resolve_repo(repo_path)
    try:
        target = _resolve_safe_file(repo, file_path)
    except FileNotFoundError:
        # 模型常会探测 pyproject.toml / setup.py 等并不存在的文件：返回可读提示而非抛异常刷屏日志
        return f"(文件不存在: {file_path})"
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return ""
    start = max(1, start_line)
    end = min(len(lines), max(start, end_line))
    numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
    return _truncate(numbered, max_chars)


@mcp.tool()
def read_diff_hunk_windows(
    repo_path: str,
    file_path: str,
    diff_text: str,
    context_lines: int = 40,
    symbol_ranges: list[list[int]] | None = None,
    max_chars: int = 14000,
) -> str:
    """
    根据 unified diff 的 @@ hunk 区间动态计算文件上下文窗口（上下各扩展 context_lines 行，
    并对齐传入的所属 AST 函数/类边界 symbol_ranges），彻底解决大文件 400 行硬编码截断。
    """
    repo = _resolve_repo(repo_path)
    target = _resolve_safe_file(repo, file_path)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    if total == 0:
        return ""

    hunk_ranges = parse_diff_hunk_ranges(diff_text)
    raw_windows: list[tuple[int, int]] = []
    pad = max(5, context_lines)
    for h_start, h_end in hunk_ranges:
        raw_windows.append((max(1, h_start - pad), min(total, h_end + pad)))

    for sr in symbol_ranges or []:
        if isinstance(sr, (list, tuple)) and len(sr) == 2:
            s_start, s_end = int(sr[0]), int(sr[1])
            if s_end - s_start <= 200:
                raw_windows.append((s_start, s_end))
            else:
                # 超长类/函数至少保留签名头部上下文
                raw_windows.append((s_start, min(total, s_start + 15)))

    windows = merge_line_windows(raw_windows, total_lines=total, gap_tolerance=8)

    # 小文件或单窗口完整覆盖整文件时直接输出全文
    if len(windows) == 1 and windows[0] == (1, total):
        numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(1, total + 1))
        return _truncate(numbered, max_chars)

    chunks: list[str] = [
        f"# 文件共 {total} 行，按 Diff Hunk 动态提取窗口: {[f'{s}..{e}' for s, e in windows]}"
    ]
    prev_end = 0
    for w_start, w_end in windows:
        if w_start > prev_end + 1:
            chunks.append(f"... [省略未改动代码 {prev_end + 1}..{w_start - 1} 行] ...")
        chunks.extend(f"{i}: {lines[i - 1]}" for i in range(w_start, w_end + 1))
        prev_end = w_end
    if prev_end < total:
        chunks.append(f"... [省略未改动代码 {prev_end + 1}..{total} 行] ...")

    return _truncate("\n".join(chunks), max_chars)


@mcp.tool()
def get_recent_commits(
    repo_path: str,
    file_path: str,
    limit: int = 5,
) -> list[dict[str, str]]:
    """获取指定文件最近的提交记录，帮助理解代码演进背景。"""
    repo = _resolve_repo(repo_path)
    _resolve_safe_file(repo, file_path)
    fmt = "%h%x1f%an%x1f%ad%x1f%s"
    out = _run_git(
        repo,
        ["log", f"-n{max(1, min(limit, 20))}", "--date=short", f"--pretty=format:{fmt}", "--", file_path],
    )
    commits: list[dict[str, str]] = []
    for line in out.splitlines():
        parts = line.split("\x1f")
        if len(parts) == 4:
            commits.append(
                {"hash": parts[0], "author": parts[1], "date": parts[2], "subject": parts[3]}
            )
    return commits


if __name__ == "__main__":
    mcp.run(transport="stdio")
