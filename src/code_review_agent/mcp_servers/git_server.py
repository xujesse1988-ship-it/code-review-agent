"""
MCP Server #1: Git MCP Server

提供只读、安全的 Git 信息检索工具（防路径穿越、防命令注入、带输出截断）：
- get_changed_files: 获取两个 ref 之间（或工作区）的变更文件列表
- get_file_diff: 获取指定文件的 unified diff
- read_file_lines: 按行号分页读取文件内容
- get_recent_commits: 获取文件最近提交记录（辅助判断修改背景与热点）
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("git-mcp")

GIT_TIMEOUT_SECONDS = 15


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


@mcp.tool()
def get_changed_files(
    repo_path: str,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
) -> list[dict[str, str]]:
    """获取变更文件列表。若 base_ref='WORKTREE'，则对比 HEAD 与当前工作区未提交变更。"""
    repo = _resolve_repo(repo_path)
    if base_ref.upper() == "WORKTREE":
        out = _run_git(repo, ["diff", "--name-status", "HEAD"])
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
    if base_ref.upper() == "WORKTREE":
        diff = _run_git(repo, ["diff", "-U3", "HEAD", "--", file_path])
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
    target = _resolve_safe_file(repo, file_path)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, start_line)
    end = min(len(lines), max(start, end_line))
    numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
    return _truncate(numbered, max_chars)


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
