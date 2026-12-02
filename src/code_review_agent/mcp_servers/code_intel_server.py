"""
MCP Server #2: Tree-sitter Code-Intel MCP Server

基于 Tree-sitter AST 提供精准的代码结构与跨文件上下文检索（跳过注释与字符串误匹配）：
- extract_file_symbols: 提取文件内所有类、函数、方法的符号与行号范围
- find_symbol_definition: 跨仓库查找指定函数/类的定义代码片段
- find_symbol_references: 跨仓库查找指定符号的真实调用点/引用点及其所在函数上下文
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

import tree_sitter_python as tspython
from mcp.server.mcpserver import MCPServer
from tree_sitter import Language, Node, Parser

mcp = MCPServer("code-intel-mcp")

PY_LANGUAGE = Language(tspython.language())
IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", "dist", "build"}


def _make_parser() -> Parser:
    return Parser(PY_LANGUAGE)


def _iter_python_files(repo: Path) -> Iterator[Path]:
    for path in sorted(repo.rglob("*.py")):
        if any(part in IGNORED_DIRS for part in path.relative_to(repo).parts):
            continue
        if path.is_file():
            yield path


def _node_text(source_bytes: bytes, node: Node) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _enclosing_symbol(source_bytes: bytes, node: Node) -> str:
    """向上遍历 AST，找到当前引用所在的最近函数/类名。"""
    curr = node.parent
    names: list[str] = []
    while curr is not None:
        if curr.type in ("function_definition", "class_definition"):
            name_node = curr.child_by_field_name("name")
            if name_node is not None:
                names.append(_node_text(source_bytes, name_node))
        curr = curr.parent
    return ".".join(reversed(names)) if names else "<module>"


def _extract_symbols_from_tree(source_bytes: bytes, root: Node) -> list[dict]:
    symbols: list[dict] = []

    def walk(node: Node, parent_class: str | None = None) -> None:
        if node.type == "class_definition":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                cls_name = _node_text(source_bytes, name_node)
                first_line = _node_text(source_bytes, node).splitlines()[0]
                symbols.append(
                    {
                        "name": cls_name,
                        "qualified_name": cls_name,
                        "kind": "class",
                        "start_line": node.start_point.row + 1,
                        "end_line": node.end_point.row + 1,
                        "signature": first_line,
                    }
                )
                for child in node.children:
                    walk(child, parent_class=cls_name)
                return

        if node.type == "function_definition":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_name = _node_text(source_bytes, name_node)
                first_line = _node_text(source_bytes, node).splitlines()[0]
                symbols.append(
                    {
                        "name": fn_name,
                        "qualified_name": f"{parent_class}.{fn_name}" if parent_class else fn_name,
                        "kind": "method" if parent_class else "function",
                        "start_line": node.start_point.row + 1,
                        "end_line": node.end_point.row + 1,
                        "signature": first_line,
                    }
                )
            return

        for child in node.children:
            walk(child, parent_class=parent_class)

    walk(root)
    return symbols


@mcp.tool()
def extract_file_symbols(repo_path: str, file_path: str) -> list[dict]:
    """用 Tree-sitter 解析 Python 文件，提取所有类、函数、方法的符号名、类型与行号范围。"""
    repo = Path(repo_path).expanduser().resolve()
    target = (repo / file_path).resolve()
    if target != repo and repo not in target.parents:
        raise ValueError(f"非法路径越界访问: {file_path}")
    if not target.is_file():
        raise FileNotFoundError(f"文件不存在: {file_path}")

    source_bytes = target.read_bytes()
    tree = _make_parser().parse(source_bytes)
    return _extract_symbols_from_tree(source_bytes, tree.root_node)


@mcp.tool()
def find_symbol_definition(
    repo_path: str,
    symbol_name: str,
    max_results: int = 10,
) -> list[dict]:
    """跨仓库用 AST 检索指定函数/类的定义及其代码片段（最多返回 30 行）。"""
    repo = Path(repo_path).expanduser().resolve()
    parser = _make_parser()
    hits: list[dict] = []

    for py_file in _iter_python_files(repo):
        source_bytes = py_file.read_bytes()
        lines = source_bytes.decode("utf-8", errors="replace").splitlines()
        tree = parser.parse(source_bytes)
        for sym in _extract_symbols_from_tree(source_bytes, tree.root_node):
            if sym["name"] == symbol_name or sym["qualified_name"] == symbol_name:
                start = sym["start_line"]
                end = min(sym["end_line"], start + 29)
                snippet = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
                hits.append(
                    {
                        "file": str(py_file.relative_to(repo)),
                        "kind": sym["kind"],
                        "qualified_name": sym["qualified_name"],
                        "start_line": start,
                        "end_line": sym["end_line"],
                        "snippet": snippet,
                    }
                )
                if len(hits) >= max_results:
                    return hits
    return hits


@mcp.tool()
def find_symbol_references(
    repo_path: str,
    symbol_name: str,
    exclude_file: str = "",
    max_results: int = 15,
) -> list[dict]:
    """
    跨仓库用 AST 查找指定符号的真实引用/调用点（自动跳过注释与字符串），
    并返回所在函数名与前后 3 行代码上下文。
    """
    repo = Path(repo_path).expanduser().resolve()
    parser = _make_parser()
    hits: list[dict] = []

    for py_file in _iter_python_files(repo):
        rel = str(py_file.relative_to(repo))
        if exclude_file and rel == exclude_file:
            continue

        source_bytes = py_file.read_bytes()
        lines = source_bytes.decode("utf-8", errors="replace").splitlines()
        tree = parser.parse(source_bytes)

        seen_lines: set[int] = set()

        def walk(node: Node) -> None:
            if len(hits) >= max_results:
                return
            if node.type == "identifier" and _node_text(source_bytes, node) == symbol_name:
                # 排除函数/类定义本身的名字节点
                if node.parent and node.parent.type in ("function_definition", "class_definition"):
                    if node.parent.child_by_field_name("name") == node:
                        return
                line_no = node.start_point.row + 1
                if line_no not in seen_lines:
                    seen_lines.add(line_no)
                    ctx_start = max(1, line_no - 3)
                    ctx_end = min(len(lines), line_no + 3)
                    snippet = "\n".join(f"{i}: {lines[i - 1]}" for i in range(ctx_start, ctx_end + 1))
                    hits.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "enclosing_symbol": _enclosing_symbol(source_bytes, node),
                            "snippet": snippet,
                        }
                    )
                return

            for child in node.children:
                walk(child)

        walk(tree.root_node)
        if len(hits) >= max_results:
            break

    return hits


if __name__ == "__main__":
    mcp.run(transport="stdio")
