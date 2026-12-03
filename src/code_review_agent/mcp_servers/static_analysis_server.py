"""
MCP Server #3: Shift-Left 确定性静态扫描前置服务（Static Analysis & SARIF Preflight Server）

实现 Phase 2.3 核心能力：
1. 自动探测环境可用确定性扫描器，零侵入降级（缺失外部二进制时不报错、不阻塞流水线）：
   - Python : 内置高确定性 Python AST 静态规则 + 自动探测 `ruff` (F/E9/B/S) 与 `bandit` + 可选 `mypy`
   - C/C++  : 自动探测 `cppcheck` / `clang-tidy` + 内置高危不安全 C API 扫描规则
   - 通用   : 原生解析外部 CI 产出的 SARIF v2.1.0 报告（如 Semgrep / CodeQL）
2. Diff Hunk 精准对齐过滤：仅保留本次 Git Diff 改动窗口相关的静态问题，杜绝全文件历史陈旧告警刷屏。
3. 分层融合输出（Layered Fusion）：
   - `direct_findings`（高确定性缺陷）：语法错误、未定义符号、危险反序列化 (`pickle.loads` / `yaml.load` 缺 SafeLoader)、动态 `eval/exec`、C `gets()`、Cppcheck/SARIF `error` 级缺陷，直接生成结构化 Finding 并提示 LLM 无需重复报告低级/同类基础规则问题；
   - `static_clues`（中置信度线索）：如 SQL 动态拼接 (`S608`/`B608`)、可变默认参数 (`B006`)、`subprocess` 参数化核查、C/C++ 缓冲区操作等需结合跨文件调用链判断是否已做白名单/边界校验的线索，注入 Hunter 与 Security Auditor 上下文辅助深审。
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from code_review_agent.mcp_servers.git_server import parse_diff_hunk_ranges

mcp = MCPServer("static-analysis-mcp")

SCANNER_TIMEOUT_SECONDS = 12
PYTHON_EXTENSIONS = {".py"}
CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}

# 高确定性 Ruff 规则（无需跨文件语义即可 100% 确认的语法/未定义名称/严重错误）
RUFF_DIRECT_HIGH_RULES = {
    "E999",  # SyntaxError
    "F821",  # Undefined name
    "F601",  # Multi-value repeated key literal
    "F602",  # Multi-value repeated key variable
    "F704",  # yield outside function
    "F706",  # return outside function
    "F901",  # raise NotImplemented (instead of NotImplementedError)
    "S301",  # suspicious-pickle-usage
    "S307",  # suspicious-eval-usage
    "S506",  # unsafe-yaml-load
    "B012",  # jump-statement-in-finally (silently swallows exceptions!)
}

# 中置信度线索型 Ruff 规则（需结合上下文/调用链确认是否真构成生产缺陷）
RUFF_CLUE_RULES = {
    "B006",  # mutable-argument-default
    "B007",  # unused-loop-control-variable (when bug-prone)
    "B008",  # function-call-in-default-argument
    "B023",  # function-uses-loop-variable (late-binding closure bug)
    "S102",  # exec-builtin
    "S110",  # try-except-pass
    "S324",  # hashlib-insecure-hash-function
    "S602",  # subprocess-popen-with-shell-equals-true
    "S603",  # subprocess-without-shell-equals-true
    "S608",  # hardcoded-sql-expression
}

CPP_UNSAFE_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(r"\bgets\s*\("),
        "CPP-UNSAFE-GETS",
        "high_confidence",
        "调用已被标准废弃的无界输入函数 `gets()`，必然存在栈缓冲区溢出漏洞",
    ),
    (
        re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf)\s*\("),
        "CPP-UNBOUNDED-COPY",
        "clue",
        "使用无长度上界的字符串拷贝/格式化函数（建议核查输入长度上界或改用 `snprintf`/`std::string`）",
    ),
    (
        re.compile(r"\bmemcpy\s*\("),
        "CPP-MEMCPY-BOUNDS",
        "clue",
        "存在裸内存拷贝 `memcpy`，请结合跨文件调用方核查目标缓冲区容量与无符号长度下溢风险",
    ),
)


def _find_binary(name: str) -> str | None:
    """优先查找当前 Python 虚拟环境 sys.prefix/bin 目录，其次回退系统 PATH。"""
    candidates = [
        Path(sys.prefix) / "bin" / name,
        Path(sys.executable).parent / name,
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


def detect_available_scanners() -> dict[str, str | None]:
    """探测当前运行环境可用的静态分析工具路径。"""
    return {
        "python_ast": "builtin",
        "cpp_builtin": "builtin",
        "ruff": _find_binary("ruff"),
        "bandit": _find_binary("bandit"),
        "mypy": _find_binary("mypy"),
        "cppcheck": _find_binary("cppcheck"),
        "clang_tidy": _find_binary("clang-tidy"),
    }


def _resolve_repo_and_files(repo_path: str, file_paths: list[str]) -> tuple[Path, list[str]]:
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise ValueError(f"仓库目录不存在: {repo}")
    safe_rel: list[str] = []
    for fp in file_paths:
        target = (repo / fp).resolve()
        if target != repo and repo not in target.parents:
            continue
        if target.is_file():
            safe_rel.append(fp)
    return repo, safe_rel


def _line_in_hunks(line_no: int, hunk_ranges: list[tuple[int, int]], pad: int = 3) -> bool:
    if not hunk_ranges:
        return True
    return any((hs - pad) <= line_no <= (he + pad) for hs, he in hunk_ranges)


def _extract_added_line_numbers(diff_text: str) -> set[int]:
    """精确提取 unified diff 中新增/修改行在新文件中的 1-based 行号集合。"""
    added_lines: set[int] = set()
    curr_new_line: int | None = None
    hunk_re = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
    for raw in diff_text.splitlines():
        m = hunk_re.match(raw)
        if m:
            curr_new_line = int(m.group(1))
            continue
        if curr_new_line is None:
            continue
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            added_lines.add(curr_new_line)
            curr_new_line += 1
        elif raw.startswith("-"):
            continue
        else:
            curr_new_line += 1
    return added_lines


def _is_dynamic_expr(node: ast.AST) -> bool:
    """判断 AST 表达式是否包含非常量动态输入（如 JoinedStr f-string、Name、BinOp、Call、Subscript）。"""
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_is_dynamic_expr(elt) for elt in node.elts)
    return True


def _scan_python_builtin_ast(
    repo: Path,
    rel_path: str,
    added_lines: set[int],
    hunk_ranges: list[tuple[int, int]],
    has_diff: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    零外部依赖的确定性 Python AST 规则扫描（严格限定在本次新增/修改行，保证高精度零历史噪声）。
    """
    target = repo / rel_path
    source = target.read_text(encoding="utf-8", errors="replace")
    direct: list[dict[str, Any]] = []
    clues: list[dict[str, Any]] = []

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        err_line = int(exc.lineno or 1)
        if _line_in_hunks(err_line, hunk_ranges, pad=5):
            direct.append(
                {
                    "file": rel_path,
                    "line": err_line,
                    "rule_id": "PY-AST-SYNTAX",
                    "tool": "python_ast",
                    "category": "logic",
                    "severity": "high",
                    "confidence": 0.99,
                    "tier": "blocking",
                    "scope": "introduced",
                    "evidence": f"Python AST 解析语法错误 (line {err_line}): {exc.msg}",
                    "message": f"[Static:PY-AST-SYNTAX] 代码存在 Python 语法错误，运行将直接抛出 SyntaxError: {exc.msg}",
                }
            )
        return direct, clues

    # 解析文件内 from X import Y [as Z] 别名映射，防止 `from yaml import load` 绕过检测
    imported_call_aliases: dict[str, str] = {}
    for top_node in ast.walk(tree):
        if isinstance(top_node, ast.ImportFrom) and top_node.module:
            for alias in top_node.names:
                local_name = alias.asname or alias.name
                imported_call_aliases[local_name] = f"{top_node.module}.{alias.name}"
        elif isinstance(top_node, ast.Import):
            for alias in top_node.names:
                if alias.asname:
                    imported_call_aliases[alias.asname] = alias.name

    def _in_changed_scope(lineno: int) -> bool:
        # 若调用方传入了明确的 Git Diff：严格仅扫描 `+` 新增/修改行（纯删除 Diff 中 added_lines 为空，绝不误报相邻历史代码）
        if has_diff:
            return lineno in added_lines
        return _line_in_hunks(lineno, hunk_ranges, pad=2)

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 0)
        if not lineno or not _in_changed_scope(lineno):
            continue

        # 1. 可变默认参数（def fn(items=[]) / def fn(cfg={})） -> 作为高价值确定性线索交给 Hunter 核查是否发生原地修改
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for d in all_defaults:
                if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                    clues.append(
                        {
                            "file": rel_path,
                            "line": lineno,
                            "rule_id": "PY-AST-MUTABLE-DEFAULT",
                            "tool": "python_ast",
                            "category": "logic",
                            "message": f"函数 `{node.name}` 定义了可变默认参数 ({type(d).__name__})，若函数内或返回后被原地修改将导致跨请求状态串号",
                        }
                    )
                    break

        # 2. finally 块中直接 return/break/continue 静默吞掉未捕获异常
        if isinstance(node, ast.Try) and node.finalbody:
            for f_stmt in node.finalbody:
                for sub in ast.walk(f_stmt):
                    if isinstance(sub, (ast.Return, ast.Break, ast.Continue)) and _in_changed_scope(getattr(sub, "lineno", lineno)):
                        direct.append(
                            {
                                "file": rel_path,
                                "line": getattr(sub, "lineno", lineno),
                                "rule_id": "PY-AST-FINALLY-JUMP",
                                "tool": "python_ast",
                                "category": "reliability",
                                "severity": "high",
                                "confidence": 0.95,
                                "tier": "blocking",
                                "scope": "introduced",
                                "evidence": "finally 块内包含 return/break/continue 控制流跳转",
                                "message": "在 `finally` 块中使用 `return`/`break`/`continue` 会静默丢弃 `try` 块抛出的异常并掩盖真实故障",
                            }
                        )

        if not isinstance(node, ast.Call):
            continue

        # 提取被调函数全名（支持 `yaml.load` 及 `from yaml import load` 别名还原）
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = imported_call_aliases.get(node.func.id, node.func.id)
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            mod_prefix = imported_call_aliases.get(node.func.value.id, node.func.value.id)
            func_name = f"{mod_prefix}.{node.func.attr}"

        # 3. yaml.load 未指定 SafeLoader / CSafeLoader -> 高确定性反序列化 RCE
        if func_name == "yaml.load":
            loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            loader_arg = node.args[1] if len(node.args) >= 2 else loader_kw
            loader_src = ast.unparse(loader_arg) if loader_arg is not None else ""
            if "SafeLoader" not in loader_src and "BaseLoader" not in loader_src:
                direct.append(
                    {
                        "file": rel_path,
                        "line": lineno,
                        "rule_id": "PY-AST-UNSAFE-YAML",
                        "tool": "python_ast",
                        "category": "security",
                        "severity": "high",
                        "confidence": 0.97,
                        "tier": "blocking",
                        "blocking_security": True,
                        "scope": "introduced",
                        "evidence": f"line {lineno} 调用 yaml.load() 未显式指定 SafeLoader",
                        "message": "`yaml.load()` 未使用 `SafeLoader`（或 `yaml.safe_load`），解析不可信输入时存在任意代码执行（RCE）风险",
                    }
                )

        # 4. pickle.loads / pickle.load / marshal.loads -> 高危反序列化
        elif func_name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads"):
            direct.append(
                {
                    "file": rel_path,
                    "line": lineno,
                    "rule_id": "PY-AST-UNSAFE-PICKLE",
                    "tool": "python_ast",
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.95,
                    "tier": "blocking",
                    "blocking_security": True,
                    "scope": "introduced",
                    "evidence": f"line {lineno} 新增 {func_name}() 反序列化调用",
                    "message": f"使用不安全反序列化 `{func_name}()`，若字节流可被外部或缓存污染控制将直接导致任意代码执行",
                }
            )

        # 5. eval / exec 接收非常量动态表达式
        elif func_name in ("eval", "exec") and node.args and _is_dynamic_expr(node.args[0]):
            direct.append(
                {
                    "file": rel_path,
                    "line": lineno,
                    "rule_id": "PY-AST-DYNAMIC-EVAL",
                    "tool": "python_ast",
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.96,
                    "tier": "blocking",
                    "blocking_security": True,
                    "scope": "introduced",
                    "evidence": f"line {lineno} 对非常量表达式调用 {func_name}()",
                    "message": f"对动态表达式调用 `{func_name}()` 存在严重代码注入执行漏洞，请改用安全解析器（如 `ast.literal_eval` 或显式映射）",
                }
            )

        # 6. tempfile.mktemp -> 确定性 TOCTOU 漏洞
        elif func_name == "tempfile.mktemp":
            direct.append(
                {
                    "file": rel_path,
                    "line": lineno,
                    "rule_id": "PY-AST-MKTEMP-TOCTOU",
                    "tool": "python_ast",
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.95,
                    "tier": "blocking",
                    "blocking_security": True,
                    "scope": "introduced",
                    "evidence": f"line {lineno} 调用已弃用的 tempfile.mktemp()",
                    "message": "`tempfile.mktemp()` 仅生成路径而不原子创建文件描述符，存在符号链接竞态（TOCTOU）漏洞，应改用 `mkstemp` 或 `NamedTemporaryFile`",
                }
            )

        # 7. subprocess.*(..., shell=True) -> 作为强安全线索或动态拼接时高置信检出
        elif func_name.startswith("subprocess.") or func_name == "os.system":
            if func_name == "os.system" and node.args and _is_dynamic_expr(node.args[0]):
                clues.append(
                    {
                        "file": rel_path,
                        "line": lineno,
                        "rule_id": "PY-AST-OS-SYSTEM",
                        "tool": "python_ast",
                        "category": "security",
                        "message": "`os.system()` 执行动态命令表达式，请核查参数是否经过 `shlex.quote` 或受外部输入控制",
                    }
                )
            else:
                shell_kw = next((kw.value for kw in node.keywords if kw.arg == "shell"), None)
                is_shell_true = isinstance(shell_kw, ast.Constant) and shell_kw.value is True
                if is_shell_true and node.args and _is_dynamic_expr(node.args[0]):
                    clues.append(
                        {
                            "file": rel_path,
                            "line": lineno,
                            "rule_id": "PY-AST-SUBPROCESS-SHELL",
                            "tool": "python_ast",
                            "category": "security",
                            "message": f"`{func_name}(..., shell=True)` 传入动态命令参数，请结合调用链确认是否存在命令注入风险",
                        }
                    )

    return direct, clues


def _is_line_in_added_diff(
    rel: str,
    line_no: int,
    added_lines_map: dict[str, set[int]],
    hunks_map: dict[str, list[tuple[int, int]]],
    has_diff_map: dict[str, bool],
) -> bool:
    """严格判定静态扫描行是否属于本次新增/修改行（有 Diff 但纯删除时返回 False，杜绝误报历史遗留代码）。"""
    if has_diff_map.get(rel, False):
        return line_no in added_lines_map.get(rel, set())
    return _line_in_hunks(line_no, hunks_map.get(rel, []), pad=2)


def _run_ruff_scan(
    ruff_bin: str,
    repo: Path,
    py_files: list[str],
    added_lines_map: dict[str, set[int]],
    hunks_map: dict[str, list[tuple[int, int]]],
    has_diff_map: dict[str, bool],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not py_files:
        return [], []
    select_codes = ",".join(sorted(RUFF_DIRECT_HIGH_RULES | RUFF_CLUE_RULES))
    proc = subprocess.run(
        [
            ruff_bin,
            "check",
            "--select",
            select_codes,
            "--output-format",
            "json",
            "--no-cache",
            "--isolated",
            "--",
            *py_files,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=SCANNER_TIMEOUT_SECONDS,
        check=False,
    )
    if not proc.stdout.strip():
        return [], []

    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], []

    direct: list[dict[str, Any]] = []
    clues: list[dict[str, Any]] = []
    repo_resolved = repo.resolve()

    for it in items if isinstance(items, list) else []:
        raw_filename = str(it.get("filename") or "")
        try:
            rel = str(Path(raw_filename).resolve().relative_to(repo_resolved)).replace("\\", "/")
        except ValueError:
            rel = raw_filename.replace("\\", "/")
        code = str(it.get("code") or "")
        loc = it.get("location") or {}
        line_no = int(loc.get("row", 1) or 1)
        msg = str(it.get("message") or "").strip()

        if not _is_line_in_added_diff(rel, line_no, added_lines_map, hunks_map, has_diff_map):
            continue

        cat = "security" if code.startswith("S") else ("reliability" if code in ("B012", "S110") else "logic")
        if code in RUFF_DIRECT_HIGH_RULES:
            is_sec = cat == "security"
            direct.append(
                {
                    "file": rel,
                    "line": line_no,
                    "rule_id": f"RUFF-{code}",
                    "tool": "ruff",
                    "category": cat,
                    "severity": "high",
                    "confidence": 0.94,
                    "tier": "blocking",
                    "blocking_security": is_sec,
                    "scope": "introduced",
                    "evidence": f"Ruff 确定性规则 {code} 命中 line {line_no}",
                    "message": f"[Static:Ruff:{code}] {msg}",
                }
            )
        elif code in RUFF_CLUE_RULES:
            clues.append(
                {
                    "file": rel,
                    "line": line_no,
                    "rule_id": f"RUFF-{code}",
                    "tool": "ruff",
                    "category": cat,
                    "message": f"Ruff {code}: {msg}",
                }
            )
    return direct, clues


def _run_bandit_scan(
    bandit_bin: str,
    repo: Path,
    py_files: list[str],
    added_lines_map: dict[str, set[int]],
    hunks_map: dict[str, list[tuple[int, int]]],
    has_diff_map: dict[str, bool],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not py_files:
        return [], []
    proc = subprocess.run(
        [bandit_bin, "-f", "json", "-q", "-ll", "--", *py_files],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=SCANNER_TIMEOUT_SECONDS,
        check=False,
    )
    if not proc.stdout.strip():
        return [], []

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], []

    direct: list[dict[str, Any]] = []
    clues: list[dict[str, Any]] = []
    repo_resolved = repo.resolve()

    for res in payload.get("results", []) if isinstance(payload, dict) else []:
        raw_fn = str(res.get("filename") or "")
        try:
            rel = str(Path(repo / raw_fn).resolve().relative_to(repo_resolved)).replace("\\", "/")
        except ValueError:
            rel = raw_fn.lstrip("./").replace("\\", "/")
        line_no = int(res.get("line_number", 1) or 1)
        if not _is_line_in_added_diff(rel, line_no, added_lines_map, hunks_map, has_diff_map):
            continue

        test_id = str(res.get("test_id") or "BANDIT")
        sev = str(res.get("issue_severity") or "MEDIUM").upper()
        conf = str(res.get("issue_confidence") or "MEDIUM").upper()
        text = str(res.get("issue_text") or "").strip()

        # 仅当高严重度 + 高置信度且不依赖外部白名单消歧（如 B301 pickle / B506 yaml_load / B306 mktemp）时直接入库；
        # 其余（如 B602 shell=True / B608 SQL string）作为高优线索交由 Hunter + Security Auditor 结合调用链确认！
        if sev == "HIGH" and conf == "HIGH" and test_id in {"B301", "B306", "B506"}:
            direct.append(
                {
                    "file": rel,
                    "line": line_no,
                    "rule_id": f"BANDIT-{test_id}",
                    "tool": "bandit",
                    "category": "security",
                    "severity": "high",
                    "confidence": 0.95,
                    "tier": "blocking",
                    "blocking_security": True,
                    "scope": "introduced",
                    "evidence": f"Bandit {test_id} (HIGH/HIGH) 命中 line {line_no}",
                    "message": f"[Static:Bandit:{test_id}] {text}",
                }
            )
        else:
            clues.append(
                {
                    "file": rel,
                    "line": line_no,
                    "rule_id": f"BANDIT-{test_id}",
                    "tool": "bandit",
                    "category": "security",
                    "message": f"Bandit {test_id} ({sev}/{conf}): {text}",
                }
            )
    return direct, clues


def _run_mypy_scan(
    mypy_bin: str,
    repo: Path,
    py_files: list[str],
    added_lines_map: dict[str, set[int]],
    hunks_map: dict[str, list[tuple[int, int]]],
    has_diff_map: dict[str, bool],
) -> list[dict[str, Any]]:
    """可选轻量 mypy 静态类型线索扫描（仅将新增行的类型不匹配作为线索供 Hunter 核实，不直接阻断无存根依赖）。"""
    if not py_files:
        return []
    proc = subprocess.run(
        [
            mypy_bin,
            "--no-error-summary",
            "--hide-error-context",
            "--follow-imports=silent",
            "--ignore-missing-imports",
            "--show-error-codes",
            "--",
            *py_files,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=SCANNER_TIMEOUT_SECONDS,
        check=False,
    )
    clues: list[dict[str, Any]] = []
    repo_resolved = repo.resolve()
    diag_re = re.compile(r"^(.+?):(\d+):(?:\d+:)?\s*error:\s*(.+?)(?:\s+\[([a-z0-9_-]+)\])?$")
    for raw_ln in proc.stdout.splitlines():
        m = diag_re.match(raw_ln.strip())
        if not m:
            continue
        raw_fp, ln_s, msg, err_code = m.group(1), m.group(2), m.group(3), m.group(4) or "type"
        try:
            rel = str(Path(repo / raw_fp).resolve().relative_to(repo_resolved)).replace("\\", "/")
        except ValueError:
            rel = raw_fp.lstrip("./").replace("\\", "/")
        line_no = max(1, int(ln_s))
        if not _is_line_in_added_diff(rel, line_no, added_lines_map, hunks_map, has_diff_map):
            continue
        clues.append(
            {
                "file": rel,
                "line": line_no,
                "rule_id": f"MYPY-{err_code}",
                "tool": "mypy",
                "category": "logic",
                "message": f"mypy [{err_code}]: {msg}",
            }
        )
    return clues


def _scan_cpp_files(
    cppcheck_bin: str | None,
    clang_tidy_bin: str | None,
    repo: Path,
    cpp_files: list[str],
    added_lines_map: dict[str, set[int]],
    hunks_map: dict[str, list[tuple[int, int]]],
    has_diff_map: dict[str, bool],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not cpp_files:
        return [], []
    direct: list[dict[str, Any]] = []
    clues: list[dict[str, Any]] = []

    # 1. 内置零依赖 C/C++ 高危 API 扫描（严格限定本次新增行）
    for rel in cpp_files:
        lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, code_line in enumerate(lines, start=1):
            stripped = code_line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            if not _is_line_in_added_diff(rel, idx, added_lines_map, hunks_map, has_diff_map):
                continue
            for pat, rule_id, tier_kind, desc in CPP_UNSAFE_PATTERNS:
                if pat.search(stripped):
                    if tier_kind == "high_confidence":
                        direct.append(
                            {
                                "file": rel,
                                "line": idx,
                                "rule_id": rule_id,
                                "tool": "cpp_builtin",
                                "category": "security",
                                "severity": "high",
                                "confidence": 0.96,
                                "tier": "blocking",
                                "blocking_security": True,
                                "scope": "introduced",
                                "evidence": f"line {idx}: `{stripped[:60]}`",
                                "message": f"[Static:{rule_id}] {desc}",
                            }
                        )
                    else:
                        clues.append(
                            {
                                "file": rel,
                                "line": idx,
                                "rule_id": rule_id,
                                "tool": "cpp_builtin",
                                "category": "security",
                                "message": desc,
                            }
                        )

    # 2. 若环境装有 cppcheck，执行增量文件静态检查
    if cppcheck_bin:
        proc = subprocess.run(
            [
                cppcheck_bin,
                "--enable=warning,performance,portability",
                "--template={file}\t{line}\t{severity}\t{id}\t{message}",
                "--quiet",
                "--",
                *cpp_files,
            ],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=SCANNER_TIMEOUT_SECONDS,
            check=False,
        )
        output = f"{proc.stderr}\n{proc.stdout}"
        repo_resolved = repo.resolve()
        for raw_ln in output.splitlines():
            parts = raw_ln.split("\t", 4)
            if len(parts) != 5:
                continue
            raw_fp, ln_str, sev, cid, msg = parts
            try:
                line_no = max(1, int(ln_str))
            except ValueError:
                continue
            try:
                rel = str(Path(repo / raw_fp).resolve().relative_to(repo_resolved)).replace("\\", "/")
            except ValueError:
                rel = raw_fp.replace("\\", "/")
            if not _line_in_hunks(line_no, hunks_map.get(rel, []), pad=4):
                continue
            in_added_exact = _is_line_in_added_diff(rel, line_no, added_lines_map, hunks_map, has_diff_map)
            if sev == "error" and cid != "syntaxError" and in_added_exact:
                direct.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": f"CPPCHECK-{cid}",
                        "tool": "cppcheck",
                        "category": "reliability",
                        "severity": "high",
                        "confidence": 0.93,
                        "tier": "blocking",
                        "scope": "introduced",
                        "evidence": f"cppcheck error [{cid}] at line {line_no}",
                        "message": f"[Static:Cppcheck:{cid}] {msg}",
                    }
                )
            else:
                clues.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": f"CPPCHECK-{cid}",
                        "tool": "cppcheck",
                        "category": "reliability",
                        "message": f"Cppcheck {sev} ({cid}): {msg}",
                    }
                )

    # 3. 若环境装有 clang-tidy，执行增量 AST 线索检查
    if clang_tidy_bin:
        include_flags = [f"-I{repo / d}" for d in ("include", "src") if (repo / d).is_dir()]
        proc = subprocess.run(
            [clang_tidy_bin, "--quiet", *cpp_files, "--", "-std=c++17", *include_flags],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=SCANNER_TIMEOUT_SECONDS,
            check=False,
        )
        repo_resolved = repo.resolve()
        ct_re = re.compile(r"^(.+?):(\d+):\d+:\s*(warning|error):\s*(.+?)\s*\[([^\]]+)\]$")
        for raw_ln in proc.stdout.splitlines():
            m = ct_re.match(raw_ln.strip())
            if not m:
                continue
            raw_fp, ln_s, level, msg, check_id = m.groups()
            if "clang-diagnostic-error" in check_id:
                continue
            try:
                rel = str(Path(repo / raw_fp).resolve().relative_to(repo_resolved)).replace("\\", "/")
            except ValueError:
                rel = raw_fp.lstrip("./").replace("\\", "/")
            line_no = max(1, int(ln_s))
            if not _line_in_hunks(line_no, hunks_map.get(rel, []), pad=3):
                continue
            clues.append(
                {
                    "file": rel,
                    "line": line_no,
                    "rule_id": f"CLANG-TIDY:{check_id}",
                    "tool": "clang_tidy",
                    "category": "security" if ("cert-" in check_id or "bugprone-" in check_id) else "reliability",
                    "message": f"clang-tidy {level} [{check_id}]: {msg}",
                }
            )
    return direct, clues


def parse_sarif_report(
    sarif_path: str | Path,
    repo: Path,
    target_files: set[str] | None = None,
    hunks_map: dict[str, list[tuple[int, int]]] | None = None,
    added_lines_map: dict[str, set[int]] | None = None,
    has_diff_map: dict[str, bool] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    解析外部静态扫描工具（Semgrep / CodeQL / Clang Static Analyzer）生成的标准 SARIF v2.1.0 报告，
    并与当前 PR 变更文件及 Diff Hunk 对齐分层。
    """
    p = Path(sarif_path).expanduser()
    if not p.is_absolute():
        p = (repo / p).resolve()
    if not p.is_file():
        return [], []

    try:
        doc = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return [], []

    direct: list[dict[str, Any]] = []
    clues: list[dict[str, Any]] = []
    repo_resolved = repo.resolve()

    for run in doc.get("runs", []) if isinstance(doc, dict) else []:
        tool_driver = ((run.get("tool") or {}).get("driver") or {}).get("name") or "sarif"
        for res in run.get("results", []) or []:
            rule_id = str(res.get("ruleId") or "SARIF-RULE")
            level = str(res.get("level") or "warning").lower()
            msg_obj = res.get("message") or {}
            msg_text = str(msg_obj.get("text") if isinstance(msg_obj, dict) else msg_obj).strip()
            if not msg_text:
                continue

            locs = res.get("locations") or []
            if not locs:
                continue
            phys = (locs[0].get("physicalLocation") or {}) if isinstance(locs[0], dict) else {}
            art = phys.get("artifactLocation") or {}
            uri = str(art.get("uri") or "").removeprefix("file://")
            if not uri:
                continue
            try:
                cand_path = Path(uri)
                if cand_path.is_absolute():
                    rel = str(cand_path.resolve().relative_to(repo_resolved)).replace("\\", "/")
                else:
                    rel = uri.lstrip("./").replace("\\", "/")
            except ValueError:
                rel = uri.replace("\\", "/")

            if target_files is not None and rel not in target_files:
                continue

            region = phys.get("region") or {}
            line_no = max(1, int(region.get("startLine", 1) or 1))
            if hunks_map is not None and rel in hunks_map:
                if not _line_in_hunks(line_no, hunks_map[rel], pad=5):
                    continue

            is_sec = any(
                kw in f"{rule_id} {msg_text}".lower()
                for kw in ("sec", "inject", "xss", "ssrf", "traversal", "deserial", "taint", "auth", "crypto", "cwe")
            )
            cat = "security" if is_sec else "logic"
            allow_direct = True
            if added_lines_map is not None and has_diff_map is not None and has_diff_map.get(rel, False):
                allow_direct = line_no in added_lines_map.get(rel, set())

            if level == "error" and allow_direct:
                direct.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": f"SARIF:{rule_id}",
                        "tool": str(tool_driver),
                        "category": cat,
                        "severity": "high",
                        "confidence": 0.95,
                        "tier": "blocking",
                        "blocking_security": is_sec,
                        "scope": "introduced",
                        "evidence": f"{tool_driver} SARIF error [{rule_id}] at {rel}:{line_no}",
                        "message": f"[Static:{tool_driver}:{rule_id}] {msg_text}",
                    }
                )
            elif level in ("warning", "error"):
                clues.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": f"SARIF:{rule_id}",
                        "tool": str(tool_driver),
                        "category": cat,
                        "message": f"[{tool_driver}:{rule_id}] {msg_text}",
                    }
                )
    return direct, clues


def _dedup_static_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """合并不同静态扫描器（如 Python AST + Ruff + Bandit）在同一文件相近行报出的同类问题。"""
    deduped: list[dict[str, Any]] = []
    for item in items:
        fp = item.get("file")
        ln = int(item.get("line", 1))
        cat = item.get("category")
        merged = False
        for existing in deduped:
            if existing.get("file") == fp and abs(int(existing.get("line", 1)) - ln) <= 2 and existing.get("category") == cat:
                # 补充规则来源标记，不重复制造多条静态告警
                old_rule = str(existing.get("rule_id", ""))
                new_rule = str(item.get("rule_id", ""))
                if new_rule and new_rule not in old_rule:
                    existing["rule_id"] = f"{old_rule}+{new_rule}"
                merged = True
                break
        if not merged:
            deduped.append(dict(item))
    return deduped


@mcp.tool()
def run_static_preflight(
    repo_path: str,
    file_paths: list[str],
    file_diffs: dict[str, str] | None = None,
    sarif_path: str = "",
) -> dict[str, Any]:
    """
    对本次变更文件执行 Shift-Left 确定性静态前置扫描（自动探测可用扫描器并对齐 Diff Hunk）。
    返回分层结果：`direct_findings`（高确定性直接入库项）与 `static_clues`（按文件组织的上下文线索）。
    """
    repo, safe_files = _resolve_repo_and_files(repo_path, file_paths)
    diffs = file_diffs or {}
    scanners = detect_available_scanners()
    executed_scanners: list[str] = []
    unavailable = [k for k, v in scanners.items() if v is None]

    hunks_map: dict[str, list[tuple[int, int]]] = {}
    added_lines_map: dict[str, set[int]] = {}
    has_diff_map: dict[str, bool] = {}
    for fp in safe_files:
        d_txt = diffs.get(fp, "")
        hunks_map[fp] = parse_diff_hunk_ranges(d_txt)
        added_lines_map[fp] = _extract_added_line_numbers(d_txt)
        has_diff_map[fp] = bool(d_txt.strip())

    py_files = [fp for fp in safe_files if Path(fp).suffix.lower() in PYTHON_EXTENSIONS]
    cpp_files = [fp for fp in safe_files if Path(fp).suffix.lower() in CPP_EXTENSIONS]

    direct_all: list[dict[str, Any]] = []
    clues_all: list[dict[str, Any]] = []

    # 1. Python 内置确定性 AST 扫描
    if py_files:
        executed_scanners.append("python_ast")
    for fp in py_files:
        d_items, c_items = _scan_python_builtin_ast(
            repo=repo,
            rel_path=fp,
            added_lines=added_lines_map.get(fp, set()),
            hunk_ranges=hunks_map.get(fp, []),
            has_diff=has_diff_map.get(fp, False),
        )
        direct_all.extend(d_items)
        clues_all.extend(c_items)

    # 2. Ruff 快速规则扫描
    if scanners["ruff"] and py_files:
        try:
            r_direct, r_clues = _run_ruff_scan(
                scanners["ruff"], repo, py_files, added_lines_map, hunks_map, has_diff_map
            )
            direct_all.extend(r_direct)
            clues_all.extend(r_clues)
            executed_scanners.append("ruff")
        except Exception:
            unavailable.append("ruff:runtime_error")

    # 3. Bandit 安全反模式扫描
    if scanners["bandit"] and py_files:
        try:
            b_direct, b_clues = _run_bandit_scan(
                scanners["bandit"], repo, py_files, added_lines_map, hunks_map, has_diff_map
            )
            direct_all.extend(b_direct)
            clues_all.extend(b_clues)
            executed_scanners.append("bandit")
        except Exception:
            unavailable.append("bandit:runtime_error")

    # 4. 可选 mypy 静态类型线索扫描
    if scanners["mypy"] and py_files:
        try:
            m_clues = _run_mypy_scan(
                scanners["mypy"], repo, py_files, added_lines_map, hunks_map, has_diff_map
            )
            clues_all.extend(m_clues)
            executed_scanners.append("mypy")
        except Exception:
            unavailable.append("mypy:runtime_error")

    # 5. C/C++ 内置 + Cppcheck + Clang-Tidy 扫描
    if cpp_files:
        executed_scanners.append("cpp_builtin")
        try:
            c_direct, c_clues = _scan_cpp_files(
                scanners["cppcheck"],
                scanners["clang_tidy"],
                repo,
                cpp_files,
                added_lines_map,
                hunks_map,
                has_diff_map,
            )
            direct_all.extend(c_direct)
            clues_all.extend(c_clues)
            if scanners["cppcheck"]:
                executed_scanners.append("cppcheck")
            if scanners["clang_tidy"]:
                executed_scanners.append("clang_tidy")
        except Exception:
            unavailable.append("cpp_scanners:runtime_error")

    # 6. 外部 SARIF 2.1.0 报告融合（Semgrep / CodeQL 等）
    if sarif_path:
        s_direct, s_clues = parse_sarif_report(
            sarif_path=sarif_path,
            repo=repo,
            target_files=set(safe_files),
            hunks_map=hunks_map,
            added_lines_map=added_lines_map,
            has_diff_map=has_diff_map,
        )
        direct_all.extend(s_direct)
        clues_all.extend(s_clues)
        if s_direct or s_clues:
            executed_scanners.append("sarif")

    deduped_direct = _dedup_static_items(direct_all)
    for item in deduped_direct:
        item["source"] = "static_preflight"
        item["deterministic"] = True

    # 若同一位置且同类别已被高确定性 direct_findings 覆盖，不再重复塞入 static_clues
    filtered_clues: list[dict[str, Any]] = []
    for cl in _dedup_static_items(clues_all):
        covered = any(
            d.get("file") == cl.get("file")
            and d.get("category") == cl.get("category")
            and abs(int(d.get("line", 1)) - int(cl.get("line", 1))) <= 2
            for d in deduped_direct
        )
        if not covered:
            filtered_clues.append(cl)

    clues_by_file: dict[str, list[dict[str, Any]]] = {}
    for cl in filtered_clues:
        clues_by_file.setdefault(str(cl["file"]), []).append(cl)

    return {
        "available_scanners": executed_scanners,
        "degraded_scanners": unavailable,
        "direct_findings": deduped_direct,
        "static_clues": filtered_clues,
        "clues_by_file": clues_by_file,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")
