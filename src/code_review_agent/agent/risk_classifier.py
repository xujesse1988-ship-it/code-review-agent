"""
风险分级分类器与动态算力/审批路由模块（Risk-Based Classifier & CODEOWNERS Router）

实现 Phase 1.2 核心能力：
1. 保留低价值文件过滤（空 Diff、纯注释/空白改动、极小 __init__.py）；
2. 解析仓库 CODEOWNERS（兼容 .github/CODEOWNERS、CODEOWNERS、docs/CODEOWNERS 后置覆盖规则）；
3. 结合敏感路径模式、高危代码操作特征与变更规模，为单文件与整次 PR 判定 L0 / L1 / L2 风险等级；
4. 输出动态算力预算与审批建议：
   - L0（低风险）：轻量单模型、max_explore_steps=0、不启用交叉审核、recommended_human_approvals=0
   - L1（中风险）：启用 Mode A（异构审-验分离）+ 高危/安全项启用 Mode B、recommended_human_approvals=1
   - L2（高风险）：max_explore_steps=6、全量启用 Mode B 双异构 Critic + Tie-breaker、recommended_human_approvals=2 + CODEOWNERS
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from code_review_agent.config import DEFAULT_SENSITIVE_PATH_PATTERNS

TIER_RANK = {"L0": 0, "L1": 1, "L2": 2}

L2_DIFF_SIGNALS: tuple[tuple[str, str], ...] = (
    ("shell=true", "Diff 包含 shell=True 子进程执行高危特征"),
    ("subprocess.", "Diff 涉及子进程命令调用"),
    ("os.system(", "Diff 涉及系统命令执行"),
    ("eval(", "Diff 包含动态代码执行 eval()"),
    ("exec(", "Diff 包含动态代码执行 exec()"),
    ("pickle.loads", "Diff 包含不安全反序列化 pickle.loads"),
    ("threading.lock", "Diff 涉及多线程互斥锁并发原语"),
    ("asyncio.lock", "Diff 涉及异步协程互斥锁"),
    ("std::mutex", "Diff 涉及 C++ 互斥锁临界区"),
    ("std::lock_guard", "Diff 涉及 C++ 锁守卫临界区"),
    ("decimal", "Diff 涉及金融高精度金额计算"),
    ("select ", "Diff 涉及数据库 SQL 查询语句构造"),
    ("update ", "Diff 涉及数据库 SQL 更新语句构造"),
    ("delete from", "Diff 涉及数据库 SQL 删除语句构造"),
    ("watchdog", "Diff 涉及硬件/实时看门狗逻辑"),
)

L0_FILE_HINTS: tuple[str, ...] = (
    "tests/",
    "test_",
    "_test.py",
    "conftest.py",
    "constants.py",
    "version.py",
)

NON_TRIVIAL_CODE_TOKENS: tuple[str, ...] = (
    "def ",
    "class ",
    "if ",
    "elif ",
    "for ",
    "while ",
    "try:",
    "except",
    "async ",
    "await ",
    "sleep(",
    "encode(",
    "decode(",
    'f"',
    "f'",
    "socket",
    "open(",
    "path(",
    "pathlib",
    "os.path",
    "os.remove(",
    "os.unlink(",
    "os.replace(",
    "os.rename(",
    "os.chmod(",
    "os.mkdir(",
    "os.makedirs(",
    "shutil.",
    "tempfile.",
    "read_text(",
    "write_text(",
    "read_bytes(",
    "write_bytes(",
    "readline(",
    "readlines(",
    "writelines(",
    "glob(",
    "rglob(",
    "iterdir(",
    "connect(",
    "sendall(",
    "recv(",
    "execute(",
    "executemany(",
    "cursor(",
    "requests.",
    "httpx.",
    "aiohttp",
    "urllib",
    "json.loads(",
    "yaml.load(",
    "lock",
    "thread",
    "subprocess",
    "__aenter__",
    "__aexit__",
    "ofstream",
    "ifstream",
    "fstream",
    "fopen(",
    "memcpy(",
    "strcpy(",
    "snprintf(",
    "reinterpret_cast",
)

CRITICAL_OWNER_KEYWORDS: tuple[str, ...] = (
    "security",
    "sec",
    "payment",
    "billing",
    "finance",
    "core",
    "infra",
    "embedded",
    "safety",
)


@dataclass(frozen=True)
class FileRiskAssessment:
    path: str
    risk_tier: str  # "L0" | "L1" | "L2"
    changed_lines: int
    reasons: list[str]
    codeowners: list[str]
    matched_owner_pattern: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PRRiskReport:
    risk_tier: str  # "L0" | "L1" | "L2"
    recommended_human_approvals: int
    max_explore_steps: int
    hunter_role: str
    verification_mode: str  # "none" | "mode_a_plus_high_b" | "mode_b_all"
    codeowners: list[str]
    reasons: list[str]
    total_changed_lines: int
    file_assessments: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_comment_only_diff(diff_text: str) -> bool:
    """检查 Diff 中是否只有空行或注释变更。"""
    changed_code_lines: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")):
            body = line[1:].strip()
            if not body or body.startswith(("#", "//", "/*", "*")):
                continue
            changed_code_lines.append(body)
    return len(changed_code_lines) == 0


def extract_changed_code_lines(diff_text: str) -> list[str]:
    """提取 Diff 中所有新增或删除的有效代码行。"""
    lines: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")):
            body = line[1:].strip()
            if body and not body.startswith(("#", "//", "/*", "*")):
                lines.append(body)
    return lines


def parse_codeowners(repo_path: str | Path) -> list[tuple[str, list[str]]]:
    """解析仓库内 CODEOWNERS 文件，返回按顺序排列的 (pattern, [owners]) 列表。"""
    repo = Path(repo_path).expanduser().resolve()
    candidates = [
        repo / ".github" / "CODEOWNERS",
        repo / "CODEOWNERS",
        repo / "docs" / "CODEOWNERS",
    ]
    target = next((p for p in candidates if p.is_file()), None)
    if target is None:
        return []

    rules: list[tuple[str, list[str]]] = []
    for raw_line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # 去除行内注释
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            pattern = parts[0]
            owners = [o for o in parts[1:] if o]
            if owners:
                rules.append((pattern, owners))
    return rules


def _codeowners_pattern_matches(file_path: str, pattern: str) -> bool:
    norm_path = file_path.replace("\\", "/").lstrip("/")
    pat = pattern.strip()
    if not pat:
        return False
    if pat == "*":
        return True

    anchored = pat.startswith("/")
    clean_pat = pat.lstrip("/")

    # 目录前缀匹配（如 auth/ 或 /src/billing/）
    if clean_pat.endswith("/"):
        if anchored:
            return norm_path.startswith(clean_pat)
        return norm_path.startswith(clean_pat) or f"/{clean_pat}" in f"/{norm_path}"

    # 不含斜杠的通配或文件名模式（如 *.cpp 或 Makefile）匹配任意层级 basename
    if "/" not in clean_pat:
        basename = Path(norm_path).name
        return fnmatch.fnmatchcase(basename, clean_pat) or fnmatch.fnmatchcase(norm_path, clean_pat)

    # 含 ** 的递归通配转换为正则匹配
    regex_str = re.escape(clean_pat)
    regex_str = regex_str.replace(r"\*\*/", "(?:.+/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    if anchored:
        regex_str = f"^{regex_str}(?:/.*)?$"
    else:
        regex_str = f"(?:^|/){regex_str}(?:/.*)?$"
    return re.search(regex_str, norm_path) is not None


def match_codeowners(
    file_path: str,
    rules: list[tuple[str, list[str]]],
) -> tuple[list[str], str | None]:
    """按 GitHub CODEOWNERS 语义匹配（最后一条命中的规则生效）。"""
    matched_owners: list[str] = []
    matched_pattern: str | None = None
    for pattern, owners in rules:
        if _codeowners_pattern_matches(file_path, pattern):
            matched_owners = list(owners)
            matched_pattern = pattern
    return matched_owners, matched_pattern


def classify_file_risk(
    file_path: str,
    diff_text: str,
    codeowners_rules: list[tuple[str, list[str]]] | None = None,
    sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATH_PATTERNS,
) -> FileRiskAssessment:
    """结合路径敏感度、Diff 高危特征、变更行数与 CODEOWNERS 判定单文件风险等级。"""
    norm_path = file_path.replace("\\", "/").lower()
    changed_lines_list = extract_changed_code_lines(diff_text)
    changed_count = len(changed_lines_list)
    diff_lower = "\n".join(changed_lines_list).lower()

    owners, matched_pat = match_codeowners(file_path, codeowners_rules or [])
    l2_reasons: list[str] = []

    # 1. 敏感路径匹配
    for pat in sensitive_patterns:
        p_low = pat.lower()
        if p_low in norm_path:
            l2_reasons.append(f"命中敏感路径/模块规则 `{pat}`")
            break

    # 2. Diff 高危操作信号匹配
    for token, desc in L2_DIFF_SIGNALS:
        if token in diff_lower:
            # SQL SELECT 仅在伴随动态插值（f-string / format / %）时升为 L2，避免普通只读常量误升
            if token == "select " and not any(sym in diff_lower for sym in ('f"', "f'", ".format(", "% ")):
                continue
            l2_reasons.append(desc)
            break

    # 3. 关键领域 CODEOWNERS 命中或单文件大规模改动
    if owners and matched_pat and matched_pat != "*":
        if any(kw in owner.lower() for owner in owners for kw in CRITICAL_OWNER_KEYWORDS):
            l2_reasons.append(f"命中高敏团队 CODEOWNERS ({', '.join(owners)})")
    if changed_count >= 150:
        l2_reasons.append(f"单文件变更规模较大 ({changed_count} 行有效代码)")

    if l2_reasons:
        return FileRiskAssessment(
            path=file_path,
            risk_tier="L2",
            changed_lines=changed_count,
            reasons=l2_reasons,
            codeowners=owners,
            matched_owner_pattern=matched_pat,
        )

    # 判定是否满足 L0（纯测试/常量/类型桩或极小无分支无 I/O 改动）
    is_l0_hint_file = norm_path.endswith(".pyi") or any(h in norm_path for h in L0_FILE_HINTS)
    has_non_trivial_logic = any(tok in diff_lower for tok in NON_TRIVIAL_CODE_TOKENS)

    if is_l0_hint_file and changed_count <= 60:
        return FileRiskAssessment(
            path=file_path,
            risk_tier="L0",
            changed_lines=changed_count,
            reasons=["测试/常量/类型定义文件且未触及敏感操作"],
            codeowners=owners,
            matched_owner_pattern=matched_pat,
        )

    if changed_count <= 8 and not has_non_trivial_logic:
        return FileRiskAssessment(
            path=file_path,
            risk_tier="L0",
            changed_lines=changed_count,
            reasons=[f"极小局部无分支改动 ({changed_count} 行)"],
            codeowners=owners,
            matched_owner_pattern=matched_pat,
        )

    return FileRiskAssessment(
        path=file_path,
        risk_tier="L1",
        changed_lines=changed_count,
        reasons=[f"常规业务逻辑/I/O 变更 ({changed_count} 行有效代码)"],
        codeowners=owners,
        matched_owner_pattern=matched_pat,
    )


def classify_pr_risk(
    repo_path: str | Path,
    reviewable_files: list[dict[str, str]],
    file_diffs: dict[str, str],
    base_max_explore_steps: int = 4,
    sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATH_PATTERNS,
) -> PRRiskReport:
    """聚合整次 PR 的风险分级、算力预算、验证模式与建议人工审批人数。"""
    codeowners_rules = parse_codeowners(repo_path)

    if not reviewable_files:
        return PRRiskReport(
            risk_tier="L0",
            recommended_human_approvals=0,
            max_explore_steps=0,
            hunter_role="critic_primary",
            verification_mode="none",
            codeowners=[],
            reasons=["所有变更文件均为空白/注释/极小入口并被前置 Triage 跳过"],
            total_changed_lines=0,
            file_assessments=[],
        )

    assessments: list[FileRiskAssessment] = []
    all_owners: list[str] = []
    total_lines = 0

    for item in reviewable_files:
        fp = item["path"]
        diff_text = file_diffs.get(fp, "")
        fa = classify_file_risk(
            file_path=fp,
            diff_text=diff_text,
            codeowners_rules=codeowners_rules,
            sensitive_patterns=sensitive_patterns,
        )
        assessments.append(fa)
        total_lines += fa.changed_lines
        for owner in fa.codeowners:
            if owner not in all_owners:
                all_owners.append(owner)

    max_tier = max((fa.risk_tier for fa in assessments), key=lambda t: TIER_RANK[t])
    pr_reasons: list[str] = []
    for fa in assessments:
        if fa.risk_tier == max_tier:
            for r in fa.reasons:
                tag = f"{fa.path}: {r}"
                if tag not in pr_reasons:
                    pr_reasons.append(tag)

    if max_tier != "L2" and (total_lines >= 300 or len(reviewable_files) >= 8):
        max_tier = "L2"
        pr_reasons.insert(
            0,
            f"PR 整体变更面较大（{len(reviewable_files)} 个文件，共 {total_lines} 行有效代码）",
        )

    if max_tier == "L0":
        return PRRiskReport(
            risk_tier="L0",
            recommended_human_approvals=0,
            max_explore_steps=0,
            hunter_role="critic_primary",
            verification_mode="none",
            codeowners=all_owners,
            reasons=pr_reasons[:5],
            total_changed_lines=total_lines,
            file_assessments=[fa.to_dict() for fa in assessments],
        )

    if max_tier == "L1":
        return PRRiskReport(
            risk_tier="L1",
            recommended_human_approvals=1,
            max_explore_steps=max(1, base_max_explore_steps),
            hunter_role="hunter_primary",
            verification_mode="mode_a_plus_high_b",
            codeowners=all_owners,
            reasons=pr_reasons[:5],
            total_changed_lines=total_lines,
            file_assessments=[fa.to_dict() for fa in assessments],
        )

    return PRRiskReport(
        risk_tier="L2",
        recommended_human_approvals=2,
        max_explore_steps=max(6, base_max_explore_steps),
        hunter_role="hunter_primary",
        verification_mode="mode_b_all",
        codeowners=all_owners,
        reasons=pr_reasons[:6],
        total_changed_lines=total_lines,
        file_assessments=[fa.to_dict() for fa in assessments],
    )
