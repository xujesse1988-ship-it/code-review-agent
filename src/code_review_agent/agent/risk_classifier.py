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
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from code_review_agent.config import DEFAULT_SENSITIVE_PATH_PATTERNS

TIER_RANK = {"L0": 0, "L1": 1, "L2": 2}

GENERIC_SOURCE_ROOTS: frozenset[str] = frozenset(
    {"src", "app", "lib", "pkg", "packages", "services", "modules", "internal", "cmd", "include"}
)

RISK_TIER_TO_PR_LABEL: dict[str, str] = {
    "L0": "risk:low",
    "L1": "risk:medium",
    "L2": "risk:high",
}

PR_RISK_LABEL_SPECS: dict[str, dict[str, str]] = {
    "risk:low": {
        "color": "0e8a16",
        "description": "AI Code Review L0: 低风险局部/测试变更（快速通道）",
    },
    "risk:medium": {
        "color": "fbca04",
        "description": "AI Code Review L1: 常规业务逻辑变更（标准异构审验）",
    },
    "risk:high": {
        "color": "d93f0b",
        "description": "AI Code Review L2: 敏感路径/高危特征变更（双猎手+双审仲裁+CODEOWNERS）",
    },
}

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
class RiskCalibrationPolicy:
    """Phase 4：按线上逃逸 Revert 率自动校准的风险分级阈值策略。"""

    extra_sensitive_patterns: tuple[str, ...] = ()
    file_l2_line_threshold: int = 150
    pr_l2_line_threshold: int = 300
    pr_l2_file_count_threshold: int = 8
    l0_max_lines: int = 8
    escaped_revert_rate: float = 0.0
    calibration_notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def calibrate_risk_policy_from_feedback(
    feedback_dir: str | Path | None = None,
    *,
    guardrail_metrics: dict[str, Any] | None = None,
    slo_max_escaped_revert_rate: float = 0.02,
) -> RiskCalibrationPolicy:
    """
    Phase 4（阈值按 Revert 率校准）：
    1. 若存在已固化的 `feedback/revert_calibration.json` 且未传入实时 `guardrail_metrics`，优先加载；
    2. 否则根据 `escaped_revert_rate` 与 `path_revert_hotspots` 动态收紧阈值：
       - 任何发生过审查放行后逃逸 Revert 的目录前缀自动追加进 `extra_sensitive_patterns`（后续触及自动升 L2）；
       - 若全局 `escaped_revert_rate > 2%`（突破 SLO），收紧 L2 行数门限（150 -> 100 / 300 -> 200）并压窄 L0 免审窗口（8 -> 4）。
    """
    if guardrail_metrics is None and feedback_dir:
        cal_file = Path(feedback_dir) / "revert_calibration.json"
        if cal_file.is_file():
            try:
                raw = json.loads(cal_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    filtered_extra = tuple(
                        str(p)
                        for p in (raw.get("extra_sensitive_patterns") or ())
                        if str(p).strip().strip("/").lower() not in GENERIC_SOURCE_ROOTS
                    )
                    return RiskCalibrationPolicy(
                        extra_sensitive_patterns=filtered_extra,
                        file_l2_line_threshold=int(raw.get("file_l2_line_threshold", 150)),
                        pr_l2_line_threshold=int(raw.get("pr_l2_line_threshold", 300)),
                        pr_l2_file_count_threshold=int(raw.get("pr_l2_file_count_threshold", 8)),
                        l0_max_lines=int(raw.get("l0_max_lines", 8)),
                        escaped_revert_rate=float(raw.get("escaped_revert_rate", 0.0)),
                        calibration_notes=tuple(raw.get("calibration_notes") or ()),
                    )
            except (OSError, ValueError, TypeError):
                pass

    if guardrail_metrics is None and feedback_dir:
        from code_review_agent.observability.tracer import aggregate_guardrail_metrics

        f_path = Path(feedback_dir)
        if (f_path / "pr_outcomes.jsonl").is_file() or (f_path / "revert_events.jsonl").is_file():
            guardrail_metrics = aggregate_guardrail_metrics(feedback_dir=f_path)

    if not guardrail_metrics:
        return RiskCalibrationPolicy()

    rev_rate = float(guardrail_metrics.get("escaped_revert_rate", 0.0) or 0.0)
    hotspots = guardrail_metrics.get("path_revert_hotspots") or []
    extra_pats: list[str] = []
    notes: list[str] = []

    for h in hotspots:
        reverted_prs = int(h.get("reverted_prs", 0) or 0)
        raw_h_rate = h.get("revert_rate")
        if raw_h_rate is not None:
            h_rev_rate = float(raw_h_rate or 0.0)
        elif h.get("total_prs") is not None:
            h_rev_rate = reverted_prs / max(1, int(h.get("total_prs") or 0))
        else:
            h_rev_rate = 1.0
        if not (reverted_prs >= 2 or (reverted_prs >= 1 and h_rev_rate >= 0.10)):
            continue
        pref = str(h.get("path_prefix") or "").strip().strip("/")
        if not pref or pref.lower() in GENERIC_SOURCE_ROOTS:
            continue
        pat = f"{pref}/" if "." not in pref else pref
        if pat not in extra_pats:
            extra_pats.append(pat)
    if extra_pats:
        notes.append(f"Revert 热点目录自动晋升 L2 敏感路径: {', '.join(extra_pats)}")

    if rev_rate > slo_max_escaped_revert_rate:
        notes.append(
            f"全局逃逸 Revert 率 ({rev_rate*100:.1f}%) 超出 SLO ({slo_max_escaped_revert_rate*100:.1f}%)，收紧 L2/L0 行数阈值"
        )
        return RiskCalibrationPolicy(
            extra_sensitive_patterns=tuple(extra_pats),
            file_l2_line_threshold=100,
            pr_l2_line_threshold=200,
            pr_l2_file_count_threshold=5,
            l0_max_lines=4,
            escaped_revert_rate=rev_rate,
            calibration_notes=tuple(notes),
        )

    return RiskCalibrationPolicy(
        extra_sensitive_patterns=tuple(extra_pats),
        escaped_revert_rate=rev_rate,
        calibration_notes=tuple(notes),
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
    calibration: RiskCalibrationPolicy | None = None,
) -> FileRiskAssessment:
    """结合路径敏感度、Diff 高危特征、变更行数、CODEOWNERS 及 Revert 校准策略判定单文件风险等级。"""
    cal = calibration or RiskCalibrationPolicy()
    safe_cal_extra = [
        p for p in cal.extra_sensitive_patterns if p.strip().strip("/").lower() not in GENERIC_SOURCE_ROOTS
    ]
    effective_patterns = tuple(dict.fromkeys([*sensitive_patterns, *safe_cal_extra]))
    norm_path = file_path.replace("\\", "/").lower()
    changed_lines_list = extract_changed_code_lines(diff_text)
    changed_count = len(changed_lines_list)
    diff_lower = "\n".join(changed_lines_list).lower()

    owners, matched_pat = match_codeowners(file_path, codeowners_rules or [])
    l2_reasons: list[str] = []

    # 1. 敏感路径匹配（含 Revert 飞轮自动晋升热点目录）
    for pat in effective_patterns:
        p_low = pat.lower()
        if p_low in norm_path:
            if pat in cal.extra_sensitive_patterns and pat not in sensitive_patterns:
                l2_reasons.append(f"命中 Revert 历史逃逸校准敏感路径 `{pat}`")
            else:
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
    if changed_count >= cal.file_l2_line_threshold:
        l2_reasons.append(f"单文件变更规模较大 ({changed_count} 行有效代码 >= {cal.file_l2_line_threshold})")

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

    if changed_count <= cal.l0_max_lines and not has_non_trivial_logic:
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
    calibration: RiskCalibrationPolicy | None = None,
) -> PRRiskReport:
    """聚合整次 PR 的风险分级、算力预算、验证模式与建议人工审批人数。"""
    cal = calibration or RiskCalibrationPolicy()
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
            calibration=cal,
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

    if max_tier != "L2" and (
        total_lines >= cal.pr_l2_line_threshold or len(reviewable_files) >= cal.pr_l2_file_count_threshold
    ):
        max_tier = "L2"
        pr_reasons.insert(
            0,
            f"PR 整体变更面较大（{len(reviewable_files)} 个文件，共 {total_lines} 行有效代码）",
        )
    for note in cal.calibration_notes:
        if note not in pr_reasons:
            pr_reasons.append(note)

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


def risk_tier_to_pr_label(risk_tier: str) -> str:
    """将 L0 / L1 / L2 风险等级映射为标准 GitHub PR Label。"""
    return RISK_TIER_TO_PR_LABEL.get(str(risk_tier).upper(), "risk:medium")


def resolve_pr_governance_actions(
    risk_tier: str,
    codeowners: list[str] | None = None,
    pr_author: str | None = None,
) -> dict[str, Any]:
    """
    Phase 3.1.2：根据 PR 风险等级与命中的 CODEOWNERS 生成 GitHub 标签同步与评审人请求决策。
    - L0 -> `risk:low`，L1 -> `risk:medium`，L2 -> `risk:high`；
    - 命中 L2 时自动解析 `@user` 与 `@org/team-slug`（过滤掉 PR 作者本人及邮箱格式，避免 GitHub API 422）。
    """
    norm_tier = str(risk_tier or "L1").upper()
    if norm_tier not in RISK_TIER_TO_PR_LABEL:
        norm_tier = "L1"

    target_label = RISK_TIER_TO_PR_LABEL[norm_tier]
    stale_labels = [lbl for lbl in RISK_TIER_TO_PR_LABEL.values() if lbl != target_label]
    author_low = (pr_author or "").strip().lstrip("@").lower()

    reviewers: list[str] = []
    team_reviewers: list[str] = []
    if norm_tier == "L2":
        for raw_owner in codeowners or []:
            token = raw_owner.strip()
            if not token.startswith("@"):
                continue
            handle = token[1:]
            if not handle or "@" in handle:
                continue
            if "/" in handle:
                # @org/team-slug -> team_slug
                _, team_slug = handle.split("/", 1)
                if team_slug and team_slug not in team_reviewers:
                    team_reviewers.append(team_slug)
            else:
                if handle.lower() == author_low:
                    continue
                if handle not in reviewers:
                    reviewers.append(handle)

    return {
        "risk_tier": norm_tier,
        "target_label": target_label,
        "label_spec": PR_RISK_LABEL_SPECS[target_label],
        "stale_labels": stale_labels,
        "request_codeowners_review": norm_tier == "L2" and bool(reviewers or team_reviewers),
        "requested_reviewers": reviewers,
        "requested_team_reviewers": team_reviewers,
    }
