"""
Phase 4.2.1：`/dismiss` 人工误报反馈审核与负样本/Trap 用例自动入库管线。

核心职责：
1. 读取 `feedback/dismissed_findings.jsonl`（或实时从 GitHub PR 终态拉取）；
2. 误报理由质量门控（`audit_dismiss_record`）：
   - 区分真正的**技术误报（Confirmed False Positive）**、**延期修复/风险接受（Deferred / Accepted Risk）**与**无效敷衍理由（Low-Quality Placeholder）**；
   - 仅将具备实质安全前置依据（如上游网关验签、白名单映射、外层持锁、纯内部常量）的误报沉淀进负样本库，防止“先合入下期改”污染 Critic 评判标准！
3. 幂等生成 `knowledge_base/false_positive_patterns.md` 结构化规则（带 `cra-fp-meta` 守护信号）；
4. 从真实仓库或记录快照自动提取最小可复现干净代码对，幂等追加 `is_clean_pr: true` Trap 用例至开发评测集（严禁触碰含 `.lock` 的留出集）。
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFERRED_OR_NON_FP_KEYWORDS: tuple[str, ...] = (
    "fix later",
    "next sprint",
    "tech debt",
    "todo",
    "wontfix",
    "known issue",
    "下期",
    "后续修复",
    "技术债",
    "先合入",
    "紧急上线",
    "暂时接受",
)

LOW_QUALITY_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "ok",
        "lgtm",
        "ignore",
        "skip",
        "dismiss",
        "none",
        "na",
        "n/a",
        "test",
        "忽略",
        "没事",
        "人工豁免",
        "cli 人工标记豁免",
        "开发者人工确认误报/可接受风险",
    }
)

GUARD_SIGNAL_TOKEN_RE = re.compile(
    r"`([A-Za-z_@][A-Za-z0-9_.:/@()-]{2,48})`|\b([a-z]+_[a-z0-9_]{2,40}|ALLOWED_[A-Z0-9_]+|[A-Z][a-zA-Z0-9]+Guard|[A-Z][a-zA-Z0-9]+Validator)\b"
)

HAZARDOUS_NON_GUARD_TOKENS: tuple[str, ...] = (
    "verify_signature",
    "unlocked",
    "no_verify",
    "disable_verify",
    "cert_none",
    "check_hostname",
    "shell",
    "unsafe",
    "raw_sql",
    "untrusted",
    "eval",
    "exec",
    "pickle",
    "loads",
    "system",
)

NON_GUARD_STOPWORDS: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "none",
        "self",
        "return",
        "options",
        "import",
        "from",
        "assert",
    }
)

SAFE_SNIPPET_GUARD_PATTERNS: tuple[str, ...] = (
    "verified",
    "allowlist",
    "allowed_",
    "whitelist",
    "_lock",
    "batch_lock",
    "guard",
    "trusted",
    "internal_",
    "require_verified",
)


def _is_hazardous_non_guard_token(token: str) -> bool:
    """拒绝将危险 Sink、关闭校验参数或无锁私有方法名误提炼为安全守护信号。"""
    tok_low = token.strip().lower()
    if not tok_low:
        return True
    return any(hazard in tok_low for hazard in HAZARDOUS_NON_GUARD_TOKENS)


def _infer_default_unsafe_counter_signals(
    root_cause: str,
    category: str,
    guard_signals: tuple[str, ...],
) -> list[str]:
    """按缺陷根因与类别推导默认反例危险特征，确保自动入库负样本不会误压真实裸奔漏洞。"""
    rc_low = (root_cause or "").strip().lower()
    cat_low = (category or "").strip().lower()
    inferred: list[str] = []
    if "auth_sig_bypass" in rc_low:
        inferred = ["authorization", "bearer ", "untrusted_token"]
    elif "cmd_injection" in rc_low:
        inferred = ["shell=true", "os.system("]
    elif "atomic_write" in rc_low:
        inferred = ["0o777", "chmod(0o666)"]
    elif cat_low == "security" and "jwt" in rc_low:
        inferred = ["authorization", "bearer ", "untrusted_token"]

    guard_low_set = {g.strip().lower() for g in guard_signals if g and g.strip()}
    return [
        sig
        for sig in inferred
        if sig.lower() not in guard_low_set
        and not any(sig.lower() in g or g in sig.lower() for g in guard_low_set)
    ]


@dataclass(frozen=True)
class DismissAuditDecision:
    finding_id: str
    classification: str  # "confirmed_fp" | "deferred_risk" | "rejected_low_quality"
    approved_for_kb: bool
    reason_summary: str
    extracted_guard_signals: tuple[str, ...]
    root_cause: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _assert_not_locked_dataset(dataset_path: Path) -> None:
    lock_path = dataset_path.with_suffix(".lock")
    if lock_path.exists():
        raise PermissionError(
            f"安全拦截：目标评测集 `{dataset_path.name}` 受锁文件 `{lock_path.name}` 保护（留出集只读防污染），"
            "严禁向留出集自动回流样本！请指定开发集（如 eval/dataset.json）。"
        )


def load_dismissed_jsonl(jsonl_path: str | Path) -> list[dict[str, Any]]:
    p = Path(jsonl_path)
    if not p.is_file():
        return []
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw_ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_ln.strip():
            continue
        try:
            rec = json.loads(raw_ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        fid = str(rec.get("finding_id") or "").strip().lower()
        if fid and fid in seen_ids:
            continue
        if fid:
            seen_ids.add(fid)
        items.append(rec)
    return items


def extract_guard_signals_from_reason(reason: str, code_snippet: str = "") -> tuple[str, ...]:
    """从开发者的 `/dismiss` 理由与关联代码中提炼可验证的安全前置标识符（严格过滤危险 Sink/无锁标记）。"""
    signals: list[str] = []
    for m in GUARD_SIGNAL_TOKEN_RE.finditer(reason):
        tok = (m.group(1) or m.group(2) or "").strip().lower()
        if (
            len(tok) >= 3
            and tok not in NON_GUARD_STOPWORDS
            and not _is_hazardous_non_guard_token(tok)
            and tok not in signals
        ):
            signals.append(tok)

    reason_low = reason.lower()
    heuristic_map: tuple[tuple[tuple[str, ...], str], ...] = (
        (("网关", "gateway", "envoy", "kong"), "gateway_verified"),
        (("白名单", "allowlist", "whitelist"), "allowed_"),
        (("加锁", "已持锁", "caller lock", "mutex"), "_lock"),
        (("resolve()", "根目录", "is_relative_to"), "resolve()"),
        (("只读", "常量", "硬编码", "constant"), "constant"),
        (("内网", "mtls", "internal rpc"), "internal_"),
    )
    for triggers, fallback_sig in heuristic_map:
        if any(t in reason_low for t in triggers):
            # 若代码片段里能找到更具体的安全守护标识符则优先纳入，同时严禁混入危险函数/开关名
            if code_snippet:
                code_low = code_snippet.lower()
                for cand_m in re.findall(r"[a-z_][a-z0-9_]{3,35}", code_low):
                    if _is_hazardous_non_guard_token(cand_m):
                        continue
                    if any(k in cand_m for k in SAFE_SNIPPET_GUARD_PATTERNS):
                        if cand_m not in signals:
                            signals.append(cand_m)
            if not signals and fallback_sig not in signals and not _is_hazardous_non_guard_token(fallback_sig):
                signals.append(fallback_sig)

    return tuple(signals[:6])


def audit_dismiss_record(
    record: dict[str, Any],
    *,
    code_snippet: str = "",
) -> DismissAuditDecision:
    """
    对单条 `/dismiss` 记录做技术有效性审核：
    1. 过滤空理由或过短敷衍词（`rejected_low_quality`）；
    2. 识别“延期修复/已知技术债”而非误报（`deferred_risk`）——此类告警本身是真问题，绝不能写入误报抑制库；
    3. 对阐述了明确前置校验/架构不变量的真误报（`confirmed_fp`），提取 `guard_signals` 批准入库。
    """
    fid = str(record.get("finding_id") or "cra-unknown").strip().lower()
    raw_reason = str(record.get("dismiss_reason") or record.get("reason") or "").strip()
    norm_reason = re.sub(r"\s+", " ", raw_reason).strip()
    reason_low = norm_reason.lower()
    cat = str(record.get("category") or "logic").strip().lower()
    rc = str(record.get("normalized_root_cause") or "").strip().lower()

    if len(norm_reason) < 6 or reason_low in LOW_QUALITY_PLACEHOLDERS:
        return DismissAuditDecision(
            finding_id=fid,
            classification="rejected_low_quality",
            approved_for_kb=False,
            reason_summary=f"理由过于简略或属于默认占位符 ({norm_reason!r})，不予沉淀至全局负样本库",
            extracted_guard_signals=(),
            root_cause=rc,
            category=cat,
        )

    if any(kw in reason_low for kw in DEFERRED_OR_NON_FP_KEYWORDS):
        return DismissAuditDecision(
            finding_id=fid,
            classification="deferred_risk",
            approved_for_kb=False,
            reason_summary=f"属于业务延期修复/风险接受 ({norm_reason})，非模型误报，跳过负样本入库",
            extracted_guard_signals=(),
            root_cause=rc,
            category=cat,
        )

    guards = extract_guard_signals_from_reason(norm_reason, code_snippet=code_snippet)
    if not guards and record.get("symbol") and str(record.get("symbol")) != "<module>":
        sym_leaf = str(record["symbol"]).split(".")[-1].strip().lower()
        if len(sym_leaf) >= 3 and sym_leaf not in NON_GUARD_STOPWORDS and not _is_hazardous_non_guard_token(sym_leaf):
            guards = (sym_leaf,)

    if not guards:
        return DismissAuditDecision(
            finding_id=fid,
            classification="rejected_low_quality",
            approved_for_kb=False,
            reason_summary="未能从豁免说明中提取可验证的代码安全前置特征（建议用反引号注明校验函数或常量名）",
            extracted_guard_signals=(),
            root_cause=rc,
            category=cat,
        )

    return DismissAuditDecision(
        finding_id=fid,
        classification="confirmed_fp",
        approved_for_kb=True,
        reason_summary=norm_reason,
        extracted_guard_signals=guards,
        root_cause=rc or f"dismiss_{cat}",
        category=cat,
    )


def _read_git_file_at_ref(repo_path: Path, ref: str, rel_file: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "show", f"{ref}:{rel_file}"],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.stdout if proc.returncode == 0 else None
    except Exception:
        return None


def _build_trap_case_from_record(
    record: dict[str, Any],
    decision: DismissAuditDecision,
    *,
    source_repo_path: Path | None = None,
) -> dict[str, Any] | None:
    """从被 `/dismiss` 的现场还原或构造最小可复现 Clean PR Trap 用例。"""
    fid_short = hashlib.sha256(decision.finding_id.encode("utf-8")).hexdigest()[:8]
    case_id = f"clean_trap_dismiss_{fid_short}"
    rel_file = str(record.get("file") or "service_handler.py").replace("\\", "/").lstrip("./")

    base_files: dict[str, str] = {}
    head_files: dict[str, str] = {}

    if isinstance(record.get("base_files"), dict) and isinstance(record.get("head_files"), dict):
        base_files = {str(k): str(v) for k, v in record["base_files"].items()}
        head_files = {str(k): str(v) for k, v in record["head_files"].items()}
    elif source_repo_path and source_repo_path.is_dir():
        head_ref = str(record.get("head_sha") or record.get("first_seen_sha") or "HEAD")
        base_ref = str(record.get("base_sha") or f"{head_ref}~1")
        h_txt = _read_git_file_at_ref(source_repo_path, head_ref, rel_file)
        b_txt = _read_git_file_at_ref(source_repo_path, base_ref, rel_file)
        if h_txt is not None:
            head_files[rel_file] = h_txt
            base_files[rel_file] = b_txt if b_txt is not None else ""
        elif (source_repo_path / rel_file).is_file():
            head_files[rel_file] = (source_repo_path / rel_file).read_text(encoding="utf-8", errors="replace")
            base_files[rel_file] = f"# base stub for {rel_file}\n"

    if not head_files and record.get("code_snippet"):
        head_files[rel_file] = str(record["code_snippet"])
        base_files[rel_file] = f"# base stub for {rel_file}\n"

    if not head_files:
        return None

    return {
        "id": case_id,
        "title": f"[Phase4 Dismiss 回流陷阱] {decision.reason_summary[:60]}",
        "is_clean_pr": True,
        "feedback_source": {
            "kind": "dismiss_feedback",
            "finding_id": decision.finding_id,
            "root_cause": decision.root_cause,
            "dismissed_by": record.get("dismissed_by"),
        },
        "base_files": base_files,
        "head_files": head_files,
        "expected_bugs": [],
    }


def ingest_dismissed_findings(
    records: list[dict[str, Any]],
    *,
    negative_kb_path: Path,
    dataset_path: Path | None = None,
    source_repo_path: Path | None = None,
) -> dict[str, Any]:
    """
    批量审核 `/dismiss` 告警记录并幂等写入：
    1) `knowledge_base/false_positive_patterns.md`；
    2) `eval/dataset.json`（仅当能提取完整干净文件快照且非锁定留出集时）。
    """
    if dataset_path is not None:
        _assert_not_locked_dataset(dataset_path)

    negative_kb_path.parent.mkdir(parents=True, exist_ok=True)
    existing_kb_text = (
        negative_kb_path.read_text(encoding="utf-8", errors="replace")
        if negative_kb_path.is_file()
        else "# 团队已确认高频误报负样本索引库（Negative Examples for Critic）\n"
    )

    decisions: list[DismissAuditDecision] = []
    added_patterns: list[str] = []
    added_trap_cases: list[str] = []
    kb_blocks_to_append: list[str] = []

    existing_dataset: list[dict[str, Any]] = []
    existing_case_ids: set[str] = set()
    if dataset_path is not None and dataset_path.is_file():
        existing_dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
        existing_case_ids = {str(c.get("id")) for c in existing_dataset if isinstance(c, dict)}

    new_cases: list[dict[str, Any]] = []

    for rec in records:
        snippet = str(rec.get("code_snippet") or "")
        rel_fp = str(rec.get("file") or "").replace("\\", "/").lstrip("./")
        if not snippet and source_repo_path and rel_fp and (source_repo_path / rel_fp).is_file():
            snippet = (source_repo_path / rel_fp).read_text(encoding="utf-8", errors="replace")[:3000]

        dec = audit_dismiss_record(rec, code_snippet=snippet)
        decisions.append(dec)
        if not dec.approved_for_kb:
            continue

        pid_hash = hashlib.sha256(f"{dec.category}|{dec.root_cause}|{dec.finding_id}".encode("utf-8")).hexdigest()[:8]
        pattern_id = f"fp_dismiss_{pid_hash}"

        if pattern_id not in existing_kb_text and dec.finding_id not in existing_kb_text:
            explicit_counters = rec.get("unsafe_counter_signals")
            if isinstance(explicit_counters, (list, tuple)):
                guard_low_set = {g.strip().lower() for g in dec.extracted_guard_signals if g and g.strip()}
                counter_signals = [
                    str(c)
                    for c in explicit_counters
                    if str(c).strip()
                    and str(c).strip().lower() not in guard_low_set
                    and not any(str(c).strip().lower() in g or g in str(c).strip().lower() for g in guard_low_set)
                ]
            else:
                counter_signals = _infer_default_unsafe_counter_signals(
                    dec.root_cause,
                    dec.category,
                    dec.extracted_guard_signals,
                )
            meta_json = json.dumps(
                {
                    "pattern_id": pattern_id,
                    "source_finding_id": dec.finding_id,
                    "category": dec.category,
                    "root_cause": dec.root_cause,
                    "guard_signals": list(dec.extracted_guard_signals),
                    "unsafe_counter_signals": counter_signals,
                },
                ensure_ascii=False,
            )
            orig_msg = str(rec.get("message") or "历史误报模式").strip()
            section_md = (
                f"\n## 误报模式 {pattern_id.upper()}：{dec.reason_summary[:56]}\n"
                f"<!-- cra-fp-meta: {meta_json} -->\n"
                f"- **原误报告警特征**（`{dec.finding_id}` · `{rel_fp or 'repo'}`）：{orig_msg}\n"
                f"- **成立（应拦截误报）的严格前置条件**：{dec.reason_summary}（关键守护信号: `{', '.join(dec.extracted_guard_signals)}`）。\n"
            )
            kb_blocks_to_append.append(section_md)
            existing_kb_text += section_md
            added_patterns.append(pattern_id)

        if dataset_path is not None:
            trap_case = _build_trap_case_from_record(rec, dec, source_repo_path=source_repo_path)
            if trap_case and trap_case["id"] not in existing_case_ids:
                existing_case_ids.add(trap_case["id"])
                new_cases.append(trap_case)
                added_trap_cases.append(trap_case["id"])

    if kb_blocks_to_append:
        if not negative_kb_path.is_file():
            negative_kb_path.write_text(existing_kb_text.lstrip() + "\n", encoding="utf-8")
        else:
            with negative_kb_path.open("a", encoding="utf-8") as fh:
                if not existing_kb_text.endswith("\n"):
                    fh.write("\n")
                fh.write("".join(kb_blocks_to_append))

    if dataset_path is not None and new_cases:
        merged_ds = existing_dataset + new_cases
        dataset_path.write_text(json.dumps(merged_ds, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "total_records": len(records),
        "approved_count": sum(1 for d in decisions if d.approved_for_kb),
        "deferred_count": sum(1 for d in decisions if d.classification == "deferred_risk"),
        "rejected_count": sum(1 for d in decisions if d.classification == "rejected_low_quality"),
        "added_patterns": added_patterns,
        "added_trap_cases": added_trap_cases,
        "decisions": [d.to_dict() for d in decisions],
    }
