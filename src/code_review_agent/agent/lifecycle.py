"""
Phase 3.2 & 3.3：Finding 稳定指纹、增量生命周期管理（Auto-Resolve / Dismiss）与 Auto-Fix 轮次熔断引擎。

核心能力：
1. 稳定指纹计算：`finding_id = hash(file + symbol + category + normalized_root_cause)`，
   消除跨 Commit 行号平移与 LLM 措辞微调导致的告警漂移；
2. 状态持久化编解码：支持 PR Summary 隐藏 HTML 注释块（`<!-- code-review-agent-state ... -->`）
   与本地/CI JSON 状态文件双通道持久化 `last_reviewed_sha`、`open_findings`、`dismissed_findings`、`fix_round`；
3. 增量遗留告警轻量复核（Auto-Resolve）：
   - 未触及文件：零 Token 自动延续 `open` 状态，防止开发者推无关提交绕过门禁；
   - 已删除文件：零 Token 自动消警；
   - 已修改文件且未在增量扫描重现：通过确定性静态快检或 `incremental_recheck` 轻量异构模型核验是否真正修复；
4. 人工误报 `/dismiss <原因>` 指令解析与反馈飞轮日志落盘（`feedback/dismissed_findings.jsonl`）；
5. 阻断门禁策略评估（`--fail-on blocking|security|none`）与 `MAX_REVIEW_FIX_ROUNDS = 3` 自动化修复熔断护栏。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.agent.semantic_dedup import (
    _extract_code_tokens,
    _extract_concepts,
    resolve_enclosing_function,
)
from code_review_agent.config import MAX_REVIEW_FIX_ROUNDS
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer

SUMMARY_COMMENT_MARKER = "<!-- code-review-agent-summary -->"
STATE_BLOCK_START = "<!-- code-review-agent-state"
STATE_BLOCK_END = "-->"
INLINE_FINDING_ID_RE = re.compile(r"<!--\s*cra-finding-id:\s*(cra-[0-9a-f]{8,32})\s*-->", re.IGNORECASE)
STATE_BLOCK_RE = re.compile(
    r"<!--\s*code-review-agent-state\s*\n(.*?)\n\s*-->",
    re.DOTALL | re.IGNORECASE,
)
DISMISS_CMD_RE = re.compile(
    r"(?:^|\n)\s*/dismiss(?:\s+(cra-[0-9a-f]{8,32}))?(?:\s+(.+?))?\s*(?=\n|$)",
    re.IGNORECASE,
)
DIFF_HUNK_SPAN_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")
RELATED_FILE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_./-]+\.(?:py|cpp|cc|cxx|c|h|hpp|yml|yaml))(?::(\d+))?"
)


def translate_line_across_diff(old_line: int, unified_diff: str) -> tuple[int, bool]:
    """
    根据 `last_reviewed_sha..head_ref` 的 unified diff 精确推算旧行号在新文件中的对应行号。
    返回 `(shifted_line, was_directly_modified_or_deleted)`。
    """
    target_old = max(1, int(old_line or 1))
    if not unified_diff.strip():
        return target_old, False

    lines = unified_diff.splitlines()
    delta = 0
    idx = 0
    n = len(lines)

    while idx < n:
        m = DIFF_HUNK_SPAN_RE.match(lines[idx])
        if not m:
            idx += 1
            continue

        old_start = int(m.group(1))
        old_count = int(m.group(2)) if m.group(2) is not None else 1
        new_start = int(m.group(3))
        new_count = int(m.group(4)) if m.group(4) is not None else 1
        idx += 1

        if old_count == 0:
            # 纯插入 hunk：插入发生在 old_start 行之后（old_start == 0 表示文件最顶部）
            while idx < n and not DIFF_HUNK_SPAN_RE.match(lines[idx]) and not lines[idx].startswith("diff --git "):
                idx += 1
            if target_old <= old_start:
                return max(1, target_old + delta), False
            delta += new_count
            continue

        old_end = old_start + old_count - 1
        if target_old < old_start:
            return max(1, target_old + delta), False

        if target_old > old_end:
            while idx < n and not DIFF_HUNK_SPAN_RE.match(lines[idx]) and not lines[idx].startswith("diff --git "):
                idx += 1
            delta += new_count - old_count
            continue

        # target_old 落在该 hunk 内部，逐行追踪精确映射
        curr_old = old_start
        curr_new = new_start
        while idx < n and not DIFF_HUNK_SPAN_RE.match(lines[idx]) and not lines[idx].startswith("diff --git "):
            raw = lines[idx]
            idx += 1
            if raw.startswith(("+++", "---", "\\")):
                continue
            if raw.startswith(" "):
                if curr_old == target_old:
                    return max(1, curr_new), False
                curr_old += 1
                curr_new += 1
            elif raw.startswith("-"):
                if curr_old == target_old:
                    return max(1, curr_new), True
                curr_old += 1
            elif raw.startswith("+"):
                curr_new += 1

        return max(1, target_old + delta + (new_count - old_count)), False

    return max(1, target_old + delta), False


def extract_related_files(
    finding: dict[str, Any],
    file_evidence: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """提取跨文件契约告警关联的对端文件路径列表（定义方 <-> 调用方），用于增量修改联动复核。"""
    primary_fp = str(finding.get("file") or "").replace("\\", "/").strip().lstrip("./")
    related: list[str] = []

    def _add(raw_p: str) -> None:
        norm = str(raw_p or "").replace("\\", "/").strip().lstrip("./")
        if norm and norm != primary_fp and norm not in related:
            related.append(norm)

    for existing in finding.get("related_files") or []:
        _add(str(existing))

    is_cross = bool(finding.get("cross_file"))
    text_blob = f"{finding.get('evidence') or ''}\n{finding.get('message') or ''}"
    if is_cross or "跨文件" in text_blob or "调用点" in text_blob or "调用方" in text_blob:
        for m in RELATED_FILE_TOKEN_RE.finditer(text_blob):
            _add(m.group(1))

    if is_cross and file_evidence:
        ev = file_evidence.get(primary_fp) or {}
        for ref_list in (ev.get("cross_file_refs") or {}).values():
            for ref in ref_list or []:
                if ref.get("file"):
                    _add(str(ref["file"]))
        for callee_fp, ch_ev in file_evidence.items():
            for ref_list in (ch_ev.get("cross_file_refs") or {}).values():
                if any(str(r.get("file") or "") == primary_fp for r in (ref_list or [])):
                    _add(callee_fp)

    return related[:8]


def format_inline_finding_marker(finding_id: str) -> str:
    return f"<!-- cra-finding-id: {finding_id} -->"


def extract_finding_id_from_comment(body: str | None) -> str | None:
    if not body:
        return None
    m = INLINE_FINDING_ID_RE.search(body)
    return m.group(1).lower() if m else None


def resolve_enclosing_symbol_name(
    line_no: int,
    symbols: list[dict[str, Any]] | None,
) -> str:
    """解析行号所属的 AST 函数/方法或类限定名；顶层代码返回 `<module>`。"""
    if not symbols:
        return "<module>"
    fn_sym = resolve_enclosing_function(line_no, symbols)
    if fn_sym and fn_sym.get("qualified_name"):
        return str(fn_sym["qualified_name"])
    # 回退检查外层 class / struct
    enclosing_classes = [
        s
        for s in symbols
        if int(s.get("start_line", 0) or 0) <= line_no <= int(s.get("end_line", 0) or 0)
        and s.get("qualified_name")
    ]
    if enclosing_classes:
        enclosing_classes.sort(key=lambda s: int(s.get("end_line", 0)) - int(s.get("start_line", 0)))
        return str(enclosing_classes[0]["qualified_name"])
    return "<module>"


def normalize_root_cause(finding: dict[str, Any]) -> str:
    """
    将告警根因规约为跨 Commit 稳定的语义签名：
    1) 优先取 21 类标准缺陷概念簇 ID（如 `auth_sig_bypass`、`sql_injection`）；
    2) 其次取静态扫描确定性 `rule_id`；
    3) 兜底取去除样板噪声后的关键代码标识符集合。
    """
    if finding.get("normalized_root_cause"):
        return str(finding["normalized_root_cause"])
    concepts = sorted(_extract_concepts(finding))
    if concepts:
        return "+".join(concepts)
    rule_id = str(finding.get("rule_id") or "").strip().lower()
    if rule_id:
        return f"rule:{rule_id}"
    tokens = sorted(_extract_code_tokens(finding))
    if tokens:
        return "tok:" + "+".join(tokens[:5])
    msg_clean = re.sub(r"\s+", " ", str(finding.get("message", "")).strip().lower())[:80]
    return f"msg:{msg_clean}"


def compute_finding_id(
    finding: dict[str, Any],
    symbol: str | None = None,
) -> str:
    """
    Phase 3.2.1 稳定指纹公式：
    `finding_id = hash(file + symbol + category + normalized_root_cause)`
    """
    norm_file = str(finding.get("file") or "").replace("\\", "/").strip().lstrip("./")
    norm_sym = (symbol or str(finding.get("symbol") or "<module>")).strip() or "<module>"
    norm_cat = str(finding.get("category") or "logic").strip().lower()
    norm_cause = normalize_root_cause(finding)
    raw_key = f"{norm_file}|{norm_sym}|{norm_cat}|{norm_cause}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
    return f"cra-{digest}"


def enrich_findings_with_identity(
    findings: list[dict[str, Any]],
    file_evidence: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """为每条告警补齐所属符号 `symbol`、`normalized_root_cause` 与稳定 `finding_id`。"""
    ev_map = file_evidence or {}
    enriched: list[dict[str, Any]] = []
    for item in findings:
        fp = str(item.get("file") or "")
        line_no = int(item.get("line", 1) or 1)
        all_syms = (ev_map.get(fp) or {}).get("all_symbols") or (ev_map.get(fp) or {}).get("touched_symbols") or []
        symbol = str(item.get("symbol") or "") or resolve_enclosing_symbol_name(line_no, all_syms)
        root_cause = normalize_root_cause(item)
        related_files = extract_related_files(item, file_evidence=ev_map)
        enriched_item = {
            **item,
            "symbol": symbol,
            "normalized_root_cause": root_cause,
        }
        if related_files:
            enriched_item["related_files"] = related_files
        fid = str(item.get("finding_id") or "") or compute_finding_id(enriched_item, symbol=symbol)
        enriched_item["finding_id"] = fid
        enriched.append(enriched_item)
    return enriched


def findings_match_same_issue(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """判断新旧两轮告警是否指向同一处缺陷（兼容行号平移或概念子集收敛）。"""
    if a.get("finding_id") and a.get("finding_id") == b.get("finding_id"):
        return True
    fa = str(a.get("file") or "").replace("\\", "/")
    fb = str(b.get("file") or "").replace("\\", "/")
    if fa != fb:
        return False
    sa = str(a.get("symbol") or "<module>")
    sb = str(b.get("symbol") or "<module>")
    if sa != sb and abs(int(a.get("line", 1)) - int(b.get("line", 1))) > 8:
        return False
    ca, cb = _extract_concepts(a), _extract_concepts(b)
    if ca and cb and (ca & cb):
        return True
    if a.get("rule_id") and a.get("rule_id") == b.get("rule_id"):
        return True
    return False


# ---------------------------------------------------------------------------
# /dismiss 指令解析与持久化状态编解码
# ---------------------------------------------------------------------------
def parse_dismiss_commands_from_text(
    body: str | None,
    *,
    thread_finding_id: str | None = None,
    author: str = "developer",
    comment_id: int | str | None = None,
    created_at: str | None = None,
) -> list[dict[str, Any]]:
    """
    从 PR Review Thread 回复或评论正文中解析 `/dismiss [<finding_id>] <原因>` 指令。
    """
    if not body:
        return []
    ts = created_at or dt.datetime.now(dt.timezone.utc).isoformat()
    directives: list[dict[str, Any]] = []
    for m in DISMISS_CMD_RE.finditer(body):
        explicit_fid = m.group(1).lower() if m.group(1) else None
        raw_reason = (m.group(2) or "").strip()
        target_fid = explicit_fid or (thread_finding_id.lower() if thread_finding_id else None)
        if not target_fid:
            continue
        reason = raw_reason or "开发者人工确认误报/可接受风险"
        directives.append(
            {
                "finding_id": target_fid,
                "reason": reason,
                "dismissed_by": author,
                "comment_id": comment_id,
                "dismissed_at": ts,
            }
        )
    return directives


def parse_cli_dismiss_arg(raw_arg: str, author: str = "cli_user") -> dict[str, Any]:
    """解析 CLI `--dismiss "<finding_id>:<原因>"` 或 `"<finding_id> <原因>"` 参数。"""
    text = raw_arg.strip()
    if ":" in text:
        fid_part, reason_part = text.split(":", 1)
    else:
        parts = text.split(None, 1)
        fid_part = parts[0] if parts else ""
        reason_part = parts[1] if len(parts) > 1 else ""
    fid = fid_part.strip().lower()
    if not fid.startswith("cra-"):
        raise ValueError(f"无效的 finding_id 格式 `{fid_part}`（期望形如 cra-xxxxxxxx:原因）")
    return {
        "finding_id": fid,
        "reason": reason_part.strip() or "CLI 人工标记豁免",
        "dismissed_by": author,
        "comment_id": None,
        "dismissed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def compact_finding_for_state(item: dict[str, Any]) -> dict[str, Any]:
    """裁剪持久化的单条 Finding 元数据，保持 PR Summary 隐藏状态块轻量紧凑。"""
    keep_keys = (
        "finding_id",
        "file",
        "line",
        "symbol",
        "category",
        "severity",
        "tier",
        "scope",
        "confidence",
        "normalized_root_cause",
        "rule_id",
        "deterministic",
        "blocking_security",
        "cross_file",
        "related_files",
        "message",
        "evidence",
        "first_seen_sha",
        "hunter_model",
        "hunter_provider",
        "thread_id",
        "comment_id",
    )
    out = {k: item[k] for k in keep_keys if k in item and item[k] is not None}
    if "message" in out:
        out["message"] = str(out["message"])[:300]
    if "evidence" in out:
        out["evidence"] = str(out["evidence"])[:260]
    return out


def embed_state_in_summary_markdown(markdown: str, state_payload: dict[str, Any]) -> str:
    """在 PR Summary Markdown 中嵌入单条滚动锚点与压缩状态 JSON 块。"""
    clean_md = STATE_BLOCK_RE.sub("", markdown).strip()
    if SUMMARY_COMMENT_MARKER not in clean_md:
        clean_md = f"{SUMMARY_COMMENT_MARKER}\n{clean_md}"
    serialized = json.dumps(state_payload, ensure_ascii=False, separators=(",", ":"))
    return f"{clean_md}\n\n{STATE_BLOCK_START}\n{serialized}\n{STATE_BLOCK_END}\n"


def extract_state_from_summary_comment(body: str | None) -> dict[str, Any] | None:
    """从已有 PR Summary Comment 正文中恢复上一次审查状态。"""
    if not body:
        return None
    m = STATE_BLOCK_RE.search(body)
    if not m:
        return None
    try:
        data = json.loads(m.group(1).strip())
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def load_lifecycle_state(state_file: str | Path | None) -> dict[str, Any] | None:
    if not state_file:
        return None
    p = Path(state_file)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def save_lifecycle_state(state_file: str | Path, state_payload: dict[str, Any]) -> Path:
    p = Path(state_file)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def append_dismiss_feedback_log(
    feedback_dir: Path,
    dismissed_records: list[dict[str, Any]],
    *,
    repo_name: str = "",
    pr_number: int | None = None,
) -> Path | None:
    """将新产生的 `/dismiss` 误报反馈追加写入 `feedback/dismissed_findings.jsonl`，供 Phase 4 数据飞轮消费。"""
    if not dismissed_records:
        return None
    feedback_dir.mkdir(parents=True, exist_ok=True)
    log_path = feedback_dir / "dismissed_findings.jsonl"
    existing_ids: set[str] = set()
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if rec.get("finding_id"):
                    existing_ids.add(str(rec["finding_id"]))
            except json.JSONDecodeError:
                continue

    new_lines: list[str] = []
    for item in dismissed_records:
        fid = str(item.get("finding_id") or "")
        if not fid or fid in existing_ids:
            continue
        existing_ids.add(fid)
        entry = {
            "finding_id": fid,
            "repo": repo_name,
            "pr_number": pr_number,
            "file": item.get("file"),
            "line": item.get("line"),
            "symbol": item.get("symbol"),
            "category": item.get("category"),
            "severity": item.get("severity"),
            "normalized_root_cause": item.get("normalized_root_cause"),
            "message": item.get("message"),
            "dismiss_reason": item.get("dismiss_reason"),
            "dismissed_by": item.get("dismissed_by"),
            "dismissed_at": item.get("dismissed_at"),
        }
        new_lines.append(json.dumps(entry, ensure_ascii=False))

    if new_lines:
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + "\n")
    return log_path


# ---------------------------------------------------------------------------
# 增量提交遗留 Open Finding 轻量复核（Auto-Resolve）
# ---------------------------------------------------------------------------
def _strip_line_numbers(numbered_snippet: str) -> str:
    raw_lines: list[str] = []
    for ln in numbered_snippet.splitlines():
        if ln.startswith(("#", "... [")):
            continue
        parts = ln.split(": ", 1)
        if len(parts) == 2 and parts[0].strip().isdigit():
            raw_lines.append(parts[1])
        else:
            raw_lines.append(ln)
    return "\n".join(raw_lines)


def _check_mock_cross_file_contract(
    old_finding: dict[str, Any],
    primary_file: str,
    primary_code: str,
    related_codes: dict[str, str],
    deleted_related: list[str],
) -> tuple[bool, str] | None:
    """Mock 模式下验证跨文件返回值/签名解包与边界契约是否已在任一端修复。"""
    if not old_finding.get("cross_file") and not related_codes and not deleted_related:
        return None

    # 若所有关联调用方文件均已被移除，跨文件调用冲突自然消除
    if deleted_related and not related_codes:
        return True, f"[Mock 跨文件复核] 关联调用方文件 {', '.join(deleted_related)} 已移除，契约冲突消除"

    all_codes = {primary_file: primary_code, **related_codes}
    combined_low = "\n".join(all_codes.values()).lower()
    concepts = _extract_concepts(old_finding)

    # 1) C++ 跨文件长度下溢（既可在被调函数恢复校验，也可在所有调用方入口补齐上下界守卫）
    if "buffer_overflow" in concepts:
        has_lower = "raw_len <" in combined_low or "raw_len >=" in combined_low or "bytes_read <" in combined_low
        has_upper = "kmaxpayload" in combined_low or "payload_len >" in combined_low
        if has_lower and has_upper:
            return True, "[Mock 跨文件复核] 定义方与调用方之间的缓冲区长度上下界前置契约已补齐"

    # 2) 跨文件函数返回值元组元数与调用方解包契约检查（如二元组 <-> 三元组）
    sym_raw = str(old_finding.get("symbol") or "")
    sym_short = sym_raw.split(".")[-1].split("::")[-1] if sym_raw and sym_raw != "<module>" else ""
    if not sym_short or sym_short not in "\n".join(all_codes.values()):
        text_blob = f"{old_finding.get('message') or ''} {old_finding.get('evidence') or ''}"
        for cand in re.findall(r"`([A-Za-z_][A-Za-z0-9_.]*)`", text_blob):
            short = cand.split(".")[-1]
            if any(f"def {short}(" in c for c in all_codes.values()):
                sym_short = short
                break

    if sym_short:
        def_arities: set[int] = set()
        unpack_mismatches: list[str] = []
        found_callsite = False

        for fp, code in all_codes.items():
            in_target_fn = False
            fn_indent = 0
            for raw_ln in code.splitlines():
                stripped = raw_ln.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(raw_ln) - len(raw_ln.lstrip())
                if re.match(rf"^(?:async\s+)?def\s+{re.escape(sym_short)}\s*\(", stripped):
                    in_target_fn = True
                    fn_indent = indent
                    continue
                if in_target_fn:
                    if indent <= fn_indent and not stripped.startswith((")", "]", "}", "@")):
                        in_target_fn = False
                    elif stripped.startswith("return "):
                        ret_expr = stripped[len("return ") :].strip()
                        if ret_expr and not ret_expr.startswith(("{", "[", "(")):
                            def_arities.add(ret_expr.count(",") + 1)
                        elif ret_expr.startswith("(") and ret_expr.endswith(")"):
                            inner = ret_expr[1:-1].strip()
                            def_arities.add((inner.count(",") + 1) if inner else 0)

        if def_arities:
            expected_arity = max(def_arities)
            for fp, code in all_codes.items():
                for raw_ln in code.splitlines():
                    stripped = raw_ln.strip()
                    if stripped.startswith(("def ", "async def ", "#")):
                        continue
                    if f"{sym_short}(" in stripped and "=" in stripped:
                        lhs, rhs = stripped.split("=", 1)
                        if f"{sym_short}(" not in rhs or lhs.endswith(("=", "!", "<", ">")):
                            continue
                        found_callsite = True
                        lhs_clean = lhs.strip().lstrip("(").rstrip(")").strip()
                        # 单变量接收整个元组（无逗号）始终兼容任意长度元组；多变量解包则元数必须精确一致
                        if "," in lhs_clean:
                            lhs_arity = len([p for p in lhs_clean.split(",") if p.strip()])
                            if lhs_arity != expected_arity:
                                unpack_mismatches.append(f"{fp} ({lhs_arity} vs {expected_arity})")

            if found_callsite and not unpack_mismatches:
                return True, f"[Mock 跨文件复核] `{sym_short}` 定义方返回值与跨文件调用方解包契约已恢复一致"
            if unpack_mismatches:
                return (
                    False,
                    f"[Mock 跨文件复核] `{sym_short}` 跨文件解包元数仍冲突: {', '.join(unpack_mismatches)}",
                )

    return None


def _mock_incremental_recheck(
    old_finding: dict[str, Any],
    current_code: str,
    incremental_diff: str,
    *,
    updated_line: int | None = None,
    line_modified_in_diff: bool = False,
    related_codes: dict[str, str] | None = None,
    deleted_related: list[str] | None = None,
) -> tuple[bool, int, str]:
    """
    Mock 模式下的确定性轻量复核器：检查最新代码窗口（及跨文件对端代码）是否已消除原缺陷或补齐防护。
    返回 `(resolved, updated_line, reason)`。
    """
    out_line = int(updated_line if updated_line is not None else (old_finding.get("line", 1) or 1))
    cross_verdict = _check_mock_cross_file_contract(
        old_finding=old_finding,
        primary_file=str(old_finding.get("file") or ""),
        primary_code=current_code,
        related_codes=related_codes or {},
        deleted_related=deleted_related or [],
    )
    if cross_verdict is not None:
        return cross_verdict[0], out_line, cross_verdict[1]

    concepts = _extract_concepts(old_finding)
    code_low = current_code.lower()
    old_line = out_line

    if "cmd_injection" in concepts:
        if "shell=true" not in code_low and "os.system(" not in code_low:
            return True, old_line, "[Mock 轻量复核] 已移除 shell=True / os.system 危险命令拼接"
        return False, old_line, "[Mock 轻量复核] 仍存在 shell=True / os.system 命令注入风险"

    if "sql_injection" in concepts:
        has_allowlist = "allowed_" in code_low or "whitelist" in code_low
        has_fstring_order = ("order by {" in code_low and not has_allowlist) or (
            "select " in code_low and 'f"' in code_low and "{" in code_low and not has_allowlist
        )
        if not has_fstring_order:
            return True, old_line, "[Mock 轻量复核] 已改为参数化查询或列白名单校验，SQL 注入已消除"
        return False, old_line, "[Mock 轻量复核] 仍存在未受白名单保护的动态 SQL 拼接"

    if "path_traversal" in concepts:
        if "resolve()" in code_low and ("is_relative_to" in code_low or "parents" in code_low or "startswith" in code_low):
            return True, old_line, "[Mock 轻量复核] 已补充 Path.resolve() 与根目录边界校验"
        if "base_dir /" not in code_low:
            return True, old_line, "[Mock 轻量复核] 原未校验路径拼接逻辑已移除"
        return False, old_line, "[Mock 轻量复核] 仍缺少 resolve() 根目录越界校验"

    if "auth_sig_bypass" in concepts:
        if "verify_signature" not in code_low or ("verify_signature\": true" in code_low or "verify_signature=true" in code_low or "false" not in code_low):
            return True, old_line, "[Mock 轻量复核] JWT 签名校验已恢复开启"
        return False, old_line, "[Mock 轻量复核] verify_signature=False 仍未修复"

    if "authz_idor" in concepts:
        if "fast_hint" not in code_low:
            return True, old_line, "[Mock 轻量复核] 跳过租户校验的快路径分支已移除"
        tenant_pos = code_low.find("tenant_id")
        fast_pos = code_low.find("if fast_hint")
        if tenant_pos != -1 and "expected_tenant" in code_low and (fast_pos == -1 or tenant_pos < fast_pos):
            return True, old_line, "[Mock 轻量复核] 快路径返回前已强制执行跨租户 tenant_id 归属校验"
        return False, old_line, "[Mock 轻量复核] 快路径仍在 tenant_id 校验前提前返回"

    if "race_condition" in concepts:
        if "lock" in code_low or "with self._" in code_low:
            return True, old_line, "[Mock 轻量复核] 临界区已补充互斥锁保护"
        return False, old_line, "[Mock 轻量复核] 并发读写仍缺少锁保护"

    if "negative_amount" in concepts or "float_precision" in concepts:
        has_neg_guard = "<= 0" in code_low or "< 0" in code_low
        has_decimal = "decimal" in code_low or "int" in code_low
        if has_neg_guard and ("float_precision" not in concepts or has_decimal):
            return True, old_line, "[Mock 轻量复核] 已补充非正金额校验与精度保护"
        return False, old_line, "[Mock 轻量复核] 金额边界或精度校验仍不完整"

    if "missing_timeout" in concepts:
        if "timeout" in code_low or "settimeout" in code_low:
            return True, old_line, "[Mock 轻量复核] 网络/Socket 调用已补充超时控制"
        return False, old_line, "[Mock 轻量复核] 仍缺少 timeout 超时设置"

    if "swallow_exception" in concepts:
        if "logger." in code_low or "logging." in code_low or "raise" in code_low or "except exception" not in code_low:
            return True, old_line, "[Mock 轻量复核] 静默吞异常已修复（已记录日志或收窄异常）"
        return False, old_line, "[Mock 轻量复核] 仍存在宽泛 except Exception 静默吞错"

    if "event_loop_block" in concepts:
        if "time.sleep" not in code_low or "asyncio.sleep" in code_low:
            return True, old_line, "[Mock 轻量复核] 协程内阻塞式 time.sleep 已替换为异步等待"
        return False, old_line, "[Mock 轻量复核] 协程内仍存在 time.sleep 阻塞调用"

    if "buffer_overflow" in concepts:
        if ("raw_len <" in code_low or "raw_len >=" in code_low) and ("kmaxpayload" in code_low or "payload_len >" in code_low):
            return True, old_line, "[Mock 轻量复核] C++ 长度上下界守卫已恢复，下溢与越界风险已消除"
        return False, old_line, "[Mock 轻量复核] 仍缺少完整的无符号减法下界或缓冲区上界校验"

    if "deserialization" in concepts:
        if "yaml.load(" not in code_low and "pickle.loads(" not in code_low:
            return True, old_line, "[Mock 轻量复核] 不安全反序列化调用已替换为安全实现"
        if "safeloader" in code_low:
            return True, old_line, "[Mock 轻量复核] yaml.load 已显式指定 SafeLoader"
        return False, old_line, "[Mock 轻量复核] 不安全反序列化调用仍存在"

    if "ssrf" in concepts:
        if any(k in code_low for k in ("ipaddress", "is_private", "is_loopback", "allowlist", "allowed_hosts", "whitelist")):
            return True, old_line, "[Mock 轻量复核] 已补充目标 URL 域名白名单/内网地址段拦截"
        if "httpx.get(" not in code_low and "requests.get(" not in code_low:
            return True, old_line, "[Mock 轻量复核] 未受保护的外部 URL 请求已移除"
        return False, old_line, "[Mock 轻量复核] 仍缺少 SSRF 内网地址/白名单校验"

    if "proto_smuggling" in concepts:
        if any(k in code_low for k in ("\\n", "\\r", "isspace", "isalnum", "fullmatch", "replace(")):
            return True, old_line, "[Mock 轻量复核] 已对协议键补充控制字符/换行符校验"
        return False, old_line, "[Mock 轻量复核] 仍未过滤换行符等协议控制字符"

    # 通用回退：若原问题引用的核心危险代码片段或特征标识符已在本次增量 Diff 的 '-' 行被移除且不在当前代码中
    removed_lines = [
        ln[1:].strip()
        for ln in incremental_diff.splitlines()
        if ln.startswith("-") and not ln.startswith("---") and ln[1:].strip()
    ]
    ev_text = str(old_finding.get("evidence") or "")
    if removed_lines and any(rem in ev_text and rem not in current_code for rem in removed_lines if len(rem) >= 8):
        return True, old_line, "[Mock 轻量复核] 增量 Diff 已移除触发原缺陷的目标代码行"
    if line_modified_in_diff and removed_lines:
        code_tokens = _extract_code_tokens(old_finding)
        if code_tokens and any(
            tok in rem.lower() and tok not in code_low
            for tok in code_tokens
            for rem in removed_lines
            if len(tok) >= 4
        ):
            return True, old_line, "[Mock 轻量复核] 原告警行已修改且触发缺陷的关键调用已移除"

    return False, old_line, "[Mock 轻量复核] 目标文件虽有改动，但原缺陷核心模式仍存在于当前代码中"


def _resolve_valid_sarif_file(repo_path: str, sarif_path: str | None) -> str:
    if not sarif_path or not sarif_path.strip():
        return ""
    p = Path(sarif_path).expanduser()
    if not p.is_absolute():
        p = (Path(repo_path).resolve() / p).resolve()
    return str(p) if p.is_file() else ""


async def reverify_open_finding(
    old_finding: dict[str, Any],
    *,
    repo_path: str,
    incremental_diff: str,
    hub: MCPToolHub,
    router: ModelRouter,
    sarif_path: str = "",
    related_files: list[str] | None = None,
    effective_base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    file_diffs: dict[str, str] | None = None,
    tracer: ReviewTracer | None = None,
) -> tuple[bool, int, str]:
    """
    对上一轮遗留且所在文件（或跨文件契约关联文件）在本轮发生修改的 `open_finding` 执行轻量级复核。
    返回 `(is_resolved, updated_line, reason)`。
    """
    t0 = time.perf_counter()
    file_path = str(old_finding.get("file") or "")
    old_line = int(old_finding.get("line", 1) or 1)
    target_file = Path(repo_path) / file_path
    if not target_file.is_file():
        return True, old_line, "目标文件已在最新提交中移除"

    # 1. 先按增量 Unified Diff 精确换算行号平移（解决顶层 <module> 上方插入大量代码后滑出旧窗口的问题）
    shifted_line, line_modified_in_diff = translate_line_across_diff(old_line, incremental_diff)
    win_start = max(1, shifted_line - 30)
    win_end = shifted_line + 35
    updated_line = shifted_line
    matched_sym: dict[str, Any] | None = None
    old_sym = str(old_finding.get("symbol") or "")
    if old_sym and old_sym != "<module>" and "code_intel" in hub.sessions:
        try:
            syms = await hub.call_tool(
                "code_intel",
                "extract_file_symbols",
                {"repo_path": repo_path, "file_path": file_path},
            )
            matched_sym = next(
                (
                    s
                    for s in (syms or [])
                    if s.get("qualified_name") == old_sym or s.get("name") == old_sym.split(".")[-1].split("::")[-1]
                ),
                None,
            )
            if matched_sym:
                s_line = int(matched_sym.get("start_line", win_start))
                e_line = int(matched_sym.get("end_line", win_end))
                win_start = max(1, min(win_start, s_line - 5))
                win_end = max(win_end, min(max(shifted_line + 35, s_line + 140), e_line + 5))
                if not (s_line <= updated_line <= e_line):
                    updated_line = s_line
        except Exception:
            pass

    numbered_window = str(
        await hub.call_tool(
            "git",
            "read_file_lines",
            {
                "repo_path": repo_path,
                "file_path": file_path,
                "start_line": win_start,
                "end_line": win_end,
                "max_chars": 5000,
            },
        )
    )
    if numbered_window.startswith("(文件不存在"):
        return True, old_line, "目标文件已在最新提交中移除"

    # 2. 若属于跨文件契约告警，同步收集关联对端文件的增量 Diff 与当前代码上下文
    rel_list = list(related_files if related_files is not None else extract_related_files(old_finding))
    related_codes: dict[str, str] = {}
    related_diffs: dict[str, str] = {}
    deleted_related: list[str] = []
    diffs_lookup = file_diffs or {}
    text_blob = f"{old_finding.get('evidence') or ''}\n{old_finding.get('message') or ''}"

    for rel_fp in rel_list[:4]:
        rel_abs = Path(repo_path) / rel_fp
        if not rel_abs.is_file():
            deleted_related.append(rel_fp)
            continue
        r_diff = diffs_lookup.get(rel_fp) or ""
        if not r_diff and "git" in hub.sessions:
            try:
                fetched = str(
                    await hub.call_tool(
                        "git",
                        "get_file_diff",
                        {
                            "repo_path": repo_path,
                            "file_path": rel_fp,
                            "base_ref": effective_base_ref,
                            "head_ref": head_ref,
                            "max_chars": 4000,
                        },
                    )
                )
                r_diff = "" if fetched == "(无文本差异)" else fetched
            except Exception:
                r_diff = ""
        if r_diff:
            related_diffs[rel_fp] = r_diff

        # 定位对端文件引用行或改动窗口
        ref_line = 1
        m_loc = re.search(rf"{re.escape(rel_fp)}:(\d+)", text_blob)
        if m_loc:
            ref_line = max(1, int(m_loc.group(1)))
        ref_shifted, _ = translate_line_across_diff(ref_line, r_diff)
        r_start = max(1, ref_shifted - 25) if m_loc else 1
        r_end = (ref_shifted + 35) if m_loc else 120
        try:
            r_win = str(
                await hub.call_tool(
                    "git",
                    "read_file_lines",
                    {
                        "repo_path": repo_path,
                        "file_path": rel_fp,
                        "start_line": r_start,
                        "end_line": r_end,
                        "max_chars": 3500,
                    },
                )
            )
            if not r_win.startswith("(文件不存在"):
                related_codes[rel_fp] = _strip_line_numbers(r_win)
        except Exception:
            pass

    # 通道 1：确定性静态规则告警零 Token 复核（仅当非纯外部缺失 SARIF 时启用，防假阳性消警）
    if old_finding.get("deterministic") and not old_finding.get("cross_file") and "static_analysis" in hub.sessions:
        old_rules = [r.strip() for r in str(old_finding.get("rule_id") or "").split("+") if r.strip()]
        valid_sarif = _resolve_valid_sarif_file(repo_path, sarif_path)
        is_sarif_only = bool(old_rules) and all(r.upper().startswith("SARIF:") for r in old_rules)

        if not (is_sarif_only and not valid_sarif):
            try:
                file_lines = target_file.read_text(encoding="utf-8", errors="replace").splitlines()
                total_lines = len(file_lines)
                if matched_sym is not None:
                    scan_start = max(1, min(win_start, int(matched_sym.get("start_line", 1))))
                    scan_end = min(total_lines, max(win_end, int(matched_sym.get("end_line", total_lines))))
                else:
                    # 顶层 <module> 或无 AST 文件（如 YAML）扫描全文范围，杜绝行号大幅下移漏检
                    scan_start = 1
                    scan_end = max(1, total_lines)

                slice_lines = file_lines[scan_start - 1 : scan_end]
                hunk_diff = f"@@ -{scan_start},0 +{scan_start},{max(1, len(slice_lines))} @@\n" + "\n".join(
                    f"+{ln}" for ln in slice_lines
                )
                static_res = await hub.call_tool(
                    "static_analysis",
                    "run_static_preflight",
                    {
                        "repo_path": repo_path,
                        "file_paths": [file_path],
                        "file_diffs": {file_path: hunk_diff},
                        "sarif_path": valid_sarif,
                    },
                )
                effective_old_rules = (
                    set(old_rules)
                    if valid_sarif
                    else {r for r in old_rules if not r.upper().startswith("SARIF:")}
                )
                direct_hits = (static_res or {}).get("direct_findings", []) or []
                if effective_old_rules:
                    matching_hits = [
                        d
                        for d in direct_hits
                        if {
                            r.strip()
                            for r in str(d.get("rule_id") or "").split("+")
                            if r.strip()
                        }
                        & effective_old_rules
                    ]
                else:
                    matching_hits = [d for d in direct_hits if d.get("category") == old_finding.get("category")]

                if not matching_hits:
                    return (
                        True,
                        updated_line,
                        f"[Static Recheck] 确定性规则 ({old_finding.get('rule_id', 'scanner')}) 复查已消除（0 Token）",
                    )
                nearest_hit = min(matching_hits, key=lambda d: abs(int(d.get("line", updated_line)) - updated_line))
                hit_line = max(1, int(nearest_hit.get("line", updated_line) or updated_line))
                return (
                    False,
                    hit_line,
                    f"[Static Recheck] 确定性规则 ({old_finding.get('rule_id', 'scanner')}) 在行 {hit_line} 仍命中",
                )
            except Exception:
                pass

    # 通道 2：Mock 模式轻量复核
    if router.use_mock and router._client_factory is None:
        ep = router.get_endpoint("incremental_recheck")
        resolved, new_ln, reason = _mock_incremental_recheck(
            old_finding,
            current_code=_strip_line_numbers(numbered_window),
            incremental_diff=incremental_diff,
            updated_line=updated_line,
            line_modified_in_diff=line_modified_in_diff,
            related_codes=related_codes,
            deleted_related=deleted_related,
        )
        if tracer:
            tracer.record_span(
                f"mock_incremental_recheck:{file_path}",
                "critic",
                t0,
                {
                    "model": ep.model,
                    "provider": ep.provider,
                    "role": "incremental_recheck",
                    "finding_id": old_finding.get("finding_id"),
                    "resolved": resolved,
                },
                prompt_tokens=160,
                completion_tokens=40,
            )
        return resolved, new_ln, reason

    # 通道 3：真实轻量异构模型 (`incremental_recheck`) 单轮精准复核（含跨文件关联上下文）
    cross_section = ""
    if related_codes or deleted_related:
        rel_blocks: list[str] = []
        for del_fp in deleted_related:
            rel_blocks.append(f"- 关联文件 `{del_fp}`：已在最新增量提交中删除。")
        for rel_fp, rel_code in related_codes.items():
            r_diff = related_diffs.get(rel_fp, "(本轮未直接修改)")
            rel_blocks.append(
                f"#### 关联文件 `{rel_fp}`\n"
                f"增量 Diff:\n```diff\n{r_diff[:1500]}\n```\n"
                f"当前代码片段:\n```\n{rel_code[:2000]}\n```"
            )
        cross_section = (
            "\n\n### 关联跨文件契约上下文（若定义方与所有调用方签名/返回值解包/前置校验已恢复一致，则判 `resolved: true`）\n"
            + "\n\n".join(rel_blocks)
        )

    prompt = (
        "你是代码审查【增量消警复核器】。上一轮 Commit 在该 PR 中检出以下未决缺陷，开发者刚刚推送了新提交。\n"
        "请结合【本轮增量 Diff】、【最新代码窗口】及（如有）【关联跨文件契约上下文】，判断该根本缺陷是否已被实质修复（或目标问题代码已被安全移除）。\n"
        "注意：若开发者仅修改了无关行/注释而原缺陷或跨文件契约冲突仍在，必须返回 `resolved: false`！\n"
        '严格返回 JSON：{"resolved": true/false, "updated_line": 整数行号, "reason": "一句话证据说明"}\n\n'
        f"### 上一轮未决告警\n"
        f"- ID: `{old_finding.get('finding_id')}` | 位置: `{file_path}:{old_line}` -> 当前平移估计行 `{updated_line}` (符号 `{old_finding.get('symbol')}`)\n"
        f"- 类别/严重度: `{old_finding.get('category')}` / `{old_finding.get('severity')}` | 跨文件: `{bool(old_finding.get('cross_file'))}`\n"
        f"- 问题描述: {old_finding.get('message')}\n"
        f"- 原始证据: {old_finding.get('evidence')}\n\n"
        f"### 主文件本轮增量 Diff (`last_reviewed_sha..HEAD`)\n```diff\n{(incremental_diff or '(主文件本轮无直接 Diff，见关联跨文件改动)')[:2500]}\n```\n\n"
        f"### 主文件最新代码窗口 (`{file_path}` 行 {win_start}..{win_end})\n```\n{numbered_window[:3000]}\n```"
        f"{cross_section}"
    )
    res = await router.chat(
        role="incremental_recheck",
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0.0,
        span_name=f"incremental_recheck:{file_path}",
        span_kind="critic",
        span_meta={"finding_id": old_finding.get("finding_id"), "file": file_path},
        tracer=tracer,
    )
    raw_txt = res.response.choices[0].message.content or "{}"
    cleaned = raw_txt.strip()
    s, e = cleaned.find("{"), cleaned.rfind("}")
    if s != -1 and e != -1 and e > s:
        cleaned = cleaned[s : e + 1]
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        if tracer:
            tracer.record_parse_error()
        return False, updated_line, "增量复核 JSON 解析失败，保守保留告警待人工确认"

    resolved = bool(parsed.get("resolved", False))
    try:
        new_line = max(1, int(parsed.get("updated_line", updated_line) or updated_line))
    except (TypeError, ValueError):
        new_line = updated_line
    reason = str(parsed.get("reason") or ("确认已在增量提交修复" if resolved else "原问题仍存在")).strip()
    return resolved, new_line, f"[{res.model}] {reason}"


# ---------------------------------------------------------------------------
# 阻断门禁策略（--fail-on）与 Auto-Fix 轮次熔断护栏（MAX_REVIEW_FIX_ROUNDS = 3）
# ---------------------------------------------------------------------------
def is_blocking_finding_for_policy(finding: dict[str, Any], fail_on: str) -> bool:
    policy = (fail_on or "none").strip().lower()
    if policy == "none":
        return False
    if finding.get("scope") == "pre_existing" or finding.get("tier") == "nit":
        return False
    is_sec_blocking = bool(finding.get("blocking_security")) or (
        finding.get("category") == "security" and finding.get("tier") == "blocking"
    )
    if policy == "security":
        return is_sec_blocking
    if policy == "blocking":
        return finding.get("tier") == "blocking" or is_sec_blocking
    return False


def evaluate_gate_policy(
    open_findings: list[dict[str, Any]],
    fail_on: str = "none",
) -> dict[str, Any]:
    """
    Phase 3.1.2：评估 CI Check Run 与 CLI 退出码阻断策略。
    - `blocking` : 存在任何未决 `tier == "blocking"` 或 `blocking_security` 告警即红灯阻断（exit_code=2）；
    - `security` : 仅存在未决阻断级安全漏洞时红灯阻断（exit_code=2）；
    - `none`     : 仅报告不阻断（exit_code=0）。
    """
    policy = (fail_on or "none").strip().lower()
    if policy not in ("blocking", "security", "none"):
        policy = "none"

    blocking_all = [
        f
        for f in open_findings
        if f.get("scope") != "pre_existing"
        and (f.get("tier") == "blocking" or bool(f.get("blocking_security")))
    ]
    blocking_sec = [
        f
        for f in blocking_all
        if bool(f.get("blocking_security")) or f.get("category") == "security"
    ]
    violated = [f for f in open_findings if is_blocking_finding_for_policy(f, policy)]
    passed = len(violated) == 0

    return {
        "fail_on": policy,
        "passed": passed,
        "conclusion": "success" if passed else "failure",
        "exit_code": 0 if passed else 2,
        "blocking_count": len(blocking_all),
        "blocking_security_count": len(blocking_sec),
        "violated_count": len(violated),
        "violated_finding_ids": [str(f.get("finding_id", "")) for f in violated],
    }


def evaluate_autofix_circuit_breaker(
    *,
    fix_round: int,
    max_rounds: int = MAX_REVIEW_FIX_ROUNDS,
    open_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Phase 3.3.2：自动化修复循环熔断器（防 Runaway Loop）。
    当自动修复轮次达到 `max_rounds`（默认 `MAX_REVIEW_FIX_ROUNDS = 3`）且仍存在未决阻断级问题时，
    强制触发熔断（`tripped = True`, `auto_fix_allowed = False`），终止自动修复并输出人工接管重构指引。
    """
    limit = max(1, int(max_rounds))
    current_round = max(0, int(fix_round))
    blocking_items = [
        f
        for f in open_findings
        if f.get("scope") != "pre_existing" and (f.get("tier") == "blocking" or bool(f.get("blocking_security")))
    ]

    if not blocking_items:
        return {
            "fix_round": 0,
            "max_review_fix_rounds": limit,
            "tripped": False,
            "auto_fix_allowed": False,
            "status": "converged",
            "escalation_message": "",
        }

    if current_round >= limit:
        locs = ", ".join(
            f"{f.get('file')}:{f.get('line')} ({f.get('finding_id')})"
            for f in blocking_items[:4]
        )
        escalation = (
            f"Auto-Fix 已连续执行 {current_round}/{limit} 轮仍未收敛（剩余 {len(blocking_items)} 条阻断级告警：{locs}）。"
            "熔断护栏已触发，严禁继续自动生成补丁循环；请人工介入审视接口契约、锁粒度或安全边界重构方案。"
        )
        return {
            "fix_round": current_round,
            "max_review_fix_rounds": limit,
            "tripped": True,
            "auto_fix_allowed": False,
            "status": "tripped_human_takeover",
            "escalation_message": escalation,
        }

    return {
        "fix_round": current_round,
        "max_review_fix_rounds": limit,
        "tripped": False,
        "auto_fix_allowed": True,
        "status": "active" if current_round > 0 else "standby",
        "escalation_message": "",
    }
