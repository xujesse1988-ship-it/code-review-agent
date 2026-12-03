"""
PR Explainer（变更导读生成器）

复用审查过程中已提取的 AST 符号、Diff 摘要、跨文件上游调用链与风险分级结果，
生成面向人类审阅者的三段式导读：
1. intent_summary : 改动意图摘要（1~3 句话说明本次 PR 做了什么）
2. blast_radius   : Blast Radius 影响面（改动文件、涉及对外符号与上游调用方模块）
3. review_focus   : 人工审批焦点清单（1~3 个最需人类权衡的设计/边界/风险点）
"""

from __future__ import annotations

import json
import re
from typing import Any

from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer


def _parse_simple_json(text: str | None) -> dict[str, Any]:
    if not text:
        return {}
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        s, e = cleaned.find("{"), cleaned.rfind("}")
        if s != -1 and e != -1 and e > s:
            cleaned = cleaned[s : e + 1]
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else {}
    except json.JSONDecodeError:
        return {}


def _build_blast_radius(
    reviewable_files: list[dict[str, str]],
    skipped_files: list[dict[str, str]],
    file_evidence: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    modified_symbols: list[str] = []
    affected_callers: list[str] = []

    for fp, ev in file_evidence.items():
        for sym in ev.get("touched_symbols", []):
            label = f"{fp}::{sym.get('qualified_name')} ({sym.get('kind')})"
            if label not in modified_symbols:
                modified_symbols.append(label)
        refs_map = ev.get("cross_file_refs", {}) or {}
        for sym_name, refs in refs_map.items():
            for r in refs[:4]:
                caller_label = (
                    f"{r.get('file')}:{r.get('line')} "
                    f"[{r.get('enclosing_symbol', '<module>')}] -> {sym_name}"
                )
                if caller_label not in affected_callers:
                    affected_callers.append(caller_label)

    return {
        "reviewed_files": [f["path"] for f in reviewable_files],
        "skipped_files_count": len(skipped_files),
        "modified_symbols": modified_symbols[:10],
        "affected_callers": affected_callers[:10],
    }


def _deterministic_explainer(
    risk_report: dict[str, Any],
    reviewable_files: list[dict[str, str]],
    skipped_files: list[dict[str, str]],
    blast_radius: dict[str, Any],
    verified_findings: list[dict[str, Any]],
    folded_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    risk_tier = risk_report.get("risk_tier", "L1")
    reviewed_paths = [f["path"] for f in reviewable_files]
    mod_syms = blast_radius["modified_symbols"]
    callers = blast_radius["affected_callers"]

    if not reviewed_paths:
        intent = (
            f"本次变更仅包含 {len(skipped_files)} 个纯注释、空白或极小包入口文件，"
            "未涉及可执行业务逻辑改动。"
        )
        focus = ["无需人工深审代码逻辑，确认文档/注释表述准确即可。"]
        return {
            "intent_summary": intent,
            "blast_radius": blast_radius,
            "review_focus": focus,
        }

    sym_desc = f"，核心修改符号包括 {', '.join(mod_syms[:3])}" if mod_syms else ""
    caller_desc = f"，关联 {len(callers)} 处跨文件上游调用点" if callers else ""
    intent = (
        f"本次 PR 修改了 {', '.join(reviewed_paths[:4])} 共 {len(reviewed_paths)} 个代码文件"
        f"（约 {risk_report.get('total_changed_lines', 0)} 行有效代码变更，风险等级 {risk_tier}）"
        f"{sym_desc}{caller_desc}。"
    )

    focus: list[str] = []
    for f in verified_findings[:2]:
        focus.append(
            f"优先修复 `{f.get('file')}:{f.get('line')}` 的 {f.get('category')} 风险：{str(f.get('message', ''))[:80]}"
        )
    for reason in risk_report.get("reasons", [])[:2]:
        if len(focus) >= 3:
            break
        focus.append(f"核查高敏变更边界 — {reason}")
    if callers and len(focus) < 3:
        focus.append(f"确认上游调用链契约兼容性（如 {callers[0]}）")
    if folded_findings and len(focus) < 3:
        focus.append(f"可选关注已折叠的 {len(folded_findings)} 条历史遗留/细节改进项")
    if not focus:
        focus.append("重点核对新增逻辑的输入边界校验与异常返回契约。")

    return {
        "intent_summary": intent,
        "blast_radius": blast_radius,
        "review_focus": focus[:3],
    }


async def generate_pr_explainer(
    router: ModelRouter,
    risk_report: dict[str, Any],
    reviewable_files: list[dict[str, str]],
    skipped_files: list[dict[str, str]],
    file_diffs: dict[str, str],
    file_evidence: dict[str, dict[str, Any]],
    verified_findings: list[dict[str, Any]],
    folded_findings: list[dict[str, Any]],
    enable_llm: bool = True,
    tracer: ReviewTracer | None = None,
) -> dict[str, Any]:
    """生成结构化 PR Explainer；L0 或无网络/降级场景自动走零成本确定性合成。"""
    blast_radius = _build_blast_radius(reviewable_files, skipped_files, file_evidence)
    fallback = _deterministic_explainer(
        risk_report=risk_report,
        reviewable_files=reviewable_files,
        skipped_files=skipped_files,
        blast_radius=blast_radius,
        verified_findings=verified_findings,
        folded_findings=folded_findings,
    )

    risk_tier = risk_report.get("risk_tier", "L1")
    if router.use_mock or not enable_llm or risk_tier == "L0" or not reviewable_files:
        return fallback

    diff_snippets = "\n\n".join(
        f"### {fp}\n```diff\n{diff[:1200]}\n```"
        for fp, diff in list(file_diffs.items())[:4]
    )
    findings_brief = [
        {"file": f.get("file"), "line": f.get("line"), "severity": f.get("severity"), "msg": str(f.get("message", ""))[:100]}
        for f in verified_findings[:4]
    ]
    prompt = (
        "你是资深 Tech Lead，请为本次 PR 生成精炼的人类审阅导读（PR Explainer）。\n"
        "严格输出 JSON 对象（不要输出多余解释）：\n"
        '{"intent_summary": "1~2句话准确概括本次 PR 做了什么业务/技术改动", '
        '"review_focus": ["最需人类审阅者关注的焦点1", "焦点2"]}\n\n'
        f"- 风险等级: {risk_tier} | 原因: {risk_report.get('reasons', [])}\n"
        f"- 修改符号: {blast_radius['modified_symbols']}\n"
        f"- 上游调用点: {blast_radius['affected_callers']}\n"
        f"- 已确认高价值告警: {json.dumps(findings_brief, ensure_ascii=False)}\n\n"
        f"{diff_snippets}"
    )

    try:
        call_res = await router.chat(
            role="critic_primary",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.0,
            span_name="pr_explainer",
            span_kind="llm",
            tracer=tracer,
        )
        parsed = _parse_simple_json(call_res.response.choices[0].message.content)
        intent = str(parsed.get("intent_summary") or "").strip()
        focus_raw = parsed.get("review_focus")
        focus = (
            [str(x).strip() for x in focus_raw if str(x).strip()][:3]
            if isinstance(focus_raw, list)
            else []
        )
        if intent and focus:
            return {
                "intent_summary": intent,
                "blast_radius": blast_radius,
                "review_focus": focus,
            }
    except Exception:
        pass

    return fallback
