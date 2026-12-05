"""
Phase 4 端到端数据飞轮编排器（Closed-Loop Data Flywheel Orchestrator & CLI）。

完整跑通 Roadmap Phase 4 DoD 全链路：
1. **终态反馈采集**：拉取线上已关闭 PR 的终态采纳/误报统计（可选 GitHub API）与本地 `dismissed_findings.jsonl`；
2. **组织记忆与评测集增量回流**：
   - 执行操作前先对 `knowledge_base/` 与目标开发评测集创建内存回滚快照；
   - 审核 `/dismiss` 记录 -> 更新 `false_positive_patterns.md` + 新增 Clean Trap 用例；
   - 扫描目标仓库 `Revert "..."` 提交 -> 复盘根因更新 `historical_bugs.md` + 新增 Bug 回归用例；
3. **4/5-Way 回归评测门禁校验**：
   - 在增量更新后的评测集与知识库上运行消融回归评测；
   - 校验目标变体满足发版质量红线（默认 `Recall >= 95%`、`Precision >= 85%`、`Clean PR FPR <= 5%`）；
   - **安全防退化回滚**：一旦回归指标不达标，立即原子回滚知识库与评测集修改并阻断发版！
4. **自适应校准与发版产出**：
   - 输出并持久化 `feedback/model_performance.json`（驱动 `ModelRouter` 按采纳率动态晋升主力模型）；
   - 输出并持久化 `feedback/revert_calibration.json`（驱动 `RiskClassifier` 按 Revert 率自动收紧 L2 阈值与热点路径）；
   - 输出 `guardrail_weekly_report.md` 周度观测看板与 `release_manifest.json` 发版清单。
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from code_review_agent.agent.risk_classifier import calibrate_risk_policy_from_feedback
from code_review_agent.config import PROJECT_ROOT, load_settings
from code_review_agent.feedback.dismiss_ingestor import (
    _assert_not_locked_dataset,
    ingest_dismissed_findings,
    load_dismissed_jsonl,
)
from code_review_agent.feedback.revert_analyzer import ingest_reverts_from_repo
from code_review_agent.integrations.github_pr import GitHubPRClient
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import (
    aggregate_guardrail_metrics,
    render_guardrail_weekly_report,
)


@dataclass
class FlywheelRunReport:
    promoted: bool
    rolled_back: bool
    gate_reason: str
    dismiss_ingestion: dict[str, Any]
    revert_ingestion: dict[str, Any]
    eval_summary: dict[str, Any]
    guardrail_metrics: dict[str, Any]
    risk_calibration: dict[str, Any]
    release_manifest_path: str | None = None
    weekly_report_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


async def run_data_flywheel(
    *,
    target_repo_paths: list[str | Path] | None = None,
    kb_dir: Path | None = None,
    skills_dir: Path | None = None,
    feedback_dir: Path | None = None,
    traces_dir: Path | None = None,
    dataset_path: Path | None = None,
    github_repo: str | None = None,
    github_pr_numbers: list[int] | None = None,
    github_transport: Any | None = None,
    run_regression_eval: bool = True,
    eval_variants: list[str] | None = None,
    force_mock: bool = False,
    use_llm_judge: bool = False,
    min_recall: float = 0.95,
    min_precision: float = 0.85,
    max_clean_fpr: float = 0.05,
    update_skills: bool = False,
    output_dir: Path | None = None,
) -> FlywheelRunReport:
    """执行完整 Phase 4 闭环数据飞轮并返回结构化发版报告。"""
    settings = load_settings()
    eff_kb_dir = Path(kb_dir or settings.kb_dir)
    eff_skills_dir = Path(skills_dir or settings.skills_dir)
    eff_feedback_dir = Path(feedback_dir or settings.feedback_dir)
    eff_traces_dir = Path(traces_dir or settings.traces_dir)
    eff_dataset = Path(dataset_path) if dataset_path is not None else (PROJECT_ROOT / "eval" / "dataset.json")
    eff_out_dir = Path(output_dir or eff_feedback_dir)

    _assert_not_locked_dataset(eff_dataset)
    eff_kb_dir.mkdir(parents=True, exist_ok=True)
    eff_feedback_dir.mkdir(parents=True, exist_ok=True)
    eff_out_dir.mkdir(parents=True, exist_ok=True)

    neg_kb_path = eff_kb_dir / "false_positive_patterns.md"
    hist_kb_path = eff_kb_dir / "historical_bugs.md"
    revert_events_path = eff_feedback_dir / "revert_events.jsonl"
    pr_outcomes_path = eff_feedback_dir / "pr_outcomes.jsonl"

    # 1. 可选：从 GitHub PR 终态 API 采集最新采纳/误报/Revert 反馈
    if github_repo and github_pr_numbers and (settings.github_token or github_transport is not None):
        async with GitHubPRClient(
            repository=github_repo,
            token=settings.github_token or "mock-token",
            api_base=settings.github_api_base,
            transport=github_transport,
        ) as gh_client:
            for pr_n in github_pr_numbers:
                await gh_client.collect_pr_terminal_feedback(int(pr_n), feedback_dir=eff_feedback_dir)

    # 保存增量入库前完整快照（含知识库、评测集、Revert 账本及领域 Skills），供回归门禁失败时原子回滚
    pre_existing_skill_files: set[Path] = (
        {p.resolve() for p in eff_skills_dir.glob("*.md")} if eff_skills_dir.is_dir() else set()
    )
    tracked_paths: list[Path] = [
        neg_kb_path,
        hist_kb_path,
        eff_dataset,
        revert_events_path,
        pr_outcomes_path,
        *sorted(pre_existing_skill_files),
    ]
    snapshots: dict[Path, bytes | None] = {
        p: (p.read_bytes() if p.is_file() else None)
        for p in tracked_paths
    }

    # 2. Dismiss 误报审核与负样本 / Trap 用例增量入库
    dismiss_records = load_dismissed_jsonl(eff_feedback_dir / "dismissed_findings.jsonl")
    primary_source_repo = Path(target_repo_paths[0]).resolve() if target_repo_paths else None
    dismiss_res = ingest_dismissed_findings(
        dismiss_records,
        negative_kb_path=neg_kb_path,
        dataset_path=eff_dataset,
        source_repo_path=primary_source_repo,
    )

    # 3. 扫描目标业务仓库 Revert 提交 -> 沉淀历史故障案例与 Bug 回归用例
    router = None if force_mock else ModelRouter(settings)
    agg_reverts: dict[str, Any] = {
        "scanned_reverts": 0,
        "added_kb_cases": [],
        "added_eval_cases": [],
        "updated_skills": [],
        "postmortems": [],
    }
    for r_path in target_repo_paths or []:
        r_out = await ingest_reverts_from_repo(
            r_path,
            historical_kb_path=hist_kb_path,
            feedback_dir=eff_feedback_dir,
            dataset_path=eff_dataset,
            skills_dir=eff_skills_dir,
            update_skills=update_skills,
            router=router,
        )
        agg_reverts["scanned_reverts"] += r_out["scanned_reverts"]
        agg_reverts["added_kb_cases"].extend(r_out["added_kb_cases"])
        agg_reverts["added_eval_cases"].extend(r_out["added_eval_cases"])
        agg_reverts["updated_skills"].extend(r_out["updated_skills"])
        agg_reverts["postmortems"].extend(r_out["postmortems"])

    # 4. 运行 4/5-Way 回归评测验证发版门禁
    eval_summary: dict[str, Any] = {"skipped": not run_regression_eval}
    promoted = True
    rolled_back = False
    gate_reason = "跳过回归评测门禁，直接准予增量发布"

    if run_regression_eval and eff_dataset.is_file():
        from code_review_agent.eval.runner import ALL_VARIANTS, run_eval

        variants_to_run = eval_variants or list(ALL_VARIANTS)
        eval_md_out = eff_out_dir / "flywheel_regression_report.md"
        eval_json_out = eff_out_dir / "flywheel_regression_results.json"
        summaries = await run_eval(
            dataset_path=eff_dataset,
            force_mock=force_mock,
            use_llm_judge=use_llm_judge,
            selected_variants=variants_to_run,
            repeats=1,
            report_md=eval_md_out,
            results_json=eval_json_out,
            repeats_md=eval_md_out,
            repeats_json=eval_json_out,
            kb_dir_override=eff_kb_dir,
            skills_dir_override=eff_skills_dir,
            feedback_dir_override=eff_feedback_dir,
        )
        # 取最完整变体（优先 hybrid_phase2 / hybrid_cross_model）核验发版红线
        target_sum = summaries[-1] if summaries else {}
        recall = float(target_sum.get("recall") if "recall" in target_sum else target_sum.get("recall_mean", 0.0))
        precision = float(
            target_sum.get("precision") if "precision" in target_sum else target_sum.get("precision_mean", 0.0)
        )
        clean_fpr = float(
            target_sum.get("clean_pr_fpr")
            if "clean_pr_fpr" in target_sum
            else target_sum.get("clean_pr_fpr_mean", 0.0)
        )
        eval_summary = {
            "target_variant": target_sum.get("variant"),
            "variants_evaluated": [s.get("variant") for s in summaries],
            "recall": recall,
            "precision": precision,
            "clean_pr_fpr": clean_fpr,
            "all_summaries": summaries,
        }

        violations: list[str] = []
        if recall < min_recall:
            violations.append(f"Recall {recall*100:.1f}% < 门禁 {min_recall*100:.1f}%")
        if precision < min_precision:
            violations.append(f"Precision {precision*100:.1f}% < 门禁 {min_precision*100:.1f}%")
        if clean_fpr > max_clean_fpr:
            violations.append(f"Clean FPR {clean_fpr*100:.1f}% > 门禁 {max_clean_fpr*100:.1f}%")

        if violations:
            promoted = False
            rolled_back = True
            gate_reason = f"回归评测未通过发版红线（{'; '.join(violations)}），已自动原子回滚知识库与评测集"
            for p, orig_bytes in snapshots.items():
                if orig_bytes is None:
                    if p.exists():
                        p.unlink()
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(orig_bytes)
            if eff_skills_dir.is_dir():
                for cur_skill in eff_skills_dir.glob("*.md"):
                    if cur_skill.resolve() not in pre_existing_skill_files and cur_skill.is_file():
                        cur_skill.unlink()
        else:
            gate_reason = (
                f"回归评测通过（变体 `{target_sum.get('variant')}`: Recall={recall*100:.1f}%, "
                f"Precision={precision*100:.1f}%, Clean FPR={clean_fpr*100:.1f}%），准予发版"
            )

    # 5. 聚合业务护栏指标并更新自适应模型路由与风险校准配置
    guardrails = aggregate_guardrail_metrics(traces_dir=eff_traces_dir, feedback_dir=eff_feedback_dir)
    risk_cal = calibrate_risk_policy_from_feedback(eff_feedback_dir, guardrail_metrics=guardrails)

    if promoted:
        if guardrails.get("model_performance"):
            (eff_feedback_dir / "model_performance.json").write_text(
                json.dumps(guardrails["model_performance"], ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        (eff_feedback_dir / "revert_calibration.json").write_text(
            json.dumps(risk_cal.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    weekly_md = render_guardrail_weekly_report(guardrails)
    weekly_path = eff_out_dir / "guardrail_weekly_report.md"
    weekly_path.write_text(weekly_md, encoding="utf-8")

    manifest_path: Path | None = None
    if promoted:
        manifest = {
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "status": "READY_FOR_RELEASE",
            "gate_reason": gate_reason,
            "artifacts_sha256": {
                "false_positive_patterns.md": _sha256_file(neg_kb_path),
                "historical_bugs.md": _sha256_file(hist_kb_path),
                eff_dataset.name: _sha256_file(eff_dataset),
            },
            "delta_summary": {
                "added_fp_patterns": dismiss_res["added_patterns"],
                "added_trap_cases": dismiss_res["added_trap_cases"],
                "added_revert_kb_cases": agg_reverts["added_kb_cases"],
                "added_revert_eval_cases": agg_reverts["added_eval_cases"],
            },
            "eval_gate": {
                "variant": eval_summary.get("target_variant"),
                "recall": eval_summary.get("recall"),
                "precision": eval_summary.get("precision"),
                "clean_pr_fpr": eval_summary.get("clean_pr_fpr"),
            },
            "business_guardrails": {
                "finding_acceptance_rate": guardrails["finding_acceptance_rate"],
                "fp_dismiss_rate": guardrails["fp_dismiss_rate"],
                "auto_resolved_rate": guardrails["auto_resolved_rate"],
                "escaped_revert_rate": guardrails["escaped_revert_rate"],
            },
            "risk_calibration": risk_cal.to_dict(),
        }
        manifest_path = eff_out_dir / "release_manifest.json"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return FlywheelRunReport(
        promoted=promoted,
        rolled_back=rolled_back,
        gate_reason=gate_reason,
        dismiss_ingestion=dismiss_res,
        revert_ingestion=agg_reverts,
        eval_summary=eval_summary,
        guardrail_metrics=guardrails,
        risk_calibration=risk_cal.to_dict(),
        release_manifest_path=str(manifest_path) if manifest_path else None,
        weekly_report_path=str(weekly_path),
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Phase 4 数据飞轮闭环管线（Dismiss/Revert 采集 -> 知识库 & Eval 更新 -> 回归门禁 -> 发版清单 & 周报）"
    )
    parser.add_argument("--repo", action="append", default=[], help="待扫描 Revert 历史的目标 Git 仓库路径（可多次传入）")
    parser.add_argument("--dataset", default=str(PROJECT_ROOT / "eval" / "dataset.json"), help="增量更新并回归验证的开发评测集路径")
    parser.add_argument("--github-repo", default=None, help="可选拉取线上终态反馈的 GitHub 仓库 owner/repo")
    parser.add_argument("--github-prs", default="", help="逗号分隔的已合并/关闭 PR 编号列表（如 41,42,43）")
    parser.add_argument("--mock", action="store_true", help="使用确定性 Mock 模式执行复盘与回归评测")
    parser.add_argument("--llm-judge", action="store_true", help="回归评测启用 LLM-as-a-Judge")
    parser.add_argument("--skip-eval", action="store_true", help="跳过回归评测门禁（仅更新知识库与输出周报）")
    parser.add_argument("--update-skills", action="store_true", help="同步将 Revert 复盘检查点追加至领域 Skill")
    parser.add_argument("--output-dir", default=None, help="周报与发版清单输出目录（默认 feedback/）")
    args = parser.parse_args()

    pr_nums = [int(x.strip()) for x in args.github_prs.split(",") if x.strip().isdigit()]
    report = asyncio.run(
        run_data_flywheel(
            target_repo_paths=args.repo or [PROJECT_ROOT],
            dataset_path=Path(args.dataset),
            github_repo=args.github_repo,
            github_pr_numbers=pr_nums or None,
            run_regression_eval=not args.skip_eval,
            force_mock=args.mock,
            use_llm_judge=args.llm_judge,
            update_skills=args.update_skills,
            output_dir=Path(args.output_dir) if args.output_dir else None,
        )
    )
    print(f"\n[Flywheel Result] promoted={report.promoted} | rolled_back={report.rolled_back}")
    print(f"[Gate Reason] {report.gate_reason}")
    if report.weekly_report_path:
        print(f"[Guardrail Weekly Report] {report.weekly_report_path}")
    if report.release_manifest_path:
        print(f"[Release Manifest] {report.release_manifest_path}")
    if not report.promoted:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
