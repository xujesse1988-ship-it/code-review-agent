"""
Phase 4.2.2：线上 `Revert "..."` 提交扫描与漏报根因自动回溯管线（Revert Miss Analyzer）。

核心职责：
1. 扫描 Git 仓库近期 `Revert "..."` 提交（解析 `This reverts commit <sha>.` 或标题关联 PR）；
2. 自动定位被回滚的原提交（`orig_sha`）及其父提交（`orig_sha~1`），提取原缺陷引入时的 `base_files`、`head_files` 与完整 Diff；
3. 由分析 Agent（支持 Real LLM 深度复盘 + 离线确定性 AST/Diff 启发式回退）总结漏检根因、缺陷分类与审查检查点；
4. 幂等沉淀至：
   - `knowledge_base/historical_bugs.md`（自动递增案例编号，含 `cra-revert-meta` 防重复写入）；
   - `feedback/revert_events.jsonl` & 同步更新 `feedback/pr_outcomes.jsonl` 的 `escaped_revert` 标记（供 `risk_classifier` 阈值校准与 `tracer` 护栏统计）；
   - 开发评测集 `eval/dataset.json` 的真实漏报回归用例（严禁修改带 `.lock` 的留出集）。
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from code_review_agent.agent.graph import AST_SUPPORTED_EXTENSIONS, _parse_json_object
from code_review_agent.feedback.dismiss_ingestor import _assert_not_locked_dataset
from code_review_agent.llm.router import ModelRouter
from code_review_agent.observability.tracer import ReviewTracer

THIS_REVERTS_SHA_RE = re.compile(r"This reverts commit ([0-9a-f]{7,40})", re.IGNORECASE)
REVERT_SUBJECT_RE = re.compile(r'^Revert\s+["“]?(.+?)["”]?\s*$', re.IGNORECASE)
REVERT_OF_REVERT_RE = re.compile(r'^(?:Revert\s+["“\']?\s*Revert\b|Reapply\b)', re.IGNORECASE)
PR_NUMBER_IN_SUBJECT_RE = re.compile(r"#(\d+)")
CASE_NUMBER_RE = re.compile(r"^##\s*案例\s*(\d+)", re.MULTILINE)


@dataclass(frozen=True)
class RevertCommitEvent:
    revert_sha: str
    revert_subject: str
    revert_body: str
    revert_date: str
    original_sha: str
    original_subject: str
    pr_number: int | None
    changed_files: tuple[str, ...]
    original_diff: str
    base_files: dict[str, str]
    head_files: dict[str, str]


@dataclass(frozen=True)
class RevertPostmortem:
    revert_sha: str
    original_sha: str
    pr_number: int | None
    primary_file: str
    category: str
    severity: str
    title: str
    root_cause_summary: str
    why_missed: str
    review_checkpoint: str
    keywords: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _git_run(repo_path: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_path),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def scan_git_revert_commits(
    repo_path: str | Path,
    *,
    max_commits: int = 100,
    since: str | None = None,
) -> list[RevertCommitEvent]:
    """扫描目标 Git 仓库历史中的 `Revert` 提交，并还原被回滚原提交的前后代码快照。"""
    repo = Path(repo_path).expanduser().resolve()
    if not (repo / ".git").exists():
        return []

    log_cmd = ["log", f"-n{max(1, int(max_commits))}", "--format=%H%x1f%s%x1f%cI%x1f%b%x1e"]
    if since:
        log_cmd.append(f"--since={since}")
    proc = _git_run(repo, log_cmd)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []

    events: list[RevertCommitEvent] = []
    for raw_entry in proc.stdout.split("\x1e"):
        entry = raw_entry.strip()
        if not entry:
            continue
        parts = entry.split("\x1f")
        if len(parts) < 3:
            continue
        rev_sha = parts[0].strip()
        rev_subj = parts[1].strip()
        rev_date = parts[2].strip()
        rev_body = parts[3].strip() if len(parts) > 3 else ""

        if REVERT_OF_REVERT_RE.match(rev_subj):
            # Revert of a Revert (re-applying previously reverted changes) is not an escaped bug rollback
            continue

        m_sha = THIS_REVERTS_SHA_RE.search(rev_body)
        m_subj = REVERT_SUBJECT_RE.match(rev_subj)
        if not m_sha and not m_subj:
            continue

        orig_sha = ""
        if m_sha:
            cand_sha = m_sha.group(1)
            ver = _git_run(repo, ["rev-parse", "--verify", f"{cand_sha}^{{commit}}"])
            if ver.returncode == 0:
                orig_sha = ver.stdout.strip()

        if not orig_sha and m_subj:
            target_title = m_subj.group(1).strip()
            search_proc = _git_run(repo, ["log", f"{rev_sha}~1", "-n", "80", "--format=%H%x1f%s"])
            if search_proc.returncode == 0:
                for ln in search_proc.stdout.splitlines():
                    if "\x1f" not in ln:
                        continue
                    c_sha, c_subj = ln.split("\x1f", 1)
                    if c_subj.strip() == target_title:
                        orig_sha = c_sha.strip()
                        break

        if not orig_sha:
            continue

        orig_info_proc = _git_run(repo, ["log", "-1", "--format=%s%x1f%b", orig_sha])
        orig_raw = orig_info_proc.stdout if orig_info_proc.returncode == 0 else ""
        orig_parts = orig_raw.split("\x1f", 1)
        orig_subj = orig_parts[0].strip() if orig_parts else ""
        orig_body = orig_parts[1].strip() if len(orig_parts) > 1 else ""
        if REVERT_SUBJECT_RE.match(orig_subj) or THIS_REVERTS_SHA_RE.search(orig_body):
            continue

        pr_num: int | None = None
        for text_src in (orig_subj, rev_subj, rev_body):
            m_pr = PR_NUMBER_IN_SUBJECT_RE.search(text_src)
            if m_pr:
                pr_num = int(m_pr.group(1))
                break

        diff_proc = _git_run(repo, ["diff", "-U3", f"{orig_sha}~1..{orig_sha}"])
        if diff_proc.returncode != 0:
            continue
        orig_diff = diff_proc.stdout

        names_proc = _git_run(repo, ["diff", "--name-only", f"{orig_sha}~1..{orig_sha}"])
        changed_files = [
            f.strip()
            for f in (names_proc.stdout.splitlines() if names_proc.returncode == 0 else [])
            if f.strip() and Path(f.strip()).suffix.lower() in (AST_SUPPORTED_EXTENSIONS | {".yml", ".yaml"})
        ]
        if not changed_files:
            continue

        base_files: dict[str, str] = {}
        head_files: dict[str, str] = {}
        for rel_fp in changed_files[:8]:
            b_show = _git_run(repo, ["show", f"{orig_sha}~1:{rel_fp}"])
            h_show = _git_run(repo, ["show", f"{orig_sha}:{rel_fp}"])
            if h_show.returncode == 0:
                head_files[rel_fp] = h_show.stdout
                if b_show.returncode == 0:
                    base_files[rel_fp] = b_show.stdout
                else:
                    base_files[rel_fp] = ""

        if not head_files:
            continue

        events.append(
            RevertCommitEvent(
                revert_sha=rev_sha,
                revert_subject=rev_subj,
                revert_body=rev_body,
                revert_date=rev_date,
                original_sha=orig_sha,
                original_subject=orig_subj,
                pr_number=pr_num,
                changed_files=tuple(changed_files),
                original_diff=orig_diff,
                base_files=base_files,
                head_files=head_files,
            )
        )
    return events


def _deterministic_revert_analysis(event: RevertCommitEvent) -> RevertPostmortem:
    """无外网/Mock 模式下的确定性漏报根因归纳器。"""
    primary_file = event.changed_files[0]
    added_lines = "\n".join(
        ln[1:]
        for ln in event.original_diff.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    )
    removed_lines = "\n".join(
        ln[1:]
        for ln in event.original_diff.splitlines()
        if ln.startswith("-") and not ln.startswith("---")
    )
    blob_low = f"{event.original_subject}\n{event.revert_body}\n{added_lines}".lower()

    if "shell=true" in blob_low or "os.system(" in blob_low:
        cat = "security"
        title = f"{primary_file} 子进程命令拼接导致命令注入回滚"
        rc_sum = "原提交引入 shell=True / os.system 拼接外部可控输入，引发命令执行安全风险被紧急回滚。"
        missed = "上游参数经过多层包装函数传递，单层表面变量名看似安全导致漏检。"
        ckpt = "凡新增 shell=True 或系统命令调用，必须沿跨文件调用链穷尽核查参数是否来自外部输入。"
        kws = ("shell=true", "命令注入", "subprocess", "injection")
    elif "order by {" in blob_low or ("select " in blob_low and 'f"' in blob_low):
        cat = "security"
        title = f"{primary_file} 动态 SQL 拼接引发注入故障回滚"
        rc_sum = "原提交使用 f-string 直接拼接 SQL 语句/排序列且未做白名单强校验。"
        missed = "动态 SQL 位于大文件深层分页分支或非标准查询辅助函数中。"
        ckpt = "任何 f-string 构造的 SQL ORDER BY / WHERE 子句必须强绑定不可变列白名单或参数化占位符。"
        kws = ("sql", "注入", "order by", "白名单")
    elif ("deduct" in blob_low or "balance" in blob_low or "inventory" in blob_low or "stock" in blob_low) and "lock" not in added_lines.lower():
        cat = "concurrency"
        title = f"{primary_file} 共享额度/库存先读后写并发超扣回滚"
        rc_sum = "原提交对账户余额或库存执行无锁 Check-Then-Act 扣减，高并发下产生超扣或负值脏数据。"
        missed = "业务方法命名未显式包含并发原语，单线程单测全部通过但线上并发流量触发竞态。"
        ckpt = "审查余额、配额、库存、幂等状态变更时，必须确认互斥锁或数据库条件原子更新（WHERE >= amount）。"
        kws = ("竞态", "并发", "锁", "lock", "race", "超扣", "负")
    elif "timeout" in removed_lines.lower() or (("socket" in blob_low or "httpx." in blob_low or "requests." in blob_low) and "timeout" not in added_lines.lower()):
        cat = "reliability"
        title = f"{primary_file} 外部网络 I/O 缺失超时引发线程阻塞雪崩回滚"
        rc_sum = "原提交发起同步网络/Socket 请求未显式配置连接与读取 timeout，下游抖动时卡死工作线程。"
        missed = "默认客户端调用隐藏了无限等待行为，正常网络延迟下不易暴露。"
        ckpt = "新增外部 HTTP/RPC/Socket 调用必须显式传入有限 timeout 参数并严禁宽泛裸 except 吞错。"
        kws = ("timeout", "超时", "阻塞", "连接")
    elif "=[];" in added_lines.replace(" ", "") or "={}" in added_lines.replace(" ", "") or re.search(r"def\s+\w+\([^)]*=\s*(\[\]|\{\})", added_lines):
        cat = "logic"
        title = f"{primary_file} Python 可变默认参数跨请求状态串号回滚"
        rc_sum = "函数签名使用 `[]` 或 `{}` 作为默认参数并在体内原地修改，导致不同用户/请求间共享污染状态。"
        missed = "单次调用表现完全正常，仅在同进程第 2 次及后续调用时累积脏数据。"
        ckpt = "Python 函数严禁使用可变字面量 `[]`/`{}`/`set()` 作为默认参数，应改用 `None` 并在函数体内初始化。"
        kws = ("默认参数", "mutable", "共享", "污染", "串号")
    else:
        cat = "logic"
        clean_reason = event.revert_body.replace(f"This reverts commit {event.original_sha}.", "").strip()
        title = f"{primary_file} 线上回归缺陷触发 Revert ({event.original_subject[:36]})"
        rc_sum = clean_reason or f"提交 `{event.original_sha[:8]}` ({event.original_subject}) 上线后引发异常被回滚。"
        missed = "边界输入或跨模块隐式契约未在单文件 Diff 中显式体现。"
        ckpt = f"针对 `{primary_file}` 同类变更需重点核查输入边界、返回值契约及异常回滚路径。"
        toks = re.findall(r"[a-zA-Z_][a-zA-Z0-9_]{3,24}", added_lines)
        kws = tuple(dict.fromkeys([t.lower() for t in toks[:4]] + [cat])) or ("logic", "revert")

    return RevertPostmortem(
        revert_sha=event.revert_sha,
        original_sha=event.original_sha,
        pr_number=event.pr_number,
        primary_file=primary_file,
        category=cat,
        severity="high",
        title=title,
        root_cause_summary=rc_sum[:240],
        why_missed=missed[:180],
        review_checkpoint=ckpt[:200],
        keywords=kws,
    )


async def analyze_revert_commit(
    event: RevertCommitEvent,
    *,
    router: ModelRouter | None = None,
    tracer: ReviewTracer | None = None,
) -> RevertPostmortem:
    """使用 LLM（若可用）或确定性回退分析器对单次线上 Revert 做漏报复盘。"""
    fallback = _deterministic_revert_analysis(event)
    if router is None or (router.use_mock and router._client_factory is None):
        return fallback

    prompt = (
        "你是资深研发效能与故障复盘专家。线上发生了一次代码回滚（Revert），请分析当时被回滚的原提交引入了什么真实缺陷、为什么代码审查可能漏检，并提炼可复用的审查规则。\n"
        "严格返回 JSON 对象：\n"
        '{"primary_file": "...", "category": "security|concurrency|reliability|logic", '
        '"severity": "high|medium", "title": "简短故障标题(<=40字)", '
        '"root_cause_summary": "原提交引入的缺陷触发机理(<=120字)", '
        '"why_missed": "审查易漏检原因(<=80字)", '
        '"review_checkpoint": "后续审查此类代码的强制检查要点(<=100字)", '
        '"keywords": ["关键词1", "关键词2", "keyword3"]}\n\n'
        f"### Revert 提交说明\n标题: {event.revert_subject}\n正文: {event.revert_body}\n\n"
        f"### 被回滚的原提交 (`{event.original_sha[:10]}`: {event.original_subject})\n"
        f"```diff\n{event.original_diff[:7000]}\n```"
    )
    try:
        res = await router.chat(
            role="tie_breaker",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.0,
            span_name=f"revert_postmortem:{event.original_sha[:8]}",
            span_kind="llm",
            tracer=tracer,
        )
        parsed = _parse_json_object(
            res.response.choices[0].message.content,
            context_label="revert_postmortem",
            tracer=tracer,
            log_fn=lambda _: None,
        )
        if not parsed or not parsed.get("root_cause_summary"):
            return fallback
        kws = tuple(str(k).strip().lower() for k in (parsed.get("keywords") or []) if str(k).strip()) or fallback.keywords
        return RevertPostmortem(
            revert_sha=event.revert_sha,
            original_sha=event.original_sha,
            pr_number=event.pr_number,
            primary_file=str(parsed.get("primary_file") or fallback.primary_file),
            category=str(parsed.get("category") or fallback.category).strip().lower(),
            severity=str(parsed.get("severity") or "high").strip().lower(),
            title=str(parsed.get("title") or fallback.title).strip(),
            root_cause_summary=str(parsed.get("root_cause_summary")).strip(),
            why_missed=str(parsed.get("why_missed") or fallback.why_missed).strip(),
            review_checkpoint=str(parsed.get("review_checkpoint") or fallback.review_checkpoint).strip(),
            keywords=kws[:8],
        )
    except Exception:
        return fallback


def _next_case_number(kb_text: str) -> int:
    nums = [int(m.group(1)) for m in CASE_NUMBER_RE.finditer(kb_text)]
    return (max(nums) + 1) if nums else 1


def _append_revert_telemetry(
    feedback_dir: Path,
    repo_name: str,
    events_and_pms: list[tuple[RevertCommitEvent, RevertPostmortem]],
) -> None:
    """将扫描到的 Revert 事件落盘至 `feedback/revert_events.jsonl`，并联动标记 `pr_outcomes.jsonl` 中的逃逸 PR。"""
    if not events_and_pms:
        return
    feedback_dir.mkdir(parents=True, exist_ok=True)
    rev_log = feedback_dir / "revert_events.jsonl"
    existing_orig_shas: set[str] = set()
    if rev_log.is_file():
        for ln in rev_log.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                existing_orig_shas.add(str(json.loads(ln).get("original_sha") or ""))
            except json.JSONDecodeError:
                continue

    new_lines: list[str] = []
    reverted_pr_nums: set[int] = set()
    reverted_shas_short: set[str] = set()

    for ev, pm in events_and_pms:
        if ev.pr_number:
            reverted_pr_nums.add(ev.pr_number)
        reverted_shas_short.add(ev.original_sha[:8].lower())
        if ev.original_sha in existing_orig_shas:
            continue
        existing_orig_shas.add(ev.original_sha)
        new_lines.append(
            json.dumps(
                {
                    "repo": repo_name,
                    "revert_sha": ev.revert_sha,
                    "revert_date": ev.revert_date,
                    "original_sha": ev.original_sha,
                    "pr_number": ev.pr_number,
                    "changed_files": list(ev.changed_files),
                    "category": pm.category,
                    "title": pm.title,
                },
                ensure_ascii=False,
            )
        )

    if new_lines:
        with rev_log.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + "\n")

    # 若 pr_outcomes.jsonl 中存在对应的已放行 PR，联动补标 escaped_revert = True
    outcomes_path = feedback_dir / "pr_outcomes.jsonl"
    if outcomes_path.is_file() and (reverted_pr_nums or reverted_shas_short):
        updated_rows: list[str] = []
        changed_any = False
        for ln in outcomes_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
            except json.JSONDecodeError:
                updated_rows.append(ln)
                continue
            pr_n = int(row.get("pr_number") or 0)
            m_sha = str(row.get("merge_commit_sha") or "").lower()
            if (pr_n and pr_n in reverted_pr_nums) or (m_sha and m_sha[:8] in reverted_shas_short):
                if row.get("review_passed", True) and not row.get("escaped_revert"):
                    row["escaped_revert"] = True
                    changed_any = True
            updated_rows.append(json.dumps(row, ensure_ascii=False))
        if changed_any:
            outcomes_path.write_text("\n".join(updated_rows) + "\n", encoding="utf-8")


async def ingest_reverts_from_repo(
    repo_path: str | Path,
    *,
    historical_kb_path: Path,
    feedback_dir: Path | None = None,
    dataset_path: Path | None = None,
    skills_dir: Path | None = None,
    update_skills: bool = False,
    router: ModelRouter | None = None,
    tracer: ReviewTracer | None = None,
    max_commits: int = 100,
    since: str | None = None,
) -> dict[str, Any]:
    """
    扫描目标仓库近期 `Revert` 提交，生成漏报复盘案例并幂等更新：
    - `knowledge_base/historical_bugs.md`；
    - 可选领域 `skills/*.md` 补充防漏检检查项；
    - `eval/dataset.json` 回归缺陷 PR 用例；
    - `feedback/revert_events.jsonl` 与逃逸率统计。
    """
    if dataset_path is not None:
        _assert_not_locked_dataset(dataset_path)

    repo = Path(repo_path).expanduser().resolve()
    events = scan_git_revert_commits(repo, max_commits=max_commits, since=since)
    if not events:
        return {
            "scanned_reverts": 0,
            "added_kb_cases": [],
            "added_eval_cases": [],
            "updated_skills": [],
            "postmortems": [],
        }

    historical_kb_path.parent.mkdir(parents=True, exist_ok=True)
    kb_text = (
        historical_kb_path.read_text(encoding="utf-8", errors="replace")
        if historical_kb_path.is_file()
        else "# 历史线上故障与典型 Bug 复盘知识库\n"
    )
    next_num = _next_case_number(kb_text)

    existing_dataset: list[dict[str, Any]] = []
    existing_case_ids: set[str] = set()
    if dataset_path is not None and dataset_path.is_file():
        existing_dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
        existing_case_ids = {str(c.get("id")) for c in existing_dataset if isinstance(c, dict)}

    added_kb_cases: list[str] = []
    added_eval_cases: list[str] = []
    updated_skills: list[str] = []
    kb_blocks: list[str] = []
    new_eval_cases: list[dict[str, Any]] = []
    events_and_pms: list[tuple[RevertCommitEvent, RevertPostmortem]] = []

    skill_file_by_cat = {
        "security": "security_and_validation.md",
        "concurrency": "concurrency_safety.md",
        "reliability": "reliability_and_io.md",
        "logic": "reliability_and_io.md",
    }

    for ev in events:
        pm = await analyze_revert_commit(ev, router=router, tracer=tracer)
        events_and_pms.append((ev, pm))
        orig_short = ev.original_sha[:8]

        if ev.original_sha not in kb_text and f"orig_sha\": \"{orig_short}" not in kb_text:
            case_label = f"案例 {next_num:03d}"
            next_num += 1
            meta_str = json.dumps(
                {
                    "revert_sha": ev.revert_sha[:12],
                    "orig_sha": ev.original_sha[:12],
                    "pr_number": ev.pr_number,
                    "category": pm.category,
                    "primary_file": pm.primary_file,
                },
                ensure_ascii=False,
            )
            block = (
                f"\n## {case_label}：{pm.title}（Revert 回溯 `{orig_short}`）\n"
                f"<!-- cra-revert-meta: {meta_str} -->\n"
                f"{pm.root_cause_summary}（漏检原因：{pm.why_missed}）\n"
                f"审查要点：{pm.review_checkpoint}\n"
            )
            kb_blocks.append(block)
            kb_text += block
            added_kb_cases.append(f"{case_label}:{orig_short}")

        if update_skills and skills_dir and skills_dir.is_dir():
            target_skill = skills_dir / skill_file_by_cat.get(pm.category, "reliability_and_io.md")
            if target_skill.is_file():
                s_txt = target_skill.read_text(encoding="utf-8", errors="replace")
                marker = f"revert:{orig_short}"
                if marker not in s_txt:
                    bullet = f"\n- **[线上 Revert 复盘补充 ({marker})]** `{pm.primary_file}`：{pm.review_checkpoint}\n"
                    with target_skill.open("a", encoding="utf-8") as sfh:
                        sfh.write(bullet)
                    updated_skills.append(target_skill.name)

        if dataset_path is not None and ev.head_files:
            eval_id = f"bug_revert_{orig_short}"
            if eval_id not in existing_case_ids:
                existing_case_ids.add(eval_id)
                new_eval_cases.append(
                    {
                        "id": eval_id,
                        "title": f"[Phase4 Revert 漏报回流] {pm.title}",
                        "is_clean_pr": False,
                        "feedback_source": {
                            "kind": "git_revert",
                            "revert_sha": ev.revert_sha,
                            "original_sha": ev.original_sha,
                            "pr_number": ev.pr_number,
                        },
                        "base_files": ev.base_files,
                        "head_files": ev.head_files,
                        "expected_bugs": [
                            {
                                "bug_id": f"brev_{orig_short}",
                                "file": pm.primary_file,
                                "description": pm.root_cause_summary,
                                "keywords": list(pm.keywords),
                            }
                        ],
                    }
                )
                added_eval_cases.append(eval_id)

    if kb_blocks:
        if not historical_kb_path.is_file():
            historical_kb_path.write_text(kb_text.lstrip() + "\n", encoding="utf-8")
        else:
            with historical_kb_path.open("a", encoding="utf-8") as fh:
                fh.write("".join(kb_blocks))

    if dataset_path is not None and new_eval_cases:
        merged_ds = existing_dataset + new_eval_cases
        dataset_path.write_text(json.dumps(merged_ds, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if feedback_dir is not None:
        _append_revert_telemetry(feedback_dir, repo.name, events_and_pms)

    return {
        "scanned_reverts": len(events),
        "added_kb_cases": added_kb_cases,
        "added_eval_cases": added_eval_cases,
        "updated_skills": updated_skills,
        "postmortems": [pm.to_dict() for _, pm in events_and_pms],
    }
