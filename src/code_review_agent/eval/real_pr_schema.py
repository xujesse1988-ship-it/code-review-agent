"""S0 真实开源 PR 评测集的数据契约、默认 Python 试点仓清单、锁文件与人工裁决格式。"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from code_review_agent.config import PROJECT_ROOT

DEFAULT_REAL_PR_DIR = PROJECT_ROOT / "eval" / "real_prs"
DEFAULT_REPOS_DIR = DEFAULT_REAL_PR_DIR / "repos"
DEFAULT_DEV_DATASET = DEFAULT_REAL_PR_DIR / "dev.json"
DEFAULT_HOLDOUT_DATASET = DEFAULT_REAL_PR_DIR / "holdout.json"
DEFAULT_S0_RESULTS_DIR = DEFAULT_REAL_PR_DIR / "results"

VALID_CONCERNS: tuple[str, ...] = (
    "correctness",
    "security",
    "concurrency_resource",
    "interface_contract",
)

VALID_ADJUDICATION_VERDICTS: tuple[str, ...] = (
    "pending",
    "tp_known",
    "tp_other_real_bug",
    "fp",
    "nit_or_style",
    "uncertain",
)


@dataclass(frozen=True)
class RepoTarget:
    """公开开源 Python 试点仓库定义。"""

    slug: str  # owner/repo
    default_branch: str
    focus_concerns: tuple[str, ...]
    rationale: str

    @property
    def clone_url(self) -> str:
        return f"https://github.com/{self.slug}.git"

    @property
    def dir_name(self) -> str:
        return self.slug.replace("/", "__")


# 覆盖 v0.5 全部四个关注点、纯 Python 为主且近期活跃度高的开源试点仓
DEFAULT_PYTHON_REPOS: tuple[RepoTarget, ...] = (
    RepoTarget(
        slug="aio-libs/aiohttp",
        default_branch="master",
        focus_concerns=("concurrency_resource", "security", "interface_contract"),
        rationale="异步 HTTP 客户端/服务端：高活跃度，覆盖并发取消、连接池、流式 I/O 资源释放与协议安全",
    ),
    RepoTarget(
        slug="encode/starlette",
        default_branch="master",
        focus_concerns=("security", "concurrency_resource", "interface_contract"),
        rationale="ASGI Web 框架：中间件异步生命周期、路由/CORS/Cookie 安全、请求契约",
    ),
    RepoTarget(
        slug="urllib3/urllib3",
        default_branch="main",
        focus_concerns=("security", "concurrency_resource", "correctness"),
        rationale="底层 HTTP 通信库：TLS/代理安全、线程安全连接池、协议边界正确性",
    ),
    RepoTarget(
        slug="pydantic/pydantic",
        default_branch="main",
        focus_concerns=("correctness", "interface_contract"),
        rationale="数据校验与 Schema 引擎：复杂 Python 逻辑边界、类型与序列化跨文件契约",
    ),
    RepoTarget(
        slug="pydantic/pydantic-ai",
        default_branch="main",
        focus_concerns=("concurrency_resource", "interface_contract", "correctness", "security"),
        rationale="2025–2026 高速演进纯 Python 异步框架：流式 I/O、并发工具调用、HTTP/Schema 契约，近期引入并修复缺陷密度极高",
    ),
    RepoTarget(
        slug="celery/celery",
        default_branch="main",
        focus_concerns=("concurrency_resource", "correctness", "interface_contract"),
        rationale="分布式异步任务队列：Worker 并发、重试幂等、连接池与资源泄漏",
    ),
    RepoTarget(
        slug="litestar-org/litestar",
        default_branch="main",
        focus_concerns=("interface_contract", "security", "concurrency_resource"),
        rationale="现代异步 Web 框架：依赖注入、鉴权中间件、跨文件路由与序列化契约",
    ),
    RepoTarget(
        slug="scrapy/scrapy",
        default_branch="master",
        focus_concerns=("concurrency_resource", "security", "correctness"),
        rationale="异步爬虫与网络框架：事件循环并发调度、重定向/Cookie 安全、请求流水线",
    ),
    RepoTarget(
        slug="sqlalchemy/sqlalchemy",
        default_branch="main",
        focus_concerns=("correctness", "concurrency_resource", "interface_contract"),
        rationale="ORM 与 SQL 引擎：连接池并发、事务生命周期、复杂 Python 类型与 SQL 契约",
    ),
)


@dataclass
class RealPRCase:
    """单条真实 GitHub PR 评测用例（指向真实仓库中的 base_sha..head_sha）。"""

    id: str
    repo: str
    repo_url: str
    base_sha: str
    head_sha: str
    intro_date: str
    is_clean_pr: bool
    pr_title: str
    changed_py_files: list[str]
    diff_stats: dict[str, int]
    language: str = "python"
    kind: str = "real_git_pr"
    pr_number: int | None = None
    pr_body: str = ""
    concern_hints: list[str] = field(default_factory=list)
    backtrack: dict[str, Any] | None = None
    expected_bugs: list[dict[str, Any]] = field(default_factory=list)
    acceptable_findings: list[dict[str, Any]] = field(default_factory=list)
    curation_status: str = "auto_backtracked"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def repo_slug_tokens(slug: str) -> set[str]:
    """
    把仓库标识拆成关键词过滤用的词元，兼容 `owner/repo` 与用例 id 里的 `owner__repo` 两种写法。

    每段保留原样、`-`→`_` 变体，以及按非字母数字（含 `_`）切出的子词，
    例如 `aio-libs/aiohttp` → {aio-libs, aio_libs, aio, libs, aiohttp}。
    """
    tokens: set[str] = set()
    for seg in re.split(r"/+|__", str(slug or "").strip().lower()):
        if not seg:
            continue
        tokens.add(seg)
        tokens.add(seg.replace("-", "_"))
        tokens.update(part for part in re.split(r"[^a-z0-9]+", seg) if part)
    return tokens


def compute_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_dataset_lock(dataset_path: Path, *, extra: dict[str, Any] | None = None) -> Path:
    """为留出集生成不可变 SHA-256 锁文件（与 runner.py 的 .lock 协议完全兼容）。"""
    lock_path = dataset_path.with_suffix(".lock")
    payload: dict[str, Any] = {
        "dataset": dataset_path.name,
        "sha256": compute_sha256(dataset_path),
        "locked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if extra:
        payload.update(extra)
    lock_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return lock_path


def verify_dataset_lock(dataset_path: Path, allow_unlocked: bool = False) -> str | None:
    """若数据集旁存在同名 .lock，则校验 SHA-256；被篡改时拒绝运行。"""
    lock_path = dataset_path.with_suffix(".lock")
    if not lock_path.exists():
        return None
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    actual = compute_sha256(dataset_path)
    if actual != lock.get("sha256"):
        msg = (
            f"数据集 {dataset_path.name} 与锁文件不一致"
            f"（期望 {str(lock.get('sha256', ''))[:12]}…，实际 {actual[:12]}…）。"
            "留出集在锁定后被修改，结果不可作为泛化证据。"
        )
        if not allow_unlocked:
            raise SystemExit(f"[Holdout Lock] {msg} 如确需运行请加 --allow-unlocked。")
        return None
    return actual


def validate_real_pr_dataset(cases: list[dict[str, Any]]) -> list[str]:
    """校验真实 PR 数据集结构与一致性，返回错误列表（空列表表示通过）。"""
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_commits: set[tuple[str, str]] = set()

    required = ("id", "repo", "base_sha", "head_sha", "intro_date", "is_clean_pr", "pr_title", "changed_py_files")
    for idx, c in enumerate(cases):
        prefix = f"case[{idx}]({c.get('id', '?')})"
        for field_name in required:
            if field_name not in c:
                errors.append(f"{prefix}: 缺少必填字段 `{field_name}`")
        cid = str(c.get("id", ""))
        if cid:
            if cid in seen_ids:
                errors.append(f"{prefix}: 重复的 id `{cid}`")
            seen_ids.add(cid)
        commit_key = (str(c.get("repo", "")), str(c.get("head_sha", "")))
        if all(commit_key):
            if commit_key in seen_commits:
                errors.append(f"{prefix}: 重复的 (repo, head_sha) = {commit_key}")
            seen_commits.add(commit_key)
        if not c.get("changed_py_files"):
            errors.append(f"{prefix}: changed_py_files 不能为空")
        if c.get("is_clean_pr"):
            if c.get("expected_bugs"):
                errors.append(f"{prefix}: 干净 PR 不应包含 expected_bugs")
        else:
            if not c.get("expected_bugs"):
                errors.append(f"{prefix}: 缺陷 PR 至少需要一条 expected_bugs")
            if not c.get("backtrack"):
                errors.append(f"{prefix}: 缺陷 PR 应记录 backtrack 回溯来源")
    return errors


def load_adjudications(path: Path | None) -> dict[str, dict[str, Any]]:
    """读取人工抽样裁决文件，按 adjudication_id 索引。"""
    if path is None or not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("items", raw) if isinstance(raw, dict) else raw
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        aid = item.get("adjudication_id")
        if aid:
            verdict = item.get("verdict", "pending")
            if verdict not in VALID_ADJUDICATION_VERDICTS:
                raise ValueError(f"无效的裁决 verdict `{verdict}` (adjudication_id={aid})")
            indexed[str(aid)] = item
    return indexed
