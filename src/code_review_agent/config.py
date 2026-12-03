"""项目配置加载模块（支持多 Provider 异构模型路由、风险分级与动态 Hunk 配置）。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_SENSITIVE_PATH_PATTERNS: tuple[str, ...] = (
    "auth/",
    "auth_",
    "login",
    "oauth",
    "jwt",
    "token",
    "permission",
    "rbac",
    "acl",
    "crypto",
    "secret",
    "billing/",
    "payment",
    "ledger",
    "wallet",
    "checkout",
    "settlement",
    "security/",
    ".github/workflows/",
    "ci/",
    "sandbox",
    "firewall",
    "control",
    "imu",
    "watchdog",
    "rtos",
)


@dataclass(frozen=True)
class RoleModelSpec:
    """单个角色可选的独立模型与 Provider 覆盖配置。"""

    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    provider: str | None = None


@dataclass(frozen=True)
class Settings:
    openai_api_key: str | None
    openai_base_url: str | None
    llm_model: str
    fast_llm_model: str | None = None
    confidence_threshold: float = 0.75
    max_diff_chars_per_file: int = 12000
    max_explore_steps: int = 4
    max_verify_steps: int = 2
    max_concurrency: int = 4
    llm_timeout_seconds: float = 45.0
    hunk_context_lines: int = 30
    enable_critic: bool = True
    enable_cross_model: bool = True
    enable_risk_routing: bool = True
    enable_dynamic_hunk: bool = True
    enable_pr_explainer: bool = True
    enable_llm_explainer: bool = False
    # Phase 2 特性开关（默认开启，支持消融对比独立启停）
    enable_dual_hunter: bool = True
    enable_semantic_dedup: bool = True
    enable_security_pass: bool = True
    enable_cross_file_synth: bool = True
    enable_static_preflight: bool = True
    sarif_report_path: str | None = None
    sensitive_path_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATH_PATTERNS

    # 按角色异构模型路由覆盖（未单独配置时平滑回退主配置）
    hunter_primary: RoleModelSpec = RoleModelSpec()
    hunter_secondary: RoleModelSpec = RoleModelSpec()
    critic_primary: RoleModelSpec = RoleModelSpec()
    critic_secondary: RoleModelSpec = RoleModelSpec()
    tie_breaker: RoleModelSpec = RoleModelSpec()

    skills_dir: Path = PROJECT_ROOT / "skills"
    kb_dir: Path = PROJECT_ROOT / "knowledge_base"
    traces_dir: Path = PROJECT_ROOT / "traces"

    @property
    def use_mock(self) -> bool:
        any_role_key = any(
            spec.api_key
            for spec in (
                self.hunter_primary,
                self.hunter_secondary,
                self.critic_primary,
                self.critic_secondary,
                self.tie_breaker,
            )
        )
        return not bool(self.openai_api_key or any_role_key)

    @property
    def critic_model(self) -> str:
        """模型路由：Critic 复核优先走 critic_primary / fast_llm_model，未配置则回退主模型。"""
        return self.critic_primary.model or self.fast_llm_model or self.llm_model


def _parse_bool(val: str | None, default: bool) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_patterns(val: str | None) -> tuple[str, ...]:
    if not val or not val.strip():
        return DEFAULT_SENSITIVE_PATH_PATTERNS
    items = tuple(p.strip() for p in val.split(",") if p.strip())
    return items or DEFAULT_SENSITIVE_PATH_PATTERNS


def _load_role_spec(prefix: str) -> RoleModelSpec:
    return RoleModelSpec(
        model=os.environ.get(f"{prefix}_MODEL") or None,
        api_key=os.environ.get(f"{prefix}_API_KEY") or None,
        base_url=os.environ.get(f"{prefix}_BASE_URL") or None,
        provider=os.environ.get(f"{prefix}_PROVIDER") or None,
    )


def load_settings() -> Settings:
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    return Settings(
        openai_api_key=os.environ.get("OPENAI_API_KEY") or None,
        openai_base_url=os.environ.get("OPENAI_BASE_URL") or None,
        llm_model=os.environ.get("LLM_MODEL", "gpt-4o-mini"),
        fast_llm_model=os.environ.get("FAST_LLM_MODEL") or None,
        confidence_threshold=float(os.environ.get("CONFIDENCE_THRESHOLD", "0.75")),
        max_explore_steps=int(os.environ.get("MAX_EXPLORE_STEPS", "4")),
        max_verify_steps=int(os.environ.get("MAX_VERIFY_STEPS", "2")),
        max_concurrency=int(os.environ.get("MAX_CONCURRENCY", "4")),
        llm_timeout_seconds=float(os.environ.get("LLM_TIMEOUT_SECONDS", "45.0")),
        hunk_context_lines=int(os.environ.get("HUNK_CONTEXT_LINES", "30")),
        enable_critic=_parse_bool(os.environ.get("ENABLE_CRITIC"), default=True),
        enable_cross_model=_parse_bool(os.environ.get("ENABLE_CROSS_MODEL"), default=True),
        enable_risk_routing=_parse_bool(os.environ.get("ENABLE_RISK_ROUTING"), default=True),
        enable_dynamic_hunk=_parse_bool(os.environ.get("ENABLE_DYNAMIC_HUNK"), default=True),
        enable_pr_explainer=_parse_bool(os.environ.get("ENABLE_PR_EXPLAINER"), default=True),
        enable_llm_explainer=_parse_bool(os.environ.get("ENABLE_LLM_EXPLAINER"), default=False),
        enable_dual_hunter=_parse_bool(os.environ.get("ENABLE_DUAL_HUNTER"), default=True),
        enable_semantic_dedup=_parse_bool(os.environ.get("ENABLE_SEMANTIC_DEDUP"), default=True),
        enable_security_pass=_parse_bool(os.environ.get("ENABLE_SECURITY_PASS"), default=True),
        enable_cross_file_synth=_parse_bool(os.environ.get("ENABLE_CROSS_FILE_SYNTH"), default=True),
        enable_static_preflight=_parse_bool(os.environ.get("ENABLE_STATIC_PREFLIGHT"), default=True),
        sarif_report_path=os.environ.get("SARIF_REPORT_PATH") or None,
        sensitive_path_patterns=_parse_patterns(os.environ.get("SENSITIVE_PATH_PATTERNS")),
        hunter_primary=_load_role_spec("HUNTER_PRIMARY"),
        hunter_secondary=_load_role_spec("HUNTER_SECONDARY"),
        critic_primary=_load_role_spec("CRITIC_PRIMARY"),
        critic_secondary=_load_role_spec("CRITIC_SECONDARY"),
        tie_breaker=_load_role_spec("TIE_BREAKER"),
    )
