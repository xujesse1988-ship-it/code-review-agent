"""项目配置加载模块。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    openai_api_key: str | None
    openai_base_url: str | None
    llm_model: str
    fast_llm_model: str | None = None
    confidence_threshold: float = 0.75
    max_diff_chars_per_file: int = 12000
    max_explore_steps: int = 4
    max_concurrency: int = 4
    enable_critic: bool = True
    skills_dir: Path = PROJECT_ROOT / "skills"
    kb_dir: Path = PROJECT_ROOT / "knowledge_base"
    traces_dir: Path = PROJECT_ROOT / "traces"

    @property
    def use_mock(self) -> bool:
        return not bool(self.openai_api_key)

    @property
    def critic_model(self) -> str:
        """模型路由：Critic 复核优先走更轻量/低成本的 fast_llm_model，未配置则回退主模型。"""
        return self.fast_llm_model or self.llm_model


def _parse_bool(val: str | None, default: bool) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def load_settings() -> Settings:
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    return Settings(
        openai_api_key=os.environ.get("OPENAI_API_KEY") or None,
        openai_base_url=os.environ.get("OPENAI_BASE_URL") or None,
        llm_model=os.environ.get("LLM_MODEL", "gpt-4o-mini"),
        fast_llm_model=os.environ.get("FAST_LLM_MODEL") or None,
        confidence_threshold=float(os.environ.get("CONFIDENCE_THRESHOLD", "0.75")),
        max_explore_steps=int(os.environ.get("MAX_EXPLORE_STEPS", "4")),
        max_concurrency=int(os.environ.get("MAX_CONCURRENCY", "4")),
        enable_critic=_parse_bool(os.environ.get("ENABLE_CRITIC"), default=True),
    )
