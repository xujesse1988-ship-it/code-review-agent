"""
渐进式披露 Skill 注册与路由引擎（Progressive Disclosure Skill Registry）

设计思路：
1. 启动时仅解析各 Skill Markdown 文件的 YAML Frontmatter 元数据（name/description/extensions/keywords/priority），
   不将全部规范正文一次性加载进 Prompt，避免上下文膨胀与注意力稀释；
2. 审查具体文件时，根据文件后缀 + Diff 文本内容做轻量级匹配打分，按需加载 Top-K（默认 2 个）Skill 正文注入 Prompt。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class SkillMeta:
    name: str
    description: str
    extensions: tuple[str, ...]
    keywords: tuple[str, ...]
    priority: int
    path: Path


@dataclass(frozen=True)
class MatchedSkill:
    meta: SkillMeta
    score: float
    matched_keywords: tuple[str, ...]
    body: str


class SkillRegistry:
    """扫描 skills/ 目录，仅缓存元数据，按需加载匹配 Skill 的完整正文。"""

    def __init__(self, skills_dir: Path) -> None:
        self.skills_dir = skills_dir
        self._metas: list[SkillMeta] = []
        self._load_metadata()

    def _load_metadata(self) -> None:
        if not self.skills_dir.is_dir():
            return
        for md_file in sorted(self.skills_dir.glob("*.md")):
            raw = md_file.read_text(encoding="utf-8")
            meta_dict, _ = self._split_frontmatter(raw)
            if not meta_dict or "name" not in meta_dict:
                continue
            self._metas.append(
                SkillMeta(
                    name=str(meta_dict["name"]),
                    description=str(meta_dict.get("description", "")),
                    extensions=tuple(str(e).lower() for e in meta_dict.get("extensions", [])),
                    keywords=tuple(str(k).lower() for k in meta_dict.get("keywords", [])),
                    priority=int(meta_dict.get("priority", 5)),
                    path=md_file,
                )
            )

    @staticmethod
    def _split_frontmatter(text: str) -> tuple[dict, str]:
        match = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.DOTALL)
        if not match:
            return {}, text
        parsed = yaml.safe_load(match.group(1)) or {}
        return parsed if isinstance(parsed, dict) else {}, match.group(2).strip()

    @property
    def available_skills(self) -> list[str]:
        return [m.name for m in self._metas]

    def match_and_load(
        self,
        file_path: str,
        diff_text: str,
        code_text: str = "",
        top_k: int = 2,
    ) -> list[MatchedSkill]:
        """按文件扩展名 + 变更代码关键词匹配最相关的 Skill，并按需读取其正文。"""
        ext = Path(file_path).suffix.lower()
        haystack = f"{file_path}\n{diff_text}\n{code_text}".lower()

        scored: list[tuple[float, SkillMeta, list[str]]] = []
        for meta in self._metas:
            if meta.extensions and ext and ext not in meta.extensions:
                continue
            hits = [kw for kw in meta.keywords if kw in haystack]
            if not hits:
                continue
            # 命中关键词数量 + 优先级微调
            score = len(hits) * 2.0 + meta.priority * 0.1
            scored.append((score, meta, hits))

        scored.sort(key=lambda x: x[0], reverse=True)
        results: list[MatchedSkill] = []
        for score, meta, hits in scored[:top_k]:
            _, body = self._split_frontmatter(meta.path.read_text(encoding="utf-8"))
            results.append(
                MatchedSkill(
                    meta=meta,
                    score=round(score, 2),
                    matched_keywords=tuple(hits[:6]),
                    body=body,
                )
            )
        return results
