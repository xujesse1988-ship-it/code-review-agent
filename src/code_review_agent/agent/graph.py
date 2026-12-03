"""
完整 Hybrid LangGraph 审查状态机（接入全链路 Tracing、模型路由、Skill、Hybrid RAG 与 Critic Verifier）

START
  -> collect_diff   (git-mcp 获取支持语言的变更文件)
  -> triage_files   (前置规则过滤：跳过极小 __init__.py、空 Diff、纯注释改动，省 Token)
  -> Send 并行扇出 review_file (并发限流 Semaphore + 渐进式 Skill + Hybrid RAG + 节点内按需 MCP 探索 Loop)
  -> verifier       (两级降噪：L1 硬规则去重/阈值过滤 + L2 Critic LLM 反方证伪)
  -> END
"""

from __future__ import annotations

import asyncio
import json
import operator
import re
import time
from pathlib import Path
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send
from openai import AsyncOpenAI

from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.config import Settings
from code_review_agent.observability.tracer import ReviewTracer
from code_review_agent.rag.knowledge_base import HybridKnowledgeBase
from code_review_agent.skills.loader import SkillRegistry

SUPPORTED_EXTENSIONS = {".py", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"}

EXPLORE_TOOLS = {
    "code_intel__find_symbol_definition",
    "code_intel__find_symbol_references",
    "git__read_file_lines",
    "git__get_recent_commits",
}


def _merge_dicts(left: dict[str, str], right: dict[str, str]) -> dict[str, str]:
    merged = dict(left)
    merged.update(right)
    return merged


class PRReviewState(TypedDict):
    repo_path: str
    base_ref: str
    head_ref: str
    changed_files: list[dict[str, str]]
    reviewable_files: list[dict[str, str]]
    skipped_files: list[dict[str, str]]
    file_diffs: Annotated[dict[str, str], _merge_dicts]
    raw_findings: Annotated[list[dict[str, Any]], operator.add]
    verified_findings: list[dict[str, Any]]
    dropped_findings: list[dict[str, Any]]


class FileReviewTask(TypedDict):
    repo_path: str
    base_ref: str
    head_ref: str
    file_path: str
    diff_text: str


def _is_comment_only_diff(diff_text: str) -> bool:
    """检查 Diff 中是否只有空行或单行注释变更。"""
    changed_code_lines = []
    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith(("+", "-")):
            body = line[1:].strip()
            if not body or body.startswith(("#", "//", "/*", "*")):
                continue
            changed_code_lines.append(body)
    return len(changed_code_lines) == 0


def build_review_graph(
    hub: MCPToolHub,
    settings: Settings,
    skill_registry: SkillRegistry | None = None,
    knowledge_base: HybridKnowledgeBase | None = None,
    tracer: ReviewTracer | None = None,
    quiet: bool = False,
):
    client = (
        None
        if settings.use_mock
        else AsyncOpenAI(
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url,
        )
    )
    registry = skill_registry or SkillRegistry(settings.skills_dir)
    kb = knowledge_base or HybridKnowledgeBase(settings.kb_dir)
    explore_tool_schemas = hub.get_openai_tools(allowed=EXPLORE_TOOLS)
    llm_semaphore = asyncio.Semaphore(max(1, settings.max_concurrency))

    def _log(msg: str) -> None:
        if not quiet:
            print(msg)

    async def collect_diff_node(state: PRReviewState) -> dict:
        t0 = time.perf_counter()
        changed = await hub.call_tool(
            "git",
            "get_changed_files",
            {
                "repo_path": state["repo_path"],
                "base_ref": state["base_ref"],
                "head_ref": state["head_ref"],
            },
        )
        supported = [
            f for f in (changed or []) if Path(f["path"]).suffix.lower() in SUPPORTED_EXTENSIONS
        ]
        _log(
            f"[Node: collect_diff] 发现 {len(supported)} 个支持审查的变更文件: "
            f"{[f['path'] for f in supported]}"
        )
        if tracer:
            tracer.record_span("collect_diff", "node", t0, {"changed_count": len(supported)})
        return {"changed_files": supported}

    async def triage_files_node(state: PRReviewState) -> dict:
        """前置 Triage 门控：跳过空 Diff、纯注释改动与极小 __init__.py，避免浪费 LLM Token。"""
        t0 = time.perf_counter()
        reviewable: list[dict[str, str]] = []
        skipped: list[dict[str, str]] = []
        diffs_map: dict[str, str] = {}

        for item in state["changed_files"]:
            path = item["path"]
            diff_text = str(
                await hub.call_tool(
                    "git",
                    "get_file_diff",
                    {
                        "repo_path": state["repo_path"],
                        "file_path": path,
                        "base_ref": state["base_ref"],
                        "head_ref": state["head_ref"],
                        "max_chars": settings.max_diff_chars_per_file,
                    },
                )
            )
            if diff_text == "(无文本差异)" or _is_comment_only_diff(diff_text):
                skipped.append({"path": path, "reason": "空 Diff 或纯注释/空白改动"})
                continue

            if Path(path).name == "__init__.py":
                content = str(
                    await hub.call_tool(
                        "git",
                        "read_file_lines",
                        {"repo_path": state["repo_path"], "file_path": path, "start_line": 1, "end_line": 30},
                    )
                )
                non_empty = [ln for ln in content.splitlines() if ln.split(":", 1)[-1].strip()]
                if len(non_empty) <= 5:
                    skipped.append({"path": path, "reason": "极小 __init__.py 入口文件"})
                    continue

            diffs_map[path] = diff_text
            reviewable.append(item)

        _log(
            f"[Node: triage_files] 进入深度审查 {len(reviewable)} 个，前置跳过 {len(skipped)} 个"
            + (f" ({[(s['path'], s['reason']) for s in skipped]})" if skipped else "")
        )
        if tracer:
            tracer.record_span(
                "triage_files",
                "node",
                t0,
                {"reviewable": len(reviewable), "skipped": len(skipped)},
            )
        return {"reviewable_files": reviewable, "skipped_files": skipped, "file_diffs": diffs_map}

    def fan_out_files(state: PRReviewState) -> list[Send] | str:
        if not state["reviewable_files"]:
            return "verifier"
        return [
            Send(
                "review_file",
                {
                    "repo_path": state["repo_path"],
                    "base_ref": state["base_ref"],
                    "head_ref": state["head_ref"],
                    "file_path": item["path"],
                    "diff_text": state["file_diffs"].get(item["path"], ""),
                },
            )
            for item in state["reviewable_files"]
        ]

    async def review_file_node(task: FileReviewTask) -> dict:
        t0 = time.perf_counter()
        repo_path = task["repo_path"]
        file_path = task["file_path"]
        diff_text = task["diff_text"]
        is_python = Path(file_path).suffix.lower() == ".py"

        file_content = str(
            await hub.call_tool(
                "git",
                "read_file_lines",
                {"repo_path": repo_path, "file_path": file_path, "start_line": 1, "end_line": 400},
            )
        )

        symbols: list[dict] = []
        cross_file_refs: dict[str, list[dict]] = {}
        if is_python:
            symbols = await hub.call_tool(
                "code_intel",
                "extract_file_symbols",
                {"repo_path": repo_path, "file_path": file_path},
            ) or []
            for sym in symbols[:5]:
                if sym["name"].startswith("__"):
                    continue
                refs = await hub.call_tool(
                    "code_intel",
                    "find_symbol_references",
                    {
                        "repo_path": repo_path,
                        "symbol_name": sym["name"],
                        "exclude_file": file_path,
                        "max_results": 5,
                    },
                )
                if refs:
                    cross_file_refs[sym["qualified_name"]] = refs

        matched_skills = registry.match_and_load(file_path, diff_text, file_content, top_k=2)
        retrieved_kb = kb.search(f"{file_path}\n{diff_text}", top_k=2)

        _log(
            f"  [Node: review_file] {file_path} | AST={len(symbols)} | "
            f"Skills={[s.meta.name for s in matched_skills]} | "
            f"KB={[r.chunk.title[:16] for r in retrieved_kb]}"
        )

        async with llm_semaphore:
            if client is None:
                findings = _mock_review(file_path, diff_text, cross_file_refs, matched_skills, retrieved_kb)
                if tracer:
                    tracer.record_span(
                        f"mock_review:{file_path}",
                        "llm",
                        t0,
                        {"model": "mock", "findings": len(findings)},
                        prompt_tokens=600,
                        completion_tokens=180,
                    )
            else:
                findings = await _hybrid_llm_review(
                    client=client,
                    hub=hub,
                    tool_schemas=explore_tool_schemas,
                    model=settings.llm_model,
                    repo_path=repo_path,
                    file_path=file_path,
                    diff_text=diff_text,
                    file_content=file_content,
                    cross_file_refs=cross_file_refs,
                    matched_skills=matched_skills,
                    retrieved_kb=retrieved_kb,
                    max_steps=settings.max_explore_steps,
                    tracer=tracer,
                    log_fn=_log,
                )

        if tracer:
            tracer.record_span(
                f"review_file:{file_path}",
                "node",
                t0,
                {
                    "skills": [s.meta.name for s in matched_skills],
                    "kb_hits": [r.chunk.chunk_id for r in retrieved_kb],
                    "raw_findings": len(findings),
                },
            )
        return {"raw_findings": findings}

    async def verifier_node(state: PRReviewState) -> dict:
        t0 = time.perf_counter()
        deduped: dict[tuple, dict[str, Any]] = {}
        dropped: list[dict[str, Any]] = []

        for item in state["raw_findings"]:
            if item.get("category") == "style" or float(item.get("confidence", 0)) < settings.confidence_threshold:
                dropped.append({**item, "drop_reason": "L1规则: 低置信度或纯风格噪声"})
                continue

            key = (item.get("file"), item.get("line"), item.get("category"))
            if key in deduped:
                if float(item.get("confidence", 0)) > float(deduped[key].get("confidence", 0)):
                    dropped.append({**deduped[key], "drop_reason": "L1规则: 重复告警（保留更高置信度）"})
                    deduped[key] = item
                else:
                    dropped.append({**item, "drop_reason": "L1规则: 重复告警"})
            else:
                deduped[key] = item

        l1_candidates = sorted(deduped.values(), key=lambda x: (str(x.get("file")), int(x.get("line", 0))))

        if settings.enable_critic and l1_candidates:
            verified, critic_dropped = await _run_critic_verification(
                client=client,
                model=settings.critic_model,
                candidates=l1_candidates,
                file_diffs=state["file_diffs"],
                tracer=tracer,
                log_fn=_log,
            )
            dropped.extend(critic_dropped)
        else:
            verified = l1_candidates

        _log(
            f"[Node: verifier] 原始 {len(state['raw_findings'])} 条 -> "
            f"L1 通过 {len(l1_candidates)} 条 -> L2 Critic 最终通过 {len(verified)} 条（累计拦截 {len(dropped)} 条）"
        )
        if tracer:
            tracer.record_span(
                "verifier",
                "node",
                t0,
                {
                    "raw": len(state["raw_findings"]),
                    "l1_kept": len(l1_candidates),
                    "final_kept": len(verified),
                    "dropped": len(dropped),
                },
            )
        return {"verified_findings": verified, "dropped_findings": dropped}

    builder = StateGraph(PRReviewState)
    builder.add_node("collect_diff", collect_diff_node)
    builder.add_node("triage_files", triage_files_node)
    builder.add_node("review_file", review_file_node)
    builder.add_node("verifier", verifier_node)

    builder.add_edge(START, "collect_diff")
    builder.add_edge("collect_diff", "triage_files")
    builder.add_conditional_edges("triage_files", fan_out_files, ["review_file", "verifier"])
    builder.add_edge("review_file", "verifier")
    builder.add_edge("verifier", END)

    return builder.compile(checkpointer=MemorySaver())


def _parse_json_object(
    text: str | None,
    context_label: str,
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> dict[str, Any]:
    """容错解析 JSON 对象，解析失败时明确输出可观测警告并计数。"""
    if not text:
        if tracer:
            tracer.record_parse_error()
        log_fn(f"    [Warn | JSON Parse | {context_label}] 模型返回空内容")
        return {}
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    else:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    try:
        data = json.loads(cleaned)
        if not isinstance(data, dict):
            if tracer:
                tracer.record_parse_error()
            log_fn(f"    [Warn | JSON Parse | {context_label}] JSON 根节点非对象: {cleaned[:120]}")
            return {}
        return data
    except json.JSONDecodeError as exc:
        if tracer:
            tracer.record_parse_error()
        log_fn(f"    [Warn | JSON Parse | {context_label}] 解析失败 ({exc}): {cleaned[:160]}")
        return {}


def _extract_usage(resp: Any) -> tuple[int, int]:
    usage = getattr(resp, "usage", None)
    if usage is None:
        return 0, 0
    return int(getattr(usage, "prompt_tokens", 0) or 0), int(getattr(usage, "completion_tokens", 0) or 0)


def _mock_review(
    file_path: str,
    diff_text: str,
    cross_file_refs: dict[str, list[dict]],
    matched_skills: list,
    retrieved_kb: list,
) -> list[dict[str, Any]]:
    """无 API Key 时的确定性规则模拟审查（利用跨文件 AST 上下文演示误报规避与多类 Bug 检出）。"""
    findings: list[dict[str, Any]] = []
    skill_names = [s.meta.name for s in matched_skills]
    kb_titles = [r.chunk.title for r in retrieved_kb]
    refs_blob = json.dumps(cross_file_refs, ensure_ascii=False)
    tag = f"（Skills={skill_names}, KB={kb_titles}）"

    # 若跨文件调用方已持有锁且做参数校验，展示 Hybrid AST 如何避免误报！
    caller_has_lock = "lock" in refs_blob.lower() or "with self._lock" in refs_blob.lower()
    if ("deduct" in diff_text or "balances[" in diff_text) and not caller_has_lock:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.94,
                "message": f"[Mock] 余额扣减存在 Check-Then-Act 并发超扣竞态，且未校验 amount <= 0 负数加钱与 float 精度丢失 {tag}",
            }
        )
    if "socket" in diff_text and "timeout" not in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 6,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.95,
                "message": f"[Mock] socket 未设置 timeout 可能永久阻塞线程，且宽泛 except Exception 静默吞异常 {tag}",
            }
        )
    if 'f"GET {' in diff_text or "f'GET {" in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 4,
                "category": "security",
                "severity": "high",
                "confidence": 0.91,
                "message": f"[Mock] 文本协议直接拼接 key 存在换行符协议注入/命令走私风险 {tag}",
            }
        )
    if "shell=True" in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.96,
                "message": f"[Mock] subprocess 使用 shell=True 拼接外部参数存在命令注入漏洞 {tag}",
            }
        )
    if "BASE_DIR /" in diff_text and "resolve()" not in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "security",
                "severity": "high",
                "confidence": 0.93,
                "message": f"[Mock] 拼接用户路径未做 resolve() 根目录边界校验，存在路径穿越（Path Traversal）漏洞 {tag}",
            }
        )
    if "async def" in diff_text and "time.sleep" in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.92,
                "message": f"[Mock] async 协程内直接调用阻塞式 time.sleep，会卡死整个事件循环 {tag}",
            }
        )
    if "__aenter__" in diff_text and "except" not in diff_text:
        findings.append(
            {
                "file": file_path,
                "line": 5,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.90,
                "message": f"[Mock] __aenter__ 中途抛异常时不会触发 __aexit__，未回滚 aclose 将导致资源/子进程泄漏 {tag}",
            }
        )
    if "imu" in diff_text.lower() and ("ofstream" in diff_text or "lock_guard" in diff_text):
        findings.append(
            {
                "file": file_path,
                "line": 8,
                "category": "reliability",
                "severity": "high",
                "confidence": 0.95,
                "message": f"[Mock] 500Hz 实时控制环路持锁执行阻塞文件 I/O 易触发 Watchdog 复位，且未校验 IMU NaN 异常值 {tag}",
            }
        )

    # 故意注入低质量噪声以验证 L1/L2 Verifier 拦截
    findings.append(
        {
            "file": file_path,
            "line": 1,
            "category": "style",
            "severity": "low",
            "confidence": 0.4,
            "message": "[Mock] 建议补充更完整的 docstring（L1 应拦截）",
        }
    )
    if not findings or len(findings) == 1:
        findings.append(
            {
                "file": file_path,
                "line": 2,
                "category": "logic",
                "severity": "low",
                "confidence": 0.78,
                "message": "[Mock] 未来可能需要支持多租户扩展（过度假设，L2 Critic 应拦截）",
            }
        )
    return findings


async def _hybrid_llm_review(
    client: AsyncOpenAI,
    hub: MCPToolHub,
    tool_schemas: list[dict[str, Any]],
    model: str,
    repo_path: str,
    file_path: str,
    diff_text: str,
    file_content: str,
    cross_file_refs: dict[str, list[dict]],
    matched_skills: list,
    retrieved_kb: list,
    max_steps: int = 4,
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> list[dict[str, Any]]:
    refs_json = json.dumps(cross_file_refs, ensure_ascii=False, indent=2) if cross_file_refs else "无"
    skills_block = (
        "\n\n".join(f"#### Skill: {s.meta.name}\n{s.body}" for s in matched_skills)
        if matched_skills
        else "无特定领域 Skill"
    )
    kb_block = (
        "\n\n".join(f"- 【{r.chunk.title}】(来源: {r.chunk.source})\n  {r.chunk.content}" for r in retrieved_kb)
        if retrieved_kb
        else "无相关历史规范命中"
    )

    system_prompt = (
        "你是资深代码审查 Agent。你的目标是找出本次 Git Diff 引入或暴露的真实生产级 Bug，忽略纯风格和臆测性建议。\n"
        "请严格结合注入的【领域审查 Skill】和【团队规范与历史 Bug 知识库】进行审查。\n"
        "你可以按需调用提供的 MCP 工具查阅关联文件（查被调函数定义、上游调用方、任意文件或提交历史）；"
        "若调用方已经加锁/判空/做了输入校验，则不要误报。\n"
        "若当前信息已足够下结论，请直接输出最终 JSON，不要做无意义的工具调用。\n"
        '最终回答必须严格为一个 JSON 对象：\n'
        '{"findings": [{"file": "...", "line": 1, "category": "concurrency|security|logic|reliability|style", '
        '"severity": "high|medium|low", "confidence": 0.0~1.0, "message": "..."}]}'
    )
    user_prompt = (
        f"请审查文件 `{file_path}` 的本次变更。\n\n"
        f"### 动态加载的领域审查 Skill\n{skills_block}\n\n"
        f"### 召回的团队规范与历史故障案例（Hybrid RAG）\n{kb_block}\n\n"
        f"### 本次 Git Diff\n```diff\n{diff_text}\n```\n\n"
        f"### 文件当前内容（带行号）\n```\n{file_content}\n```\n\n"
        f"### 已预拉取的 1 跳上游调用方上下文（Tree-sitter AST）\n```json\n{refs_json}\n```"
    )
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    seen_calls: set[str] = set()

    for step in range(1, max_steps + 1):
        is_last_step = step == max_steps
        if is_last_step:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "探索步数已达上限，请停止调用任何工具，立即基于已掌握的信息输出最终 JSON 对象"
                        '（不要输出其他文字）：{"findings": [...]}'
                    ),
                }
            )

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0,
        }
        if tool_schemas:
            kwargs["tools"] = tool_schemas
            if is_last_step:
                kwargs["tool_choice"] = "none"

        t_llm = time.perf_counter()
        resp = await client.chat.completions.create(**kwargs)
        p_tok, c_tok = _extract_usage(resp)
        if tracer:
            tracer.record_span(
                f"llm_review:{file_path}:step{step}",
                "llm",
                t_llm,
                {"model": model, "step": step},
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        msg = resp.choices[0].message
        if not msg.tool_calls or is_last_step:
            parsed = _parse_json_object(msg.content, context_label=f"review:{file_path}", tracer=tracer, log_fn=log_fn)
            findings = parsed.get("findings", []) if isinstance(parsed.get("findings"), list) else []
            log_fn(f"    [Hybrid Loop | {file_path}] 第 {step} 步完成审查，产出 {len(findings)} 条原始告警")
            return findings

        messages.append(
            {
                "role": "assistant",
                "content": msg.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                    }
                    for tc in msg.tool_calls
                ],
            }
        )

        for tc in msg.tool_calls:
            fn_name = tc.function.name
            try:
                fn_args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                fn_args = {}

            sig = f"{fn_name}:{json.dumps(fn_args, sort_keys=True)}"
            t_tool = time.perf_counter()
            if sig in seen_calls:
                log_fn(f"    [Hybrid Loop | {file_path} | Step {step}] [Doom Loop Guard] 拦截重复调用 {sig}")
                tool_result = f"[Doom Loop Guard] 你已调用过完全相同的 {sig}，请直接基于已有信息总结输出 JSON。"
            else:
                seen_calls.add(sig)
                log_fn(f"    [Hybrid Loop | {file_path} | Step {step}] 按需调用 MCP -> {fn_name}({fn_args})")
                tool_result = await hub.call_namespaced_tool(fn_name, fn_args, repo_path=repo_path)

            if tracer:
                tracer.record_span(
                    f"mcp:{fn_name}",
                    "mcp_tool",
                    t_tool,
                    {"file": file_path, "args": fn_args},
                )
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": tool_result})

    return []


async def _run_critic_verification(
    client: AsyncOpenAI | None,
    model: str,
    candidates: list[dict[str, Any]],
    file_diffs: dict[str, str],
    tracer: ReviewTracer | None = None,
    log_fn=print,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    t0 = time.perf_counter()
    if client is None:
        kept, dropped = [], []
        for item in candidates:
            if "过度假设" in str(item.get("message", "")) or item.get("severity") == "low":
                dropped.append({**item, "drop_reason": "L2 Critic(Mock) 证伪: 属于过度假设或非本次变更核心风险"})
            else:
                kept.append({**item, "critic_note": "Mock Critic 复核通过"})
        if tracer:
            tracer.record_span("critic_verifier", "critic", t0, {"model": "mock"}, prompt_tokens=220, completion_tokens=80)
        return kept, dropped

    indexed = [{"id": idx, **item} for idx, item in enumerate(candidates)]
    diffs_preview = "\n\n".join(
        f"#### {fp}\n```diff\n{diff[:3000]}\n```" for fp, diff in file_diffs.items()
    )
    prompt = (
        "你是严格的代码审查【反方辩手（Adversarial Critic）】。\n"
        "你的唯一职责是对上游审查 Agent 提出的候选告警逐条挑刺和证伪，保护研发不被低质量/误报告警骚扰。\n"
        "判断标准：\n"
        "- 仅当问题**真实存在、逻辑成立、且确实可能引发线上故障/数据错误/安全漏洞**时，判定 verdict='keep'；\n"
        "- 若属于臆测性需求扩展、理论极端边缘情况、与本次 Diff 无关的历史代码吹毛求疵、或前提明显错误，判定 verdict='drop'。\n\n"
        '严格返回 JSON 对象：{"decisions": [{"id": 0, "verdict": "keep|drop", "reason": "简短理由"}]}\n\n'
        f"### 候选告警列表\n```json\n{json.dumps(indexed, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 本次 PR Diff 参考\n{diffs_preview}"
    )

    resp = await client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0,
    )
    p_tok, c_tok = _extract_usage(resp)
    if tracer:
        tracer.record_span(
            "critic_verifier",
            "critic",
            t0,
            {"model": model, "candidates": len(candidates)},
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
        )

    parsed = _parse_json_object(resp.choices[0].message.content, context_label="critic_verifier", tracer=tracer, log_fn=log_fn)
    decisions = {
        int(d["id"]): d
        for d in parsed.get("decisions", [])
        if isinstance(d, dict) and "id" in d
    }

    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for idx, item in enumerate(candidates):
        dec = decisions.get(idx)
        if dec and str(dec.get("verdict", "")).lower() == "drop":
            dropped.append(
                {**item, "drop_reason": f"L2 Critic 证伪: {dec.get('reason', '判定为误报或低价值告警')}"}
            )
        else:
            reason = dec.get("reason", "Critic 复核通过") if dec else "Critic 默认放行"
            kept.append({**item, "critic_note": reason})

    return kept, dropped
