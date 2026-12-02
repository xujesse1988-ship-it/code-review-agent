"""
Hybrid 架构 LangGraph 审查状态机（外层 LangGraph 显式编排 + 节点内按需 MCP 自主探索 Loop）

架构亮点：
- 外层 LangGraph：collect_diff -> Send 动态并发扇出 review_file -> verifier 去重降噪 -> END + Checkpointer
- 内层 Hybrid Loop（每个 review_file 节点内部）：
  1. 先预拉取 Diff + 文件内容 + 1 跳上游调用方作为初始上下文
  2. 将 MCP 工具（查被调函数定义 / 查调用方 / 读关联文件 / 查提交历史）挂载给 LLM
  3. 允许 LLM 在 max_explore_steps 步数预算内按需自主追查关联文件，带 Doom Loop 拦截
"""

from __future__ import annotations

import json
import operator
import re
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send
from openai import AsyncOpenAI

from code_review_agent.agent.mcp_bridge import MCPToolHub
from code_review_agent.config import Settings

# 允许审查节点内的 Hybrid Loop 按需调用的只读 MCP 工具白名单
EXPLORE_TOOLS = {
    "code_intel__find_symbol_definition",
    "code_intel__find_symbol_references",
    "git__read_file_lines",
    "git__get_recent_commits",
}


class PRReviewState(TypedDict):
    repo_path: str
    base_ref: str
    head_ref: str
    changed_files: list[dict[str, str]]
    raw_findings: Annotated[list[dict[str, Any]], operator.add]
    verified_findings: list[dict[str, Any]]
    dropped_findings: list[dict[str, Any]]


class FileReviewTask(TypedDict):
    repo_path: str
    base_ref: str
    head_ref: str
    file_path: str


def build_review_graph(hub: MCPToolHub, settings: Settings):
    client = (
        None
        if settings.use_mock
        else AsyncOpenAI(
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url,
        )
    )
    explore_tool_schemas = hub.get_openai_tools(allowed=EXPLORE_TOOLS)

    async def collect_diff_node(state: PRReviewState) -> dict:
        changed = await hub.call_tool(
            "git",
            "get_changed_files",
            {
                "repo_path": state["repo_path"],
                "base_ref": state["base_ref"],
                "head_ref": state["head_ref"],
            },
        )
        py_files = [f for f in (changed or []) if f["path"].endswith(".py")]
        print(f"[Node: collect_diff] 发现 {len(py_files)} 个变更 Python 文件: {[f['path'] for f in py_files]}")
        return {"changed_files": py_files}

    def fan_out_files(state: PRReviewState) -> list[Send] | str:
        if not state["changed_files"]:
            return "verifier"
        return [
            Send(
                "review_file",
                {
                    "repo_path": state["repo_path"],
                    "base_ref": state["base_ref"],
                    "head_ref": state["head_ref"],
                    "file_path": item["path"],
                },
            )
            for item in state["changed_files"]
        ]

    async def review_file_node(task: FileReviewTask) -> dict:
        repo_path = task["repo_path"]
        file_path = task["file_path"]

        # 1. 确定性预拉取：Git Diff + 当前文件内容
        diff_text = await hub.call_tool(
            "git",
            "get_file_diff",
            {
                "repo_path": repo_path,
                "file_path": file_path,
                "base_ref": task["base_ref"],
                "head_ref": task["head_ref"],
                "max_chars": settings.max_diff_chars_per_file,
            },
        )
        file_content = await hub.call_tool(
            "git",
            "read_file_lines",
            {"repo_path": repo_path, "file_path": file_path, "start_line": 1, "end_line": 200},
        )

        # 2. 确定性预拉取：Tree-sitter AST 符号 + 1 跳上游调用方
        symbols = await hub.call_tool(
            "code_intel",
            "extract_file_symbols",
            {"repo_path": repo_path, "file_path": file_path},
        )
        cross_file_refs: dict[str, list[dict]] = {}
        for sym in (symbols or [])[:5]:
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

        print(
            f"  [Node: review_file] {file_path} | AST 符号: {len(symbols or [])} 个 | "
            f"预拉取上游调用: {sum(len(v) for v in cross_file_refs.values())} 处"
        )

        # 3. 执行 Hybrid 审查（Mock 或带 MCP 按需探索 Loop 的 Real LLM）
        if client is None:
            findings = _mock_review(file_path, diff_text, cross_file_refs)
        else:
            findings = await _hybrid_llm_review(
                client=client,
                hub=hub,
                tool_schemas=explore_tool_schemas,
                model=settings.llm_model,
                repo_path=repo_path,
                file_path=file_path,
                diff_text=str(diff_text),
                file_content=str(file_content),
                cross_file_refs=cross_file_refs,
                max_steps=settings.max_explore_steps,
            )
        return {"raw_findings": findings}

    async def verifier_node(state: PRReviewState) -> dict:
        deduped: dict[tuple, dict[str, Any]] = {}
        dropped: list[dict[str, Any]] = []

        for item in state["raw_findings"]:
            if item.get("category") == "style" or float(item.get("confidence", 0)) < settings.confidence_threshold:
                dropped.append({**item, "drop_reason": "低置信度或纯风格噪声"})
                continue

            key = (item.get("file"), item.get("line"), item.get("category"))
            if key in deduped:
                if float(item.get("confidence", 0)) > float(deduped[key].get("confidence", 0)):
                    dropped.append({**deduped[key], "drop_reason": "重复告警（保留更高置信度）"})
                    deduped[key] = item
                else:
                    dropped.append({**item, "drop_reason": "重复告警"})
            else:
                deduped[key] = item

        verified = sorted(deduped.values(), key=lambda x: (str(x.get("file")), int(x.get("line", 0))))
        print(
            f"[Node: verifier] 原始 {len(state['raw_findings'])} 条 -> "
            f"通过 {len(verified)} 条，过滤/去重 {len(dropped)} 条"
        )
        return {"verified_findings": verified, "dropped_findings": dropped}

    builder = StateGraph(PRReviewState)
    builder.add_node("collect_diff", collect_diff_node)
    builder.add_node("review_file", review_file_node)
    builder.add_node("verifier", verifier_node)

    builder.add_edge(START, "collect_diff")
    builder.add_conditional_edges("collect_diff", fan_out_files, ["review_file", "verifier"])
    builder.add_edge("review_file", "verifier")
    builder.add_edge("verifier", END)

    return builder.compile(checkpointer=MemorySaver())


def _parse_findings_json(text: str | None) -> list[dict[str, Any]]:
    """容错解析 LLM 返回的 JSON（兼容 ```json ... ``` 代码块包裹）。"""
    if not text:
        return []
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
        return data.get("findings", []) if isinstance(data, dict) else []
    except json.JSONDecodeError:
        return []


def _mock_review(file_path: str, diff_text: Any, cross_file_refs: dict[str, list[dict]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    ref_summary = (
        f"（已通过 Tree-sitter AST 检索到跨文件调用方: {list(cross_file_refs.keys())}）"
        if cross_file_refs
        else "（无跨文件调用方）"
    )
    if "float" in str(diff_text) or "deduct" in str(diff_text):
        findings.append(
            {
                "file": file_path,
                "line": 1,
                "category": "concurrency",
                "severity": "high",
                "confidence": 0.93,
                "message": f"[Mock] 检测到扣款逻辑变更，建议结合调用方确认锁与资金精度边界 {ref_summary}",
            }
        )
    findings.append(
        {
            "file": file_path,
            "line": 1,
            "category": "style",
            "severity": "low",
            "confidence": 0.4,
            "message": "[Mock] 建议补充更完整的 docstring（低置信度风格噪声，应被 Verifier 拦截）",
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
    max_steps: int = 4,
) -> list[dict[str, Any]]:
    """
    Hybrid 节点内嵌的受限 ReAct Loop（OpenCode 范式）：
    - 简单文件 1 步直接输出 JSON 审查结论；
    - 遇到不确定的跨文件依赖（如外部函数实现、基类、锁封装、配置文件），
      LLM 可在 max_steps 步数预算内主动调用 MCP 工具按需翻阅关联文件。
    """
    refs_json = json.dumps(cross_file_refs, ensure_ascii=False, indent=2) if cross_file_refs else "无"
    system_prompt = (
        "你是资深代码审查 Agent。你的目标是找出本次 Git Diff 引入或暴露的真实生产级 Bug，忽略纯风格问题。\n"
        "你可以按需调用提供的 MCP 工具去查阅关联文件：\n"
        "- 若 Diff 调用了其他文件的函数/类，用 code_intel__find_symbol_definition 查看其实现；\n"
        "- 若需确认上游调用方是否已加锁/判空/捕获异常，用 code_intel__find_symbol_references 或 git__read_file_lines；\n"
        "- 若当前信息已足够下结论，请直接输出最终 JSON，不要做无意义的工具调用。\n"
        '最终回答必须严格为一个 JSON 对象（不要附加额外解释）：\n'
        '{"findings": [{"file": "...", "line": 1, "category": "concurrency|security|logic|reliability|style", '
        '"severity": "high|medium|low", "confidence": 0.0~1.0, "message": "..."}]}'
    )
    user_prompt = (
        f"请审查文件 `{file_path}` 的本次变更。\n\n"
        f"### 本次 Git Diff\n```diff\n{diff_text}\n```\n\n"
        f"### 文件当前内容（带行号）\n```python\n{file_content}\n```\n\n"
        f"### 已预拉取的 1 跳上游调用方上下文（Tree-sitter AST）\n```json\n{refs_json}\n```"
    )
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    seen_calls: set[str] = set()

    for step in range(1, max_steps + 1):
        # 最后一步不再提供 tools，强制模型收口输出最终 JSON 审查结论
        is_last_step = step == max_steps
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0,
        }
        if not is_last_step and tool_schemas:
            kwargs["tools"] = tool_schemas
        else:
            kwargs["response_format"] = {"type": "json_object"}

        resp = await client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message

        if not msg.tool_calls:
            findings = _parse_findings_json(msg.content)
            print(f"    [Hybrid Loop | {file_path}] 第 {step} 步完成审查，产出 {len(findings)} 条原始告警")
            return findings

        assistant_entry: dict[str, Any] = {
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
        messages.append(assistant_entry)

        for tc in msg.tool_calls:
            fn_name = tc.function.name
            try:
                fn_args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                fn_args = {}

            sig = f"{fn_name}:{json.dumps(fn_args, sort_keys=True)}"
            if sig in seen_calls:
                print(f"    [Hybrid Loop | {file_path} | Step {step}] [Doom Loop Guard] 拦截重复调用 {sig}")
                tool_result = f"[Doom Loop Guard] 你已调用过完全相同的 {sig}，请直接基于已有信息总结输出 JSON。"
            else:
                seen_calls.add(sig)
                print(f"    [Hybrid Loop | {file_path} | Step {step}] 按需调用 MCP -> {fn_name}({fn_args})")
                tool_result = await hub.call_namespaced_tool(fn_name, fn_args, repo_path=repo_path)

            messages.append({"role": "tool", "tool_call_id": tc.id, "content": tool_result})

    return []
