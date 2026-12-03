"""
MCP Client Bridge: 通过标准 stdio 协议启动并管理 git-mcp 与 code-intel-mcp 两个独立子进程，
并支持将 MCP Tool Schema 动态转换为 OpenAI function-calling 格式供 Hybrid Agent Loop 调用。

生产级可靠性特性：
- __aenter__ 异常自动回滚 AsyncExitStack，防止子进程与任务组泄漏；
- 所有 stdio RPC 调用统一受 asyncio.wait_for 超时保护，避免拖死外层并发信号量；
- Single-Flight 并发去重 + PR 级只读缓存，防止并发 review_file 节点缓存击穿；
- 正常结果与错误文本均受 MAX_TOOL_RESULT_CHARS 截断保护。
"""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from contextlib import AsyncExitStack
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

MAX_TOOL_RESULT_CHARS = 8000
MCP_CALL_TIMEOUT_SECONDS = 20.0
MAX_CACHE_ENTRIES = 512


def _truncate_text(text: str, limit: int = MAX_TOOL_RESULT_CHARS) -> str:
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:limit]}\n... [已截断，省略 {omitted} 字符]"


class MCPToolHub:
    """统一管理多个 MCP Server 连接，支持工具发现、Schema 转换、超时保护与 Single-Flight 缓存。"""

    def __init__(self) -> None:
        self._stack = AsyncExitStack()
        self.sessions: dict[str, ClientSession] = {}
        self.tools_by_server: dict[str, list[str]] = {}
        self._tool_defs: dict[str, Any] = {}  # namespaced_name -> mcp Tool object
        self._cache: dict[str, Any] = {}      # PR 级只读缓存
        self._inflight: dict[str, asyncio.Future[Any]] = {}  # Single-Flight 并发去重表
        self.cache_hits: int = 0
        self.total_calls: int = 0

    async def __aenter__(self) -> MCPToolHub:
        server_modules = {
            "git": "code_review_agent.mcp_servers.git_server",
            "code_intel": "code_review_agent.mcp_servers.code_intel_server",
            "static_analysis": "code_review_agent.mcp_servers.static_analysis_server",
        }
        try:
            for name, module in server_modules.items():
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", module],
                )
                read_stream, write_stream = await self._stack.enter_async_context(stdio_client(params))
                session = await self._stack.enter_async_context(ClientSession(read_stream, write_stream))
                await asyncio.wait_for(session.initialize(), timeout=MCP_CALL_TIMEOUT_SECONDS)
                tools_resp = await asyncio.wait_for(session.list_tools(), timeout=MCP_CALL_TIMEOUT_SECONDS)
                self.sessions[name] = session
                self.tools_by_server[name] = [t.name for t in tools_resp.tools]
                for tool in tools_resp.tools:
                    self._tool_defs[f"{name}__{tool.name}"] = tool
            return self
        except BaseException:
            # 任一子进程启动/握手失败时立即回滚已打开的上下文，避免子进程与 task group 泄漏
            await self._stack.aclose()
            raise

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self._stack.aclose()

    def get_openai_tools(self, allowed: set[str] | None = None) -> list[dict[str, Any]]:
        """
        将 MCP 工具动态转为 OpenAI function-calling schema。
        安全设计：自动隐藏 repo_path 参数，调用时由服务端强制注入受信任的 repo_path，防止模型越界探测。
        """
        openai_tools: list[dict[str, Any]] = []
        for ns_name, tool in self._tool_defs.items():
            if allowed is not None and ns_name not in allowed:
                continue
            raw_schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}
            schema = copy.deepcopy(raw_schema) if isinstance(raw_schema, dict) else {"type": "object", "properties": {}}
            props = schema.get("properties", {})
            if isinstance(props, dict) and "repo_path" in props:
                del props["repo_path"]
            req = schema.get("required", [])
            if isinstance(req, list) and "repo_path" in req:
                schema["required"] = [r for r in req if r != "repo_path"]

            openai_tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": ns_name,
                        "description": tool.description or ns_name,
                        "parameters": schema,
                    },
                }
            )
        return openai_tools

    async def call_namespaced_tool(
        self,
        namespaced_name: str,
        arguments: dict[str, Any],
        repo_path: str,
    ) -> str:
        """供 LLM Tool-use Loop 调用：解析命名空间、注入受信任 repo_path、执行并统一截断。"""
        if "__" not in namespaced_name or namespaced_name not in self._tool_defs:
            return f"Error: 未授权或不存在的工具 {namespaced_name}"
        server, tool_name = namespaced_name.split("__", 1)
        safe_args = {**arguments, "repo_path": repo_path}
        try:
            result = await self.call_tool(server, tool_name, safe_args)
        except Exception as exc:
            return _truncate_text(f"Error: 工具 {namespaced_name} 执行失败: {exc}")

        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, indent=2)
        return _truncate_text(text)

    async def call_tool(self, server: str, tool_name: str, arguments: dict[str, Any]) -> Any:
        self.total_calls += 1
        cache_key = f"{server}:{tool_name}:{json.dumps(arguments, sort_keys=True, ensure_ascii=False)}"
        if cache_key in self._cache:
            self.cache_hits += 1
            return copy.deepcopy(self._cache[cache_key])

        # Single-Flight：同一 key 正在执行时，并发协程直接复用其 Future，避免缓存击穿
        if cache_key in self._inflight:
            self.cache_hits += 1
            return copy.deepcopy(await self._inflight[cache_key])

        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        self._inflight[cache_key] = future

        try:
            parsed_res = await self._invoke_remote(server, tool_name, arguments)
            if len(self._cache) >= MAX_CACHE_ENTRIES:
                self._cache.pop(next(iter(self._cache)))
            self._cache[cache_key] = parsed_res
            if not future.done():
                future.set_result(parsed_res)
            return copy.deepcopy(parsed_res)
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        finally:
            self._inflight.pop(cache_key, None)

    async def _invoke_remote(self, server: str, tool_name: str, arguments: dict[str, Any]) -> Any:
        session = self.sessions[server]
        try:
            result = await asyncio.wait_for(
                session.call_tool(tool_name, arguments=arguments),
                timeout=MCP_CALL_TIMEOUT_SECONDS,
            )
        except TimeoutError as exc:
            raise TimeoutError(
                f"MCP 调用超时 (>{MCP_CALL_TIMEOUT_SECONDS}s) [{server}:{tool_name}]"
            ) from exc

        is_err = getattr(result, "is_error", None)
        if is_err is None:
            is_err = getattr(result, "isError", False)
        if is_err:
            raise RuntimeError(f"MCP 工具调用失败 [{server}:{tool_name}]: {result.content}")

        sc = getattr(result, "structured_content", None)
        if sc is None:
            sc = getattr(result, "structuredContent", None)
        if sc is not None:
            return sc["result"] if (isinstance(sc, dict) and "result" in sc and len(sc) == 1) else sc

        texts = [c.text for c in result.content if hasattr(c, "text")]
        if not texts:
            return None
        if len(texts) == 1:
            try:
                return json.loads(texts[0])
            except json.JSONDecodeError:
                return texts[0]

        parsed = []
        for t in texts:
            try:
                parsed.append(json.loads(t))
            except json.JSONDecodeError:
                parsed.append(t)
        return parsed
