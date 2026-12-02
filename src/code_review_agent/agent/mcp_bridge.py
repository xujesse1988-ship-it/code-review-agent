"""
MCP Client Bridge: 通过标准 stdio 协议启动并管理 git-mcp 与 code-intel-mcp 两个独立子进程，
并支持将 MCP Tool Schema 动态转换为 OpenAI function-calling 格式供 Hybrid Agent Loop 调用。
"""

from __future__ import annotations

import copy
import json
import sys
from contextlib import AsyncExitStack
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

MAX_TOOL_RESULT_CHARS = 8000


class MCPToolHub:
    """统一管理多个 MCP Server 连接，支持工具发现、Schema 转换与安全调用。"""

    def __init__(self) -> None:
        self._stack = AsyncExitStack()
        self.sessions: dict[str, ClientSession] = {}
        self.tools_by_server: dict[str, list[str]] = {}
        self._tool_defs: dict[str, Any] = {}  # namespaced_name -> mcp Tool object

    async def __aenter__(self) -> MCPToolHub:
        server_modules = {
            "git": "code_review_agent.mcp_servers.git_server",
            "code_intel": "code_review_agent.mcp_servers.code_intel_server",
        }
        for name, module in server_modules.items():
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", module],
            )
            read_stream, write_stream = await self._stack.enter_async_context(stdio_client(params))
            session = await self._stack.enter_async_context(ClientSession(read_stream, write_stream))
            await session.initialize()
            tools_resp = await session.list_tools()
            self.sessions[name] = session
            self.tools_by_server[name] = [t.name for t in tools_resp.tools]
            for tool in tools_resp.tools:
                self._tool_defs[f"{name}__{tool.name}"] = tool
        return self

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
        """供 LLM Tool-use Loop 调用：解析命名空间、注入受信任 repo_path、执行并做输出截断。"""
        if "__" not in namespaced_name or namespaced_name not in self._tool_defs:
            return f"Error: 未授权或不存在的工具 {namespaced_name}"
        server, tool_name = namespaced_name.split("__", 1)
        safe_args = {**arguments, "repo_path": repo_path}
        try:
            result = await self.call_tool(server, tool_name, safe_args)
        except Exception as exc:
            return f"Error: 工具 {namespaced_name} 执行失败: {exc}"

        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, indent=2)
        if len(text) > MAX_TOOL_RESULT_CHARS:
            omitted = len(text) - MAX_TOOL_RESULT_CHARS
            text = f"{text[:MAX_TOOL_RESULT_CHARS]}\n... [已截断，省略 {omitted} 字符]"
        return text

    async def call_tool(self, server: str, tool_name: str, arguments: dict[str, Any]) -> Any:
        session = self.sessions[server]
        result = await session.call_tool(tool_name, arguments=arguments)
        is_err = getattr(result, "is_error", None)
        if is_err is None:
            is_err = getattr(result, "isError", False)
        if is_err:
            raise RuntimeError(f"MCP 工具调用失败 [{server}:{tool_name}]: {result.content}")

        # MCP v2 使用 snake_case (structured_content)，兼容 v1 (structuredContent)
        sc = getattr(result, "structured_content", None)
        if sc is None:
            sc = getattr(result, "structuredContent", None)
        if sc is not None:
            if isinstance(sc, dict) and "result" in sc and len(sc) == 1:
                return sc["result"]
            return sc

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
