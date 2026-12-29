"""The `mcp_call` bridge tool: lets the autonomous agent invoke a tool on a registered, enabled MCP
server (e.g. Burp's `scan`, `send`, `browser_list_requests`). The server is resolved and its token is
fetched server-side (never through the model). Registered under a resolver bound in main.py, and gated
to MCP-authorizing capability profiles (see capabilities.PRIVILEGE_PROFILES)."""
from __future__ import annotations
from backend.app.engine import ToolResult
from backend.app.mcp_client import call_tool


def mcp_call(server: str, tool: str, arguments: dict | None = None, resolver=None) -> ToolResult:
    """resolver(server) -> (url, token, transport) for an ENABLED server, or None. Bound at registration."""
    if not server or not tool:
        return ToolResult(status='error', limitations=['server and tool are required'])
    info = resolver(server) if resolver else None
    if not info:
        return ToolResult(status='blocked', limitations=[f'MCP server {server!r} not found or disabled'])
    url, token, transport = info
    res = call_tool(url, tool=tool, arguments=arguments or {}, token=token, transport=transport or 'http')
    if not res.get('ok'):
        return ToolResult(status='error', facts={'server': server, 'tool': tool},
                          limitations=[res.get('error') or 'mcp call failed'])
    return ToolResult(status='ok', facts={'server': server, 'tool': tool,
                      'content': res.get('content'), 'structured': res.get('structured')})
