"""The Model Context Protocol server: how an AI agent investigates logs in Trailgrep.

    from trailgrep.mcp import McpServer
    server = McpServer(app)
    reply = server.handle(message, request)      # one JSON-RPC message in, one out (or None)

Written from the public specification with the standard library only. The server speaks
the stateless revision 2026-07-28 (every request carries its protocol version in `_meta`,
`server/discover` describes the server) and the earlier handshake revisions
(`initialize`, `notifications/initialized`, `ping`), so both kinds of client connect.

Modules:

- `jsonrpc`: JSON-RPC 2.0 messages and error codes.
- `schema`: the JSON Schema subset the tool schemas use, and its validator.
- `render`: one-line events, compact JSON and the hard byte limit of a tool result.
- `results`: stored query results an agent pages through with `fetch_results`.
- `langdoc`: the one-page language summary, the ten common mistakes and the doc sections.
- `registry`: the `Tool` type, the tool table and `ToolError`.
- `context`: what a tool handler gets: the caller, their permissions, `query`.
- `tools_*`: the tools.
- `resources`, `prompts`: documentation as resources and the skills as prompts.
- `server`: the protocol: methods, eras, errors, cancellation.
- `http`: streamable HTTP for the `/mcp` route. `stdio`: the `trailgrep mcp` transport.

Tools read events only through `app.query`, so the caller's data scope always holds.
"""

from importlib import import_module

_LAZY = {
    "McpServer": "server",
    "PROTOCOL_VERSION": "server",
    "SUPPORTED_VERSIONS": "server",
    "Tool": "registry",
    "ToolError": "registry",
    "all_tools": "registry",
    "get_tool": "registry",
    "ToolContext": "context",
    "handle_http": "http",
}

__all__ = sorted(_LAZY)


def __getattr__(name):
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    value = getattr(import_module("." + module, __name__), name)
    globals()[name] = value
    return value
