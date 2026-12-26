"""The MCP endpoint. See docs/spec/api.md section 3 and docs/site/ai/mcp.md.

    POST /mcp        one JSON-RPC message (Model Context Protocol, streamable HTTP)
    GET, DELETE /mcp answer 405: there is no stream and no session

The caller sends an API key (`Authorization: Bearer tgk_...`) whose role has the
permission `agents:use`; the built-in role `agent` is made for this. A browser session
is refused, and the route is exempt from the CSRF check because it takes no cookie.
`request.source` is `mcp`, so usage and the audit log tell agent queries apart.

All protocol logic is in `trailgrep.mcp`; this module only mounts it.
"""

from typing import Any

from trailgrep.api import Request

PERMISSION = "agents:use"


def register(router: Any) -> None:
    router.post("/mcp", mcp_post, permission=PERMISSION, csrf=False)
    router.get("/mcp", mcp_other, permission=PERMISSION)
    router.delete("/mcp", mcp_other, permission=PERMISSION, csrf=False)


def mcp_post(app: Any, request: Request) -> Any:
    """One JSON-RPC request or notification. A request is answered with one JSON object;
    a notification with 202 and no body."""
    from trailgrep.mcp.http import handle_http
    from trailgrep.mcp.service import get
    request.source = "mcp"
    return handle_http(app, get(app), request)


def mcp_other(app: Any, request: Request) -> Any:
    """405 for GET and DELETE, with `Allow: POST`."""
    from trailgrep.mcp.http import handle_http
    from trailgrep.mcp.service import get
    return handle_http(app, get(app), request)
