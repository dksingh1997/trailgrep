"""The one `McpServer` of an app.

    server = get(app)

The route module and the AI analyst share it, so a `result_id` made through one is
readable through the other and every tool call is audited in one place. The server is
kept in `app.services` under the name `mcp`; it has nothing to start, stop or tick.
"""

from typing import Any

from .server import McpServer

__all__ = ["NAME", "create", "get"]

NAME = "mcp"


def create(app: Any) -> McpServer:
    return McpServer(app)


def get(app: Any) -> McpServer:
    services = getattr(app, "services", None)
    server = None
    if services is not None:
        try:
            server = services.get(NAME)
        except Exception:  # noqa: BLE001
            server = None
    if isinstance(server, McpServer):
        return server
    server = create(app)
    if services is not None:
        try:
            services[NAME] = server
        except Exception:  # noqa: BLE001 - a read-only registry: use a fresh server
            pass
    return server
