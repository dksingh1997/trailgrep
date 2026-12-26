"""The request a thread is working for: its id and where it came from.

    with context.scope(request_id="req_1", source="api"):
        ...                       # every audit event written here carries both

    found = context.current()    # the innermost scope of this thread, or None

`App.handle` and `trailgrep.api.router.dispatch` open a scope for each request, the
scheduler opens one for each job run, and `App` adds `request_id` and `source` from the
current scope to every audit event, including the ones the store writes itself for a
record change. Work outside any scope is the server's own: source `system`.

Sources: `api` (an API key), `app` (the web app, a browser session), `cli` (the `trailgrep`
command), `mcp` (an AI agent) and `system` (the scheduler, services, start-up). A route
may set a finer word of its own (`agent`, `report`); it is kept.
"""

import contextlib
import secrets
import threading
from typing import Any, Iterator, Optional

__all__ = ["RequestContext", "current", "scope", "new_request_id", "source_of", "SOURCES",
           "SYSTEM", "CLI"]

SYSTEM = "system"
CLI = "cli"
SOURCES = ("api", "app", "cli", "mcp", SYSTEM)
#: A caller may say it is the command line with this header. It is a label for the audit
#: log, never a right: it cannot claim `system`, and the actor is still the credential.
CLIENT_HEADER = "x-trailgrep-client"
_CLI_AGENTS = ("trailgrep-cli/", "trailgrep-sdk/")
#: Headers a browser adds on its own and a script does not.
_BROWSER_HEADERS = ("sec-fetch-site", "sec-fetch-mode")

_local = threading.local()


class RequestContext(object):
    """One scope: a request id, a source and, when there is one, the request itself."""

    __slots__ = ("request_id", "_source", "request")

    def __init__(self, request_id: str, source: Optional[str] = None, request: Any = None):
        self.request_id = request_id
        self._source = source
        self.request = request

    @property
    def source(self) -> str:
        """Read late: authentication and some routes set a request's source after the
        scope was opened."""
        if self.request is not None:
            return source_of(self.request)
        return self._source or SYSTEM

    def __repr__(self) -> str:
        return "RequestContext(%s %s)" % (self.request_id, self.source)


def new_request_id(prefix: str = "req") -> str:
    return "%s_%s" % (prefix, secrets.token_hex(8))


def source_of(request: Any) -> str:
    """Where a request came from, in the words of the audit log.

    A request that did not come through `App.handle` was dispatched inside this process
    (the command line on a data directory); one that names itself with the
    `X-Trailgrep-Client: cli` header came from the command line through the API.
    """
    given = getattr(request, "source", None) or "api"
    if given != "api":
        return str(given)
    header = getattr(request, "header", None)
    client = (header(CLIENT_HEADER) or "").strip().lower() if callable(header) else ""
    if client == CLI:
        return CLI
    agent = (header("user-agent") or "").strip().lower() if callable(header) else ""
    if agent.startswith("trailgrep-cli/"):
        return CLI
    if getattr(request, "in_process", False) and agent.startswith(_CLI_AGENTS):
        return CLI
    if callable(header) and not header("authorization") and any(
            header(name) for name in _BROWSER_HEADERS):
        return "app"  # the sign-in page: no session yet, but a browser sent it
    return "api"


def current() -> Optional[RequestContext]:
    """The innermost scope of the calling thread, or None outside any."""
    stack = getattr(_local, "stack", None)
    return stack[-1] if stack else None


@contextlib.contextmanager
def scope(request_id: Optional[str] = None, source: Optional[str] = None,
          request: Any = None) -> Iterator[RequestContext]:
    """Open a scope for the calling thread. Scopes nest; the innermost one is current."""
    stack = getattr(_local, "stack", None)
    if stack is None:
        stack = _local.stack = []
    found = RequestContext(request_id or new_request_id(), source, request)
    stack.append(found)
    try:
        yield found
    finally:
        if stack and stack[-1] is found:
            stack.pop()
        elif found in stack:  # scopes closed out of order (a generator that was left)
            stack.remove(found)
