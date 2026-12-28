"""Routes and dispatch. See docs/spec/server.md.

A feature adds endpoints by writing `trailgrep/api/routes/<feature>.py` with

    def register(router):
        router.get("/v1/cases", list_cases, permission="cases:read")
        router.post("/v1/cases", create_case, permission="cases:write")

    def list_cases(app, request):
        return {"items": [...], "next": None}

A handler takes `(app, request)` and returns a `Response`, a JSON-serialisable value
(sent as 200), `None` (sent as 204) or `(status, value)`. It raises `ApiError` for
errors the caller should see; store, auth and query errors are translated by `dispatch`.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from trailgrep.core.diagnostics import failure_trace

from .http import ApiError, Request, Response

__all__ = ["Route", "Router", "dispatch", "to_response", "error_response"]

Handler = Callable[[Any, Request], Any]
Permission = Union[None, str, Sequence[str]]
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_PARAM = re.compile(r"\{([a-z_][a-z0-9_]*)(:path)?\}")


class Route(object):
    """One endpoint.

    `permission`: a permission name, or several (any one is enough). `None` with
    `auth=True` means any signed-in caller. `auth=False` makes the route public.
    `csrf=False` exempts a route from the browser-session CSRF check (push receivers,
    sign-in). `audit` names the action recorded in `_audit` for a successful call; when
    it is `None`, writes are recorded as `<METHOD> <pattern>` and reads are not recorded.
    `max_body` is the largest request body this route accepts, in bytes, when that is
    not the server's general limit (`max_body_bytes`): an upload route declares more, a
    route that takes a few fields may declare less. A larger body is answered 413.
    """

    __slots__ = ("method", "pattern", "handler", "permission", "auth", "csrf", "audit",
                 "max_body", "regex", "names", "literal_count")

    def __init__(self, method: str, pattern: str, handler: Handler,
                 permission: Permission = None, auth: bool = True, csrf: bool = True,
                 audit: Optional[str] = None, max_body: Optional[int] = None):
        method = method.upper()
        if method not in _METHODS:
            raise ValueError("unsupported method %r" % (method,))
        if not pattern.startswith("/"):
            raise ValueError("a route pattern starts with /: %r" % (pattern,))
        self.method = method
        self.pattern = pattern
        self.handler = handler
        if isinstance(permission, str):
            self.permission: Tuple[str, ...] = (permission,)
        else:
            self.permission = tuple(permission or ())
        self.auth = bool(auth) or bool(self.permission)
        self.csrf = csrf
        self.audit = audit
        if max_body is not None and (isinstance(max_body, bool)
                                     or not isinstance(max_body, int) or max_body < 1):
            raise ValueError("max_body of %s %s must be a whole number of bytes, 1 or more"
                             % (method, pattern))
        self.max_body = max_body
        self.names: List[str] = []
        regex = ""
        position = 0
        for match in _PARAM.finditer(pattern):
            regex += re.escape(pattern[position:match.start()])
            regex += "(.+)" if match.group(2) else "([^/]+)"
            self.names.append(match.group(1))
            position = match.end()
        regex += re.escape(pattern[position:])
        self.regex = re.compile(regex + r"/?\Z")
        self.literal_count = sum(1 for part in pattern.split("/") if part and "{" not in part)

    def match(self, path: str) -> Optional[Dict[str, str]]:
        found = self.regex.match(path)
        if not found:
            return None
        return {name: urllib.parse.unquote(value)
                for name, value in zip(self.names, found.groups())}

    def __repr__(self) -> str:
        return "Route(%s %s)" % (self.method, self.pattern)


class Router(object):
    def __init__(self) -> None:
        self._routes: List[Route] = []

    def add(self, method: str, pattern: str, handler: Optional[Handler] = None,
            permission: Permission = None, auth: bool = True, csrf: bool = True,
            audit: Optional[str] = None, max_body: Optional[int] = None) -> Any:
        """Add a route. Without `handler` it returns a decorator."""
        def attach(func: Handler) -> Handler:
            route = Route(method, pattern, func, permission, auth, csrf, audit, max_body)
            for existing in self._routes:
                if existing.method == route.method and existing.pattern == route.pattern:
                    raise ValueError("route %s %s is registered twice (%s and %s)" % (
                        route.method, route.pattern, _name(existing.handler), _name(func)))
            self._routes.append(route)
            return func
        if handler is None:
            return attach
        return attach(handler)

    def get(self, pattern: str, handler: Optional[Handler] = None, **options: Any) -> Any:
        return self.add("GET", pattern, handler, **options)

    def post(self, pattern: str, handler: Optional[Handler] = None, **options: Any) -> Any:
        return self.add("POST", pattern, handler, **options)

    def put(self, pattern: str, handler: Optional[Handler] = None, **options: Any) -> Any:
        return self.add("PUT", pattern, handler, **options)

    def patch(self, pattern: str, handler: Optional[Handler] = None, **options: Any) -> Any:
        return self.add("PATCH", pattern, handler, **options)

    def delete(self, pattern: str, handler: Optional[Handler] = None, **options: Any) -> Any:
        return self.add("DELETE", pattern, handler, **options)

    def routes(self) -> List[Route]:
        return list(self._routes)

    def match(self, method: str, path: str) -> Tuple[Route, Dict[str, str]]:
        """The most specific route for `method path`. Raises 404 or 405 `ApiError`."""
        method = method.upper()
        if method == "HEAD":
            method = "GET"
        best: Optional[Tuple[Route, Dict[str, str]]] = None
        allowed: List[str] = []
        for route in self._routes:
            params = route.match(path)
            if params is None:
                continue
            if route.method != method:
                allowed.append(route.method)
                continue
            if best is None or route.literal_count > best[0].literal_count:
                best = (route, params)
        if best is not None:
            return best
        if allowed:
            raise ApiError(405, "method_not_allowed", "%s is not supported here; use %s." % (
                method, " or ".join(sorted(set(allowed)))))
        raise ApiError(404, "not_found", "No such endpoint: %s" % path)


def _name(func: Any) -> str:
    return "%s.%s" % (getattr(func, "__module__", "?"), getattr(func, "__name__", "?"))


def to_response(value: Any) -> Response:
    """Normalise what a handler returned."""
    if isinstance(value, Response):
        return value
    if value is None:
        return Response.empty()
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], int):
        return Response.json(value[1], value[0])
    return Response.json(value)


def error_response(err: BaseException, log: Optional[Callable[[str], None]] = None) -> Response:
    """Turn any exception into the error body of the API spec.

    `ApiError`, and the store, auth, query and engine errors (which carry `status` and
    `to_dict()` or are recognised by name), keep their message. Anything else is a 500
    with a generic message. The log receives the exception type and frame positions.
    """
    if isinstance(err, ApiError):
        return Response.error(err)
    name = type(err).__name__
    if name == "QueryError":  # trailgrep.query.errors.QueryError
        return Response.error(ApiError(400, "invalid_query", str(err),
                                       position=getattr(err, "position", None)))
    if name == "EngineError":  # trailgrep.engine.EngineError
        return Response.error(ApiError(502, "engine_error",
                                       "The search engine did not answer: %s" % (err,)))
    status = getattr(err, "status", None)
    to_dict = getattr(err, "to_dict", None)
    if isinstance(status, int) and callable(to_dict):
        return Response.error(err)
    if log is not None:
        log("unhandled %s" % failure_trace(err))
    return Response.error(ApiError(500, "internal_error",
                                   "Something went wrong on the server. The error was logged."))


def dispatch(app: Any, router: Router, request: Request,
             log: Optional[Callable[[str], None]] = None) -> Response:
    """Match, check the caller's permission, run the handler, translate errors.

    The caller (the app) authenticates first and sets `request.principal` and
    `request.access`; it also owns CSRF, audit and usage recording.

    An app that has `request_scope(request)` (the real server's has) gets it opened
    around the handler, so audit events written while the handler runs carry the
    request's id and source. This holds for every caller of `dispatch`: the server, the
    command line on a data directory and the tests.
    """
    scope = getattr(app, "request_scope", None)
    if callable(scope):
        try:
            entered = scope(request)
        except Exception:  # noqa: BLE001 - a broken scope must not fail the request
            entered = None
        if entered is not None:
            with entered:
                return _dispatch(app, router, request, log)
    return _dispatch(app, router, request, log)


def _dispatch(app: Any, router: Router, request: Request,
              log: Optional[Callable[[str], None]] = None) -> Response:
    try:
        route, params = router.match(request.method, request.path)
        request.route = route
        request.params = params
        if route.max_body is not None and len(request.body) > route.max_body:
            raise ApiError.too_large(route.max_body)
        if route.auth:
            if request.principal is None or request.access is None:
                raise ApiError.unauthenticated()
            if route.permission and not any(request.access.allowed(p) for p in route.permission):
                raise ApiError.forbidden(
                    "Your role does not allow this. It needs the permission %s." % (
                        " or ".join(route.permission)), needs=list(route.permission))
        return to_response(route.handler(app, request))
    except Exception as err:  # noqa: BLE001 - every error becomes a response
        return error_response(err, log)
