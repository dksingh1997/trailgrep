"""Helpers for testing route modules and services without a socket.

    app = FakeApp(tmp_path)                       # real Store and Auth, FakeEngine
    router = Router(); my_routes.register(router)
    response = call(app, router, "POST", "/v1/cases", {"title": "x"})
    assert response.status == 201

`call` runs as the built-in admin unless `principal` is given. The real server's app
(`trailgrep.server.App`) offers the same attributes as `FakeApp`.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional

from .http import ApiError, Request, Response
from .router import Router, dispatch

__all__ = ["FakeApp", "call", "AllowAll"]


class AllowAll(object):
    """An `Access` stand-in that allows everything and has no data scope."""

    scope = None
    role_names = ["admin"]

    def __init__(self, principal: Any = None):
        self.principal = principal

    def allowed(self, permission: Any, resource: Any = None) -> bool:
        return True

    def explain(self, permission: Any, resource: Any = None) -> Any:
        return True, "granted"


class FakeApp(object):
    """The attributes of the real app, with in-memory or temp-file parts.

    `store`, `engine`, `auth` and `access` are built lazily so a test that needs only
    some of them does not pay for the rest. Pass your own to override.
    """

    def __init__(self, data_dir: Any = None, store: Any = None, engine: Any = None,
                 auth: Any = None, now: Optional[Callable[[], float]] = None,
                 config: Optional[Dict[str, Any]] = None):
        self.data_dir = str(data_dir) if data_dir is not None else None
        self._store = store
        self._engine = engine
        self._auth = auth
        self._now = now or time.time
        self.config: Dict[str, Any] = dict(config or {})
        if self.data_dir:
            self.config.setdefault("data_dir", self.data_dir)
        self.services: Dict[str, Any] = {}
        self.audit_log: List[Dict[str, Any]] = []
        self.usage_log: List[Dict[str, Any]] = []
        self.router = Router()
        self.logs: List[str] = []

    # -- parts -------------------------------------------------------------------

    @property
    def store(self) -> Any:
        if self._store is None:
            from trailgrep.store import Store
            import os
            path = os.path.join(self.data_dir, "trailgrep.db") if self.data_dir else ":memory:"
            self._store = Store(path, secret_key="test-secret-key-for-fake-app-0001")
        return self._store

    @property
    def engine(self) -> Any:
        if self._engine is None:
            from trailgrep.engine.fake import FakeEngine
            self._engine = FakeEngine()
        return self._engine

    @property
    def auth(self) -> Any:
        if self._auth is None:
            from trailgrep.auth import Auth
            self._auth = Auth(self.store)
        return self._auth

    @property
    def access(self) -> Any:
        return self.auth.access

    # -- the app contract --------------------------------------------------------

    def now(self) -> float:
        return self._now()

    def log(self, message: str) -> None:
        self.logs.append(message)

    def service(self, name: str) -> Any:
        try:
            return self.services[name]
        except KeyError:
            raise ApiError.unavailable("The %s service is not running." % name,
                                       "service_unavailable")

    def audit(self, request: Any, action: str, target: Any = None,
              detail: Optional[Dict[str, Any]] = None, outcome: str = "success") -> None:
        principal = getattr(request, "principal", request)
        actor = principal.audit_actor() if hasattr(principal, "audit_actor") else {"id": "test"}
        self.audit_log.append({"action": action, "target": target, "detail": detail or {},
                               "outcome": outcome, "actor": actor, "time": self.now()})

    def record_usage(self, metric: str, amount: float, **dimensions: Any) -> None:
        self.usage_log.append(dict(dimensions, metric=metric, amount=amount, time=self.now()))

    def query(self, request: Any, text: str, start: Any = None, end: Any = None,
              limit: int = 100, max_scan: Optional[int] = None, source: str = "api",
              after: Any = None) -> Any:
        """Run a query as the request's caller. The fake applies no data scope."""
        from trailgrep.query import execute, parse
        kwargs: Dict[str, Any] = {"limit": limit, "now": self.now()}
        if max_scan is not None:
            kwargs["max_scan"] = max_scan
        if after is not None:
            kwargs["after"] = after
        lookups = self.services.get("lookups")
        if lookups is not None:
            kwargs["lookups"] = lookups
        return execute(parse(text), self.engine, start, end, **kwargs)

    def handle(self, request: Request) -> Response:
        return dispatch(self, self.router, request, self.log)


def call(app: Any, router: Optional[Router], method: str, url: str, json_body: Any = None,
         principal: Any = None, access: Any = None, headers: Optional[Dict[str, str]] = None,
         body: Optional[bytes] = None) -> Response:
    """Dispatch one request. Without `principal` the caller is the system principal with
    every permission; with a principal and no `access`, the app's real access control
    decides."""
    request = Request.build(method, url, json_body=json_body, body=body, headers=headers)
    if principal is None:
        from trailgrep.auth import Principal
        principal = Principal.system()
        access = access or AllowAll(principal)
    elif access is None:
        access = app.access.context(principal)
    request.principal = principal
    request.access = access
    return dispatch(app, router or app.router, request, getattr(app, "log", None))
