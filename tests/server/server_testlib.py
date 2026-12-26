"""Helpers for the server tests: a fixed clock, sample events, an `App` on a temp store
with the fake engine, and a client that keeps cookies and the CSRF token like a browser.

Every request goes through `App.handle`; nothing here opens a socket.
"""

import calendar
import io
from typing import Any, Dict, List, Optional

from trailgrep.api import Request
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
PASSWORD = "walnut-tram-Signal-88"
ADMIN = "root@example.com"
SECRET_KEY = "test-only-secret-key-0123456789abcdef"
SAFE = ("GET", "HEAD", "OPTIONS")
ROUTES = ("core", "auth", "admin")


class Clock(object):
    def __init__(self, now: float = NOW):
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def stamp(seconds_ago: int) -> str:
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def main_events() -> List[Dict[str, Any]]:
    """Six events: three of team a, three of team b, each with a user email."""
    found = []
    for number in range(6):
        team = "a" if number % 2 == 0 else "b"
        found.append({
            "_time": stamp(60 * (number + 1)), "msg": "hello %d" % number, "team": team,
            "src_ip": "198.51.100.%d" % (10 + number),
            "user": {"name": "user%d" % number, "email": "u%d@example.com" % number}})
    return found


def other_events() -> List[Dict[str, Any]]:
    return [{"_time": stamp(30), "msg": "hello other", "team": "a",
             "user": {"name": "zed", "email": "zed@example.com"}},
            {"_time": stamp(40), "msg": "bye other", "team": "b"}]


def make_engine() -> FakeEngine:
    engine = FakeEngine()
    engine.add("main", main_events())
    engine.add("other", other_events())
    return engine


def make_app(tmp_path: Any, logs: Optional[List[str]] = None, clock: Any = None,
             config: Optional[Dict[str, Any]] = None, **options: Any) -> App:
    settings = {"data_dir": str(tmp_path / "data")}
    settings.update(config or {})
    options.setdefault("engine", make_engine())
    options.setdefault("route_modules", ROUTES)
    options.setdefault("service_modules", ())
    options.setdefault("auth_overrides", {"password_iterations": 1000})
    options.setdefault("env", {"TRAILGREP_SECRET_KEY": SECRET_KEY})
    sink = logs if logs is not None else []
    return App(settings, clock=clock or Clock(), log=sink.append, **options)


class Client(object):
    """A caller: a browser (cookies and the CSRF header) or an API key holder."""

    def __init__(self, app: App, key: Optional[str] = None, ip: str = "198.51.100.7"):
        self.app = app
        self.key = key
        self.ip = ip
        self.cookies = {}  # type: Dict[str, str]
        self.csrf = None  # type: Optional[str]

    def send(self, method: str, url: str, body: Any = None,
             headers: Optional[Dict[str, str]] = None, csrf: Any = True,
             raw: Optional[bytes] = None) -> Any:
        sent = {name.lower(): value for name, value in (headers or {}).items()}
        if self.key:
            sent.setdefault("authorization", "Bearer " + self.key)
        if self.cookies:
            sent.setdefault("cookie", "; ".join(
                "%s=%s" % pair for pair in sorted(self.cookies.items())))
        if csrf is True and self.csrf and method.upper() not in SAFE:
            sent.setdefault("x-csrf-token", self.csrf)
        elif isinstance(csrf, str):
            sent["x-csrf-token"] = csrf
        request = Request.build(method, url, json_body=body, body=raw, headers=sent,
                                remote_ip=self.ip)
        response = self.app.handle(request)
        for name, value in response.headers:
            if name.lower() == "set-cookie":
                pair, _, rest = value.partition(";")
                cookie, _, content = pair.partition("=")
                if not content or "Max-Age=0" in rest:
                    self.cookies.pop(cookie.strip(), None)
                else:
                    self.cookies[cookie.strip()] = content
        response.request = request
        return response

    def get(self, url: str, **options: Any) -> Any:
        return self.send("GET", url, **options)

    def post(self, url: str, body: Any = None, **options: Any) -> Any:
        return self.send("POST", url, body, **options)

    def put(self, url: str, body: Any = None, **options: Any) -> Any:
        return self.send("PUT", url, body, **options)

    def patch(self, url: str, body: Any = None, **options: Any) -> Any:
        return self.send("PATCH", url, body, **options)

    def delete(self, url: str, **options: Any) -> Any:
        return self.send("DELETE", url, **options)

    def setup(self, username: str = ADMIN, password: str = PASSWORD, **more: Any) -> Any:
        body = {"username": username, "password": password}
        body.update(more)
        response = self.post("/v1/auth/setup", body)
        self.csrf = (response.json_body() or {}).get("csrf_token")
        return response

    def login(self, username: str, password: str = PASSWORD) -> Any:
        response = self.post("/v1/auth/login", {"username": username, "password": password})
        self.csrf = (response.json_body() or {}).get("csrf_token")
        return response


def header(response: Any, name: str) -> Optional[str]:
    for key, value in response.headers:
        if key.lower() == name.lower():
            return value
    return None


def headers_named(response: Any, name: str) -> List[str]:
    return [value for key, value in response.headers if key.lower() == name.lower()]


def error_code(response: Any) -> Optional[str]:
    return ((response.json_body() or {}).get("error") or {}).get("code")


def error_message(response: Any) -> str:
    return ((response.json_body() or {}).get("error") or {}).get("message") or ""


def audit_events(app: App) -> List[Dict[str, Any]]:
    """Everything waiting in the store's audit outbox, oldest first (nothing is removed)."""
    return app.store.drain_audit(5000)


def actions(app: App, outcome: Optional[str] = None) -> List[str]:
    return [event["action"] for event in audit_events(app)
            if outcome is None or event.get("outcome") == outcome]


class FakeSocket(object):
    """Enough of a socket for `http.server` to read a request and write a response."""

    def __init__(self, data: bytes):
        self.incoming = io.BytesIO(data)
        self.sent = b""
        self.timeout = None  # type: Optional[float]

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        return self.incoming

    def sendall(self, data: bytes) -> None:
        self.sent += bytes(data)

    def settimeout(self, value: Optional[float]) -> None:
        self.timeout = value

    def setsockopt(self, *args: Any) -> None:
        pass
