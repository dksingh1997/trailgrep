"""Helpers for the SDK tests: a scripted transport, and a real app on a temp folder with
the fake engine for the tests that go through `LocalTransport`. Nothing opens a socket."""

import calendar
import json
import time
from typing import Any, Dict, List, Tuple

from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
SECRET_KEY = "test-only-secret-key-0123456789abcdef"


class Clock(object):
    def __init__(self, now: float = NOW):
        self.now = float(now)

    def __call__(self) -> float:
        return self.now


def stamp(seconds_ago: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def events() -> List[Dict[str, Any]]:
    found = []
    for number in range(6):
        found.append({"_time": stamp(60 * (number + 1)), "_type": "custom:json",
                      "msg": "hello %d" % number, "team": "a" if number % 2 == 0 else "b",
                      "src_ip": "198.51.100.%d" % (10 + number)})
    return found


def make_app(tmp_path: Any, **options: Any) -> App:
    engine = FakeEngine()
    engine.add("main", events())
    options.setdefault("engine", engine)
    options.setdefault("env", {"TRAILGREP_SECRET_KEY": SECRET_KEY})
    options.setdefault("auth_overrides", {"password_iterations": 1000})
    options.setdefault("clock", Clock())
    logs = []  # type: List[str]
    app = App({"data_dir": str(tmp_path / "data")}, log=logs.append, **options)
    app.test_logs = logs  # type: ignore[attr-defined]
    return app


class FakeTransport(object):
    """Answers from a script and remembers what was asked.

    `answers` is a list of `(status, body)` or `(status, body, headers)`; a body that is
    not bytes is sent as JSON. When the script runs out, the last answer repeats.
    """

    def __init__(self, *answers: Any):
        self.answers = list(answers) or [(200, {})]
        self.calls = []  # type: List[Dict[str, Any]]

    def __call__(self, method: str, path: str, query: Any, body: Any, headers: Any
                 ) -> Tuple[int, Dict[str, str], bytes]:
        self.calls.append({"method": method, "path": path, "query": query, "body": body,
                           "headers": dict(headers)})
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        status, payload = answer[0], answer[1]
        headers_out = dict(answer[2]) if len(answer) > 2 else {}
        if isinstance(payload, (bytes, bytearray)):
            data = bytes(payload)
        elif payload is None:
            data = b""
        else:
            data = json.dumps(payload).encode("utf-8")
            headers_out.setdefault("content-type", "application/json")
        return status, headers_out, data

    @property
    def last(self) -> Dict[str, Any]:
        return self.calls[-1]


def error_body(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    return {"error": dict(extra, code=code, message=message)}
