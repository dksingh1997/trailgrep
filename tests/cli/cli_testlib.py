"""Helpers for the command line tests: a data directory in a temp folder, the fake
engine, and `Cli.run(...)` which runs one command in this process and returns its exit
status and what it printed. Nothing opens a socket and nothing reaches a real engine."""

import calendar
import io
import json
import os
import time
from typing import Any, Dict, List

from trailgrep.cli.context import Deps
from trailgrep.cli.main import main
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
SECRET_KEY = "test-only-secret-key-0123456789abcdef"
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

RULE = """id: test.team-a-seen
name: Team a was seen
description: Fires when an event of team a arrives.
severity: high
status: staging
query: team=a
window: 15m
every: 5m
tags: [attack.t1078]
tests:
  - name: one event of team a raises an alert
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:59:00Z", team: a}
    expect: {alerts: 1}
  - name: team b alone raises nothing
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:59:00Z", team: b}
    expect: {alerts: 0}
"""

BAD_RULE = """id: test.broken
name: Broken rule
severity: loud
query: "team=a | nosuchstage"
"""

FAILING_RULE = RULE.replace("test.team-a-seen", "test.wrong-expectation").replace(
    "expect: {alerts: 0}", "expect: {alerts: 5}")


class Clock(object):
    def __init__(self, now: float = NOW):
        self.now = float(now)

    def __call__(self) -> float:
        return self.now


def stamp(seconds_ago: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def events() -> List[Dict[str, Any]]:
    """Six invented events, one a minute, alternating between two teams."""
    found = []
    for number in range(6):
        found.append({"_time": stamp(60 * (number + 1)), "_type": "custom:json",
                      "msg": "hello %d" % number, "team": "a" if number % 2 == 0 else "b",
                      "src_ip": "198.51.100.%d" % (10 + number)})
    return found


class Result(object):
    def __init__(self, code: int, out: str, err: str):
        self.code = code
        self.out = out
        self.err = err

    def json(self) -> Any:
        return json.loads(self.out)

    @property
    def error_lines(self) -> List[str]:
        """The lines on standard error that are not notes."""
        return [line for line in self.err.splitlines() if not line.startswith("note: ")]

    def __repr__(self) -> str:
        return "Result(code=%r, out=%r, err=%r)" % (self.code, self.out, self.err)


class Terminal(io.StringIO):
    """Standard input that says it is a terminal."""

    def isatty(self) -> bool:
        return True


class Cli(object):
    """A data directory, the fake engine with the index `main`, and a command runner."""

    def __init__(self, tmp_path: Any, **parts: Any):
        self.root = tmp_path
        self.data_dir = str(tmp_path / "data")
        self.engine = FakeEngine()
        self.engine.add("main", events())
        self.clock = Clock()
        self.env = {"TRAILGREP_SECRET_KEY": SECRET_KEY}  # type: Dict[str, str]
        self.prepare = []  # type: List[Any]     # functions called with each new app
        self.apps = []  # type: List[Any]
        self.logs = []  # type: List[str]
        wanted = {"app_factory": self.app_factory, "engine_factory": lambda url: self.engine,
                  "engine_probe": lambda url: (True, "answers at %s" % url),
                  "clock": self.clock, "sleep": lambda seconds: None}
        wanted.update(parts)
        self.deps = Deps(**wanted)

    def app_factory(self, config: Any, env: Any, log: Any) -> App:
        def keep(message: str) -> None:
            self.logs.append(message)
            log(message)

        app = App(config, engine=self.engine, env=env, clock=self.clock, log=keep,
                  auth_overrides={"password_iterations": 1000})
        for step in self.prepare:
            step(app)
        self.apps.append(app)
        return app

    def run(self, *argv: str, **options: Any) -> Result:
        """Run `trailgrep --data-dir <temp> <argv>`. Options: `stdin` (text or a stream),
        `env` (extra variables), `data_dir=False` to leave the option out."""
        stdin = options.pop("stdin", "")
        env = dict(self.env)
        env.update(options.pop("env", {}))
        words = list(argv)
        if options.pop("data_dir", True):
            words = ["--data-dir", self.data_dir] + words
        assert not options, "unknown options: %s" % sorted(options)
        out, err = io.StringIO(), io.StringIO()
        code = main(words, env=env, stdout=out, stderr=err,
                    stdin=io.StringIO(stdin) if isinstance(stdin, str) else stdin,
                    deps=self.deps)
        return Result(code, out.getvalue(), err.getvalue())

    def ok(self, *argv: str, **options: Any) -> Result:
        """Run a command that must succeed."""
        result = self.run(*argv, **options)
        assert result.code == 0, result
        return result

    def write(self, name: str, text: str) -> str:
        """Write a file under the temp folder and return its path."""
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return str(path)


def one_error(result: Result, code: int, *fragments: str) -> str:
    """Check a failure: the exit status, and exactly one error line on standard error
    that starts with `trailgrep` and holds each fragment. Returns the line."""
    assert result.code == code, result
    lines = result.error_lines
    assert len(lines) == 1, result
    assert lines[0].startswith("trailgrep"), result
    for fragment in fragments:
        assert fragment in lines[0], result
    return lines[0]


class Session(object):
    """The SDK client on the same data directory, for setting a test up:

        with cli.session() as client:
            client.sinks.create({...})
    """

    def __init__(self, cli: Cli):
        self.cli = cli
        self.app = None  # type: Any

    def __enter__(self) -> Any:
        from trailgrep.sdk import Client, LocalTransport
        from trailgrep.server.config import load_config
        config = load_config(self.cli.env, None, {"data_dir": self.cli.data_dir,
                                                  "scheduler": False})
        self.app = self.cli.app_factory(config, self.cli.env, lambda message: None)
        client = Client(transport=LocalTransport(self.app), api_key="", env={})
        client.app = self.app  # type: ignore[attr-defined]
        return client

    def __exit__(self, *exc: Any) -> None:
        self.app.close()


def session(cli: Cli) -> Session:
    return Session(cli)


class Scripted(object):
    """A transport that answers from a script, for commands run with `--api-url`.
    `answers` are `(status, body)`; the last one repeats. `calls` remembers the requests."""

    def __init__(self, *answers: Any):
        self.answers = list(answers) or [(200, {})]
        self.calls = []  # type: List[Dict[str, Any]]

    def __call__(self, method: str, path: str, query: Any, body: Any, headers: Any) -> Any:
        self.calls.append({"method": method, "path": path, "query": query, "body": body,
                           "headers": dict(headers)})
        status, payload = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return status, {"content-type": "application/json"}, data


API_URL = "https://trailgrep.example.com"
DENIED = (401, {"error": {"code": "unauthenticated",
                          "message": "The API key is not valid or was revoked."}})


def denied_cli(tmp_path: Any) -> Cli:
    """A command line whose server refuses every request with 401."""
    transport = Scripted(DENIED)
    cli = Cli(tmp_path, transport_factory=lambda base_url: transport)
    cli.transport = transport  # type: ignore[attr-defined]
    return cli


def refused(cli: Cli, *argv: str) -> Result:
    """Run a command against the server that refuses, and check how it fails: exit
    status 1 and the server's message as the one line on standard error."""
    result = cli.run(*(list(argv) + ["--api-url", API_URL, "--api-key", "tgk_wrong"]),
                     data_dir=False)
    one_error(result, 1, "The API key is not valid or was revoked.")
    assert result.out == ""
    return result
