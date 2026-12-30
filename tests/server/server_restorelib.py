"""What the tests of a restore and of the access it gives back share: a whole server
(`trailgrep.server.App`, every route and every service) on a data directory in a temp
folder, with the built-in engine in `chunks/` of that directory as a default install has
it, the `trailgrep` command run in this process, and callers that hold an API key.

Nothing here opens a socket. A "restart" is `app.close()` and a new `App` on the same
data directory; a "restore" is the command `trailgrep restore`. The tests that need a
second process start one with `python_script`.
"""

import io
import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from trailgrep.api import Request
from trailgrep.cli.context import Deps
from trailgrep.cli.main import main as cli_main
from trailgrep.server import App

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(REPO, "src")
SECRET_KEY = "test-only-secret-key-0123456789abcdef"
ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY}
#: Who runs the commands of these tests: the account the environment of the command
#: names. No test asks the system who is at the terminal.
OPERATOR = "operator@example.com"
PASSWORD = "walnut-tram-Signal-88"
OTHER_PASSWORD = "harbor-Quill-moss-41"


class Clock(object):
    """The server's clock: a moment the test moves on by hand."""

    def __init__(self, now: Optional[float] = None):
        self.now = float(int(time.time()) if now is None else now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def start(data_dir: Any, clock: Any, logs: Optional[List[str]] = None,
          env: Optional[Dict[str, str]] = None, **options: Any) -> App:
    """A server on `data_dir`, as `trailgrep serve` builds it: the store, the built-in
    engine in `<data_dir>/chunks`, every route and every service."""
    sink = logs if logs is not None else []
    options.setdefault("auth_overrides", {"password_iterations": 1000})
    return App({"data_dir": str(data_dir)}, clock=clock, log=sink.append,
               env=dict(ENV if env is None else env), **options)


class Caller(object):
    """Someone who sends requests with an API key, through `App.handle`."""

    def __init__(self, app: App, key: str = ADMIN_KEY, ip: str = "198.51.100.7"):
        self.app, self.key, self.ip = app, key, ip

    def send(self, method: str, url: str, body: Any = None) -> Any:
        request = Request.build(method, url, json_body=body,
                                headers={"authorization": "Bearer " + self.key},
                                remote_ip=self.ip)
        return self.app.handle(request)

    def get(self, url: str) -> Any:
        return self.send("GET", url)

    def post(self, url: str, body: Any = None) -> Any:
        return self.send("POST", url, body)

    def put(self, url: str, body: Any = None) -> Any:
        return self.send("PUT", url, body)

    def patch(self, url: str, body: Any = None) -> Any:
        return self.send("PATCH", url, body)

    def delete(self, url: str, body: Any = None) -> Any:
        return self.send("DELETE", url, body)


def ok(response: Any, *statuses: int) -> Any:
    """The JSON body of an answer that must have one of `statuses` (200 or 201)."""
    wanted = statuses or (200, 201)
    assert response.status in wanted, (response.status, response.json_body())
    return response.json_body()


def cli(*argv: str, env: Optional[Dict[str, str]] = None, now: Optional[float] = None
        ) -> Any:
    """Run the `trailgrep` command in this process: `(exit code, stdout, stderr)`."""
    out, err = io.StringIO(), io.StringIO()
    deps = Deps() if now is None else Deps(clock=lambda: float(now))
    code = cli_main(list(argv), env=dict(ENV, USER=OPERATOR) if env is None else dict(env),
                    stdout=out, stderr=err, stdin=io.StringIO(""), deps=deps)
    return code, out.getvalue(), err.getvalue()


def backup(data_dir: Any, target: Any, now: Optional[float] = None) -> str:
    code, out, err = cli("--data-dir", str(data_dir), "backup", str(target), now=now)
    assert code == 0, (out, err)
    return out


def restore(data_dir: Any, target: Any, *flags: str, force: bool = True,
            now: Optional[float] = None) -> str:
    """`trailgrep restore [--force] [flags]`, which must succeed. Returns what it
    printed."""
    argv = ["--data-dir", str(data_dir), "restore", str(target)]
    if force:
        argv.append("--force")
    argv.extend(flags)
    code, out, err = cli(*argv, now=now)
    assert code == 0, (out, err)
    return out + err


def restored(data_dir: Any, target: Any, *flags: str, force: bool = True,
             now: Optional[float] = None) -> Dict[str, Any]:
    """The same, with `--json`: the object the command prints."""
    argv = ["--data-dir", str(data_dir), "--json", "restore", str(target)]
    if force:
        argv.append("--force")
    argv.extend(flags)
    code, out, err = cli(*argv, now=now)
    assert code == 0, (out, err)
    return json.loads(out)


def search(caller: Caller, text: str, start: str = "-400d") -> List[Dict[str, Any]]:
    """The events a query shows to the caller, through `POST /v1/query`."""
    body = ok(caller.post("/v1/query", {"query": text, "start": start, "limit": 1000}))
    return body.get("events") or []


def status_of(caller: Caller) -> Dict[str, Any]:
    return ok(caller.get("/v1/status"))


def waiting(app: App, action: Optional[str] = None) -> List[Dict[str, Any]]:
    """The audit events in the outbox of the server's store, oldest first; with
    `action`, only the events of that action."""
    return [event for event in app.store.drain_audit(5000)
            if action is None or event["action"] == action]


def audit_log(app: App, caller: Caller, clock: Any, action: Optional[str] = None
              ) -> List[Dict[str, Any]]:
    """The audit log as a reader sees it, after the outbox was drained into the
    `_audit` index: every event, oldest first; with `action`, those of that action."""
    for _ in range(3):
        clock.advance(5)
        app.services["sysindex"].tick()
    events = list(reversed(search(caller, "_index=_audit", start="-7d")))
    return [event for event in events if action is None or event["action"] == action]


def python_script(text: str, *argv: str, env: Optional[Dict[str, str]] = None,
                  source: str = SRC, wait: bool = True) -> Any:
    """Run `text` as a Python program in a process of its own, with `source` as the
    only place `trailgrep` is imported from. With `wait`, `(exit code, stdout, stderr)`;
    without, the process."""
    settings = {name: value for name, value in os.environ.items()
                if not name.startswith("TRAILGREP_")}
    settings.update(ENV if env is None else env)
    settings["PYTHONPATH"] = source
    settings["PYTHONDONTWRITEBYTECODE"] = "1"
    process = subprocess.Popen([sys.executable, "-B", "-c", text] + list(argv),
                               env=settings, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True)
    if not wait:
        return process
    out, err = process.communicate(timeout=180)
    return process.returncode, out, err
