"""What the tests of a restore share: a whole server (`trailgrep.server.App`, every
route and every service) on a data directory in a temp folder, with the built-in engine
in `chunks/` of that directory as a default install has it, the `trailgrep` command run
in this process, and a caller that holds the bootstrap administrator key.

Nothing here opens a socket or starts a process. A "restart" is `app.close()` and a new
`App` on the same data directory; a "restore" is the command `trailgrep restore`.
"""

import io
import time
from typing import Any, Dict, List, Optional

from trailgrep.api import Request
from trailgrep.cli.context import Deps
from trailgrep.cli.main import main as cli_main
from trailgrep.server import App, restored

SECRET_KEY = "test-only-secret-key-0123456789abcdef"
ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY,
       "USER": "operator@example.com"}
EVERYTHING = {"match_all": {}}
DAY = 86400
HOLD = {"reason": "Litigation notice received today", "reference": "MATTER-2026-17"}
DELETIONS = "/v1/indexes/main/deletions"
DANA = {"query": "user.name=dana", "start": "-40d"}


class Clock(object):
    """The server's clock: a moment the test moves on by hand."""

    def __init__(self, now: Optional[float] = None):
        self.now = float(int(time.time()) if now is None else now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def stamp(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


def start(data_dir: Any, clock: Clock, logs: Optional[List[str]] = None) -> App:
    """A server on `data_dir`, as `trailgrep serve` builds it: the store, the built-in
    engine in `<data_dir>/chunks`, every route and every service."""
    sink = logs if logs is not None else []
    return App({"data_dir": str(data_dir)}, clock=clock, log=sink.append, env=dict(ENV),
               auth_overrides={"password_iterations": 1000})


class Caller(object):
    """Someone who sends requests with an API key, through `App.handle`."""

    def __init__(self, app: App, key: str = ADMIN_KEY):
        self.app, self.key = app, key

    def send(self, method: str, url: str, body: Any = None) -> Any:
        request = Request.build(method, url, json_body=body,
                                headers={"authorization": "Bearer " + self.key},
                                remote_ip="198.51.100.7")
        return self.app.handle(request)

    def get(self, url: str) -> Any:
        return self.send("GET", url)

    def post(self, url: str, body: Any = None) -> Any:
        return self.send("POST", url, body)

    def patch(self, url: str, body: Any = None) -> Any:
        return self.send("PATCH", url, body)

    def delete(self, url: str, body: Any = None) -> Any:
        return self.send("DELETE", url, body)


def ok(response: Any, *statuses: int) -> Any:
    """The JSON body of an answer that must have one of `statuses` (200 or 201)."""
    wanted = statuses or (200, 201)
    assert response.status in wanted, (response.status, response.json_body())
    return response.json_body()


def refused(response: Any, status: int, code: str) -> Dict[str, Any]:
    """The error of an answer that must be `status` with the code `code`, or, for a
    400 about one field of the request, with that field."""
    body = response.json_body()
    assert response.status == status, (response.status, body)
    error = body.get("error") if isinstance(body.get("error"), dict) else body
    assert code in (error.get("code"), error.get("field")), body
    return error


def cli(*argv: str) -> Any:
    """Run the `trailgrep` command: `(exit code, stdout, stderr)`."""
    out, err = io.StringIO(), io.StringIO()
    code = cli_main(list(argv), env=dict(ENV), stdout=out, stderr=err,
                    stdin=io.StringIO(""), deps=Deps())
    return code, out.getvalue(), err.getvalue()


def backup(data_dir: Any, target: Any) -> str:
    code, out, err = cli("--data-dir", str(data_dir), "backup", str(target))
    assert code == 0, (out, err)
    return out


def restore(data_dir: Any, target: Any) -> str:
    """`trailgrep restore --force`, which must succeed. Returns what it printed."""
    code, out, err = cli("--data-dir", str(data_dir), "restore", str(target), "--force")
    assert code == 0, (out, err)
    return out + err


def count(app: App, index: str = "main", query: Optional[Dict[str, Any]] = None) -> int:
    """How many events the engine holds in the index (asked of the engine itself, so
    nothing a pending deletion hides is left out)."""
    found = app.engine.search([index], {"size": 0, "track_total_hits": True,
                                        "query": query or EVERYTHING})
    total = found["hits"]["total"]
    assert total["relation"] == "eq", total
    return int(total["value"])


def shown(caller: Caller, text: str) -> int:
    """How many events a query shows to the caller, through `POST /v1/query`."""
    body = ok(caller.post("/v1/query", {"query": text, "start": "-400d", "limit": 1000}))
    return len(body.get("events") or [])


def index_of(caller: Caller, name: str = "main") -> Dict[str, Any]:
    for item in ok(caller.get("/v1/indexes"))["items"]:
        if item["name"] == name:
            return item
    raise AssertionError("GET /v1/indexes does not list %s" % name)


def tick(app: App) -> Dict[str, Any]:
    return app.services["lifecycle"].tick()


def open_parts(app: App) -> List[str]:
    """The parts of the note of the last restore that have not settled."""
    found = restored.pending(app.store)
    return list(found["open"]) if found else []


def health_kinds(app: App) -> List[str]:
    return [item["kind"] for item in app.services["lifecycle"].health_items()]


def audited(app: App) -> List[Any]:
    """Record what the server audits from here on: a list of `(action, detail)`."""
    seen, real = [], app.audit  # type: ignore

    def audit(who: Any, action: str, *args: Any, **more: Any) -> Any:
        seen.append((action, more.get("detail")))
        return real(who, action, *args, **more)

    app.audit = audit  # type: ignore
    return seen


def server_with_events(data: Any, clock: Clock, logs: Optional[List[str]] = None) -> Any:
    """A server with the index `main` (30 days), ten events of dana that are 29 days
    old and five of lee of the last hour. Returns `(app, caller)`."""
    app = start(data, clock, logs)
    caller = Caller(app)
    ok(caller.post("/v1/indexes", {"name": "main", "retention_days": 30}))
    old = [{"_time": stamp(clock.now - 29 * DAY - 3600 + n), "msg": "old %d" % n,
            "user": {"name": "dana"}} for n in range(10)]
    new = [{"_time": stamp(clock.now - 3600 + n), "msg": "new %d" % n,
            "user": {"name": "lee"}} for n in range(5)]
    assert app.engine.ingest("main", old + new) == {"ingested": 15, "rejected": 0}
    tick(app)
    assert count(app) == 15
    return app, caller


def backfill(app: App, clock: Clock, events: int = 7) -> None:
    """Older events of dana come in again, from the raw logs."""
    again = [{"_time": stamp(clock.now - 20 * DAY + n), "msg": "backfilled %d" % n,
              "user": {"name": "dana"}} for n in range(events)]
    assert app.engine.ingest("main", again)["ingested"] == events
