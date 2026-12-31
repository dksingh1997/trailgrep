"""A whole server for the connections tests that need one: `trailgrep.server.App` with
every route and every service on a data directory in a temp folder, the built-in engine
in `chunks/` of that directory as a default install has it, the `trailgrep` command run
in this process, and a caller that holds the bootstrap administrator key.

Nothing here opens a socket or starts a process. A restart is `app.close()` and a new
`App` on the same data directory; a restore is the command `trailgrep restore`.
"""

import io
import json
import time

from trailgrep.api import Request
from trailgrep.cli.context import Deps
from trailgrep.cli.main import main as cli_main
from trailgrep.server import App

SECRET_KEY = "test-only-secret-key-0123456789abcdef"
ADMIN_KEY = "tgk_" + "0123456789abcdef" * 2
ENV = {"TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_ADMIN_API_KEY": ADMIN_KEY}
EVERYTHING = {"match_all": {}}


class Clock(object):
    """The server's clock: a moment the test moves on by hand. It starts at the time
    of the machine, because a folder store stamps its files with that."""

    def __init__(self, now=None):
        self.now = float(int(time.time()) if now is None else now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


def start(data_dir, clock, logs=None, env=None, **options):
    """A server on `data_dir`, as `trailgrep serve` builds it: the store, the built-in
    engine in `<data_dir>/chunks`, every route and every service."""
    sink = logs if logs is not None else []
    options.setdefault("auth_overrides", {"password_iterations": 1000})
    config = dict(options.pop("config", None) or {}, data_dir=str(data_dir))
    return App(config, clock=clock, log=sink.append,
               env=dict(ENV if env is None else env), **options)


class Caller(object):
    """Someone who sends requests with an API key, through `App.handle`."""

    def __init__(self, app, key=ADMIN_KEY, ip="198.51.100.7"):
        self.app, self.key, self.ip = app, key, ip

    def send(self, method, url, body=None):
        request = Request.build(method, url, json_body=body,
                                headers={"authorization": "Bearer " + self.key},
                                remote_ip=self.ip)
        return self.app.handle(request)

    def get(self, url):
        return self.send("GET", url)

    def post(self, url, body=None):
        return self.send("POST", url, body)


def ok(response, *statuses):
    """The JSON body of an answer that must have one of `statuses` (200 or 201)."""
    wanted = statuses or (200, 201)
    assert response.status in wanted, (response.status, response.json_body())
    return response.json_body()


def cli(*argv, env=None):
    """Run the `trailgrep` command: `(exit code, stdout, stderr)`."""
    out, err = io.StringIO(), io.StringIO()
    code = cli_main(list(argv), env=dict(ENV if env is None else env), stdout=out,
                    stderr=err, stdin=io.StringIO(""), deps=Deps())
    return code, out.getvalue(), err.getvalue()


def backup(data_dir, target):
    code, out, err = cli("--data-dir", str(data_dir), "backup", str(target))
    assert code == 0, (out, err)
    return out


def restore(data_dir, target, force=True):
    """`trailgrep restore [--force]`, which must succeed. Returns what it printed."""
    argv = ["--data-dir", str(data_dir), "restore", str(target)]
    if force:
        argv.append("--force")
    code, out, err = cli(*argv)
    assert code == 0, (out, err)
    return out + err


def count(app, index, query=None):
    """How many events the engine holds in the index, asked of the engine itself."""
    found = app.engine.search([index], {"size": 0, "track_total_hits": True,
                                        "query": query or EVERYTHING})
    total = found["hits"]["total"]
    assert total["relation"] == "eq", total
    return int(total["value"])


def held(app, index, field="msg"):
    """The value of `field` in every event of the index, sorted: what is there, and how
    often."""
    found = app.engine.search([index], {"size": 1000, "query": EVERYTHING})
    return sorted(str(hit["_source"].get(field)) for hit in found["hits"]["hits"])


def push_connection(app, index="app-audit", name="App audit events"):
    """Create a push connection into `index`. Returns what a sender needs: the id of
    the connection, the path of its receiver and its token."""
    made = ok(Caller(app).post("/v1/connections", {
        "source_type": "custom:json", "method": "push", "name": name, "index": index}))
    return {"id": made["id"], "token": made["receiver"]["token"],
            "path": "/" + made["receiver"]["url"].split("/", 3)[3],
            "collect_rule_id": made.get("collect_rule_id")}


def push(app, receiver, events, expect=200):
    """Send events to the receiver as a sender does. Returns the answer."""
    body = "\n".join(json.dumps(event) for event in events).encode("utf-8")
    answer = app.handle(Request.build(
        "POST", receiver["path"], body=body, remote_ip="198.51.100.9",
        headers={"authorization": "Bearer " + receiver["token"],
                 "content-type": "application/x-ndjson"}))
    assert answer.status == expect, (answer.status, answer.json_body())
    if expect == 200:
        assert answer.json_body()["accepted"] == len(events), answer.json_body()
    return answer


def runs(app, clock, times=6, seconds=15):
    """Let the connections run `times` times, `seconds` apart (a push connection's
    interval is ten seconds)."""
    for _ in range(times):
        clock.advance(seconds)
        app.services["connections"].tick()


def buffer_files(data_dir):
    """The buffer files in the data directory, as paths from it."""
    root = data_dir / "objects" / "collect"
    return sorted(str(path.relative_to(data_dir)) for path in root.rglob("*.ndjson.gz"))


def provisional_files(data_dir):
    """The files of push requests that were not accepted, or are not yet: they are
    there under their provisional names, in a folder of their own. As paths from the
    data directory."""
    root = data_dir / "objects" / "arriving"
    return sorted(str(path.relative_to(data_dir)) for path in root.rglob("*")
                  if path.is_file())
