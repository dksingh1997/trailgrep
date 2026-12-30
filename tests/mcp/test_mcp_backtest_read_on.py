"""The MCP tool `backtest_rule` reads a window past one read to its end.

The tool searches as the caller, and the server returns at most `query_max_limit` events
for one query of a caller. A rule that is run through the engine at every evaluation
time (its query holds a subquery) reads a window on that holds more, when its search
takes the place to read on from (`after`). The tool's search took none: such a window
was evaluated on its newest events, an alert was missing, and the answer said that the
server had returned fewer events than match, although every event could be read.

Now the tool's search reads on, inside the caller's data scope. A window that holds
more events than the live rule reads of one window still says so.
"""

import pytest
import yaml

from trailgrep.api import Request
from trailgrep.detect import evaluator as evaluator_module
from trailgrep.detect.alerting import iso
from trailgrep.engine.fake import FakeEngine
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp.server import PROTOCOL_VERSION, McpServer
from trailgrep.mcp.testing import Client, agent_request, make_app, modern_meta, system_request
from trailgrep.server import App

T0 = 1797760800.0           # 2026-12-20T10:00:00Z
END = T0 + 600              # the evaluation time whose window holds the reads
READ = 4                    # the most events one query returns, in these tests
LIMIT = 8                   # the most events of one window that are read
UNREAD = "could not read every matching event"
FEWER = "The server returned fewer events than match"
PERMISSIONS = ["agents:use", "query:run", "indexes:read", "rules:read", "rules:write"]
RULE = {
    "id": "test.read-by-key-maker", "name": "Reads by a principal that made a key",
    "severity": "low", "status": "active", "window": "10m", "every": "5m", "dedup": "1h",
    "group_by": ["userIdentity.arn"],
    "query": "let makers = {{ _type=aws:cloudtrail eventName=CreateAccessKey "
             "| stats count() by userIdentity.arn | fields userIdentity.arn }};\n"
             "_type=aws:cloudtrail eventName=GetObject userIdentity.arn in $makers"}
ASKED = {"yaml": yaml.safe_dump(RULE, sort_keys=False), "start": iso(T0), "end": iso(END)}

SIZES = [pytest.param(0, id="no event"),
         pytest.param(1, id="one event"),
         pytest.param(READ, id="exactly one read"),
         pytest.param(READ + 1, id="one read and one event"),
         pytest.param(LIMIT, id="exactly the limit"),
         pytest.param(LIMIT + 1, id="one over the limit"),
         pytest.param(LIMIT + 3, id="three over the limit")]


def event(seconds, name, actor, **more):
    found = {"_time": iso(T0 + seconds), "_type": "aws:cloudtrail", "eventName": name,
             "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % actor,
                              "userName": actor}}
    found.update(more)
    return found


def reads(count):
    """Alice and bob made a key. Then bob read one object and, after him, alice the
    others: `count` reads in the window that ends at `END`, bob's the oldest of them."""
    events = [event(30, "CreateAccessKey", "alice", _id="k1"),
              event(31, "CreateAccessKey", "bob", _id="k2")]
    if count:
        events.append(event(310, "GetObject", "bob", _id="rb"))
    events += [event(400 + n, "GetObject", "alice", _id="ra%d" % n) for n in range(count - 1)]
    return events


def expected(count):
    """The reads of each of the two that a backtest counts: every one or, over the limit,
    the newest `LIMIT` of them (bob's is the last to be read)."""
    alice, bob = max(count - 1, 0), min(count, 1)
    if count > LIMIT:
        alice, bob = min(alice, LIMIT), 0
    return dict((who, number) for who, number in (("alice", alice), ("bob", bob)) if number)


def counted(out):
    return dict((example["group"].rsplit("/", 1)[-1], example["count"])
                for example in out["examples"])


def check(out, count):
    """What the tool says of a window of `count` events, read `READ` at a time."""
    over = count > LIMIT
    assert out["method"] == "query" and out["evaluations"] == 2
    assert counted(out) == expected(count) and out["alerts"] == len(expected(count))
    assert any(UNREAD in text for text in out.get("warnings") or []) is over
    assert bool(out.get("approximate")) is over
    assert over or "warnings" not in out


@pytest.fixture(autouse=True)
def limit_of_one_window(monkeypatch):
    monkeypatch.setattr(evaluator_module, "MAX_RULE_SCAN", LIMIT)


# ----------------------------------------------------------------------- the real server


class Server(object):
    """`trailgrep.server.App` over the fake engine. A caller that is not the system gets
    at most `query_max_limit` events for one query: here `READ`."""

    def __init__(self, tmp_path, events):
        engine = FakeEngine()
        for index, items in events.items():
            engine.add(index, items)
        self.app = App({"data_dir": str(tmp_path / "data"), "query_max_limit": READ},
                       engine=engine, clock=lambda: END + 60, log=lambda line: None,
                       auth_overrides={"password_iterations": 1000},
                       env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})

    def key(self, name, **scope):
        self.app.store.create("roles", dict({"name": name, "permissions": PERMISSIONS,
                                             "indexes": ["*"]}, **scope))
        user = self.app.auth.create_user(name + "-bot", roles=[name], type="service")
        return self.app.auth.keys.create(user.id, "mcp test key", roles=[name])[0]

    def call(self, key, arguments, name="backtest_rule"):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments, "_meta": modern_meta()}}
        headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
                   "accept": "application/json, text/event-stream", "mcp-method": "tools/call",
                   "mcp-name": mcp_http.encode_header_value(name),
                   "authorization": "Bearer " + key}
        answer = self.app.handle(Request.build("POST", "/mcp", json_body=body, headers=headers))
        assert answer.status == 200, answer.json_body()
        result = answer.json_body()["result"]
        assert not result["isError"], result
        return result["structuredContent"]


@pytest.fixture
def server(tmp_path):
    made = []

    def make(events):
        made.append(Server(tmp_path, events))
        return made[-1]

    yield make
    for one in made:
        one.app.close()


def test_the_tool_reads_a_window_past_one_read_to_its_end(server):
    """One read and one event more. It was: one alert of two, bob's read missing, the
    note that the server returned fewer events than match, and `approximate`."""
    there = server({"main": reads(READ + 1)})
    out = there.call(there.key("checker"), ASKED)
    assert counted(out) == {"alice": READ, "bob": 1} and out["alerts"] == 2
    assert "warnings" not in out and "approximate" not in out


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_on_the_real_server(server, count):
    there = server({"main": reads(count)})
    out = there.call(there.key("checker"), ASKED)
    check(out, count)
    # The tool's own note is for a read that is not read on. Here every window is, and
    # the report says which one was not read to its end.
    assert not any(FEWER in text for text in out.get("warnings") or [])


def test_a_stored_rule_is_read_on_as_a_draft_is(server):
    there = server({"main": reads(LIMIT)})
    key = there.key("checker")
    made = there.app.handle(Request.build("POST", "/v1/rules", json_body=dict(RULE, sinks=[]),
                                          headers={"authorization": "Bearer " + key}))
    assert made.status == 201, made.json_body()
    out = there.call(key, {"rule_id": RULE["id"], "start": iso(T0), "end": iso(END)})
    check(out, LIMIT)


def test_reading_on_stays_inside_the_callers_data_scope(server):
    """The caller reads the index `main` only. Another index holds reads of the same
    two principals: they are not counted, on the first read or on a later one."""
    there = server({"main": reads(LIMIT), "other": reads(LIMIT)})
    scoped = there.call(there.key("main-only", indexes=["main"]), ASKED)
    check(scoped, LIMIT)
    assert counted(scoped) == {"alice": LIMIT - 1, "bob": 1}
    # Someone who reads both sees both, and that is more than one window may hold.
    both = there.call(there.key("checker"), ASKED)
    assert any(UNREAD in text for text in both["warnings"]) and both["approximate"] is True


def test_a_read_that_is_not_read_on_keeps_its_note(server):
    """A rule that is only a filter reads the events of the whole range once. Where the
    server returns fewer of them than match, the tool goes on saying so."""
    there = server({"main": reads(LIMIT)})
    rule = dict(RULE, id="test.any-read", query="_type=aws:cloudtrail eventName=GetObject")
    out = there.call(there.key("checker"), dict(ASKED, yaml=yaml.safe_dump(rule, sort_keys=False)))
    assert out["method"] == "replay" and out["events_read"] == READ
    assert any(FEWER in text for text in out["warnings"]) and out["approximate"] is True


# ----------------------------------------------------------------------- a search that does not say


class Capped(object):
    """The app's search, returning at most `READ` events for one query. Without `says`
    its results carry no word on whether events remain and no count of the matching
    ones, as with an engine that reports neither."""

    def __init__(self, app, says=True):
        self.calls = []
        self._says = says
        self._real = app.query
        app.query = self

    def __call__(self, request, text, start=None, end=None, limit=100, *rest, **options):
        result = self._real(request, text, start, end, min(limit, READ), *rest, **options)
        if not self._says:
            result.meta.pop("more", None)
            result.meta.pop("matched", None)
        self.calls.append({"on": options.get("after") is not None,
                           "events": 0 if result.is_table else len(result.records())})
        return result


def tool(app, request):
    out, refused = Client(McpServer(app), request).call("backtest_rule", ASKED)
    assert not refused, out
    return out


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_with_a_search_that_does_not_say_whether_events_remain(count):
    app = make_app({"main": reads(count)})
    searches = Capped(app, says=False)
    check(tool(app, system_request()), count)
    assert all(call["events"] <= READ for call in searches.calls)
    assert any(call["on"] for call in searches.calls) or count <= READ


@pytest.mark.parametrize("count", SIZES)
def test_every_size_of_window_for_a_caller_with_a_data_scope(count):
    """The app of the MCP tests applies the caller's data scope as the server does, and
    reads on inside it."""
    app = make_app({"main": reads(count), "other": reads(LIMIT + 3)})
    Capped(app)
    request = agent_request(app, role={"name": "main-only", "permissions": PERMISSIONS,
                                       "indexes": ["main"]})
    check(tool(app, request), count)
