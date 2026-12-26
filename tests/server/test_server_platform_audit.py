"""Every audit event says which request it belongs to (`request_id`) and where the
request came from (`source`: api, app, cli, mcp or system), and a query that ran is
recorded with what it read. Requests go through `App.handle` or `dispatch`."""

import re

import pytest
from server_testlib import (PASSWORD, Client, audit_events, header, make_app, make_engine)

from trailgrep.api import Request, dispatch
from trailgrep.auth import Principal
from trailgrep.sdk import Client as SdkClient
from trailgrep.sdk import LocalTransport
from trailgrep.server import context

ROLE = {"name": "night-shift", "permissions": ["query:run"]}
REQUEST_ID = re.compile(r"^(req|job|sys)_[0-9a-f]{16}$")


def events_of(app, action=None, request_id=None):
    return [event for event in audit_events(app)
            if (action is None or event["action"] == action)
            and (request_id is None or event["detail"].get("request_id") == request_id)]


# -- request id and source ------------------------------------------------------------------

def test_every_event_of_a_request_carries_its_id_and_source(app, admin):
    answer = admin.post("/v1/roles", ROLE)
    request_id = header(answer, "x-request-id")
    assert REQUEST_ID.match(request_id)
    mine = events_of(app, request_id=request_id)
    assert [event["action"] for event in mine] == ["role.create"]
    assert mine[0]["detail"]["source"] == "app"                 # a browser session

    made = admin.post("/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                                    "roles": ["analyst"]})
    written = events_of(app, request_id=header(made, "x-request-id"))
    assert "user.create" in [event["action"] for event in written]
    assert {event["detail"]["source"] for event in written} == {"app"}

    for event in audit_events(app):                             # setup and sign-in included
        detail = event["detail"]
        assert REQUEST_ID.match(detail["request_id"]), event["action"]
        assert detail["source"] in context.SOURCES, event["action"]


def test_the_source_follows_the_credential_and_the_client(app, admin):
    key = admin.post("/v1/api-keys", {"name": "ops"}).json_body()["key"]
    with_key = Client(app, key=key)

    def source_of(response):
        found = events_of(app, request_id=header(response, "x-request-id"))
        assert found, "the request wrote no audit event"
        return {event["detail"]["source"] for event in found}

    assert source_of(with_key.post("/v1/roles", dict(ROLE, name="r1"))) == {"api"}
    assert source_of(with_key.post("/v1/roles", dict(ROLE, name="r2"),
                                   headers={"X-Trailgrep-Client": "cli"})) == {"cli"}
    assert source_of(with_key.post("/v1/roles", dict(ROLE, name="r3"),
                                   headers={"User-Agent": "trailgrep-cli/0.1"})) == {"cli"}
    # The header is a label, never a right: it cannot claim the server's own work.
    assert source_of(with_key.post("/v1/roles", dict(ROLE, name="r4"),
                                   headers={"X-Trailgrep-Client": "system"})) == {"api"}
    assert source_of(with_key.post("/v1/roles", dict(ROLE, name="r5"),
                                   headers={"User-Agent": "trailgrep-sdk/0.1"})) == {"api"}
    assert source_of(admin.post("/v1/roles", dict(ROLE, name="r6"),
                                headers={"X-Trailgrep-Client": "cli"})) == {"app"}


def test_a_request_id_the_caller_sends_is_kept(app, admin):
    answer = admin.post("/v1/roles", ROLE, headers={"X-Request-Id": "trace-7f3a.41"})
    assert header(answer, "x-request-id") == "trace-7f3a.41"
    assert [event["action"] for event in events_of(app, request_id="trace-7f3a.41")] == [
        "role.create"]
    unsafe = admin.post("/v1/roles", dict(ROLE, name="other"),
                        headers={"X-Request-Id": "two words\"<x>"})
    assert REQUEST_ID.match(header(unsafe, "x-request-id"))


def test_refusals_and_failed_sign_ins_carry_both_too(app, admin, member):
    admin.post("/v1/roles", {"name": "searcher", "permissions": ["query:run"]})
    ann = member("ann@example.com", "searcher")
    refused = ann.post("/v1/roles", ROLE)
    assert refused.status == 403
    denied = events_of(app, "access.denied", header(refused, "x-request-id"))
    assert len(denied) == 1 and denied[0]["outcome"] == "denied"
    assert denied[0]["detail"]["source"] == "app"

    script = Client(app, ip="203.0.113.50")
    wrong = script.post("/v1/auth/login", {"username": "root@example.com", "password": "nope"})
    failed = events_of(app, request_id=header(wrong, "x-request-id"))
    assert failed and {event["outcome"] for event in failed} == {"failure"}
    assert {event["detail"]["source"] for event in failed} == {"api"}

    browser = Client(app, ip="203.0.113.51")
    wrong = browser.post("/v1/auth/login", {"username": "root@example.com", "password": "nope"},
                         headers={"Sec-Fetch-Site": "same-origin"})
    failed = events_of(app, request_id=header(wrong, "x-request-id"))
    assert failed and {event["detail"]["source"] for event in failed} == {"app"}


def test_the_command_line_on_a_data_directory_is_cli(app, admin):
    """The `trailgrep` command without `--api-url` sends requests through the router in
    this process (`LocalTransport`); they never pass `App.handle`."""
    client = SdkClient(transport=LocalTransport(app), api_key="", env={},
                       sleep=lambda seconds: None)
    client.request("POST", "/v1/roles", body=ROLE)
    written = events_of(app, "role.create")
    assert len(written) >= 1
    assert {event["detail"]["source"] for event in written} == {"cli"}
    assert all(REQUEST_ID.match(event["detail"]["request_id"]) for event in written)
    assert len({event["detail"]["request_id"] for event in written}) == 1

    request = Request.build("POST", "/v1/roles", json_body=dict(ROLE, name="direct"))
    request.principal = Principal.system()
    request.access = app.access.context(request.principal)
    assert dispatch(app, app.router, request).status == 201     # no client named itself
    direct = [event for event in events_of(app, "role.create")
              if event["detail"]["request_id"] == request.request_id]
    assert direct and direct[0]["detail"]["source"] == "api"


def test_work_of_the_scheduler_is_system_with_one_id_per_run(app, clock):
    def tick(now):
        app.audit(Principal.system(), "test.tick", None, {"n": 1})
        app.store.create("roles", {"name": "made-by-job-%d" % int(now), "permissions": []},
                         actor=Principal.system())
        app.audit(Principal.system(), "test.tock")
    app.scheduler.add("test.job", 60, tick)

    app.scheduler.run_due(clock())
    first = [event for event in audit_events(app)
             if event["action"] in ("test.tick", "test.tock", "role.create")]
    assert [event["action"] for event in first] == ["test.tick", "role.create", "test.tock"]
    ids = {event["detail"]["request_id"] for event in first}
    assert len(ids) == 1 and next(iter(ids)).startswith("job_")
    assert {event["detail"]["source"] for event in first} == {"system"}
    assert first[0]["detail"]["n"] == 1

    clock.advance(61)
    app.scheduler.run_due(clock())
    ticks = events_of(app, "test.tick")
    assert len(ticks) == 2
    assert ticks[0]["detail"]["request_id"] != ticks[1]["detail"]["request_id"]


def test_work_outside_any_request_is_system(app):
    app.audit(Principal.system(), "startup.check", {"kind": "server", "id": "self"})
    event = events_of(app, "startup.check")[0]
    assert event["detail"]["source"] == "system"
    assert event["detail"]["request_id"].startswith("sys_")
    assert context.current() is None


def test_scopes_nest_and_end(app):
    with context.scope("req_outer", "api") as outer:
        assert context.current() is outer and outer.source == "api"
        with context.scope(source="mcp") as inner:
            assert context.current() is inner and inner.source == "mcp"
            app.audit(Principal.system(), "test.inner")
        assert context.current() is outer
        app.audit(Principal.system(), "test.outer")
    assert context.current() is None
    assert events_of(app, "test.inner")[0]["detail"]["source"] == "mcp"
    outer_event = events_of(app, "test.outer")[0]
    assert outer_event["detail"]["request_id"] == "req_outer"
    assert outer_event["detail"]["source"] == "api"


def test_a_route_may_set_a_finer_source(app, admin):
    def agent_run(app_, request):
        request.source = "mcp"
        app_.audit(request, "agent.step", None, {"tool": "search"})
        return {"ok": True}
    app.router.post("/v1/agent-steps", agent_run, audit="agent.run")
    answer = admin.post("/v1/agent-steps", {})
    written = events_of(app, request_id=header(answer, "x-request-id"))
    assert {event["action"] for event in written} >= {"agent.step"}
    assert {event["detail"]["source"] for event in written} == {"mcp"}


def test_an_audit_event_that_cannot_be_written_is_counted_not_raised(app, admin, logs):
    original = app.store.record_audit

    def broken(*args, **kwargs):
        raise OSError("disk full")
    app.store.record_audit = broken
    try:
        app.audit(Principal.system(), "test.lost")
        app.audit(Principal.system(), "test.lost")
    finally:
        app.store.record_audit = original
    assert app.audit_state["consecutive_failures"] == 2 and app.audit_state["failed"] == 2
    assert "disk full" in app.audit_state["last_error"]
    assert app.metrics.value("trailgrep_audit_write_failures_total") == 2
    assert any("audit record test.lost was lost" in line for line in logs)
    app.audit(Principal.system(), "test.kept")
    assert app.audit_state["consecutive_failures"] == 0


# -- queries --------------------------------------------------------------------------------

class SizedEngine(object):
    """The fake engine plus index statistics, as the real engine's `describe` gives."""

    def __init__(self):
        self.inner = make_engine()
        self.described = []

    def describe(self, name):
        self.described.append(name)
        return {"num_published_docs": 1000, "size_published_docs_uncompressed": 250000}

    def __getattr__(self, name):
        return getattr(self.inner, name)


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"))
    return {"events": result.events, "meta": result.meta}


def usage_events(app):
    found = {}
    for event in app.drain_usage(1000):
        found.setdefault(event["metric"], []).append(event)
    return found


def test_a_query_is_audited_with_what_it_read(tmp_path, clock):
    engine = SizedEngine()
    app = make_app(tmp_path, clock=clock, engine=engine)
    try:
        app.router.post("/v1/query", run_query, permission="query:run")
        admin = Client(app)
        admin.setup()
        app.drain_usage(1000)
        answer = admin.post("/v1/query", {"query": "team=a", "start": "-1h", "end": "now"})
        assert answer.status == 200
        returned = len(answer.json_body()["events"])
        meta = answer.json_body()["meta"]

        runs = events_of(app, "query.run", header(answer, "x-request-id"))
        assert len(runs) == 1
        detail = runs[0]["detail"]
        assert detail["query"] == "team=a" and detail["source"] == "app"
        assert detail["end"] - detail["start"] == 3600
        assert detail["indexes"] == ["main", "other"]
        assert detail["rows"] == returned == 4
        assert detail["events_scanned"] == meta["scanned"] > 0
        assert isinstance(detail["duration_ms"], int) and detail["duration_ms"] >= 0
        # 250 bytes an event, from the index statistics: an estimate, and marked as one.
        assert detail["bytes_scanned"] == detail["events_scanned"] * 250
        assert detail["bytes_scanned_estimated"] is True
        assert sorted(set(engine.described)) == ["main", "other"]

        usage = usage_events(app)
        assert [event["amount"] for event in usage["queries_run"]] == [1]
        assert [event["amount"] for event in usage["events_scanned"]] == [detail["events_scanned"]]
        assert [event["amount"] for event in usage["bytes_scanned"]] == [detail["bytes_scanned"]]
        assert usage["bytes_scanned"][0]["source"] == "app"
        totals = app.store.usage(group_by=())[0]
        assert totals["queries_run"] == 1
        assert totals["events_scanned"] == detail["events_scanned"]
        assert totals["bytes_scanned"] == detail["bytes_scanned"]
        assert app.metrics.value("trailgrep_query_bytes_scanned_total") == detail["bytes_scanned"]

        described = len(engine.described)
        admin.post("/v1/query", {"query": "team=b"})
        assert len(engine.described) == described          # the sizes are remembered
    finally:
        app.close()


def test_without_index_statistics_bytes_are_left_out_not_invented(app, admin):
    app.router.post("/v1/query", run_query, permission="query:run")
    app.drain_usage(1000)
    answer = admin.post("/v1/query", {"query": "team=a"})
    detail = events_of(app, "query.run", header(answer, "x-request-id"))[0]["detail"]
    assert detail["events_scanned"] > 0
    assert "bytes_scanned" not in detail and "bytes_scanned_estimated" not in detail
    usage = usage_events(app)
    assert "bytes_scanned" not in usage and "events_scanned" in usage


def test_the_executors_own_byte_count_wins_over_the_estimate(tmp_path):
    from trailgrep.query import execute

    def counting(query, engine, *args, **kwargs):
        result = execute(query, engine, *args, **kwargs)
        result.meta["bytes_scanned"] = 4242
        return result

    app = make_app(tmp_path, engine=SizedEngine(), execute=counting)
    try:
        app.router.post("/v1/query", run_query, permission="query:run")
        admin = Client(app)
        admin.setup()
        answer = admin.post("/v1/query", {"query": "team=a"})
        detail = events_of(app, "query.run", header(answer, "x-request-id"))[0]["detail"]
        assert detail["bytes_scanned"] == 4242 and detail["bytes_scanned_estimated"] is False
    finally:
        app.close()


def test_a_query_of_the_server_itself_is_metered_but_not_audited(app):
    app.drain_usage(1000)
    result = app.query(Principal.system(), "team=a", source="detection")
    assert len(result.events) == 4
    assert events_of(app, "query.run") == []
    usage = usage_events(app)
    assert usage["queries_run"][0]["source"] == "detection"


def test_a_refused_query_is_audited_and_counted(app, admin, member):
    app.router.post("/v1/query", run_query, permission="query:run")
    admin.post("/v1/roles", {"name": "only-other", "permissions": ["query:run"],
                             "data_scope": {"indexes": ["other"]}})
    ann = member("ann@example.com", "only-other")
    refused = ann.post("/v1/query", {"query": "@index=main team=a"})
    assert refused.status == 403
    denied = events_of(app, "access.denied", header(refused, "x-request-id"))
    assert denied and denied[0]["detail"]["query"] == "@index=main team=a"
    assert denied[0]["detail"]["source"] == "app"
    assert events_of(app, "query.run", header(refused, "x-request-id")) == []
    assert app.metrics.value("trailgrep_queries_total", {"source": "app", "outcome": "denied"}) == 1


def test_the_audit_log_api_shows_request_id_and_source(app, admin):
    answer = admin.post("/v1/roles", ROLE, headers={"X-Request-Id": "trace-audit-1"})
    assert answer.status == 201
    listed = admin.get("/v1/audit?limit=50")
    assert listed.status == 200
    items = [item for item in listed.json_body()["items"] if item.get("action") == "role.create"]
    assert items, listed.json_body()
    item = items[0]
    found = item.get("detail") or {}
    assert (item.get("request_id") or found.get("request_id")) == "trace-audit-1"
    assert (item.get("source") or found.get("source")) == "app"


# -- usage recorded for a moment that is over ----------------------------------------------

@pytest.mark.parametrize("when", ["2026-12-20T09:30:00Z", 1797759000.0, 1797759000])
def test_usage_without_the_sysindex_service_is_recorded_at_the_time_given(app, when):
    """The demo and a backfill record usage for days that are over. Without the
    `sysindex` service the app keeps the counters itself, and it must put them on the
    day that was named, not on today; `when` is a time, not a dimension of the event."""
    assert app.services.get("sysindex") is None
    app.drain_usage(1000)
    app.record_usage("bytes_ingested", 4096, index="main", source="aws:cloudtrail", when=when)
    app.record_usage("bytes_ingested", 100, index="main", source="aws:cloudtrail")
    events = app.drain_usage(1000)
    assert [(event["_time"][:19], event["amount"]) for event in events] == [
        ("2026-12-20T09:30:00", 4096), ("2026-12-24T10:00:00", 100)]
    assert all("when" not in event for event in events)
    days = dict((row["day"][:10], row["bytes_ingested"])
                for row in app.store.usage(group_by=("day",)) if row["bytes_ingested"])
    assert days == {"2026-12-20": 4096, "2026-12-24": 100}


def test_a_usage_time_that_cannot_be_read_is_now(app):
    app.drain_usage(1000)
    for odd in ("the day before", float("nan"), True, {}):
        app.record_usage("queries", 1, source="api", when=odd)
    events = app.drain_usage(1000)
    assert len(events) == 4
    assert all(event["_time"].startswith("2026-12-24T10:00:00") for event in events)
