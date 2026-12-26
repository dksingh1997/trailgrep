"""The query endpoints on the real server app (`trailgrep.server.App`) with the fake engine.

`FakeApp.query` applies no data scope; the real `app.query` does. These tests show that
every endpoint that reads events stays inside the caller's indexes, restriction filter
and masked fields. Nothing here opens a socket: requests are dispatched in process.
"""

import json

import pytest
from queryapi_testlib import NOW, Clock, body_text, data, header, make_events, stamp

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine

server = pytest.importorskip("trailgrep.server")

PERMISSIONS = ["query:run", "indexes:read", "dashboards:read", "dashboards:write"]


def build(folder, profile=None, **config):
    """The server app over a fake engine. `profile` is the index profile of `prod`;
    `config` adds server settings such as `query_max_limit`."""
    engine = FakeEngine()
    if profile is not None:
        engine.create_index("prod", profile=profile)
    engine.add("prod", make_events())
    engine.add("secret", make_events(10, index_tag="secret"))
    engine.add("audit", [{"_time": stamp(NOW - 5), "_type": "trailgrep:audit", "action": "x"}])
    logs = []
    app = server.App(dict({"data_dir": str(folder)}, **config), engine=engine, clock=Clock(),
                     log=logs.append, route_modules=("query", "indexes", "saved"),
                     service_modules=("trailgrep.queryapi.service",),
                     auth_overrides={"password_iterations": 1000},
                     env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    app.test_logs = logs
    return app


def shut(app):
    found = app.services.get("queryapi")
    if found is not None:
        found.stop()
    app.close()


def member(app, username, *roles, **custom):
    names = list(roles)
    if custom:
        body = {"name": "role-%s" % username, "permissions": PERMISSIONS,
                "indexes": custom.pop("indexes", ["prod"])}
        body.update(custom)
        app.store.create("roles", body)
        names.append(body["name"])
    record = app.auth.create_user(username, roles=names)
    return Principal("user", user_id=record.id, username=username)


@pytest.fixture
def real(tmp_path):
    app = build(tmp_path / "data")
    yield app
    shut(app)


@pytest.fixture
def person(real):
    def make(username, *roles, **custom):
        return member(real, username, *roles, **custom)
    return make


@pytest.fixture
def ask(real):
    def send(method, url, body=None, principal=None):
        return call(real, real.router, method, url, body, principal=principal)
    return send


def audited(app):
    """What the audit log gained since the last call: `(action, outcome)` pairs."""
    events = app.store.drain_audit(10000)
    app.store.ack_audit([event["id"] for event in events])
    return [(event.get("action"), event.get("outcome")) for event in events]


def test_the_server_loads_the_routes_and_the_service(real):
    assert real.route_report == {"query": "ok", "indexes": "ok", "saved": "ok"}
    assert [entry.name for entry in real.service_entries] == ["queryapi"]
    assert real.service_entries[0].tick_seconds == 60
    assert real.test_logs == []


def test_a_query_without_an_index_reads_only_the_callers_indexes(ask, person):
    pat, root = person("pat", indexes=["prod"]), person("root", "admin")
    mine = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "limit": 1000},
                    principal=pat))
    assert len(mine["events"]) == 24
    assert {event["_id"][:5] for event in mine["events"]} == {"prod-"}
    everything = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "limit": 1000},
                          principal=root))
    assert len(everything["events"]) == 26        # the secret index has two more


def test_an_index_outside_the_scope_is_refused_or_simply_not_matched(ask, person):
    pat = person("pat", indexes=["prod"])
    named = ask("POST", "/v1/query", {"query": "_index=secret ConsoleLogin"}, principal=pat)
    assert named.status == 403
    by_pattern = data(ask("POST", "/v1/query", {"query": "_index=sec* ConsoleLogin"},
                          principal=pat))
    assert by_pattern["events"] == []
    for url, body in [("/v1/query/histogram", {"query": "_index=secret", "start": "-1h"}),
                      ("/v1/query/export", {"query": "_index=secret"}),
                      ("/v1/query/jobs", {"query": "_index=secret"})]:
        assert ask("POST", url, body, principal=pat).status == 403, url
    assert ask("GET", "/v1/query/context?index=secret&event_id=secret-0001",
               principal=pat).status == 403
    assert ask("GET", "/v1/indexes/secret/fields", principal=pat).status == 403


def test_a_restriction_filter_bounds_every_read(real, ask, person):
    ali = person("ali", indexes=["prod"], restriction_filter="userIdentity.userName=alice")
    events = data(ask("POST", "/v1/query", {"query": "*", "limit": 1000}, principal=ali))["events"]
    assert len(events) == 40
    assert {event["userIdentity"]["userName"] for event in events} == {"alice"}

    chart = data(ask("POST", "/v1/query/histogram", {"query": "*", "start": "-2h"},
                     principal=ali))
    assert chart["total"] == 40

    fields = data(ask("GET", "/v1/indexes/prod/fields", principal=ali))
    by_name = dict((item["name"], item) for item in fields["fields"])
    assert fields["sample"] == 40
    assert by_name["userIdentity.userName"]["top"] == [{"value": "alice", "count": 40}]

    values = data(ask("POST", "/v1/query/suggest", {"query": "userIdentity.userName="},
                      principal=ali))
    assert [(item["text"], item["detail"]) for item in values["items"]] == [("alice",
                                                                            "40 events")]

    lines = body_text(ask("POST", "/v1/query/export", {"query": "*", "format": "jsonl"},
                          principal=ali)).splitlines()
    assert len(lines) == 40
    assert {json.loads(line)["userIdentity"]["userName"] for line in lines} == {"alice"}

    window = data(ask("GET", "/v1/query/context?index=prod&event_id=prod-0060", principal=ali))
    assert [event["_id"] for event in window["events"]] == ["prod-0057", "prod-0060",
                                                           "prod-0063"]
    # Without an index, as the web app asks: the same window, and the one index is named.
    anywhere = data(ask("GET", "/v1/query/context?event_id=prod-0060", principal=ali))
    assert [event["_id"] for event in anywhere["events"]] == ["prod-0057", "prod-0060",
                                                             "prod-0063"]
    assert anywhere["index"] == "prod"
    assert ask("GET", "/v1/query/context?event_id=secret-0001", principal=ali).status == 404
    # An event the filter hides does not exist for this caller.
    assert ask("GET", "/v1/query/context?index=prod&event_id=prod-0061",
               principal=ali).status == 404

    job = data(ask("POST", "/v1/query/jobs", {"query": "*", "start": "-2h"}, principal=ali))
    assert real.services["queryapi"].jobs.wait(job["job_id"])
    done = data(ask("GET", "/v1/query/jobs/%s?limit=1000" % job["job_id"], principal=ali))
    assert done["status"] == "done" and done["total_rows"] == 40
    assert {event["userIdentity"]["userName"] for event in done["result"]["events"]} == {"alice"}

    listed = data(ask("GET", "/v1/indexes", principal=ali))["items"]
    assert [(item["name"], item["events"], item["sources"]) for item in listed] == [
        ("prod", 40, ["aws:cloudtrail"])]

    plan = data(ask("POST", "/v1/query/validate", {"query": "alice | stats count()"},
                    principal=ali))
    assert plan["valid"] is True and plan["indexes"] == ["prod"]


def test_masked_fields_are_not_returned_offered_or_searchable(real, ask, person):
    mia = person("mia", indexes=["prod"], masked_fields=["sourceIPAddress"])
    events = data(ask("POST", "/v1/query", {"query": "*", "limit": 5}, principal=mia))["events"]
    assert events and all("sourceIPAddress" not in event for event in events)

    fields = data(ask("GET", "/v1/indexes/prod/fields", principal=mia))
    assert "sourceIPAddress" not in [item["name"] for item in fields["fields"]]
    assert "eventName" in [item["name"] for item in fields["fields"]]

    offered = data(ask("POST", "/v1/query/suggest", {"query": "so"}, principal=mia))
    assert "sourceIPAddress" not in [item["text"] for item in offered["items"]]

    header_line = body_text(ask("POST", "/v1/query/export", {"query": "*", "limit": 3},
                                principal=mia)).splitlines()[0]
    assert "sourceIPAddress" not in header_line and "eventName" in header_line

    audited(real)                                  # forget what was recorded so far
    before = len(real.engine.calls)
    values = ask("POST", "/v1/query/suggest", {"query": "sourceIPAddress="}, principal=mia)
    assert values.status == 200 and data(values)["items"] == []
    assert len(real.engine.calls) == before
    assert audited(real) == []                     # typing a field name is not a denied query

    refused = ask("POST", "/v1/query", {"query": "sourceIPAddress=198.51.100.1"}, principal=mia)
    assert refused.status == 403
    assert data(refused)["error"]["code"] == "masked_field"
    assert ("access.denied", "denied") in audited(real)


def test_the_cached_catalogue_of_one_scope_is_not_served_to_another(real, ask, person):
    root = person("root", "admin")
    ali = person("ali", indexes=["prod"], restriction_filter="userIdentity.userName=alice")
    mia = person("mia", indexes=["prod"], masked_fields=["sourceIPAddress"])
    full = data(ask("GET", "/v1/indexes/prod/fields", principal=root))
    assert full["sample"] == 120 and full["cached"] is False
    assert data(ask("GET", "/v1/indexes/prod/fields", principal=root))["cached"] is True
    restricted = data(ask("GET", "/v1/indexes/prod/fields", principal=ali))
    assert restricted["cached"] is False and restricted["sample"] == 40
    masked = data(ask("GET", "/v1/indexes/prod/fields", principal=mia))
    assert masked["cached"] is False
    assert "sourceIPAddress" not in [item["name"] for item in masked["fields"]]
    assert "sourceIPAddress" in [item["name"] for item in full["fields"]]


def test_builtin_indexes_follow_their_permission(ask, person):
    root, pat = person("root", "admin"), person("pat", indexes=["prod"])
    shown = data(ask("GET", "/v1/indexes", principal=root))["items"]
    assert [(item["name"], item["builtin"], item["events"]) for item in shown] == [
        ("prod", False, 120), ("secret", False, 10), ("_audit", True, 1)]
    assert [item["name"] for item in data(ask("GET", "/v1/indexes", principal=pat))["items"]] == [
        "prod"]
    assert ask("GET", "/v1/indexes/_audit", principal=pat).status == 403
    fields = data(ask("GET", "/v1/indexes/_audit/fields", principal=root))
    assert fields["sample"] == 1 and "action" in [item["name"] for item in fields["fields"]]
    values = data(ask("POST", "/v1/query/suggest", {"query": "_index="}, principal=pat))
    assert [item["text"] for item in values["items"]] == ["prod"]


def test_a_query_is_recorded_once_and_parse_only_calls_not_at_all(real, ask, person):
    pat = person("pat", indexes=["prod"])
    audited(real)
    ask("POST", "/v1/query", {"query": "ConsoleLogin"}, principal=pat)
    assert audited(real) == [("query.run", "success")]
    ask("POST", "/v1/query/validate", {"query": "ConsoleLogin | stats count()"}, principal=pat)
    ask("POST", "/v1/query/suggest", {"query": "x | st"}, principal=pat)
    ask("GET", "/v1/query/history", principal=pat)
    assert audited(real) == []


def test_saved_queries_and_history_on_the_real_store(ask, person):
    pat, sam = person("pat", indexes=["prod"]), person("sam", indexes=["prod"])
    saved = data(ask("POST", "/v1/saved-queries", {"name": "Logins", "query": "ConsoleLogin",
                                                   "sharing": "workspace"}, principal=pat))
    assert data(ask("GET", "/v1/saved-queries/%s" % saved["id"], principal=sam))["name"] == \
        "Logins"
    assert ask("DELETE", "/v1/saved-queries/%s" % saved["id"], principal=sam).status == 403
    ask("POST", "/v1/query", {"query": "ConsoleLogin"}, principal=pat)
    assert [item["query"] for item in data(ask("GET", "/v1/query/history",
                                               principal=pat))["items"]] == ["ConsoleLogin"]
    assert data(ask("GET", "/v1/query/history", principal=sam))["items"] == []


# --------------------------------------------------------------------------- round two


def test_an_empty_query_is_every_event_the_caller_may_read(real, ask, person):
    # `app.query` itself refuses empty text; the routes send it the language's `*`.
    pat, root = person("pat", indexes=["prod"]), person("root", "admin")
    for text in ("", "  "):
        mine = data(ask("POST", "/v1/query", {"query": text, "limit": 1000}, principal=pat))
        assert len(mine["events"]) == 120
        assert {event["_index"] for event in mine["events"]} == {"prod"}
    everything = data(ask("POST", "/v1/query", {"query": "", "limit": 1000}, principal=root))
    assert len(everything["events"]) == 130
    assert data(ask("POST", "/v1/query/histogram", {"query": "", "start": "-2h"},
                    principal=pat))["total"] == 120
    lines = body_text(ask("POST", "/v1/query/export", {"query": "", "format": "jsonl"},
                          principal=pat)).splitlines()
    assert len(lines) == 120
    job = data(ask("POST", "/v1/query/jobs", {"query": ""}, principal=pat))
    assert real.services["queryapi"].jobs.wait(job["job_id"])
    done = data(ask("GET", "/v1/query/jobs/%s" % job["job_id"], principal=pat))
    assert done["status"] == "done" and done["total_rows"] == 120 and done["more"] is False


def test_index_in_the_body_goes_through_the_callers_scope(real, ask, person):
    pat, root = person("pat", indexes=["prod"]), person("root", "admin")
    urls = ["/v1/query", "/v1/query/validate", "/v1/query/suggest", "/v1/query/histogram",
            "/v1/query/export", "/v1/query/jobs"]
    audited(real)
    for url in urls:
        refused = ask("POST", url, {"query": "ConsoleLogin", "index": "secret"}, principal=pat)
        assert refused.status == 403, url
        assert data(refused)["error"]["index"] == "secret"
    assert ("query.run", "success") not in audited(real)
    own = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "index": "prod",
                                         "limit": 1000}, principal=pat))
    assert len(own["events"]) == 24
    # A pattern selects among what the caller may read, as it does in the query text.
    by_pattern = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "index": "sec*"},
                          principal=pat))
    assert by_pattern["events"] == []
    both = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "index": ["prod", "secret"],
                                          "limit": 1000}, principal=root))
    assert len(both["events"]) == 26
    one = data(ask("POST", "/v1/query", {"query": "ConsoleLogin", "index": "secret"},
                   principal=root))
    assert [event["_id"] for event in one["events"]] == ["secret-0000", "secret-0005"]
    # The server reports the indexes it read; the body's `index` shows there like any other.
    assert one["meta"]["indexes"] == ["secret"] and both["meta"]["indexes"] == ["prod", "secret"]
    # A restriction filter holds whichever way the index is named.
    ali = person("ali", indexes=["prod"], restriction_filter="userIdentity.userName=alice")
    kept = data(ask("POST", "/v1/query", {"query": "", "index": "prod", "limit": 1000},
                    principal=ali))
    assert len(kept["events"]) == 40


def test_an_unknown_field_is_refused_before_anything_is_recorded(real, ask, person):
    pat = person("pat", indexes=["prod"])
    audited(real)
    for url in ("/v1/query", "/v1/query/validate", "/v1/query/suggest", "/v1/query/histogram",
                "/v1/query/export", "/v1/query/jobs"):
        refused = ask("POST", url, {"query": "*", "indices": "prod"}, principal=pat)
        assert refused.status == 400 and data(refused)["error"]["field"] == "indices", url
    assert audited(real) == []
    assert data(ask("GET", "/v1/query/jobs", principal=pat))["items"] == []


@pytest.fixture
def small(tmp_path):
    """A server that returns at most 50 events a query."""
    app = build(tmp_path / "small", query_max_limit=50)
    yield app
    shut(app)


def test_the_servers_limit_cuts_a_result_and_the_api_says_so(small):
    root = member(small, "root", "admin")

    def send(url, body):
        return call(small, small.router, "POST", url, body, principal=root)

    found = data(send("/v1/query", {"query": "_index=prod", "limit": 80}))
    assert len(found["events"]) == 50 and found["meta"]["more"] is True
    assert found["meta"]["matched"] == 120
    assert found["meta"]["notes"] == [
        "Only the first 50 events are shown; narrow the time range or add a filter.",
        "`limit` was lowered from 80 to 50, the most one query may return."]
    fits = data(send("/v1/query", {"query": "_index=secret", "limit": 80}))
    assert len(fits["events"]) == 10 and fits["meta"]["more"] is False

    # A plain filter is exported page by page, so the limit for one query does not cut it.
    paged = send("/v1/query/export", {"query": "_index=prod", "format": "jsonl"})
    assert header(paged, "X-Trailgrep-More") == "false"
    assert len(body_text(paged).splitlines()) == 120
    # A query with stages runs once: its events stop at what one query returns.
    staged = send("/v1/query/export", {"query": "_index=prod | where bytes >= 0",
                                       "format": "jsonl"})
    assert header(staged, "X-Trailgrep-More") == "true"
    assert header(staged, "X-Trailgrep-Note") == ("Only the first 50 events are in the file; "
                                               "narrow the time range or add a filter.")
    assert len(body_text(staged).splitlines()) == 50

    jobs = small.services["queryapi"].jobs
    job = data(send("/v1/query/jobs", {"query": "_index=prod", "limit": 100}))
    assert jobs.wait(job["job_id"])
    done = data(call(small, small.router, "GET", "/v1/query/jobs/%s" % job["job_id"],
                     principal=root))
    assert done["total_rows"] == 50 and done["more"] is True
    assert done["result"]["meta"]["more"] is True
    assert "first 50 events" in done["result"]["meta"]["notes"][-1]
    # Cut into slices of its time range, every slice fits under the limit: nothing is lost.
    sliced = data(send("/v1/query/jobs", {"query": "_index=prod", "start": "-2h", "end": "now"}))
    assert jobs.wait(sliced["job_id"])
    whole = data(call(small, small.router, "GET", "/v1/query/jobs/%s" % sliced["job_id"],
                      principal=root))
    assert whole["total_rows"] == 120 and whole["more"] is False

    chart = data(send("/v1/query/histogram", {"query": "_index=prod", "start": "all"}))
    assert chart["total"] == 120 and chart["more"] is False


def kinds_of(calls):
    return ["aggregation" if body.get("aggs") else "rows" if body.get("size", 10) else "count"
            for _, body, _, _ in calls]


@pytest.mark.parametrize("profile", ["full", "lean"])
def test_what_a_suggestion_costs_a_caller_with_a_restriction_filter(tmp_path, profile):
    """The suggester sends only filter text the engine answers alone, so its own part is
    one search. The role's restriction filter is added by the server: an exact match
    (`=`) costs nothing more; a `field:word` filter on a `lean` index costs what it costs
    that caller in any query, one list of values."""
    app = build(tmp_path / profile, profile=profile)
    try:
        exact = member(app, "ali", restriction_filter="userIdentity.userName=alice")
        token = member(app, "tok", restriction_filter="userIdentity.userName:alice")
        for who, extra in ((exact, 0), (token, 1 if profile == "lean" else 0)):
            for text in ("eventName=", "eventName=con", "_index=prod status=500 eventName=",
                         "ev", "sourceIPAddress=198.51"):
                before = len(app.engine.calls)
                response = call(app, app.router, "POST", "/v1/query/suggest",
                                {"query": text, "start": "-3h"}, principal=who)
                assert response.status == 200
                kinds = kinds_of(app.engine.calls[before:])
                where = "%s, %s, %r: %s" % (profile, who.username, text, kinds)
                assert len([kind for kind in kinds if kind != "count"]) <= 1 + extra, where
                assert kinds.count("count") <= 2 + 2 * extra, where
                items = data(response)["items"]
                assert items, where
        values = data(call(app, app.router, "POST", "/v1/query/suggest",
                           {"query": "userIdentity.userName="}, principal=token))
        assert [item["text"] for item in values["items"]] == ["alice"]
    finally:
        shut(app)


# --------------------------------------------------------------------------- validate

VALIDATED = [
    "eventName:ConsoleLogin | stats count() by sourceIPAddress",
    "_index=prod | stats count() by eventName",
    "_index=prod status>=500 | stats count()",
    "_index=prod | sort bytes | head 3",
    "alice",
    "* | stats count()",
    "_index=secret | stats count()",
    "_index=_audit action=x | stats count()",
    "_index=nope x",
    "sourceIPAddress=198.51.100.1 | stats count()",
]


def test_validate_gives_each_caller_the_plan_their_query_follows(real, ask, person):
    real.store.create("roles", {"name": "bob-in-secret", "permissions": PERMISSIONS,
                                "indexes": ["secret"],
                                "restriction_filter": "userIdentity.userName=bob"})
    callers = [person("root", "admin"), person("pat", indexes=["prod"]),
               person("ali", indexes=["prod"], restriction_filter="userIdentity.userName=alice"),
               person("mia", indexes=["prod"], masked_fields=["sourceIPAddress"]),
               # Two roles that restrict two indexes in different ways.
               person("duo", "bob-in-secret", indexes=["prod"],
                      restriction_filter="userIdentity.userName=alice")]
    seen = set()
    for who in callers:
        for query in VALIDATED:
            said = ask("POST", "/v1/query/validate", {"query": query, "start": "all"},
                       principal=who)
            ran = ask("POST", "/v1/query", {"query": query, "start": "all"}, principal=who)
            where = (who.username, query, data(said), data(ran).get("meta"))
            assert said.status == ran.status, where
            if ran.status != 200:
                assert data(said)["error"] == data(ran)["error"], where
                seen.add((who.username, data(ran)["error"]["code"]))
                continue
            plan, meta = data(said)["plan"], data(ran)["meta"]
            assert plan["pushdown"] is meta["pushdown"], where
            assert plan["exact"] is meta["exact"], where
            assert plan["plan"] == ("engine" if meta["pushdown"] else
                                    "rows" if "|" in query else "events"), where
            seen.add((who.username, plan["plan"]))
            if who.username == "duo" and query == "* | stats count()":
                assert plan["plan"] == "rows" and plan["pushdown"] is False
                assert any("run in memory" in note for note in plan["notes"]), plan
    # Every kind of answer was met: engine, rows, events, a refusal and an unknown index.
    assert {("root", "engine"), ("root", "rows"), ("root", "events"), ("duo", "rows"),
            ("mia", "masked_field"), ("root", "unknown_index")} <= seen, sorted(seen)


def test_validate_reads_no_event_and_records_nothing(real, ask, person):
    ali = person("ali", indexes=["prod"], restriction_filter="userIdentity.userName=alice")
    audited(real)
    before = len(real.engine.calls)
    plan = data(ask("POST", "/v1/query/validate",
                    {"query": "ConsoleLogin | stats count() by eventName", "start": "all"},
                    principal=ali))["plan"]
    asked = real.engine.calls[before:]
    assert plan["engine_queries"] >= 1 and asked
    assert all(call[0] != "search" or call[2].get("size") == 0 for call in asked), asked
    assert audited(real) == []
