"""Events whose deletion is pending are hidden by `App.query` itself, so every reader
that goes through it leaves them out: a search, a dashboard panel, an entity page, a rule
backtest, and the server's own system queries. The real server app runs on the fake
engine; nothing opens a socket."""

import calendar
import time

import pytest

from trailgrep import lifecycle
from trailgrep.api import ApiError
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle.guard import wrap
from trailgrep.query import parse
from trailgrep.server import scoped
from trailgrep.server.app import App

NOW = calendar.timegm((2026, 12, 24, 12, 0, 0))
USERS = ["alice", "bob", "carol"]
URL = "/v1/indexes/main/deletions"
ALICE = "userIdentity.userName=alice"
ENV = {"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"}


def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def make_events(tag="main", count=30):
    """One event a minute going back from a minute ago; a third for each user."""
    events = []
    for number in range(count):
        who = USERS[number % len(USERS)]
        address = "198.51.100.%d" % (number % 4 + 1)
        events.append({
            "_time": stamp(NOW - 60 - number * 60), "_id": "%s-%04d" % (tag, number),
            "_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
            "userIdentity": {"arn": "arn:aws:iam::111122223333:user/%s" % who,
                             "userName": who},
            "requestParameters": {"userName": "deploy-bot"}, "sourceIPAddress": address,
            "ecs": {"user": {"name": who}, "source": {"ip": address},
                    "event": {"action": "CreateAccessKey", "outcome": "success"}}})
    return events


def build(folder, engine, logs=None, **options):
    return App({"data_dir": str(folder)}, engine=engine, clock=lambda: float(NOW),
               log=(logs.append if logs is not None else (lambda message: None)),
               auth_overrides={"password_iterations": 1000}, env=dict(ENV), **options)


@pytest.fixture
def real(tmp_path):
    engine = FakeEngine()
    engine.create_index("main")
    engine.add("main", make_events())
    logs = []
    app = build(tmp_path / "data", engine, logs)
    app.test_logs = logs
    yield app
    app.close()


@pytest.fixture
def person(real):
    def make(username, *roles, **custom):
        names = list(roles)
        if custom:
            body = {"name": "role-%s" % username, "indexes": custom.pop("indexes", ["main"]),
                    "permissions": custom.pop("permissions", ["query:run", "indexes:read"])}
            body.update(custom)
            real.store.create("roles", body)
            names.append(body["name"])
        record = real.auth.create_user(username, roles=names)
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def admin(person):
    return person("root", "admin")


def ask(app, who, method, url, body=None, status=200):
    response = call(app, app.router, method, url, body, principal=who)
    assert response.status == status, response.json_body()
    return response.json_body()


def delete(app, who, query=ALICE):
    preview = ask(app, who, "POST", URL, {"query": query, "dry_run": True})
    made = ask(app, who, "POST", URL, {"query": query, "reason": "Erasure request 7",
                                       "confirm": preview["count"]}, status=201)
    assert made["state"] == "pending"
    return made


def users(app, who, text="_index=main"):
    """The user names in the events `who` gets for a query, through `App.query`."""
    found = app.query(who, text, None, None, limit=1000)
    return sorted(set(event["userIdentity"]["userName"] if "userIdentity" in event
                      else event["_id"] for event in found.events or []))


def counted(app, who, text="_index=main"):
    found = app.query(who, text + " | stats count() as n", None, None)
    return found.rows[0][0]


# -- every reader -------------------------------------------------------------------------

def test_the_app_says_that_it_hides_them_so_the_query_endpoints_do_not(real, admin):
    assert real.applies_pending_exclusions is True
    delete(real, admin)
    # The wrapper of the query endpoints passes the query through, and the answer is the
    # same: the events are left out once, by the app.
    assert wrap(real).query(admin, "_index=main | stats count() as n", None, None).rows == [[20]]
    assert counted(real, admin) == 20
    assert len(real.engine.events("main")) == 30          # the engine still holds them


def test_a_panel_an_entity_page_and_a_backtest_do_not_see_deleted_events(real, admin):
    panel = {"dashboard": {"name": "keys", "panels": [{
        "title": "Calls", "chart": "table",
        "query": "_index=main | stats count() as n by userIdentity.userName"}]},
        "start": "-1d", "refresh": True}
    rule = {"id": "test.key-created", "name": "Key created", "severity": "high",
            "status": "active", "query": "_type=aws:cloudtrail eventName=CreateAccessKey",
            "window": "5m", "every": "1m", "group_by": ["userIdentity.userName"],
            "sinks": [], "alert": {"title": "Key created by {{ userIdentity.userName }}"}}
    ask(real, admin, "POST", "/v1/rules", rule, status=201)
    span = {"start": stamp(NOW - 3600), "end": stamp(NOW)}

    def rows():
        found = ask(real, admin, "POST", "/v1/dashboards/preview", panel)["panels"][0]
        assert found["status"] == "ok", found
        return found["data"]["rows"]

    def page():
        return ask(real, admin, "GET", "/v1/entities/user/alice")

    def backtest():
        found = ask(real, admin, "POST", "/v1/rules/test.key-created/backtest", span)
        return found["events_read"], sorted(
            item["group"]["userIdentity.userName"] for item in found["groups"])

    assert rows() == [["alice", 10], ["bob", 10], ["carol", 10]]
    assert page()["events"] == 10
    assert backtest() == (30, ["alice", "bob", "carol"])

    delete(real, admin)
    assert rows() == [["bob", 10], ["carol", 10]]
    assert page()["events"] == 0 and page()["events_7d"] == 0
    assert backtest() == (20, ["bob", "carol"])
    timeline = ask(real, admin, "GET", "/v1/entities/user/alice/timeline")
    assert timeline["items"] == [] and timeline["total"] == 0


def test_the_servers_own_queries_and_every_role_leave_them_out(real, admin, person):
    system = Principal.system()
    analyst = person("ann", "analyst")
    filtered = person("fay", restriction_filter="eventName=CreateAccessKey")
    everyone = (system, admin, analyst, filtered)
    for who in everyone:
        assert users(real, who) == USERS
    delete(real, admin)
    for who in everyone:
        assert users(real, who) == ["bob", "carol"]
        assert users(real, who, "_index=main %s" % ALICE) == []
        assert users(real, who, "_index=main alice") == []
        assert counted(real, who) == 20
        # A subquery reads the same indexes and leaves the same events out.
        inner = ("_index=main userIdentity.userName in {{ _index=main | stats count() "
                 "by userIdentity.userName }}")
        assert users(real, who, inner) == ["bob", "carol"]


# -- masks ---------------------------------------------------------------------------------

def test_a_deletion_on_a_hidden_field_is_decided_by_the_engine_not_the_masked_event(
        real, admin, person):
    """`max` may not see `userIdentity.userName`. A free-text search by max is checked
    again against the event as max sees it; the filter of a deletion is not, or a filter
    with a `not` on the hidden field would match every masked event."""
    masked = person("max", masked_fields=["userIdentity.userName"])
    delete(real, admin, "eventName=CreateAccessKey not userIdentity.userName=bob")

    def ids(text):
        found = real.query(masked, text, None, None, limit=1000)
        assert all("userName" not in event.get("userIdentity", {}) for event in found.events)
        return found

    kept = ids("_index=main CreateAccessKey")             # free text: run in memory
    assert len(kept.events) == 10
    assert all("user/bob" in event["userIdentity"]["arn"] for event in kept.events)
    assert "free-text terms were matched against the fields your role can see" \
        in kept.meta["notes"]
    # What max wrote is still checked against what max may see: `alice` is in the ARN of
    # deleted events only, and `bob` in the ARN of the ones that are left.
    assert ids("_index=main alice").events == []
    assert len(ids("_index=main bob").events) == 10
    assert counted(real, masked, "_index=main eventName=CreateAccessKey") == 10
    # The filter of the deletion names the hidden field; max is not refused for it.
    with pytest.raises(ApiError) as refused:
        real.query(masked, "_index=main userIdentity.userName=bob", None, None)
    assert refused.value.code == "masked_field"


# -- indexes that must be read apart ---------------------------------------------------------

@pytest.fixture
def two(real, admin):
    """`other` holds events that match the filter of a deletion made in `main`."""
    real.engine.create_index("other")
    real.engine.add("other", make_events("other", 6))
    delete(real, admin)
    assert lifecycle.exclusion_groups(["main", "other"], app=real)[0] == (["other"], [])
    return real


def test_a_filter_that_matches_live_events_elsewhere_reads_the_indexes_apart(two, admin):
    found = two.query(admin, "*", None, None, limit=1000)
    names = sorted(event["_id"] for event in found.events)
    assert len(names) == 20 + 6
    assert [name for name in names if name.startswith("other")] == [
        "other-%04d" % number for number in range(6)]
    assert scoped.APART_NOTE in found.meta["notes"]
    assert sorted(found.meta["indexes"]) == ["main", "other"]
    table = two.query(admin, "* | stats count() as n by userIdentity.userName | sort "
                             "userIdentity.userName", None, None)
    assert table.rows == [["alice", 2], ["bob", 12], ["carol", 12]]   # alice: `other` only
    assert scoped.APART_NOTE in table.meta["notes"] and not table.meta["partial"]
    # One index named: one list of filters, answered by the engine as usual.
    assert counted(two, admin, "_index=main") == 20 and counted(two, admin, "_index=other") == 6
    assert scoped.APART_NOTE not in two.query(admin, "_index=main", None, None).meta["notes"]


def test_a_scan_that_stops_at_its_budget_while_read_apart_says_so(two, admin):
    found = two.query(admin, "* | stats count() as n", None, None, max_scan=5)
    assert found.meta["partial"] is True and found.meta["exact"] is False
    note = [text for text in found.meta["notes"] if "scan limit" in text][0]
    assert "read apart while events are being deleted" in note and "name one index" in note


def test_a_subquery_over_indexes_that_must_be_read_apart_is_refused_with_the_fix(two, admin):
    text = "userIdentity.userName in {{ * | stats count() by userIdentity.userName }}"
    with pytest.raises(ApiError) as refused:
        two.query(admin, text, None, None)
    assert (refused.value.status, refused.value.code) == (400, "deletion_pending")
    assert "_index=<name> (main, other)" in refused.value.message
    named = ("_index=main userIdentity.userName in {{ _index=main | stats count() by "
             "userIdentity.userName }}")
    assert users(two, admin, named) == ["bob", "carol"]


# -- failing closed --------------------------------------------------------------------------

def test_a_query_is_not_run_when_the_pending_deletions_cannot_be_read(real, admin, monkeypatch):
    delete(real, admin)

    def broken(names, app=None):
        raise RuntimeError("the list is gone")

    with monkeypatch.context() as patched:
        patched.setattr(lifecycle, "exclusion_groups", broken)
        with pytest.raises(ApiError) as refused:
            real.query(admin, "_index=main", None, None)
    assert (refused.value.status, refused.value.code) == (503, "deletions_unavailable")
    assert any("pending deletions could not be read" in line and "the list is gone" in line
               for line in real.test_logs)
    assert users(real, admin) == ["bob", "carol"]          # and it works again afterwards


@pytest.mark.parametrize("answer", [
    [],                                                   # says nothing about the index
    [(["elsewhere"], [])],                                # speaks of another index
    [(["main"], ["| stats count()"])],                    # a filter that is not a filter
    [(["main"], ["_index=other eventName=x"])],           # a filter that names an index
])
def test_an_answer_that_cannot_be_applied_stops_the_query(real, admin, monkeypatch, answer):
    monkeypatch.setattr(lifecycle, "exclusion_groups", lambda names, app=None: answer)
    with pytest.raises(ApiError) as refused:
        real.query(admin, "_index=main", None, None)
    assert (refused.value.status, refused.value.code) == (503, "deletions_unavailable")


def test_a_server_without_the_lifecycle_service_still_hides_a_stored_deletion(tmp_path):
    engine = FakeEngine()
    engine.create_index("main")
    engine.add("main", make_events())
    first = build(tmp_path / "data", engine)
    try:
        record = first.auth.create_user("root", roles=["admin"])
        delete(first, Principal("user", user_id=record.id, username="root"))
    finally:
        first.close()
    bare = build(tmp_path / "data", engine, route_modules=(), service_modules=())
    try:
        assert "lifecycle" not in bare.services
        assert counted(bare, Principal.system()) == 20
    finally:
        bare.close()


def test_a_server_with_nothing_to_delete_does_not_load_the_service_for_a_query(tmp_path):
    engine = FakeEngine()
    engine.create_index("main")
    engine.add("main", make_events())
    bare = build(tmp_path / "data", engine, route_modules=(), service_modules=())
    try:
        assert counted(bare, Principal.system()) == 30
        assert "lifecycle" not in bare.services
    finally:
        bare.close()


# -- the rewrite on its own ------------------------------------------------------------------

def test_hide_pending_changes_every_query_node_and_nothing_else():
    query = parse("_index=main a=1 b in {{ _index=main c=2 | stats count() by b }} "
                  "| stats count() by b")
    same, apart = scoped.hide_pending(query, None, parse)
    assert same is query and apart == []
    untouched, apart = scoped.hide_pending(query, lambda names: [(list(names), [])], parse)
    assert untouched is query and apart == []
    asked = []

    def pending(names):
        asked.append(list(names))
        return [(list(names), ["gone=1", "gone=2"])]

    changed, apart = scoped.hide_pending(query, pending, parse)
    assert apart == [] and asked == [["main"]]            # one answer for both nodes
    text = lifecycle_text(changed)
    assert text.count("not gone=1") == 2 and text.count("not gone=2") == 2
    assert changed.stages == query.stages and changed.indexes == query.indexes
    # A query that reads nothing is not asked about.
    nothing = parse("_index=%s a=1" % scoped.NO_INDEX)
    assert scoped.hide_pending(nothing, pending, parse)[0] is nothing


def lifecycle_text(query):
    from trailgrep.query import format_query
    return format_query(query)
