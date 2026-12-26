"""The data scope on queries, through `App.handle`: allowed indexes, the restriction
filter, masked fields, the built-in indexes, usage and audit records.

The query route here is a small stand-in registered by the test; the scoping under test
is `App.query`, which every real route and tool calls.
"""

import pytest
from server_testlib import (PASSWORD, Client, audit_events, error_code, error_message,
                            make_app, stamp)

from trailgrep.auth import Principal
from trailgrep.query import Result

TEAM_A = {"name": "team-a", "permissions": ["query:run"],
          "data_scope": {"indexes": ["ma*"], "restriction_filter": "team=a",
                         "masked_fields": ["user.email"]}}


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"),
                       limit=body.get("limit", 100))
    return {"columns": result.columns, "rows": result.rows, "events": result.events,
            "meta": result.meta}


@pytest.fixture
def search(app, admin):
    """`search(client, "text")` -> the response of the stand-in query route."""
    app.router.post("/v1/query", run_query, permission="query:run")

    def send(client, text, **more):
        return client.post("/v1/query", dict(query=text, **more))
    return send


@pytest.fixture
def ann(app, admin, member):
    """A user whose only role reads `ma*`, rows of team a, without `user.email`."""
    made = admin.post("/v1/roles", TEAM_A)
    assert made.status == 201, made.data()
    return member("ann@example.com", "team-a")


def test_an_admin_sees_every_row_and_every_field(admin, search):
    found = search(admin, "hello").json_body()
    assert len(found["events"]) == 7  # six in main, one in other
    assert {event["team"] for event in found["events"]} == {"a", "b"}
    assert all("email" in event["user"] for event in found["events"])


def test_a_scoped_user_sees_only_allowed_rows_without_the_masked_field(ann, search):
    response = search(ann, "hello")
    assert response.status == 200
    events = response.json_body()["events"]
    assert sorted(event["msg"] for event in events) == ["hello 0", "hello 2", "hello 4"]
    assert {event["team"] for event in events} == {"a"}
    for event in events:
        assert "email" not in event["user"]
        assert event["user"]["name"].startswith("user")
    assert "example.com" not in response.data().decode("utf-8")


def test_the_restriction_also_applies_to_aggregations(ann, admin, search):
    assert search(ann, "msg:hello | stats count() by team").json_body()["rows"] == [["a", 3]]
    assert search(admin, "_index=main msg:hello | stats count() by team").json_body()[
        "rows"] == [["a", 3], ["b", 3]]


@pytest.mark.parametrize("text", [
    "user.email=*",
    "user.email=u0@example.com",
    "hello | stats count() by user.email",
    "hello | fields user.email",
    "hello | sort user.email",
    "user.*=zed",
])
def test_naming_the_masked_field_is_refused_in_plain_words(app, ann, search, text):
    refused = search(ann, text)
    assert refused.status == 403
    assert error_code(refused) == "masked_field"
    message = error_message(refused)
    assert message.startswith("Your role hides the field user.")
    assert "Remove it from the query." in message
    assert "Traceback" not in message
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert denied[-1]["outcome"] == "denied"
    assert denied[-1]["detail"]["query"] == text
    assert "masked field" in denied[-1]["detail"]["reason"]


def test_a_free_text_term_cannot_probe_the_masked_field(ann, admin, search):
    assert len(search(admin, "u0@example.com").json_body()["events"]) == 1
    probed = search(ann, "u0@example.com").json_body()
    assert probed["events"] == []
    assert probed["meta"]["matched"] == 0
    assert probed["meta"]["scanned"] == 0  # the count must not say a hidden match exists
    assert probed["meta"]["notes"] == [
        "free-text terms were matched against the fields your role can see"]


def test_an_index_outside_the_scope_is_refused(app, ann, search):
    refused = search(ann, "_index=other hello")
    assert refused.status == 403
    assert error_message(refused) == "Your role cannot read the index other."
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert denied[-1]["detail"]["reason"] == "index is outside the data scope"
    assert denied[-1]["actor"]["name"] == "ann@example.com"


def test_a_pattern_selects_only_what_the_caller_may_read(ann, search):
    found = search(ann, "_index=* hello").json_body()
    assert sorted(event["msg"] for event in found["events"]) == ["hello 0", "hello 2",
                                                                 "hello 4"]


def test_an_unknown_index_is_a_400_for_someone_who_could_read_it(admin, search):
    missing = search(admin, "_index=nope hello")
    assert missing.status == 400
    assert error_code(missing) == "unknown_index"


def test_built_in_indexes_need_their_permission(app, admin, ann, member, search):
    app.engine.add("audit", [{"_time": stamp(5), "action": "rule.update",
                              "outcome": "success", "actor": {"id": "usr_x"}}])
    refused = search(ann, "_index=_audit *")
    assert refused.status == 403
    assert "audit:read" in error_message(refused)
    analyst = member("ed@example.com", "analyst")
    assert search(analyst, "_index=_audit *").status == 403
    allowed = search(admin, "_index=_audit *")
    assert allowed.status == 200
    assert [event["action"] for event in allowed.json_body()["events"]] == ["rule.update"]


def test_the_detections_index_is_not_searchable_with_a_limited_data_scope(app, admin, member,
                                                                         search):
    """A detection carries text and sample events from any index, so only a caller who
    may read every index, unfiltered and unmasked, may search `_detections`. Everyone
    else reads alerts through the alert list, which applies their scope alert by alert."""
    app.engine.add("detections", [{"_time": stamp(5), "rule_id": "r1",
                                   "title": "Key made by bob@example.com"}])
    analyst = member("ed@example.com", "analyst")
    assert search(analyst, "_index=_detections *").status == 200
    for name, scope in (("some-indexes", {"indexes": ["ma*"]}),
                        ("filtered", {"indexes": ["*"], "restriction_filter": "team=a"}),
                        ("masked", {"indexes": ["*"], "masked_fields": ["user.email"]})):
        role = dict(scope, name=name, permissions=["query:run", "alerts:read"])
        assert admin.post("/v1/roles", role).status == 201
        refused = search(member("%s@example.com" % name, name), "_index=_detections *")
        assert refused.status == 403, name
        assert "alert list" in error_message(refused)
        assert "bob@example.com" not in refused.data().decode("utf-8")


def test_a_default_search_never_includes_the_built_in_indexes(app, admin, search):
    app.engine.add("audit", [{"_time": stamp(5), "msg": "hello audit"}])
    found = search(admin, "hello").json_body()
    assert len(found["events"]) == 7
    assert "hello audit" not in [event["msg"] for event in found["events"]]
    assert search(admin, "_index=audit hello").status == 400


def test_roles_that_scope_indexes_differently_are_merged_per_index(app, admin, ann, member,
                                                                    search):
    made = admin.post("/v1/roles", {"name": "others", "permissions": ["query:run"],
                                    "indexes": ["other"]})
    assert made.status == 201
    bo = member("bo@example.com", "team-a", "others")
    found = search(bo, "hello").json_body()
    by_msg = {event["msg"]: event for event in found["events"]}
    assert sorted(by_msg) == ["hello 0", "hello 2", "hello 4", "hello other"]
    assert "email" not in by_msg["hello 0"]["user"]            # main: masked
    assert by_msg["hello other"]["user"]["email"] == "zed@example.com"  # other: not masked
    assert search(bo, "hello | stats count() by team").json_body()["rows"] == [["a", 4]]
    assert search(bo, "u0@example.com").json_body()["events"] == []
    assert len(search(bo, "zed@example.com").json_body()["events"]) == 1


def test_a_role_without_indexes_reads_nothing(admin, member, search):
    made = admin.post("/v1/roles", {"name": "nothing", "permissions": ["query:run"]})
    assert made.status == 201
    cy = member("cy@example.com", "nothing")
    assert search(cy, "hello").json_body()["events"] == []
    assert search(cy, "_index=main hello").status == 403


def test_the_route_permission_is_checked_before_the_query(app, member, search):
    shipper = member("di@example.com", "ingest")
    refused = search(shipper, "hello")
    assert refused.status == 403
    assert "query:run" in error_message(refused)


def test_me_shows_the_data_scope(ann):
    scope = ann.get("/v1/me").json_body()["data_scope"]
    assert scope["indexes"] == ["ma*"]
    assert scope["restriction_filter"] == "team=a"
    assert scope["masked_fields"] == ["user.email"]


def test_a_changed_role_applies_to_the_next_request(admin, ann, search):
    assert len(search(ann, "msg:hello").json_body()["events"]) == 3
    changed = admin.put("/v1/roles/team-a", {
        "permissions": ["query:run"], "indexes": ["ma*"], "restriction_filter": "team=b"})
    assert changed.status == 200
    events = search(ann, "msg:hello").json_body()["events"]
    assert {event["team"] for event in events} == {"b"}
    assert all("email" in event["user"] for event in events)  # the mask was removed


def test_the_system_principal_is_not_scoped(app):
    result = app.query(Principal.system(), "hello")
    assert len(result.events) == 7
    assert result.events[0]["user"]["email"]


def test_queries_are_counted_and_audited(app, ann, search):
    search(ann, "msg:hello")
    search(ann, "msg:hello | stats count()")
    rows = {row["actor"]: row for row in app.store.usage(group_by=("actor",))}
    assert rows[ann.user_id]["queries_run"] == 2
    assert rows[ann.user_id]["events_scanned"] == 3
    runs = [event for event in audit_events(app) if event["action"] == "query.run"]
    assert [event["detail"]["query"] for event in runs] == ["msg:hello",
                                                           "msg:hello | stats count()"]
    assert runs[0]["detail"]["source"] == "app"
    assert runs[0]["detail"]["matched"] == 3
    assert runs[0]["actor"]["name"] == "ann@example.com"
    assert app.drain_usage()[0]["metric"] == "queries_run"


def test_an_api_key_query_is_recorded_with_the_source_api(app, admin, search):
    key = admin.post("/v1/api-keys", {"name": "ci"}).json_body()["key"]
    assert search(Client(app, key=key), "msg:hello").status == 200
    runs = [event for event in audit_events(app) if event["action"] == "query.run"]
    assert runs[-1]["detail"]["source"] == "api"
    assert runs[-1]["actor"]["type"] == "api_key"


@pytest.mark.parametrize("body, field", [
    ({"query": "hello", "start": "last tuesday-ish"}, "start"),
    ({"query": "hello", "limit": -1}, "limit"),
    ({"query": "hello", "start": "-1h", "end": "-2h"}, "start"),
])
def test_bad_arguments_are_400_with_the_field(admin, search, body, field):
    refused = admin.post("/v1/query", body)
    assert refused.status == 400
    assert refused.json_body()["error"]["field"] == field


def test_a_query_that_does_not_parse_is_400_invalid_query(admin, search):
    for text in ("", "a=("):
        refused = search(admin, text)
        assert refused.status == 400 and error_code(refused) == "invalid_query"


def test_a_time_range_limits_the_rows(admin, search):
    found = search(admin, "_index=main hello", start="-3m", end="now").json_body()
    assert sorted(event["msg"] for event in found["events"]) == ["hello 0", "hello 1",
                                                                 "hello 2"]


def test_the_executor_is_injectable_and_gets_the_scope(tmp_path):
    calls = []

    def fake_execute(query, engine, start, end, **options):
        calls.append((query, options))
        return Result(events=[{"_time": stamp(1), "team": "a",
                               "user": {"name": "n", "email": "n@example.com"}}])

    app = make_app(tmp_path, execute=fake_execute)
    try:
        app.store.create("roles", {"name": "team-a", "permissions": ["query:run"],
                                   "indexes": ["ma*"], "restriction_filter": "team=a",
                                   "masked_fields": ["user.email"]})
        user = app.auth.create_user("ann@example.com", PASSWORD, roles=["team-a"])
        ann = Principal("user", user_id=user.id, username="ann@example.com")

        result = app.query(ann, "msg:hello", limit=5, max_scan=77)
        query, options = calls[-1]
        assert options["allowed_indexes"] == ["main"]
        assert options["restrict"] is not None
        assert options["limit"] == 5 and options["max_scan"] == 77
        assert query.indexes == ("main",)
        assert result.events == [{"_time": stamp(1), "team": "a", "user": {"name": "n"}}]

        app.query(Principal.system(), "msg:hello")
        query, options = calls[-1]
        assert options["restrict"] is None
        assert options["allowed_indexes"] == ["main", "other"]
    finally:
        app.close()


def test_limits_are_capped_for_callers_but_not_for_the_system(tmp_path):
    seen = []

    def fake_execute(query, engine, start, end, **options):
        seen.append(options)
        return Result(events=[])

    app = make_app(tmp_path, execute=fake_execute,
                   config={"query_max_limit": 50, "query_max_scan": 1000,
                           "query_max_scan_limit": 2000})
    try:
        user = app.auth.create_user("ed@example.com", PASSWORD, roles=["analyst"])
        ed = Principal("user", user_id=user.id, username="ed@example.com")
        app.query(ed, "msg:hello", limit=9999, max_scan=999999)
        assert seen[-1]["limit"] == 50 and seen[-1]["max_scan"] == 2000
        app.query(ed, "msg:hello")
        assert seen[-1]["max_scan"] == 1000
        app.query(Principal.system(), "msg:hello", limit=9999, max_scan=999999)
        assert seen[-1]["limit"] == 9999 and seen[-1]["max_scan"] == 999999
    finally:
        app.close()


def test_a_removed_user_cannot_query(app, admin, member):
    ann = member("ann@example.com", "analyst")
    principal = Principal("user", user_id=ann.user_id, username="ann@example.com")
    assert len(app.query(principal, "msg:hello").events) == 7
    assert admin.delete("/v1/users/%s" % ann.user_id).status == 200
    with pytest.raises(Exception) as caught:
        app.query(principal, "msg:hello")
    assert getattr(caught.value, "status", None) == 403


def test_a_named_field_search_also_drops_the_masked_field(ann, search):
    response = search(ann, "msg:hello")
    found = response.json_body()
    assert [event["msg"] for event in found["events"]] == ["hello 0", "hello 2", "hello 4"]
    assert all("email" not in event["user"] for event in found["events"])
    assert found["meta"]["notes"] == []  # no free text, so the engine ran it directly
    assert "example.com" not in response.data().decode("utf-8")


def test_head_and_limit_hold_for_a_free_text_search_under_a_mask(ann, search):
    newest = search(ann, "hello | head 2").json_body()
    assert [event["msg"] for event in newest["events"]] == ["hello 0", "hello 2"]
    assert all("email" not in event["user"] for event in newest["events"])
    one = search(ann, "hello", limit=1).json_body()
    assert [event["msg"] for event in one["events"]] == ["hello 0"]
    assert search(ann, "hello | stats count() by team").json_body()["rows"] == [["a", 3]]


def test_a_subquery_is_scoped_like_the_query_around_it(ann, admin, search):
    text = ("let n = toscalar({{ _index=main msg:hello | stats count() }}); "
            "_index=main msg:hello | eval total = $n | head 1")
    assert search(ann, text).json_body()["events"][0]["total"] == 3  # team a only
    assert search(admin, text).json_body()["events"][0]["total"] == 6

    outside = search(ann, "let n = toscalar({{ _index=other msg:hello | stats count() }}); "
                          "msg:hello | eval total = $n")
    assert outside.status == 403
    assert error_message(outside) == "Your role cannot read the index other."

    for hidden in ("let e = {{ msg:hello | fields user.email }}; msg:hello",
                   "msg:hello | join type=left {{ msg:hello | fields msg, user.email }} on msg"):
        refused = search(ann, hidden)
        assert refused.status == 403 and error_code(refused) == "masked_field"


def test_free_text_with_a_subquery_under_a_mask_is_refused_with_advice(ann, search):
    names = "let names = {{ msg:hello | fields user.name }}; "
    refused = search(ann, names + "hello user.name in $names")
    assert refused.status == 400
    assert error_code(refused) == "scope_conflict"
    assert "Name the field to search" in error_message(refused)
    named = search(ann, names + "msg:hello user.name in $names")
    assert named.status == 200
    assert len(named.json_body()["events"]) == 3
