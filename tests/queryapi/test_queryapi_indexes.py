"""/v1/indexes: list, create, read, change retention, delete, and the field catalogue."""

import pytest
from queryapi_testlib import NOW, data, header, make_events, stamp

from trailgrep.api.testing import FakeApp
from trailgrep.engine import INDEX_PREFIX, EngineError, engine_index_id
from trailgrep.engine.fake import FakeEngine

VIEW_KEYS = ["builtin", "created_at", "description", "earliest_at", "events", "latest_at",
             "legal_hold", "name", "pending_deletion_events", "profile", "retention_applied",
             "retention_applied_at", "retention_days", "retention_engine_days", "size_bytes",
             "sources"]
NO_HOLD = {"on": False, "reason": None, "reference": None, "by": None, "at": None,
           "until": None}


class DescribingEngine(FakeEngine):
    """A fake engine with the two optional methods the Quickwit client has or may get."""

    def __init__(self):
        FakeEngine.__init__(self)
        self.described = []

    def describe(self, name):
        self.described.append(name)
        if name == "broken":
            raise EngineError("describe failed", status=500)
        return {"index_id": engine_index_id(name), "num_published_docs": len(self.events(name)),
                "size_published_splits": 2048, "min_timestamp": NOW - 7200,
                "max_timestamp": NOW - 1}



@pytest.fixture
def describing(clock):
    made = FakeApp(now=clock, engine=DescribingEngine())
    made.engine.add("prod", make_events())
    yield made
    found = made.services.get("queryapi")
    if found is not None:
        found.stop()


def names(response):
    return [item["name"] for item in data(response)["items"]]


# --------------------------------------------------------------------------- list, get


def test_list_shows_every_index_with_its_numbers(api):
    response = api("GET", "/v1/indexes")
    assert response.status == 200
    found = data(response)
    assert found["next"] is None and found["total"] == 2
    assert [item["name"] for item in found["items"]] == ["prod", "secret"]
    prod = found["items"][0]
    assert sorted(prod) == VIEW_KEYS
    # Nobody set a retention period for prod here, so there is nothing to have applied.
    assert prod == {"name": "prod", "builtin": False, "profile": "full", "retention_days": None,
                    "retention_engine_days": None, "retention_applied": None,
                    "retention_applied_at": None,
                    "legal_hold": NO_HOLD, "description": None, "created_at": None,
                    "events": 120, "pending_deletion_events": 0, "size_bytes": None,
                    "earliest_at": stamp(NOW - 1 - 119 * 60), "latest_at": stamp(NOW - 1),
                    "sources": ["aws:cloudtrail"]}
    assert found["items"][1]["events"] == 10


@pytest.mark.parametrize("fixture, method, url, body", [
    ("GET_v1_indexes_NAME", "GET", "/v1/indexes/prod", None),
    ("POST_v1_indexes", "POST", "/v1/indexes", {"name": "eu-main", "retention_days": 90}),
    ("PATCH_v1_indexes_NAME", "PATCH", "/v1/indexes/prod", {"retention_days": 90,
                                                            "confirm": "prod"}),
    ("DELETE_v1_indexes_NAME", "DELETE", "/v1/indexes/prod", None),
])
def test_answers_have_the_keys_of_the_web_fixtures(api, fixture, method, url, body):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock", fixture + ".json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    found = data(api(method, url, body))
    assert set(wanted) <= set(found)
    listed = data(api("GET", "/v1/indexes"))
    assert sorted(listed) == ["items", "next", "total"]
    if listed["items"]:
        assert set(json.load(io.open(os.path.join(os.path.dirname(path), "GET_v1_indexes.json"),
                                     encoding="utf-8"))["items"][0]) <= set(listed["items"][0])


def test_sources_are_the_source_types_most_frequent_first(api, app, clock):
    app.engine.add("prod", [{"_time": stamp(NOW - 30 - n), "_type": "okta:system",
                             "_id": "okta-%d" % n} for n in range(3)])
    app.engine.add("prod", [{"_time": stamp(NOW - 40), "_type": "github:audit", "_id": "gh-1"}])
    assert data(api("GET", "/v1/indexes/prod"))["sources"] == [
        "aws:cloudtrail", "okta:system", "github:audit"]
    # Kept for five minutes: a second read asks the engine nothing more about sources.
    app.engine.add("prod", [{"_time": stamp(NOW - 50), "_type": "custom:json", "_id": "c-1"}])
    spied = []
    real = app.query

    def spy(request, text, *args, **kwargs):
        spied.append(text)
        return real(request, text, *args, **kwargs)
    app.query = spy
    assert "custom:json" not in data(api("GET", "/v1/indexes/prod"))["sources"]
    assert not [text for text in spied if "_type" in text]
    clock.advance(301)
    assert "custom:json" in data(api("GET", "/v1/indexes/prod"))["sources"]
    assert [text for text in spied if "_type" in text] == ["_index=prod | top 20 _type"]


def test_a_caller_who_may_list_but_not_search_gets_no_numbers_and_costs_no_query(api, app, user):
    lister = user("lee", permissions=["indexes:read"])
    hides_type = user("moe", permissions=["indexes:read", "query:run"], masked_fields=["_type"])
    seen = []
    real = app.query

    def spy(request, text, *args, **kwargs):
        seen.append(text)
        return real(request, text, *args, **kwargs)
    app.query = spy
    found = data(api("GET", "/v1/indexes/prod", principal=lister))
    assert found["name"] == "prod" and found["profile"] == "full"
    assert found["events"] is None and found["latest_at"] is None and found["sources"] == []
    assert seen == []
    masked = data(api("GET", "/v1/indexes/prod", principal=hides_type))
    assert masked["events"] == 120 and masked["sources"] == []
    assert not [text for text in seen if "_type" in text]


def test_sources_are_remembered_for_each_data_scope(api, app, user):
    app.engine.add("prod", [{"_time": stamp(NOW - 30), "_type": "okta:system", "_id": "okta-1"}])
    seen = []
    real = app.query

    def spy(request, text, *args, **kwargs):
        seen.append(text)
        return real(request, text, *args, **kwargs)
    app.query = spy
    wide = user("ann", permissions=["indexes:read", "query:run"])
    narrow = user("pat", permissions=["indexes:read", "query:run"], indexes=["prod"])
    for principal in (wide, narrow, wide, narrow):
        api("GET", "/v1/indexes/prod", principal=principal)
    assert len([text for text in seen if "_type" in text]) == 2      # one for each scope


def test_get_one_index(api, app):
    app.engine.create_index("cold", profile="lean")
    found = data(api("GET", "/v1/indexes/cold"))
    assert found["name"] == "cold" and found["profile"] == "lean"
    assert found["events"] == 0 and found["earliest_at"] is None and found["latest_at"] is None
    assert found["sources"] == []
    assert api("GET", "/v1/indexes/nope").status == 404
    assert api("GET", "/v1/indexes/Not%20A%20Name").status in (403, 404)


def test_stats_come_from_the_engine_when_it_can_describe_an_index(api, describing, router):
    from trailgrep.api.testing import call
    before = len(describing.engine.calls)
    found = data(call(describing, router, "GET", "/v1/indexes/prod"))
    assert found["events"] == 120 and found["size_bytes"] == 2048
    assert found["earliest_at"] == stamp(NOW - 7200) and found["latest_at"] == stamp(NOW - 1)
    assert found["sources"] == ["aws:cloudtrail"]
    assert len(describing.engine.calls) == before + 1      # one search: the source types
    assert describing.engine.described == ["prod"]
    call(describing, router, "GET", "/v1/indexes/prod")
    assert len(describing.engine.calls) == before + 1      # and none the second time


def test_one_index_that_cannot_be_described_does_not_break_the_list(describing, router):
    from trailgrep.api.testing import call
    describing.engine.add("broken", make_events(3, index_tag="broken"))
    found = data(call(describing, router, "GET", "/v1/indexes"))
    by_name = dict((item["name"], item) for item in found["items"])
    assert sorted(by_name) == ["broken", "prod"]
    assert by_name["broken"]["events"] is None and by_name["broken"]["size_bytes"] is None
    assert by_name["prod"]["events"] == 120
    assert any("broken" in line for line in describing.logs)


def test_builtin_indexes_are_listed_under_their_query_names(api, app):
    app.engine.add("audit", [{"_time": stamp(NOW - 5), "_type": "trailgrep:audit", "action": "x"}])
    found = data(api("GET", "/v1/indexes"))
    assert [(item["name"], item["builtin"]) for item in found["items"]] == [
        ("prod", False), ("secret", False), ("_audit", True)]
    assert data(api("GET", "/v1/indexes/_audit"))["name"] == "_audit"
    assert data(api("GET", "/v1/indexes/audit"))["name"] == "_audit"


def test_reading_needs_indexes_read_and_shows_only_the_callers_scope(api, app, user):
    app.engine.add("audit", [{"_time": stamp(NOW - 5), "_type": "trailgrep:audit", "action": "x"}])
    assert api("GET", "/v1/indexes", principal=user("pusher", "ingest")).status == 403
    assert api("GET", "/v1/indexes/prod", principal=user("runner", permissions=["query:run"])
               ).status == 403
    scoped = user("pat", permissions=["indexes:read", "query:run"], indexes=["prod"])
    assert names(api("GET", "/v1/indexes", principal=scoped)) == ["prod"]
    assert api("GET", "/v1/indexes/prod", principal=scoped).status == 200
    for hidden in ("secret", "nope", "_audit"):
        response = api("GET", "/v1/indexes/%s" % hidden, principal=scoped)
        assert response.status == 403, hidden      # the same whether or not it exists
    auditor = user("aud", permissions=["indexes:read", "audit:read"], indexes=[])
    assert names(api("GET", "/v1/indexes", principal=auditor)) == ["_audit"]
    assert names(api("GET", "/v1/indexes", principal=user("ann", "analyst"))) == ["prod",
                                                                                 "secret"]


# --------------------------------------------------------------------------- create


def test_create_an_index_with_a_profile_and_retention(api, app):
    response = api("POST", "/v1/indexes", {"name": "cold", "profile": "compact",
                                           "retention_days": 30, "description": "old logs"})
    assert response.status == 201
    assert header(response, "Location") == "/v1/indexes/cold"
    found = data(response)
    assert sorted(found) == VIEW_KEYS
    assert (found["name"], found["profile"], found["retention_days"], found["description"]) == (
        "cold", "compact", 30, "old logs")
    assert found["builtin"] is False and found["events"] == 0 and found["created_at"]
    assert app.engine.index_exists("cold")
    assert app.engine.index_caps("cold").profile == "compact"
    assert app.store.get("indexes", "cold").body["retention_days"] == 30
    assert data(api("GET", "/v1/indexes/cold")) == found
    assert "cold" in names(api("GET", "/v1/indexes"))


def test_profile_defaults_to_lean_and_retention_to_for_ever(api, app):
    # lean is the profile of a new index; the list price is the same for every profile
    # (docs/spec/pricing.md).
    found = data(api("POST", "/v1/indexes", {"name": "plain"}))
    assert found["profile"] == "lean" and found["retention_days"] is None
    for profile in ("full", "lean", "compact", "slim"):
        made = data(api("POST", "/v1/indexes", {"name": "p-%s" % profile, "profile": profile}))
        assert made["profile"] == profile


def test_create_a_slim_index(api, app):
    # slim: value columns for the normalized `ecs.*` fields only (event-model.md section 7).
    response = api("POST", "/v1/indexes", {"name": "bulk", "profile": "slim",
                                           "retention_days": 365})
    assert response.status == 201
    found = data(response)
    assert sorted(found) == VIEW_KEYS
    assert (found["name"], found["profile"], found["retention_days"]) == ("bulk", "slim", 365)
    caps = app.engine.index_caps("bulk")
    assert (caps.profile, caps.field_tokens, caps.all_positions) == ("slim", False, False)
    assert caps.columns == ("ecs",)
    assert data(api("GET", "/v1/indexes/bulk")) == found
    listed = {item["name"]: item["profile"] for item in data(api("GET", "/v1/indexes"))["items"]}
    assert listed["bulk"] == "slim"
    # An index keeps its profile for life, slim like the others.
    assert api("PATCH", "/v1/indexes/bulk", {"profile": "compact"}).status == 400
    assert app.engine.index_caps("bulk").profile == "slim"


def test_an_unknown_profile_is_refused_with_the_profiles_by_name(api):
    import io
    import json
    import os
    refused = api("POST", "/v1/indexes", {"name": "proxy", "profile": "tiny"})
    assert refused.status == 400
    assert data(refused)["error"] == {
        "code": "invalid_request", "field": "profile",
        "message": "`profile` must be one of full, lean, compact, slim."}
    # The answer the web page tests keep for this refusal is this one.
    path = os.path.join(os.path.dirname(__file__), "..", "web", "payloads", "settings",
                        "error_index_profile.json")
    if os.path.exists(path):
        with io.open(path, encoding="utf-8") as handle:
            assert json.load(handle) == {"status": 400, "body": data(refused)}


def test_the_retention_is_handed_to_the_engine(api, app, monkeypatch):
    seen = {}
    real = app.engine.create_index

    def spy(name, **options):
        seen[name] = options
        return real(name, **options)

    monkeypatch.setattr(app.engine, "create_index", spy)
    api("POST", "/v1/indexes", {"name": "cold", "profile": "lean", "retention_days": 7})
    assert seen == {"cold": {"retention_days": 7, "exist_ok": False, "profile": "lean"}}


@pytest.mark.parametrize("body, status, code, field", [
    ({}, 400, "invalid_request", "name"),
    ({"name": "Bad_Name"}, 400, "invalid_request", "name"),
    ({"name": "1starts-with-digit"}, 400, "invalid_request", "name"),
    ({"name": "x" * 64}, 400, "invalid_request", "name"),
    ({"name": 5}, 400, "invalid_request", "name"),
    ({"name": "ok", "profile": "huge"}, 400, "invalid_request", "profile"),
    ({"name": "ok", "retention_days": 0}, 400, "invalid_request", "retention_days"),
    ({"name": "ok", "retention_days": "30"}, 400, "invalid_request", "retention_days"),
    ({"name": "ok", "retention_days": True}, 400, "invalid_request", "retention_days"),
    ({"name": "ok", "retention_days": 99999}, 400, "invalid_request", "retention_days"),
    ({"name": "ok", "description": 5}, 400, "invalid_request", "description"),
    ({"name": "prod"}, 409, "index_exists", None),
    ({"name": "audit"}, 409, "builtin_index", None),
    ({"name": "usage"}, 409, "builtin_index", None),
    ({"name": "detections"}, 409, "builtin_index", None),
])
def test_create_refusals(api, app, body, status, code, field):
    before = sorted(app.engine.list_indexes())
    response = api("POST", "/v1/indexes", body)
    assert response.status == status
    error = data(response)["error"]
    assert error["code"] == code and error.get("field") == field
    assert sorted(app.engine.list_indexes()) == before


def test_writing_needs_settings_write(api, app, user):
    analyst, admin = user("ann", "analyst"), user("root", "admin")
    for method, url, body in [("POST", "/v1/indexes", {"name": "mine"}),
                              ("PATCH", "/v1/indexes/prod", {"retention_days": 5}),
                              ("DELETE", "/v1/indexes/prod", None)]:
        response = api(method, url, body, principal=analyst)
        assert response.status == 403, (method, url)
    assert app.engine.index_exists("prod") and not app.engine.index_exists("mine")
    assert api("POST", "/v1/indexes", {"name": "mine"}, principal=admin).status == 201
    assert api("PATCH", "/v1/indexes/mine", {"retention_days": 5, "confirm": "mine"},
               principal=admin).status == 200
    assert api("DELETE", "/v1/indexes/mine", principal=admin).status == 200


def test_a_scoped_writer_cannot_touch_an_index_outside_the_scope(api, app, user):
    writer = user("wes", permissions=["settings:write", "indexes:read"], indexes=["team-*"])
    assert api("POST", "/v1/indexes", {"name": "team-a"}, principal=writer).status == 201
    for method, url, body in [("POST", "/v1/indexes", {"name": "other"}),
                              ("PATCH", "/v1/indexes/prod", {"retention_days": 5}),
                              ("DELETE", "/v1/indexes/prod", None),
                              ("DELETE", "/v1/indexes/nope", None)]:
        response = api(method, url, body, principal=writer)
        assert response.status == 403, (method, url)
        assert data(response)["error"]["code"] == "forbidden"
    assert app.engine.index_exists("prod") and not app.engine.index_exists("other")
    assert api("DELETE", "/v1/indexes/team-a", principal=writer).status == 200


# --------------------------------------------------------------------------- patch


def test_patch_changes_retention_and_description(api, app):
    api("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    found = data(api("PATCH", "/v1/indexes/cold", {"retention_days": 90,
                                                   "description": "ninety days"}))
    assert found["retention_days"] == 90 and found["description"] == "ninety days"
    assert app.store.get("indexes", "cold").body["retention_days"] == 90
    # A longer period removes nothing, so it needs no `confirm`. The engine has it.
    assert found["applied"] is True and "notes" not in found
    assert found["retention_engine_days"] == 90 and found["retention_applied"] is True
    assert app.engine.retention("cold") == 90
    forever = data(api("PATCH", "/v1/indexes/cold", {"retention_days": None}))
    assert forever["retention_days"] is None and forever["description"] == "ninety days"
    assert forever["applied"] is True and app.engine.retention("cold") is None
    only_text = data(api("PATCH", "/v1/indexes/cold", {"description": ""}))
    assert only_text["description"] is None and "notes" not in only_text
    assert "applied" not in only_text


def test_an_engine_that_cannot_change_retention_is_said_so(api, app, monkeypatch):
    api("POST", "/v1/indexes", {"name": "cold"})
    monkeypatch.setattr(type(app.engine), "set_retention", None)
    found = data(api("PATCH", "/v1/indexes/cold", {"retention_days": 90, "confirm": "cold"}))
    assert found["retention_days"] == 90 and found["applied"] is False
    assert len(found["notes"]) == 1 and "not enforced" in found["notes"][0]
    assert app.store.get("indexes", "cold").body["retention_pending"] is True


def test_a_shorter_retention_period_needs_the_name_of_the_index(api, app):
    api("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    for body in ({"retention_days": 7}, {"retention_days": 7, "confirm": "yes"},
                 {"retention_days": 7, "confirm": True}):
        response = api("PATCH", "/v1/indexes/cold", body)
        assert response.status == 400, body
        error = data(response)["error"]
        assert error["code"] == "confirm_required" and error["field"] == "confirm"
        assert "30 days" in error["message"] and "cold" in error["message"]
    assert app.engine.retention("cold") == 30
    assert app.store.get("indexes", "cold").body["retention_days"] == 30
    found = data(api("PATCH", "/v1/indexes/cold", {"retention_days": 7, "confirm": "cold"}))
    assert found["retention_days"] == 7 and found["applied"] is True
    assert app.engine.retention("cold") == 7
    # From "keep for ever" any period is shorter.
    api("PATCH", "/v1/indexes/cold", {"retention_days": None})
    assert api("PATCH", "/v1/indexes/cold", {"retention_days": 3650}).status == 400
    assert api("PATCH", "/v1/indexes/cold", {"confirm": "cold"}).status == 400


def test_a_retention_change_is_audited_with_the_old_and_the_new_period(api, app):
    def written():
        events = app.store.drain_audit(10000)
        app.store.ack_audit([event["id"] for event in events])
        return [event for event in events if event["action"].startswith("index.")]
    written()
    # The store writes the audit event with the change of the record: one for a request,
    # with `changed`, `before` and `after`.
    api("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    created = written()
    assert [item["action"] for item in created] == ["index.create"]
    assert created[0]["after"]["retention_days"] == 30
    assert created[0]["after"]["retention_engine_days"] == 30
    api("PATCH", "/v1/indexes/cold", {"retention_days": 7, "confirm": "cold"})
    changed = written()
    assert [item["action"] for item in changed] == ["index.update"]
    record = changed[0]
    assert record["resource"] == {"kind": "indexes", "id": "cold", "name": "cold"}
    assert (record["before"]["retention_days"], record["after"]["retention_days"]) == (30, 7)
    assert "retention_days" in record["changed"]
    assert record["detail"] == {"retention_in_force": 30, "legal_hold": False, "applied": True}
    assert api("DELETE", "/v1/indexes/cold?confirm=cold").status == 200
    assert [item["action"] for item in written()] == ["index.delete"]
    assert [item for item in app.audit_log if item["action"].startswith("index.")] == []


def test_patch_applies_retention_through_the_engine_when_it_can(describing, router):
    from trailgrep.api.testing import call
    found = data(call(describing, router, "PATCH", "/v1/indexes/prod",
                      {"retention_days": 14, "confirm": "prod"}))
    assert found["retention_days"] == 14 and "notes" not in found
    assert found["applied"] is True and found["retention_engine_days"] == 14
    assert found["retention_applied"] is True and found["retention_applied_at"]
    assert describing.engine.retention("prod") == 14
    call(describing, router, "PATCH", "/v1/indexes/prod", {"retention_days": None})
    assert describing.engine.retention("prod") is None


def test_patch_works_for_an_index_made_outside_the_api(api, app):
    assert app.store.find("indexes", "prod") is None
    found = data(api("PATCH", "/v1/indexes/prod", {"retention_days": 400, "confirm": "prod"}))
    assert found["retention_days"] == 400 and found["events"] == 120
    assert data(api("GET", "/v1/indexes/prod"))["retention_days"] == 400


@pytest.mark.parametrize("body, field", [
    ({}, None),
    ({"profile": "lean"}, "profile"),
    ({"name": "renamed"}, "name"),
    ({"legal_hold": True}, "legal_hold"),
    ({"retention_days": 0}, "retention_days"),
    ({"retention_days": 1.5}, "retention_days"),
    ({"description": 5}, "description"),
])
def test_patch_refusals(api, app, body, field):
    response = api("PATCH", "/v1/indexes/prod", body)
    assert response.status == 400
    assert data(response)["error"].get("field") == field
    assert app.store.find("indexes", "prod") is None
    assert api("PATCH", "/v1/indexes/nope", {"retention_days": 5}).status == 404


# --------------------------------------------------------------------------- delete


def test_delete_removes_the_index_its_record_and_its_cached_fields(api, app):
    api("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    app.engine.add("cold", make_events(5, index_tag="cold"))
    assert data(api("GET", "/v1/indexes/cold/fields"))["sample"] == 5
    assert data(api("GET", "/v1/indexes/cold"))["sources"] == ["aws:cloudtrail"]
    response = api("DELETE", "/v1/indexes/cold")
    assert response.status == 200
    assert data(response) == {"deleted": True, "name": "cold"}
    assert not app.engine.index_exists("cold")
    assert app.store.find("indexes", "cold") is None
    assert api("GET", "/v1/indexes/cold").status == 404
    assert api("GET", "/v1/indexes/cold/fields").status == 404
    assert api("DELETE", "/v1/indexes/cold").status == 404
    # A new index of the same name starts with no remembered fields.
    api("POST", "/v1/indexes", {"name": "cold"})
    assert data(api("GET", "/v1/indexes/cold/fields"))["sample"] == 0
    assert data(api("GET", "/v1/indexes/cold"))["sources"] == []


@pytest.mark.parametrize("name", ["_audit", "audit", "_usage", "usage", "_detections",
                                  "detections", INDEX_PREFIX + "audit"])
def test_builtin_indexes_cannot_be_deleted(api, app, name):
    for engine_name in ("audit", "usage", "detections"):
        app.engine.add(engine_name, [{"_time": stamp(NOW - 5), "_type": "trailgrep:x"}])
    response = api("DELETE", "/v1/indexes/%s" % name)
    assert response.status == 409
    assert data(response)["error"]["code"] == "builtin_index"
    assert sorted(app.engine.list_indexes()) == ["audit", "detections", "prod", "secret", "usage"]


def test_builtin_indexes_cannot_be_deleted_even_before_they_exist(api):
    assert api("DELETE", "/v1/indexes/_audit").status == 409


def test_an_index_under_legal_hold_cannot_be_deleted(api, app):
    api("POST", "/v1/indexes", {"name": "held"})
    app.store.patch("indexes", "held", {"legal_hold": True})
    assert data(api("GET", "/v1/indexes/held"))["legal_hold"]["on"] is True
    response = api("DELETE", "/v1/indexes/held")
    assert response.status == 409
    assert data(response)["error"]["code"] == "legal_hold"
    assert app.engine.index_exists("held")
    app.store.patch("indexes", "held", {"legal_hold": False})
    assert api("DELETE", "/v1/indexes/held").status == 200


# --------------------------------------------------------------------------- fields


def test_the_field_catalogue_of_an_index(api, app):
    before = len(app.engine.calls)
    response = api("GET", "/v1/indexes/prod/fields?start=-3h")
    assert response.status == 200
    found = data(response)
    assert len(app.engine.calls) - before == 1
    assert sorted(found) == ["cached", "end", "fields", "generated_at", "index", "matched",
                             "partial", "sample", "sample_limit", "start"]
    assert (found["index"], found["sample_limit"], found["sample"], found["matched"]) == (
        "prod", 1000, 120, 120)
    assert found["start"] == stamp(NOW - 10800) and found["end"] is None
    assert found["generated_at"] == stamp(NOW) and found["cached"] is False
    assert found["partial"] is False
    by_name = dict((item["name"], item) for item in found["fields"])
    assert sorted(by_name) == ["_index", "_type", "bytes", "errorCode", "eventName",
                               "sourceIPAddress", "status", "userIdentity.arn",
                               "userIdentity.userName"]
    assert [item["name"] for item in found["fields"]][:2] == ["_index", "_type"]
    assert by_name["_index"]["top"] == [{"value": "prod", "count": 120}]
    assert by_name["_index"]["description"] == "the index the event was read from"
    assert by_name["_index"]["builtin"] is True and by_name["_type"]["builtin"] is True
    assert by_name["eventName"] == {
        "name": "eventName", "type": "string", "count": 120, "coverage": 1.0,
        "fill_rate": 1.0, "distinct": 5, "builtin": False, "description": None,
        "top": [{"value": "AssumeRole", "count": 24}, {"value": "ConsoleLogin", "count": 24},
                {"value": "CreateAccessKey", "count": 24}, {"value": "GetObject", "count": 24},
                {"value": "PutObject", "count": 24}]}
    assert by_name["status"]["type"] == "number"
    assert by_name["status"]["top"] == [{"value": 200, "count": 108}, {"value": 500, "count": 12}]
    assert by_name["errorCode"]["coverage"] == 0.5 and by_name["errorCode"]["count"] == 60
    assert by_name["bytes"]["distinct"] == 120
    assert len(by_name["bytes"]["top"]) == 10
    assert by_name["userIdentity.userName"]["top"][0] == {"value": "alice", "count": 40}


def test_the_field_catalogue_has_the_shape_of_the_web_fixture(api):
    import io
    import json
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock",
                        "GET_v1_indexes_NAME_fields.json")
    if not os.path.exists(path):
        pytest.skip("no web fixture in this tree")
    with io.open(path, encoding="utf-8") as handle:
        wanted = json.load(handle)
    # Ask with the bounds the fixture was made with: it shows the ones it was given.
    bounds = "".join("&%s=%s" % (name, value) for name, value in (("start", "-7d"), ("end", "now"))
                     if wanted[name] is not None)
    found = data(api("GET", "/v1/indexes/prod/fields?top=8" + bounds))
    assert set(wanted) <= set(found)
    for name in wanted:
        assert type(found[name]) is type(wanted[name]), name
    assert set(wanted["fields"][0]) <= set(found["fields"][0])
    assert found["fields"][0]["name"] == wanted["fields"][0]["name"] == "_index"


def test_top_and_meta_shape_the_catalogue_without_another_search(api, app):
    eight = data(api("GET", "/v1/indexes/prod/fields?top=8"))
    by_name = dict((item["name"], item) for item in eight["fields"])
    assert len(by_name["bytes"]["top"]) == 8 and "_time" not in by_name
    before = len(app.engine.calls)
    more = data(api("GET", "/v1/indexes/prod/fields?top=25&meta=true"))
    assert more["cached"] is True and len(app.engine.calls) == before
    by_name = dict((item["name"], item) for item in more["fields"])
    assert len(by_name["bytes"]["top"]) == 25
    assert by_name["_time"]["type"] == "timestamp" and "_id" in by_name
    assert [item["name"] for item in more["fields"]][:3] == ["_time", "_index", "_type"]
    assert api("GET", "/v1/indexes/prod/fields?top=26").status == 200          # the most kept
    assert api("GET", "/v1/indexes/prod/fields?top=-1").status == 400
    assert api("GET", "/v1/indexes/prod/fields?top=many").status == 400


def test_the_sample_is_the_newest_events_of_the_range(api):
    found = data(api("GET", "/v1/indexes/prod/fields?sample=20"))
    assert found["sample_limit"] == 20 and found["sample"] == 20 and found["matched"] == 120
    by_name = dict((item["name"], item) for item in found["fields"])
    assert by_name["errorCode"]["count"] == 10
    assert by_name["bytes"]["top"][0] == {"value": 0, "count": 1}
    ranged = data(api("GET", "/v1/indexes/prod/fields?start=-30m&end=-10m"))
    assert ranged["sample"] == 20 and ranged["end"] == stamp(NOW - 600)


def test_the_catalogue_is_cached_for_a_short_time(api, app, clock):
    url = "/v1/indexes/prod/fields?start=-3h"
    assert data(api("GET", url))["cached"] is False
    before = len(app.engine.calls)
    again = data(api("GET", url))
    assert again["cached"] is True and len(app.engine.calls) == before
    assert data(api("GET", url + "&refresh=true"))["cached"] is False
    assert len(app.engine.calls) == before + 1
    clock.advance(61)
    stale = data(api("GET", url))
    assert stale["cached"] is False and stale["generated_at"] == stamp(NOW + 61)


def test_field_catalogue_refusals(api, app, user):
    assert api("GET", "/v1/indexes/nope/fields").status == 404
    assert api("GET", "/v1/indexes/prod/fields?sample=0").status == 400
    assert api("GET", "/v1/indexes/prod/fields?start=whenever").status == 400
    assert api("GET", "/v1/indexes/prod/fields?start=now&end=-1h").status == 400
    assert data(api("GET", "/v1/indexes/prod/fields?sample=999999"))["sample_limit"] == 10000
    reader = user("rae", permissions=["indexes:read"])          # may list, may not search
    assert api("GET", "/v1/indexes/prod/fields", principal=reader).status == 403
    scoped = user("pat", permissions=["query:run"], indexes=["prod"])
    assert api("GET", "/v1/indexes/prod/fields", principal=scoped).status == 200
    before = len(app.engine.calls)
    for hidden in ("secret", "nope"):
        response = api("GET", "/v1/indexes/%s/fields" % hidden, principal=scoped)
        assert response.status == 403, hidden
    assert len(app.engine.calls) == before
