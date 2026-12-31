"""The mock API (web/mock_api.py): routing, access control, lists, writes and time shifting.

Handlers are called directly; nothing here opens a socket.
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
if WEB not in sys.path:
    sys.path.insert(0, WEB)

import mock_api  # noqa: E402

NOW = datetime(2026, 12, 27, 9, 30, 0, tzinfo=timezone.utc)  # 2 days 21.5 hours after the anchor

# What the real server answered before it had an administrator, in each of the three
# states (written by web/mockgen/capture.py `first_run`).
with open(os.path.join(WEB, "mock", "_first_run.json"), "r", encoding="utf-8") as _handle:
    FIRST_RUN = json.load(_handle)


def REFUSED(state, code):
    return FIRST_RUN[state]["refused"][code]["body"]


@pytest.fixture()
def api():
    return mock_api.MockApi(os.path.join(WEB, "mock"), now=lambda: NOW)


def call(api, method, path, query=None, body=None, role=None, csrf=True, cookie=""):
    headers = {}
    cookies = [c for c in [cookie, "trailgrep_mock_role=%s" % role if role else ""] if c]
    if cookies:
        headers["Cookie"] = "; ".join(cookies)
    if csrf:
        headers["X-CSRF-Token"] = "mock-csrf-token"
    return api.handle(method, path, query or {}, headers, json.dumps(body).encode("utf-8") if body is not None else b"")


def test_fixture_name_matches_the_javascript_rule():
    assert mock_api.fixture_name("GET", "/v1/connections/{id}/health") == "GET_v1_connections_ID_health.json"
    assert mock_api.fixture_name("DELETE", "/v1/rules/{id}/exceptions/{eid}") == "DELETE_v1_rules_ID_exceptions_EID.json"
    assert mock_api.fixture_name("POST", "/v1/query") == "POST_v1_query.json"


def test_holds_understands_wildcards_and_any_of():
    assert mock_api.holds(["*"], "rules:write")
    assert mock_api.holds(["rules:*"], "rules:write")
    assert not mock_api.holds(["rules:read"], "rules:write")
    assert mock_api.holds(["query:run"], ("indexes:read", "query:run"))
    assert not mock_api.holds([], ("indexes:read", "query:run"))


def test_shift_times_moves_instants_and_keeps_day_buckets_at_midnight():
    delta = timedelta(days=2, hours=21, minutes=30)
    value = {"at": "2026-12-24T11:41:48.661Z", "day": "2026-12-24T00:00:00Z", "month": "2026-12", "file": "x/2026-12-24T11:00:00Z.gz",
             "list": ["2026-12-31T23:00:00Z"], "n": 3, "none": None}
    out = mock_api.shift_times(value, delta, 3)
    assert out == {"at": "2026-12-27T09:11:48.661Z", "day": "2026-12-27T00:00:00Z", "month": "2026-12", "file": "x/2026-12-24T11:00:00Z.gz",
                   "list": ["2027-01-03T20:30:00Z"], "n": 3, "none": None}
    assert mock_api.shift_times({"month": "2026-12"}, timedelta(days=20), 20)["month"] == "2027-01"


def test_events_end_just_before_now(api):
    newest = api.events[0]["_time"]
    assert "2026-12-27T09:00:00.000Z" < newest < "2026-12-27T09:30:00.000Z"
    result = call(api, "POST", "/v1/query", body={"query": "", "start": "-24h", "end": "now"}).json()
    assert result["meta"]["matched"] > 50


def test_me_carries_role_permissions_and_the_mock_switch(api):
    # _me.json is what the real server answered for each role's demo user; the mock adds
    # its role switch and its one CSRF token.
    me = call(api, "GET", "/v1/me").json()
    assert mock_api.holds(me["permissions"], "users:manage") and me["csrf_token"] == "mock-csrf-token"
    assert me["mock"] == {"role": "admin", "roles": ["admin", "analyst", "detection_engineer", "ingest", "reader"]}
    assert [role["name"] for role in me["roles"]] == ["admin"]
    analyst = call(api, "GET", "/v1/me", role="analyst").json()
    assert "alerts:write" in analyst["permissions"] and "rules:write" not in analyst["permissions"]
    assert call(api, "GET", "/v1/me", role="ingest").json()["permissions"] == ["health:read", "ingest:write"]
    assert call(api, "GET", "/v1/me", role="no-such-role").json()["mock"]["role"] == "admin"


def test_home_is_role_aware(api):
    admin = call(api, "GET", "/v1/home").json()
    assert admin["panels"] == ["needs_attention", "getting_started", "ingest", "alerts", "top_entities", "coverage", "month", "recent_activity"]
    assert all(admin[name] is not None for name in admin["panels"])
    assert admin["reasons"] == {}
    analyst = call(api, "GET", "/v1/home", role="analyst").json()
    assert analyst["panels"][0] == "alerts"
    assert "month" not in analyst["panels"] and "month" not in analyst
    ingest = call(api, "GET", "/v1/home", role="ingest").json()
    assert ingest["panels"] == ["connections"]
    assert "alerts" not in ingest and "month" not in ingest


def test_permissions_are_enforced(api):
    denied = call(api, "POST", "/v1/rules", body={"name": "x"}, role="analyst")
    assert denied.status == 403
    assert denied.json()["error"]["code"] == "forbidden"
    assert denied.json()["error"]["needs"] == ["rules:write"]          # flat, as the server writes it
    assert call(api, "GET", "/v1/rules", role="analyst").status == 200
    assert call(api, "POST", "/v1/query", body={"query": ""}, role="ingest").status == 403
    assert call(api, "GET", "/v1/usage", role="analyst").status == 403
    index = api.fixtures[("GET", "/v1/indexes")]["items"][0]["name"]
    assert call(api, "GET", "/v1/indexes/%s/fields" % index, role="analyst").status == 200
    assert call(api, "POST", "/v1/rules/rul_012/promote", body={}, role="analyst").json()["error"]["needs"] == ["rules:promote"]
    # Saved queries are read and written with the dashboard permissions, as on the server.
    assert call(api, "GET", "/v1/saved-queries", role="reader").status == 200
    assert call(api, "POST", "/v1/saved-queries", body={"name": "x"}, role="reader").json()["error"]["needs"] == ["dashboards:write"]


def test_writes_need_the_csrf_header_unless_a_bearer_token_is_used(api):
    refused = call(api, "POST", "/v1/query", body={"query": ""}, csrf=False)
    assert refused.status == 403 and refused.json()["error"]["code"] == "csrf_failed"
    with_key = api.handle("POST", "/v1/query", {}, {"Authorization": "Bearer pk_test"}, b'{"query": ""}')
    assert with_key.status == 200
    assert call(api, "GET", "/v1/alerts", csrf=False).status == 200


def test_a_data_scope_limits_what_a_query_reads(api):
    body = {"query": "_type=okta:system | count", "start": "-7d", "end": "now"}
    assert call(api, "POST", "/v1/query", body=body).json()["rows"] == [[100]]
    # The demo roles read every index, so the reader sees the same events ...
    assert call(api, "POST", "/v1/query", body=body, role="reader").json()["rows"] == [[100]]
    # ... and a role limited to another index sees none of these.
    api.me["reader"]["data_scope"] = {"indexes": ["cloud"], "restriction_filter": None}
    assert call(api, "POST", "/v1/query", body=body, role="reader").json()["rows"] == [[0]]


def test_query_errors_use_the_api_error_shape(api):
    bad = call(api, "POST", "/v1/query", body={"query": "eventName=("})
    assert bad.status == 400
    assert bad.json() == {"error": {"code": "invalid_query", "message": "This group of values is never closed.", "position": 10}}
    assert call(api, "POST", "/v1/query/validate", body={"query": "a | nope"}).json()["error"]["position"] == 4
    assert api.handle("POST", "/v1/query", {}, {"X-CSRF-Token": "mock-csrf-token"}, b"{not json").json()["error"]["code"] == "invalid_json"


def test_query_endpoints(api):
    hist = call(api, "POST", "/v1/query/histogram", body={"query": "svc-backup", "start": "-24h", "end": "now"}).json()
    assert sum(b["count"] for b in hist["buckets"]) == hist["total"] > 0
    suggest = call(api, "POST", "/v1/query/suggest", body={"query": "eventName=Stop", "cursor": 14}).json()
    assert suggest["items"][0]["text"] == "StopLogging"
    export = call(api, "POST", "/v1/query/export", body={"query": "svc-backup | top 2 eventName", "start": "-7d", "end": "now"})
    assert export.header("Content-Type") == "text/csv; charset=utf-8"
    assert export.header("Content-Disposition") == 'attachment; filename="trailgrep-export.csv"'
    assert export.body.decode("utf-8").startswith("eventName,count\n")
    anchor = api.events[40]["_id"]
    context = call(api, "GET", "/v1/query/context", {"event_id": anchor, "fields": "ecs.user.name"}).json()
    assert anchor in [e["_id"] for e in context["events"]]
    assert call(api, "GET", "/v1/query/context", {"event_id": "nope"}).status == 404


def test_query_jobs_run_and_page(api):
    started = call(api, "POST", "/v1/query/jobs", body={"query": "svc-backup", "start": "-7d", "end": "now"})
    assert started.status == 202
    job_id = started.json()["job_id"]
    page = call(api, "GET", "/v1/query/jobs/" + job_id, {"offset": "30", "limit": "10"}).json()
    assert page["status"] == "done" and page["total_rows"] == 35 and len(page["result"]["events"]) == 5
    assert call(api, "DELETE", "/v1/query/jobs/" + job_id).json() == {"cancelled": True, "job_id": job_id}
    assert call(api, "GET", "/v1/query/jobs/" + job_id).status == 404
    # The list of jobs and the history are read, not started: they answer from their fixtures.
    assert call(api, "GET", "/v1/query/jobs").status == 200
    assert isinstance(call(api, "GET", "/v1/query/history").json()["items"], list)


def test_live_tail_is_acted_out(api):
    """The first poll answers the captured events; a poll that carries the cursor says
    nothing new arrived; a query with stages is refused in the server's words."""
    first = call(api, "POST", "/v1/query/tail", body={"query": "_type=aws:cloudtrail", "limit": 50}).json()
    assert len(first["items"]) > 0 and isinstance(first["next"], str)
    later = call(api, "POST", "/v1/query/tail", body={"query": "_type=aws:cloudtrail", "limit": 50, "after": first["next"]}).json()
    assert later["items"] == [] and later["next"] == first["next"] and later["poll_after_ms"] == 2000 and later["lag_ms"] is None
    again = call(api, "POST", "/v1/query/tail", body={"query": "_type=aws:cloudtrail", "after": "latest"}).json()
    assert len(again["items"]) == len(first["items"])
    staged = call(api, "POST", "/v1/query/tail", body={"query": "* | stats count()"})
    assert staged.status == 400
    assert staged.json()["error"]["code"] == "unsupported_query" and staged.json()["error"]["field"] == "query"
    assert call(api, "POST", "/v1/query/tail", body={"query": "*", "after": 7}).json()["error"]["code"] == "invalid_cursor"
    assert call(api, "GET", "/v1/query/tail", {"query": "*"}).status == 405, "the app polls with POST"
    assert call(api, "POST", "/v1/query/tail", body={"query": "*"}, role="reader").status in (200, 403)


def URGENT(api):
    """A status filter with two severities, from an alert the fixture holds, that leaves
    some alerts out."""
    items = api.fixtures[("GET", "/v1/alerts")]["items"]
    first = items[0]
    other = next(a["severity"] for a in items if a["severity"] != first["severity"])
    return {"status": first["status"], "severity": "%s,%s" % (first["severity"], other)}


def test_lists_filter_search_sort_and_page(api):
    everything = call(api, "GET", "/v1/alerts").json()
    count = len(api.fixtures[("GET", "/v1/alerts")]["items"])
    assert count >= 3 and everything["total"] == count and len(everything["items"]) == count and everything["next"] is None
    # Which alerts are open changes with the demo: the filter is one the fixture can answer.
    urgent = call(api, "GET", "/v1/alerts", URGENT(api)).json()
    assert 0 < urgent["total"] < count
    assert all(a["status"] == URGENT(api)["status"] and a["severity"] in URGENT(api)["severity"].split(",") for a in urgent["items"])
    # The response-time filter keeps the alerts whose `sla` carries that flag.
    late = call(api, "GET", "/v1/alerts", {"sla": "breached"}).json()
    assert 0 < late["total"] < count and all(a["sla"]["breached"] for a in late["items"])
    assert all(a["sla"]["at_risk"] for a in call(api, "GET", "/v1/alerts", {"sla": "at_risk"}).json()["items"])
    page = call(api, "GET", "/v1/alerts", {"limit": "2", "offset": "0"}).json()
    assert page["total"] == count and len(page["items"]) == 2 and page["next"] == "2"
    word = max(everything["items"][0]["title"].split(), key=len)
    assert call(api, "GET", "/v1/alerts", {"q": word.upper()}).json()["total"] > 0
    assert call(api, "GET", "/v1/alerts", {"q": "no such words"}).json()["total"] == 0
    names = [r["name"] for r in call(api, "GET", "/v1/rules", {"sort": "name"}).json()["items"]]
    assert names == sorted(names, key=lambda n: n.lower())
    assert call(api, "GET", "/v1/alerts", {"unknown_filter": "x"}).json()["total"] == count


def test_items_resolve_to_their_own_detail(api):
    listed = call(api, "GET", "/v1/alerts").json()["items"]
    alert = call(api, "GET", "/v1/alerts/" + listed[1]["id"]).json()
    assert alert["id"] == listed[1]["id"] and alert["title"] == listed[1]["title"]
    rule_id = call(api, "GET", "/v1/rules").json()["items"][2]["id"]
    rule = call(api, "GET", "/v1/rules/" + rule_id).json()
    assert rule["id"] == rule_id and rule["query"]
    assert call(api, "GET", "/v1/rules/coverage").status == 200            # a literal segment wins over {id}
    connection = call(api, "GET", "/v1/connections").json()["items"][0]["id"]
    health = call(api, "GET", "/v1/connections/%s/health" % connection)     # a sub-resource of a listed item
    assert health.status == 200 and set(health.json()) == set(api.fixtures[("GET", "/v1/connections/{id}/health")])
    missing = call(api, "GET", "/v1/alerts/nope")
    assert missing.status == 404 and missing.json()["error"]["code"] == "not_found"
    assert call(api, "GET", "/v1/connections/nope/health").status == 404


def test_each_compliance_pack_opens_with_its_own_control_list(api):
    path = "/v1/compliance/packs"
    entries = call(api, "GET", path).json()["items"]
    assert len(entries) > 1
    for entry in entries:
        pack = call(api, "GET", path + "/" + entry["id"]).json()
        assert pack["id"] == entry["id"] and pack["framework"] == entry["framework"]
        assert isinstance(pack["controls"], list)
        assert len(pack["controls"]) == pack["control_count"] == entry["controls"]
        assert all(control["id"] and control["title"] for control in pack["controls"])
    assert call(api, "GET", path + "/missing").status == 404
    missing = entries[0]["id"]
    del api.details[path + "/{id}"][missing]
    assert call(api, "GET", path + "/" + missing).status == 404


def test_writes_change_memory_only(api):
    created = call(api, "POST", "/v1/rules", body={"name": "My rule", "severity": "low"})
    assert created.status == 201
    rule_id = created.json()["id"]
    assert call(api, "GET", "/v1/rules", {"q": "my rule"}).json()["total"] == 1
    assert call(api, "GET", "/v1/rules/" + rule_id).json()["name"] == "My rule"
    updated = call(api, "PUT", "/v1/rules/" + rule_id, body={"name": "Renamed", "severity": "high"}).json()
    assert updated["name"] == "Renamed" and updated["severity"] == "high"
    assert call(api, "DELETE", "/v1/rules/" + rule_id).json() == {"deleted": True, "id": rule_id}
    assert call(api, "GET", "/v1/rules/" + rule_id).status == 404
    fresh = mock_api.MockApi(os.path.join(WEB, "mock"), now=lambda: NOW)
    assert call(fresh, "GET", "/v1/rules").json()["total"] == len(fresh.fixtures[("GET", "/v1/rules")]["items"])


def test_alert_acknowledge_and_actions(api):
    urgent = {"status": "open"}
    before = call(api, "GET", "/v1/alerts", urgent).json()
    assert before["total"] > 0, "the demo leaves some alerts open"
    acked = call(api, "PATCH", "/v1/alerts/" + before["items"][0]["id"], body={"status": "acknowledged", "assignee": "dana@example.com"}).json()
    assert acked["status"] == "acknowledged" and acked["acknowledged_at"] == "2026-12-27T09:30:00Z"
    assert call(api, "GET", "/v1/alerts", urgent).json()["total"] == before["total"] - 1
    connection = call(api, "GET", "/v1/connections").json()["items"][0]["id"]
    assert call(api, "POST", "/v1/connections/%s/pause" % connection, body={}).json()["status"] == "paused"
    assert call(api, "GET", "/v1/connections", {"status": "paused"}).json()["total"] == 1
    assert call(api, "POST", "/v1/connections/%s/resume" % connection, body={}).json()["status"] == "healthy"
    assert call(api, "POST", "/v1/rules/rul_012/promote", body={}).status in (200, 404)


def test_name_keyed_collections_refuse_duplicates(api):
    assert call(api, "POST", "/v1/lookup-tables", body={"name": "vip_users"}).status == 201
    again = call(api, "POST", "/v1/lookup-tables", body={"name": "vip_users"})
    assert again.status == 409 and again.json()["error"]["field"] == "name"
    assert call(api, "POST", "/v1/lookup-tables", body={}).status == 400
    assert call(api, "GET", "/v1/lookup-tables/vip_users").json()["name"] == "vip_users"


def test_entities_open_for_any_value(api):
    known = call(api, "GET", "/v1/entities/user/svc-backup").json()
    assert (known["kind"], known["value"]) == ("user", "svc-backup")
    timeline = call(api, "GET", "/v1/entities/ip/203.0.113.66/timeline").json()
    assert timeline["total"] == len(timeline["items"]) > 10
    assert all(set(item) == {"time", "source_type", "action", "outcome", "summary", "event_id", "index"} for item in timeline["items"])


def test_sign_out_sign_in_and_first_run(api):
    # The codes and the request fields are the real server's (src/trailgrep/api/routes/auth.py).
    out = call(api, "POST", "/v1/auth/logout", body={})
    assert out.header("Set-Cookie").startswith("trailgrep_mock_signed_out=1")
    locked = call(api, "GET", "/v1/me", cookie="trailgrep_mock_signed_out=1")
    assert locked.status == 401 and locked.json()["error"]["code"] == "unauthenticated"
    assert call(api, "GET", "/v1/auth/status", cookie="trailgrep_mock_signed_out=1").json()["setup_required"] is False
    wrong = call(api, "POST", "/v1/auth/login", body={"username": "dana@example.com", "password": "wrong"})
    assert wrong.status == 401 and wrong.json()["error"]["code"] == "unauthenticated"
    assert call(api, "POST", "/v1/auth/login", body={"username": "", "password": "x"}).json()["error"]["field"] == "username"
    good = call(api, "POST", "/v1/auth/login", body={"username": "dana@example.com", "password": "correct horse battery"})
    assert good.status == 200 and "Max-Age=0" in good.header("Set-Cookie")
    assert call(api, "POST", "/v1/auth/login", body={"email": "dana@example.com", "password": "correct horse battery"}).status == 200
    sso = api.handle("GET", "/v1/auth/oidc/start")
    assert sso.status == 302 and sso.header("Location") == "/"

    first = mock_api.MockApi(os.path.join(WEB, "mock"), now=lambda: NOW, first_run=True)
    assert first.handle("GET", "/v1/me").status == 401
    assert first.handle("GET", "/v1/auth/status").json()["setup_required"] is True
    assert call(first, "POST", "/v1/auth/login", body={"username": "a@example.com", "password": "x"}).status == 401
    status = first.handle("GET", "/v1/auth/status").json()
    assert status["setup"] == {"required": True, "needs_bootstrap_key": False, "local_only": True, "allowed_from_this_address": True}
    # The refusals are the real server's answers, word for word (web/mock/_first_run.json).
    short = call(first, "POST", "/v1/auth/setup", body={"username": "ada@example.com", "name": "Ada", "email": "ada@example.com", "password": "short"})
    assert short.status == 400 and short.json() == REFUSED("local", "weak_password")
    assert "12 characters" in short.json()["error"]["message"]
    same = call(first, "POST", "/v1/auth/setup", body={"username": "ada@example.com", "password": "ada@example.com"})
    assert same.status == 400 and same.json() == REFUSED("local", "weak_password_is_username")
    taken = call(first, "POST", "/v1/auth/setup", body={"username": FIRST_RUN["key"]["service_account"], "password": "a long passphrase"})
    assert taken.status == 409 and taken.json()["error"]["code"] == "username_taken" and taken.json()["error"]["field"] == "username"
    done = call(first, "POST", "/v1/auth/setup", body={"username": "ada@example.com", "name": "Ada", "email": "ada@example.com", "password": "a long passphrase", "workspace": "Ada Corp"})
    assert done.status == 201 and done.json()["user"]["email"] == "ada@example.com" and done.json()["workspace"]["name"] == "Ada Corp"
    assert done.json()["demo_data"]["loaded"] is False, "the server loads no demo data during setup"
    assert first.handle("GET", "/v1/me").status == 200
    after = first.handle("GET", "/v1/auth/status").json()
    assert after["setup_required"] is False and after["setup"]["required"] is False
    again = call(first, "POST", "/v1/auth/setup", body={"username": "b@example.com", "password": "another long one"})
    assert again.status == 409 and again.json() == REFUSED("local", "setup_done")


def test_first_run_asks_for_the_admin_key_when_the_server_has_one():
    first = mock_api.MockApi(os.path.join(WEB, "mock"), now=lambda: NOW, first_run="key")
    status = first.handle("GET", "/v1/auth/status").json()
    assert status["setup_required"] is True
    assert status["setup"] == {"required": True, "needs_bootstrap_key": True, "local_only": False, "allowed_from_this_address": True}
    body = {"username": "ada@example.com", "email": "ada@example.com", "password": "a long passphrase"}
    none = call(first, "POST", "/v1/auth/setup", body=body)
    assert none.status == 403 and none.json() == REFUSED("key", "bootstrap_key_required")
    wrong = call(first, "POST", "/v1/auth/setup", body=dict(body, bootstrap_key="tgk_ffffffffffffffffffffffffffffffff"))
    assert wrong.status == 403 and wrong.json() == REFUSED("key", "bootstrap_key_invalid")
    assert first.handle("GET", "/v1/me").status == 401, "a refused setup signs nobody in"
    # The key is looked at before anything else, so a weak password with no key is told about the key.
    assert call(first, "POST", "/v1/auth/setup", body=dict(body, password="short")).json()["error"]["code"] == "bootstrap_key_required"
    right = call(first, "POST", "/v1/auth/setup", body=dict(body, bootstrap_key=FIRST_RUN["key"]["bootstrap_key"]))
    assert right.status == 201 and right.json()["user"]["username"] == "ada@example.com"
    assert first.handle("GET", "/v1/me").status == 200


def test_first_run_from_another_machine_is_refused_without_a_key():
    first = mock_api.MockApi(os.path.join(WEB, "mock"), now=lambda: NOW, first_run="remote")
    status = first.handle("GET", "/v1/auth/status").json()
    assert status["setup"] == {"required": True, "needs_bootstrap_key": False, "local_only": True, "allowed_from_this_address": False}
    refused = call(first, "POST", "/v1/auth/setup", body={"username": "ada@example.com", "password": "a long passphrase"})
    assert refused.status == 403 and refused.json() == REFUSED("remote", "setup_not_local")
    assert first.handle("GET", "/v1/auth/status").json()["setup_required"] is True
    assert first.handle("GET", "/v1/me").status == 401


def test_unknown_paths_and_methods(api):
    assert call(api, "GET", "/v1/nope").json()["error"]["code"] == "not_found"
    wrong = call(api, "PUT", "/v1/me", body={})
    assert wrong.status == 405 and wrong.json()["error"]["code"] == "method_not_allowed"
    assert call(api, "GET", "/v1/alerts/").status == 200
