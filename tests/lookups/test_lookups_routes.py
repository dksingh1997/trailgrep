"""The lookup table routes: /v1/lookup-tables."""

import json

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import lookups as routes
from trailgrep.api.services import load_services
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.lookups import service as lookups_service

from lookups_testlib import ASSETS, ASSETS_V2, USERS, Clock, FakeTransport, csv_reply

CSV = {"Content-Type": "text/csv"}
NDJSON = {"Content-Type": "application/x-ndjson"}
JSON = {"Content-Type": "application/json"}
BUILTIN = 6


@pytest.fixture
def app(tmp_path):
    app = FakeApp(tmp_path, now=Clock())
    app.transport = FakeTransport(csv_reply(ASSETS, etag='"v1"'), csv_reply(ASSETS_V2))
    app.config["lookups_transport"] = app.transport
    routes.register(app.router)
    app.services["lookups"] = lookups_service.create(app)
    yield app
    app.store.close()


def _principal(app, name, role):
    user = app.auth.create_user(name, roles=[role])
    return Principal("user", user_id=user.id, username=name)


def _put(app, name="assets", body=ASSETS, query="", headers=None, **kwargs):
    return call(app, None, "PUT", "/v1/lookup-tables/%s%s" % (name, query), body=body,
                headers=headers or CSV, **kwargs)


def _error(response):
    return response.json_body()["error"]


def _header(response, name):
    found = [value for key, value in response.headers if key.lower() == name.lower()]
    return found[0] if found else None


# -- the route table -------------------------------------------------------------------------

def test_routes_and_their_permissions():
    router = Router()
    routes.register(router)
    read, write = ("lookups:read",), ("lookups:write",)
    assert sorted((route.pattern, route.method, route.permission, route.audit)
                  for route in router.routes()) == [
        ("/v1/lookup-tables", "GET", read, None),
        ("/v1/lookup-tables", "POST", write, "lookup_table.create"),
        ("/v1/lookup-tables/{name}", "DELETE", write, "lookup_table.delete"),
        ("/v1/lookup-tables/{name}", "GET", read, None),
        ("/v1/lookup-tables/{name}", "PATCH", write, "lookup_table.update"),
        ("/v1/lookup-tables/{name}", "PUT", write, "lookup_table.replace"),
        ("/v1/lookup-tables/{name}/refresh", "POST", write, "lookup_table.refresh"),
        ("/v1/lookup-tables/{name}/rollback", "POST", write, "lookup_table.rollback"),
        ("/v1/lookup-tables/{name}/rows", "GET", read, None),
        ("/v1/lookup-tables/{name}/rows", "POST", write, "lookup_table.append")]


def test_the_service_module_follows_the_service_contract(tmp_path):
    app = FakeApp(tmp_path)
    try:
        entries = load_services(app, modules=("trailgrep.lookups.service",), strict=True)
        assert [(entry.name, entry.tick_seconds) for entry in entries] == [("lookups", 60)]
        service = app.service("lookups")
        assert service is entries[0].service
        service.start()
        assert service.tick(app.now())["failed"] == []
        assert "country_codes" in service
    finally:
        app.store.close()


# -- create or replace -----------------------------------------------------------------------

def test_put_a_csv_body_creates_then_replaces(app):
    created = _put(app, query="?key_type=cidr&description=Who%20owns%20what")
    assert created.status == 201
    assert _header(created, "Location") == "/v1/lookup-tables/assets"
    body = created.json_body()
    assert body["name"] == "assets" and body["rows"] == 3 and body["version"] == 1
    assert body["key_column"] == "ip" and body["key_type"] == "cidr"
    assert body["description"] == "Who owns what" and body["updated_by"] == "system"
    replaced = _put(app, body=ASSETS_V2)
    assert replaced.status == 200
    body = replaced.json_body()
    assert body["version"] == 2 and body["rows"] == 2 and body["key_type"] == "cidr"
    assert body["can_rollback"] is True
    assert app.service("lookups")["assets"].lookup("198.51.100.7")["owner"] == "dee"


def test_put_accepts_json_lines_a_json_array_and_an_object_with_rows_or_csv(app):
    lines = b'{"ip": "198.51.100.7", "owner": "ana"}\n{"ip": "203.0.113.9", "owner": "ben"}\n'
    assert _put(app, "lines", lines, headers=NDJSON).json_body()["format"] == "jsonl"
    assert _put(app, "lines_as_json", lines, headers=JSON).json_body()["rows"] == 2
    array = call(app, None, "PUT", "/v1/lookup-tables/array",
                 json_body=[{"ip": "198.51.100.7", "owner": "ana"}])
    assert array.status == 201 and array.json_body()["columns"] == ["ip", "owner"]
    with_rows = call(app, None, "PUT", "/v1/lookup-tables/with_rows", json_body={
        "rows": [{"user": "Ana@Example.com", "department": "finance"}],
        "key_column": "user", "key_type": "ci", "description": "People"})
    assert with_rows.status == 201
    body = with_rows.json_body()
    assert (body["key_column"], body["key_type"], body["description"]) == ("user", "ci", "People")
    with_csv = call(app, None, "PUT", "/v1/lookup-tables/with_csv",
                    json_body={"csv": USERS.decode(), "key_type": "ci"})
    assert with_csv.status == 201 and with_csv.json_body()["format"] == "csv"
    service = app.service("lookups")
    assert service["with_rows"].lookup("ana@example.com")["department"] == "finance"
    assert service["with_csv"].lookup("BEN@EXAMPLE.COM")["department"] == "security"
    no_type = call(app, None, "PUT", "/v1/lookup-tables/sniffed", body=ASSETS)
    assert no_type.status == 201 and no_type.json_body()["format"] == "csv"
    forced = call(app, None, "PUT", "/v1/lookup-tables/forced?format=csv", body=ASSETS,
                  headers=JSON)
    assert forced.status == 201 and forced.json_body()["format"] == "csv"


def test_upload_refusals_are_plain_and_change_nothing(app):
    _put(app)
    for body, status, words in (
            (b"ip,owner,team\n198.51.100.7,zed\n", 400, "Line 2 has 2 values but the header has 3"),
            (b"ip,owner,team\n198.51.100.7,z\xff,web\n", 400, "not UTF-8"),
            (b"ip,owner,ip\n1,2,3\n", 400, "twice"),
            (b"", 400, "empty")):
        response = _put(app, body=body)
        assert response.status == status
        assert _error(response)["code"] == "invalid_lookup_table"
        assert words in _error(response)["message"]
    assert _put(app, query="?key_type=regex").status == 400
    assert _put(app, query="?key_column=nope", body=ASSETS_V2).status == 400
    assert _put(app, query="?format=xlsx").status == 400
    assert _put(app, "9lives").status == 400
    both = call(app, None, "PUT", "/v1/lookup-tables/assets",
                json_body={"rows": [{"a": "1"}], "csv": "a\n1\n"})
    assert both.status == 400 and "not both" in _error(both)["message"]
    bad_rows = call(app, None, "PUT", "/v1/lookup-tables/assets", json_body={"rows": "a,b"})
    assert bad_rows.status == 400 and _error(bad_rows)["field"] == "rows"
    info = call(app, None, "GET", "/v1/lookup-tables/assets").json_body()
    assert info["version"] == 1 and info["rows"] == 3


def test_a_table_over_the_size_limit_is_a_413(tmp_path):
    app = FakeApp(tmp_path, config={"lookups_max_bytes": 40})
    try:
        routes.register(app.router)
        app.services["lookups"] = lookups_service.create(app)
        response = _put(app)
        assert response.status == 413
        assert _error(response)["code"] == "lookup_table_too_large"
        assert _error(response)["max_bytes"] == 40
        assert call(app, None, "GET", "/v1/lookup-tables/assets").status == 404
    finally:
        app.store.close()


def test_post_creates_and_refuses_a_name_that_is_taken(app):
    created = call(app, None, "POST", "/v1/lookup-tables", json_body={
        "name": "users", "csv": USERS.decode(), "key_type": "ci"})
    assert created.status == 201 and _header(created, "Location") == "/v1/lookup-tables/users"
    again = call(app, None, "POST", "/v1/lookup-tables", json_body={
        "name": "users", "rows": [{"user": "x"}]})
    assert again.status == 409 and _error(again)["code"] == "duplicate"
    raw = call(app, None, "POST", "/v1/lookup-tables?name=assets&key_type=cidr", body=ASSETS,
               headers=CSV)
    assert raw.status == 201 and raw.json_body()["key_type"] == "cidr"
    nameless = call(app, None, "POST", "/v1/lookup-tables", body=ASSETS, headers=CSV)
    assert nameless.status == 400 and _error(nameless)["field"] == "name"
    empty = call(app, None, "POST", "/v1/lookup-tables", json_body={"name": "nothing"})
    assert empty.status == 400 and "Send the table content" in _error(empty)["message"]


def test_a_table_can_be_created_from_a_refresh_url(app):
    created = call(app, None, "POST", "/v1/lookup-tables", json_body={
        "name": "assets", "key_type": "cidr",
        "refresh": {"url": "https://example.com/assets.csv", "every": "1h"}})
    assert created.status == 201
    body = created.json_body()
    assert body["rows"] == 3 and body["refresh"]["last_status"] == "ok"
    assert body["refresh"]["every"] == "1h" and body["key_type"] == "cidr"
    refreshed = call(app, None, "POST", "/v1/lookup-tables/assets/refresh")
    assert refreshed.status == 200 and refreshed.json_body()["version"] == 2
    assert len(app.transport.requests) == 2
    local = call(app, None, "PUT", "/v1/lookup-tables/inside", json_body={
        "refresh": {"url": "https://169.254.169.254/latest/meta-data/"}})
    assert local.status == 400 and "private or local" in _error(local)["message"]
    plain = call(app, None, "PUT", "/v1/lookup-tables/plain", json_body={
        "refresh": {"url": "http://example.com/t.csv"}})
    assert plain.status == 400 and "Only https://" in _error(plain)["message"]
    _put(app, "manual")
    none = call(app, None, "POST", "/v1/lookup-tables/manual/refresh")
    assert none.status == 409 and _error(none)["code"] == "no_refresh_url"


# -- reading ---------------------------------------------------------------------------------

def test_list_returns_items_and_next(app):
    _put(app, "assets", query="?description=Who%20owns%20what")
    _put(app, "users", USERS)
    listed = call(app, None, "GET", "/v1/lookup-tables?limit=500").json_body()
    assert listed["next"] is None and len(listed["items"]) == BUILTIN + 2
    names = [item["name"] for item in listed["items"]]
    assert names == sorted(names) and "private_ip_ranges" in names
    mine = call(app, None, "GET", "/v1/lookup-tables?builtin=false").json_body()
    assert [item["name"] for item in mine["items"]] == ["assets", "users"]
    found = call(app, None, "GET", "/v1/lookup-tables?q=OWNS").json_body()
    assert [item["name"] for item in found["items"]] == ["assets"]
    first = call(app, None, "GET", "/v1/lookup-tables?limit=3").json_body()
    assert len(first["items"]) == 3 and first["next"] == first["items"][-1]["name"]
    rest = call(app, None, "GET",
                "/v1/lookup-tables?limit=500&cursor=%s" % first["next"]).json_body()
    assert [item["name"] for item in first["items"] + rest["items"]] == names


def test_get_metadata_and_references(app):
    _put(app, query="?key_type=cidr")
    app.store.create("rules", {"id": "aws.unknown-asset", "name": "Unknown asset",
                               "severity": "low",
                               "query": "* | lookup assets ip as sourceIPAddress"})
    found = call(app, None, "GET", "/v1/lookup-tables/assets")
    assert found.status == 200
    body = found.json_body()
    assert body["columns"] == ["ip", "owner", "team"] and "references" not in body
    assert body["size_bytes"] == len(ASSETS) and body["id"].startswith("lkp")
    with_refs = call(app, None, "GET", "/v1/lookup-tables/assets?references=true").json_body()
    assert [item["kind"] for item in with_refs["references"]] == ["rule"]
    shipped = call(app, None, "GET", "/v1/lookup-tables/country_codes").json_body()
    assert shipped["builtin"] is True and shipped["rows"] == 249
    missing = call(app, None, "GET", "/v1/lookup-tables/nothing")
    assert missing.status == 404 and _error(missing)["code"] == "not_found"
    assert _error(missing)["message"] == "There is no lookup table named nothing."


def test_rows_with_offset_limit_and_q(app):
    _put(app, body=ASSETS + b"203.0.113.50,Ana,data\n")
    page = call(app, None, "GET", "/v1/lookup-tables/assets/rows?offset=1&limit=2").json_body()
    assert [row["owner"] for row in page["items"]] == ["ben", "chi"]
    assert (page["offset"], page["limit"], page["total"], page["next"]) == (1, 2, 4, "3")
    assert page["columns"] == ["ip", "owner", "team"]
    following = call(app, None, "GET",
                     "/v1/lookup-tables/assets/rows?cursor=%s&limit=2" % page["next"]).json_body()
    assert [row["owner"] for row in following["items"]] == ["Ana"] and following["next"] is None
    found = call(app, None, "GET", "/v1/lookup-tables/assets/rows?q=ana").json_body()
    assert [row["ip"] for row in found["items"]] == ["198.51.100.7", "203.0.113.50"]
    shipped = call(app, None, "GET", "/v1/lookup-tables/attack_tactics/rows?q=TA0001")
    assert [row["name"] for row in shipped.json_body()["items"]] == ["Initial Access"]
    assert call(app, None, "GET", "/v1/lookup-tables/assets/rows?offset=-1").status == 400
    assert call(app, None, "GET", "/v1/lookup-tables/assets/rows?limit=x").status == 400
    assert call(app, None, "GET", "/v1/lookup-tables/nothing/rows").status == 404
    capped = call(app, None, "GET", "/v1/lookup-tables/assets/rows?limit=99999").json_body()
    assert capped["limit"] == 1000


# -- changing --------------------------------------------------------------------------------

def test_patch_changes_options_only(app):
    _put(app, "users", USERS)
    changed = call(app, None, "PATCH", "/v1/lookup-tables/users",
                   json_body={"key_type": "ci", "description": "People"})
    assert changed.status == 200
    body = changed.json_body()
    assert (body["key_type"], body["description"], body["version"]) == ("ci", "People", 1)
    refused = call(app, None, "PATCH", "/v1/lookup-tables/users", json_body={"rows": 7})
    assert refused.status == 400 and "cannot be changed here" in _error(refused)["message"]
    assert call(app, None, "PATCH", "/v1/lookup-tables/users", json_body=[1]).status == 400
    assert call(app, None, "PATCH", "/v1/lookup-tables/nothing",
                json_body={"description": "x"}).status == 404
    shipped = call(app, None, "PATCH", "/v1/lookup-tables/country_codes",
                   json_body={"description": "x"})
    assert shipped.status == 409 and _error(shipped)["code"] == "builtin_lookup_table"


def test_append_rows(app):
    _put(app, query="?key_type=cidr")
    added = call(app, None, "POST", "/v1/lookup-tables/assets/rows",
                 body=b"ip,owner\n203.0.113.77,gus\n", headers=CSV)
    assert added.status == 200
    assert (added.json_body()["appended"], added.json_body()["rows"]) == (1, 4)
    more = call(app, None, "POST", "/v1/lookup-tables/assets/rows", json_body={
        "rows": [{"ip": "198.51.100.200", "owner": "hal", "team": "it"},
                 {"ip": "198.51.100.201", "owner": "ida"}]})
    assert (more.json_body()["appended"], more.json_body()["version"]) == (2, 3)
    array = call(app, None, "POST", "/v1/lookup-tables/assets/rows",
                 json_body=[{"ip": "198.51.100.202", "owner": "jo"}])
    assert array.json_body()["rows"] == 7
    assert app.service("lookups")["assets"].lookup("198.51.100.201")["owner"] == "ida"
    unknown = call(app, None, "POST", "/v1/lookup-tables/assets/rows",
                   body=b"ip,colour\n203.0.113.78,red\n", headers=CSV)
    assert unknown.status == 400 and "no column colour" in _error(unknown)["message"]
    assert call(app, None, "POST", "/v1/lookup-tables/assets/rows", json_body={}).status == 400
    assert call(app, None, "POST", "/v1/lookup-tables/nothing/rows",
                body=b"ip\n1\n", headers=CSV).status == 404
    assert call(app, None, "POST", "/v1/lookup-tables/common_ports/rows",
                body=b"port\n1\n", headers=CSV).status == 409


def test_rollback(app):
    first = _put(app).json_body()
    _put(app, body=ASSETS_V2)
    rolled = call(app, None, "POST", "/v1/lookup-tables/assets/rollback")
    assert rolled.status == 200
    body = rolled.json_body()
    assert body["version"] == 3 and body["rolled_back_from"] == 2
    assert body["checksum"] == first["checksum"] and body["rows"] == 3
    rows = call(app, None, "GET", "/v1/lookup-tables/assets/rows").json_body()
    assert [row["owner"] for row in rows["items"]] == ["ana", "ben", "chi"]
    _put(app, "fresh")
    none = call(app, None, "POST", "/v1/lookup-tables/fresh/rollback")
    assert none.status == 409 and _error(none)["code"] == "no_previous_version"
    assert "no earlier version" in _error(none)["message"]
    assert call(app, None, "POST", "/v1/lookup-tables/nothing/rollback").status == 404
    assert call(app, None, "POST", "/v1/lookup-tables/country_codes/rollback").status == 409


def test_delete_is_refused_while_the_table_is_used_unless_forced(app):
    _put(app)
    rule = app.store.create("rules", {
        "id": "aws.unknown-asset", "name": "Unknown asset", "severity": "low",
        "query": 'sourceIPAddress in lookuptable("assets", "ip")'})
    step = app.store.create("index_rules", {
        "name": "cloudtrail", "source_type": "aws:cloudtrail", "index": "main",
        "transforms": [{"type": "lookup", "table": "assets", "key": "sourceIPAddress"}]})
    refused = call(app, None, "DELETE", "/v1/lookup-tables/assets")
    assert refused.status == 409
    error = _error(refused)
    assert error["code"] == "lookup_table_in_use" and "?force=true" in error["message"]
    assert error["references"] == [
        {"kind": "rule", "id": rule.id, "name": "Unknown asset"},
        {"kind": "index_rule", "id": step.id, "name": "cloudtrail"}]
    assert call(app, None, "DELETE", "/v1/lookup-tables/assets?force=false").status == 409
    assert call(app, None, "DELETE", "/v1/lookup-tables/assets?force=maybe").status == 400
    assert call(app, None, "GET", "/v1/lookup-tables/assets").status == 200
    forced = call(app, None, "DELETE", "/v1/lookup-tables/assets?force=true")
    assert forced.status == 200
    assert forced.json_body()["deleted"] is True and len(forced.json_body()["references"]) == 2
    assert call(app, None, "GET", "/v1/lookup-tables/assets").status == 404
    assert call(app, None, "DELETE", "/v1/lookup-tables/assets").status == 404
    _put(app, "unused")
    assert call(app, None, "DELETE", "/v1/lookup-tables/unused").status == 200
    shipped = call(app, None, "DELETE", "/v1/lookup-tables/country_codes?force=true")
    assert shipped.status == 409 and _error(shipped)["code"] == "builtin_lookup_table"


# -- who may do what -------------------------------------------------------------------------

WRITES = [("PUT", "/v1/lookup-tables/assets"), ("POST", "/v1/lookup-tables?name=assets"),
          ("PATCH", "/v1/lookup-tables/assets"), ("DELETE", "/v1/lookup-tables/assets"),
          ("POST", "/v1/lookup-tables/assets/rows"),
          ("POST", "/v1/lookup-tables/assets/rollback"),
          ("POST", "/v1/lookup-tables/assets/refresh")]
READS = [("GET", "/v1/lookup-tables"), ("GET", "/v1/lookup-tables/assets"),
         ("GET", "/v1/lookup-tables/assets/rows")]


def test_a_reader_may_read_and_not_write(app):
    _put(app)
    reader = _principal(app, "rea", "reader")
    for method, url in READS:
        assert call(app, None, method, url, principal=reader).status == 200, url
    for method, url in WRITES:
        response = call(app, None, method, url, principal=reader, body=ASSETS_V2, headers=CSV)
        assert response.status == 403, (method, url)
        assert _error(response)["code"] == "forbidden"
        assert _error(response)["needs"] == ["lookups:write"]
        assert "lookups:write" in _error(response)["message"]
    info = call(app, None, "GET", "/v1/lookup-tables/assets").json_body()
    assert info["version"] == 1 and info["rows"] == 3


def test_a_role_without_lookups_read_sees_nothing(app):
    _put(app)
    pusher = _principal(app, "pat", "ingest")
    for method, url in READS + WRITES:
        response = call(app, None, method, url, principal=pusher, body=ASSETS_V2, headers=CSV)
        assert response.status == 403, (method, url)
    needs = _error(call(app, None, "GET", "/v1/lookup-tables", principal=pusher))["needs"]
    assert needs == ["lookups:read"]


def test_without_a_caller_every_route_is_a_401(app):
    from trailgrep.api import Request
    for method, url in READS + WRITES:
        response = app.handle(Request.build(method, url, body=ASSETS, headers=CSV))
        assert response.status == 401, (method, url)


def test_a_detection_engineer_may_write_and_is_recorded_as_the_author(app):
    engineer = _principal(app, "dee", "detection_engineer")
    created = _put(app, principal=engineer)
    assert created.status == 201 and created.json_body()["updated_by"] == engineer.user_id
    assert call(app, None, "POST", "/v1/lookup-tables/assets/rows", principal=engineer,
                body=b"ip,owner\n203.0.113.77,gus\n", headers=CSV).status == 200
    assert call(app, None, "POST", "/v1/lookup-tables/assets/rollback",
                principal=engineer).status == 200
    assert call(app, None, "DELETE", "/v1/lookup-tables/assets", principal=engineer).status == 200
    events = app.store.drain_audit(100)
    mine = [event for event in events
            if (event.get("resource") or {}).get("kind") == "lookup_table"
            or "lookup" in str(event.get("action"))]
    assert len(mine) >= 4
    assert {event["actor"]["id"] for event in mine} == {engineer.user_id}


def test_when_the_service_is_not_running_the_routes_say_so(tmp_path):
    app = FakeApp(tmp_path)
    try:
        routes.register(app.router)
        response = call(app, None, "GET", "/v1/lookup-tables")
        assert response.status == 503 and _error(response)["code"] == "service_unavailable"
    finally:
        app.store.close()


def test_error_bodies_are_json(app):
    response = _put(app, body=b"ip,owner\n1\n")
    assert response.content_type == "application/json"
    assert json.loads(response.data().decode())["error"]["line"] == 2
