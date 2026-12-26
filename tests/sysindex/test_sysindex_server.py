"""The two services inside the real server app, in one process: no socket, the fake engine.

A lookup table is uploaded through the API, a query uses it, and the audit and usage
events of those requests are read back from `_audit` and `_usage`.
"""

import pytest

pytest.importorskip("trailgrep.server")

from trailgrep.api import Request                          # noqa: E402
from trailgrep.auth import Principal                       # noqa: E402
from trailgrep.engine.fake import FakeEngine               # noqa: E402
from trailgrep.server import App                           # noqa: E402

from sysindex_testlib import T0, Clock                  # noqa: E402

ROUTES = ("core", "auth", "admin", "query", "lookups", "sysindex")
SERVICES = ("trailgrep.sysindex.service", "trailgrep.lookups.service")
ASSETS = b"ip,owner\n198.51.100.0/24,ana\n203.0.113.7,ben\n"
EVENTS = [{"_time": "2026-12-24T10:04:%02dZ" % number, "eventName": "GetObject",
           "src_ip": "198.51.100.%d" % (10 + number)} for number in range(4)]


class Caller(object):
    """Sends API requests with an API key, straight into `App.handle`."""

    def __init__(self, app, key):
        self.app = app
        self.key = key

    def send(self, method, url, json_body=None, body=None, content_type=None):
        headers = {"authorization": "Bearer " + self.key}
        if content_type:
            headers["content-type"] = content_type
        return self.app.handle(Request.build(method, url, json_body=json_body, body=body,
                                             headers=headers, remote_ip="198.51.100.7"))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    engine = FakeEngine()
    engine.create_index("main")
    engine.ingest("main", EVENTS)
    logs = []
    made = App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=clock,
               log=logs.append, route_modules=ROUTES, service_modules=SERVICES,
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    made.logs = logs
    yield made
    made.close()


@pytest.fixture
def admin(app):
    user = app.auth.create_user("root@example.com", roles=["admin"])
    key, _ = app.auth.keys.create(user.id, "ci")
    return Caller(app, key)


def _query(caller, text):
    response = caller.send("POST", "/v1/query", json_body={"query": text})
    assert response.status == 200, response.json_body()
    return response.json_body()


def _tick(app, clock):
    return app.service("sysindex").tick(clock.advance(5))


def test_both_services_are_loaded_by_the_server(app):
    assert sorted(app.services) == ["lookups", "sysindex"]
    assert app.logs == []
    assert T0 == 1798106700.0


def test_a_table_uploaded_through_the_api_is_used_by_a_query(app, admin):
    created = admin.send("PUT", "/v1/lookup-tables/assets?key_type=cidr", body=ASSETS,
                         content_type="text/csv")
    assert created.status == 201 and created.json_body()["rows"] == 2
    found = _query(admin, "_index=main | lookup assets ip as src_ip | stats count() by owner")
    assert found["columns"] == ["owner", "count"] and found["rows"] == [["ana", 4]]
    shipped = _query(admin, "_index=main | lookup private_ip_ranges cidr as src_ip "
                            "| stats count() by category")
    assert shipped["rows"] == [["documentation", 4]]


def test_requests_end_up_in_the_audit_index(app, admin, clock):
    admin.send("PUT", "/v1/lookup-tables/assets?key_type=cidr", body=ASSETS,
               content_type="text/csv")
    admin.send("PUT", "/v1/lookup-tables/assets", body=ASSETS + b"203.0.113.8,cy\n",
               content_type="text/csv")
    admin.send("POST", "/v1/lookup-tables/assets/rollback")
    _query(admin, "_index=main | lookup assets ip as src_ip | stats count() by owner")
    done = _tick(app, clock)
    assert done["indexes_ready"] is True and done["drained"] >= 5 and done["flushed"] is True
    assert app.store.audit_backlog() == 0
    actions = _query(admin, "_index=_audit action=lookup_table.* "
                            "| stats count() by action | sort action")
    assert actions["rows"] == [["lookup_table.create", 1], ["lookup_table.replace", 1],
                               ["lookup_table.rollback", 1], ["lookup_table.update", 2]]
    rollback = _query(admin, "_index=_audit action=lookup_table.rollback "
                             "| table actor.name, actor.type, source, target.kind, target.name, "
                             "detail.rolled_back_from, outcome")
    assert rollback["rows"] == [["root@example.com", "api_key", "api", "lookup_tables",
                                 "assets", 2, "success"]]
    ran = _query(admin, "_index=_audit action=query.run | table actor.type, source, query.text")
    assert ["api_key", "api",
            "_index=main | lookup assets ip as src_ip | stats count() by owner"] in ran["rows"]


def test_a_second_tick_does_not_index_an_event_twice(app, admin, clock):
    admin.send("PUT", "/v1/lookup-tables/assets", body=ASSETS, content_type="text/csv")
    _tick(app, clock)
    first = _query(admin, "_index=_audit action=lookup_table.create | count")["rows"]
    assert first == [[1]]
    _tick(app, clock)
    _tick(app, clock)
    assert _query(admin, "_index=_audit action=lookup_table.create | count")["rows"] == [[1]]


def test_queries_are_counted_in_the_usage_index_and_the_summary(app, admin, clock):
    for _ in range(3):
        _query(admin, "_index=main | eval kind = \"object\" | stats count() by kind")
    _tick(app, clock)
    usage = _query(admin, "_index=_usage metric=queries_run | stats sum(amount) as queries")
    assert usage["rows"][0][0] >= 3
    scanned = _query(admin, "_index=_usage metric=events_scanned "
                            "| stats sum(amount) as events by source")
    assert scanned["rows"] and scanned["rows"][0][0] == "api"
    summary = admin.send("GET", "/v1/usage/summary?by=day")
    assert summary.status == 200
    day = summary.json_body()["items"][-1]
    assert day["day"] == "2026-12-24" and day["queries_run"] >= 3
    estimate = admin.send("GET", "/v1/usage/estimate")
    assert estimate.status == 200 and estimate.json_body()["basis"] == "hosted_price"


def test_the_built_in_indexes_need_their_permission(app, admin, clock):
    _query(admin, "_index=main | count")
    _tick(app, clock)
    user = app.auth.create_user("rea@example.com", roles=["reader"])
    reader = Principal("user", user_id=user.id, username="rea@example.com")
    assert app.query(reader, "_index=main | count").rows == [[4]]
    for name, needed in (("_audit", "audit:read"), ("_usage", "usage:read")):
        with pytest.raises(Exception) as caught:
            app.query(reader, "_index=%s | count" % name)
        assert caught.value.status == 403 and needed in str(caught.value)
    # A plain search does not reach into the built-in indexes.
    everything = _query(admin, "* | stats count() by _type")
    assert all(not str(row[0]).startswith("trailgrep:") for row in everything["rows"])


def test_a_reader_cannot_upload_a_table_and_the_refusal_is_audited(app, admin, clock):
    user = app.auth.create_user("rea@example.com", roles=["reader"])
    key, _ = app.auth.keys.create(user.id, "laptop")
    reader = Caller(app, key)
    refused = reader.send("PUT", "/v1/lookup-tables/assets", body=ASSETS,
                          content_type="text/csv")
    assert refused.status == 403
    assert reader.send("GET", "/v1/lookup-tables/country_codes").status == 200
    assert reader.send("GET", "/v1/usage/summary").status == 403
    _tick(app, clock)
    denied = _query(admin, "_index=_audit outcome=denied "
                           "| table action, actor.name, detail.permission | sort detail.permission")
    assert ["access.denied", "rea@example.com", "lookups:write"] in denied["rows"]
    assert ["access.denied", "rea@example.com", "usage:read"] in denied["rows"]
