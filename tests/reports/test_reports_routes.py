"""The report routes: the shapes they answer with and who may call them."""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import call
from test_reports_service import DAY, NOW, caller, mail_sink, make, person, report


@pytest.fixture
def site():
    app, service, clock, wire = make()
    router = Router()
    routes.register(router)
    return app, router, service, clock, wire


def test_create_read_change_and_delete(site):
    app, router, service, _, _ = site
    made = call(app, router, "POST", "/v1/reports", report())
    assert made.status == 201
    body = made.json_body()
    assert dict(made.headers)["Location"] == "/v1/reports/%s" % body["id"]
    assert set(body) >= {"id", "name", "schedule", "schedule_text", "timezone", "format",
                         "delivery", "enabled", "sections", "range", "owner", "created_by",
                         "last_run_at", "last_status", "next_run_at", "version"}
    assert body["schedule"] == "daily 08:00" and body["next_run_at"] == "2026-12-22T08:00:00Z"
    ident = body["id"]
    assert call(app, router, "GET", "/v1/reports/%s" % ident).json_body()["name"] == body["name"]
    patched = call(app, router, "PATCH", "/v1/reports/%s" % ident, {"schedule": "weekly fri 17:30"})
    assert patched.status == 200 and patched.json_body()["schedule"] == "weekly friday 17:30"
    assert patched.json_body()["sections"] == body["sections"]
    replaced = call(app, router, "PUT", "/v1/reports/%s" % ident,
                    report(name="Renamed", query="* | count", sections=None, version=2))
    assert replaced.status == 400                      # sections: null is not a list
    replaced = call(app, router, "PUT", "/v1/reports/%s" % ident,
                    {"name": "Renamed", "schedule": "daily 06:00", "query": "* | count",
                     "version": 2})
    assert replaced.status == 200, replaced.json_body()
    assert replaced.json_body()["query"] == "* | count" and replaced.json_body()["version"] == 3
    stale = call(app, router, "PUT", "/v1/reports/%s" % ident,
                 {"name": "Renamed", "schedule": "daily 06:00", "query": "* | count",
                  "version": 2})
    assert stale.status == 409
    gone = call(app, router, "DELETE", "/v1/reports/%s" % ident)
    assert gone.json_body() == {"deleted": True, "id": ident}
    assert call(app, router, "GET", "/v1/reports/%s" % ident).status == 404


def test_the_list_is_a_page_with_a_cursor(site):
    app, router, _, _, _ = site
    for name in ("C", "A", "B"):
        assert call(app, router, "POST", "/v1/reports", report(name=name)).status == 201
    page = call(app, router, "GET", "/v1/reports?limit=2").json_body()
    assert [item["name"] for item in page["items"]] == ["A", "B"]
    assert page["total"] == 3 and page["next"] == "2"
    assert set(page["items"][0]) >= {"id", "name", "schedule", "format", "delivery", "enabled",
                                     "dashboard_id", "query", "last_run_at", "last_status",
                                     "next_run_at", "created_by"}
    rest = call(app, router, "GET", "/v1/reports?limit=2&cursor=2").json_body()
    assert [item["name"] for item in rest["items"]] == ["C"] and rest["next"] is None
    assert call(app, router, "GET", "/v1/reports?limit=0").status == 400


def test_a_mistake_is_a_400_that_names_the_field(site):
    app, router, _, _, _ = site
    refused = call(app, router, "POST", "/v1/reports", report(schedule="every monday"))
    assert refused.status == 400
    error = refused.json_body()["error"]
    assert error["field"] == "schedule" and "daily HH:MM" in error["message"]
    assert call(app, router, "POST", "/v1/reports", report(format="pdf")).status == 400
    assert call(app, router, "POST", "/v1/reports", report()).status == 201
    assert call(app, router, "POST", "/v1/reports", report()).status == 409   # same name


def test_run_now_answers_with_the_finished_run_and_the_download_is_a_file(site):
    app, router, service, _, wire = site
    mail_sink(app)
    ident = call(app, router, "POST", "/v1/reports",
                 report(delivery={"type": "email", "sink": "mail"})).json_body()["id"]
    ran = call(app, router, "POST", "/v1/reports/%s/run" % ident)
    assert ran.status == 200
    run = ran.json_body()
    assert run["run_id"] == run["id"] and run["report_id"] == ident
    assert run["status"] == "delivered" and run["trigger"] == "manual"
    assert run["download"] == "/v1/reports/%s/runs/%s/download" % (ident, run["id"])
    assert len(wire.requests) == 1
    quiet = call(app, router, "POST", "/v1/reports/%s/run?deliver=false" % ident).json_body()
    assert quiet["status"] == "succeeded" and len(wire.requests) == 1
    listed = call(app, router, "GET", "/v1/reports/%s/runs" % ident).json_body()
    assert [item["id"] for item in listed["items"]] == [quiet["id"], run["id"]]
    assert listed["total"] == 2 and listed["next"] is None
    one = call(app, router, "GET", "/v1/reports/%s/runs/%s" % (ident, run["id"]))
    assert one.json_body()["files"][0]["name"] == "sign-in-review-20261221-1200.html"
    got = call(app, router, "GET", run["download"])
    assert got.status == 200 and got.content_type == "text/html; charset=utf-8"
    assert got.body.startswith(b"<!DOCTYPE html>")
    headers = dict((name.lower(), value) for name, value in got.headers)
    assert headers["content-disposition"] == \
        'attachment; filename="sign-in-review-20261221-1200.html"'
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["content-security-policy"].startswith("sandbox")
    assert call(app, router, "GET", "/v1/reports/%s/runs/run_nope/download" % ident).status == 404
    assert call(app, router, "POST", "/v1/reports/rep_nope/run").status == 404
    assert [entry["action"] for entry in app.audit_log].count("report.run") == 2


def test_preview_runs_what_was_sent_and_keeps_nothing(site):
    app, router, service, _, wire = site
    shown = call(app, router, "POST", "/v1/reports/preview", report(format="json"))
    assert shown.status == 200
    body = shown.json_body()
    assert body["format"] == "json" and body["errors"] == 0
    assert body["files"][0]["name"].endswith(".json") and '"value": 30' in body["files"][0]["text"]
    wrapped = call(app, router, "POST", "/v1/reports/preview", {"report": report()})
    assert wrapped.json_body()["files"][0]["text"].startswith("<!DOCTYPE html>")
    assert app.store.list_all("reports") == [] and wire.requests == []
    assert call(app, router, "POST", "/v1/reports/preview", {"name": "x"}).status == 400


def test_who_may_do_what(site):
    app, router, service, _, _ = site
    reader, analyst = person(app, "rita", "reader"), person(app, "ana", "analyst")
    ingest = person(app, "ingrid", "ingest")
    ident = call(app, router, "POST", "/v1/reports", report(), principal=analyst).json_body()["id"]
    run = call(app, router, "POST", "/v1/reports/%s/run" % ident, principal=analyst).json_body()
    # no dashboards permission at all: everything is refused
    for method, url in (("GET", "/v1/reports"), ("GET", "/v1/reports/%s" % ident),
                        ("GET", "/v1/reports/%s/runs" % ident),
                        ("GET", "/v1/reports/%s/runs/%s/download" % (ident, run["id"]))):
        assert call(app, router, method, url, principal=ingest).status == 403, url
    # a reader reads and downloads, and changes or runs nothing
    assert call(app, router, "GET", "/v1/reports", principal=reader).status == 200
    assert call(app, router, "GET", "/v1/reports/%s/runs/%s/download" % (ident, run["id"]),
                principal=reader).status == 200
    for method, url, body in (
            ("POST", "/v1/reports", report(name="Mine")),
            ("PUT", "/v1/reports/%s" % ident, report()),
            ("PATCH", "/v1/reports/%s" % ident, {"enabled": False}),
            ("DELETE", "/v1/reports/%s" % ident, None),
            ("POST", "/v1/reports/%s/run" % ident, None),
            ("POST", "/v1/reports/%s/take-ownership" % ident, None),
            ("POST", "/v1/reports/preview", report())):
        refused = call(app, router, method, url, body, principal=reader)
        assert refused.status == 403, (method, url)
    assert service.get(ident).body["owner"] == "ana"


def test_someone_else_must_take_ownership_before_changing_a_report(site):
    app, router, service, clock, _ = site
    ana, ben = person(app, "ana"), person(app, "ben")
    ident = call(app, router, "POST", "/v1/reports", report(), principal=ana).json_body()["id"]
    refused = call(app, router, "PATCH", "/v1/reports/%s" % ident,
                   {"sections": [{"query": "_index=_audit | count"}]}, principal=ben)
    assert refused.status == 403
    assert "take-ownership" in refused.json_body()["error"]["message"]
    taken = call(app, router, "POST", "/v1/reports/%s/take-ownership" % ident, principal=ben)
    assert taken.status == 200 and taken.json_body()["owner"] == "ben"
    assert call(app, router, "PATCH", "/v1/reports/%s" % ident, {"description": "mine now"},
                principal=ben).status == 200
    clock.now = NOW + DAY
    assert service.tick()[0]["ran_as"] == "ben"


def test_the_routes_need_the_service(site):
    app, router, _, _, _ = site
    del app.services["reports"]
    assert call(app, router, "GET", "/v1/reports").status == 503
    assert caller(app).principal.kind == "system"


def _role(app, name, permissions, **scope):
    body = {"name": name, "permissions": list(permissions), "indexes": ["main"]}
    body.update(scope)
    app.store.create("roles", body)
    return name


def test_the_output_of_a_run_is_shown_only_to_the_data_scope_it_was_made_with(site):
    app, router, _, _, _ = site
    every = ["dashboards:read", "dashboards:write", "query:run"]
    hidden = "not ecs.event.action=mfa-reset"
    _role(app, "narrow", every, restriction_filter=hidden)
    _role(app, "narrow-twin", every, restriction_filter=hidden)
    _role(app, "other", every, restriction_filter="not ecs.user.name=user1")
    ana = person(app, "ana", "admin")
    ben, cy, dee = person(app, "ben", "narrow"), person(app, "cy", "narrow-twin"), \
        person(app, "dee", "other")
    ident = call(app, router, "POST", "/v1/reports", report(), principal=ana).json_body()["id"]
    wide = call(app, router, "POST", "/v1/reports/%s/run?deliver=false" % ident,
                principal=ana).json_body()
    assert wide["status"] == "succeeded" and wide["readable"] is True and wide["download"]
    assert "scope" not in wide
    path = "/v1/reports/%s/runs/%s" % (ident, wide["run_id"])

    # Ben's roles hide some events, so he does not get output made with Ana's access.
    seen = call(app, router, "GET", path, principal=ben).json_body()
    assert seen["readable"] is False and seen["download"] is None
    assert "ana" in seen["not_readable_reason"] and "scope" not in seen
    listed = call(app, router, "GET", "/v1/reports/%s/runs" % ident, principal=ben).json_body()
    assert [item["readable"] for item in listed["items"]] == [False]
    refused = call(app, router, "GET", path + "/download", principal=ben)
    assert refused.status == 403
    assert refused.json_body()["error"]["code"] == "run_not_readable"

    # His own run is made with his access: he reads it, and so does anyone whose roles
    # let through exactly the same data, whatever the roles are called.
    own = call(app, router, "POST", "/v1/reports/%s/run?deliver=false" % ident,
               principal=ben).json_body()
    assert own["readable"] is True and own["ran_as"] == "ben"
    mine = "/v1/reports/%s/runs/%s/download" % (ident, own["run_id"])
    assert call(app, router, "GET", mine, principal=ben).status == 200
    assert call(app, router, "GET", mine, principal=cy).status == 200
    assert call(app, router, "GET", mine, principal=dee).status == 403
    # Someone who is not limited reads every run.
    assert call(app, router, "GET", mine, principal=ana).status == 200
    assert call(app, router, "GET", path + "/download", principal=ana).status == 200


def test_running_a_report_needs_the_permission_to_run_queries(site):
    app, router, service, clock, _ = site
    _role(app, "builder", ["dashboards:read", "dashboards:write"])
    ana, ben = person(app, "ana", "admin"), person(app, "ben", "builder")
    ident = call(app, router, "POST", "/v1/reports", report(), principal=ana).json_body()["id"]
    refused = call(app, router, "POST", "/v1/reports/%s/run" % ident, principal=ben)
    assert refused.status == 403 and refused.json_body()["error"]["needs"] == ["query:run"]
    # A schedule owned by an account that may not run queries does not run either.
    assert call(app, router, "POST", "/v1/reports/%s/take-ownership" % ident,
                principal=ben).status == 200
    clock.now = NOW + DAY
    ran = service.tick()
    assert ran[0]["status"] == "failed" and "query:run" in ran[0]["error"]


# -- nothing a caller sends is dropped without a word ------------------------------------

def test_run_now_takes_a_range_in_the_body(site):
    app, router, service, _, wire = site
    mail_sink(app)
    ident = call(app, router, "POST", "/v1/reports",
                 report(delivery={"type": "email", "sink": "mail"})).json_body()["id"]
    ran = call(app, router, "POST", "/v1/reports/%s/run" % ident,
               {"range": {"start": "-30d", "end": "now"}, "deliver": False})
    assert ran.status == 200, ran.json_body()
    run = ran.json_body()
    assert run["range"] == {"start": "-30d", "end": "now"}
    assert run["period"] == {"start": "2026-11-21T12:00:00Z", "end": "2026-12-21T12:00:00Z"}
    assert run["status"] == "succeeded" and wire.requests == []
    plain = call(app, router, "POST", "/v1/reports/%s/run" % ident, {}).json_body()
    assert plain["range"] is None and plain["status"] == "delivered"
    assert plain["period"]["start"] == "2026-12-20T12:00:00Z"
    kept = call(app, router, "GET", "/v1/reports/%s" % ident).json_body()
    assert kept["range"] == {"start": "-24h", "end": "now"}
    for body, field in (({"range": {"start": "now", "end": "-1d"}}, "range"),
                        ({"range": {"start": "soon"}}, "range.start"),
                        ({"range": None}, "range"),
                        ({"deliver": "no"}, "deliver")):
        refused = call(app, router, "POST", "/v1/reports/%s/run" % ident, body)
        assert refused.status == 400 and refused.json_body()["error"]["field"] == field
    clash = call(app, router, "POST", "/v1/reports/%s/run?deliver=true" % ident,
                 {"deliver": False})
    assert clash.status == 400 and "send it once" in clash.json_body()["error"]["message"]
    assert service.runs(ident)[1] == 2


@pytest.mark.parametrize("method, path, body, named, accepted", [
    ("POST", "/v1/reports/{id}/run", {"period": {"start": "-7d"}}, "period",
     ["range", "deliver"]),
    ("POST", "/v1/reports/{id}/run?send=false", None, "send", ["deliver"]),
    ("POST", "/v1/reports/{id}/take-ownership", {"owner": "ana"}, "owner", []),
    ("DELETE", "/v1/reports/{id}?force=true", None, "force", []),
    ("GET", "/v1/reports?name=Sign", None, "name",
     ["q", "enabled", "limit", "offset", "cursor"]),
    ("GET", "/v1/reports/{id}?expand=runs", None, "expand", []),
    ("GET", "/v1/reports/{id}/runs?status=failed", None, "status",
     ["limit", "offset", "cursor"]),
    ("GET", "/v1/reports/{id}/runs/{run}?files=1", None, "files", []),
    ("GET", "/v1/reports/{id}/runs/{run}/download?name=a.csv", None, "name", ["file"]),
    ("PATCH", "/v1/reports/{id}?version=1", {"enabled": False}, "version", []),
    ("POST", "/v1/reports/preview", {"report": {"name": "x"}, "format": "csv"}, "format",
     ["report"]),
    ("POST", "/v1/reports?dry_run=true", {"name": "x"}, "dry_run", []),
])
def test_an_unknown_parameter_or_field_is_a_400_that_names_it(site, method, path, body,
                                                               named, accepted):
    app, router, service, _, _ = site
    record = service.create(report())
    run = service.run_now(caller(app), record.id)
    before = (service.view(service.get(record.id)), service.runs(record.id)[1])
    url = path.replace("{id}", record.id).replace("{run}", run["id"])
    refused = call(app, router, method, url, body)
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["field"] == named and error["accepted"] == accepted
    assert error["message"].startswith("%s is not a " % named)
    for name in accepted:
        assert name in error["message"]
    # and nothing happened
    assert (service.view(service.get(record.id)), service.runs(record.id)[1]) == before


def test_a_report_body_cannot_set_what_the_server_sets(site):
    app, router, service, _, _ = site
    ana = person(app, "ana", "analyst")
    made = call(app, router, "POST", "/v1/reports", report(), principal=ana).json_body()
    ident = made["id"]
    # what a read returns can be sent back unchanged
    same = call(app, router, "PUT", "/v1/reports/%s" % ident, made, principal=ana)
    assert same.status == 200, same.json_body()
    for change, field in (({"owner": "rita"}, "owner"), ({"created_by": "rita"}, "created_by"),
                          ({"owner_id": "usr_other"}, "owner_id"), ({"id": "rep_mine"}, "id")):
        refused = call(app, router, "PATCH", "/v1/reports/%s" % ident, change, principal=ana)
        assert refused.status == 400, refused.json_body()
        error = refused.json_body()["error"]
        assert error["field"] == field and "set by the server" in error["message"]
    assert "take-ownership" in error["message"] or field == "id"
    fresh = call(app, router, "POST", "/v1/reports", report(name="Other", owner="rita"),
                 principal=ana)
    assert fresh.status == 400 and fresh.json_body()["error"]["field"] == "owner"
    assert "runs as the account that creates it (ana)" in fresh.json_body()["error"]["message"]
    assert service.get(ident).body["owner"] == "ana"
    # the short form beside sections must say the same thing as the sections
    mixed = call(app, router, "PATCH", "/v1/reports/%s" % ident,
                 {"sections": [{"query": "* | count", "kind": "stat"}],
                  "query": "* | stats count() by _type"}, principal=ana)
    assert mixed.status == 400 and mixed.json_body()["error"]["field"] == "query"
    kind = call(app, router, "PATCH", "/v1/reports/%s" % ident,
                {"sections": [{"query": "* | count"}], "kind": "pie"}, principal=ana)
    assert kind.status == 400 and kind.json_body()["error"]["field"] == "kind"
    unknown = call(app, router, "PATCH", "/v1/reports/%s" % ident, {"cron": "0 8 * * *"},
                   principal=ana)
    assert unknown.status == 400 and unknown.json_body()["error"]["field"] == "cron"
    assert "A report has: name, description, schedule" in unknown.json_body()["error"]["message"]
