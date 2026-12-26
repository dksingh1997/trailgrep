"""Audit records written by the server, `GET /v1/audit`, `GET /v1/usage`, `GET /healthz`,
`GET /v1/status` and `GET /v1/home`, all through `App.handle`."""

from server_testlib import (ADMIN, PASSWORD, Client, actions, audit_events, error_code,
                            header, make_app, stamp)

from trailgrep.api import ApiError

# --------------------------------------------------------------------------- audit records


def test_one_admin_change_is_one_audit_event_with_actor_and_target(app, admin):
    before = len(audit_events(app))
    made = admin.post("/v1/users", {"username": "ann@example.com", "password": PASSWORD,
                                    "roles": ["analyst"]})
    new = audit_events(app)[before:]
    assert [event["action"] for event in new] == ["user.create"]
    event = new[0]
    assert event["outcome"] == "success"
    assert event["actor"]["name"] == ADMIN and event["actor"]["ip"] == "198.51.100.7"
    assert event["resource"] == {"kind": "users", "id": made.json_body()["id"],
                                 "name": "ann@example.com"}
    assert PASSWORD not in str(event) and "password_hash" not in str(event)


def _things(app):
    """Routes whose handlers change nothing in the store, so only the server records."""
    def ok(app, request):
        return {"ok": True}

    def refuse(app, request):
        raise ApiError.forbidden("Not this thing.")

    def invalid(app, request):
        raise ApiError.bad_request("That is not a thing.")

    def own(app, request):
        app.audit(request, "thing.replace", {"kind": "things", "id": "t9"}, {"why": "test"})
        return {"ok": True}

    router = app.router
    router.post("/v1/things/{id}/poke", ok, audit="thing.poke")
    router.post("/v1/things", ok)
    router.post("/v1/things/validate", ok)
    router.get("/v1/things", ok)
    router.delete("/v1/things/{id}", refuse, audit="thing.delete")
    router.put("/v1/things/{id}", invalid, audit="thing.update")
    router.post("/v1/things/{id}/replace", own, audit="thing.other")
    router.post("/v1/collect/thing", ok, auth=False, csrf=False)


def test_a_successful_write_is_recorded_with_the_request(app, admin):
    _things(app)
    before = len(audit_events(app))
    done = admin.post("/v1/things/t1/poke", {}, headers={"X-Request-Id": "trace-7"})
    assert done.status == 200
    new = audit_events(app)[before:]
    assert [event["action"] for event in new] == ["thing.poke"]
    assert new[0]["outcome"] == "success" and new[0]["actor"]["name"] == ADMIN
    assert new[0]["resource"] == {"id": "t1"}
    assert new[0]["detail"] == {"status": 200, "request_id": "trace-7", "source": "app",
                                "method": "POST", "path": "/v1/things/t1/poke"}


def test_what_is_and_is_not_recorded_as_a_write(app, admin):
    _things(app)
    before = len(audit_events(app))
    assert admin.post("/v1/things", {}).status == 200            # no action named
    assert admin.post("/v1/things/validate", {}).status == 200   # reads only
    assert admin.get("/v1/things").status == 200                 # a read
    assert admin.put("/v1/things/t1", {}).status == 400          # a write that failed
    assert admin.post("/v1/things/t1/replace", {}).status == 200  # the handler recorded it
    assert Client(app).post("/v1/collect/thing", {}).status == 200  # a push receiver
    new = audit_events(app)[before:]
    assert [event["action"] for event in new] == ["POST /v1/things", "thing.replace"]
    assert new[1]["resource"] == {"kind": "things", "id": "t9"}
    assert new[1]["detail"]["why"] == "test" and new[1]["detail"]["path"].endswith("/replace")


def test_a_refusal_inside_a_handler_is_recorded_as_denied(app, admin):
    _things(app)
    refused = admin.delete("/v1/things/t1")
    assert refused.status == 403
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert len(denied) == 1 and denied[0]["outcome"] == "denied"
    assert denied[0]["resource"] == {"id": "t1"}
    assert denied[0]["detail"]["method"] == "DELETE"


def test_an_api_key_write_is_recorded_with_the_source_api(app, admin):
    _things(app)
    key = admin.post("/v1/api-keys", {"name": "ci"}).json_body()["key"]
    Client(app, key=key).post("/v1/things/t2/poke", {})
    event = [item for item in audit_events(app) if item["action"] == "thing.poke"][-1]
    assert event["detail"]["source"] == "api" and event["actor"]["type"] == "api_key"


def test_requests_without_credentials_leave_no_audit_event(app, admin):
    before = len(audit_events(app))
    assert Client(app).get("/v1/users").status == 401
    assert Client(app).get("/healthz").status == 200
    assert len(audit_events(app)) == before


def test_audit_survives_a_store_that_cannot_record(app, admin, logs, monkeypatch):
    _things(app)

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")
    monkeypatch.setattr(app.store, "record_audit", broken)
    assert admin.post("/v1/things/t1/poke", {}).status == 200
    assert any("audit record thing.poke was lost" in line for line in logs)


# --------------------------------------------------------------------------- GET /v1/audit


def test_the_audit_log_lists_newest_first_and_filters(app, admin, member):
    member("ann@example.com", "analyst")
    admin.post("/v1/roles", {"name": "r1", "permissions": ["query:run"]})
    admin.post("/v1/users", {"username": "x@example.com", "roles": []}, csrf=False)

    everything = admin.get("/v1/audit").json_body()
    assert everything["sources"] == ["outbox"] and everything["next"] is None
    assert everything["items"][0]["action"] == "access.denied"   # the newest
    assert everything["items"][-1]["action"] == "user.create"    # setup, the oldest
    item = everything["items"][0]
    assert set(item) >= {"id", "at", "actor", "actor_kind", "action", "target_kind", "target",
                         "outcome", "ip", "summary", "link", "detail"}
    assert item["outcome"] == "denied" and item["actor"] == ADMIN
    assert item["summary"] == "%s was refused POST /v1/users" % ADMIN
    assert item["detail"] == "missing or wrong CSRF token"

    roles = admin.get("/v1/audit?action=role.*").json_body()["items"]
    assert [entry["action"] for entry in roles] == ["role.create"]
    assert roles[0]["target"] == "r1" and roles[0]["link"]["path"] == "/settings/roles"
    denied = admin.get("/v1/audit?outcome=denied").json_body()["items"]
    assert [entry["action"] for entry in denied] == ["access.denied"]
    by_ann = admin.get("/v1/audit?actor=ann@example.com").json_body()["items"]
    assert by_ann and all(entry["actor"] == "ann@example.com" for entry in by_ann)
    assert admin.get("/v1/audit?limit=2").json_body()["truncated"] is True
    assert len(admin.get("/v1/audit?limit=2").json_body()["items"]) == 2
    assert admin.get("/v1/audit?start=-1m").json_body()["total"] == everything["total"]
    assert admin.get("/v1/audit?end=-1m").json_body()["items"] == []


def test_the_audit_log_pages_with_a_cursor_through_events_that_share_a_time(app, admin, member):
    # The fake clock does not move, so every event here has the same time: the hard case.
    member("ann@example.com", "analyst")
    for name in ("r1", "r2", "r3", "r4", "r5"):
        admin.post("/v1/roles", {"name": name, "permissions": ["query:run"]})
    everything = admin.get("/v1/audit?limit=500").json_body()
    wanted = [item["id"] for item in everything["items"]]
    assert len(wanted) >= 7 and everything["next"] is None
    read, cursor, pages = [], None, 0
    while True:
        url = "/v1/audit?limit=3" + ("&cursor=" + cursor if cursor else "")
        page = admin.get(url).json_body()
        read.extend(item["id"] for item in page["items"])
        cursor, pages = page["next"], pages + 1
        assert pages < 20
        if cursor is None:
            break
    assert read == wanted                              # every event once, in the same order
    filtered = admin.get("/v1/audit?action=role.*&limit=2").json_body()
    rest = admin.get("/v1/audit?action=role.*&limit=10&cursor=" + filtered["next"]).json_body()
    assert len(filtered["items"]) == 2 and len(rest["items"]) == 3 and rest["next"] is None
    assert admin.get("/v1/audit?cursor=nonsense").status == 400


def test_the_audit_log_refuses_bad_filters_and_callers_without_the_permission(admin, member):
    assert admin.get("/v1/audit?outcome=maybe").status == 400
    assert admin.get("/v1/audit?action=a%20b").status == 400
    assert admin.get("/v1/audit?start=whenever").status == 400
    analyst = member("ed@example.com", "analyst")
    refused = analyst.get("/v1/audit")
    assert refused.status == 403 and "audit:read" in refused.json_body()["error"]["message"]


def test_the_audit_log_merges_the_index_with_the_outbox(app, admin):
    app.engine.add("audit", [
        {"_time": stamp(3600), "event_id": "aud_indexed_1", "action": "rule.update",
         "outcome": "success", "actor": {"id": "usr_old", "name": "old@example.com",
                                         "type": "user"},
         "target": {"kind": "rules", "id": "rul_1", "name": "Root login"},
         "request_id": "req_old", "source": "app"},
        {"_time": stamp(7200), "event_id": "aud_indexed_2", "action": "auth.login",
         "outcome": "failure", "actor": {"id": "anonymous", "type": "anonymous"}}])
    found = admin.get("/v1/audit").json_body()
    assert found["sources"] == ["outbox", "index"]
    assert [item["action"] for item in found["items"][-2:]] == ["rule.update", "auth.login"]
    indexed = found["items"][-2]
    assert indexed["actor"] == "old@example.com" and indexed["target"] == "Root login"
    assert indexed["link"] == {"path": "/detections/rul_1", "query": {}}
    assert indexed["request_id"] == "req_old" and indexed["source"] == "app"
    only = admin.get("/v1/audit?action=rule.*").json_body()["items"]
    assert [item["id"] for item in only] == ["aud_indexed_1"]
    failed = admin.get("/v1/audit?outcome=failure").json_body()["items"]
    assert [item["id"] for item in failed] == ["aud_indexed_2"]
    assert "query.run" not in actions(app)  # reading the log is not recorded as a query


# --------------------------------------------------------------------------- GET /v1/usage


def test_usage_reports_the_store_counters(app, admin, member, clock):
    app.store.add_usage(index="main", source="aws_cloudtrail", when=clock() - 86400,
                        bytes_ingested=2500000000, events_ingested=1000)
    app.store.add_usage(index="other", source="okta", bytes_ingested=500000000,
                        events_ingested=10)
    app.record_usage("queries", 3, actor="usr_x", source="app")
    report = admin.get("/v1/usage").json_body()
    assert report["start"] == "2026-11-25T00:00:00Z" and report["end"] == "2026-12-24T00:00:00Z"
    assert report["totals"]["bytes_ingested"] == 3000000000
    assert report["totals"]["gb_ingested"] == 3.0 and report["totals"]["events"] == 1010
    assert report["totals"]["queries"] == 3 and report["totals"]["amount"] is None
    assert report["basis"] == "unpriced"
    assert [day["day"] for day in report["series"]] == ["2026-12-23T00:00:00Z",
                                                       "2026-12-24T00:00:00Z"]
    assert report["series"][0]["by_index"] == {"main": 2500000000}
    assert report["series"][1]["by_source"] == {"okta": 500000000}
    assert {line["index"]: line["gb"] for line in report["by_index"]} == {"main": 2.5,
                                                                          "other": 0.5}
    by_index = admin.get("/v1/usage?by=index").json_body()["items"]
    assert sorted(row["index"] for row in by_index if row["index"]) == ["main", "other"]
    one_day = admin.get("/v1/usage?start=2026-12-24&end=2026-12-24").json_body()
    assert one_day["totals"]["bytes_ingested"] == 500000000

    assert admin.get("/v1/usage?start=-1d&end=now").json_body()["totals"][
        "bytes_ingested"] == 3000000000
    assert admin.get("/v1/usage?start=2026-02-30").status == 400
    assert admin.get("/v1/usage?by=nope").status == 400
    assert admin.get("/v1/usage?start=2026-12-24&end=2026-12-01").status == 400
    assert member("di@example.com", "ingest").get("/v1/usage").status == 403


def test_usage_shows_an_amount_when_the_sysindex_service_prices_it(app, admin):
    class Priced(object):
        def estimate(self, start=None, end=None):
            return {"currency": "USD", "priced": True, "total": 12.5, "note": None,
                    "lines": [{"index": "main", "retention_days": 30, "gb": 2.5,
                               "bytes_ingested": 2500000000, "rate_per_gb": 5.0,
                               "amount": 12.5}]}
    app.services["sysindex"] = Priced()
    report = admin.get("/v1/usage").json_body()
    assert report["basis"] == "price_table" and report["currency"] == "USD"
    assert report["totals"]["amount"] == 12.5
    # A price table without a base fee: the whole amount is for the GB.
    assert (report["totals"]["usage_amount"], report["totals"]["base_amount"]) == (12.5, 0)
    assert report["rates"] == [{"profile": None, "retention_days": 30,
                                "retention_tier": None, "rate_per_gb": 5.0}]


def test_usage_shows_the_base_fee_beside_the_amount_for_the_gb(app, admin):
    class Priced(object):
        def estimate(self, start=None, end=None):
            return {"currency": "USD", "priced": True, "total": 40.3, "note": None,
                    "usage_amount": 0.3, "base_amount": 40.0, "base_months": 2,
                    "base_per_month": 20.0,
                    "lines": [{"index": "main", "retention_days": 30, "gb": 3.0,
                               "bytes_ingested": 3000000000, "rate_per_gb": 0.1,
                               "amount": 0.3}]}
    app.services["sysindex"] = Priced()
    report = admin.get("/v1/usage").json_body()
    totals = report["totals"]
    # The default range is 30 days, which touches two calendar months: two base fees.
    assert (totals["usage_amount"], totals["base_amount"], totals["base_months"]) == (
        0.3, 40.0, 2)
    assert totals["amount"] == 40.3 == round(totals["usage_amount"] + totals["base_amount"], 2)
    assert "base fee of the price table for each calendar month" in report["formula"]


def test_usage_lists_each_rate_once_in_a_stable_order(app, admin):
    lines = [{"index": name, "profile": profile, "retention_days": days,
              "retention_tier": tier, "gb": 1.0, "bytes_ingested": 1000000000,
              "rate_per_gb": rate, "amount": rate}
             for name, profile, days, tier, rate in (
                 ("d", "lean", 365, "1y", 0.07), ("a", "full", 30, "30d", 0.1),
                 ("c", "lean", 30, "30d", 0.07), ("b", "full", 30, "30d", 0.1),
                 ("e", "compact", 90, "90d", 0.05))]

    class Priced(object):
        order = lines

        def estimate(self, start=None, end=None):
            return {"currency": "USD", "priced": True, "total": 0.39, "note": None,
                    "lines": list(self.order)}
    app.services["sysindex"] = Priced()
    first = admin.get("/v1/usage").json_body()["rates"]
    assert [(rate["profile"], rate["retention_tier"], rate["rate_per_gb"]) for rate in first] == [
        ("compact", "90d", 0.05), ("full", "30d", 0.1), ("lean", "30d", 0.07),
        ("lean", "1y", 0.07)]
    Priced.order = list(reversed(lines))
    assert admin.get("/v1/usage").json_body()["rates"] == first


# --------------------------------------------------------------------------- health, status


def test_healthz_is_public(app):
    alive = Client(app).get("/healthz")
    assert alive.status == 200 and alive.json_body()["status"] == "ok"
    assert Client(app).send("HEAD", "/healthz").status == 200


def test_status_reports_the_parts_of_the_server(app, admin, member):
    status = admin.get("/v1/status").json_body()
    assert status["status"] == "ok" and status["version"] == "0.1.0"
    assert status["engine"]["status"] == "ok" and status["engine"]["indexes"] == 2
    assert status["rules"] == {"active": 0, "staging": 0, "paused": 0, "errors": None}
    assert status["sources"] is None
    assert status["reasons"]["sources"] == "The health service is not running."
    assert status["routes"] == {"loaded": ["admin", "auth", "core"], "skipped": []}
    assert status["services"]["running"] == [] and "detect" in status["services"]["missing"]
    assert status["store"]["secret_key_set"] is True
    assert [job["name"] for job in status["scheduler"]["jobs"]] == [
        "housekeeping.sessions", "housekeeping.audit", "housekeeping.usage",
        "housekeeping.cases"]
    assert Client(app).get("/v1/status").status == 401
    assert member("bot@example.com", "agent").get("/v1/status").status == 403


def test_status_says_when_the_engine_is_down(tmp_path):
    class Down(object):
        def list_indexes(self):
            raise OSError("connection refused")
    app = make_app(tmp_path, engine=Down())
    try:
        admin = Client(app)
        admin.setup()
        status = admin.get("/v1/status").json_body()
        assert status["status"] == "down" and status["engine"]["status"] == "down"
        assert "connection refused" in status["engine"]["error"]
        home = admin.get("/v1/home").json_body()
        assert [item["kind"] for item in home["needs_attention"]["items"]] == ["engine_down"]
        assert Client(app).get("/healthz").status == 200  # liveness is about this process
    finally:
        app.close()


# --------------------------------------------------------------------------- GET /v1/home


def test_home_on_an_empty_workspace_shows_the_checklist_and_honest_gaps(app, admin):
    home = admin.get("/v1/home").json_body()
    # only what can be shown is drawn; the rest is null and says why
    assert home["panels"] == ["needs_attention", "getting_started", "ingest",
                              "recent_activity"]
    for name, service in (("alerts", "detect"), ("coverage", "detect"),
                          ("top_entities", "entities"), ("month", "sysindex"),
                          ("connections", "health")):
        assert home[name] is None
        assert home["reasons"][name] == "The %s service is not running." % service
    started = home["getting_started"]
    assert started["total"] == 6 and started["complete"] is False
    assert [step["id"] for step in started["steps"]] == [
        "connect_storage", "connect_source", "see_events", "enable_rules", "add_sink",
        "invite_teammate"]
    assert started["next"]["id"] == "connect_storage"
    assert started["next"]["link"] == {"path": "/connections", "query": {"tab": "storage"}}
    assert home["needs_attention"]["items"] == []
    assert len(home["ingest"]["days"]) == 7
    assert home["ingest"]["today"] == {"gb": 0, "bytes": 0, "events": 0}
    assert home["recent_activity"]["items"][0]["action"] == "auth.setup"


def test_home_reflects_what_has_been_done(app, admin, member, clock):
    member("ann@example.com", "analyst")
    admin.post("/v1/api-keys", {"name": "soon", "expires_in_days": 3})
    app.store.add_usage(index="main", source="aws_cloudtrail", bytes_ingested=2000000000,
                        events_ingested=500)
    app.store.add_usage(index="main", source="aws_cloudtrail", when=clock() - 86400,
                        bytes_ingested=7000000000, events_ingested=700)
    home = admin.get("/v1/home").json_body()
    steps = {step["id"]: step["done"] for step in home["getting_started"]["steps"]}
    assert steps["invite_teammate"] is True and steps["see_events"] is True
    assert steps["connect_source"] is False
    assert home["ingest"]["today"] == {"gb": 2.0, "bytes": 2000000000, "events": 500}
    assert home["ingest"]["average_7d"] == {"gb": round(7.0 / 6, 3),
                                            "bytes": 7000000000 // 6, "events": 116}
    assert home["ingest"]["sources"] == [{"type": "aws_cloudtrail", "name": "aws_cloudtrail"}]
    expiring = home["needs_attention"]["items"]
    assert [item["kind"] for item in expiring] == ["credential_expiring"]
    assert expiring[0]["title"] == 'API key "soon" expires in 3 days'
    recent = [item["action"] for item in home["recent_activity"]["items"]]
    assert "api_key.create" in recent and "session.create" not in recent
    assert len(recent) <= 10


class Health(object):
    """A health service stand-in: one quiet source, and an item for Home."""

    def check(self, ident):
        assert ident == "sources"
        return {"level": "warn", "total": 2, "counts": {"healthy": 1, "quiet": 1}, "items": [
            {"connection_id": "con_2", "name": "GitHub audit log", "source_type": "github",
             "status": "quiet", "level": "warn", "reason": "No events for 3 hours",
             "last_event_at": stamp(3 * 3600)},
            {"connection_id": "con_1", "name": "CloudTrail", "source_type": "aws_cloudtrail",
             "status": "healthy", "level": "ok", "reason": "Events arriving as expected",
             "last_event_at": stamp(60)}]}

    def home_panel(self, name, request):
        if name == "needs_attention":
            return {"items": [{"kind": "source_quiet", "severity": "warning",
                               "title": "GitHub audit log went quiet", "count": 1}]}
        return None


class Priced(object):
    def estimate(self, start=None, end=None):
        return {"currency": "USD", "priced": True, "total": 46.0, "gb_ingested": 23.0,
                "complete": True, "note": None,
                "lines": [{"index": "main", "retention_days": 30, "gb": 23.0,
                           "rate_per_gb": 2.0, "amount": 46.0}]}


def _populate(app, clock):
    """Rules, alerts and the services whose panels read them."""
    store = app.store
    store.create("rules", {"id": "root-login", "name": "Root login", "severity": "high",
                           "status": "active", "query": "user=root",
                           "tags": ["attack.initial_access", "cloud"]})
    store.create("rules", {"id": "mfa-off", "name": "MFA disabled", "severity": "medium",
                           "status": "staging", "query": "event=mfa_off"})
    alice = {"kind": "user", "value": "alice@example.com"}
    for severity, status, entities in (
            ("critical", "open", [alice, {"kind": "ip", "value": "203.0.113.9"}]),
            ("high", "open", [alice]),
            ("low", "closed", [{"kind": "user", "value": "bob@example.com"}])):
        store.create("alerts", {"rule_id": "root-login", "title": "Root login",
                                "status": status, "severity": severity,
                                "entities": entities})
    clock.advance(120)
    store.create("alerts", {"rule_id": "root-login", "title": "Old one", "status":
                            "acknowledged", "severity": "medium",
                            "acknowledged_at": stamp(-120 - 300)})  # five minutes later
    for name, service in (("detect", object()), ("entities", object()),
                          ("sysindex", Priced()), ("health", Health())):
        app.services[name] = service


def test_home_with_every_service_running(app, admin, clock):
    _populate(app, clock)
    home = admin.get("/v1/home").json_body()
    assert home["panels"] == ["needs_attention", "getting_started", "ingest", "alerts",
                              "top_entities", "coverage", "month", "recent_activity"]
    assert home["reasons"] == {}

    alerts = home["alerts"]
    assert alerts["open"] == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert alerts["total_14d"] == 4 and len(alerts["days"]) == 14
    today = alerts["days"][-1]
    assert today["day"] == "2026-12-24T00:00:00Z"
    assert (today["critical"], today["high"], today["medium"], today["low"]) == (1, 1, 1, 1)
    assert alerts["median_ack_seconds"] == 300

    assert home["top_entities"]["users"] == [{"value": "alice@example.com", "alerts": 2},
                                             {"value": "bob@example.com", "alerts": 1}]
    assert home["top_entities"]["ips"] == [{"value": "203.0.113.9", "alerts": 1}]
    assert home["coverage"]["rules"] == {"active": 1, "staging": 1, "paused": 0}
    assert home["coverage"]["tactics"] == {"covered": 1, "total": 14,
                                           "names": ["initial_access"]}
    month = home["month"]
    assert month["month"] == "2026-12" and month["basis"] == "price_table"
    assert month["gb_ingested"] == 23.0 and month["amount"] == 46.0
    assert month["currency"] == "USD" and month["lines"][0]["index"] == "main"
    assert 60.0 < month["projected_amount"] < 62.5  # 23 days and a bit of 31 have passed
    # This table has no base fee, so the amount is all for the GB.
    assert (month["base_amount"], month["usage_amount"]) == (0, 46.0)

    attention = home["needs_attention"]["items"]
    assert [item["kind"] for item in attention] == ["alerts", "source_quiet"]
    assert attention[0]["title"] == "2 open critical and high alerts"
    assert attention[0]["severity"] == "critical" and attention[0]["count"] == 2
    assert attention[0]["link"] == {"path": "/alerts", "query": {"status": "open",
                                                                 "severity": "critical,high"}}
    steps = {step["id"]: step["done"] for step in home["getting_started"]["steps"]}
    assert steps["enable_rules"] is True

    # connection health is computed, and drawn only for a caller with nothing else
    assert "connections" not in home["panels"]
    assert home["connections"]["items"][0] == {
        "id": "con_2", "name": "GitHub audit log", "source_type": "github", "status": "quiet",
        "reason": "No events for 3 hours", "last_event_at": stamp(3 * 3600)}
    assert home["connections"]["counts"] == {"healthy": 1, "quiet": 1}


def test_home_month_shows_the_base_fee_whole_and_projects_only_the_usage(app, admin, clock):
    class WithBase(object):
        def estimate(self, start=None, end=None):
            return {"currency": "USD", "priced": True, "total": 66.0, "gb_ingested": 23.0,
                    "usage_amount": 46.0, "base_amount": 20.0, "base_months": 1,
                    "complete": True, "note": None,
                    "lines": [{"index": "main", "retention_days": 30, "gb": 23.0,
                               "rate_per_gb": 2.0, "amount": 46.0}]}
    app.services["sysindex"] = WithBase()
    month = admin.get("/v1/home").json_body()["month"]
    # The base fee of the month is shown whole however early in the month it is.
    assert (month["base_amount"], month["usage_amount"], month["amount"]) == (20.0, 46.0, 66.0)
    # Only the GB grow with the days left: the base fee is counted once, not scaled.
    scale = (month["projected_amount"] - 20.0) / 46.0
    assert 60.0 / 46.0 < scale < 62.5 / 46.0
    assert month["projected_amount"] < 66.0 * scale


def test_home_is_filtered_by_the_callers_permissions(app, admin, member, clock):
    _populate(app, clock)
    analyst = member("ed@example.com", "analyst").get("/v1/home").json_body()
    assert analyst["panels"][:2] == ["needs_attention", "alerts"]  # alerts lead for analysts
    assert "top_entities" in analyst["panels"] and "coverage" in analyst["panels"]
    for hidden in ("getting_started", "month", "recent_activity"):
        assert hidden not in analyst["panels"] and hidden not in analyst

    shipper = member("di@example.com", "ingest").get("/v1/home").json_body()
    assert shipper["panels"] == ["connections"]       # an ingest-only role: health only
    assert len(shipper["connections"]["items"]) == 2
    assert "alerts" not in shipper and "needs_attention" not in shipper

    admin.post("/v1/roles", {"name": "searcher", "permissions": ["query:run"],
                             "indexes": ["*"]})
    searcher = member("sy@example.com", "searcher").get("/v1/home")
    assert searcher.status == 200 and searcher.json_body()["panels"] == []
    assert Client(app).get("/v1/home").status == 401


def test_home_counts_only_the_alerts_the_callers_data_scope_shows(app, admin, member, clock):
    """Home never says more than the caller's alert list does."""
    _populate(app, clock)     # four alerts that do not say which index they came from
    event = {"_index": "prod", "_time": stamp(0), "user": {"email": "carol@example.com"}}
    app.store.create("alerts", {
        "rule_id": "root-login", "title": "Root login", "status": "open",
        "severity": "critical", "group": {"user.email": "carol@example.com"},
        "samples": [event], "provenance": {"indexes": ["prod"], "title": [], "fields": [],
                                           "group": {"user.email": ["user.email"]}}})
    app.store.create("alerts", {
        "rule_id": "root-login", "title": "Root login", "status": "open", "severity": "high",
        "samples": [dict(event, _index="lab")], "provenance": {"indexes": ["lab"]}})
    admin.post("/v1/roles", {"name": "prod-alerts", "permissions": ["alerts:read", "entities:read"],
                             "indexes": ["prod"]})
    home = member("pat@example.com", "prod-alerts").get("/v1/home").json_body()
    assert home["alerts"]["open"] == {"critical": 1, "high": 0, "medium": 0, "low": 0,
                                      "info": 0}
    assert home["alerts"]["total_14d"] == 1
    attention = home["needs_attention"]["items"]
    assert [item["title"] for item in attention if item["kind"] == "alerts"] \
        == ["1 open critical and high alerts"]
    assert home["top_entities"]["users"] == [{"value": "carol@example.com", "alerts": 1}]
    # the admin's Home counts all six
    everything = admin.get("/v1/home").json_body()["alerts"]
    assert everything["open"]["critical"] == 2 and everything["total_14d"] == 6


def test_a_service_can_supply_a_panel_and_a_broken_one_takes_only_itself_down(app, admin,
                                                                             logs):
    class Detect(object):
        def home_panel(self, name, request):
            if name == "alerts":
                return {"open": {"critical": 2}, "total_14d": 9}
            raise RuntimeError("coverage exploded 4711")

    app.services["detect"] = Detect()
    home = admin.get("/v1/home")
    body = home.json_body()
    assert home.status == 200
    assert body["alerts"] == {"open": {"critical": 2}, "total_14d": 9}
    assert "alerts" not in body["reasons"]
    assert body["coverage"] is None
    assert body["reasons"]["coverage"] == "This panel could not be loaded. The error was logged."
    assert "4711" not in home.data().decode("utf-8")
    assert any("coverage exploded 4711" in line for line in logs)


def test_home_carries_api_headers(admin):
    home = admin.get("/v1/home")
    assert header(home, "cache-control") == "no-store"
    assert error_code(home) is None
