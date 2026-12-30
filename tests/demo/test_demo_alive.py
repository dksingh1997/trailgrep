"""What a visitor sees first after the demo is loaded into the real server app: two weeks
of events, usage and alerts, alert times in order, rules that have run, dashboards with
data, and alerts a reader limited to one index may see."""

import calendar
import collections
import statistics
import time

from trailgrep.api.testing import call
from trailgrep.auth import BUILTIN_ROLES, Principal
from trailgrep.demo import content, workspace
from trailgrep.detect.store import RESOLUTIONS

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday
DAY = 86400.0
SEVERITIES = ("critical", "high", "medium", "low", "info")
INDEXES = {name for name, _, _, _ in workspace.INDEXES}

# Panels that stay empty in the demo, by built-in dashboard. Both read
# `ecs.source.geo.country_iso_code`. CloudTrail and flow records carry no country, so
# only GeoIP enrichment could fill the field for them, and that looks up no
# documentation address.
EMPTY_PANELS = {
    ("aws-activity", "Where calls come from"),
    ("network-flows", "Where flows come from"),
}


def _epoch(text):
    whole = calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))
    fraction = text[19:].rstrip("Z")
    return whole + (float("0" + fraction) if fraction.startswith(".") else 0.0)


def _get(app, path, principal=None, method="GET", body=None):
    response = call(app, app.router, method, path, body, principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def _events(app):
    return [event for name in sorted(INDEXES) for event in app.engine.events(name)]


def _admin(app):
    record = app.store.get_by_unique("users", "demo-admin")
    return Principal("user", user_id=record.id, username="demo-admin")


def test_events_cover_two_weeks_with_a_weekly_and_a_daily_rhythm(served):
    moments = [_epoch(event["_time"]) for event in _events(served["app"])]
    assert NOW - 14 * DAY <= min(moments) and max(moments) < NOW
    per_day = collections.Counter(int(moment // DAY) for moment in moments)
    assert len(per_day) == 15       # fourteen days that end at 14:00 touch fifteen dates
    whole = sorted(per_day)[1:-1]
    weekdays = [per_day[day] for day in whole if time.gmtime(day * DAY).tm_wday < 5]
    weekends = [per_day[day] for day in whole if time.gmtime(day * DAY).tm_wday >= 5]
    assert len(weekdays) == 10 and len(weekends) == 3
    assert min(weekdays) > 1.5 * max(weekends) and min(weekends) > 30
    # 13:00 to 23:00 UTC is the working day of the Boston office, ten hours of 24.
    working = sum(1 for moment in moments if 13 <= time.gmtime(moment).tm_hour < 23)
    assert working > 0.5 * len(moments)


def test_events_arrive_seconds_to_minutes_after_they_happened(served):
    waits = [_epoch(event["_ingest_time"]) - _epoch(event["_time"])
             for event in _events(served["app"])]
    assert min(waits) >= 0 and max(waits) <= 180
    assert 20 <= statistics.median(waits) <= 150
    assert len({int(wait) for wait in waits}) > 20       # not one fixed delay


def test_usage_is_counted_on_each_day(served):
    app, summary = served["app"], served["summary"]
    rows = app.store.usage(group_by=("day",))
    assert len(rows) == 15 and rows[0]["day"] == "2026-12-06" and rows[-1]["day"] == "2026-12-20"
    for row in rows:
        assert row["events_ingested"] > 0 and row["bytes_ingested"] > 0, row
        assert row["queries_run"] > 0 and row["events_scanned"] > 0, row
    assert sum(row["events_ingested"] for row in rows) == summary["events"]
    by_source = app.store.usage(group_by=("source",))
    assert set(summary["sources"]) <= {row["source"] for row in by_source}


def test_home_has_a_week_of_ingest_and_two_weeks_of_alerts(served):
    app, summary = served["app"], served["summary"]
    home = _get(app, "/v1/home")
    ingest = home["ingest"]
    per_day = [sum(entry["events"] for entry in day["by_source"].values())
               for day in ingest["days"]]
    assert len(per_day) == 7 and min(per_day) > 50
    assert ingest["average_7d"]["events"] > 100 and ingest["today"]["events"] > 50
    alerts = home["alerts"]
    raised = [sum(day[name] for name in SEVERITIES) for day in alerts["days"]]
    assert len(raised) == 14 and min(raised) >= 1
    # The fourteen day buckets start at midnight; the demo starts at 14:00 the day before.
    first = alerts["days"][0]["day"][:19]
    since = [record for record in app.store.list_all("alerts")
             if record.body["created_at"][:19] >= first]
    assert alerts["total_14d"] == len(since) >= summary["alerts"]["total"] - 4
    assert alerts["total_14d"] - 3 <= sum(raised) <= alerts["total_14d"]
    assert 10 * 60 <= alerts["median_ack_seconds"] <= 4 * 3600
    assert sum(alerts["open"].values()) == summary["alerts"]["by_status"]["open"]
    assert home["month"]["gb_ingested"] > 0


def test_nothing_is_wrong_on_arrival(served, monkeypatch):
    # The storage check reads the disk of the machine the tests run on and warns under
    # a tenth of free room. That says nothing of the demo, so the disk here has room.
    from trailgrep.health import checks
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(checks.shutil, "disk_usage",
                        lambda path: usage(200 << 30, 100 << 30, 100 << 30))
    # The answer is kept for a while, and an earlier test of this module may have had it
    # made with the real disk: the checks are run again.
    health = _get(served["app"], "/v1/health?refresh=true")
    assert health["status"] == "ok", health


def test_alerts_are_worked_after_they_are_raised(served):
    app, summary = served["app"], served["summary"]
    records = app.store.list_all("alerts")
    statuses = collections.Counter(record.body["status"] for record in records)
    assert min(statuses[name] for name in ("open", "acknowledged", "closed")) >= 5
    assert {name: statuses[name] for name in ("open", "acknowledged", "closed")} == {
        name: summary["alerts"]["by_status"][name] for name in ("open", "acknowledged", "closed")}
    waits = []
    for record in records:
        body = record.body
        created = _epoch(record.created_at)
        assert NOW - 14 * DAY <= created <= NOW
        assert abs(_epoch(body["created_at"]) - created) < 1    # the record is back-dated too
        assert created <= _epoch(record.updated_at) <= NOW
        if body["status"] == "open":
            assert body["acknowledged_at"] is None and body["closed_at"] is None
            assert body["resolution"] is None
            continue
        acknowledged = _epoch(body["acknowledged_at"])
        waits.append(acknowledged - created)
        assert 3 * 60 <= acknowledged - created <= 15 * 3600 + 60, body["title"]
        assert acknowledged <= NOW
        if body["status"] == "closed":
            assert acknowledged <= _epoch(body["closed_at"]) <= NOW
            assert body["resolution"] in RESOLUTIONS
        else:
            assert body["closed_at"] is None and body["resolution"] is None
    assert 10 * 60 <= statistics.median(waits) <= 4 * 3600
    resolutions = {record.body["resolution"] for record in records} - {None}
    assert len(resolutions) >= 2
    assert sum(1 for record in records if record.body["assignee"]) >= 3
    cases = {entry["id"] for entry in summary["cases"]}
    in_case = [record for record in records if record.body["case_id"]]
    assert in_case and {record.body["case_id"] for record in in_case} == cases
    for case_id in cases:
        opened = _epoch(app.store.get("cases", case_id).created_at)
        linked = [record for record in in_case if record.body["case_id"] == case_id]
        assert max(_epoch(record.created_at) for record in linked) < opened <= NOW


def test_rules_that_were_evaluated_have_a_run(served):
    app, summary = served["app"], served["summary"]
    rows = {row["rule_id"]: row for row in _get(app, "/v1/rules/health?limit=1000")["items"]}
    assert len(rows) == summary["rules"]
    never = {rule_id for rule_id, row in rows.items() if not row["last_run_at"]}
    assert never == set(summary["not_replayed"]) and len(never) < 10
    assert len(rows) - len(never) == summary["rules_run"]
    fired = {record.body["rule_id"] for record in app.store.list_all("alerts")}
    assert len(fired) == summary["rules_fired"] > 30
    for rule_id in fired:
        row = rows[rule_id]
        assert row["last_run_at"] and row["last_error"] is None, rule_id
        assert row["never_fired"] is False and row["alerts"] >= 1, rule_id


def test_built_in_dashboards_are_installed_and_their_panels_have_data(served):
    app, summary = served["app"], served["summary"]
    admin = _admin(app)
    boards = _get(app, "/v1/dashboards?limit=50", admin)["items"]
    assert sorted(board["builtin"] for board in boards) == sorted(content.DASHBOARDS)
    assert sorted(board["name"] for board in boards) == sorted(summary["dashboards"])
    panels = 0
    empty = set()
    for board in boards:
        ran = _get(app, "/v1/dashboards/%s/run" % board["id"], admin, "POST", {})
        assert (ran["range"]["start"], ran["range"]["end"]) != (None, None)
        for panel in ran["panels"]:
            panels += 1
            assert panel["status"] == "ok", (board["name"], panel["title"], panel.get("error"))
            data = panel.get("data") or {}
            nothing = not (panel.get("meta") or {}).get("matched")
            if data.get("kind") == "stat" and data.get("value") in (None, 0):
                nothing = True
            if data.get("kind") == "table" and not data.get("rows"):
                nothing = True
            if nothing:
                empty.add((board["builtin"], panel["title"]))
    assert panels >= 80
    assert empty <= EMPTY_PANELS, sorted(empty - EMPTY_PANELS)


def test_every_alert_names_the_indexes_its_events_came_from(served):
    for record in served["app"].store.list_all("alerts"):
        origin = record.body["provenance"]["indexes"]
        assert origin and set(origin) <= INDEXES, record.body["rule_id"]
        for sample in record.body.get("samples") or []:
            if isinstance(sample, dict) and "_index" in sample:
                assert sample["_index"] in origin, record.body["rule_id"]


def test_an_analyst_limited_to_one_index_sees_the_alerts_of_that_index(served):
    app = served["app"]
    app.store.create("roles", {
        "name": "identity-analyst", "description": "The analyst role, for one index.",
        "permissions": list(BUILTIN_ROLES["analyst"]["permissions"]),
        "indexes": ["demo-identity"]})
    user = app.auth.create_user("identity-analyst-1", None, roles=["identity-analyst"])
    scoped = Principal("user", user_id=user.id, username="identity-analyst-1")
    stored = app.store.list_all("alerts")
    wanted = {record.id for record in stored
              if set(record.body["provenance"]["indexes"]) == {"demo-identity"}}
    seen = _get(app, "/v1/alerts?limit=200", scoped)["items"]
    assert {alert["id"] for alert in seen} == wanted
    assert 10 <= len(wanted) < len(stored)
    assert len({alert["rule_id"].split(".")[0] for alert in seen}) >= 3
    one = _get(app, "/v1/alerts/%s" % seen[0]["id"], scoped)
    assert one["id"] == seen[0]["id"]
    hidden = next(record.id for record in stored if record.id not in wanted)
    assert call(app, app.router, "GET", "/v1/alerts/%s" % hidden,
                principal=scoped).status in (403, 404)
    everything = _get(app, "/v1/alerts?limit=200", _admin(app))["items"]
    assert len(everything) == len(stored)


def test_one_line_says_what_was_loaded(served):
    summary, line = served["summary"], served["summary"]["line"]
    assert "\n" not in line
    assert line.startswith("Demo data loaded: %d events of 10 source types over 14 days in 4 "
                           "indexes (demo-cloud, demo-identity, demo-endpoint, demo-network), "
                           "10 connections, " % summary["events"])
    assert "%d alerts (" % summary["alerts"]["total"] in line
    assert line.endswith("%d cases, %d dashboards." % (len(summary["cases"]),
                                                      len(content.DASHBOARDS)))
    # How long the load took differs from load to load: it is beside the sentence.
    assert "second" not in line and summary["seconds"] > 0
    assert "demo: %s Loading took %.1f seconds." % (line, summary["seconds"]) in served["logs"]


def test_rule_runs_are_still_known_after_a_restart(tmp_path):
    import pytest

    from trailgrep import demo
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    engine = FakeEngine()

    def start():
        return App({"data_dir": str(tmp_path), "scheduler": False}, engine=engine,
                   clock=lambda: NOW, env={"TRAILGREP_SECRET_KEY": "k" * 40},
                   log=lambda message: None, auth_overrides={"password_iterations": 1000})

    summary = demo.seed(start(), days=2, events=2000, now=NOW, seed=1)
    again = start()
    rows = _get(again, "/v1/rules/health?limit=1000")["items"]
    ran = [row for row in rows if row["last_run_at"]]
    assert len(rows) == summary["rules"] and len(ran) == summary["rules_run"] > 600
    assert {row["last_run_at"][:19] for row in ran} == {"2026-12-20T14:00:00"}
    assert demo.status(again)["present"] is True
