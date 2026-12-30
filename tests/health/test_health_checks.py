"""The health checks: what each reports, and that a missing service is `unknown`."""

import collections

from trailgrep.api.testing import FakeApp
from trailgrep.health import checks
from trailgrep.health.checks import (check_engine, check_ingest, check_rules, check_sinks,
                                  check_sources, check_storage, human_bytes, human_duration,
                                  run_check, worst)

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
REQUIRED = {"id", "name", "status", "level", "summary", "detail", "fix", "headline", "path"}


def make(services=None, **kwargs):
    app = FakeApp(now=lambda: NOW, **kwargs)
    app.services.update(services or {})
    return app


def source(ident, status, name=None, reason="Events arriving as expected"):
    return {"connection_id": ident, "name": name or ident, "source_type": "aws:cloudtrail",
            "status": status, "reason": reason, "last_event_at": "2026-12-21T11:58:00Z",
            "lag_p50_seconds": 41, "lag_p95_seconds": 96, "events_1h": 120,
            "bad_records_24h": 0, "warnings": []}


class Connections(object):
    def __init__(self, rows):
        self.rows = rows

    def health_all(self):
        return self.rows


def delivery(app, sink, status, time, error=None, name=None, kind="webhook"):
    return app.store.create("deliveries", {
        "sink_id": sink, "sink_name": name or sink, "sink_type": kind, "status": status,
        "time": time, "error": error, "attempt": 1})


def test_words():
    assert worst(["ok", "unknown"]) == "ok"
    assert worst(["ok", "warn", "unknown"]) == "warn"
    assert worst(["warn", "fail"]) == "fail"
    assert worst(["unknown"]) == "unknown" and worst([]) == "unknown"
    assert human_bytes(999) == "999 bytes" and human_bytes(41200000000) == "41.2 GB"
    assert human_duration(38) == "38 seconds" and human_duration(60) == "1 minute"
    assert human_duration(13200) == "3 hours 40 minutes"
    assert human_duration(2 * 86400) == "2 days"


# --------------------------------------------------------------------------- sources


def test_sources_without_the_connections_service_are_unknown():
    found = check_sources(make(), NOW)
    assert REQUIRED <= set(found)
    assert found["level"] == "unknown" and found["status"] == "unknown"
    assert "not running" in found["summary"] and found["fix"]
    assert found["items"] == [] and found["total"] == 0


def test_sources_from_the_connections_service():
    app = make()
    app.services["connections"] = Connections([
        source("con_01", "healthy", "CloudTrail"),
        source("con_02", "quiet", "GitHub audit log",
               "No events for 3 hours 40 minutes; this source usually sends one every 6 minutes"),
        source("con_03", "paused", "Old trail"),
    ])
    found = check_sources(app, NOW)
    assert found["level"] == "warn" and found["status"] == "degraded"
    assert found["summary"] == "1 healthy, 1 quiet, 1 paused"
    assert found["headline"] == "1 source is quiet"
    assert "GitHub audit log" in found["fix"] and "3 hours 40 minutes" in found["fix"]
    assert [item["status"] for item in found["items"]] == ["quiet", "healthy", "paused"]
    assert set(found["items"][0]) == {
        "connection_id", "name", "source_type", "status", "level", "reason", "warnings",
        "last_event_at", "lag_p50_seconds", "lag_p95_seconds", "events_1h", "bad_records_24h"}
    assert found["counts"] == {"healthy": 1, "quiet": 1, "paused": 1} and found["total"] == 3


def test_a_source_that_delivers_wrong_data_is_a_warning_not_healthy():
    app = make()
    wrong = ("38 of the 412 events read in the last hour (9.2%) have no time that could be "
             "read, and got the time of the event before them or of their file.")
    app.services["connections"] = Connections([
        source("con_01", "healthy", "CloudTrail"),
        source("con_02", "warning", "App logs", wrong),
        source("con_03", "warning", "Okta", "1 file could not be read"),
        source("con_04", "delayed", "GitHub", "The vendor is rate limiting."),
    ])
    found = check_sources(app, NOW)
    assert found["level"] == "warn" and found["status"] == "degraded"
    assert found["summary"] == "1 healthy, 2 warning, 1 delayed"
    assert found["headline"] == "1 source is delayed, 2 sources deliver data that is wrong"
    assert [(item["status"], item["level"]) for item in found["items"]] == [
        ("delayed", "warn"), ("warning", "warn"), ("warning", "warn"), ("healthy", "ok")]
    assert found["counts"] == {"healthy": 1, "warning": 2, "delayed": 1}
    # With nothing else wrong, the warning is what the check points at.
    app.services["connections"] = Connections([source("con_01", "healthy", "CloudTrail"),
                                               source("con_02", "warning", "App logs", wrong)])
    found = check_sources(app, NOW)
    assert found["level"] == "warn" and "App logs" in found["fix"] and "38 of the 412" in found[
        "fix"]
    assert found["headline"] == "1 source delivers data that is wrong"


def test_sources_fail_only_when_every_working_source_fails():
    app = make()
    app.services["connections"] = Connections([source("con_01", "failing"),
                                               source("con_02", "healthy")])
    assert check_sources(app, NOW)["level"] == "warn"
    app.services["connections"] = Connections([source("con_01", "failing"),
                                               source("con_02", "paused")])
    found = check_sources(app, NOW)
    assert found["level"] == "fail" and found["status"] == "down"
    assert found["headline"] == "1 source is failing"
    app.services["connections"] = Connections([])
    found = check_sources(app, NOW)
    assert found["level"] == "ok" and "No sources" in found["summary"]


def test_sources_from_a_service_that_only_answers_per_connection():
    app = make()
    okta = app.store.create("connections", {"name": "Okta", "source_type": "okta:system",
                                            "method": "pull"})
    github = app.store.create("connections", {"name": "GitHub", "source_type": "github:audit",
                                              "method": "pull"})

    class PerConnection(object):
        def health(self, ident):
            if ident == github.id:
                raise RuntimeError("state file is locked")
            return {"status": "delayed", "reason": "The vendor is rate limiting."}

    app.services["connections"] = PerConnection()
    found = check_sources(app, NOW)
    by_id = {item["connection_id"]: item for item in found["items"]}
    assert by_id[okta.id]["status"] == "delayed" and by_id[okta.id]["name"] == "Okta"
    assert by_id[github.id]["status"] == "unknown" and "locked" in by_id[github.id]["reason"]
    assert by_id[github.id]["source_type"] == "github:audit"
    assert found["level"] == "warn"

    app.services["connections"] = object()   # a service that reports nothing
    found = check_sources(app, NOW)
    assert found["level"] == "unknown" and "does not report health" in found["summary"]


# ----------------------------------------------------------------------------- rules


def test_rules_without_detect_are_unknown():
    found = check_rules(make(), NOW)
    assert found["level"] == "unknown" and "not running" in found["summary"]
    assert found["items"] == []


def test_rules_from_rule_health():
    class Detect(object):
        def rule_health(self):
            return [
                {"rule_id": "rul_001", "name": "Root console sign-in", "run_ms_p95": 3,
                 "last_run_at": "2026-12-21T11:59:30Z", "errors_24h": 0},
                {"rule_id": "rul_014", "name": "Impossible travel", "run_ms_p95": 0,
                 "last_error": "lookup table 'geoip_city' is missing", "errors_24h": 1440},
                {"rule_id": "rul_020", "name": "Wide scan", "run_ms_p95": 45000},
                {"rule_id": "rul_030", "name": "Rare one", "never_fired": True},
            ]

    app = make()
    app.services["detect"] = Detect()
    found = check_rules(app, NOW)
    assert [item["status"] for item in found["items"]] == ["error", "slow", "never_fired", "ok"]
    assert found["level"] == "warn"
    assert found["summary"] == "4 running, 1 with errors, 1 slow, 1 never fired"
    assert found["headline"] == "1 rule has errors"
    assert "Impossible travel" in found["fix"] and "geoip_city" in found["fix"]
    assert set(found["items"][0]) >= {"rule_id", "name", "status", "last_run_at", "last_error",
                                      "run_ms_p95", "errors_24h", "never_fired"}
    # a rule that never fired is listed but does not turn the dot amber
    never = [item for item in found["items"] if item["status"] == "never_fired"][0]
    assert never["level"] == "ok"


def test_rules_pass_on_noise_mutes_catch_up_and_waiting():
    """The detect service says more about a rule than whether it runs. The health rows
    carry it as given, and the summary counts it; none of it is an error."""
    catch_up = {"supported": True, "pending": False, "windows_missed": 3,
                "windows_evaluated": 3, "note": None}
    waiting = {"reason": "lookup table 'vip_users' does not exist yet",
               "since": "2026-12-21T11:00:00Z"}

    class Detect(object):
        def rule_health(self):
            return [
                {"rule_id": "rul_001", "name": "Root console sign-in",
                 "alerts_per_day": 62.5, "false_positive_share": 0.8, "noisy": True,
                 "muted": False, "catch_up": catch_up, "waiting": None},
                {"rule_id": "rul_002", "name": "Trail stopped", "alerts_per_day": 0.0,
                 "false_positive_share": 0.0, "noisy": False, "muted": True,
                 "catch_up": None, "waiting": waiting},
                {"rule_id": "rul_003", "name": "From an older service"},
            ]

    found = check_rules(make(services={"detect": Detect()}), NOW)
    rows = dict((item["rule_id"], item) for item in found["items"])
    assert rows["rul_001"]["alerts_per_day"] == 62.5
    assert rows["rul_001"]["false_positive_share"] == 0.8
    assert rows["rul_001"]["noisy"] is True and rows["rul_001"]["muted"] is False
    assert rows["rul_001"]["catch_up"] == catch_up and rows["rul_001"]["waiting"] is None
    assert rows["rul_002"]["muted"] is True and rows["rul_002"]["waiting"] == waiting
    assert rows["rul_002"]["noisy"] is False and rows["rul_002"]["catch_up"] is None
    # A service that does not say: None, never a guess.
    for key in ("alerts_per_day", "false_positive_share", "noisy", "muted", "catch_up",
                "waiting"):
        assert rows["rul_003"][key] is None, key
    assert found["level"] == "ok" and found["headline"] is None      # noise is not an error
    assert all(item["status"] == "ok" for item in found["items"])
    assert found["summary"] == "3 running, 1 noisy, 1 muted, 1 waiting"


FULL_NOTE = ("This rule has seen more than 50000 combinations. The 120 not seen for the "
             "longest were dropped, and one of them will look new when it returns. Narrow "
             "the rule's filter, or use fewer or coarser fields.")


def seen_status(entries, notes=(), evicted=0):
    """What `detect` reports for a first-seen rule (`SeenSet.status`)."""
    return {"entries": entries, "cap": 50000, "since": "2026-11-21T12:00:00Z",
            "seeded": True, "complete": True, "quiet_until": None,
            "covered_to": "2026-12-21T11:55:00Z", "full": bool(evicted), "evicted": evicted,
            "notes": list(notes)}


def test_a_first_seen_rule_shows_how_much_it_remembers_and_its_note():
    full = seen_status(50000, [FULL_NOTE], evicted=120)
    small = seen_status(412)

    class Detect(object):
        def rule_health(self):
            return [
                {"rule_id": "rul_001", "name": "New country for a user", "seen": full},
                {"rule_id": "rul_002", "name": "New admin tool", "seen": small},
                {"rule_id": "rul_003", "name": "Root console sign-in", "seen": None},
                {"rule_id": "rul_004", "name": "From an older service"},
            ]

    found = check_rules(make(services={"detect": Detect()}), NOW)
    rows = dict((item["rule_id"], item) for item in found["items"])
    assert rows["rul_001"]["seen"] == full and rows["rul_001"]["notes"] == [FULL_NOTE]
    assert rows["rul_002"]["seen"] == small and rows["rul_002"]["notes"] == []
    for ident in ("rul_003", "rul_004"):                 # not a first-seen rule, or not said
        assert rows[ident]["seen"] is None and rows[ident]["notes"] == []
    # The rule still runs: its note is shown, and nothing turns amber.
    assert rows["rul_001"]["status"] == "ok" and rows["rul_001"]["level"] == "ok"
    assert found["level"] == "ok" and found["headline"] is None
    assert found["summary"] == "4 running, 1 with an incomplete first-seen history"
    assert found["fix"] == "Rule \"New country for a user\": " + FULL_NOTE


def test_first_seen_notes_give_way_to_errors_and_are_counted_together():
    unread = {"notes": ["What this rule has seen could not be read: OSError: disk"]}

    class Detect(object):
        rows = [
            {"rule_id": "rul_001", "name": "New country", "seen": seen_status(
                50000, [FULL_NOTE], evicted=120)},
            {"rule_id": "rul_002", "name": "New tool", "seen": unread},
            {"rule_id": "rul_003", "name": "New port", "seen": seen_status(
                50000, ["  spread over\n two lines  ", "", None, 7], evicted=1)},
        ]

        def rule_health(self):
            return list(self.rows)

    detect = Detect()
    found = check_rules(make(services={"detect": detect}), NOW)
    assert found["summary"] == "3 running, 3 with an incomplete first-seen history"
    assert found["fix"] == ("Rule \"New country\": " + FULL_NOTE + " 2 more rules have such "
                            "a note; each rule's row shows its own.")
    rows = dict((item["rule_id"], item) for item in found["items"])
    assert rows["rul_002"]["notes"] == unread["notes"]
    assert rows["rul_003"]["notes"] == ["spread over two lines"]     # only sentences are kept

    # A rule that fails is the first thing to fix; the note stays on its row.
    detect.rows = [dict(detect.rows[0], last_error="index main does not exist"),
                   detect.rows[1]]
    found = check_rules(make(services={"detect": detect}), NOW)
    assert found["level"] == "warn" and found["headline"] == "1 rule has errors"
    assert found["fix"].startswith("Fix the rule \"New country\"")
    assert found["summary"] == ("2 running, 1 with errors, 2 with an incomplete first-seen "
                                "history")
    assert found["items"][0]["notes"] == [FULL_NOTE]
    detect.rows = [detect.rows[1], {"rule_id": "rul_009", "name": "Other", "seen": unread}]
    found = check_rules(make(services={"detect": detect}), NOW)
    assert found["fix"].endswith("1 more rule has such a note; each rule's row shows its own.")


def test_rules_from_the_evaluator_maps():
    Detect = collections.namedtuple("Detect", "errors last_run")
    app = make()
    for ident, name, status in (("aws.root.login", "Root sign-in", "active"),
                                ("aws.trail.stopped", "Trail stopped", "active"),
                                ("old.rule", "Old", "paused")):
        app.store.create("rules", {"id": ident, "name": name, "status": status,
                                   "severity": "high", "query": "*"})
    app.services["detect"] = Detect(
        errors={"aws.trail.stopped": {"error": "QueryError: unknown field",
                                      "time": "2026-12-21T11:59:00Z"}},
        last_run={"aws.root.login": {"time": "2026-12-21T11:59:30Z", "detections": 0}})
    found = check_rules(app, NOW)
    assert [(item["rule_id"], item["status"]) for item in found["items"]] == [
        ("aws.trail.stopped", "error"), ("aws.root.login", "ok")]
    assert found["items"][0]["last_error"] == "QueryError: unknown field"
    assert found["items"][1]["last_run_at"] == "2026-12-21T11:59:30Z"
    assert found["level"] == "warn" and found["counts"] == {"error": 1, "ok": 1}

    app.services["detect"] = object()
    assert check_rules(app, NOW)["level"] == "unknown"


def test_rules_fail_when_every_rule_errors():
    class Detect(object):
        def rule_health(self):
            return {"items": [{"rule_id": "a", "name": "A", "last_error": "boom"}]}

    app = make()
    app.services["detect"] = Detect()
    found = check_rules(app, NOW)
    assert found["level"] == "fail" and found["status"] == "down"


# ----------------------------------------------------------------------------- sinks


def test_sinks_with_nothing_set_up():
    found = check_sinks(make(), NOW)
    assert found["level"] == "ok" and found["items"] == []
    assert "No alert destinations" in found["summary"] and found["fix"]


def test_sink_failure_rates_from_deliveries():
    app = make()
    for minute in range(8):
        delivery(app, "snk_01", "delivered", "2026-12-21T11:%02d:00Z" % minute, name="#sec-alerts",
                 kind="slack")
    for minute in range(3):
        delivery(app, "snk_03", "failed", "2026-12-21T10:%02d:00Z" % minute,
                 error="HTTP 401: the signing secret was rejected", name="SOAR webhook")
    delivery(app, "snk_03", "retrying", "2026-12-21T10:05:00Z", name="SOAR webhook")
    delivery(app, "snk_03", "skipped", "2026-12-21T10:06:00Z", name="SOAR webhook")
    # one failure in twenty, then recovered: some failures, not failing
    for minute in range(19):
        delivery(app, "snk_02", "delivered", "2026-12-21T09:%02d:00Z" % (minute + 10),
                 name="On-call", kind="pagerduty")
    delivery(app, "snk_02", "failed", "2026-12-21T09:05:00Z", error="HTTP 503", name="On-call",
             kind="pagerduty")
    # older than a day: not counted
    delivery(app, "snk_01", "failed", "2026-12-19T09:05:00Z", error="old", name="#sec-alerts")

    found = check_sinks(app, NOW)
    by_id = {item["sink_id"]: item for item in found["items"]}
    assert [item["sink_id"] for item in found["items"]] == ["snk_03", "snk_01", "snk_02"]
    bad = by_id["snk_03"]
    assert bad["status"] == "failing" and bad["failures_24h"] == 3 and bad["failure_rate"] == 1.0
    assert bad["last_error"] == "HTTP 401: the signing secret was rejected"
    assert bad["last_delivery_at"] is None and bad["retries_24h"] == 1 and bad["skipped_24h"] == 1
    assert bad["kind"] == "webhook" and bad["name"] == "SOAR webhook"
    good = by_id["snk_01"]
    assert good["status"] == "healthy" and good["failures_24h"] == 0 and good["last_error"] is None
    assert good["last_delivery_at"] == "2026-12-21T11:07:00Z" and good["deliveries_24h"] == 8
    mostly = by_id["snk_02"]
    assert mostly["status"] == "healthy" and mostly["failure_rate"] == 0.05
    assert mostly["last_error"] is None
    assert found["level"] == "warn" and found["status"] == "degraded"
    assert found["summary"] == "2 delivering, 1 failing"
    assert found["headline"] == "1 alert destination is failing"
    assert "SOAR webhook" in found["fix"] and "3 of 3 deliveries" in found["fix"]
    assert set(bad) >= {"sink_id", "name", "kind", "status", "last_delivery_at",
                        "failures_24h", "last_error"}


def test_sinks_degraded_and_all_failing():
    app = make()
    for minute in range(8):
        delivery(app, "snk_01", "delivered", "2026-12-21T11:%02d:00Z" % minute)
    delivery(app, "snk_01", "failed", "2026-12-21T11:30:00Z", error="HTTP 500")
    found = check_sinks(app, NOW)
    assert found["items"][0]["status"] == "degraded" and found["level"] == "warn"
    assert found["items"][0]["last_error"] == "HTTP 500"

    app = make()
    delivery(app, "snk_09", "failed", "2026-12-21T11:30:00Z", error="HTTP 500")
    found = check_sinks(app, NOW)
    assert found["level"] == "fail" and found["status"] == "down"


def test_stored_sinks_without_deliveries_are_idle():
    app = make()
    record = app.store.create("sinks", {"name": "Pager", "type": "pagerduty",
                                        "config": {"routing_key": "example-routing-key"}})
    found = check_sinks(app, NOW)
    assert found["level"] == "ok" and found["total"] == 1
    item = found["items"][0]
    assert item["sink_id"] == record.id and item["status"] == "idle" and item["name"] == "Pager"
    assert item["failure_rate"] is None and item["kind"] == "pagerduty"


# ------------------------------------------------------------------- engine and ingest


def test_engine_reachable_counts_ordinary_indexes():
    app = make()
    app.engine.add("main", [{"_time": "2026-12-21T11:00:00.000Z", "a": 1}])
    app.engine.add("audit", [{"_time": "2026-12-21T11:00:00.000Z", "a": 1}])
    found = check_engine(app, NOW)
    assert found["level"] == "ok" and found["reachable"] is True
    assert found["indexes"] == 1 and found["system_indexes"] == 1
    assert found["summary"].startswith("Reachable, 1 index")
    assert found["events"] is None and found["size_bytes"] is None   # this engine has no describe


def test_engine_sizes_when_the_engine_can_describe():
    class Engine(object):
        def health(self):
            return True

        def list_indexes(self):
            return ["main", "app", "usage"]

        def describe(self, name):
            if name == "app":
                raise RuntimeError("no such index")
            return {"num_published_docs": 1200, "size_published_splits": 5000000}

    app = make(engine=Engine())
    found = check_engine(app, NOW)
    assert found["indexes"] == 2 and found["events"] == 1200 and found["size_bytes"] == 5000000
    # `app` could not be described, so the sums are a floor and the answer says so.
    assert found["partial"] is True and found["indexes_counted"] == 1
    assert found["summary"] == ("Reachable, 2 indexes, at least 1,200 events, 5.0 MB "
                                "(counted in 1 of them)")
    assert found["per_index"] == [{"name": "app", "events": None, "size_bytes": None},
                                  {"name": "main", "events": 1200, "size_bytes": 5000000}]


def test_engine_down():
    class Down(object):
        def health(self):
            return False

        def list_indexes(self):
            raise AssertionError("not asked")

    class Broken(object):
        def list_indexes(self):
            raise OSError("connection refused")

    found = check_engine(make(engine=Down()), NOW)
    assert found["level"] == "fail" and found["status"] == "down" and found["reachable"] is False
    assert "does not answer its health check" in found["summary"] and "engine_url" in found["fix"]
    found = check_engine(make(engine=Broken()), NOW)
    assert found["level"] == "fail" and "connection refused" in found["summary"]


def delay(p50, p95, events=1840, basis="object_modified", expected=900.0, sustained=False):
    return {"p50": p50, "p95": p95, "measured_events": events, "window": "15m",
            "window_start": "2026-12-21T11:30:00Z", "basis": basis,
            "expected_seconds": expected, "sustained": sustained}


def delayed_row(ident, name, figure, paused=False, **more):
    row = {"connection_id": ident, "name": name, "source_type": "aws:cloudtrail",
           "method": "s3", "paused": paused, "delay": figure,
           "delayed": bool(figure and figure["sustained"] and not paused)}
    row.update(more)
    return row


class Delays(object):
    """The connections service as far as the ingest check reads it."""

    def __init__(self, rows):
        self.rows = rows
        self.asked = []

    def delays(self, now=None):
        self.asked.append(now)
        return self.rows


def ingest(rows):
    service = Delays(rows)
    return check_ingest(make(services={"connections": service}), NOW), service


def test_ingest_reads_the_delay_of_live_data_from_the_connections_service():
    found, service = ingest([
        delayed_row("con_01", "Production CloudTrail", delay(41.2, 97.0)),
        delayed_row("con_02", "Okta", delay(12.0, 30.5, events=60, basis="vendor_publish"))])
    assert service.asked == [NOW]                      # one cheap call, at the check's time
    assert REQUIRED <= set(found)
    assert found["level"] == "ok" and found["fix"] is None and found["headline"] is None
    assert found["summary"] == (
        "Delay p95 1 minute, median 41 seconds at the slowest source (Production "
        "CloudTrail); 2 sources measured over 1900 live events")
    assert found["lag_p95_seconds"] == 97 and found["lag_p50_seconds"] == 41
    assert found["measured_events"] == 1900 and found["measured_sources"] == 2
    assert found["delayed_sources"] == 0 and found["window"] == "15m"
    assert found["basis"] == "object_modified"
    assert found["source"] == {"connection_id": "con_01", "name": "Production CloudTrail"}
    assert [item["connection_id"] for item in found["sources"]] == ["con_01", "con_02"]
    assert found["sources"][1] == {
        "connection_id": "con_02", "name": "Okta", "source_type": "aws:cloudtrail",
        "method": "s3", "paused": False, "delayed": False, "p50_seconds": 12.0,
        "p95_seconds": 30.5, "measured_events": 60, "window": "15m",
        "window_start": "2026-12-21T11:30:00Z", "basis": "vendor_publish",
        "expected_seconds": 900.0, "sustained": False}


def test_ingest_never_reads_events_to_measure_lag():
    """The false alarm this replaces: after a backfill or the demo seed the newest
    events are hours or days old, and the check called that "arriving late". The age
    of an event is not a delay, so the check must not look at events at all."""
    app = make(services={"connections": Delays([
        delayed_row("con_01", "Backfilled CloudTrail", None),
        delayed_row("con_02", "Demo data", None)])})
    app.engine.add("main", [{"_time": "2026-12-18T08:00:00.000Z",          # three days old
                             "_ingest_time": "2026-12-21T11:59:00.000Z"}
                            for _ in range(100)])

    def refuse(*args, **kwargs):
        raise AssertionError("the ingest check must not run a query")

    app.query = refuse
    app.engine.search = refuse
    found = check_ingest(app, NOW)
    assert found["level"] == "ok" and found["status"] == "ok"
    assert found["headline"] is None and found["fix"] is None
    assert found["summary"] == (
        "No live data was measured in the last 24 hours. Backfills, replays and demo "
        "data are not measured: old events that arrive on time are not late.")
    assert found["lag_p95_seconds"] is None and found["lag_p50_seconds"] is None
    assert found["measured_sources"] == 0 and found["sources"] == []


def test_ingest_warns_only_for_a_delay_the_connections_service_calls_sustained():
    late = delay(9000.0, 12000.0, expected=900.0, sustained=True)
    found, _ = ingest([delayed_row("con_01", "Production CloudTrail", delay(41.0, 97.0)),
                       delayed_row("con_02", "GitHub audit log", late)])
    assert found["level"] == "warn" and found["status"] == "degraded"
    assert found["headline"] == "data from 1 source is arriving 3 hours 20 minutes late"
    assert found["fix"] == (
        'Data from "GitHub audit log" is indexed about 3 hours 20 minutes after it '
        "becomes available. Up to 15 minutes is normal for this source. Open the "
        "connection to see why it is behind.")
    assert found["lag_p95_seconds"] == 12000 and found["delayed_sources"] == 1
    assert found["source"]["connection_id"] == "con_02"

    # One slow window is not an alarm, however slow: the service did not call it delayed.
    once = delay(9000.0, 12000.0, expected=900.0, sustained=False)
    found, _ = ingest([delayed_row("con_02", "GitHub audit log", once)])
    assert found["level"] == "ok" and found["headline"] is None
    assert found["lag_p95_seconds"] == 12000          # the figure is still shown

    # A paused connection is never late, whatever its last windows were.
    row = delayed_row("con_02", "GitHub audit log", late, paused=True)
    row["delayed"] = True                              # even if a service said so
    found, _ = ingest([row])
    assert found["level"] == "ok" and found["delayed_sources"] == 0

    two, _ = ingest([delayed_row("con_02", "GitHub audit log", late),
                     delayed_row("con_03", "Okta", delay(4000.0, 5000.0, sustained=True))])
    assert two["headline"] == "data from 2 sources is arriving up to 3 hours 20 minutes late"
    assert two["source"]["connection_id"] == "con_02"  # the slowest of the late ones


def test_ingest_accepts_a_service_without_the_figure_or_with_fewer_keys():
    # No connections service at all.
    found = check_ingest(make(), NOW)
    assert found["level"] == "unknown" and "not running" in found["summary"] and found["fix"]
    assert found["lag_p95_seconds"] is None

    # A service that has no `delays`: nothing is measured, nothing is warned about.
    found = check_ingest(make(services={"connections": Connections([
        source("con_01", "healthy")])}), NOW)
    assert found["level"] == "unknown" and found["headline"] is None
    assert found["summary"] == ("The connections service does not report how long data "
                                "takes to arrive.")

    # `delays` that is not a function, and one that raises.
    class Odd(object):
        delays = [{"delay": {"p95": 99999}}]

    assert check_ingest(make(services={"connections": Odd()}), NOW)["level"] == "unknown"

    class Broken(object):
        def delays(self):
            raise RuntimeError("state file is locked")

    found = check_ingest(make(services={"connections": Broken()}), NOW)
    assert found["level"] == "unknown" and "state file is locked" in found["summary"]

    # No connections.
    found, _ = ingest([])
    assert found["level"] == "ok" and "No sources are connected" in found["summary"]

    # A figure with fewer keys and no name; a function that takes no time; values that
    # are not numbers; a row that is not a row. Only what is under `delay` is a figure.
    class Fewer(object):
        def delays(self):
            return {"items": [{"connection_id": "con_09",
                               "delay": {"p50": 20, "p95": 45, "measured_events": 12,
                                         "window": "15m", "basis": "received"}},
                              {"connection_id": "con_10", "delay": {"p95": "soon"}},
                              {"connection_id": "con_11", "delay": "none"},
                              {"connection_id": "con_12", "p50": 9000, "p95": 9000},
                              "not a row"]}

    found = check_ingest(make(services={"connections": Fewer()}), NOW)
    assert found["level"] == "ok" and found["lag_p95_seconds"] == 45
    assert found["measured_sources"] == 1 and found["measured_events"] == 12
    assert found["summary"].startswith("Delay p95 45 seconds, median 20 seconds at the "
                                       "slowest source (con_09)")
    assert found["sources"][0]["method"] is None and found["sources"][0]["sustained"] is None


def test_only_the_services_verdict_makes_a_source_late():
    """The check has no level of its own: a delay of hours is shown and is not an
    alarm until the connections service says `delayed`, which it says for a delay
    that lasted two measured windows."""
    for high, expected in ((3000.0, None), (40000.0, None), (40000.0, 900.0),
                           (8000.0, 7200.0)):
        row = {"connection_id": "con_09", "name": "Snowflake", "source_type": "snowflake:login",
               "method": "pull", "paused": False,
               "delay": {"p50": 10.0, "p95": high, "expected_seconds": expected}}
        found, _ = ingest([row])                       # no verdict at all
        assert found["level"] == "ok" and found["delayed_sources"] == 0, (high, expected)
        assert found["lag_p95_seconds"] == int(high)
        found, _ = ingest([dict(row, delayed=False)])
        assert found["level"] == "ok", (high, expected)
        found, _ = ingest([dict(row, delayed=True)])
        assert found["level"] == "warn" and found["delayed_sources"] == 1, (high, expected)
        assert found["sources"][0]["delayed"] is True

    # `sustained` inside the figure is shown as it is; the verdict is `delayed`.
    slow = delay(9000.0, 12000.0, sustained=True)
    found, _ = ingest([delayed_row("con_02", "GitHub audit log", slow, delayed=False)])
    assert found["level"] == "ok" and found["sources"][0]["sustained"] is True
    # Anything but a plain true is not a verdict.
    for said in ("true", 1, "yes", None, [True]):
        found, _ = ingest([delayed_row("con_02", "GitHub audit log", slow, delayed=said)])
        assert found["level"] == "ok" and found["sources"][0]["delayed"] is False, said
    # Late without a measured delay cannot be shown, so it is not counted.
    found, _ = ingest([delayed_row("con_02", "GitHub audit log", None, delayed=True)])
    assert found["level"] == "ok" and found["measured_sources"] == 0


# --------------------------------------------------------------------------- storage


def test_storage_unknown_without_a_data_directory():
    found = check_storage(make(), NOW)
    assert found["level"] == "unknown" and "data_dir" in found["fix"]


def test_storage_reports_space_and_store_size(tmp_path, monkeypatch):
    app = make(data_dir=tmp_path)
    app.store.create("cases", {"title": "x"})
    (tmp_path / "objects").mkdir()
    (tmp_path / "objects" / "a.bin").write_bytes(b"x" * 4096)
    Usage = collections.namedtuple("Usage", "total used free")
    monkeypatch.setattr(checks.shutil, "disk_usage",
                        lambda path: Usage(500 * 1000 ** 3, 100 * 1000 ** 3, 400 * 1000 ** 3))
    found = check_storage(app, NOW)
    assert found["level"] == "ok"
    assert found["free_bytes"] == 400 * 1000 ** 3 and found["free_fraction"] == 0.8
    assert found["store_bytes"] > 0 and found["data_dir_bytes"] >= found["store_bytes"] + 4096
    assert found["summary"].startswith("400.0 GB free of 500.0 GB (80%)")

    monkeypatch.setattr(checks.shutil, "disk_usage",
                        lambda path: Usage(500 * 1000 ** 3, 460 * 1000 ** 3, 40 * 1000 ** 3))
    found = check_storage(app, NOW)
    assert found["level"] == "warn" and "filling up" in found["headline"] and found["fix"]

    monkeypatch.setattr(checks.shutil, "disk_usage",
                        lambda path: Usage(500 * 1000 ** 3, 4995 * 10 ** 8, 5 * 10 ** 8))
    found = check_storage(app, NOW)
    assert found["level"] == "fail" and found["status"] == "down"


def test_storage_fails_when_the_folder_is_gone(tmp_path):
    app = make(config={"data_dir": str(tmp_path / "missing")})
    found = check_storage(app, NOW)
    assert found["level"] == "fail" and "cannot be read" in found["summary"]


def test_a_check_that_raises_becomes_unknown():
    lines = []
    app = make()
    app.log = lines.append

    def broken(app, now):
        raise ValueError("bad state")

    found = run_check("sinks", broken, app, NOW)
    assert REQUIRED <= set(found)
    assert found["level"] == "unknown" and "bad state" in found["summary"]
    assert found["name"] == "Alert destinations" and "sinks check failed" in lines[0]


# ----------------------------------------------------------- a reading that takes long


def test_nobody_waits_for_a_reading_that_is_under_way(monkeypatch):
    """The checks of a busy server can take seconds: the one of the storage walks the
    data directory. Home and the status ask for a panel meanwhile and must answer."""
    import threading

    from trailgrep.health import service as module
    from trailgrep.health.service import HealthService

    clock = [NOW]
    app = FakeApp(now=lambda: clock[0])
    started, go = threading.Event(), threading.Event()
    runs = []

    def slow(app, now):
        runs.append(now)
        started.set()
        assert go.wait(30)
        return checks.make("storage", "Storage", "ok", "Plenty of room.", None, None,
                           "/settings/health")

    monkeypatch.setattr(module, "CHECKS", (("storage", slow),))
    health = HealthService(app)

    def read():
        tick = threading.Thread(target=health.tick)
        tick.start()
        assert started.wait(30)
        return tick

    # The first reading is under way. A panel is handed back to its caller at once.
    tick = read()
    assert health.home_panel("rules", None) is None
    assert health.home_panel("needs_attention", None) is None
    go.set()
    tick.join(30)
    assert health.check("storage")["level"] == "ok" and len(runs) == 1

    # A later reading takes long, and what was read before has grown old meanwhile: it
    # is what an asker gets, and no second run of the checks is started beside the first.
    started.clear()
    go.clear()
    clock[0] += 60
    tick = read()
    found = health.check("storage")
    assert found["level"] == "ok" and found["checked_at"].startswith("2026-12-21T12:00:00")
    assert health.overall()["level"] == "ok" and len(runs) == 2
    go.set()
    tick.join(30)
    assert health.check("storage")["checked_at"].startswith("2026-12-21T12:01:00")
    assert len(runs) == 2
