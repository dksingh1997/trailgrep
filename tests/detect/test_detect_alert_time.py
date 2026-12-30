"""Every alert that is stored has a `time`, and so every alert is in the period it is of.

docs/site/triage/alerts.md, of `start` and `end`: "Alerts created in a time range."

`GET /v1/alerts?start=&end=`, `trailgrep alerts list` (which always asks for a period,
the last 24 hours unless told otherwise), the figures beside a rule and the responder
ask the database for a range of the alert's `time`. An alert whose record has no `time`
is in none of those answers, and nothing in the answer says that one was left out.

Two things let such a record be. An alert took its `time` from the `_time` of its
detection and nothing else, so a detection that did not say when it was raised left the
alert without one. And a record written before, by an earlier build or by another
program, stayed as it was. The body of an alert is made in one place
(`alert_from_detection`), which now always gives a time; and a step of the schema gives
one to the records that are already there.
"""

import json
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, key_event  # noqa: E402
from test_detect_hunt import RANGE, URL  # noqa: E402
from test_detect_hunt import env as checked  # noqa: E402,F401 - the fixture of that file
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect import store as stores  # noqa: E402
from trailgrep.detect.store import DetectionStore, StoreDetectionStore  # noqa: E402
from trailgrep.store.schema import MIGRATIONS, migrate  # noqa: E402

SOURCE = os.path.join(os.path.dirname(__file__), "..", "..", "src", "trailgrep")
STEP = "time of every alert"
DAY = 86400


def _is_a_time(text):
    return isinstance(text, str) and re.match(
        r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z", text) is not None


def _stored(app):
    return [record.body for record in app.store.list_all("alerts")]


def _period(env, start, end, **more):
    """The ids `GET /v1/alerts` lists for a period, and its total."""
    query = "/v1/alerts?start=%s&end=%s&limit=500" % (
        start if isinstance(start, str) else iso(start),
        end if isinstance(end, str) else iso(end))
    found = env.ok("GET", query, **more)
    return sorted(item["id"] for item in found["items"]), found["total"]


# ---------------------------------------------------------------- the one place

def test_there_is_one_place_that_stores_a_new_alert():
    """Whoever opens an alert (a rule's evaluation, a check of past data that keeps its
    alerts, the server about itself, the demo) comes through `open_alert` of the
    detection store. A second place would be a second chance to forget the time."""
    creates = re.compile(r"""\.create\(\s*["']alerts["']""")
    makes = re.compile(r"\balert_from_detection\(")
    created, made = [], []
    for folder, _, names in os.walk(SOURCE):
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            where = os.path.relpath(path, SOURCE).replace(os.sep, "/")
            created += [where] * len(creates.findall(text))
            made += [where] * len([line for line in text.splitlines()
                                   if makes.search(line) and not line.startswith("def ")])
    assert created == ["detect/store.py"]
    assert sorted(set(made)) == ["detect/store.py"]


# ------------------------------------------------- a detection that does not say when

def _detection(name, **more):
    found = {"detection_id": "d_" + name, "rule_id": KEY_RULE, "rule_name": "Key made",
             "severity": "high", "title": name, "group": {"user": name}, "suppressed": False}
    found.update(more)
    return found


SAYS_LESS = [
    # what the detection says of time, and the time its alert has
    ({"_time": iso(T0 + 5), "window_end": iso(T0), "event_time": iso(T0 - 9)}, iso(T0 + 5)),
    ({"window_end": iso(T0), "event_time": iso(T0 - 9)}, iso(T0)),
    ({"_time": None, "window_end": iso(T0), "event_time": iso(T0 - 9)}, iso(T0)),
    ({"_time": "", "event_time": iso(T0 - 9)}, iso(T0 - 9)),
    ({"_time": 1797760800, "window_end": "", "event_time": iso(T0 - 9)}, iso(T0 - 9)),
]


@pytest.mark.parametrize("says, time", SAYS_LESS)
def test_an_alert_has_the_time_of_what_its_detection_says(says, time):
    clock = [T0 + 600]
    for store in (DetectionStore(), StoreDetectionStore(FakeApp(now=lambda: clock[0]).store)):
        getattr(store, "store", store).clock = lambda: clock[0]
        for number, open_alert in enumerate((store.open_alert, store.add_alerted)):
            alert = open_alert(_detection("a%d" % number, **says))
            assert (alert["time"], alert["created_at"], alert["updated_at"]) == (
                time, time, time), type(store).__name__
            assert store.get_alert(alert["id"])["time"] == time
        assert len(store.all_alerts(start=T0 - 60, end=T0 + 60)) == 2, type(store).__name__


def test_an_alert_of_a_detection_that_says_nothing_of_time_is_of_this_moment():
    clock = [T0 + 600]
    app = FakeApp(now=lambda: clock[0])
    app.store.clock = lambda: clock[0]
    store = StoreDetectionStore(app.store)
    first = store.open_alert(_detection("first"))
    clock[0] += 0.4567
    second = store.add_alerted(_detection("second", _time=None, window_end=None))
    assert first["time"] == first["created_at"] == iso(T0 + 600)
    assert second["time"] == iso(T0 + 600.4567) and _is_a_time(second["time"])
    assert [alert["id"] for alert in store.all_alerts(start=T0 + 600, end=T0 + 600.4)] == [
        first["id"]], "the first bound of a period holds the alert of that moment"
    assert [alert["id"] for alert in store.all_alerts(start=T0 + 600.4, end=T0 + 601)] == [
        second["id"]]
    assert store.count_alerts(start=T0, end=T0 + 600) == 0, "and the last bound does not"
    assert [record.get("time") for record in _stored(app)] == [first["time"], second["time"]]


def test_the_time_is_made_in_one_function():
    raised_at = stores.raised_at
    assert raised_at({"_time": iso(T0)}) == iso(T0)
    assert raised_at({}) is None and raised_at({}, T0) == iso(T0)
    assert raised_at({"window_end": ["x"], "event_time": 5}, T0 + 1) == iso(T0 + 1)
    alert = stores.alert_from_detection(_detection("x"), T0)
    assert alert["time"] == alert["created_at"] == alert["updated_at"] == iso(T0)
    # The store in memory has no clock: there the detection has to say.
    assert DetectionStore().open_alert(_detection("y"))["time"] is None


def test_such_an_alert_is_in_the_period_it_was_opened_in(tmp_path):
    env = Env(tmp_path)
    env.app.store.clock = env.clock
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.clock.time = T0 + 600
    opened = env.service.detections.add_alerted(_detection("says nothing"))
    env.clock.time = T0 + 3600
    assert _period(env, T0, T0 + 1200) == ([opened["id"]], 1), (
        "an alert was opened at %s; the alerts of the twenty minutes around it are %s"
        % (iso(T0 + 600), _period(env, T0, T0 + 1200)))
    assert _period(env, "-24h", T0 + 3600) == ([opened["id"]], 1)     # what the CLI asks
    assert _period(env, T0 + 601, T0 + 3600) == ([], 0)
    row = {item["id"]: item for item in env.ok("GET", "/v1/rules")["items"]}[KEY_RULE]
    assert (row["hits_7d"], row["last_fired_at"]) == (1, iso(T0 + 600))


# ------------------------------------------------------------- each way an alert is opened

def test_an_alert_of_a_rule_has_a_time(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.clock.time = T0 + 700
    for number, actor in enumerate(("alice", "bob", "carol")):
        env.service.observe(key_event(650 + number, actor=actor, _id="k-" + actor))
    env.service.tick(T0 + 720)
    env.service.drain()
    alerts = _stored(env.app)
    assert len(alerts) == 3 and all(_is_a_time(alert["time"]) for alert in alerts)
    assert _period(env, T0, T0 + 3600)[1] == 3


def test_an_alert_the_server_raises_about_itself_has_a_time(tmp_path):
    env = Env(tmp_path)
    env.clock.time = T0 + 90
    env.service.raise_system({"detection_id": "sys_0001", "rule_id": "system.quiet-source",
                              "rule_name": "Source went quiet", "severity": "high",
                              "title": "No events from fw-1", "group": {"source": "fw-1"}})
    assert [alert["time"] for alert in _stored(env.app)] == [iso(T0 + 90)]
    assert _period(env, T0 + 90, T0 + 91)[1] == 1


def test_an_alert_kept_from_a_check_of_past_data_has_a_time(checked):
    checked.clock.time = T0 + 5
    found = checked.ok("POST", URL, dict(RANGE, open_alerts=True), role="admin")
    assert found["summary"]["alerts_opened"] == 2
    alerts = _stored(checked.app)
    assert len(alerts) == 2 and all(_is_a_time(alert["time"]) for alert in alerts)
    # The time is the data's, a day before the check: the period of that day holds them.
    assert {alert["time"] for alert in alerts} == {iso(T0 - DAY + 120)}
    assert _period(checked, T0 - DAY, T0 - DAY + 600, role="admin")[1] == 2
    assert _period(checked, T0 - 600, T0 + 600, role="admin")[1] == 0


# ------------------------------------------------------- a record from before the repair

def _from_before(tmp_path, alerts):
    """The database of the server as an earlier build left it, with alerts as they were
    written then: `(id, body, created_at)`. Before the step of the schema there was,
    that is the database as it is."""
    mine = [each for each in MIGRATIONS if each.name == STEP]
    before = [each for each in MIGRATIONS if not mine or each.version < mine[0].version]
    conn = sqlite3.connect(str(tmp_path / "trailgrep.db"), isolation_level=None)
    migrate(conn, "2026-01-01T00:00:00.000000Z", before)
    conn.execute("BEGIN")
    for record_id, body, created in alerts:
        conn.execute("INSERT INTO alerts (id, body, version, created_at, updated_at, "
                     "created_by) VALUES (?, ?, 1, ?, ?, 'system')",
                     (record_id, json.dumps(body, separators=(",", ":")), created, created))
    conn.execute("COMMIT")
    conn.close()


def _old(title, **more):
    return dict(more, rule_id=KEY_RULE, rule_name="Key made", title=title, status="open",
                severity="high", group={"user": title}, notes=[], assignee=None)


def _stamp(seconds):
    return iso(seconds)[:-1] + "000Z"       # as the store writes the date of a record


OLD = [
    ("alr_with", _old("has a time", time=iso(T0 + 60), created_at=iso(T0 + 60)), _stamp(T0 + 61)),
    ("alr_created", _old("created_at only", created_at=iso(T0 + 120)), _stamp(T0 + 121)),
    ("alr_bare", _old("nothing of time"), _stamp(T0 + 180)),
    ("alr_null", _old("time null", time=None, created_at=None), _stamp(T0 + 240)),
    ("alr_earlier", _old("the day before", created_at=iso(T0 - DAY)), _stamp(T0 + 300)),
]


def test_an_alert_from_before_is_in_its_period_after_the_repair(tmp_path):
    _from_before(tmp_path, OLD)
    env = Env(tmp_path)                 # the server starts on that database
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.clock.time = T0 + 3600
    everything = sorted(item["id"] for item in env.ok("GET", "/v1/alerts")["items"])
    assert everything == sorted(record_id for record_id, _, _ in OLD)
    hour = _period(env, T0, T0 + 3600)
    assert hour == (["alr_bare", "alr_created", "alr_null", "alr_with"], 4), (
        "the alerts of this hour are alr_bare, alr_created, alr_null and alr_with; the "
        "period lists %s and counts %d of the %d alerts there are" % (hour + (len(OLD),)))
    # Each at its own moment: the first bound of a period holds it, the last does not.
    assert _period(env, T0 + 120, T0 + 180) == (["alr_created"], 1)
    assert _period(env, T0 + 180, T0 + 240) == (["alr_bare"], 1)
    assert _period(env, T0 + 240, T0 + 241) == (["alr_null"], 1)
    assert _period(env, T0 - DAY, T0 - DAY + 1) == (["alr_earlier"], 1)
    assert _period(env, "-24h", T0 + 3600) == (
        ["alr_bare", "alr_created", "alr_null", "alr_with"], 4)       # what the CLI asks
    listed = {item["id"]: item for item in env.ok("GET", "/v1/alerts")["items"]}
    assert listed["alr_bare"]["created_at"] == iso(T0 + 180)
    assert listed["alr_created"]["created_at"] == iso(T0 + 120)
    row = {item["id"]: item for item in env.ok("GET", "/v1/rules")["items"]}[KEY_RULE]
    assert (row["hits_7d"], row["last_fired_at"]) == (5, iso(T0 + 240))


def test_a_caller_with_a_limited_scope_finds_it_as_well(tmp_path):
    _from_before(tmp_path, OLD)
    env = Env(tmp_path)
    env.app.store.create("roles", {"name": "all-data", "permissions": ["alerts:read"],
                                   "indexes": ["*"]})
    env.app.store.create("roles", {"name": "prod-only", "permissions": ["alerts:read"],
                                   "indexes": ["prod"]})
    env.clock.time = T0 + 3600
    assert _period(env, T0, T0 + 3600, role="all-data")[1] == 4
    # These alerts say nothing of where their events came from, so a caller who may
    # read one index only is shown none of them, with or without a period.
    assert _period(env, T0, T0 + 3600, role="prod-only") == ([], 0)
