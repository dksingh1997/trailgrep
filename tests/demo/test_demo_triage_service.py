"""The demo works its alerts where every alert is worked, and tells no sink.

An alert is closed in one place, `DetectService.update_alert`: there the alert, its
case and the notification for the sinks are kept together. The demo data closed its
alerts past that place, in the store. Nothing went wrong only because the demo wants
no notification and opens each case with its alerts; a rule that place keeps was not
kept for the demo's alerts, and a case that did not list an alert yet got an alert
that named it and no entry in its own list.

What the demo promises stays as it was (`docs/site/getting-started/demo-data.md`,
"Limits": nothing is sent to sinks). A workspace may have sinks of its own when the
demo is loaded. They never saw these alerts, and they are not told that two weeks of
made-up alerts were closed: the demo closes with `notify=False`, as of the moment the
change would have been made. Requests cannot ask for either.

One process, the real app with its `detect` and `cases` services, and the demo's own
`triage`; the transport is a recorder and the delivery queue is drained by hand.
Nothing is timed.
"""

import calendar

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.demo import activity, content
from trailgrep.detect.alerting import epoch, iso
from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App
from trailgrep.sinks.model import Response

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
HOUR = 3600.0
HOOK = {"name": "soar-hook", "type": "webhook",
        "config": {"url": "https://hooks.example.com/soar"}}
USERS = {"demo-analyst": "usr_demo_analyst",
         "demo-detection-engineer": "usr_demo_engineer"}
CASE_STORY = "okta-to-aws-takeover"


class Recorder(object):
    """A transport that answers 200."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


@pytest.fixture
def running(tmp_path):
    """The app with a sink of the workspace's own, switched on, that takes every
    alert: what a load of the demo must leave alone."""
    app = App({"data_dir": str(tmp_path / "data"), "scheduler": False}, engine=FakeEngine(),
              clock=lambda: NOW, env={}, log=lambda message: None)
    for name in ("detect", "cases"):
        if name not in app.services:
            app.close()
            pytest.skip("the app runs without the %s service here" % name)
    app.store.create("sinks", dict(HOOK), actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    yield app, sent
    app.close()


def detection(number, moment, severity="high"):
    stamp = iso(moment)
    return {"detection_id": "d_%04d" % number, "rule_id": "r1", "rule_name": "Key created",
            "severity": severity, "title": "Access key created for user-%d" % number,
            "_time": stamp, "event_time": stamp, "group": {"user": "user-%d" % number},
            "dedup_key": "r1:user-%d" % number, "count": 1}


def replayed(app, clock, number, hours, severity="high"):
    """One alert as the demo's replay leaves it: written as of `hours` before the load
    and never handed to the delivery. Returns what the replay keeps of it."""
    moment = NOW - hours * HOUR
    found = detection(number, moment, severity)
    with clock.at(moment):
        alert = app.services["detect"].detections.add_alerted(dict(found))
    return {"id": alert["id"], "rule_id": found["rule_id"], "severity": severity,
            "time": found["_time"], "group": found["group"],
            "event_time": found["event_time"], "created": moment}


def loaded(app, clock, linked=True):
    """Seven alerts of a load: two of the story of a case that was resolved ten hours
    ago, one of a story without a case, one of the newest story and three everyday
    ones. With `linked` the case was opened with its two alerts, as the demo opens it.
    Returns the alerts, the stories and the cases as `triage` takes them."""
    in_case = [replayed(app, clock, 1, 50, "critical"), replayed(app, clock, 2, 50)]
    other = [replayed(app, clock, 3, 40)]
    newest = [replayed(app, clock, 4, 2)]
    everyday = [replayed(app, clock, number, 60, "low") for number in (5, 6, 7)]
    body = {"title": "Push fatigue led to cloud access", "severity": "critical"}
    if linked:
        body["alerts"] = [alert["id"] for alert in in_case]
    case = app.services["cases"].create(body, actor=analyst())
    stories = [{"id": CASE_STORY, "alerts": in_case}, {"id": "dns-tunnel", "alerts": other},
               {"id": "newest", "alerts": newest}]
    cases = [{"id": case.id, "stories": [CASE_STORY], "resolved_at": NOW - 10 * HOUR}]
    return in_case + other + newest + everyday, stories, cases


def analyst():
    return Principal("user", user_id=USERS["demo-analyst"], username="demo-analyst")


def worked(app, linked=True):
    """Load the seven alerts and let the demo work them, the way a load does: inside
    one transaction of the store, with the store's clock put back."""
    with content.backdated(app.store) as clock:
        alerts, stories, cases = loaded(app, clock, linked)
        with app.store.transaction():
            counts = activity.triage(app, alerts, stories, cases, dict(USERS), clock, NOW, 7)
    return alerts, cases, counts


def stored(app, alert_id):
    return app.services["detect"].detections.get_alert(alert_id)


def everything_sent(app):
    """All that the delivery thread would still do."""
    deliverer = app.services["detect"].deliverer
    deliverer.drain()
    deliverer.flush(force=True)


def events(sent):
    return [request.headers.get("X-Trailgrep-Event") for request in sent.requests]


def watched(app, monkeypatch):
    """Record every call of the detect service's `update_alert`."""
    detect = app.services["detect"]
    inner, calls = detect.update_alert, []

    def update_alert(alert_id, changes, actor=None, **options):
        calls.append({"id": alert_id, "changes": dict(changes), "options": dict(options)})
        return inner(alert_id, changes, actor, **options)

    monkeypatch.setattr(detect, "update_alert", update_alert)
    return calls


# -- the demo's alerts are changed where every alert is changed ------------------------------

def test_the_demo_changes_its_alerts_through_the_detect_service(running, monkeypatch):
    app, _ = running
    calls = watched(app, monkeypatch)
    alerts, _, counts = worked(app)
    by_alert = {}
    for one in calls:
        by_alert.setdefault(one["id"], []).append(one)
    states = {alert["id"]: stored(app, alert["id"]) for alert in alerts}
    assert [states[alert["id"]]["status"] for alert in alerts[:2]] == ["closed", "closed"]
    assert counts["closed"] >= 2 and counts["open"] >= 1
    for alert_id, state in states.items():
        if state["status"] == "open":
            assert alert_id not in by_alert
            continue
        statuses = [one["changes"].get("status") for one in by_alert.get(alert_id, [])]
        assert statuses and statuses[-1] == state["status"], (
            "the demo left alert %s %s, and the detect service was asked for %r: the "
            "change was made in the store, past the one place where an alert is closed"
            % (alert_id, state["status"], statuses))
    assert calls, "nothing went through the detect service"
    for one in calls:
        # Not told to a sink, and as of the moment it would have happened.
        assert one["options"].get("notify") is False, one
        assert one["options"]["now"] <= NOW - 60, one
    for alert_id, state in states.items():
        if state["status"] == "closed":
            closing = [one for one in by_alert[alert_id]
                       if one["changes"].get("status") == "closed"][-1]
            assert epoch(state["closed_at"]) == pytest.approx(closing["options"]["now"],
                                                              abs=0.001)
            assert state["closed_by"] in ("demo-analyst", "demo-detection-engineer")


def test_an_alert_and_its_case_stay_one_fact_when_the_demo_links_them(running):
    """The alert names its case and the case lists the alert, also for a case that was
    opened without the alert. (A load opens each case with its alerts, so this does
    not show in one; in the store the alert alone was changed.)"""
    app, _ = running
    alerts, cases, counts = worked(app, linked=False)
    case_id = cases[0]["id"]
    assert counts["in_case"] == 2
    for alert in alerts[:2]:
        assert stored(app, alert["id"])["case_id"] == case_id
    listed = app.store.get("cases", case_id).body.get("alerts") or []
    assert sorted(listed) == sorted(alert["id"] for alert in alerts[:2]), (
        "two alerts name the case %s and the case lists %r" % (case_id, listed))


def test_the_demo_leaves_the_same_alerts_as_before(running):
    """What the demo leaves is what it left when it wrote to the store: the statuses,
    who has the alert, the verdict, the case, and the times of then."""
    app, _ = running
    alerts, cases, counts = worked(app)
    states = [stored(app, alert["id"]) for alert in alerts]
    assert counts == {"open": sum(1 for state in states if state["status"] == "open"),
                      "acknowledged": sum(1 for state in states
                                          if state["status"] == "acknowledged"),
                      "closed": sum(1 for state in states if state["status"] == "closed"),
                      "assigned": sum(1 for state in states if state.get("assignee")),
                      "in_case": 2}
    for alert, state in zip(alerts[:2], states[:2]):
        raised = alert["created"]
        assert state["assignee"] == "demo-analyst" and state["case_id"] == cases[0]["id"]
        assert state["resolution"] == "true_positive"
        assert raised < epoch(state["acknowledged_at"]) < epoch(state["closed_at"])
        assert epoch(state["closed_at"]) <= cases[0]["resolved_at"] - 15 * 60
        assert epoch(state["updated_at"]) == epoch(state["closed_at"])
    newest = states[3]
    assert newest["status"] == "open" and newest["acknowledged_at"] is None
    assert sorted(app.store.get("cases", cases[0]["id"]).body["alerts"]) == sorted(
        alert["id"] for alert in alerts[:2])


# -- and no sink hears of it -----------------------------------------------------------------

def test_a_sink_of_the_workspace_hears_nothing_of_the_alerts_the_demo_closes(running):
    app, sent = running
    alerts, _, counts = worked(app)
    everything_sent(app)
    detect = app.services["detect"]
    assert counts["closed"] >= 2
    assert sent.requests == [], events(sent)
    assert detect.deliverer.pending == 0 and detect.deliverer.journal.rows() == []
    assert app.store.list_all("deliveries") == []
    # The sink is one that would have been told: an alert of the workspace's own
    # reaches it, and so does its close.
    found = detection(90, NOW - 60)
    alert = detect.detections.add_alerted(dict(found))
    detect.deliverer.submit(dict(found, alert_id=alert["id"]), None, alert["id"])
    everything_sent(app)
    assert events(sent) == ["alert.triggered"]
    assert detect.update_alert(alert["id"], {"status": "closed"}, "usr_test")["status"] \
        == "closed"
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
    assert [record["alert_id"] for record in detect.detections.list_deliveries()] \
        == [alert["id"]] * 2
    for one in alerts:
        assert detect.detections.list_deliveries(alert_id=one["id"]) == []


# -- the two things only the demo may ask for ------------------------------------------------

def delivered(app, number=1):
    """An alert of the workspace's own that was opened and sent."""
    detect = app.services["detect"]
    found = detection(number, NOW - 3 * HOUR)
    alert = detect.detections.add_alerted(dict(found))
    detect.deliverer.submit(dict(found, alert_id=alert["id"]), None, alert["id"])
    everything_sent(app)
    return alert["id"]


def test_a_close_that_does_not_notify_writes_no_resolve(running):
    app, sent = running
    detect = app.services["detect"]
    alert_id = delivered(app)
    closed = detect.update_alert(alert_id, {"status": "closed"}, "usr_test", notify=False)
    assert closed["status"] == "closed" and stored(app, alert_id)["status"] == "closed"
    assert detect.deliverer.pending == 0 and detect.deliverer.journal.rows() == []
    everything_sent(app)
    assert events(sent) == ["alert.triggered"]
    assert [record["action"] for record in detect.detections.list_deliveries(
        alert_id=alert_id)] == ["trigger"]
    # It is an alert like any other afterwards: reopened and closed by a person, the
    # sink, which was not told the first time, is told.
    detect.update_alert(alert_id, {"status": "open"}, "usr_test")
    detect.update_alert(alert_id, {"status": "closed"}, "usr_test")
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]


def test_a_change_is_stamped_with_the_moment_it_is_given(running):
    app, _ = running
    detect = app.services["detect"]
    alert_id = delivered(app)
    then = NOW - 2 * HOUR
    seen = detect.update_alert(alert_id, {"status": "acknowledged"}, "usr_test", now=then)
    assert seen["acknowledged_at"] == iso(then) and seen["updated_at"] == iso(then)
    case = app.services["cases"].create({"title": "Key created"}, actor="usr_test")
    later = NOW - HOUR
    closed = detect.update_alert(alert_id, {"status": "closed", "case_id": case.id,
                                            "note": "Expected."}, "usr_test", now=later)
    assert closed["closed_at"] == iso(later) and closed["updated_at"] == iso(later)
    assert closed["notes"][-1]["time"] == iso(later) and closed["case_id"] == case.id
    assert app.store.get("cases", case.id).body["alerts"] == [alert_id]
    # Without a moment the change carries the service's own clock, as it always did.
    other = delivered(app, 2)
    assert detect.update_alert(other, {"status": "acknowledged"}, "usr_test")[
        "acknowledged_at"] == iso(NOW)


@pytest.mark.parametrize("extra", [{"notify": False}, {"now": NOW - HOUR}])
def test_a_request_cannot_ask_for_either(running, extra):
    """`notify` and `now` are not fields of an alert: a request that sends one is
    refused, the alert stays open and nothing waits."""
    app, sent = running
    detect = app.services["detect"]
    alert_id = delivered(app)
    name = list(extra)[0]
    one = call(app, app.router, "PATCH", "/v1/alerts/%s" % alert_id,
               dict({"status": "closed"}, **extra))
    assert one.status == 400 and name in one.json_body()["error"]["message"], one.json_body()
    several = call(app, app.router, "PATCH", "/v1/alerts",
                   dict({"ids": [alert_id], "status": "closed"}, **extra))
    assert several.status == 400, several.json_body()
    assert stored(app, alert_id)["status"] == "open"
    everything_sent(app)
    assert events(sent) == ["alert.triggered"] and detect.deliverer.journal.rows() == []
    # The same request without it closes the alert and tells the sink.
    assert call(app, app.router, "PATCH", "/v1/alerts/%s" % alert_id,
                {"status": "closed"}).status == 200
    everything_sent(app)
    assert events(sent) == ["alert.triggered", "alert.resolved"]
