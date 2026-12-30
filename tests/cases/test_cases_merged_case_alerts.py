"""A case that was merged into another takes no alert.

The merge moves the alerts of the source case into the target, and the source stays as
a resolved pointer to it. An alert linked to the source afterwards would be on a page
that says "merged", and not on the page of the case the investigation is in. So the
link is refused with 409, which names the case to link the alert to, from either side:
through the case, and through `case_id` on the alert.

Everything runs in one process through the real routes of the real app.
"""

import calendar

import pytest

from trailgrep.api.testing import call
from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))


@pytest.fixture
def app(tmp_path):
    made = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(), clock=lambda: NOW,
               env={}, log=lambda message: None)
    for name in ("detect", "cases"):
        if name not in made.services:
            made.close()
            pytest.skip("the app runs without the %s service here" % name)
    yield made
    made.close()


def alert(app, number):
    """An open alert, made the way the detect service makes one."""
    return app.services["detect"].detections.add_alerted({
        "detection_id": "d_%04d" % number, "rule_id": "r1", "rule_name": "Key created",
        "severity": "high", "title": "Access key created for user %d" % number,
        "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "u%d" % number},
        "dedup_key": "k%d" % number, "count": 1})["id"]


def ask(app, method, path, body=None):
    return call(app, app.router, method, path, body)


def case(app, title, **more):
    made = ask(app, "POST", "/v1/cases", dict({"title": title}, **more))
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


@pytest.fixture
def merged(app):
    """(the case that was merged away, the case it was merged into, an alert of it)."""
    first = alert(app, 1)
    source = case(app, "Keys of deploy-bot", alerts=[first])
    target = case(app, "Deploy-bot takeover")
    done = ask(app, "POST", "/v1/cases/%s/merge" % target, {"source": source})
    assert done.status == 200, done.json_body()
    return source, target, first


def stored(app, alert_id):
    return app.services["detect"].detections.get_alert(alert_id)


def listed(app, case_id):
    return app.store.get("cases", case_id).body["alerts"]


def test_an_alert_is_not_linked_to_a_case_that_was_merged_away(app, merged):
    source, target, first = merged
    second = alert(app, 2)
    refused = ask(app, "POST", "/v1/cases/%s/alerts" % source, {"alerts": [second]})
    assert refused.status == 409, refused.json_body()
    error = refused.json_body()["error"]
    assert error["code"] == "conflict" and error["case_id"] == target
    assert error["message"] == "case %s was merged into %s; link the alert there" % (
        source, target)
    assert listed(app, source) == [] and stored(app, second)["case_id"] is None
    # and there it goes
    linked = ask(app, "POST", "/v1/cases/%s/alerts" % target, {"alerts": [second]})
    assert linked.status in (200, 201), linked.json_body()
    assert listed(app, target) == [first, second] and stored(app, second)["case_id"] == target


def test_an_alert_that_went_with_the_merge_is_not_linked_back(app, merged):
    """The alert the source held is in the target now. Sent to the source again, it is
    told where the source went, as any other alert is."""
    source, target, first = merged
    refused = ask(app, "POST", "/v1/cases/%s/alerts" % source, {"alerts": [first]})
    assert refused.status == 409 and refused.json_body()["error"]["case_id"] == target
    assert listed(app, source) == [] and listed(app, target) == [first]


def test_case_id_of_a_merged_case_on_an_alert_is_refused_and_nothing_is_kept(app, merged):
    source, target, _first = merged
    second = alert(app, 2)
    refused = ask(app, "PATCH", "/v1/alerts/%s" % second,
                  {"case_id": source, "status": "acknowledged", "note": "Same key."})
    assert refused.status == 409, refused.json_body()
    error = refused.json_body()["error"]
    assert error["code"] == "conflict" and error["field"] == "case_id"
    assert target in error["message"]
    after = stored(app, second)
    assert (after["case_id"], after["status"], after["notes"]) == (None, "open", [])
    assert listed(app, source) == []


def test_several_alerts_sent_to_a_merged_case_are_all_listed_as_failed(app, merged):
    source, target, _first = merged
    second, third = alert(app, 2), alert(app, 3)
    answer = ask(app, "PATCH", "/v1/alerts", {"ids": [second, third], "case_id": source})
    assert answer.status == 200, answer.json_body()
    body = answer.json_body()
    assert body["updated"] == 0 and [item["id"] for item in body["failed"]] == [second, third]
    assert all(target in item["error"] for item in body["failed"])
    assert stored(app, second)["case_id"] is None and stored(app, third)["case_id"] is None


def test_an_alert_can_still_be_taken_out_of_a_merged_case(app, merged):
    """What an earlier release let in can be taken out by hand: unlinking is not
    linking."""
    source, _target, _first = merged
    second = alert(app, 2)

    def add(body):
        body["alerts"] = [second]

    with app.store.transaction():
        app.store.mutate("cases", source, add)
        app.store.patch("alerts", second, {"case_id": source})
    out = ask(app, "DELETE", "/v1/cases/%s/alerts/%s" % (source, second))
    assert out.status in (200, 204), out.json_body()
    assert listed(app, source) == [] and stored(app, second)["case_id"] is None
