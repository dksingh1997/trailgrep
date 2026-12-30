"""An alert's `case_id` and a case's list of alerts are one fact, whichever side a
request names.

Setting `case_id` on an alert (`PATCH /v1/alerts/{id}` and the same change on several
alerts, `PATCH /v1/alerts`) is the third documented way to link an alert to a case. It
goes through the case, in one store transaction with the rest of the change: the alert
names a case that exists, the case page lists the alert, a case the alert leaves no
longer lists it, and an alert that is in another case is refused with 409 as it is
through the case's own route.

Everything runs in one process through the real routes of the real app; nothing is
timed.
"""

import calendar

import pytest

from trailgrep.api.testing import AllowAll, call
from trailgrep.auth import Principal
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
    made = app.services["detect"].detections.add_alerted({
        "detection_id": "d_%04d" % number, "rule_id": "r1", "rule_name": "Key created",
        "severity": "high", "title": "Access key created for user %d" % number,
        "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "u%d" % number},
        "dedup_key": "k%d" % number, "count": 1})
    return made["id"]


def case(app, title, **more):
    made = call(app, app.router, "POST", "/v1/cases", dict({"title": title}, **more))
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


def page(app, case_id):
    got = call(app, app.router, "GET", "/v1/cases/%s" % case_id)
    assert got.status == 200, got.json_body()
    return got.json_body()


def cases_of(app, alert_id):
    """The cases that list this alert, as `GET /v1/cases?alert_id=` finds them."""
    got = call(app, app.router, "GET", "/v1/cases?alert_id=%s" % alert_id)
    assert got.status == 200, got.json_body()
    return sorted(item["title"] for item in got.json_body()["items"])


def stored(app, alert_id):
    return app.services["detect"].detections.get_alert(alert_id)


def patch(app, alert_id, body, **options):
    return call(app, app.router, "PATCH", "/v1/alerts/%s" % alert_id, body, **options)


def kinds(app, case_id):
    return [entry["kind"] for entry in app.store.get("cases", case_id).body["activity"]]


def test_adding_an_alert_of_another_case_through_the_case_is_refused(app):
    first = alert(app, 1)
    case(app, "Case A", alerts=[first])
    b = case(app, "Case B")
    refused = call(app, app.router, "POST", "/v1/cases/%s/alerts" % b, {"alerts": [first]})
    assert refused.status == 409, refused.json_body()
    assert cases_of(app, first) == ["Case A"]


def test_setting_case_id_on_an_alert_puts_the_alert_on_the_page_of_that_case(app):
    first = alert(app, 1)
    a = case(app, "Case A")
    changed = patch(app, first, {"case_id": a})
    assert changed.status == 200 and changed.json_body()["case_id"] == a, changed.json_body()
    shown = page(app, a)
    assert shown["alert_ids"] == [first] and shown["alert_count"] == 1
    assert cases_of(app, first) == ["Case A"]
    assert kinds(app, a) == ["created", "alert_linked"]


def test_an_alert_is_never_listed_by_two_cases(app):
    """An alert in one case cannot be pointed at another through the alert: that is
    refused with the 409 the case's own route gives, and nothing changes."""
    first = alert(app, 1)
    a = case(app, "Case A", alerts=[first])
    b = case(app, "Case B")
    moved = patch(app, first, {"case_id": b})
    assert moved.status == 409, moved.json_body()
    error = moved.json_body()["error"]
    assert error["code"] == "conflict" and error["field"] == "case_id"
    assert a in error["message"]
    added = call(app, app.router, "POST", "/v1/cases/%s/alerts" % b, {"alerts": [first]})
    assert added.status == 409, added.json_body()
    assert cases_of(app, first) == ["Case A"] and stored(app, first)["case_id"] == a
    assert page(app, b)["alert_ids"] == []


def test_an_alert_is_not_linked_to_a_case_that_does_not_exist(app):
    first = alert(app, 1)
    changed = patch(app, first, {"case_id": "case_that_was_never_opened"})
    assert changed.status == 400, changed.json_body()
    error = changed.json_body()["error"]
    assert error["code"] == "invalid_alert_change" and error["field"] == "case_id"
    assert stored(app, first)["case_id"] is None


def test_case_id_null_takes_the_alert_out_of_its_case(app):
    first, second = alert(app, 1), alert(app, 2)
    a = case(app, "Case A", alerts=[first, second])
    changed = patch(app, first, {"case_id": None})
    assert changed.status == 200 and changed.json_body()["case_id"] is None
    assert page(app, a)["alert_ids"] == [second]
    assert cases_of(app, first) == [] and cases_of(app, second) == ["Case A"]
    assert kinds(app, a)[-1] == "alert_unlinked"
    # and now it may join another case, from either side
    b = case(app, "Case B")
    assert patch(app, first, {"case_id": b}).status == 200
    assert cases_of(app, first) == ["Case B"]
    # an alert that is in no case: nothing to take it out of, and that is no error
    assert patch(app, alert(app, 3), {"case_id": None}).status == 200


def test_the_case_it_is_already_in_changes_nothing(app):
    first = alert(app, 1)
    a = case(app, "Case A", alerts=[first])
    version = app.store.get("cases", a).version
    again = patch(app, first, {"case_id": a})
    assert again.status == 200 and again.json_body()["case_id"] == a
    assert app.store.get("cases", a).version == version
    assert kinds(app, a) == ["created", "alert_linked"]


def test_a_change_that_is_refused_for_the_case_keeps_nothing_of_the_rest(app):
    first = alert(app, 1)
    a = case(app, "Case A")
    for body, status in (({"case_id": "case_nowhere", "status": "acknowledged"}, 400),
                         ({"case_id": a, "status": "no such status"}, 400),
                         ({"case_id": 5}, 400), ({"case_id": "  "}, 400)):
        refused = patch(app, first, body)
        assert refused.status == status, (body, refused.json_body())
        kept = stored(app, first)
        assert kept["status"] == "open" and kept["case_id"] is None, body
        assert page(app, a)["alert_ids"] == [], body
    done = patch(app, first, {"case_id": a, "status": "acknowledged", "note": "Mine."})
    assert done.status == 200, done.json_body()
    kept = stored(app, first)
    assert kept["status"] == "acknowledged" and kept["case_id"] == a
    assert page(app, a)["alert_ids"] == [first]


def test_the_same_change_on_several_alerts_links_those_that_are_free(app):
    one, two, three = alert(app, 1), alert(app, 2), alert(app, 3)
    a = case(app, "Case A", alerts=[two])
    b = case(app, "Case B")
    done = call(app, app.router, "PATCH", "/v1/alerts",
                {"ids": [one, two, three], "case_id": b})
    assert done.status == 200, done.json_body()
    body = done.json_body()
    assert body["updated"] == 2 and [item["id"] for item in body["failed"]] == [two]
    assert a in body["failed"][0]["error"]
    assert page(app, b)["alert_ids"] == [one, three] and page(app, a)["alert_ids"] == [two]
    assert stored(app, two)["case_id"] == a
    # a case that does not exist is wrong for every alert: nothing is done
    refused = call(app, app.router, "PATCH", "/v1/alerts",
                   {"ids": [one, three], "case_id": "case_nowhere"})
    assert refused.status == 400, refused.json_body()
    assert page(app, b)["alert_ids"] == [one, three]


def test_linking_through_the_alert_needs_the_right_to_change_cases(app):
    class AlertsOnly(AllowAll):
        def allowed(self, permission, resource=None):
            return permission != "cases:write"

    first = alert(app, 1)
    a = case(app, "Case A")
    principal = Principal.system()
    for body in ({"case_id": a}, {"case_id": None}):
        refused = patch(app, first, body, principal=principal, access=AlertsOnly(principal))
        assert refused.status == 403, (body, refused.json_body())
    assert stored(app, first)["case_id"] is None and page(app, a)["alert_ids"] == []
    # the rest of an alert is theirs to change
    done = patch(app, first, {"status": "acknowledged"}, principal=principal,
                 access=AlertsOnly(principal))
    assert done.status == 200, done.json_body()


def test_a_merge_and_a_delete_keep_both_sides_together(app):
    first, second = alert(app, 1), alert(app, 2)
    a = case(app, "Case A", alerts=[first])
    b = case(app, "Case B")
    assert patch(app, second, {"case_id": b}).status == 200
    merged = call(app, app.router, "POST", "/v1/cases/%s/merge" % a, {"source": b})
    assert merged.status == 200, merged.json_body()
    assert page(app, a)["alert_ids"] == [first, second] and page(app, b)["alert_ids"] == []
    assert stored(app, second)["case_id"] == a and cases_of(app, second) == ["Case A"]
    assert call(app, app.router, "DELETE", "/v1/cases/%s" % a).status == 200
    assert stored(app, first)["case_id"] is None and stored(app, second)["case_id"] is None


def test_an_alert_that_names_a_case_which_does_not_list_it_is_put_right(app):
    """What was stored when `case_id` could be set on the alert alone: the alert names a
    case and that case knows nothing of it."""
    one, two, three = alert(app, 1), alert(app, 2), alert(app, 3)
    a = case(app, "Case A", alerts=[one])
    b = case(app, "Case B")
    cases = app.services["cases"]
    # names a case that never listed it: free to join one, and the name follows
    app.store.patch("alerts", two, {"case_id": "case_gone"})
    assert patch(app, two, {"case_id": b}).status == 200
    assert cases_of(app, two) == ["Case B"] and stored(app, two)["case_id"] == b
    # names B while A lists it: B is refused, and naming A again puts the name right
    app.store.patch("alerts", one, {"case_id": b})
    refused = call(app, app.router, "POST", "/v1/cases/%s/alerts" % b, {"alerts": [one]})
    assert refused.status == 409 and a in refused.json_body()["error"]["message"]
    assert patch(app, one, {"case_id": b}).status == 409
    cases.link_alerts(a, [one])
    assert stored(app, one)["case_id"] == a and cases_of(app, one) == ["Case A"]
    # names a case that does not list it, and no case does: null clears the name
    app.store.patch("alerts", three, {"case_id": a})
    assert patch(app, three, {"case_id": None}).status == 200
    assert stored(app, three)["case_id"] is None and page(app, a)["alert_ids"] == [one]


def test_a_case_the_caller_may_not_see_is_not_changed_through_an_alert(app):
    """A caller with a limited data scope sees a case only when they may see all of it.
    Through an alert they neither add to a case they may not see (for them there is no
    such case) nor take an alert out of one."""
    from trailgrep.api.routes import detections as routes

    one, two = alert(app, 1), alert(app, 2)
    hidden = case(app, "Case A", alerts=[two])
    open_case = case(app, "Case B")

    class Narrow(object):
        unrestricted = False

        def case(self, store, record):
            return record.id != hidden

    class Request(object):
        access = AllowAll()

    with pytest.raises(routes.ApiError) as caught:
        routes._case_change(app, Request(), Narrow(), {"case_id": hidden}, [one])
    assert caught.value.status == 400 and "there is no case" in str(caught.value)
    with pytest.raises(routes.ApiError) as caught:
        routes._case_change(app, Request(), Narrow(), {"case_id": None}, [one, two])
    assert caught.value.status == 403
    # what they may see is theirs to change, and a change without `case_id` asks nothing
    routes._case_change(app, Request(), Narrow(), {"case_id": open_case}, [one])
    routes._case_change(app, Request(), Narrow(), {"case_id": None}, [one])
    routes._case_change(app, Request(), Narrow(), {"status": "closed"}, [two])
    assert page(app, hidden)["alert_ids"] == [two]
