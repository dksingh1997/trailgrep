"""`case_id` in a change of an alert, sent by a caller whose role limits the data.

A change of `case_id` on an alert changes a case too, so the rules of the case routes
hold for it (docs/site/triage/cases.md, "Limits": "A caller with a limited data scope
sees a case only when they may see every linked alert and every pinned event in full;
any other case answers 404"):

- a case they may not see is no case for them: the answer is the one for an id that
  names nothing;
- they take no alert out of a case they may not see;
- they put no alert into a case when their role hides a part of that alert. The case
  would then hold more than they may see: it would be gone for them, and they could not
  take the alert out again. The case's own route refuses that;
- an alert they may not see at all is no alert for them, whatever the change. With
  several alerts in one request it is listed in `failed` as "No such alert.", and
  whether it is in a case makes no difference to the answer.

Nothing here stands in for the caller's view: the roles are real (`indexes`,
`masked_fields`, permissions), so are the users, and every request goes through the
routes of the real app. Nothing is timed and no socket is opened.
"""

import calendar
import json

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
CHANGE = ["alerts:read", "alerts:write", "cases:read", "cases:write"]
ROLES = [
    # reads the index `prod`, all of it
    {"name": "prod-triage", "indexes": ["prod"], "permissions": CHANGE},
    # reads `prod` without the name of the user
    {"name": "prod-no-names", "indexes": ["prod"], "masked_fields": ["user.name"],
     "permissions": CHANGE},
    # reads `prod` and changes alerts, and may read cases but not change them
    {"name": "prod-alerts", "indexes": ["prod"],
     "permissions": ["alerts:read", "alerts:write", "cases:read"]},
]
NO_CASE = "case_01ma9n7nqry0e0q83ywjdd6agt"     # ids that name nothing
NO_ALERT = "alr_01ma9n5v4rfy7vfszshrazy6jk"


class World(object):
    """The app with three callers and five alerts.

    `pat` reads `prod`, `max` reads it without `user.name`, `al` reads it and may not
    change cases. The alerts `first`, `second` and `plain` came from `prod`; `plain`
    carries no user name, so `max` sees all of it and a part of the other two.
    `elsewhere` and `alone` came from `lab`: none of the three sees them. The case
    `mixed` holds `second` and `elsewhere`, so none of the three sees it; the case
    `prod` holds nothing yet."""

    def __init__(self, app):
        self.app = app
        for role in ROLES:
            app.store.create("roles", dict(role))
        self.pat = self._user("pat", "prod-triage")
        self.max = self._user("max", "prod-no-names")
        self.al = self._user("al", "prod-alerts")
        self.first = self._alert(1, "prod")
        self.second = self._alert(2, "prod")
        self.plain = self._alert(3, "prod", named=False)
        self.elsewhere = self._alert(4, "lab")
        self.alone = self._alert(5, "lab")
        self.mixed = self._case("Lab and prod", alerts=[self.second, self.elsewhere])
        self.prod = self._case("Prod")

    def _user(self, name, role):
        record = self.app.auth.create_user(name, roles=[role])
        return Principal("user", user_id=record.id, username=name)

    def _alert(self, number, index, named=True):
        """An open alert, made the way the detect service makes one, that says where its
        sample event is stored and what its texts were made from."""
        sample = {"_index": index, "_id": "e%d" % number, "host": "h%d" % number}
        if named:
            sample["user"] = {"name": "u%d" % number}
        made = self.app.services["detect"].detections.add_alerted({
            "detection_id": "d_%04d" % number, "rule_id": "r1", "rule_name": "Key created",
            "severity": "high", "title": "Access key created on h%d" % number,
            "_time": "2026-12-24T09:00:00.000Z", "group": {"host": "h%d" % number},
            "dedup_key": "k%d" % number, "count": 1, "samples": [sample],
            "provenance": {"indexes": [index], "samples": {"stored": True}, "title": ["host"],
                           "group": {"host": ["host"]}, "fields": [], "runbook": []}})
        return made["id"]

    def _case(self, title, **more):
        made = call(self.app, self.app.router, "POST", "/v1/cases", dict({"title": title}, **more))
        assert made.status == 201, made.json_body()
        return made.json_body()["id"]

    def ask(self, who, method, url, body=None):
        return call(self.app, self.app.router, method, url, body, principal=who)

    def patch(self, who, alert_id, body):
        return self.ask(who, "PATCH", "/v1/alerts/%s" % alert_id, body)

    def several(self, who, ids, body):
        return self.ask(who, "PATCH", "/v1/alerts", dict(body, ids=list(ids)))

    def listed(self, case_id):
        return self.app.store.get("cases", case_id).body["alerts"]

    def named(self, alert_id):
        return self.app.services["detect"].detections.get_alert(alert_id)["case_id"]

    def stored(self):
        """Every alert and every case as it is stored, with its version: equal before
        and after means that nothing was written."""
        return {record.id: (record.version, json.dumps(record.body, sort_keys=True))
                for kind in ("alerts", "cases") for record in self.app.store.list_all(kind)}


@pytest.fixture
def world(tmp_path):
    app = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(), clock=lambda: NOW,
              env={}, log=lambda message: None)
    for name in ("detect", "cases"):
        if name not in app.services:
            app.close()
            pytest.skip("the app runs without the %s service here" % name)
    yield World(app)
    app.close()


def said(response, ident):
    """The answer as text, with the id it is about taken out: two answers that differ
    only in the id asked about are equal."""
    return (response.status, json.dumps(response.json_body(), sort_keys=True).replace(ident, "ID"))


def error(response, status):
    assert response.status == status, response.json_body()
    return response.json_body()["error"]


def test_the_three_callers_see_what_the_tests_below_take_for_granted(world):
    def sees(who, alert_id):
        got = world.ask(who, "GET", "/v1/alerts/%s" % alert_id)
        return got.json_body().get("redacted", "all") if got.status == 200 else got.status

    assert [sees(world.pat, alert_id) for alert_id in (
        world.first, world.second, world.plain, world.elsewhere, world.alone)] == [
            "all", "all", "all", 404, 404]
    assert [sees(world.max, alert_id) for alert_id in (
        world.first, world.second, world.plain, world.elsewhere, world.alone)] == [
            ["sample_events"], ["sample_events"], "all", 404, 404]
    for who in (world.pat, world.max, world.al):
        assert world.ask(who, "GET", "/v1/cases/%s" % world.mixed).status == 404
        assert world.ask(who, "GET", "/v1/cases/%s" % world.prod).status == 200
    assert world.ask(None, "GET", "/v1/cases/%s" % world.mixed).status == 200


def test_a_case_they_may_not_see_is_no_case_for_them_through_an_alert(world):
    before = world.stored()
    for hidden, nothing in (
            (world.patch(world.pat, world.first, {"case_id": world.mixed, "status": "closed"}),
             world.patch(world.pat, world.first, {"case_id": NO_CASE, "status": "closed"})),
            (world.several(world.pat, [world.first, world.plain], {"case_id": world.mixed}),
             world.several(world.pat, [world.first, world.plain], {"case_id": NO_CASE}))):
        refused = error(hidden, 400)
        assert refused["code"] == "invalid_alert_change" and refused["field"] == "case_id"
        assert refused["message"] == "there is no case with id %s" % world.mixed
        assert said(hidden, world.mixed) == said(nothing, NO_CASE)
    assert world.stored() == before
    # for someone who may see the case it is there
    assert world.patch(None, world.first, {"case_id": world.mixed}).status == 200
    assert world.listed(world.mixed) == [world.second, world.elsewhere, world.first]


@pytest.mark.parametrize("which", ["an alert that is not theirs", "an id that names no alert",
                                   "one that is not theirs before one that is",
                                   "one that is theirs before one that is not",
                                   "one that is in a case of theirs"])
def test_a_case_they_may_not_see_is_no_case_whatever_alerts_the_request_names(world, which):
    """With several alerts in one request, an alert that is not the caller's is listed
    in `failed` and the request goes on. For a case id that names nothing that gave
    200 with a list of failures, and for a case they may not see 400: one request with
    an alert id of any kind told the two apart, so it said whether the case exists."""
    assert world.patch(None, world.plain, {"case_id": world.prod}).status == 200
    ids = {"an alert that is not theirs": [world.alone],
           "an id that names no alert": [NO_ALERT],
           "one that is not theirs before one that is": [world.alone, world.first],
           "one that is theirs before one that is not": [world.first, world.alone],
           "one that is in a case of theirs": [world.plain, world.first]}[which]
    before = world.stored()
    hidden = world.several(world.pat, ids, {"case_id": world.mixed, "note": "Mine."})
    nothing = world.several(world.pat, ids, {"case_id": NO_CASE, "note": "Mine."})
    assert said(hidden, world.mixed) == said(nothing, NO_CASE)
    assert error(hidden, 400)["message"] == "there is no case with id %s" % world.mixed
    assert world.stored() == before


def test_a_case_id_that_is_no_id_is_refused_as_for_everyone(world):
    for case_id in (5, "", "   ", ["x"], True):
        for who in (world.pat, world.max, None):
            for refused in (world.patch(who, world.first, {"case_id": case_id}),
                            world.several(who, [world.first], {"case_id": case_id})):
                refused = error(refused, 400)
                assert refused["field"] == "case_id"
                assert refused["message"] == "`case_id` must be a case id, or null to unlink."


def test_they_take_no_alert_out_of_a_case_they_may_not_see(world):
    before = world.stored()
    for refused in (
            world.patch(world.pat, world.second, {"case_id": None, "status": "acknowledged"}),
            world.several(world.pat, [world.first, world.second],
                          {"case_id": None, "note": "Mine."})):
        refused = error(refused, 403)
        assert refused["code"] == "forbidden"
        assert refused["message"] == (
            "The alert %s is in a case that holds more than you may see, so it cannot be "
            "taken out of that case here." % world.second)
    assert world.stored() == before, "not the status or the note of the request either"
    # a change of that alert that names no case is theirs to make
    assert world.patch(world.pat, world.second, {"action": "acknowledge"}).status == 200
    assert world.listed(world.mixed) == [world.second, world.elsewhere]
    assert world.patch(None, world.second, {"case_id": None}).status == 200
    assert world.listed(world.mixed) == [world.elsewhere] and world.named(world.second) is None


def test_what_they_may_see_is_theirs_to_link_and_to_take_out(world):
    linked = world.patch(world.pat, world.first, {"case_id": world.prod})
    assert linked.status == 200 and linked.json_body()["case_id"] == world.prod
    page = world.ask(world.pat, "GET", "/v1/cases/%s" % world.prod)
    assert page.status == 200 and page.json_body()["alert_ids"] == [world.first]
    assert world.patch(world.pat, world.first, {"case_id": None}).status == 200
    assert world.listed(world.prod) == [] and world.named(world.first) is None
    both = world.several(world.pat, [world.first, world.plain], {"case_id": world.prod})
    assert both.status == 200 and both.json_body()["updated"] == 2, both.json_body()
    assert both.json_body()["failed"] == [] and world.listed(world.prod) == [
        world.first, world.plain]
    out = world.several(world.pat, [world.first, world.plain], {"case_id": None})
    assert out.status == 200 and out.json_body()["updated"] == 2 and world.listed(world.prod) == []
    # the one whose role hides the user name links the alert that carries none
    assert world.patch(world.max, world.plain, {"case_id": world.prod}).status == 200
    assert world.ask(world.max, "GET", "/v1/cases/%s" % world.prod).json_body()[
        "alert_ids"] == [world.plain]
    assert world.patch(world.max, world.plain, {"case_id": None}).status == 200


def test_a_role_that_may_not_change_cases_changes_none_through_an_alert(world):
    assert world.patch(None, world.plain, {"case_id": world.prod}).status == 200
    before = world.stored()
    for refused in (world.patch(world.al, world.first, {"case_id": world.prod}),
                    world.patch(world.al, world.plain, {"case_id": None, "status": "closed"}),
                    world.several(world.al, [world.first], {"case_id": world.prod}),
                    world.several(world.al, [world.plain], {"case_id": None})):
        refused = error(refused, 403)
        assert refused["code"] == "forbidden"
        assert "Your role does not allow changing cases." in refused["message"]
    assert world.stored() == before
    # the alert itself is theirs to change
    assert world.patch(world.al, world.first, {"action": "acknowledge"}).status == 200
    assert world.several(world.al, [world.plain], {"note": "Seen."}).json_body()["updated"] == 1


def test_an_alert_of_which_they_see_a_part_is_not_put_into_a_case_through_the_alert(world):
    """The case's own route refuses it with 404 for the alert. Through the alert it was
    accepted: the case then held more than the caller may see, so it answered 404 to
    them from then on, and taking the alert out again was refused with 403."""
    through_the_case = world.ask(world.max, "POST", "/v1/cases/%s/alerts" % world.prod,
                                 {"alerts": [world.first]})
    assert error(through_the_case, 404)["code"] == "not_found"
    before = world.stored()
    for refused in (
            world.patch(world.max, world.first, {"case_id": world.prod, "status": "closed"}),
            world.several(world.max, [world.plain, world.first], {"case_id": world.prod})):
        refused = error(refused, 403)
        assert refused["code"] == "forbidden" and world.first in refused["message"]
        assert "Your role hides a part of the alert" in refused["message"]
    assert world.stored() == before, "nothing of the two requests was written"
    page = world.ask(world.max, "GET", "/v1/cases/%s" % world.prod)
    assert page.status == 200 and page.json_body()["alert_ids"] == [], "the case is still theirs"
    # a change of the alert that names no case is theirs to make, as before
    assert world.patch(world.max, world.first, {"action": "acknowledge"}).status == 200
    # and whoever sees all of the alert links it
    assert world.patch(world.pat, world.first, {"case_id": world.prod}).status == 200
    assert world.listed(world.prod) == [world.first]


def test_an_alert_they_may_not_see_is_no_alert_whether_or_not_it_is_in_a_case(world):
    """`elsewhere` is in a case, `alone` is in none, `NO_ALERT` names nothing. The
    caller sees none of them, so the three answers are one. For the alert in a case
    the answer to `"case_id": null` was 403 "The alert ... is in a case that holds
    more than you may see": that told them that the alert exists and is in a case."""
    before = world.stored()
    for case_id in (None, world.prod):
        answers = []
        for alert_id in (world.elsewhere, world.alone, NO_ALERT):
            answer = world.several(world.pat, [alert_id], {"case_id": case_id})
            assert answer.status == 200, answer.json_body()
            assert answer.json_body()["updated"] == 0
            assert answer.json_body()["failed"] == [{"id": alert_id, "error": "No such alert."}]
            answers.append(said(answer, alert_id))
        assert answers[0] == answers[1] == answers[2]
    assert world.stored() == before
    # beside an alert that is theirs: theirs is changed, the other is listed
    assert world.patch(None, world.first, {"case_id": world.prod}).status == 200
    both = world.several(world.pat, [world.elsewhere, world.first], {"case_id": None})
    assert both.status == 200 and both.json_body()["updated"] == 1, both.json_body()
    assert both.json_body()["failed"] == [{"id": world.elsewhere, "error": "No such alert."}]
    assert world.listed(world.prod) == [] and world.named(world.first) is None
    assert world.listed(world.mixed) == [world.second, world.elsewhere]
    assert world.named(world.elsewhere) == world.mixed
