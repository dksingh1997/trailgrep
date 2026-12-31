"""A case that holds an alert or an event of the audit log is for a caller with `audit:read`.

A case keeps copies of what was made from events: its linked alerts and its pinned
events. A caller sees a case when they may see each of those in full. For a caller whose
roles read every index that question was not asked at all, and `*` reaches no built-in
index: a role with `cases:read` and without `audit:read` opened the case, read the title
of the alert in it and downloaded the audit events that were pinned to it.

Three callers hold the index pattern `*` and every permission but these: the auditor
lacks `usage:read`, and triage lacks `audit:read` as well. The whole server answers
(every route module, every service), through `App.handle`.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from built_in_world import EVENTS, audit_event, by_search, opened, people  # noqa: E402
from built_in_world import rule_doc, run, says  # noqa: E402
from scope_world import whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from detect_fixtures import T0  # noqa: E402


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def staff(app, admin):
    return people(app, admin)


@pytest.fixture
def alert_id(app, admin, staff, clock):
    return by_search(app, admin, clock, "events")[0]


@pytest.fixture
def case_id(admin, alert_id):
    """A case that holds the alert of the audit log, with a note."""
    made = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    ident = made.json_body()["id"]
    assert admin.post("/v1/cases/%s/notes" % ident, {"text": "Who is behind this?"}).status \
        in (200, 201)
    return ident


def own_case(who, title="Something else"):
    made = who.post("/v1/cases", {"title": title})
    assert made.status == 201, made.data()
    return made.json_body()["id"]


READS = ["/v1/cases/%s", "/v1/cases/%s/timeline", "/v1/cases/%s/export",
         "/v1/cases/%s/export?format=markdown", "/v1/cases/%s/suggestions"]


def test_the_case_is_not_there_for_a_caller_without_the_permission(staff, admin, case_id):
    triage = staff["triage"]
    listed = triage.get("/v1/cases")
    assert listed.status == 200 and listed.json_body()["total"] == 0
    assert listed.json_body()["items"] == [] and not says(listed)
    for url in READS:
        answer = triage.get(url % case_id)
        assert answer.status == 404 and not says(answer), url
    assert triage.get("/v1/cases/metrics").json_body()["open_now"]["total"] == 0
    for who in (staff["auditor"], staff["lead"], admin):
        assert [item["id"] for item in who.get("/v1/cases").json_body()["items"]] == [case_id]
        assert who.get("/v1/cases/metrics").json_body()["open_now"]["total"] == 1
        for url in READS:
            assert who.get(url % case_id).status == 200, url
        assert says(who.get("/v1/cases/%s" % case_id))


def test_the_case_cannot_be_changed_by_one_who_does_not_see_it(app, staff, case_id):
    triage = staff["triage"]
    before = app.store.get("cases", case_id).body
    for send, url, body in (
            (triage.patch, "/v1/cases/%s", {"title": "Mine now"}),
            (triage.post, "/v1/cases/%s/notes", {"text": "hello"}),
            (triage.post, "/v1/cases/%s/tasks", {"title": "look"}),
            (triage.post, "/v1/cases/%s/pins", {"kind": "note", "text": "x"}),
            (triage.post, "/v1/cases/%s/alerts", {"alerts": ["alr_none"]}),
            (triage.delete, "/v1/cases/%s", None)):
        answer = send(url % case_id, body) if body is not None else send(url % case_id)
        assert answer.status == 404 and not says(answer), url
    assert app.store.get("cases", case_id).body == before


def test_the_alert_cannot_be_put_into_a_case_of_ones_own(app, staff, alert_id):
    """Linking an alert copies it into the case; so does merging the case that holds
    it. Neither is done for a caller who is not shown the alert."""
    triage = staff["triage"]
    mine = own_case(triage)
    for body in ({"alerts": [alert_id]}, {"alert_ids": [alert_id]}, {"alert_id": alert_id}):
        refused = triage.post("/v1/cases/%s/alerts" % mine, body)
        assert refused.status in (400, 404) and not says(refused), refused.data()
    made = triage.post("/v1/cases", {"title": "With the alert", "alerts": [alert_id]})
    assert made.status in (400, 404) and not says(made), made.data()
    changed = triage.patch("/v1/alerts/" + alert_id, {"case_id": mine})
    assert changed.status == 404
    assert app.store.get("cases", mine).body.get("alerts") in (None, [])
    assert app.store.get("alerts", alert_id).body.get("case_id") is None
    suggested = triage.get("/v1/cases/%s/suggestions" % mine)
    assert suggested.status == 200 and not says(suggested)
    assert alert_id not in suggested.data().decode("utf-8")
    # The control: the auditor links it, and then triage no longer sees that case.
    assert staff["auditor"].post("/v1/cases/%s/alerts" % mine,
                                 {"alerts": [alert_id]}).status in (200, 201)
    assert triage.get("/v1/cases/" + mine).status == 404


def test_a_case_cannot_be_merged_with_one_the_caller_does_not_see(app, staff, case_id):
    triage = staff["triage"]
    mine = own_case(triage)
    for source, target in ((case_id, mine), (mine, case_id)):
        merged = triage.post("/v1/cases/%s/merge" % source, {"into": target})
        assert merged.status in (400, 404) and not says(merged), merged.data()
    assert app.store.get("cases", mine).body.get("alerts") in (None, [])
    assert app.store.get("cases", case_id).body["status"] == "open"


def test_an_event_of_the_audit_log_that_is_pinned_to_a_case(app, admin, staff, clock):
    """An event found by a search of `_audit` says which index it is of (`_index`), and
    it is pinned as the search returned it. The case is then held to that index."""
    clock.now = T0
    app.engine.add("audit", [audit_event(-300 + number, number) for number in range(EVENTS)])
    window = {"query": "_index=_audit _id=a-0", "start": T0 - 3600, "end": T0 + 1}
    assert staff["triage"].post("/v1/query", window).status == 403
    found = staff["auditor"].post("/v1/query", window).json_body()["events"]
    assert len(found) == 1 and found[0]["_index"] == "audit"
    case = own_case(staff["auditor"], "Pinned from the audit log")
    pinned = staff["auditor"].post("/v1/cases/%s/pins" % case,
                                   {"kind": "event", "event": found[0]})
    assert pinned.status in (200, 201), pinned.data()
    assert app.store.get("cases", case).body["pins"][0]["event"]["_id"] == "a-0"
    for who in (staff["auditor"], staff["lead"], admin):
        assert who.get("/v1/cases/" + case).status == 200
        assert who.get("/v1/cases").json_body()["total"] == 1
        assert says(who.get("/v1/cases/%s/export" % case))
    triage = staff["triage"]
    assert triage.get("/v1/cases").json_body()["total"] == 0
    for url in READS:
        answer = triage.get(url % case)
        assert answer.status == 404 and not says(answer), url


@pytest.mark.parametrize("place", ["event", "origin"])
def test_a_pinned_copy_that_says_it_is_of_the_audit_log(app, admin, staff, place):
    """A copy that was sent in and found in no index says itself where it is from.
    For a built-in index that is enough to hold the case to the permission."""
    case = own_case(admin, "A copy that was sent in")
    event = dict(audit_event(-10, 0), _id="never-stored")
    body = {"kind": "event", "event": event}
    if place == "event":
        body["event"] = dict(event, _index="audit")
    else:
        body["origin"] = {"index": "_audit"}
    pinned = admin.post("/v1/cases/%s/pins" % case, body)
    assert pinned.status in (200, 201), pinned.data()
    assert staff["triage"].get("/v1/cases/" + case).status == 404
    assert staff["auditor"].get("/v1/cases/" + case).status == 200


def test_the_cases_of_ordinary_alerts_are_shown_as_before(app, admin, staff, clock):
    """The control: a case of an alert that no built-in index made, and a case with a
    pinned copy that names an ordinary index, are for every caller who holds `*`."""
    clock.now = T0
    doc = rule_doc("events", query="action=auth.login_failed", id="main.refused")
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("main", [audit_event(-300 + number, number) for number in range(EVENTS)])
    run(app, clock)
    alert_id = opened(app, clock)[0]
    made = admin.post("/v1/cases", {"title": "Refused in main", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    case = made.json_body()["id"]
    pinned = admin.post("/v1/cases/%s/pins" % case, {
        "kind": "event", "event": dict(audit_event(-10, 1), _id="sent-in", _index="main")})
    assert pinned.status in (200, 201), pinned.data()
    for name in ("triage", "auditor", "lead"):
        assert staff[name].get("/v1/cases/" + case).status == 200, name
        assert staff[name].get("/v1/cases").json_body()["total"] == 1, name
        assert says(staff[name].get("/v1/cases/%s/export" % case)), name
