"""The page and the risk of an entity leave out alerts of the audit log for a caller
without `audit:read`.

An entity page lists the alerts and the cases about the entity, counts them and works
out a risk score from them. For a caller whose roles read every index all stored alerts
were taken as they are, and `*` reaches no built-in index: the page of a user named the
alert that the audit log made about them, with its title, to a caller who may not read
the audit log, and their risk said which rule it was.

The whole server answers (every route module, every service), through `App.handle`.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from built_in_world import ADDRESSES, EVENTS, RULE, WHO, audit_event  # noqa: E402
from built_in_world import by_search, people, rule_doc  # noqa: E402
from scope_world import whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from detect_fixtures import T0  # noqa: E402

PAGE = "/v1/entities/user/" + WHO
BY_RISK = "/v1/entities?kind=user&sort=risk"
BY_ALERTS = "/v1/entities?kind=user&sort=alerts"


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


def page(who):
    answer = who.get(PAGE)
    assert answer.status == 200, answer.data()
    return answer.json_body()


def named(who, url):
    answer = who.get(url)
    assert answer.status == 200, answer.data()
    return {item["value"]: item for item in answer.json_body()["items"]}


def nothing_about_the_alert(who, alert_id):
    """The entity page reads as that of somebody no alert is about."""
    body = page(who)
    assert body["alerts"] == [] and body["cases"] == []
    assert body["alerts_7d"] == 0 and body["alerts_open"] == 0
    assert set(body["alerts_7d_by_severity"].values()) == {0}
    assert body["risk"]["score"] == 0 and body["risk"]["reasons"] == []
    assert body["risk"]["alerts"] == 0
    text = who.get(PAGE).data().decode("utf-8")
    for word in (alert_id, RULE, "Refused") + tuple(ADDRESSES):
        assert word not in text, word
    assert WHO not in named(who, BY_RISK)
    assert WHO not in named(who, BY_ALERTS)
    timeline = who.get(PAGE + "/timeline")
    assert timeline.status == 200 and alert_id not in timeline.data().decode("utf-8")


def test_the_page_and_the_risk_leave_the_alert_out(app, admin, staff, clock):
    alert_id = by_search(app, admin, clock, "events")[0]
    made = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert made.status == 201, made.data()
    nothing_about_the_alert(staff["triage"], alert_id)
    for who in (staff["auditor"], staff["lead"], admin):
        body = page(who)
        assert [alert["id"] for alert in body["alerts"]] == [alert_id]
        assert body["alerts_7d"] == 1 and body["alerts_open"] == 1
        assert body["risk"]["score"] > 0 and body["risk"]["alerts"] == 1
        assert [reason["rule_id"] for reason in body["risk"]["reasons"]] == [RULE]
        assert named(who, BY_RISK)[WHO]["risk"]["score"] == body["risk"]["score"]
        assert named(who, BY_RISK)[WHO]["alerts_7d"] == 1


def test_the_built_in_roles_that_do_not_read_the_audit_log(app, admin, clock):
    """`analyst` and `reader` read every index and alerts, and not the audit log;
    `detection_engineer` holds `audit:read`."""
    alert_id = by_search(app, admin, clock, "events")[0]
    for role, sees in (("analyst", False), ("reader", False), ("detection_engineer", True)):
        made = admin.post("/v1/users", {"username": role + "@example.com", "roles": [role],
                                        "password": "correct horse battery staple"})
        assert made.status == 201, made.data()
        who = Client(app)
        assert who.login(role + "@example.com", "correct horse battery staple").status == 200
        if sees:
            assert [alert["id"] for alert in page(who)["alerts"]] == [alert_id]
            assert page(who)["risk"]["score"] > 0
        else:
            nothing_about_the_alert(who, alert_id)


def test_an_alert_of_an_ordinary_index_counts_for_everybody(app, admin, staff, clock):
    """The control, and both at once: the alert of an ordinary index stays on the page
    and in the risk of every caller, with the alert of the audit log beside it only
    for one who may read the audit log."""
    clock.now = T0
    doc = rule_doc("events", query="action=auth.login_failed", id="main.refused",
                   name="Refused sign-ins elsewhere")
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("main", [audit_event(-300 + number, number, _id="m-%d" % number)
                            for number in range(EVENTS)])
    both = by_search(app, admin, clock, "events")
    stored = app.services["detect"].detections.all_alerts()
    main_alert = [alert["id"] for alert in stored if alert["rule_id"] == "main.refused"]
    assert len(main_alert) == 1 and len(both) == 2
    triage = page(staff["triage"])
    assert [alert["id"] for alert in triage["alerts"]] == main_alert
    assert triage["alerts_7d"] == 1 and triage["risk"]["alerts"] == 1
    assert [reason["rule_id"] for reason in triage["risk"]["reasons"]] == ["main.refused"]
    auditor = page(staff["auditor"])
    assert sorted(alert["id"] for alert in auditor["alerts"]) == sorted(both)
    assert auditor["alerts_7d"] == 2 and auditor["risk"]["alerts"] == 2
    assert auditor["risk"]["score"] > triage["risk"]["score"] > 0
