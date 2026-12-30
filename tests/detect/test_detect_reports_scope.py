"""The numbers a rule carries count only the alerts the caller may see.

An alert is made from events, so a count of alerts is a count of something a data scope
may hide. The alert list has always counted alert by alert. The noise report, the health
report, the rule list and a rule's page counted every alert, whoever asked: a caller who
reads one index saw `total: 1` in the alert list and `alerts: 3` beside the rule.

The whole server answers here (every route module, every service), through `App.handle`.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from scope_world import MARK, RULE, add_role, raise_alerts, sign_in, whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from trailgrep.detect.reports import noise_report  # noqa: E402

READ = ["alerts:read", "query:run", "indexes:read", "rules:read"]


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
def world(app, admin, clock):
    """Three alerts of one rule: alice's event is in `main`, zed's and yan's in
    `secret`."""
    return raise_alerts(app, admin, clock, [
        ("main", "alice", "deploy-bot"), ("secret", "zed", "deploy-%s-1" % MARK),
        ("secret", "yan", "deploy-%s-2" % MARK)])


def figures(who):
    """Every count of alerts that the rule routes give this caller for the rule."""
    noise = who.get("/v1/rules/noise").json_body()
    row = [item for item in noise["rules"] if item["rule_id"] == RULE]
    health = [item for item in who.get("/v1/rules/health").json_body()["items"]
              if item["rule_id"] == RULE][0]
    listed = [item for item in who.get("/v1/rules").json_body()["items"]
              if item["id"] == RULE][0]
    page = who.get("/v1/rules/" + RULE).json_body()
    return {"list": who.get("/v1/alerts").json_body()["total"],
            "noise": row[0]["alerts"] if row else 0,
            "noise groups": row[0]["groups"] if row else 0,
            "noise open": row[0]["open"] if row else 0,
            "noise total": noise["totals"]["alerts"],
            "health 7d": health["alerts_7d"], "health": health["alerts"],
            "rules": listed["hits_7d"], "rule": page["hits_7d"],
            "fired": page["last_fired_at"] is not None,
            "per day": health["alerts_per_day"] > 0}


def every(count, groups=None):
    some = count > 0
    return {"list": count, "noise": count, "noise groups": count if groups is None else groups,
            "noise open": count, "noise total": count, "health 7d": count, "health": count,
            "rules": count, "rule": count, "fired": some, "per day": some}


def test_someone_who_reads_everything_is_given_every_alert(world, app, admin):
    """The control."""
    assert figures(admin) == every(3)
    add_role(admin, "all-of-it", READ, indexes=["*"])
    assert figures(sign_in(app, admin, "eve@example.com", "all-of-it")) == every(3)


def test_the_rule_reports_count_what_the_alert_list_shows(world, app, admin):
    add_role(admin, "main-only", READ, indexes=["main"])
    lee = sign_in(app, admin, "lee@example.com", "main-only")
    assert figures(lee) == every(1)
    assert figures(admin) == every(3), "what one caller is shown changes nothing for another"


def test_a_caller_who_sees_no_alert_is_told_of_none(world, app, admin):
    for number, pattern in enumerate(("other", "v*", "*-index")):
        add_role(admin, "none-%d" % number, READ, indexes=[pattern])
        who = sign_in(app, admin, "none%d@example.com" % number, "none-%d" % number)
        assert figures(who) == every(0), pattern
        assert who.get("/v1/rules/noise").json_body()["rules"] == [], pattern
        assert who.get("/v1/rules/health?noisy=true").json_body()["total"] == 0


def test_a_restriction_filter_and_a_mask_count_as_the_alert_list_does(world, app, admin):
    add_role(admin, "not-zed", READ, indexes=["*"],
             restriction_filter="not userIdentity.userName=zed")
    assert figures(sign_in(app, admin, "ray@example.com", "not-zed")) == every(2)
    # A mask hides values, not that an alert exists: all three count, and their groups
    # count as one, because the caller is shown no group value to tell them apart by.
    add_role(admin, "no-actor", READ, indexes=["*"], masked_fields=["userIdentity.arn"])
    assert figures(sign_in(app, admin, "max@example.com", "no-actor")) == every(3, groups=1)


def test_a_change_of_role_is_counted_on_the_next_request(world, app, admin):
    add_role(admin, "main-only", READ, indexes=["main"])
    lee = sign_in(app, admin, "lee@example.com", "main-only")
    assert figures(lee) == every(1)
    changed = admin.put("/v1/roles/main-only", {"name": "main-only", "permissions": READ,
                                                "data_scope": {"indexes": ["secret"]}})
    assert changed.status == 200, changed.data()
    assert figures(lee) == every(2)


class Stored(object):
    """Enough of the detections store for the report."""

    def __init__(self, alerts, quiet=()):
        self.alerts, self.quiet = list(alerts), list(quiet)

    def all_alerts(self, start=None, end=None):
        return list(self.alerts)

    def list_detections(self, **options):
        return list(self.quiet)


def test_the_report_counts_what_it_is_given_to_see():
    alerts = [{"rule_id": "r1", "status": "open", "group": {"user": name}, "index": index}
              for name, index in (("a", "x"), ("b", "x"), ("c", "y"))]
    quiet = [{"rule_id": "r1", "status": "active", "index": "x"},
             {"rule_id": "r1", "status": "active", "index": "y"},
             {"rule_id": "r2", "status": "active", "index": "y"}]
    store = Stored(alerts, quiet)

    def only_x(alert):
        return dict(alert, group={}) if alert["index"] == "x" else None

    everything = noise_report(store)
    assert [(row["rule_id"], row["alerts"], row["groups"], row["suppressed"])
            for row in everything["rules"]] == [("r1", 3, 3, 2), ("r2", 0, 0, 1)]
    seen = noise_report(store, visible=only_x)
    assert [(row["rule_id"], row["alerts"], row["groups"], row["suppressed"])
            for row in seen["rules"]] == [("r1", 2, 1, 1)]
    assert seen["totals"]["alerts"] == 2 and seen["totals"]["rules"] == 1
    nothing = noise_report(store, visible=lambda alert: None)
    assert nothing["rules"] == [] and nothing["totals"]["alerts"] == 0
    assert noise_report(Stored([]), visible=only_x)["rules"] == []
