"""A report over `_detections` leaves out the detections made from the audit log for an
account without `audit:read`.

A detection in `_detections` is a copy of an alert: its title, its sample events and
where they came from. A report runs its queries as its owner. An owner whose role reads
every index and alerts was given every detection, and `*` reaches no built-in index:
the file of the report held the title and the sample events of an alert that the audit
log made, for an owner who may not read the audit log.

On the real server app, whose `query` applies the data scope.
"""

import pytest

from test_reports_builtin_indexes import EVERY, _given, _made, site  # noqa: F401

from trailgrep.auth import Principal

#: The account the audit events are about: only a detection made from them holds it.
WHO = "ledger-XAUDITX"
AT = "2026-12-22T07:%02d:00.000Z"
#: Three detections, by a word of the title: one made from an ordinary index, and two
#: that say in a different place that the audit log made them.
DETECTIONS = [
    {"_time": AT % 10, "rule_id": "main.tunnel", "title": "Tunnel opened",
     "provenance": {"indexes": ["main"], "indexes_from": "read"},
     "samples": [{"_index": "main", "msg": "tunnel up"}]},
    {"_time": AT % 11, "rule_id": "audit.refused", "title": "Refused for %s" % WHO,
     "provenance": {"indexes": ["audit"], "indexes_from": "read"},
     "samples": [{"action": "auth.login_failed", "user": WHO}]},
    {"_time": AT % 12, "rule_id": "audit.named", "title": "Named for %s" % WHO,
     "provenance": {"indexes": ["_audit"], "indexes_from": "rule"}, "samples": []},
    {"_time": AT % 13, "rule_id": "audit.sampled", "title": "Sampled for %s" % WHO,
     "samples": [{"_index": "audit", "action": "auth.login_failed", "user": WHO}]},
]


@pytest.fixture
def people(site):  # noqa: F811 - the fixture of the neighbouring file
    app, service, router, found = site
    app.engine.add("detections", [dict(item) for item in DETECTIONS])
    app.store.create("roles", {"name": "star-alerts-audit", "indexes": ["*"],
                               "permissions": EVERY + ["alerts:read", "audit:read"]})
    user = app.auth.create_user("aud", roles=["star-alerts-audit"])
    found = dict(found, aud=Principal("user", user_id=user.id, username="aud"))
    return app, service, router, found


def file_of(app, service, router, who):
    record, run = _made(app, service, who, "_detections")
    one, status, text = _given(app, router, record, run, who)
    assert one["readable"] is True and status == 200
    return text


@pytest.mark.parametrize("name", ("al", "andy", "rita"))
def test_an_owner_without_audit_read(people, name):
    """`al` holds `*` and `alerts:read`; `andy` and `rita` hold the built-in roles
    `analyst` and `reader`."""
    app, service, router, found = people
    text = file_of(app, service, router, found[name])
    assert "Tunnel opened" in text and "Root login" in text
    assert WHO not in text and "audit." not in text and "login_failed" not in text


@pytest.mark.parametrize("name", ("aud", "root"))
def test_an_owner_with_audit_read(people, name):
    app, service, router, found = people
    text = file_of(app, service, router, found[name])
    for title in ("Tunnel opened", "Refused for", "Named for", "Sampled for"):
        assert title in text, title


def test_the_file_of_one_owner_is_not_read_by_an_account_that_reads_less(people):
    """As before: who reads a run is decided by the built-in indexes its account could
    read. The file an auditor made is not handed to an account without `audit:read`."""
    app, service, router, found = people
    record, run = _made(app, service, found["aud"], "_detections")
    for name in ("al", "andy", "rita"):
        one, status, text = _given(app, router, record, run, found[name])
        assert one["readable"] is False and status == 403 and WHO not in text, name
    assert _given(app, router, record, run, found["root"])[1] == 200
