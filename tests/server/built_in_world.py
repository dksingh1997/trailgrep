"""A whole server with alerts made from events of a built-in index (`_audit`, `_usage`):
what the tests start from that ask who is shown such an alert.

A built-in index is read with a permission (`audit:read`), never through an index pattern.
The three roles here all hold the pattern `*`; they differ in that permission only.

Every request goes through `App.handle`; nothing here opens a socket.
"""

import os
import sys

from scope_world import add_role, sign_in

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "detect"))

from detect_fixtures import T0  # noqa: E402

from trailgrep.auth.permissions import PERMISSIONS  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402

RULE = "audit.refused-sign-ins"
RULE_NAME = "Refused sign-ins in the audit log"
#: The account the audit events are about. No answer to a caller without `audit:read`
#: holds it, and neither one of `ADDRESSES`.
WHO = "ledger-XAUDITX"
ADDRESSES = ["192.0.2.%d" % (40 + number) for number in range(6)]
#: How many events make the alert, and the least the rule asks for.
EVENTS = len(ADDRESSES)

#: Every permission there is: reads all three built-in indexes.
LEAD = sorted(PERMISSIONS)
#: Every permission but `usage:read`: reads `_audit` and `_detections`.
AUDITOR = [name for name in LEAD if name != "usage:read"]
#: Every permission but the two that grant `_audit` and `_usage`. Whatever else a role
#: holds, without `audit:read` it is not shown what was made from the audit log.
TRIAGE = [name for name in AUDITOR if name != "audit:read"]
#: A minute: how long after an alert was raised the callers ask about it.
LATER = 60.0

QUERIES = {
    "table": "_index=_audit action=auth.login_failed "
             "| stats count() as n, values(src) as ips by user | where n >= %d" % EVENTS,
    "events": "_index=_audit action=auth.login_failed",
}
TITLES = {"table": "{{ n }} refused for {{ group.user }} from {{ ips }}",
          "events": "Refused for {{ group.user }} from {{ src }}"}


def rule_doc(shape="table", **changes):
    found = {"id": RULE, "name": RULE_NAME, "severity": "high", "status": "active",
             "query": QUERIES[shape], "window": "10m", "every": "10m", "dedup": "1h",
             "group_by": ["user"], "sinks": [], "alert": {"title": TITLES[shape]}}
    found.update(changes)
    return found


def audit_event(seconds, number, **changes):
    found = {"_time": iso(T0 + seconds), "_type": "trailgrep:audit", "_id": "a-%d" % number,
             "action": "auth.login_failed", "user": WHO, "src": ADDRESSES[number],
             "ecs": {"user": {"name": WHO}, "source": {"ip": ADDRESSES[number]}}}
    found.update(changes)
    return found


def people(app, admin):
    """`{"lead", "auditor", "triage"}`: three callers signed in, one for each role."""
    found = {}
    for name, permissions in (("lead", LEAD), ("auditor", AUDITOR), ("triage", TRIAGE)):
        add_role(admin, name, permissions, indexes=["*"])
        found[name] = sign_in(app, admin, "%s@example.com" % name, name)
    return found


def by_search(app, admin, clock, shape="table", index="audit", **changes):
    """Save the rule and let a scheduled run find the events in the built-in index.
    Returns the ids of the alerts."""
    clock.now = T0
    saved = admin.post("/v1/rules", rule_doc(shape, **changes))
    assert saved.status == 201, saved.data()
    app.engine.add(index, [audit_event(-300 + number, number) for number in range(EVENTS)])
    run(app, clock)
    return opened(app, clock)


def run(app, clock, moment=T0):
    """One scheduled run for the window that ends at `moment`. A run waits for late
    events (`lag`) before it reads a window, so it is asked for that much later."""
    service = app.services["detect"]
    clock.now = moment + service.evaluator.lag
    service.tick(clock.now)


def at_ingest(app, admin, clock, shape="table", index="audit", **changes):
    """Save the rule and hand it the events one by one as they are written."""
    clock.now = T0
    saved = admin.post("/v1/rules", rule_doc(shape, **changes))
    assert saved.status == 201, saved.data()
    service = app.services["detect"]
    service.tick(T0)
    for number in range(EVENTS):
        event = audit_event(60 + number, number)
        service.observe(event, index)
        app.engine.add(index, [event])
    service.tick(T0 + 600)
    service.tick(T0 + 1200)
    clock.now = T0 + 1200
    return opened(app, clock)


def by_backtest(app, lead, clock, shape="table", index="audit", **changes):
    """Save the rule, and before any scheduled run let `lead` check it against the past
    and open what it finds."""
    clock.now = T0
    saved = lead.post("/v1/rules", rule_doc(shape, **changes))
    assert saved.status == 201, saved.data()
    app.engine.add(index, [audit_event(-300 + number, number) for number in range(EVENTS)])
    checked = lead.post("/v1/rules/backtest", {
        "start": iso(T0 - 3600), "end": iso(T0), "open_alerts": True})
    assert checked.status == 200, checked.data()
    return opened(app, clock)


def opened(app, clock):
    """The ids of the stored alerts, a minute after the last of them was raised."""
    service = app.services["detect"]
    service.drain()
    stored = service.detections.all_alerts()
    assert stored, "no alert was opened: the test would prove nothing"
    clock.advance(LATER)
    return [alert["id"] for alert in stored]


def key_for(app, role, username):
    """An API key of a service account that holds `role`."""
    user = app.auth.create_user(username, roles=[role], type="service")
    key, _ = app.auth.keys.create(user.id, "test key", roles=[role])
    return key


def says(response):
    """True when an answer holds something of the audit events."""
    data = response.body
    if not isinstance(data, (bytes, bytearray)):
        data = b"".join(data)
    text = bytes(data).decode("utf-8", "replace")
    return WHO in text or any(address in text for address in ADDRESSES)
