"""The catch-up report of a rule does not count what it found in data the reader may
not see.

When rule evaluations were missed (the server was stopped or held for a while, its clock
jumped), the evaluator catches the missed windows up (`detect_catch_up_seconds`, a day by
default) and keeps a report per rule: `catch_up` on `GET /v1/rules/{id}`,
`GET /v1/rules/health` and `GET /v1/health/rules`, with `windows_evaluated`, `detections`
and `alerts` (`trailgrep.detect.evaluator.Evaluator._catch_up`). The rule is evaluated as
the system, and the report is shown as it is to everyone who may read rules.

The alert figures beside it (`hits_7d`, `last_fired_at`) are counted through the
caller's scope and read "never fired" for a rule over data they may not see. `catch_up`
must not either: after a stop it would say how many groups matched in the windows that
were missed. Its counts are for a caller who reads whole every index the rule names.
With `rules:write` (the built-in role `agent`) the caller chooses filter and grouping.

The fault is a server that does not evaluate for two hours (a stop, a suspended
machine): the test leaves the scheduler alone for that long, as the process would be.
Control: the same steps as a caller who holds `audit:read`.
The whole server answers (every route module, every service), through `App.handle`.
"""

import pytest
from built_in_world import ADDRESSES, WHO, audit_event, run
from scope_world import add_role, sign_in, whole_app

from detect_fixtures import T0

from trailgrep.detect.alerting import iso

RANGE = {"start": iso(T0 - 86400), "end": iso(T0 + 86400)}
AGENT = ["query:run", "indexes:read", "alerts:read", "rules:read", "rules:write", "agents:use"]


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def world(app, admin, clock):
    clock.now = T0
    app.engine.add("audit", [audit_event(-300, 0)])
    add_role(admin, "audit-agent", AGENT + ["audit:read"], indexes=["*"])
    return {"agent": sign_in(app, admin, "agent@example.com", "agent"),
            "audit-agent": sign_in(app, admin, "audit-agent@example.com", "audit-agent")}


def probe(app, clock, who, name, user):
    """`who` saves a staging rule over the audit log, grouped by address. It runs once.
    Then nothing is evaluated for two hours, in which refused sign-ins of `WHO` are
    written from every address; the next run catches up. Returns the rule's `catch_up`
    as each page gives it."""
    clock.now = T0
    rule_id = "probe.%s" % name
    saved = who.post("/v1/rules", {
        "id": rule_id, "name": "Probe %s" % name, "severity": "low",
        "query": "_index=_audit action=auth.login_failed user=%s" % user,
        "group_by": ["src"], "window": "10m", "every": "10m", "dedup": "1m", "sinks": []})
    assert saved.status == 201, saved.data()
    assert saved.json_body()["status"] == "staging"
    run(app, clock)
    # The server is held; the audit log goes on being written (by its other node, or it
    # is written late): one refused sign-in from each address, in the second window.
    app.engine.add("audit", [audit_event(900 + number, number, user=WHO,
                                         _id="late-%s-%d" % (name, number))
                             for number in range(len(ADDRESSES))])
    run(app, clock, T0 + 7200)
    clock.advance(60.0)
    assert who.login(who.username).status == 200        # the session ended meanwhile
    found = {}
    page = who.get("/v1/rules/" + rule_id)
    assert page.status == 200, page.data()
    report = page.json_body().get("catch_up") or {}
    found["rule page"] = (report.get("windows_evaluated"), report.get("detections"))
    health = who.get("/v1/rules/health")
    rows = [row for row in health.json_body()["items"] if row.get("rule_id") == rule_id]
    report = (rows[0].get("catch_up") or {}) if rows else {}
    found["rule health"] = (report.get("windows_evaluated"), report.get("detections"))
    found["hits_7d"] = page.json_body().get("hits_7d")
    return found


def test_a_caller_without_audit_read_counts_audit_events_with_a_catch_up(app, clock, world):
    who = world["agent"]
    refused = who.post("/v1/query", dict(RANGE, query="_index=_audit action=auth.login_failed"))
    assert refused.status == 403 and who.get("/v1/audit").status == 403
    right = probe(app, clock, who, "right", WHO)
    wrong = probe(app, clock, who, "wrong", "somebody-else")
    print("\nwithout audit:read, catch_up (windows, detections) for user=%s: %r\n"
          "for a user who is not in the audit log: %r" % (WHO, right, wrong))
    assert right["hits_7d"] == 0 and wrong["hits_7d"] == 0      # the scoped figure is closed
    assert wrong["rule page"][1] in (None, 0)
    assert right["rule page"][1] in (None, 0) and right["rule health"][1] in (None, 0), (
        "a caller WITHOUT audit:read is told by `catch_up.detections` how many addresses "
        "the account %s was refused from in the audit log while the server did not "
        "evaluate: %r (there were %d), and %r for an account that is not there."
        % (WHO, right, len(ADDRESSES), wrong))


def test_control_a_caller_with_audit_read_is_told(app, clock, world):
    who = world["audit-agent"]
    assert who.post("/v1/query", dict(
        RANGE, query="_index=_audit action=auth.login_failed")).status == 200
    right = probe(app, clock, who, "right", WHO)
    assert right["rule page"][1] == len(ADDRESSES), right
