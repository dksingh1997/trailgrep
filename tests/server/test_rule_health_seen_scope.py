"""A first-seen rule tells how many values it knows only to a reader of its indexes.

`GET /v1/rules/{id}`, `GET /v1/rules/health` and `GET /v1/health/rules` carry `seen` for a
rule of `type: new_value`: `entries` (how many values or combinations the rule has seen in
the events its query matches) and `since` (the time of the oldest of them). The rule is
evaluated by the server itself, which reads every index. The figure is for a caller who
reads whole every index the rule names. Shown to every caller who may read rules:

- a caller without `audit:read` reads it for a rule over `_audit`;
- a caller whose role names one index reads it for a rule over another index.

A caller who may also write rules (`rules:write`: the built-in role `agent`, which exists
so that an assistant can propose rules into staging) chooses the query. So every question
"is there an event that matches this filter, and how many values of this field are there"
is answered for them about data they may not search: here the account an audit event
names, and a value of an index outside the role.

Each proof has its control beside it: the same steps as a caller who may read the index.
The whole server answers (every route module, every service), through `App.handle`.
"""

import pytest
from built_in_world import ADDRESSES, EVENTS, WHO, audit_event, run
from scope_world import add_role, sign_in, whole_app

from detect_fixtures import T0

from trailgrep.detect.alerting import iso

RANGE = {"start": iso(T0 - 86400), "end": iso(T0 + 86400)}
#: What the built-in role `agent` holds, and the same with the audit log.
AGENT = ["query:run", "indexes:read", "alerts:read", "rules:read", "rules:write", "agents:use",
         "health:read"]
SECRET_VALUE = "payroll-XSECRETX"


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def world(app, admin, clock):
    """Six refused sign-ins of one account in the audit log, from six addresses, and
    three events of the index `secret`."""
    clock.now = T0
    app.engine.add("audit", [audit_event(-300 + number, number) for number in range(EVENTS)])
    app.engine.add("main", [{"_time": iso(T0 - 200), "_id": "m-1", "kind": "plain",
                             "user": "vera", "src": "198.51.100.9"}])
    app.engine.add("secret", [{"_time": iso(T0 - 250 + number), "_id": "s-%d" % number,
                               "kind": "pay", "user": SECRET_VALUE,
                               "src": "203.0.113.%d" % number} for number in range(3)])
    add_role(admin, "audit-agent", AGENT + ["audit:read"], indexes=["*"])
    add_role(admin, "main-agent", AGENT, indexes=["main"])
    return {
        # The built-in role: every index, alerts, rules into staging; not the audit log.
        "agent": sign_in(app, admin, "agent@example.com", "agent"),
        "audit-agent": sign_in(app, admin, "audit-agent@example.com", "audit-agent"),
        "main-agent": sign_in(app, admin, "main-agent@example.com", "main-agent"),
    }


def probe(app, clock, who, name, query, field="src"):
    """`who` saves a first-seen rule (it goes to staging: they may not promote), the
    scheduler runs once, and `who` reads the rule back. Returns what each page says the
    rule has seen: `{page: (entries, since)}`."""
    clock.now = T0
    rule_id = "probe.%s" % name
    saved = who.post("/v1/rules", {
        "id": rule_id, "name": "Probe %s" % name, "severity": "low", "type": "new_value",
        "query": query, "fields": [field], "window": "10m", "every": "10m", "sinks": []})
    assert saved.status == 201, saved.data()
    assert saved.json_body()["status"] == "staging"
    run(app, clock)
    clock.advance(60.0)
    found = {}
    page = who.get("/v1/rules/" + rule_id)
    assert page.status == 200, page.data()
    seen = page.json_body().get("seen") or {}
    found["rule page"] = (seen.get("entries"), seen.get("since"))
    for url, title in (("/v1/rules/health", "rule health"),
                       ("/v1/health/rules?refresh=true", "system health")):
        answer = who.get(url)
        if answer.status != 200:
            found[title] = answer.status
            continue
        rows = [row for row in answer.json_body()["items"] if row.get("rule_id") == rule_id]
        seen = (rows[0].get("seen") or {}) if rows else {}
        found[title] = (seen.get("entries"), seen.get("since"))
    return found


def nothing(found):
    """True when no page says that the rule has seen anything."""
    return all(value == 403 or value[0] in (None, 0) and value[1] is None
               for value in found.values())


def refused_the_data(who, query):
    answer = who.post("/v1/query", dict(RANGE, query=query))
    assert answer.status == 403, (query, answer.status, answer.data())


# -- the audit log, for a caller without `audit:read` ------------------------------------------


def test_a_caller_without_audit_read_counts_audit_events_with_a_rule(app, clock, world):
    who = world["agent"]
    refused_the_data(who, "_index=_audit action=auth.login_failed")
    assert who.get("/v1/audit").status == 403
    # Which account was refused, and from how many addresses? Two guesses.
    right = probe(app, clock, who, "right",
                  "_index=_audit action=auth.login_failed user=%s" % WHO)
    wrong = probe(app, clock, who, "wrong",
                  "_index=_audit action=auth.login_failed user=somebody-else")
    print("\nwithout audit:read, the guess %r: %r\nwithout audit:read, a wrong guess: %r"
          % (WHO, right, wrong))
    assert nothing(wrong)
    assert nothing(right), (
        "a caller WITHOUT audit:read is told what a rule over `_audit` has seen: for the "
        "filter user=%s the pages say (entries, since) %r, and %r for a user who is not in "
        "the audit log. The audit log holds %d refused sign-ins of that account from %d "
        "addresses." % (WHO, right, wrong, EVENTS, len(ADDRESSES)))


def test_control_a_caller_with_audit_read_is_told(app, clock, world):
    who = world["audit-agent"]
    assert who.post("/v1/query", dict(
        RANGE, query="_index=_audit action=auth.login_failed")).status == 200
    right = probe(app, clock, who, "right",
                  "_index=_audit action=auth.login_failed user=%s" % WHO)
    wrong = probe(app, clock, who, "wrong",
                  "_index=_audit action=auth.login_failed user=somebody-else")
    assert right["rule page"][0] == len(ADDRESSES) and right["rule health"][0] == len(ADDRESSES)
    assert nothing(wrong)


# -- an index outside the role ---------------------------------------------------------------


def test_a_caller_of_one_index_counts_the_events_of_another_with_a_rule(app, clock, world):
    who = world["main-agent"]
    refused_the_data(who, "_index=secret *")
    right = probe(app, clock, who, "right", "_index=secret user=%s" % SECRET_VALUE)
    wrong = probe(app, clock, who, "wrong", "_index=secret user=somebody-else")
    print("\nindexes [main], the guess %r: %r\nindexes [main], a wrong guess: %r"
          % (SECRET_VALUE, right, wrong))
    assert nothing(wrong)
    assert nothing(right), (
        "a caller whose role reads the index `main` alone is told what a rule over the "
        "index `secret` has seen: for the filter user=%s the pages say (entries, since) "
        "%r, and %r for a value that is not there." % (SECRET_VALUE, right, wrong))


def test_control_a_rule_over_the_callers_own_index(app, clock, world):
    """The figure itself is right, and theirs to read, for an index they search."""
    who = world["main-agent"]
    assert who.post("/v1/query", dict(RANGE, query="_index=main user=vera")).status == 200
    found = probe(app, clock, who, "own", "_index=main user=vera")
    assert found["rule page"][0] == 1 and found["rule health"][0] == 1
