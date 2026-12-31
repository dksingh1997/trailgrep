"""The last error of a rule, which can repeat values of the events it read, is told only
to a reader of its indexes.

A rule is evaluated by the server itself, which reads every index, every row and every
field. When its query fails, the text of the failure is kept and shown as `last_error` to
everyone who may read rules: `GET /v1/rules`, `GET /v1/rules/{id}`, `GET /v1/rules/health`
and `GET /v1/health/rules`. One failure of the query language quotes a value it was given:
a regular expression that does not compile (`trailgrep.query.expr.compile_regex`: "bad
regular expression '<pattern>'"). The pattern of `match(text, pattern)` is an expression,
so a rule can build it from fields of the event:

    _index=_audit action=auth.login_failed | where match("x", concat("(", user, " ", src))

`(` followed by anything does not compile, so the rule fails on the first event it reads,
and `last_error` holds that event's `user` and `src`.

A caller with `rules:write` (the built-in role `agent`, made so that an assistant can
propose rules into staging) chooses the query. So they read, value by value:

- the audit log without `audit:read`;
- an index outside their role;
- the rows their restriction filter hides;
- a field their role masks (which they may not even name in a search).

So the text is for a caller who reads whole every index the rule names; anyone else reads
that the rule failed, when and how often.

Each proof has its control beside it: the same steps as a caller who may read the data
(the text is theirs to read), or over data the limited caller may read.
The whole server answers (every route module, every service), through `App.handle`.
"""

import json

import pytest
from built_in_world import ADDRESSES, EVENTS, WHO, audit_event, run
from scope_world import add_role, sign_in, whole_app

from detect_fixtures import T0

from trailgrep.detect.alerting import iso
from trailgrep.detect.service import ERROR_WITHHELD

RANGE = {"start": iso(T0 - 86400), "end": iso(T0 + 86400)}
#: What the built-in role `agent` holds.
AGENT = ["query:run", "indexes:read", "alerts:read", "rules:read", "rules:write", "agents:use",
         "health:read"]
SECRET_VALUE = "payroll-XSECRETX"
CARD = "4111-XMASKX"


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def world(app, admin, clock):
    """Six refused sign-ins of one account in the audit log; three events of the index
    `secret`; in `main` one event of team a and one of team b, each with a `card`."""
    clock.now = T0
    app.engine.add("audit", [audit_event(-300 + number, number) for number in range(EVENTS)])
    app.engine.add("main", [
        {"_time": iso(T0 - 200), "_id": "m-1", "kind": "pay", "team": "a", "user": "vera",
         "card": "%s-a" % CARD},
        {"_time": iso(T0 - 190), "_id": "m-2", "kind": "pay", "team": "b",
         "user": "%s-b" % SECRET_VALUE, "card": "%s-b" % CARD}])
    app.engine.add("secret", [{"_time": iso(T0 - 250 + number), "_id": "s-%d" % number,
                               "kind": "pay", "user": SECRET_VALUE,
                               "src": "203.0.113.%d" % number} for number in range(3)])
    add_role(admin, "audit-agent", AGENT + ["audit:read"], indexes=["*"])
    add_role(admin, "main-agent", AGENT, indexes=["main"])
    add_role(admin, "team-a-agent", AGENT, indexes=["*"], restriction_filter="team=a")
    add_role(admin, "no-card-agent", AGENT, indexes=["*"], masked_fields=["card"])
    return {
        # The built-in role: every index, alerts, rules into staging; not the audit log.
        "agent": sign_in(app, admin, "agent@example.com", "agent"),
        "audit-agent": sign_in(app, admin, "audit-agent@example.com", "audit-agent"),
        "main-agent": sign_in(app, admin, "main-agent@example.com", "main-agent"),
        "team-a-agent": sign_in(app, admin, "team-a-agent@example.com", "team-a-agent"),
        "no-card-agent": sign_in(app, admin, "no-card-agent@example.com", "no-card-agent"),
    }


def probe(app, clock, who, name, query):
    """`who` saves a rule (it goes to staging: they may not promote), the scheduler runs
    once, and `who` reads the rule back. Returns `{page: last_error}`."""
    clock.now = T0
    rule_id = "probe.%s" % name
    saved = who.post("/v1/rules", {
        "id": rule_id, "name": "Probe %s" % name, "severity": "low", "query": query,
        "window": "10m", "every": "10m", "sinks": []})
    assert saved.status == 201, saved.data()
    assert saved.json_body()["status"] == "staging"
    run(app, clock)
    clock.advance(60.0)
    found = {}
    page = who.get("/v1/rules/" + rule_id)
    assert page.status == 200, page.data()
    found["rule page"] = page.json_body().get("last_error")
    for url, title in (("/v1/rules", "rule list"), ("/v1/rules/health", "rule health"),
                       ("/v1/health/rules?refresh=true", "system health")):
        answer = who.get(url)
        if answer.status != 200:
            found[title] = answer.status
            continue
        rows = [row for row in answer.json_body()["items"]
                if rule_id in (row.get("rule_id"), row.get("id"))]
        found[title] = rows[0].get("last_error") if rows else None
    return found


def quoting(fields):
    """A stage that fails on the first event it is given, with those fields in the text."""
    parts = ", \" \", ".join(fields)
    return "| where match(\"x\", concat(\"(\", %s))" % parts


def told(found, *values):
    """The values of `values` that a page gave away."""
    text = json.dumps(found)
    return [value for value in values if value in text]


def refused_the_data(who, query, status=403):
    answer = who.post("/v1/query", dict(RANGE, query=query))
    assert answer.status == status, (query, answer.status, answer.data())


# -- the audit log, for a caller without `audit:read` ------------------------------------------


def test_a_caller_without_audit_read_reads_audit_events_in_a_rule_error(app, clock, world):
    who = world["agent"]
    refused_the_data(who, "_index=_audit action=auth.login_failed")
    assert who.get("/v1/audit").status == 403
    found = probe(app, clock, who, "audit",
                  "_index=_audit action=auth.login_failed " + quoting(["user", "src"]))
    print("\nwithout audit:read, last_error of a rule over _audit: %r" % (found,))
    given = told(found, WHO, "shared-user", *ADDRESSES)
    assert not given, (
        "a caller WITHOUT audit:read reads the account and the address of a refused "
        "sign-in in the audit log from the last error of a rule they saved: %r. The "
        "pages say: %r" % (given, found))


def test_control_a_caller_with_audit_read_reads_the_error(app, clock, world):
    who = world["audit-agent"]
    assert who.post("/v1/query", dict(
        RANGE, query="_index=_audit action=auth.login_failed")).status == 200
    found = probe(app, clock, who, "audit",
                  "_index=_audit action=auth.login_failed " + quoting(["user", "src"]))
    assert "bad regular expression" in (found["rule page"] or ""), found
    assert told(found, *ADDRESSES), found


# -- an index outside the role ---------------------------------------------------------------


def test_a_caller_of_one_index_reads_another_index_in_a_rule_error(app, clock, world):
    who = world["main-agent"]
    refused_the_data(who, "_index=secret *")
    found = probe(app, clock, who, "secret", "_index=secret " + quoting(["user", "src"]))
    print("\nindexes [main], last_error of a rule over the index secret: %r" % (found,))
    given = told(found, SECRET_VALUE, "203.0.113.")
    assert not given, (
        "a caller whose role reads the index `main` alone reads the user and the address "
        "of an event of the index `secret` from the last error of a rule they saved: %r. "
        "The pages say: %r" % (given, found))


def test_control_a_rule_error_over_the_callers_own_index(app, clock, world):
    who = world["main-agent"]
    assert who.post("/v1/query", dict(RANGE, query="_index=main user=vera")).status == 200
    found = probe(app, clock, who, "own", "_index=main user=vera " + quoting(["user"]))
    assert "bad regular expression" in (found["rule page"] or "") and told(found, "vera"), found


# -- rows a restriction filter hides ---------------------------------------------------------


def test_a_caller_with_a_restriction_filter_reads_a_hidden_row_in_a_rule_error(app, clock,
                                                                              world):
    who = world["team-a-agent"]
    seen = who.post("/v1/query", dict(RANGE, query="_index=main kind=pay"))
    assert seen.status == 200 and [event["team"] for event in seen.json_body()["events"]] == ["a"]
    found = probe(app, clock, who, "teamb", "_index=main team=b " + quoting(["user", "card"]))
    print("\nrestriction filter team=a, last_error of a rule over team=b: %r" % (found,))
    given = told(found, SECRET_VALUE, CARD)
    assert not given, (
        "a caller whose role shows the rows of team a alone reads the user and the card of "
        "a row of team b from the last error of a rule they saved: %r. The pages say: %r"
        % (given, found))


# -- a masked field --------------------------------------------------------------------------


def test_a_caller_with_a_masked_field_reads_it_in_a_rule_error(app, clock, world):
    who = world["no-card-agent"]
    seen = who.post("/v1/query", dict(RANGE, query="_index=main user=vera"))
    assert seen.status == 200 and "card" not in seen.json_body()["events"][0]
    refused_the_data(who, "_index=main user=vera | fields card")     # masked_field
    found = probe(app, clock, who, "card", "_index=main user=vera " + quoting(["card"]))
    print("\nmasked field card, last_error of a rule that names it: %r" % (found,))
    given = told(found, CARD)
    assert not given, (
        "a caller whose role masks the field `card` reads its value from the last error of "
        "a rule they saved: %r. The pages say: %r" % (given, found))


def test_a_caller_with_a_masked_field_is_told_that_the_rule_failed_and_not_why(app, clock,
                                                                              world):
    """A text cannot say which fields it was made from, so a role with a masked field
    does not read the index whole: the failure is told, with its time and its count."""
    who = world["no-card-agent"]
    found = probe(app, clock, who, "user", "_index=main user=vera " + quoting(["user"]))
    assert found["rule page"] == ERROR_WITHHELD and found["rule list"] == ERROR_WITHHELD, found
    assert found["rule health"] == ERROR_WITHHELD and found["system health"] == ERROR_WITHHELD
    assert not told(found, CARD, "vera", "bad regular expression")
    page = who.get("/v1/rules/probe.user").json_body()
    assert page["errors_24h"] == 1
    rows = [row for row in who.get("/v1/rules/health").json_body()["items"]
            if row["rule_id"] == "probe.user"]
    assert rows[0]["last_error_at"] and rows[0]["errors_24h"] == 1


def test_the_administrator_reads_the_error_of_every_rule(app, clock, world, admin):
    who = world["agent"]
    probe(app, clock, who, "audit",
          "_index=_audit action=auth.login_failed " + quoting(["user", "src"]))
    for url in ("/v1/rules", "/v1/rules/health", "/v1/health/rules?refresh=true"):
        rows = [row for row in admin.get(url).json_body()["items"]
                if "probe.audit" in (row.get("rule_id"), row.get("id"))]
        assert "bad regular expression" in rows[0]["last_error"], (url, rows)


def test_a_query_that_names_no_index_is_for_a_caller_of_every_index(app, clock, world):
    """A rule without `_index` reads every ordinary index: a role of one index is not
    told, the built-in role `agent` (every index, no filter, no masks) is."""
    found = probe(app, clock, world["main-agent"], "narrow", "kind=pay " + quoting(["user"]))
    assert not told(found, SECRET_VALUE, "vera", "bad regular expression"), found
    assert found["rule page"] == ERROR_WITHHELD
    found = probe(app, clock, world["agent"], "wide", "kind=pay " + quoting(["user"]))
    assert "bad regular expression" in (found["rule page"] or ""), found
