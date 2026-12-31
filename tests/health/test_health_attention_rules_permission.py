"""Home's "needs attention" names a failing rule only to a caller who may read rules.

A rule that fails when it runs is an item on Home: its name, and the error it stopped
with. The rule list, which shows the same, asks for `rules:read`. The item asked for
`health:read` or `rules:read`, so a role that reads health and not rules was given the
name of each failing rule and its error text on Home, which `GET /v1/health` and
`GET /v1/health/rules` do not give it: they say how many rules fail, and who can see
which.

Home now says the same as they do: one item with the count, and no name. The whole
server answers (every route module, every service), through `App.handle`.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "server"))

from scope_world import RULE, RULE_NAME, add_role, raise_alerts, sign_in  # noqa: E402
from scope_world import text_of, whole_app  # noqa: E402
from server_testlib import Client, Clock  # noqa: E402

from detect_fixtures import SPEC_RULE  # noqa: E402

ERROR = "the lookup table geo_XERRORX is missing"
#: A second rule, so that more than one can fail.
OTHER = "aws.iam.second-rule"
OTHER_NAME = "A second rule"
#: What an item on Home is made of, whoever it is for.
ITEM = {"kind", "severity", "title", "detail", "count", "since", "link", "action"}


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
    raise_alerts(app, admin, clock, [("main", "alice", "deploy-bot")])
    import yaml
    doc = yaml.safe_load(SPEC_RULE)
    doc.update(id=OTHER, name=OTHER_NAME, sinks=[])
    assert admin.post("/v1/rules", doc).status == 201


def fail(app, admin, *rules):
    """Let these rules fail when they run, and take a new reading of the rules part."""
    errors = app.services["detect"].evaluator.errors
    for rule_id in (RULE, OTHER):
        errors.pop(rule_id, None)
    for rule_id in rules:
        errors[rule_id] = {"error": ERROR, "time": "2026-12-20T10:12:00Z"}
    assert admin.get("/v1/health/rules?refresh=true").status == 200


def caller(app, admin, name, permissions):
    add_role(admin, name, permissions, indexes=["*"])
    return sign_in(app, admin, "%s@example.com" % name, name)


def attention(who, kind="rule_error"):
    """The items of that kind under "needs attention" on Home, and the whole answer."""
    answer = who.get("/v1/home")
    assert answer.status == 200, answer.data()
    panel = answer.json_body().get("needs_attention")
    assert panel is not None, "the role is not shown the panel: the test would prove nothing"
    return [item for item in panel["items"] if item["kind"] == kind], text_of(answer)


#: Roles that open the panel and system health, and not the rule list.
WITHOUT_RULES = {
    "connections": ["health:read", "connections:read"],
    "alerts": ["health:read", "alerts:read"],
    "sinks": ["health:read", "sinks:read", "indexes:read", "query:run"],
}


@pytest.mark.parametrize("held", sorted(WITHOUT_RULES))
def test_a_caller_who_may_not_read_rules_is_told_how_many_fail(app, admin, world, held):
    fail(app, admin, RULE)
    who = caller(app, admin, "watcher", WITHOUT_RULES[held])
    assert who.get("/v1/rules").status == 403
    items, text = attention(who)
    assert len(items) == 1 and set(items[0]) == ITEM
    item = items[0]
    assert item["title"] == "1 rule is failing" and item["count"] == 1
    assert item["severity"] == "warning" and "rules:read" in item["detail"]
    assert item["link"] == {"path": "/settings/health", "query": {}}
    assert item["action"] == "Open system health"
    for hidden in (RULE, RULE_NAME, ERROR, "XERRORX", OTHER, OTHER_NAME):
        assert hidden not in text, hidden
    # It says what system health says to the same caller, and no more.
    part = who.get("/v1/health/rules").json_body()
    assert part["items"] == [] and part["counts"] == {"error": 1}
    assert "rules:read" in part["fix"] and ERROR not in str(part)


def test_the_item_counts_every_failing_rule(app, admin, world):
    who = caller(app, admin, "watcher", WITHOUT_RULES["connections"])
    fail(app, admin, RULE, OTHER)
    items, text = attention(who)
    assert [(item["title"], item["count"]) for item in items] == [("2 rules are failing", 2)]
    assert ERROR not in text and RULE_NAME not in text and OTHER_NAME not in text
    fail(app, admin)                                    # both run again
    assert attention(who)[0] == []


@pytest.mark.parametrize("permissions", [["rules:read"], ["rules:read", "health:read"]],
                         ids=["rules", "rules-and-health"])
def test_a_caller_who_reads_rules_is_told_which_rule_and_why(app, admin, world, permissions):
    """The control: as before, with and without `health:read`."""
    fail(app, admin, RULE)
    for who in (caller(app, admin, "engineer", permissions), admin):
        items, _ = attention(who)
        assert len(items) == 1 and set(items[0]) == ITEM
        assert items[0]["title"] == 'Rule "%s" is failing' % RULE_NAME
        assert items[0]["detail"] == ERROR
        assert items[0]["link"] == {"path": "/detections/" + RULE, "query": {}}


def test_a_caller_who_reads_neither_rules_nor_health_is_told_nothing_of_rules(app, admin,
                                                                             world):
    """As before: the state of the rules is for those who read health or rules."""
    fail(app, admin, RULE)
    who = caller(app, admin, "responder", ["alerts:read", "connections:read"])
    items, text = attention(who)
    assert items == [] and ERROR not in text and "failing" not in text


def test_the_built_in_role_that_reads_no_data(app, admin, world):
    """`ingest` holds `health:read`: it is not shown the panel on Home at all, and what
    the health service would put there for it names no rule."""
    fail(app, admin, RULE)
    who = sign_in(app, admin, "pusher@example.com", "ingest")
    answer = who.get("/v1/home")
    assert answer.status == 200 and "needs_attention" not in answer.json_body()
    assert ERROR not in text_of(answer) and RULE_NAME not in text_of(answer)
    record = app.store.list("users", {"username": "pusher@example.com"}, 1).items[0]
    from trailgrep.auth import Principal
    principal = Principal("user", user_id=record.id, username="pusher@example.com")
    request = type("Request", (), {"access": app.access.context(principal),
                                   "principal": principal})()
    made = [item for item in app.services["health"].attention(request)
            if item["kind"] == "rule_error"]
    assert [(item["title"], item["count"]) for item in made] == [("1 rule is failing", 1)]
    assert ERROR not in str(made) and RULE_NAME not in str(made) and RULE not in str(made)
