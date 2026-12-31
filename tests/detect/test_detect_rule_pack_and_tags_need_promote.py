"""`pack` and `tags` of an active rule are not a description: a caller with `rules:write`
only cannot change them.

Both decide what happens to the rule's alerts. A maintenance window on a pack mutes the
rules whose `pack` names it (docs/site/detections/tuning-and-exceptions.md), and a sink
takes or refuses alerts by their tags (`include_tags`, `exclude_tags`,
docs/site/detections/sinks.md), as a playbook does. docs/spec/product.md, section 7.1:
"What can silence or open alerts for everyone is held to the higher permission".

Before, both keys counted among the ones that only describe a rule, so such a caller
changed them on an active rule, the rule stayed active, and no note was given: with
`pack` the rule came under a window the caller had made on a pack of their own, with
`tags` its alerts were no longer sent to the on-call sink.

Now the change is refused with 403 and the rule stays as it is. A change that also
changes what the rule detects is saved as before and sends the rule back to staging.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import BULK_READ_RULE, T0, arn, key_event  # noqa: E402
from test_detect_routes import HOOK, KEY_RULE, READ_RULE, _sink, doc  # noqa: E402
from test_detect_routes import Env as _Env  # noqa: E402

from trailgrep.api.routes import rulepacks  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402

REVIEWER, AUTHOR = "detection_engineer", "agent"
BASE = "/v1/rules/" + KEY_RULE
WINDOWS = BASE + "/maintenance-windows"
PACK = "night-shift"
PACK_WINDOWS = "/v1/rule-packs/%s/maintenance-windows" % PACK
QUIET = {"duration": "90d", "reason": "Quiet, please."}


class Env(_Env):
    """The routes of the rules, the alerts and the rule packs on one app."""

    def __init__(self, tmp_path):
        _Env.__init__(self, tmp_path)
        rulepacks.register(self.router)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def fire(env, seconds, actor="alice"):
    """One CreateAccessKey event at T0 + seconds, evaluated at the next minute: the
    detections of that evaluation for that actor."""
    due = (int(seconds) // 60 + 1) * 60
    env.clock.time = T0 + seconds
    env.service.tick(T0 + seconds)
    env.clock.time = T0 + due + 5
    env.service.observe(key_event(seconds, actor=actor, _id="k%d" % seconds))
    found = env.service.tick(T0 + due)
    env.service.drain()
    return [d for d in found if d["window_end"] == iso(T0 + due)
            and d["group"]["userIdentity.arn"] == arn(actor)]


def alerts_of(env):
    return [record.body for record in env.app.store.list_all("alerts")
            if record.body.get("rule_id") == KEY_RULE]


def stored(env):
    return env.app.store.get("rules", KEY_RULE).body


def a_muted_pack_without_active_rules(env, role):
    """The caller saves a rule of their own that names a pack (in staging) and mutes
    that pack for 90 days: no rule of the pack is active, so `rules:write` is enough."""
    made = env.ok("POST", "/v1/rules", doc(BULK_READ_RULE, pack=PACK), role=role, status=201)
    assert made["id"] == READ_RULE and made["status"] == "staging"
    window = env.ok("POST", PACK_WINDOWS, QUIET, role=role, status=201)
    assert window["scope"] == "pack" and window["state"] == "active"
    return window


# ------------------------------------------------------------------------------- pack

def test_an_author_does_not_mute_an_active_rule_by_putting_it_into_a_muted_pack(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    assert env.refused("POST", WINDOWS, QUIET, role=AUTHOR)["needs"] == ["rules:promote"]
    a_muted_pack_without_active_rules(env, AUTHOR)
    refused = env.refused("PUT", BASE, doc(sinks=[], pack=PACK), role=AUTHOR)
    assert refused["needs"] == ["rules:promote"] and "pack" in refused["message"]
    assert stored(env)["status"] == "active" and stored(env).get("pack") is None
    assert [bool(d.get("muted")) for d in fire(env, 650)] == [False]
    assert len(alerts_of(env)) == 1
    assert env.ok("GET", BASE)["muted"] is False


def test_the_active_rule_alerts_while_it_is_outside_the_muted_pack(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    a_muted_pack_without_active_rules(env, AUTHOR)
    assert [bool(d.get("muted")) for d in fire(env, 650)] == [False]
    assert len(alerts_of(env)) == 1


def test_a_reviewer_mutes_the_active_rule_through_its_pack(env):
    env.ok("POST", "/v1/rules", doc(sinks=[], pack=PACK), role=REVIEWER, status=201)
    assert env.refused("POST", PACK_WINDOWS, QUIET, role=AUTHOR)["needs"] == ["rules:promote"]
    window = env.ok("POST", PACK_WINDOWS, QUIET, role=REVIEWER, status=201)
    assert [(d.get("muted"), d.get("maintenance_window")) for d in fire(env, 650)] == [
        (True, window["id"])]
    assert alerts_of(env) == []


def test_changing_what_the_active_rule_detects_sends_it_to_staging_with_a_note(env):
    """What an author can still do to an active rule, with or without another pack and
    other tags in the same request: the change is saved and waits in staging."""
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    answer = env.ok("PUT", BASE, doc(sinks=[], window="10m", pack=PACK, tags=["iam"]),
                    role=AUTHOR)
    assert answer["status"] == "staging" and answer["notes"]
    assert stored(env)["pack"] == PACK and stored(env)["tags"] == ["iam"]


def test_a_reviewer_may_change_the_pack_and_the_tags_of_an_active_rule(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    answer = env.ok("PUT", BASE, doc(sinks=[], pack=PACK, tags=["iam"]), role=REVIEWER)
    assert answer["status"] == "active" and not answer.get("notes")
    assert stored(env)["pack"] == PACK and stored(env)["tags"] == ["iam"]


@pytest.mark.parametrize("status", ["staging", "paused"])
def test_an_author_may_change_them_on_a_rule_that_is_not_active(env, status):
    env.ok("POST", "/v1/rules", doc(sinks=[], status=status), role=REVIEWER, status=201)
    answer = env.ok("PUT", BASE, doc(sinks=[], status=status, pack=PACK, tags=["iam"]),
                    role=AUTHOR)
    assert answer["status"] == status
    assert stored(env)["pack"] == PACK and stored(env)["tags"] == ["iam"]


# ------------------------------------------------------------------------------- tags

@pytest.fixture
def paged(env):
    """The on-call sink takes the alerts of rules tagged with an ATT&CK tactic or
    technique; the rule names no sink of its own, so every sink is offered its alerts."""
    env.ok("POST", "/v1/sinks", _sink(include_tags=["attack.*"]), status=201)
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    assert env.ok("GET", BASE)["status"] == "active"
    return env


def sent(env):
    return [request.url for request in env.transport.requests]


def test_an_author_does_not_take_an_active_rule_away_from_its_sink(paged):
    env = paged
    fire(env, 650)
    assert sent(env) == [HOOK]
    before = stored(env)["tags"]
    refused = env.refused("PUT", BASE, doc(sinks=[], tags=["iam"]), role=AUTHOR)
    assert refused["needs"] == ["rules:promote"] and "tags" in refused["message"]
    assert stored(env)["tags"] == before and stored(env)["status"] == "active"
    found = fire(env, 4300, actor="bob")
    assert [d["suppressed"] for d in found] == [False] and len(alerts_of(env)) == 2
    assert sent(env) == [HOOK, HOOK]


def test_nor_by_adding_a_tag_that_a_sink_refuses(paged):
    env = paged
    env.ok("POST", "/v1/sinks", _sink("audit", exclude_tags=["quiet"]), status=201)
    env.refused("PUT", BASE, doc(sinks=[], tags=stored(env)["tags"] + ["quiet"]), role=AUTHOR)
    fire(env, 650)
    assert sent(env) == [HOOK, HOOK]              # both sinks


def test_without_the_change_of_tags_the_sink_is_sent_both_alerts(paged):
    env = paged
    fire(env, 650)
    fire(env, 4300, actor="bob")
    assert len(alerts_of(env)) == 2 and sent(env) == [HOOK, HOOK]


def test_a_reviewer_who_changes_the_tags_changes_where_the_rule_alerts(paged):
    env = paged
    env.ok("PUT", BASE, doc(sinks=[], tags=["iam"]), role=REVIEWER)
    fire(env, 650)
    assert len(alerts_of(env)) == 1 and sent(env) == []


def test_an_author_who_changes_the_rules_sinks_sends_it_to_staging(paged):
    answer = paged.ok("PUT", BASE, doc(sinks=["nobody"]), role=AUTHOR)
    assert answer["status"] == "staging" and answer["notes"]


# ------------------------------------------------- what is not a change of pack or tags

def test_the_same_tags_in_another_order_are_no_change(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), role=REVIEWER, status=201)
    tags = list(reversed(stored(env)["tags"]))
    assert len(tags) > 1
    answer = env.ok("PUT", BASE, doc(sinks=[], tags=tags, description="Better words."),
                    role=AUTHOR)
    assert answer["status"] == "active" and not answer.get("notes")


@pytest.mark.parametrize("sent_back", [{"tags": []}, {"tags": None}, {"pack": ""}, {}])
def test_a_rule_without_tags_and_pack_stays_active_when_they_come_back_empty(env, sent_back):
    """`GET /v1/rules/{id}` lists `tags: []` for a rule that has none, and what it gives
    can be sent back: an empty value is the same as no value."""
    plain = doc(sinks=[], group_by=["userIdentity.arn"])
    plain.pop("tags", None)
    env.ok("POST", "/v1/rules", plain, role=REVIEWER, status=201)
    assert env.ok("GET", BASE, role=AUTHOR)["tags"] == []
    answer = env.ok("PUT", BASE, dict(plain, description="Better words.", **sent_back),
                    role=AUTHOR)
    assert answer["status"] == "active" and not answer.get("notes")
    assert stored(env)["description"] == "Better words."
