"""Changing a destination must not widen what it gets by leaving something out.

A sink has five routing restrictions. The console's form shows two of them, and
`PUT /v1/sinks/{id}` replaces the sink with what it is sent. An edit in the console
used to remove the three it does not show, and the destination then got alerts it had
been told to leave out.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from test_detect_routes import HOOK, _sink, env  # noqa: E402,F401 - `env` is the fixture

from trailgrep.detect.sinkadmin import ROUTING  # noqa: E402
from trailgrep.sinks.delivery import SinkView, routing_reason  # noqa: E402

RESTRICTED = dict(min_severity="high", include_tags=["attack.*"], exclude_tags=["drill"],
                  rule_ids=["aws-*"], exclude_rule_ids=["aws-noisy"])
DRILL = {"severity": "critical", "tags": ["attack.t1078", "drill"], "rule_id": "aws-root-login"}
NOISY = {"severity": "critical", "tags": ["attack.t1078"], "rule_id": "aws-noisy"}
OTHER = {"severity": "critical", "tags": ["attack.t1078"], "rule_id": "okta-admin"}
WANTED = {"severity": "critical", "tags": ["attack.t1078"], "rule_id": "aws-root-login"}


def console_body(sink, **changes):
    """What the console's form sent before it knew of the other restrictions: the
    name, the type, the config, whether it is on, and the two restrictions it shows."""
    body = {"name": sink["name"], "type": sink["type"], "config": sink["config"],
            "enabled": True, "include_tags": list(sink.get("include_tags") or [])}
    if sink.get("min_severity"):
        body["min_severity"] = sink["min_severity"]
    body.update(changes)
    return body


def stored(env, sink):
    return env.app.store.find("sinks", sink["id"]).body


def reasons(env, sink):
    view = SinkView(stored(env, sink))
    return [routing_reason(detection, view) for detection in (DRILL, NOISY, OTHER, WANTED)]


def test_an_edit_that_names_two_restrictions_keeps_the_other_three(env):
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    before = reasons(env, made)
    assert before == ["excluded_tag", "rule_excluded", "rule_not_included", None]

    changed = env.ok("PUT", "/v1/sinks/" + made["id"], console_body(made, name="secops"))
    assert changed["name"] == "secops"
    body = stored(env, made)
    assert {key: body.get(key) for key in ROUTING} == RESTRICTED
    assert reasons(env, made) == before, "no alert goes where it did not go before"
    assert changed["routes"] == [{"severity": ["critical", "high"], "tags": ["attack.*"],
                                  "not_tags": ["drill"], "rule_ids": ["aws-*"],
                                  "not_rule_ids": ["aws-noisy"]}]


def test_an_edit_that_names_nothing_about_routing_keeps_all_of_it(env):
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    env.ok("PUT", "/v1/sinks/" + made["id"],
           {"name": "secops-slack", "type": "slack", "config": {"webhook_url": HOOK},
            "enabled": False})
    body = stored(env, made)
    assert {key: body.get(key) for key in ROUTING} == RESTRICTED
    assert body["enabled"] is False


def test_a_restriction_that_is_named_is_changed(env):
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    env.ok("PUT", "/v1/sinks/" + made["id"],
           console_body(made, min_severity="low", exclude_tags=["other"]))
    body = stored(env, made)
    assert body["min_severity"] == "low" and body["exclude_tags"] == ["other"]
    assert body["rule_ids"] == ["aws-*"] and body["exclude_rule_ids"] == ["aws-noisy"]


def test_null_or_an_empty_list_removes_a_restriction(env):
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    changed = env.ok("PUT", "/v1/sinks/" + made["id"],
                     console_body(made, min_severity=None, include_tags=[], exclude_tags=[],
                                  rule_ids=None))
    body = stored(env, made)
    assert "min_severity" not in body and "rule_ids" not in body
    assert not body.get("include_tags") and not body.get("exclude_tags")
    assert body["exclude_rule_ids"] == ["aws-noisy"]         # not named: kept
    assert changed["routes"] == [{"not_rule_ids": ["aws-noisy"]}]
    assert reasons(env, made) == [None, "rule_excluded", None, None]


def test_routes_when_sent_is_the_whole_routing(env):
    """What `GET` shows can be changed and sent back, as before: a condition taken out
    of `routes` is taken out of the sink."""
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    one = env.ok("GET", "/v1/sinks/" + made["id"])
    for key in ROUTING:
        one.pop(key)
    one["routes"] = [{"severity": ["critical"], "not_tags": ["drill"]}]
    env.ok("PUT", "/v1/sinks/" + made["id"], one)
    body = stored(env, made)
    assert body["min_severity"] == "critical" and body["exclude_tags"] == ["drill"]
    assert not any(body.get(key) for key in ("include_tags", "rule_ids", "exclude_rule_ids"))


def test_a_new_sink_stores_no_restriction_that_was_named_with_null(env):
    made = env.ok("POST", "/v1/sinks", _sink(min_severity=None, rule_ids=None), status=201)
    body = stored(env, made)
    assert "min_severity" not in body and "rule_ids" not in body
    assert made["routes"] == []


def test_a_restriction_of_the_wrong_kind_is_still_refused(env):
    made = env.ok("POST", "/v1/sinks", _sink(**RESTRICTED), status=201)
    error = env.refused("PUT", "/v1/sinks/" + made["id"],
                        console_body(made, exclude_tags="drill"), status=400)
    assert "exclude_tags" in str(error)
    assert stored(env, made)["exclude_tags"] == ["drill"]
