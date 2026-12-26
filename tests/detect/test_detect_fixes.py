"""Smaller fixes: group values in links, the wording of template errors, `step` in a
backtest, partial backtests through the route, and whose detections a correlation
backtest reads."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (BULK_READ_RULE, CORRELATION_RULE, T0, arn, bulk_rule,  # noqa: E402
                             engine_with, key_event, read_event, spec_rule)
from test_detect_routes import KEY_RULE, READ_RULE, Env, doc  # noqa: E402

from trailgrep.detect import backtest  # noqa: E402
from trailgrep.detect.alerting import _TRUSTED, iso, render_template  # noqa: E402
from trailgrep.detect.backtesting import BacktestError  # noqa: E402

BACKTEST = "/v1/rules/%s/backtest" % KEY_RULE


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# --------------------------------------------------------------------------- group values


def test_group_values_are_event_data_in_a_link(env):
    """`group` holds values read from events. In a runbook link they are percent-encoded
    like any other event field, and they may never choose the host."""
    assert "group" not in _TRUSTED
    alert = {"title": "Key made from {{ group.sourceIPAddress }}",
             "runbook": "https://example.com/runbooks/{{ group.sourceIPAddress }}"
                        "?who={{ userIdentity.userName }}&rule={{ rule.id }}"}
    env.ok("POST", "/v1/rules", doc(sinks=[], group_by=["sourceIPAddress"], alert=alert),
           status=201)
    env.clock.time = T0 + 700
    env.service.observe(key_event(650, actor="al ice", _id="k0",
                                  ip="evil.example.net/x?next=//evil.example.net#frag"))
    found = env.service.tick(T0 + 720)
    assert len(found) == 1
    # The value cannot add a path, a query or a fragment of its own.
    assert found[0]["runbook"] == (
        "https://example.com/runbooks/evil.example.net%2Fx%3Fnext%3D%2F%2Fevil.example.net"
        "%23frag?who=al%20ice&rule=" + KEY_RULE)
    # In text it is shown as it is, and the alert knows which event field it came from.
    assert found[0]["title"] == "Key made from evil.example.net/x?next=//evil.example.net#frag"
    assert found[0]["provenance"]["runbook"] == ["sourceIPAddress", "userIdentity.userName"]
    assert found[0]["provenance"]["title"] == ["sourceIPAddress"]
    # What the rule itself supplies is still put in as it is.
    assert render_template("{{ rule.id }} {{ count }}", {"rule": {"id": "a.b"}, "count": 3}) \
        == "a.b 3"


@pytest.mark.parametrize("runbook", [
    "https://{{ group.sourceIPAddress }}/runbook", "{{ group.sourceIPAddress }}",
    "https://{{ sourceIPAddress }}/runbook"])
def test_event_data_may_not_be_the_host_of_a_link(env, runbook):
    report = env.ok("POST", "/v1/rules/validate",
                    doc(group_by=["sourceIPAddress"], alert={"title": "x", "runbook": runbook}))
    assert report["valid"] is False
    assert [error["field"] for error in report["errors"]] == ["alert.runbook"]
    # The template is fine; the link is not. The message says which.
    message = report["errors"][0]["message"]
    assert message.startswith("is not a link that can be used: ")
    assert "template does not parse" not in message
    assert env.refused("POST", "/v1/rules", doc(alert={"title": "x", "runbook": runbook}),
                       status=400)["field"] == "alert.runbook"


@pytest.mark.parametrize("field, value, words", [
    ("title", "{{ userIdentity.arn", "is never closed"),
    ("title", "{{ userIdentity.arn | nosuchfilter }}", "unknown filter"),
    ("runbook", "https://example.com/{{ userIdentity.arn", "is never closed")])
def test_a_template_that_cannot_be_read_says_so(env, field, value, words):
    alert = {"title": "x"}
    alert[field] = value
    report = env.ok("POST", "/v1/rules/validate", doc(alert=alert))
    assert report["valid"] is False
    assert [error["field"] for error in report["errors"]] == ["alert." + field]
    message = report["errors"][0]["message"]
    assert message.startswith("template does not parse: ") and words in message


def test_a_link_made_from_the_rule_alone_is_accepted(env):
    report = env.ok("POST", "/v1/rules/validate", doc(
        alert={"title": "x", "runbook": "https://example.com/runbooks/{{ rule.id }}"}))
    assert report["valid"] is True and report["errors"] == []


# --------------------------------------------------------------------------- backtest: step


def _reads():
    """Four reads by alice in a minute, an hour ago."""
    return [read_event(-3600 + n * 10, key="k%d" % n, _id="r%d" % n) for n in range(4)]


def test_backtest_takes_a_step():
    engine = engine_with(_reads())
    own = backtest(bulk_rule(), engine, T0 - 7200, T0)
    assert (own["every"], own["step"], own["approximate"]) == ("1m", "1m", False)
    assert own["evaluations"] == 10 and own["alerts"] == 1 and own["suppressed"] == 9
    # Every five minutes: the window of ten still sees every event, in fewer evaluations.
    wide = backtest(bulk_rule(), engine, T0 - 7200, T0, step="5m")
    assert (wide["every"], wide["step"], wide["approximate"]) == ("1m", "5m", True)
    assert wide["evaluations"] == 2 and wide["alerts"] == 1 and wide["suppressed"] == 1
    assert wide["warnings"] == ["Evaluated every 5m, as asked, instead of every 1m; counts "
                                "can differ from what the rule would raise."]
    # Seconds are a step too, and the rule's own is no change.
    assert backtest(bulk_rule(), engine, T0 - 7200, T0, step=300)["evaluations"] == 2
    same = backtest(bulk_rule(), engine, T0 - 7200, T0, step="60s")
    assert same["approximate"] is False and same["warnings"] == [] and same["evaluations"] == 10
    # A step beyond the window leaves time unseen, and says so.
    sparse = backtest(bulk_rule(), engine, T0 - 7200, T0, step="1h")
    assert sparse["step"] == "1h" and "not seen" in sparse["warnings"][-1]
    for bad in (0, -5, 1.5, "soon", True, [60]):
        with pytest.raises(BacktestError) as caught:
            backtest(bulk_rule(), engine, T0 - 7200, T0, step=bad)
        assert caught.value.field == "step", bad


def test_the_backtest_route_takes_a_step(env):
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    env.app.engine.create_index("main")
    env.app.engine.add("main", _reads())
    url = "/v1/rules/%s/backtest" % READ_RULE
    found = env.ok("POST", url, {"start": iso(T0 - 7200), "end": iso(T0), "step": "5m"})
    assert (found["every"], found["step"], found["evaluations"]) == ("1m", "5m", 2)
    assert found["would_raise"] == 1 and "Evaluated every 5m" in found["notes"][0]
    assert env.ok("POST", url, {"days": 1, "step": 600})["step"] == "10m"
    error = env.refused("POST", url, {"days": 1, "step": "often"}, status=400)
    assert (error["code"], error["field"]) == ("invalid_backtest", "step")


# --------------------------------------------------------------------------- backtest: partial


def test_the_backtest_route_says_when_the_servers_limit_cut_the_read(env):
    """The server returns at most `query_max_limit` events for one query, far below what
    the backtest asks for. The result says that events remain, and the backtest says it."""
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.app.engine.create_index("main")
    env.app.engine.add("main", [key_event(-2 * 86400 + n * 3600, actor="user%d" % n,
                                          _id="k%d" % n) for n in range(30)])
    whole = env.ok("POST", BACKTEST, {"days": 3})
    assert whole["partial"] is False and whole["would_raise"] == 30
    assert all(day["partial"] is False for day in whole["by_day"])

    query = env.app.query

    def capped(request, text, start=None, end=None, limit=100, **options):
        return query(request, text, start, end, limit=min(limit, 10), **options)   # as App.query

    env.app.query = capped
    cut = env.ok("POST", BACKTEST, {"days": 3})
    assert cut["partial"] is True and cut["lower_bound"] is True
    assert cut["events_read"] == cut["events_scanned"] == 10 and cut["events_matched"] == 30
    assert cut["complete_from"] == iso(T0 - 2 * 86400 + 20 * 3600)
    assert cut["would_raise"] == 10 <= whole["would_raise"]
    assert "the newest 10 of 30" in cut["notes"][0] and "lower bound" in cut["notes"][0]
    assert [day["partial"] for day in cut["by_day"]] == [True, True, True, False]


# --------------------------------------------------------------------------- backtest: whose detections


def _correlated(env):
    """alice makes a key and reads objects, in the index `prod`; bob does the same in
    `lab`. Both rules fire for both; the correlation rule is stored but not active."""
    for role in ({"name": "prod-engineer", "indexes": ["prod"],
                  "permissions": ["rules:read", "rules:write", "alerts:read"]},
                 {"name": "all-engineer", "indexes": ["*"],
                  "permissions": ["rules:read", "rules:write", "alerts:read"]}):
        env.app.store.create("roles", dict(role))
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE, status="paused"), status=201)
    env.clock.time = T0 + 700
    prod, lab = env.service.observer("prod"), env.service.observer("lab")
    prod(key_event(610, actor="alice", _id="ka"))
    lab(key_event(611, actor="bob", _id="kb"))
    for number in range(3):
        prod(read_event(650 + number, actor="alice", key="k%d" % number, _id="ra%d" % number))
        lab(read_event(650 + number, actor="bob", key="k%d" % number, _id="rb%d" % number))
    env.service.tick(T0 + 720)
    env.service.drain()
    env.clock.time = T0 + 1800


def test_a_correlation_backtest_reads_only_detections_the_caller_may_see(env):
    """A correlation rule is backtested over stored detections, and its result is made
    from their groups and titles. A caller with a limited data scope gets the result of
    the detections `Visibility` shows them in full, and nothing of the others."""
    _correlated(env)
    url = "/v1/rules/aws.correlation.new-key-then-data-access/backtest"
    body = {"start": iso(T0), "end": iso(T0 + 1800)}
    everything = env.ok("POST", url, body)
    assert sorted(sample["group_value"] for sample in everything["samples"]) == [
        arn("alice"), arn("bob")]
    assert env.ok("POST", url, body, role="all-engineer")["would_raise"] == 2
    limited = env.ok("POST", url, body, role="prod-engineer")
    assert limited["would_raise"] == 1
    assert [sample["group_value"] for sample in limited["samples"]] == [arn("alice")]
    assert "bob" not in str(limited)
    # The same caller sees the same alerts in the list: the two of alice.
    listed = env.ok("GET", "/v1/alerts", role="prod-engineer")
    assert {item["group_value"] for item in listed["items"]} == {arn("alice")}


def test_a_masked_field_hides_the_detections_made_from_it(env):
    _correlated(env)
    env.app.store.create("roles", {"name": "no-arn-engineer", "indexes": ["*"],
                                   "masked_fields": ["userIdentity.arn"],
                                   "permissions": ["rules:read", "rules:write", "alerts:read"]})
    url = "/v1/rules/aws.correlation.new-key-then-data-access/backtest"
    hidden = env.ok("POST", url, {"start": iso(T0), "end": iso(T0 + 1800)},
                    role="no-arn-engineer")
    # Every member detection is grouped by the field this caller may not read.
    assert hidden["would_raise"] == 0 and hidden["samples"] == []
    assert "alice" not in str(hidden) and "bob" not in str(hidden)
