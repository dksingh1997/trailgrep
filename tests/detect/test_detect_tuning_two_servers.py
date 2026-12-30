"""An override or a maintenance window that is set through one server is in force on
every other server on the same data directory.

docs/site/detections/tuning-and-exceptions.md: an override "replaces the rule's own"
severity and dedup, and inside a maintenance window a match "opens no alert and nothing
is delivered". Several server processes can share one data directory; a request goes to
any of them, and the rules are evaluated by one.

Overrides and maintenance windows are not in the rule record: they are kept in the
detect state file. The server that evaluates looks again when the rules, the exceptions
or the count of changes to that file say that something changed. That count has to be
the file's: one that each process keeps for itself does not move when another process
writes.

"Two servers" are two environments on one folder: each has its own connection to the
metadata store, its own detect state object on the same file and its own detect service,
which is what two server processes on one data directory have. Nothing here waits or
depends on timing.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, arn, key_event  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402

BASE = "/v1/rules/" + KEY_RULE
WINDOWS = BASE + "/maintenance-windows"


@pytest.fixture(params=["one server", "two servers"])
def servers(request, tmp_path):
    """`(the server the requests go to, the server that evaluates the rules)`."""
    api = Env(tmp_path)
    evaluating = api if request.param == "one server" else Env(tmp_path)
    api.ok("POST", "/v1/rules", doc(sinks=[]), status=201)           # active, severity high
    evaluating.service.tick(T0)                 # the evaluating server has read the rule
    assert [rule.id for rule in evaluating.service.rules()] == [KEY_RULE]
    return api, evaluating


def fire(env, seconds, actor="alice"):
    """One matching event at T0 + seconds, evaluated at the next minute by `env`.
    Returns the detections of that evaluation for that actor."""
    due = (int(seconds) // 60 + 1) * 60
    env.clock.time = T0 + seconds
    env.service.tick(T0 + seconds)
    env.clock.time = T0 + due + 5
    env.service.observe(key_event(seconds, actor=actor, _id="k%d" % seconds))
    found = env.service.tick(T0 + due)
    env.service.drain()
    return [d for d in found if d["window_end"] == iso(T0 + due)
            and d["group"]["userIdentity.arn"] == arn(actor)]


def test_an_override_set_through_another_server_is_what_this_one_alerts_with(servers):
    api, evaluating = servers
    api.ok("PUT", BASE + "/overrides", {"severity": "low"})

    found = fire(evaluating, 650)

    # The rule page of the evaluating server reads the file and says `low` already.
    assert evaluating.ok("GET", BASE)["effective_severity"] == "low"
    assert [d["severity"] for d in found] == ["low"], (
        "the override was answered and the rule page says low, and the alert was raised "
        "with %s" % [d["severity"] for d in found])


def test_an_override_removed_through_another_server_is_gone_here(servers):
    api, evaluating = servers
    api.ok("PUT", BASE + "/overrides", {"severity": "low"})
    evaluating.service.reload(force=True)       # this server knows the override
    assert [rule.severity for rule in evaluating.service.rules()] == ["low"]
    api.ok("PUT", BASE + "/overrides", {})

    assert [d["severity"] for d in fire(evaluating, 650)] == ["high"]


def test_a_maintenance_window_set_through_another_server_mutes_here(servers):
    api, evaluating = servers
    made = api.ok("POST", WINDOWS, {"duration": "1h", "reason": "planned key rotation"},
                  status=201)

    found = fire(evaluating, 650)

    assert [(d.get("muted", False), d["suppressed"], d.get("maintenance_window"))
            for d in found] == [(True, True, made["id"])], (
        "the window was answered, and a match inside it was not muted: %r"
        % [(d.get("muted", False), d["suppressed"]) for d in found])
    assert evaluating.app.store.count("alerts") == 0


def test_a_window_ended_through_another_server_no_longer_mutes_here(servers):
    api, evaluating = servers
    made = api.ok("POST", WINDOWS, {"duration": "1h", "reason": "planned key rotation"},
                  status=201)
    evaluating.service.reload(force=True)       # this server knows the window
    assert len(evaluating.service.mutes) == 1
    api.clock.time = T0 + 600
    ended = api.ok("DELETE", WINDOWS + "/" + made["id"])
    assert ended["ended"] is True and ended["end"] == iso(T0 + 600)

    found = fire(evaluating, 650)                # after the end that was answered

    assert [(d.get("muted", False), d["suppressed"]) for d in found] == [(False, False)], (
        "the window was ended at T0+600 and a match at T0+650 was still muted: no alert "
        "was opened for it")
    assert evaluating.app.store.count("alerts") == 1


def test_one_server_alone_reloads_only_when_something_changed(tmp_path):
    """The count is not a reason to reload by itself: nothing changed, nothing is read
    again; a change made here is seen at once and then no more."""
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    assert env.service.reload() is False
    env.ok("PUT", BASE + "/overrides", {"severity": "low"})        # reloads by itself
    assert [rule.severity for rule in env.service.rules()] == ["low"]
    assert env.service.reload() is False


# -- the state file itself ------------------------------------------------------------------

CHANGES = {
    "an override is set": lambda state, window: state.set_override("a.rule", {"severity": "low"}),
    "an override is replaced": lambda state, window: state.set_override(
        "b.rule", {"severity": "low"}),
    "an override is removed": lambda state, window: state.set_override("b.rule", {}),
    "a window is added": lambda state, window: state.add_window("rule", "a.rule", T0, T0 + 60),
    "a window is ended": lambda state, window: state.end_window(window, T0 + 30),
    "a window is deleted": lambda state, window: state.delete_window(window),
    "a rule with a window is forgotten": lambda state, window: state.forget("b.rule"),
}


@pytest.fixture(params=["one process", "two processes", "in memory"])
def states(request, tmp_path):
    """`(the state that writes, the state that is asked)`, and a window to change."""
    if request.param == "in memory":
        writer = reader = DetectState()
    else:
        path = str(tmp_path / "detect.db")
        writer = DetectState(path)
        reader = writer if request.param == "one process" else DetectState(path)
    writer.set_override("b.rule", {"severity": "high"})
    window = writer.add_window("rule", "b.rule", T0, T0 + 3600)["id"]
    yield writer, reader, window
    if reader is not writer:
        reader.close()
    writer.close()


@pytest.mark.parametrize("change", sorted(CHANGES))
def test_the_revision_goes_up_for_every_reader_of_the_file(states, change):
    writer, reader, window = states
    before = reader.revision
    assert CHANGES[change](writer, window) not in (False, 0)       # it did change something
    assert reader.revision > before, (
        "%s through one state object, and the revision another one on the same file "
        "reads is still %d" % (change, reader.revision))
    assert writer.revision == reader.revision


def test_the_revision_stays_when_nothing_changes(states):
    writer, reader, window = states
    before = reader.revision
    assert writer.end_window("mw_no_such_window", T0) is False
    assert writer.delete_window("mw_no_such_window") is False
    writer.overrides(), writer.windows(), writer.save_slots({"b.rule": int(T0)})
    assert reader.revision == before
