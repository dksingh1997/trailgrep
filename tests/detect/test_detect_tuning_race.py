"""Overrides and maintenance windows under two callers at the same time.

`trailgrep.detect.tuning.Tuning` promises: "muting an active rule, or changing the
severity or dedup it alerts with, silences or re-routes alerts just as pausing or
editing it would. So `can_promote` is needed whenever the rule, or one rule of the pack,
is active", and docs/site/detections/tuning-and-exceptions.md gives `rules:write` and
`rules:promote` for an active rule and `rules:write` for a rule in staging or paused.

A caller with `rules:write` only tunes a rule in staging while a reviewer promotes it.
One of the two comes first. When the promotion does, the rule is active and the change
is refused; when the change does, the reviewer's promotion is answered after it. What
never happens is that the promotion is answered and the rule that is active by then is
muted, or alerts with another severity, by a caller who may not promote.

Each test puts the other caller's whole request at a fixed place of the first one, on a
thread of its own: nothing depends on timing. Every test runs twice: with both callers
in one server process, and with each in a process of its own (a `Store` and a
`DetectState` of its own on the shared files, which is what a server process has).
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.api.http import ApiError  # noqa: E402
from trailgrep.detect import tuning as tuning_module  # noqa: E402
from trailgrep.detect.rulebook import RuleBook  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.detect.tuning import Tuning  # noqa: E402
from trailgrep.store import Store  # noqa: E402
from trailgrep.store.errors import BusyError  # noqa: E402

RULE = "test.console-login-burst"
OTHER_RULE = "test.console-login-from-new-country"
PACK = "demo"
AUTHOR = "usr_author_without_promote"       # rules:write only
REVIEWER = "usr_reviewer_with_promote"      # rules:write and rules:promote
KEY = "test-key-not-real-0123456789abcdef"
NOW = 1800000000.0
LOW = {"severity": "low"}
WINDOW = {"duration": "2h", "reason": "Planned work on the identity provider."}
#: How long a writer waits for another one in these tests. Where a test lets a second
#: request arrive while the first holds the store, the second gives up after this long;
#: nothing else ever waits.
WAIT = 0.2


def document(rule_id=RULE, **changes):
    found = {"id": rule_id, "name": "Console login burst", "severity": "high",
             "query": "_type=aws:cloudtrail eventName=ConsoleLogin "
                      "| stats count() as logins by userIdentity.arn | where logins > 20",
             "group_by": ["userIdentity.arn"]}
    found.update(changes)
    return found


class Side(object):
    """What one server process has: its store, its detect state, and the rulebook and
    the tuning made over them."""

    def __init__(self, store, state):
        self.store = store
        self.state = state
        self.book = RuleBook(store, state=state)
        self.tuning = Tuning(state, store, lambda: NOW)


@pytest.fixture(params=["one process", "two processes"])
def sides(request, tmp_path):
    """`(author, reviewer)`: the side whose request is interrupted, and the side of the
    caller who gets in between."""
    path, state_path = str(tmp_path / "meta.db"), str(tmp_path / "detect.db")
    stores = [Store(path, secret_key=KEY, busy_timeout=WAIT)]
    states = [DetectState(state_path)]
    if request.param == "two processes":
        stores.append(Store(path, secret_key=KEY, busy_timeout=WAIT))
        states.append(DetectState(state_path))
    first = Side(stores[0], states[0])
    yield first, (Side(stores[-1], states[-1]) if len(stores) > 1 else first)
    for state in states:
        state.close()
    for store in stores:
        store.close()


def run_to_its_end(request):
    """Run `request` on a thread of its own, to its end. `{"result"}` or `{"error"}`."""
    outcome = {}

    def run():
        try:
            outcome["result"] = request()
        except Exception as err:  # noqa: BLE001 - the test looks at it
            outcome["error"] = err

    other = threading.Thread(target=run, name="second caller")
    other.start()
    other.join(30)
    assert not other.is_alive(), "the second request did not finish"
    return outcome


def while_the_body_is_checked(monkeypatch, name, request):
    """Run `request` to its end while the first caller's body is validated
    (`tuning.<name>`): after the call began and before it decides anything."""
    outcome = {}
    real = getattr(tuning_module, name)

    def check(*args, **kwargs):
        found = real(*args, **kwargs)
        if not outcome:
            outcome.update(run_to_its_end(request))
        return found

    monkeypatch.setattr(tuning_module, name, check)
    return outcome


def right_before_the_write(side, method, request):
    """One step later: run `request` when the first caller has read the rule and is
    about to write (`state.<method>`). `request` is a writer: it is answered there, or
    it is kept waiting until the first caller is done."""
    outcome = {}
    real = getattr(side.state, method)

    def write(*args, **kwargs):
        if not outcome:
            outcome.update(run_to_its_end(request))
        return real(*args, **kwargs)

    setattr(side.state, method, write)
    return outcome


def attempt(request):
    """`(result, None)`, or `(None, the ApiError the request was refused with)`."""
    try:
        return request(), None
    except ApiError as err:
        return None, err


def status_of(side, rule_id=RULE):
    found = side.store.find("rules", rule_id)
    return None if found is None else (found.body.get("status") or "active")


def promote(side, rule_id=RULE):
    return lambda: side.book.promote(rule_id, REVIEWER)


def needs_promote(refused):
    return refused is not None and refused.status == 403 \
        and refused.details["needs"] == ["rules:promote"]


# -- the promotion is answered while the change is on its way ----------------------------


def test_an_author_cannot_override_a_rule_that_a_reviewer_promoted_meanwhile(
        sides, monkeypatch):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = while_the_body_is_checked(monkeypatch, "check_override",
                                         promote(reviewer_side))

    found, refused = attempt(lambda: author.tuning.set_override(RULE, LOW, AUTHOR, False))

    assert "error" not in reviewer, reviewer
    assert status_of(author) == "active"                    # the reviewer was told: active
    # "changing the severity or dedup it alerts with ... `can_promote` is needed
    # whenever the rule ... is active".
    assert needs_promote(refused), (
        "a caller without rules:promote changed the severity of a rule that was active "
        "by then: the override %r was stored and answered" % (found,))
    assert author.state.override(RULE) is None and reviewer_side.state.override(RULE) is None


def test_an_author_cannot_mute_a_rule_that_a_reviewer_promoted_meanwhile(sides, monkeypatch):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = while_the_body_is_checked(monkeypatch, "check_window", promote(reviewer_side))

    found, refused = attempt(lambda: author.tuning.add_window("rule", RULE, WINDOW, AUTHOR,
                                                              False))

    assert "error" not in reviewer, reviewer
    assert status_of(author) == "active"
    assert needs_promote(refused), (
        "a caller without rules:promote muted a rule that was active by then: the "
        "window %r was stored and answered" % (found,))
    assert reviewer_side.state.windows() == []


def test_an_author_cannot_mute_a_pack_whose_rule_a_reviewer_promoted_meanwhile(
        sides, monkeypatch):
    author, reviewer_side = sides
    for rule_id in (RULE, OTHER_RULE):
        author.book.create(document(rule_id, status="staging", pack=PACK), REVIEWER,
                           can_promote=True)
    reviewer = while_the_body_is_checked(monkeypatch, "check_window",
                                         promote(reviewer_side, OTHER_RULE))

    found, refused = attempt(lambda: author.tuning.add_window("pack", PACK, WINDOW, AUTHOR,
                                                              False))

    assert "error" not in reviewer, reviewer
    assert (status_of(author), status_of(author, OTHER_RULE)) == ("staging", "active")
    assert needs_promote(refused), (
        "a caller without rules:promote muted a pack one rule of which was active by "
        "then: the window %r was stored and answered" % (found,))
    assert reviewer_side.state.windows() == []


def test_an_override_is_not_left_behind_for_a_rule_deleted_meanwhile(sides, monkeypatch):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = while_the_body_is_checked(
        monkeypatch, "check_override",
        lambda: reviewer_side.book.delete(RULE, REVIEWER, can_promote=True))

    found, refused = attempt(lambda: author.tuning.set_override(RULE, LOW, AUTHOR, False))

    assert "error" not in reviewer, reviewer
    assert status_of(author) is None                        # the rule is gone
    assert refused is not None and refused.status == 404, (found, refused)
    # Nothing waits there for a rule that is created under this id later.
    assert reviewer_side.state.override(RULE) is None


def test_a_rule_paused_meanwhile_is_tuned_as_the_paused_rule_it_is(sides, monkeypatch):
    """The other way round: the rule was active when the request came in and a reviewer
    paused it before the request decided. A paused rule raises no alerts, and
    `rules:write` is enough for it."""
    author, reviewer_side = sides
    author.book.create(document(), REVIEWER, can_promote=True)              # active
    reviewer = while_the_body_is_checked(
        monkeypatch, "check_override",
        lambda: reviewer_side.book.update(RULE, document(status="paused"), REVIEWER,
                                          can_promote=True))

    found, refused = attempt(lambda: author.tuning.set_override(RULE, LOW, AUTHOR, False))

    assert "error" not in reviewer, reviewer
    assert status_of(author) == "paused"
    assert refused is None and found["severity"] == "low", refused
    assert reviewer_side.state.override(RULE)["severity"] == "low"


# -- one step later: the promotion arrives when the rule was read already ----------------


def test_a_promotion_that_arrives_after_the_rule_was_read_waits_for_the_override(sides):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = right_before_the_write(author, "set_override", promote(reviewer_side))

    found, refused = attempt(lambda: author.tuning.set_override(RULE, LOW, AUTHOR, False))

    answered_first = "error" not in reviewer
    assert not (answered_first and refused is None), (
        "the promotion was answered (the rule is %s) and after it a caller without "
        "rules:promote changed the severity the rule alerts with: %r"
        % (status_of(author), found))
    # The author came first: the rule was in staging when the override was written,
    # and the promotion had to wait for that.
    assert refused is None and found["severity"] == "low"
    assert isinstance(reviewer["error"], BusyError), reviewer
    # Asked again, the promotion is answered, and the reviewer finds the override.
    assert reviewer_side.book.promote(RULE, REVIEWER)[1].body["status"] == "active"
    assert reviewer_side.state.override(RULE)["severity"] == "low"


def test_a_promotion_that_arrives_after_the_rule_was_read_waits_for_the_window(sides):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = right_before_the_write(author, "add_window", promote(reviewer_side))

    found, refused = attempt(lambda: author.tuning.add_window("rule", RULE, WINDOW, AUTHOR,
                                                              False))

    assert not ("error" not in reviewer and refused is None), (
        "the promotion was answered (the rule is %s) and after it a caller without "
        "rules:promote muted the rule: %r" % (status_of(author), found))
    assert refused is None and found["target"] == RULE
    assert isinstance(reviewer["error"], BusyError), reviewer
    assert reviewer_side.book.promote(RULE, REVIEWER)[1].body["status"] == "active"
    assert len(reviewer_side.state.windows("rule", RULE)) == 1


def test_a_promotion_that_arrives_after_the_rule_was_read_waits_for_the_end_of_a_window(
        sides):
    author, reviewer_side = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    window = author.tuning.add_window("rule", RULE, WINDOW, AUTHOR, False)
    reviewer = right_before_the_write(author, "end_window", promote(reviewer_side))

    found, refused = attempt(lambda: author.tuning.delete_window("rule", RULE, window["id"],
                                                                 False))

    assert not ("error" not in reviewer and refused is None), (
        "the promotion was answered (the rule is %s) and after it a caller without "
        "rules:promote ended the maintenance window of the rule: %r"
        % (status_of(author), found))
    assert refused is None and found["ended"] is True
    assert isinstance(reviewer["error"], BusyError), reviewer
    assert reviewer_side.book.promote(RULE, REVIEWER)[1].body["status"] == "active"
    # And now that the rule is active, the author may not remove what is left of it.
    assert needs_promote(attempt(lambda: author.tuning.delete_window(
        "rule", RULE, window["id"], False))[1])


# -- through the routes -----------------------------------------------------------------


def test_the_route_refuses_an_override_on_a_rule_promoted_meanwhile(tmp_path, monkeypatch):
    env = Env(tmp_path)
    base = "/v1/rules/" + KEY_RULE
    env.ok("POST", "/v1/rules", doc(status="staging"), status=201)
    for role in ("agent", "detection_engineer"):
        env.user(role)                                      # made before the two meet
    reviewer = while_the_body_is_checked(monkeypatch, "check_override", lambda: env.ok(
        "POST", base + "/promote", role="detection_engineer"))

    error = env.refused("PUT", base + "/overrides", LOW, role="agent")

    assert "error" not in reviewer, reviewer
    assert reviewer["result"]["status"] == "active"
    assert error["needs"] == ["rules:promote"]
    assert env.service.state.override(KEY_RULE) is None
    assert env.ok("GET", base)["effective_severity"] == "high"
    assert [item for item in env.app.audit_log if item["action"] == "rule.override"] == []


# -- nothing happens at the same moment --------------------------------------------------


def test_tuning_that_nothing_interrupts_does_what_it_did_before(sides):
    author, _ = sides
    author.book.create(document(status="staging"), REVIEWER, can_promote=True)
    # What is wrong with the request is said in the order it was: no such rule, then
    # the body, then the permission.
    assert attempt(lambda: author.tuning.set_override("no.such-rule", {"severity": "urgent"},
                                                      AUTHOR, False))[1].status == 404
    assert attempt(lambda: author.tuning.add_window("rule", "no.such-rule", {}, AUTHOR,
                                                    False))[1].status == 404
    author.book.promote(RULE, REVIEWER)
    assert attempt(lambda: author.tuning.set_override(RULE, {"severity": "urgent"}, AUTHOR,
                                                      False))[1].code == "invalid_override"
    assert attempt(lambda: author.tuning.add_window("rule", RULE, {}, AUTHOR, False)
                   )[1].code == "invalid_maintenance_window"
    assert needs_promote(attempt(lambda: author.tuning.set_override(RULE, LOW, AUTHOR,
                                                                    False))[1])
    assert needs_promote(attempt(lambda: author.tuning.add_window("rule", RULE, WINDOW,
                                                                  AUTHOR, False))[1])
    assert author.state.override(RULE) is None and author.state.windows() == []
    # A reviewer may do all of it on the active rule.
    assert author.tuning.set_override(RULE, LOW, REVIEWER, True)["severity"] == "low"
    window = author.tuning.add_window("rule", RULE, WINDOW, REVIEWER, True)
    assert needs_promote(attempt(lambda: author.tuning.delete_window(
        "rule", RULE, window["id"], False))[1])
    assert attempt(lambda: author.tuning.delete_window("rule", RULE, "no-such-window",
                                                       True))[1].status == 404
    assert author.tuning.delete_window("rule", RULE, window["id"], True)["ended"] is True
    assert author.tuning.set_override(RULE, {}, REVIEWER, True) is None
