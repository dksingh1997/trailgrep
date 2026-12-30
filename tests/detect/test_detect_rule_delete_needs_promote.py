"""A caller without `rules:promote` cannot remove an active or a paused rule in two
requests either.

docs/site/detections/staging-and-promotion.md, "The rules of promotion": "Delete a rule
in staging | Allowed", "Delete a rule that is active or paused | With `rules:write`
only: Refused with 403". The delete alone is refused. So is the way round it: sending
the rule unchanged with `status: staging`, which made the rule one that the same caller
may delete.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.api.http import ApiError  # noqa: E402
from trailgrep.detect.rulebook import DEMOTED_NOTE, RuleBook  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.store import Store  # noqa: E402

RULE = "test.console-login-burst"
AUTHOR = "usr_author_without_promote"       # rules:write only
REVIEWER = "usr_reviewer_with_promote"      # rules:write and rules:promote
KEY = "test-key-not-real-0123456789abcdef"
EXCEPTION = {"filter": "userIdentity.arn=*deploy*", "reason": "the deploy role signs in a lot"}


def document(**changes):
    found = {"id": RULE, "name": "Console login burst", "severity": "high",
             "query": "_type=aws:cloudtrail eventName=ConsoleLogin "
                      "| stats count() as logins by userIdentity.arn | where logins > 20",
             "group_by": ["userIdentity.arn"]}
    found.update(changes)
    return found


@pytest.fixture()
def book(tmp_path):
    store = Store(str(tmp_path / "meta.db"), secret_key=KEY)
    yield RuleBook(store, state=DetectState())
    store.close()


def status_of(book):
    found = book.store.find("rules", RULE)
    return None if found is None else found.body["status"]


@pytest.mark.parametrize("status", ["active", "paused"])
def test_the_delete_itself_is_refused(book, status):
    book.create(document(status=status), REVIEWER, can_promote=True)
    with pytest.raises(ApiError) as refused:
        book.delete(RULE, AUTHOR, can_promote=False)
    assert refused.value.status == 403 and status_of(book) == status


@pytest.mark.parametrize("status", ["active", "paused"])
def test_an_author_cannot_delete_a_rule_a_reviewer_made_active_or_paused_in_two_steps(
        book, status):
    """The reviewer saved the rule as active (or paused) and added an exception. The
    author sends the rule back unchanged with `status: staging` and then deletes it."""
    book.create(document(status=status), REVIEWER, can_promote=True)
    book.add_exception(RULE, EXCEPTION, REVIEWER, can_promote=True)
    steps = []
    try:
        rule, _, notes = book.update(RULE, document(status="staging"), AUTHOR,
                                     can_promote=False)
        steps.append("PUT status=staging answered %r, notes=%r" % (rule.status, notes))
        book.delete(RULE, AUTHOR, can_promote=False)
        steps.append("DELETE answered success")
    except ApiError as err:
        steps.append("refused with %d %s" % (err.status, err.code))
    assert status_of(book) == status, (
        "a caller without rules:promote removed a rule that was %s: %s; the rule is %s "
        "and %d of its 1 exceptions are left"
        % (status, "; ".join(steps), status_of(book) or "gone", len(book.exceptions(RULE))))
    assert steps == ["refused with 403 forbidden"] and len(book.exceptions(RULE)) == 1


def test_a_paused_rule_is_not_taken_to_staging_with_a_change_of_what_it_detects(book):
    """One step further: the author changes the rule as well. An active rule that is
    changed goes back to staging; a paused one stays paused, with or without a change."""
    book.create(document(status="paused"), REVIEWER, can_promote=True)
    with pytest.raises(ApiError) as refused:
        book.update(RULE, document(status="staging", severity="low"), AUTHOR, can_promote=False)
    assert refused.value.status == 403 and refused.value.details["needs"] == ["rules:promote"]
    stored = book.store.find("rules", RULE).body
    assert (stored["status"], stored["severity"]) == ("paused", "high")
    # The change alone is the author's to make: the rule stays paused.
    rule, _, notes = book.update(RULE, document(severity="low"), AUTHOR, can_promote=False)
    assert (rule.status, status_of(book), notes) == ("paused", "paused", [])


def test_an_active_rule_that_is_changed_and_sent_to_staging_is_told_why(book):
    """What an author may do: change what an active rule detects. It goes back to
    staging whether the request names that status or not, and the answer says so."""
    book.create(document(status="active"), REVIEWER, can_promote=True)
    rule, _, notes = book.update(RULE, document(status="staging", severity="low"), AUTHOR,
                                 can_promote=False)
    assert (rule.status, status_of(book)) == ("staging", "staging")
    assert notes == [DEMOTED_NOTE]


@pytest.mark.parametrize("status", ["active", "paused"])
def test_a_reviewer_sends_a_rule_back_and_the_author_may_then_delete_it(book, status):
    book.create(document(status=status), REVIEWER, can_promote=True)
    rule, _, notes = book.update(RULE, document(status="staging"), REVIEWER, can_promote=True)
    assert (rule.status, notes) == ("staging", [])
    # A rule in staging stays one that an author may send again and delete.
    assert book.update(RULE, document(status="staging"), AUTHOR, can_promote=False)[2] == []
    book.delete(RULE, AUTHOR, can_promote=False)
    assert status_of(book) is None


def test_the_routes_refuse_both_steps(tmp_path):
    env = Env(tmp_path)
    base = "/v1/rules/" + KEY_RULE
    env.ok("POST", "/v1/rules", doc(), status=201)                          # active
    error = env.refused("PUT", base, doc(status="staging"), role="agent")
    assert error["needs"] == ["rules:promote"] and "staging" in error["message"]
    assert env.refused("DELETE", base, role="agent")["needs"] == ["rules:promote"]
    assert env.ok("GET", base)["status"] == "active"
