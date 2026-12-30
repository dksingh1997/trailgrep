"""The staging rules of `trailgrep.detect.rulebook` under two callers at the same time.

The module's text and docs/site/detections/staging-and-promotion.md ("The rules of
promotion ... These hold whoever makes the change") promise, for a caller with
`rules:write` and without `rules:promote`:

- "Pausing an active rule, and deleting a rule that is not in staging, need promotion
  rights."
- "only people with `rules:promote` can make a rule alert."

Each test puts the other caller's whole request into the gap of the first: the first
caller reads the rule, the second request then runs from start to finish on a thread of
its own, and only then does the first go on. Nothing depends on timing. Every test runs
twice: with both callers in one server process, and with each in a process of its own
(a `Store` on the shared database file with its own rulebook, which is what a server
process has of its own).
"""

import threading

import pytest

from trailgrep.api.http import ApiError
from trailgrep.detect.rulebook import RuleBook
from trailgrep.detect.state import DetectState
from trailgrep.store import Store
from trailgrep.store.errors import NotFoundError

RULE = "test.console-login-burst"
AUTHOR = "usr_author_without_promote"       # rules:write only
REVIEWER = "usr_reviewer_with_promote"      # rules:write and rules:promote
KEY = "test-key-not-real-0123456789abcdef"
EXCEPTION = {"filter": "userIdentity.arn=*deploy*", "reason": "the deploy role signs in a lot"}


def document(**changes):
    doc = {"id": RULE, "name": "Console login burst", "severity": "high",
           "query": "_type=aws:cloudtrail eventName=ConsoleLogin "
                    "| stats count() as logins by userIdentity.arn | where logins > 20",
           "group_by": ["userIdentity.arn"]}
    doc.update(changes)
    return doc


@pytest.fixture(params=["one process", "two processes"])
def books(request, tmp_path):
    """`(first, second)`: the rulebook of the caller whose request is interrupted, and
    the rulebook of the caller who gets in between."""
    path = str(tmp_path / "meta.db")
    state = DetectState()
    stores = [Store(path, secret_key=KEY)]
    if request.param == "two processes":
        stores.append(Store(path, secret_key=KEY))
    yield RuleBook(stores[0], state=state), RuleBook(stores[-1], state=state)
    for store in stores:
        store.close()


def run_to_its_end(request):
    """Run `request` on a thread of its own, to its end. Returns `{"result"}` or
    `{"error"}`."""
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


def after_first_read(book, second_request):
    """Make the calling thread's first `store.find("rules", ...)` return what is stored
    at that moment and then, before it goes on, run `second_request` to its end.
    Returns the dict the second caller's outcome is put in."""
    outcome = {}
    first_thread = threading.current_thread()
    real_find = book.store.find
    fired = []

    def find(kind, record_id, *args, **kwargs):
        found = real_find(kind, record_id, *args, **kwargs)
        if kind == "rules" and not fired and threading.current_thread() is first_thread:
            fired.append(True)
            outcome.update(run_to_its_end(second_request))
        return found

    book.store.find = find
    return outcome


def while_tests_run(book, second_request):
    """Run `second_request` to its end while `book.promote` runs the rule's tests: after
    it read the rule and before it writes."""
    outcome = {}
    real_tests = book.run_tests

    def run_tests(rule):
        report = real_tests(rule)
        if not outcome:
            outcome.update(run_to_its_end(second_request))
        return report

    book.run_tests = run_tests
    return outcome


def stored(book):
    record = book.store.find("rules", RULE)
    return None if record is None else record.body


def status_of(book):
    body = stored(book)
    return None if body is None else body.get("status")


# -- a change or a deletion by a caller who may not promote, and a reviewer ------------


def test_an_author_cannot_delete_a_rule_that_a_reviewer_promoted_meanwhile(books):
    author, reviewer_book = books
    author.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.promote(RULE, REVIEWER))

    with pytest.raises(ApiError) as refused:
        author.delete(RULE, AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert reviewer["result"][1].body["status"] == "active"     # the reviewer was told: active
    # One of the two had to lose. The promotion came first, so "Deleting a rule that is
    # not in staging needs the permission rules:promote".
    assert refused.value.status == 403 and refused.value.details["needs"] == ["rules:promote"]
    assert status_of(author) == "active"


def test_an_author_cannot_pause_a_rule_that_a_reviewer_promoted_meanwhile(books):
    author, reviewer_book = books
    author.create(document(status="paused"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.promote(RULE, REVIEWER))

    # The author changes the name only and says nothing about the status
    # ("a change that says nothing keeps it").
    author.update(RULE, document(name="Console login burst (renamed)"), AUTHOR,
                  can_promote=False)

    assert "error" not in reviewer, reviewer
    assert reviewer["result"][1].body["status"] == "active"
    # In either order the rule ends active: a rename before the promotion leaves a paused
    # rule that is then promoted; a rename after it leaves it active.
    assert status_of(author) == "active"
    assert stored(author)["name"] == "Console login burst (renamed)"
    assert stored(author)["promoted_by"] == REVIEWER        # the promotion is not written over


def test_an_author_cannot_make_active_a_rule_that_a_reviewer_paused_meanwhile(books):
    author, reviewer_book = books
    author.create(document(status="active"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.update(
        RULE, document(status="paused"), REVIEWER, can_promote=True))

    # The author renames the rule; the document carries the status it had: active.
    _, _, notes = author.update(RULE, document(name="Console login burst (renamed)",
                                               status="active"), AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert reviewer["result"][1].body["status"] == "paused"     # the reviewer was told: paused
    # Pause first, rename second: the author asks for active on a paused rule and gets
    # staging ("Making a rule active needs the permission rules:promote"). Never active.
    assert status_of(author) == "staging"
    assert notes and "rules:promote" in notes[0]


def test_an_author_cannot_pause_what_a_reviewer_promoted_by_sending_paused(books):
    author, reviewer_book = books
    author.create(document(status="paused"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.promote(RULE, REVIEWER))

    with pytest.raises(ApiError) as refused:        # the document says what it read: paused
        author.update(RULE, document(status="paused"), AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert refused.value.status == 403 and "Pausing an active rule" in refused.value.message
    assert status_of(author) == "active"


def test_a_change_of_a_rule_that_was_deleted_meanwhile_answers_404_and_creates_nothing(books):
    author, reviewer_book = books
    author.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.delete(RULE, REVIEWER,
                                                                     can_promote=True))

    with pytest.raises(ApiError) as gone:
        author.update(RULE, document(name="Renamed"), AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert gone.value.status == 404 and stored(author) is None


# -- a promotion, while its tests run ---------------------------------------------------


def test_a_promotion_does_not_make_active_what_was_changed_while_its_tests_ran(books):
    reviewer, author_book = books
    reviewer.create(document(status="staging"), REVIEWER, can_promote=True)
    edited = document(query="_type=aws:cloudtrail eventName=ConsoleLogin "
                            "| stats count() as logins by userIdentity.arn | where logins > 2")
    author = while_tests_run(reviewer, lambda: author_book.update(
        RULE, edited, AUTHOR, can_promote=False))

    with pytest.raises(ApiError) as refused:
        reviewer.promote(RULE, REVIEWER)

    assert "error" not in author, author
    # The reviewer's tests ran on the rule as it was. Neither is the edit lost, nor does
    # the edited rule alert without a test run and a look.
    assert (refused.value.status, refused.value.code) == (409, "rule_changed")
    assert refused.value.details["rule"] == RULE
    body = stored(reviewer)
    assert body["status"] == "staging" and body["query"] == edited["query"]
    assert "promoted_at" not in body
    # Asked again, on the rule as it is now, the promotion goes through.
    reviewer.run_tests = RuleBook.run_tests.__get__(reviewer)
    assert reviewer.promote(RULE, REVIEWER)[1].body["status"] == "active"


def test_a_promotion_of_a_rule_deleted_while_its_tests_ran_answers_404(books):
    reviewer, author_book = books
    reviewer.create(document(status="staging"), REVIEWER, can_promote=True)
    author = while_tests_run(reviewer, lambda: author_book.delete(RULE, AUTHOR,
                                                                  can_promote=False))

    with pytest.raises(NotFoundError) as gone:
        reviewer.promote(RULE, REVIEWER)

    assert "error" not in author, author                    # in staging: the author may
    assert gone.value.status == 404 and stored(reviewer) is None


def test_two_promotions_at_the_same_moment_are_both_answered_with_the_active_rule(books):
    first, second_book = books
    first.create(document(status="staging"), REVIEWER, can_promote=True)
    second = while_tests_run(first, lambda: second_book.promote(RULE, "usr_second_reviewer"))

    rule, record, _ = first.promote(RULE, REVIEWER)

    assert "error" not in second, second
    assert rule.status == record.body["status"] == "active"
    assert record.body["promoted_by"] == "usr_second_reviewer"      # who really did it
    assert record.version == second["result"][1].version == 2       # and it was written once


# -- a revert: "the status stays what it is now" ---------------------------------------


@pytest.mark.parametrize("can_promote", [True, False])
def test_a_revert_keeps_the_status_the_rule_has_when_it_is_written(books, can_promote):
    first, reviewer_book = books
    first.create(document(status="active"), REVIEWER, can_promote=True)
    first.update(RULE, document(status="active", severity="low"), REVIEWER, can_promote=True)
    reviewer = after_first_read(first, lambda: reviewer_book.update(
        RULE, document(status="paused", severity="low"), REVIEWER, can_promote=True))

    first.revert(RULE, 1, AUTHOR, can_promote=can_promote)

    assert "error" not in reviewer, reviewer
    assert reviewer["result"][1].body["status"] == "paused"
    # "Reverting never promotes or pauses a rule by itself": the pause that was answered
    # is kept, whoever reverts, and the content of version 1 is back.
    body = stored(first)
    assert (body["status"], body["severity"]) == ("paused", "high")


# -- an exception: it silences an active rule, so it follows the same rules ---------------


def test_an_author_cannot_add_an_exception_to_a_rule_that_was_promoted_meanwhile(books):
    author, reviewer_book = books
    author.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.promote(RULE, REVIEWER))

    with pytest.raises(ApiError) as refused:
        author.add_exception(RULE, dict(EXCEPTION), AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert refused.value.status == 403 and refused.value.details["needs"] == ["rules:promote"]
    assert author.exceptions(RULE) == []


def test_an_exception_for_a_rule_deleted_meanwhile_is_not_left_for_the_next_rule_of_its_id(
        books):
    author, reviewer_book = books
    author.create(document(status="staging"), REVIEWER, can_promote=True)
    reviewer = after_first_read(author, lambda: reviewer_book.delete(RULE, REVIEWER,
                                                                     can_promote=True))

    with pytest.raises(ApiError) as gone:
        author.add_exception(RULE, dict(EXCEPTION), AUTHOR, can_promote=False)

    assert "error" not in reviewer, reviewer
    assert gone.value.status == 404
    assert author.exceptions(RULE) == []


# -- the same requests one after the other: nothing is refused that was allowed -----------


def test_one_after_the_other_every_request_is_answered_as_before(books):
    author, reviewer = books
    author.create(document(status="active"), AUTHOR, can_promote=False)
    assert status_of(author) == "staging"                           # an author's rule
    author.add_exception(RULE, dict(EXCEPTION), AUTHOR, can_promote=False)
    author.update(RULE, document(name="Renamed"), AUTHOR, can_promote=False)
    assert reviewer.promote(RULE, REVIEWER)[1].body["status"] == "active"
    assert reviewer.promote(RULE, REVIEWER)[1].version == 3         # already active: no write
    author.update(RULE, document(name="Renamed again"), AUTHOR, can_promote=False)
    assert status_of(author) == "active"                            # not what it detects
    author.update(RULE, document(severity="low"), AUTHOR, can_promote=False)
    assert status_of(author) == "staging"                           # what it detects: demoted
    author.delete(RULE, AUTHOR, can_promote=False)
    assert stored(author) is None and author.exceptions(RULE) == []
    with pytest.raises(ApiError) as gone:
        author.delete(RULE, AUTHOR, can_promote=False)
    assert gone.value.status == 404
