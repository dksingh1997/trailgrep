"""A rule is changed through the API while a sync checks its archive.

docs/site/detections/detection-as-code.md, "All or nothing": "A sync changes nothing
unless everything is right", and its report says which rules were created, updated,
deleted and left unchanged.

A sync reads the stored rules once, sorts the archive against them and runs every inline
test, which takes a while, and only then writes. A rule that someone changes through the
API in that time is not the rule the sync decided on. The sync must not call it
`unchanged`, and must not write over it or delete it without having seen the change: it
is refused with `rule_changed`, nothing changes, and the same archive can be sent again.

The other request runs on a thread of its own, from start to finish, while the sync runs
the inline tests: nothing depends on timing. "Two processes" is a second store on the
same file, which is what a second server process on one data directory has.
"""

import io
import os
import sys
import threading
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import BULK_READ_RULE, SPEC_RULE  # noqa: E402
from test_detect_routes import Env, doc  # noqa: E402

from trailgrep.detect import SyncError, sync_rules  # noqa: E402
from trailgrep.detect import sync as sync_module  # noqa: E402
from trailgrep.detect.rulebook import RuleBook  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.store import Store  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"
HAND_MADE = "local.made-by-hand"
KEY_FILE, READ_FILE = "rules/aws/iam-key.yaml", "rules/aws/bulk-read.yml"
FILES = {KEY_FILE: SPEC_RULE.encode("utf-8"), READ_FILE: BULK_READ_RULE.encode("utf-8")}
KEY = "test-key-not-real-0123456789abcdef"
REVIEWER = "usr_reviewer_with_promote"


def run_to_its_end(request):
    done = {}

    def run():
        try:
            done["answer"] = request()
        except BaseException as err:  # noqa: BLE001 - the test looks at it
            done["error"] = err

    other = threading.Thread(target=run, name="reviewer")
    other.start()
    other.join(60)
    assert not other.is_alive(), "the other request did not finish"
    return done


def while_the_tests_run(monkeypatch, request):
    """Run `request` to its end after the sync has read the stored rules and before it
    writes: while it runs the inline tests of the archive."""
    done = {}
    real = sync_module.run_rule_tests

    def run_rule_tests(*args, **kwargs):
        if not done:
            done.update(run_to_its_end(request))
        return real(*args, **kwargs)

    monkeypatch.setattr(sync_module, "run_rule_tests", run_rule_tests)
    return done


def sync(store, files):
    """The report of a sync, or the `SyncError` it was refused with."""
    try:
        return sync_rules(store, dict(files), actor="ci")
    except SyncError as err:
        return err


def refused_for(answer, *files):
    return isinstance(answer, SyncError) and answer.code == "rule_changed" \
        and sorted(problem["file"] for problem in answer.problems) == sorted(files)


def said(answer):
    if isinstance(answer, SyncError):
        return "refused with %s" % answer.code
    return ", ".join("%s %s" % (name, answer[name])
                     for name in ("created", "updated", "unchanged", "deleted"))


@pytest.fixture(params=["one process", "two processes"])
def sides(request, tmp_path):
    """`(the store the sync writes, the rule book the other request goes through)`."""
    path = str(tmp_path / "meta.db")
    store = Store(path, secret_key=KEY)
    other = store if request.param == "one process" else Store(path, secret_key=KEY)
    yield store, RuleBook(other, state=DetectState())
    if other is not store:
        other.close()
    store.close()


def body_of(store, rule_id):
    found = store.find("rules", rule_id)
    return None if found is None else found.body


def test_a_rule_changed_while_the_archive_is_checked_is_not_called_unchanged(sides, monkeypatch):
    store, api = sides
    assert sorted(sync(store, FILES)["created"]) == sorted([KEY_RULE, READ_RULE])
    reviewer = while_the_tests_run(monkeypatch, lambda: api.update(
        KEY_RULE, doc(severity="critical"), REVIEWER, can_promote=True))

    answer = sync(store, FILES)                     # the archive that is installed already

    assert "error" not in reviewer, reviewer
    assert body_of(store, KEY_RULE)["severity"] == "critical"       # the reviewer was answered
    assert refused_for(answer, KEY_FILE), (
        "the archive says severity high and the rule is stored with critical, and the "
        "sync answered: %s" % said(answer))
    # The same archive again: now the sync sees the change and replaces it, as it says.
    again = sync(store, FILES)
    assert (again["updated"], again["unchanged"]) == ([KEY_RULE], [READ_RULE])
    assert body_of(store, KEY_RULE)["severity"] == "high"


def test_a_change_made_meanwhile_is_not_written_over_unseen(sides, monkeypatch):
    store, api = sides
    sync(store, FILES)
    newer = dict(FILES)
    newer[KEY_FILE] = SPEC_RULE.replace("severity: high", "severity: critical").encode("utf-8")
    reviewer = while_the_tests_run(monkeypatch, lambda: api.update(
        KEY_RULE, doc(status="paused"), REVIEWER, can_promote=True))

    answer = sync(store, newer)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"][0].status == "paused"                 # the reviewer was answered
    stored = body_of(store, KEY_RULE)
    assert refused_for(answer, KEY_FILE) \
        and (stored["status"], stored["severity"]) == ("paused", "high"), (
        "the reviewer paused the rule and was answered; the sync, which had read it as "
        "active, answered: %s; the rule is stored %s with severity %s"
        % (said(answer), stored["status"], stored["severity"]))


def test_a_rule_changed_meanwhile_is_not_deleted_unseen(sides, monkeypatch):
    store, api = sides
    sync(store, FILES)
    without = {KEY_FILE: FILES[KEY_FILE]}           # the repository dropped the other rule
    reviewer = while_the_tests_run(monkeypatch, lambda: api.update(
        READ_RULE, doc(BULK_READ_RULE, severity="critical"), REVIEWER, can_promote=True))

    answer = sync(store, without)

    assert "error" not in reviewer, reviewer
    stored = body_of(store, READ_RULE)
    assert stored is not None and stored["severity"] == "critical", (
        "the reviewer changed the rule and was answered; the sync, which had read it "
        "before, answered: %s; the rule is %s" % (said(answer), stored or "gone"))
    assert refused_for(answer, READ_FILE)
    # Sent again, the sync deletes the rule as it is now, which it has seen this time.
    assert sync(store, without)["deleted"] == [READ_RULE] and body_of(store, READ_RULE) is None


def test_a_rule_created_meanwhile_under_an_id_of_the_archive_is_named(sides, monkeypatch):
    store, api = sides
    author = while_the_tests_run(monkeypatch, lambda: api.create(
        doc(name="Made by hand"), REVIEWER, can_promote=True))

    answer = sync(store, FILES)

    assert "error" not in author, author
    assert refused_for(answer, KEY_FILE), said(answer)
    # All or nothing: the other rule of the archive was not created either.
    assert body_of(store, READ_RULE) is None
    assert body_of(store, KEY_RULE)["name"] == "Made by hand"
    assert "managed_by" not in body_of(store, KEY_RULE)


def test_a_change_to_a_rule_outside_the_archive_does_not_stop_the_sync(sides, monkeypatch):
    """The check is no wider than what the sync decides on: a rule made by hand, which a
    sync never touches, may change while the archive is checked."""
    store, api = sides
    sync(store, FILES)
    by_hand = {"id": HAND_MADE, "name": "Mine", "severity": "low", "query": "_type=a:b"}
    api.create(by_hand, REVIEWER, can_promote=True)
    newer = dict(FILES)
    newer[KEY_FILE] = SPEC_RULE.replace("severity: high", "severity: critical").encode("utf-8")
    reviewer = while_the_tests_run(monkeypatch, lambda: api.update(
        HAND_MADE, dict(by_hand, severity="medium"), REVIEWER, can_promote=True))

    answer = sync(store, newer)

    assert "error" not in reviewer, reviewer
    assert not isinstance(answer, SyncError), said(answer)
    assert answer["applied"] and answer["updated"] == [KEY_RULE]
    assert body_of(store, HAND_MADE)["severity"] == "medium"


def test_a_sync_that_nothing_interrupts_applies(sides):
    store, _ = sides
    assert sync(store, FILES)["applied"]
    newer = {KEY_FILE: SPEC_RULE.replace("severity: high", "severity: critical").encode("utf-8")}
    answer = sync(store, newer)
    assert (answer["updated"], answer["deleted"]) == ([KEY_RULE], [READ_RULE])
    assert body_of(store, KEY_RULE)["severity"] == "critical"


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_the_route_answers_409_and_names_the_rule(tmp_path, monkeypatch):
    env = Env(tmp_path)
    headers = {"content-type": "application/zip"}
    env.ok("POST", "/v1/rules/sync", body=_zip(FILES), headers=headers,
           role="detection_engineer")
    reviewer = while_the_tests_run(monkeypatch, lambda: env.ok(
        "PUT", "/v1/rules/" + KEY_RULE, doc(severity="critical"), role="detection_engineer"))

    response = env.call("POST", "/v1/rules/sync", _zip(FILES), "detection_engineer",
                        headers=headers)

    assert "error" not in reviewer, reviewer
    assert response.status == 409, (response.status, response.json_body())
    error = response.json_body()["error"]
    assert error["code"] == "rule_changed" and error["error_count"] == 1
    assert error["errors"][0]["file"] == KEY_FILE and KEY_RULE in error["errors"][0]["message"]
    assert env.app.store.get("rules", KEY_RULE).body["severity"] == "critical"
