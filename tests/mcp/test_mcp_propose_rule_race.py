"""An AI agent's `propose_rule` lands on a rule that a person changed meanwhile.

The tool's description (src/trailgrep/mcp/tools_rules.py) promises: "This tool can never
create or change an active rule: any status in the text is replaced by staging, and an
existing rule that is active or paused is not overwritten (choose a new id)."
tests/mcp/test_mcp_records.py calls it "the one rule that matters most".

The tool reads the stored rule, refuses when it is not in staging, then runs the proposed
rule's tests, which takes a while, and only then writes. In each test the other request
runs on a thread of its own, from start to finish, inside that gap: the order is fixed
and nothing depends on timing.
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_mcp_records import RULE, TESTS, bad, ok  # noqa: E402

from trailgrep.mcp import tools_rules  # noqa: E402
from trailgrep.mcp.server import McpServer  # noqa: E402
from trailgrep.mcp.testing import Client, make_app, system_request  # noqa: E402

RULE_ID = "test.failed-console-logins"
CRITICAL = (RULE + TESTS).replace("severity: low", "severity: critical")


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def client(app):
    return Client(McpServer(app), system_request())


def run_to_its_end(request):
    done = {}

    def run():
        try:
            done["record"] = request()
        except Exception as err:  # noqa: BLE001 - the test looks at it
            done["error"] = err

    other = threading.Thread(target=run, name="a person")
    other.start()
    other.join(30)
    assert not other.is_alive(), "the other request did not finish"
    return done


def while_the_tests_run(monkeypatch, request):
    """Run `request` to its end after the tool read the rule and ran the tests of the
    proposal, and before it writes."""
    done = {}
    real_tests = tools_rules._run_tests

    def tests_then_request(rule):
        report = real_tests(rule)
        if not done:
            done.update(run_to_its_end(request))
        return report

    monkeypatch.setattr(tools_rules, "_run_tests", tests_then_request)
    return done


def body_of(app):
    found = app.store.find("rules", RULE_ID)
    return None if found is None else found.body


def test_a_proposal_does_not_replace_a_rule_promoted_while_its_tests_run(app, client,
                                                                         monkeypatch):
    assert ok(client, "propose_rule", {"yaml": RULE + TESTS})["replaced_staging_rule"] is False
    assert body_of(app)["status"] == "staging"
    # What `RuleBook.promote` writes: the same rule, now active.
    promoted = while_the_tests_run(monkeypatch, lambda: app.store.patch(
        "rules", RULE_ID, {"status": "active"}, actor="usr_reviewer"))

    refused = bad(client, "propose_rule", {"yaml": CRITICAL})

    assert "error" not in promoted, promoted
    assert promoted["record"].body["status"] == "active"        # the reviewer was told: active
    # Promotion first: the tool answers `conflict` and the active rule stays as it is.
    assert refused["code"] == "conflict" and "Nothing was changed" in refused["error"]
    assert (body_of(app)["status"], body_of(app)["severity"]) == ("active", "low")


def test_a_proposal_does_not_replace_a_rule_paused_while_its_tests_run(app, client,
                                                                       monkeypatch):
    ok(client, "propose_rule", {"yaml": RULE + TESTS})
    paused = while_the_tests_run(monkeypatch, lambda: app.store.patch(
        "rules", RULE_ID, {"status": "paused"}, actor="usr_reviewer"))

    assert bad(client, "propose_rule", {"yaml": CRITICAL})["code"] == "conflict"

    assert "error" not in paused, paused
    assert (body_of(app)["status"], body_of(app)["severity"]) == ("paused", "low")


def test_a_proposal_does_not_write_over_an_edit_a_person_saved_while_its_tests_run(
        app, client, monkeypatch):
    ok(client, "propose_rule", {"yaml": RULE + TESTS})
    edited = while_the_tests_run(monkeypatch, lambda: app.store.patch(
        "rules", RULE_ID, {"name": "Reviewed by a person"}, actor="usr_engineer"))

    assert bad(client, "propose_rule", {"yaml": CRITICAL})["code"] == "conflict"

    assert "error" not in edited, edited
    # The agent replaces the staging rule it looked at, not one it has never seen.
    assert (body_of(app)["name"], body_of(app)["severity"]) == ("Reviewed by a person", "low")
    # Asked again, it has seen the rule as it is now (still in staging) and replaces it.
    monkeypatch.undo()
    assert ok(client, "propose_rule", {"yaml": CRITICAL})["replaced_staging_rule"] is True
    assert (body_of(app)["status"], body_of(app)["severity"]) == ("staging", "critical")


def test_a_proposal_under_an_id_taken_while_its_tests_run_changes_nothing(app, client,
                                                                          monkeypatch):
    person = {"id": RULE_ID, "name": "A person's rule", "severity": "high",
              "query": "eventName=ConsoleLogin", "status": "active"}
    taken = while_the_tests_run(monkeypatch, lambda: app.store.create(
        "rules", person, actor="usr_engineer", id=RULE_ID))

    refused = bad(client, "propose_rule", {"yaml": CRITICAL})

    assert "error" not in taken, taken
    assert refused["code"] == "conflict"
    assert (body_of(app)["status"], body_of(app)["name"]) == ("active", "A person's rule")


def test_a_proposal_for_a_rule_deleted_while_its_tests_run_does_not_bring_it_back(
        app, client, monkeypatch):
    ok(client, "propose_rule", {"yaml": RULE + TESTS})
    deleted = while_the_tests_run(monkeypatch, lambda: app.store.delete(
        "rules", RULE_ID, actor="usr_engineer"))

    assert bad(client, "propose_rule", {"yaml": CRITICAL})["code"] == "conflict"

    assert "error" not in deleted, deleted
    assert body_of(app) is None


@pytest.mark.parametrize("method", ["create", "update"])
def test_a_rule_promoted_right_after_the_proposal_was_saved_is_left_alone(app, client, method):
    """One step later: the proposal is stored, a reviewer promotes it at once, and the
    tool then looks at what it saved. The promotion is the reviewer's decision: the tool
    neither deletes the rule nor says that nothing was saved."""
    if method == "update":
        ok(client, "propose_rule", {"yaml": RULE + TESTS})
    promoted = {}
    real = getattr(app.store, method)

    def write_then_promotion(kind, *args, **kwargs):
        record = real(kind, *args, **kwargs)
        if kind == "rules" and not promoted:
            promoted.update(run_to_its_end(lambda: app.store.patch(
                "rules", RULE_ID, {"status": "active"}, actor="usr_reviewer")))
        return record

    setattr(app.store, method, write_then_promotion)
    saved = ok(client, "propose_rule", {"yaml": CRITICAL})

    assert "error" not in promoted, promoted
    assert saved["saved"] is True and saved["replaced_staging_rule"] is (method == "update")
    assert (body_of(app)["status"], body_of(app)["severity"]) == ("active", "critical")
