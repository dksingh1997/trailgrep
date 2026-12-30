"""A rule of a pack is edited, promoted, paused or deleted while the pack is upgraded.

`trailgrep.rulepacks.packs.install_pack` promises ("Install or upgrade a pack"):

    "force: overwrite rules that were edited here with the shipped version."
    "`changed` (shipped, edited here and kept as they are), `removed` (no longer
     shipped, never edited, now deleted), `kept_modified` (no longer shipped, edited
     here, kept and paused)"

and docs/site/detections/rule-packs.md: "To replace your edits with the shipped rules,
send `force`". An install reads every rule of the pack once and then walks the pack,
which takes a while for a few hundred rules.

In each test the other request runs on a thread of its own, from start to finish, after
the upgrade read the rules and right before it writes that rule: the order is fixed and
nothing depends on timing. Every test runs twice: with the other request in the same
server process, and in a process of its own (a second `Store` on the same database
file).
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_rulepacks_packs import rule, write_pack  # noqa: E402

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.rulepacks import packs  # noqa: E402
from trailgrep.store import Store  # noqa: E402

DELETED, STOPPED = "demo.trail.deleted", "demo.trail.stopped"
EDIT = {"query": "_type=aws:cloudtrail eventName=StopLogging tuned=1"}
SHIPPED_QUERY = "_type=aws:cloudtrail eventName=DeleteTrail not errorCode:*\n"


def ship(root, rules, version=1):
    write_pack(root, rules, version=version)
    packs._CACHE.clear()
    return root


@pytest.fixture
def root(tmp_path):
    return ship(str(tmp_path / "rules"), [rule("deleted"), rule("stopped")])


@pytest.fixture
def app(tmp_path, root):
    made = FakeApp(str(tmp_path / "data"), config={"rules_dir": root})
    os.makedirs(str(tmp_path / "data"), exist_ok=True)
    yield made
    made.store.close()


@pytest.fixture(params=["one process", "two processes"])
def other(request, app):
    """The store the other request is made through."""
    if request.param == "one process":
        yield app.store
        return
    second = Store(app.store.path, secret_key="test-secret-key-for-fake-app-0001")
    yield second
    second.close()


def just_before(store, method, rule_id, request):
    """Before the calling thread's first `store.<method>("rules", rule_id, ...)`, run
    `request` on another thread, from start to finish."""
    done = {}
    upgrade_thread = threading.current_thread()
    real = getattr(store, method)

    def wrapped(kind, record_id, *args, **kwargs):
        if kind == "rules" and record_id == rule_id and not done \
                and threading.current_thread() is upgrade_thread:
            def run():
                try:
                    done["saved"] = request()
                except Exception as err:  # noqa: BLE001 - the test looks at it
                    done["error"] = err
            thread = threading.Thread(target=run, name="other request")
            thread.start()
            thread.join(30)
            assert not thread.is_alive(), "the other request did not finish"
        return real(kind, record_id, *args, **kwargs)

    setattr(store, method, wrapped)
    return done


def just_before_the_dropped_rules_go(monkeypatch, request):
    """Run `request` on another thread, from start to finish, when the upgrade has
    written the rules the pack ships and is about to take out the ones it dropped. (A
    rule is taken out inside one transaction of the store, so a request that arrives
    later than this waits for it.)"""
    done = {}
    real = packs._retire

    def retire(*args, **kwargs):
        if not done:
            def run():
                try:
                    done["saved"] = request()
                except Exception as err:  # noqa: BLE001 - the test looks at it
                    done["error"] = err
            thread = threading.Thread(target=run, name="other request")
            thread.start()
            thread.join(30)
            assert not thread.is_alive(), "the other request did not finish"
        return real(*args, **kwargs)

    monkeypatch.setattr(packs, "_retire", retire)
    return done


def edit(other, rule_id):
    return lambda: other.patch("rules", rule_id, EDIT, actor="usr_engineer")


def status(other, rule_id, value):
    return lambda: other.patch("rules", rule_id, {"status": value}, actor="usr_reviewer")


def body_of(app, rule_id):
    found = app.store.find("rules", rule_id)
    return None if found is None else found.body


# -- an edit ---------------------------------------------------------------------------


def test_an_upgrade_without_force_keeps_an_edit_saved_while_it_runs(app, root, other):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    engineer = just_before(app.store, "update", DELETED, edit(other, DELETED))

    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)

    assert "error" not in engineer, engineer
    assert engineer["saved"].body["query"] == EDIT["query"]      # the engineer was answered
    # Edit first: the rule is `changed` and kept as it is.
    assert body_of(app, DELETED)["query"] == EDIT["query"]
    assert body_of(app, DELETED)["severity"] == "high"
    assert (result["updated"], result["changed"], result["errors"]) == ([], [DELETED], [])
    # And it stays an edit: the next upgrade does not take it for the installed rule.
    again = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)
    assert again["changed"] == [DELETED] and body_of(app, DELETED)["query"] == EDIT["query"]


def test_an_upgrade_does_not_delete_a_dropped_rule_edited_while_it_runs(app, root, other,
                                                                        monkeypatch):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted")], version=2)                # the pack drops `stopped`
    engineer = just_before_the_dropped_rules_go(monkeypatch, edit(other, STOPPED))

    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)

    assert "error" not in engineer, engineer
    assert engineer["saved"].body["query"] == EDIT["query"]      # the engineer was answered
    # Edit first: "kept and paused when somebody did".
    kept = body_of(app, STOPPED)
    assert kept is not None and (kept["query"], kept["status"]) == (EDIT["query"], "paused")
    assert (result["removed"], result["kept_modified"], result["errors"]) == ([], [STOPPED], [])


def test_an_upgrade_with_force_replaces_the_edit_and_says_so(app, root, other):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    engineer = just_before(app.store, "update", DELETED, edit(other, DELETED))

    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root, force=True)

    assert "error" not in engineer, engineer
    body = body_of(app, DELETED)                    # `force` is what replaces an edit
    assert (body["query"], body["severity"]) == (SHIPPED_QUERY, "critical")
    assert result["forced"] is True and result["updated"] == [DELETED]


# -- a status ---------------------------------------------------------------------------


def test_a_rule_paused_while_the_upgrade_runs_is_not_made_active_again(app, root, other):
    packs.install_pack(app.store, "demo", status="active", root=root)
    ship(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    reviewer = just_before(app.store, "update", DELETED, status(other, DELETED, "paused"))

    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)

    assert "error" not in reviewer, reviewer
    body = body_of(app, DELETED)            # "rules that exist keep theirs": paused, upgraded
    assert (body["status"], body["severity"]) == ("paused", "critical")
    assert result["updated"] == [DELETED] and result["errors"] == []


def test_a_rule_promoted_while_an_author_upgrades_goes_to_staging_and_is_named(app, root,
                                                                               other):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    reviewer = just_before(app.store, "update", DELETED, status(other, DELETED, "active"))

    result = packs.install_pack(app.store, "demo", actor="usr_author", root=root,
                                can_promote=False)

    assert "error" not in reviewer, reviewer
    # What it detects was replaced by a caller who may not promote: staging, as when the
    # rule is edited by hand, and the answer says which rule.
    body = body_of(app, DELETED)
    assert (body["status"], body["severity"]) == ("staging", "critical")
    assert result["demoted"] == [DELETED] and result["updated"] == [DELETED]


def test_an_author_does_not_delete_a_dropped_rule_that_was_promoted_meanwhile(
        app, root, other, monkeypatch):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted")], version=2)                # the pack drops `stopped`
    reviewer = just_before_the_dropped_rules_go(monkeypatch, status(other, STOPPED, "active"))

    result = packs.install_pack(app.store, "demo", actor="usr_author", root=root,
                                can_promote=False)

    assert "error" not in reviewer, reviewer
    # "Deleting a rule that is not in staging ... need rules:promote ... Without it such a
    # rule is left untouched and listed under needs_promote."
    assert body_of(app, STOPPED)["status"] == "active"
    assert (result["removed"], result["needs_promote"]) == ([], [STOPPED])
    assert STOPPED in app.store.get("rule_packs", "demo").body["rules"]


def test_a_rule_deleted_while_the_upgrade_runs_is_installed_again(app, root, other):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    engineer = just_before(app.store, "update", DELETED,
                           lambda: other.delete("rules", DELETED, actor="usr_engineer"))

    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)

    assert "error" not in engineer, engineer
    # Deleted first, upgraded second: the pack ships the rule, so it is there again.
    body = body_of(app, DELETED)
    assert (body["status"], body["severity"]) == ("staging", "critical")
    assert result["created"] == [DELETED] and result["errors"] == []


# -- one status for the whole pack -------------------------------------------------------


def test_pausing_a_pack_does_not_pause_a_rule_that_was_promoted_meanwhile(app, root, other):
    packs.install_pack(app.store, "demo", root=root)                # both in staging
    reviewer = just_before(app.store, "patch", DELETED, status(other, DELETED, "active"))

    result = packs.set_pack_status(app.store, "demo", "paused", actor="usr_author",
                                   can_promote=False, root=root)

    assert "error" not in reviewer, reviewer
    # "Pausing a pack that has an active rule needs the permission rules:promote."
    assert body_of(app, DELETED)["status"] == "active"
    assert body_of(app, STOPPED)["status"] == "paused"
    assert result["changed"] == [STOPPED]
    assert [entry["id"] for entry in result["errors"]] == [DELETED]
    assert "rules:promote" in result["errors"][0]["message"]


def test_a_reviewer_who_pauses_a_pack_pauses_the_rule_promoted_meanwhile_too(app, root, other):
    packs.install_pack(app.store, "demo", root=root)
    reviewer = just_before(app.store, "patch", DELETED, status(other, DELETED, "active"))

    result = packs.set_pack_status(app.store, "demo", "paused", actor="usr_reviewer",
                                   can_promote=True, root=root)

    assert "error" not in reviewer, reviewer
    assert body_of(app, DELETED)["status"] == body_of(app, STOPPED)["status"] == "paused"
    assert (result["changed"], result["errors"]) == ([DELETED, STOPPED], [])


# -- nothing happens at the same moment --------------------------------------------------


def test_an_upgrade_that_nothing_interrupts_does_what_it_did_before(app, root):
    first = packs.install_pack(app.store, "demo", root=root)
    assert first["created"] == [DELETED, STOPPED]
    app.store.patch("rules", STOPPED, EDIT, actor="usr_engineer")
    ship(root, [rule("deleted", severity="critical"), rule("stopped", severity="low")],
         version=2)
    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)
    assert (result["updated"], result["changed"], result["unchanged"]) \
        == ([DELETED], [STOPPED], [])
    assert packs.install_pack(app.store, "demo", root=root)["unchanged"] == [DELETED]
    ship(root, [rule("deleted", severity="critical")], version=3)
    result = packs.install_pack(app.store, "demo", actor="usr_admin", root=root)
    assert (result["removed"], result["kept_modified"]) == ([], [STOPPED])
    assert body_of(app, STOPPED)["status"] == "paused"
