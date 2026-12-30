"""A pack install, and at the same moment: something is hung on a rule the pack dropped,
or the same pack is installed a second time.

`trailgrep.rulepacks.packs` promises that a rule the pack no longer ships is "deleted
when nobody edited it (`removed`), kept and paused when somebody did (`kept_modified`)",
where edited also means "it has an exception or an override". And the pack record keeps
"a digest of every rule as it was installed", from which the next install tells a rule
that was edited here from one that only is behind.

In each test the other request runs on a thread of its own, from start to finish, at a
fixed place of the install: nothing depends on timing. The tests on the store run
twice: with the other request in the same server process, and in a process of its own
(a `Store` and a `DetectState` of its own on the shared files).
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_rulepacks_packs import rule, write_pack  # noqa: E402
from test_rulepacks_upgrade import Env  # noqa: E402
from test_rulepacks_upgrade_race import just_before_the_dropped_rules_go  # noqa: E402

from trailgrep.api.http import ApiError  # noqa: E402
from trailgrep.detect.rulebook import RuleBook  # noqa: E402
from trailgrep.detect.state import DetectState  # noqa: E402
from trailgrep.rulepacks import packs  # noqa: E402
from trailgrep.store import Store  # noqa: E402
from trailgrep.store.errors import BusyError  # noqa: E402

DELETED, STOPPED, CREATED = "demo.trail.deleted", "demo.trail.stopped", "demo.trail.created"
EDIT = {"query": "_type=aws:cloudtrail eventName=StopLogging tuned=1"}
EXCEPTION = {"filter": "awsRegion=eu-west-1", "reason": "Planned work in that region."}
REVIEWER = "usr_reviewer_with_promote"
KEY = "test-key-not-real-0123456789abcdef"
#: How long a writer waits for another one in these tests. Where a test lets a request
#: arrive while the install holds the store, that request gives up after this long;
#: nothing else ever waits.
WAIT = 0.2


def ship(root, rules, version=1):
    write_pack(root, rules, version=version)
    packs._CACHE.clear()
    return root


@pytest.fixture
def root(tmp_path):
    return ship(str(tmp_path / "rules"), [rule("deleted"), rule("stopped")])


class Side(object):
    """What one server process has: its store, its detect state and its rulebook."""

    def __init__(self, store, state):
        self.store = store
        self.state = state
        self.book = RuleBook(store, state=state)


@pytest.fixture(params=["one process", "two processes"])
def sides(request, tmp_path):
    """`(first, second)`: the side that installs, and the side of the other request."""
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


def when(store, method, matches, request):
    """The first time the calling thread calls `store.<method>` with arguments that
    `matches(args, kwargs)` takes, run `request` on another thread, from start to
    finish, and only then make the call."""
    done = {}
    install_thread = threading.current_thread()
    real = getattr(store, method)

    def wrapped(*args, **kwargs):
        if not done and threading.current_thread() is install_thread \
                and matches(args, kwargs):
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

    setattr(store, method, wrapped)
    return done


def the_rule(rule_id):
    return lambda args, kwargs: args[:2] == ("rules", rule_id)


def record_of(side):
    return side.store.get("rule_packs", "demo").body


def status_of(side, root):
    return {entry["id"]: entry for entry in packs.pack_status(side.store, root)}["demo"]


# -- something is hung on a rule that the upgrade is taking out --------------------------


def test_an_exception_is_not_deleted_with_the_dropped_rule_it_was_just_added_to(sides, root):
    first, second = sides
    packs.install_pack(first.store, "demo", root=root)
    ship(root, [rule("deleted")], version=2)                # the pack drops `stopped`
    author = when(first.store, "delete", the_rule(STOPPED), lambda: second.book.add_exception(
        STOPPED, EXCEPTION, REVIEWER, can_promote=True))

    result = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)

    gone = first.store.find("rules", STOPPED) is None
    assert not ("error" not in author and gone), (
        "the exception was added and answered, and the upgrade then deleted the rule it "
        "is on as a rule nobody edited: removed=%r, exceptions left behind: %d"
        % (result["removed"], len(first.store.list_all("rule_exceptions"))))
    # The upgrade came first: the request waited for it, and now there is no such rule.
    assert isinstance(author["error"], BusyError), author
    assert gone and result["removed"] == [STOPPED] and result["errors"] == []
    with pytest.raises(ApiError) as refused:
        second.book.add_exception(STOPPED, EXCEPTION, REVIEWER, can_promote=True)
    assert refused.value.status == 404
    assert second.store.list_all("rule_exceptions") == []


def test_an_exception_added_just_before_the_rule_is_taken_out_keeps_it(sides, root,
                                                                       monkeypatch):
    first, second = sides
    packs.install_pack(first.store, "demo", root=root)
    ship(root, [rule("deleted")], version=2)
    author = just_before_the_dropped_rules_go(monkeypatch, lambda: second.book.add_exception(
        STOPPED, EXCEPTION, REVIEWER, can_promote=True))

    result = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)

    assert "error" not in author, author
    assert first.store.find("rules", STOPPED).body["status"] == "paused"
    assert (result["removed"], result["kept_modified"]) == ([], [STOPPED])
    assert len(first.store.list_all("rule_exceptions")) == 1


def test_an_override_set_while_the_pack_is_upgraded_keeps_the_dropped_rule(tmp_path,
                                                                           monkeypatch):
    """Through the routes: the override is in the detect state, not in the rule."""
    env = Env(tmp_path)
    env.call("POST", "/v1/rule-packs/demo/install")
    ship(env.root, [rule("deleted")])                       # drops `stopped` and `created`
    author = just_before_the_dropped_rules_go(monkeypatch, lambda: env.call(
        "PUT", "/v1/rules/%s/overrides" % CREATED, {"severity": "low"}))

    done = env.call("POST", "/v1/rule-packs/demo/install")

    assert "error" not in author, author
    assert author["saved"]["overrides"]["severity"] == "low"        # the author was answered
    assert (done["removed"], done["kept_modified"]) == ([STOPPED], [CREATED]), (
        "the override was set and answered, and the upgrade then deleted the rule it is "
        "on as a rule nobody tuned: removed=%r" % (done["removed"],))
    assert env.call("GET", "/v1/rules/%s" % CREATED)["status"] == "paused"
    assert env.service.state.override(CREATED)["severity"] == "low"


# -- the same pack is installed twice at the same moment ---------------------------------


def test_two_first_installs_at_once_are_both_answered(sides, root):
    first, second = sides
    other = when(first.store, "create", lambda args, kwargs: kwargs.get("id") == DELETED,
                 lambda: packs.install_pack(second.store, "demo", actor="usr_other", root=root))

    result = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)

    assert "error" not in other, other
    assert other["saved"]["created"] == [DELETED, STOPPED]
    # This one found the rules there: it created nothing, and it says so.
    assert result["status"] == "installed" and result["errors"] == []
    assert (result["created"], result["unchanged"]) == ([], [DELETED, STOPPED])
    record = record_of(first)
    assert record["rules"] == [DELETED, STOPPED] and sorted(record["hashes"]) == record["rules"]
    assert status_of(second, root)["update_available"] is False


def test_an_install_that_another_one_overtook_writes_the_record_from_what_is_stored(sides,
                                                                                    root):
    first, second = sides
    packs.install_pack(first.store, "demo", root=root)
    first.store.patch("rules", STOPPED, EDIT, actor="usr_engineer")         # edited here
    ship(root, [rule("deleted", severity="critical"), rule("stopped", severity="low")],
         version=2)
    # A forced install of the same pack, from start to finish, when this one has gone
    # through the rules and is about to write the pack record.
    other = when(first.store, "update", lambda args, kwargs: args[0] == "rule_packs",
                 lambda: packs.install_pack(second.store, "demo", actor="usr_other",
                                            root=root, force=True))

    result = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)

    assert "error" not in other, other
    assert other["saved"]["updated"] == [STOPPED]           # `force` replaced the edit
    # What this install did, and how the rules are now: it replaced one rule, and the
    # other is the shipped rule, not an edit that was kept.
    assert (result["updated"], result["changed"], result["unchanged"]) \
        == ([DELETED], [], [STOPPED])
    assert record_of(first)["changed"] == [] and result["previous_version"] == "1"
    assert status_of(first, root)["update_available"] is False
    # The pack moves on. The rule that the forced install replaced is upgraded like any
    # rule nobody edited; it is not taken for an edit and left behind.
    ship(root, [rule("deleted", severity="critical"), rule("stopped", severity="medium")],
         version=3)
    later = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)
    assert (later["updated"], later["changed"]) == ([STOPPED], []), (
        "a rule nobody edited is reported as edited here and is no longer upgraded: the "
        "pack record of the overtaken install said changed=%r" % (later["changed"],))
    assert first.store.get("rules", STOPPED).body["severity"] == "medium"


def test_an_overtaken_install_still_says_what_it_took_out(sides, root):
    first, second = sides
    packs.install_pack(first.store, "demo", root=root)
    ship(root, [rule("deleted", severity="critical")], version=2)   # drops `stopped`
    other = when(first.store, "update", lambda args, kwargs: args[0] == "rule_packs",
                 lambda: packs.install_pack(second.store, "demo", actor="usr_other", root=root))

    result = packs.install_pack(first.store, "demo", actor="usr_admin", root=root)

    assert "error" not in other, other
    assert (other["saved"]["updated"], other["saved"]["removed"]) == ([], [])
    assert (result["updated"], result["removed"], result["unchanged"]) \
        == ([DELETED], [STOPPED], [])
    record = record_of(first)
    assert (record["rules"], record["removed"], record["version"]) == ([DELETED], [STOPPED], "2")
    assert status_of(second, root)["update_available"] is False


# -- nothing happens at the same moment --------------------------------------------------


def test_an_install_that_nothing_interrupts_does_what_it_did_before(sides, root):
    first, _ = sides
    assert packs.install_pack(first.store, "demo", root=root)["created"] == [DELETED, STOPPED]
    first.store.create("rule_exceptions", dict(EXCEPTION, rule_id=STOPPED, author="alice"))
    ship(root, [rule("created")], version=2)
    result = packs.install_pack(first.store, "demo", root=root, tuned=[DELETED])
    assert (result["created"], result["removed"]) == ([CREATED], [])
    assert result["kept_modified"] == [DELETED, STOPPED]             # tuned, and excepted
    assert result["previous_version"] == "1" and result["status"] == "installed"
    again = packs.install_pack(first.store, "demo", root=root)
    assert again["unchanged"] == [CREATED] and record_of(first)["kept_modified"] \
        == [DELETED, STOPPED]
