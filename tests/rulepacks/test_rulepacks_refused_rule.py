"""A pack rule that one upgrade could not write is upgraded by the next install.

An upgrade goes through the rules of the pack and writes each on its own; "one refused
rule must not stop the rest", so a rule the store refused at that moment (here: another
server process on the same data directory held the write lock for longer than the busy
timeout) is named under `errors` and the upgrade goes on. Nobody edited that rule. It
stays a pack rule that is behind: docs/site/detections/rule-packs.md says of
`outdated` "Rules the pack has changed since you installed it. The next install updates
them", and of `changed` "Rules you edited".
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_rulepacks_packs import rule, write_pack  # noqa: E402

from trailgrep.rulepacks import packs  # noqa: E402
from trailgrep.store import Store  # noqa: E402

KEY = "test-key-not-real-0123456789abcdef"
DELETED, STOPPED = "demo.trail.deleted", "demo.trail.stopped"
OLD_QUERY = "_type=aws:cloudtrail eventName=StopLogging"
FIXED_QUERY = "_type=aws:cloudtrail eventName=StopLogging not errorCode:* recipientAccountId=*"


def ship(root, rules, version):
    write_pack(root, rules, version=version)
    packs._CACHE.clear()
    return root


V1 = [rule("deleted"), rule("stopped", OLD_QUERY)]
V2 = [rule("deleted"), rule("stopped", FIXED_QUERY)]


@pytest.fixture
def root(tmp_path):
    return ship(str(tmp_path / "rules"), V1, 1)


@pytest.fixture
def stores(tmp_path):
    """`(store, other)`: the server that runs the upgrade (it waits 0.2 s for another
    writer instead of 10 s, so the test is quick), and a second server process on the
    same data directory."""
    path = str(tmp_path / "meta.db")
    store, other = Store(path, secret_key=KEY, busy_timeout=0.2), Store(path, secret_key=KEY)
    yield store, other
    store.close()
    other.close()


def while_another_process_writes(store, other, rule_id):
    """From right before the upgrade writes `rule_id` until that write is over, the
    other process is inside a write transaction of its own. Nothing is timed: the
    transaction is open before the write starts and ends after it returned or raised."""
    real = {"update": store.update, "patch": store.patch}
    held, release, seen = threading.Event(), threading.Event(), []

    def hold():
        with other.transaction():
            held.set()
            release.wait(60)

    def wrapped(method):
        def call(kind, record_id, *args, **kwargs):
            if kind != "rules" or record_id != rule_id or seen:
                return real[method](kind, record_id, *args, **kwargs)
            seen.append(method)
            holder = threading.Thread(target=hold, name="other server process")
            holder.start()
            assert held.wait(30)
            try:
                return real[method](kind, record_id, *args, **kwargs)
            finally:
                release.set()
                holder.join(30)
        return call

    store.update, store.patch = wrapped("update"), wrapped("patch")
    return seen


def status_of(store, root):
    return next(entry for entry in packs.pack_status(store, root) if entry["id"] == "demo")


def query_of(store, rule_id=STOPPED):
    return store.find("rules", rule_id).body["query"].strip()


def test_an_upgrade_replaces_the_rule_nobody_touched(root, stores):
    store, _ = stores
    packs.install_pack(store, "demo", root=root)
    ship(root, V2, 2)
    assert status_of(store, root)["outdated"] == [STOPPED]
    result = packs.install_pack(store, "demo", root=root)
    assert result["updated"] == [STOPPED] and result["errors"] == []
    assert query_of(store) == FIXED_QUERY and status_of(store, root)["changed"] == []


def test_a_rule_the_store_refused_once_is_upgraded_by_the_next_install(root, stores):
    store, other = stores
    packs.install_pack(store, "demo", root=root)
    ship(root, V2, 2)
    seen = while_another_process_writes(store, other, STOPPED)
    first = packs.install_pack(store, "demo", root=root)
    assert seen == ["update"]
    assert [entry["id"] for entry in first["errors"]] == [STOPPED], first
    assert "Try again in a moment" in first["errors"][0]["message"]
    assert query_of(store) == OLD_QUERY                             # not written

    listed = status_of(store, root)
    again = packs.install_pack(store, "demo", root=root)
    assert again["updated"] == [STOPPED] and query_of(store) == FIXED_QUERY, (
        "the upgrade named %s under errors; nobody edited the rule, and the install "
        "after it answered updated=%r changed=%r errors=%r and left the query of "
        "version 1 in place. Between the two the pack list said update_available=%r "
        "outdated=%r changed=%r"
        % (STOPPED, again["updated"], again["changed"], again["errors"],
           listed["update_available"], listed["outdated"], listed["changed"]))
    assert again["changed"] == [] and status_of(store, root)["update_available"] is False


def test_the_pack_list_does_not_call_the_refused_rule_edited_and_up_to_date(root, stores):
    store, other = stores
    packs.install_pack(store, "demo", root=root)
    ship(root, V2, 2)
    while_another_process_writes(store, other, STOPPED)
    first = packs.install_pack(store, "demo", root=root)
    assert [entry["id"] for entry in first["errors"]] == [STOPPED], first
    listed = status_of(store, root)
    assert listed["update_available"] and listed["outdated"] == [STOPPED] \
        and listed["changed"] == [], (
        "after an upgrade that could not write %s the pack list says "
        "update_available=%r outdated=%r changed=%r: the rule nobody edited is listed "
        "as edited here and nothing says that the shipped fix is not installed"
        % (STOPPED, listed["update_available"], listed["outdated"], listed["changed"]))
    assert STOPPED in store.get("rule_packs", "demo").body["rules"]


def test_a_refused_rule_that_was_edited_here_stays_an_edit(root, stores):
    """The other way round: the refused rule was edited before the upgrade. Its recorded
    digest is kept as it was, so it is still an edit, kept, after the next install."""
    store, other = stores
    packs.install_pack(store, "demo", root=root)
    store.patch("rules", STOPPED, {"query": OLD_QUERY + " tuned=1"}, actor="usr_engineer")
    ship(root, V2, 2)
    seen = while_another_process_writes(store, other, STOPPED)
    first = packs.install_pack(store, "demo", root=root, force=True)
    assert seen == ["update"] and [entry["id"] for entry in first["errors"]] == [STOPPED]
    again = packs.install_pack(store, "demo", root=root)
    assert (again["updated"], again["changed"]) == ([], [STOPPED])
    assert query_of(store) == OLD_QUERY + " tuned=1"


def test_a_refused_rule_is_still_turned_on_with_its_pack(root, stores):
    """The pack record keeps the rule: one status for the whole pack reaches it."""
    store, other = stores
    packs.install_pack(store, "demo", root=root)
    ship(root, V2, 2)
    while_another_process_writes(store, other, STOPPED)
    packs.install_pack(store, "demo", root=root)
    turned = packs.set_pack_status(store, "demo", "active", root=root)
    assert turned["changed"] == [DELETED, STOPPED]
    assert store.find("rules", STOPPED).body["status"] == "active"
