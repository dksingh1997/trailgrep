"""Two writers on one case at the same moment: what either of them stored is kept.

A case is one record, and several writers change it at once: the detection service
linking alerts, two analysts, a playbook, a tool adding a note. Each change reads the
case, changes the copy and writes the copy back whole. So it holds the store's write
lock from the read to the write; without it the writer that stores last puts back what
it read, and the other's change is gone without an error.

Every test stops the first writer when it has read the case and not yet written it,
starts the second, and lets the first go on when the second has finished or has found
the write lock taken. Nothing sleeps. Each test runs twice: with two threads on one
store (two requests in one server process) and with two stores on one database file
(two server processes on one data directory).
"""

import threading

import pytest

from trailgrep.cases import CaseConflict, CaseManager
from trailgrep.store import Store
from trailgrep.store.errors import BusyError, VersionConflictError

START = 1797854400.0   # 2026-12-21T12:00:00Z
WAIT = 30              # seconds until a stuck test gives up; a good run waits for none


def hold_first_after_its_read(store, kind):
    """Stop the thread named `first` when it has read a record of `kind` for the first
    time: it holds a copy now and has written nothing. Returns (reached, go)."""
    reached, go = threading.Event(), threading.Event()
    real = store._need_row
    held = []

    def need_row(conn, spec, record_id):
        row = real(conn, spec, record_id)
        if spec.name == kind and not held and threading.current_thread().name == "first":
            held.append(True)
            reached.set()
            assert go.wait(WAIT), "the first writer was never let go"
        return row

    store._need_row = need_row
    return reached, go


def tell_when_second_waits(store, moved):
    """Set `moved` when the thread named `second` finds the write lock of `store` taken."""
    real = store._begin

    def begin(conn, wait):
        if not wait or threading.current_thread().name != "second":
            return real(conn, wait)
        try:
            return real(conn, False)
        except BusyError:
            moved.set()
        return real(conn, True)

    store._begin = begin


def race(first, second, first_store, second_store, kind="cases"):
    """Run `first` until it has read its record, then `second` until it has finished or
    waits for the write lock, then let `first` go on. Returns what each returned, or
    the error it raised: `{"first": ..., "second": ...}`."""
    reached, go = hold_first_after_its_read(first_store, kind)
    moved = threading.Event()
    tell_when_second_waits(second_store, moved)
    out = {}

    def run(name, call, done):
        try:
            out[name] = call()
        except Exception as err:  # noqa: BLE001 - the test looks at it
            out[name] = err
        finally:
            done.set()

    threads = [threading.Thread(target=run, args=("first", first, reached), name="first"),
               threading.Thread(target=run, args=("second", second, moved), name="second")]
    threads[0].start()
    assert reached.wait(WAIT), "the first writer never read its record"
    threads[1].start()
    assert moved.wait(WAIT), "the second writer neither finished nor waited"
    go.set()
    for thread in threads:
        thread.join(WAIT)
        assert not thread.is_alive(), "%s never finished" % thread.name
    return out


class World(object):
    def __init__(self, one, two):
        self.one, self.two = one, two
        self.first = CaseManager(one, now=lambda: START, services={})
        self.second = CaseManager(two, now=lambda: START, services={})

    def case(self, **more):
        return self.first.create(dict({"title": "Key created for deploy-bot"}, **more),
                                 actor="usr_ana")

    def alert(self, title="Key created"):
        return self.one.create("alerts", {"rule_id": "aws.iam.key", "title": title,
                                          "severity": "high",
                                          "time": "2026-12-21T11:00:00.000Z"})

    def race(self, first, second):
        out = race(first, second, self.one, self.two)
        return out["first"], out["second"]

    def body(self, case_id):
        return self.one.get("cases", case_id).body

    def kinds(self, case_id):
        return [entry["kind"] for entry in self.body(case_id)["activity"]]


@pytest.fixture(params=["two threads on one store", "two stores on one database file"])
def world(request, tmp_path):
    path = str(tmp_path / "trailgrep.db")
    one = Store(path, env={})
    two = one if request.param == "two threads on one store" else Store(path, env={})
    yield World(one, two)
    two.close()
    one.close()


def good(*results):
    for result in results:
        assert not isinstance(result, Exception), repr(result)


def test_a_note_added_while_the_case_is_resolved_is_kept(world):
    case = world.case()
    resolved, note = world.race(
        lambda: world.first.update(case.id, {"status": "resolved",
                                             "resolution": "Key revoked"}, actor="usr_ana"),
        lambda: world.second.add_note(case.id, "Seen from 198.51.100.7", actor="usr_ben"))
    good(resolved, note)
    body = world.body(case.id)
    assert body["status"] == "resolved" and body["resolution"] == "Key revoked"
    assert [item["text"] for item in body["notes"]] == ["Seen from 198.51.100.7"]
    assert world.kinds(case.id) == ["created", "status_changed"]


def test_an_alert_linked_while_the_case_is_assigned_is_kept(world):
    case, alert = world.case(), world.alert()
    assigned, linked = world.race(
        lambda: world.first.update(case.id, {"assignee": "ana"}, actor="usr_ana"),
        lambda: world.second.link_alerts(case.id, [alert.id], actor="detect"))
    good(assigned, linked)
    body = world.body(case.id)
    assert body["owner"] == "ana" and body["alerts"] == [alert.id]
    assert world.one.get("alerts", alert.id).body["case_id"] == case.id
    assert world.kinds(case.id) == ["created", "owner_changed", "alert_linked"]


def test_two_alerts_linked_at_the_same_moment_are_both_in_the_case(world):
    case, one, two = world.case(), world.alert("one"), world.alert("two")
    good(*world.race(
        lambda: world.first.link_alerts(case.id, [one.id], actor="detect"),
        lambda: world.second.link_alerts(case.id, [two.id], actor="usr_ben")))
    assert world.body(case.id)["alerts"] == [one.id, two.id]
    for alert in (one, two):
        assert world.one.get("alerts", alert.id).body["case_id"] == case.id
    assert world.kinds(case.id) == ["created", "alert_linked", "alert_linked"]


def test_an_alert_linked_while_another_is_unlinked_stays_linked(world):
    one, two = world.alert("one"), world.alert("two")
    case = world.case(alerts=[one.id])
    good(*world.race(
        lambda: world.first.unlink_alert(case.id, one.id, actor="usr_ana"),
        lambda: world.second.link_alerts(case.id, [two.id], actor="detect")))
    assert world.body(case.id)["alerts"] == [two.id]
    assert world.one.get("alerts", one.id).body.get("case_id") is None
    assert world.one.get("alerts", two.id).body["case_id"] == case.id


def test_an_alert_unlinked_while_the_case_is_reopened_stays_unlinked(world):
    alert = world.alert()
    case = world.case(alerts=[alert.id], status="resolved", resolution="Key revoked")
    good(*world.race(
        lambda: world.first.update(case.id, {"status": "open"}, actor="usr_ana"),
        lambda: world.second.unlink_alert(case.id, alert.id, actor="usr_ben")))
    body = world.body(case.id)
    assert body["status"] == "open" and "resolution" not in body and body["alerts"] == []
    assert world.one.get("alerts", alert.id).body.get("case_id") is None


def test_two_notes_written_at_the_same_moment_are_both_kept(world):
    case = world.case()
    good(*world.race(
        lambda: world.first.add_note(case.id, "Rotated the key.", actor="usr_ana"),
        lambda: world.second.add_note(case.id, "Asked the owner.", actor="usr_ben")))
    assert [item["text"] for item in world.body(case.id)["notes"]] == [
        "Rotated the key.", "Asked the owner."]


def test_a_task_ticked_while_a_note_is_edited_keeps_both(world):
    case = world.case()
    note = world.first.add_note(case.id, "Rotated the key.", actor="usr_ana")
    task = world.first.add_task(case.id, {"text": "Revoke the sessions"}, actor="usr_ana")
    good(*world.race(
        lambda: world.first.edit_note(case.id, note["id"], "Rotated both keys.",
                                      actor="usr_ana"),
        lambda: world.second.update_task(case.id, task["id"], {"done": True},
                                         actor="usr_ben")))
    body = world.body(case.id)
    assert body["notes"][0]["text"] == "Rotated both keys."
    assert [item["text"] for item in body["notes"][0]["history"]] == ["Rotated the key."]
    assert body["tasks"][0]["done"] is True and body["tasks"][0]["done_by"] == "usr_ben"


def test_a_pin_added_while_the_severity_is_raised_is_kept(world):
    case = world.case()
    good(*world.race(
        lambda: world.first.update(case.id, {"severity": "critical"}, actor="usr_ana"),
        lambda: world.second.add_pin(case.id, {"kind": "query", "query": "user=deploy-bot"},
                                     actor="usr_ben")))
    body = world.body(case.id)
    assert body["severity"] == "critical"
    assert [pin["query"] for pin in body["pins"]] == ["user=deploy-bot"]


def test_a_note_added_to_the_target_while_a_case_is_merged_into_it_is_kept(world):
    alert = world.alert()
    target = world.case()
    source = world.case(title="Second key", severity="high", alerts=[alert.id])
    world.first.add_note(source.id, "From the second case.", actor="usr_ana")
    merged, note = world.race(
        lambda: world.first.merge(target.id, source.id, actor="usr_ana"),
        lambda: world.second.add_note(target.id, "Written during the merge.",
                                      actor="usr_ben"))
    good(merged, note)
    body = world.body(target.id)
    assert sorted(item["text"] for item in body["notes"]) == [
        "From the second case.", "Written during the merge."]
    assert body["alerts"] == [alert.id] and body["merged_from"] == [source.id]
    assert body["severity"] == "high"
    assert world.one.get("alerts", alert.id).body["case_id"] == target.id
    gone = world.body(source.id)
    assert gone["merged_into"] == target.id and gone["alerts"] == []


def test_an_alert_linked_to_the_source_while_it_is_merged_moves_with_it_or_is_refused(world):
    """The second writer links an alert to the case that is being merged away. It waits
    for the merge. The alert must not end up in a case that points elsewhere while the
    alert says it belongs to it and the target knows nothing: either it is linked to
    the pointer case as the store has it now, with the alert saying the same, or the
    link was refused."""
    alert = world.alert()
    target, source = world.case(), world.case(title="Second key")
    merged, linked = world.race(
        lambda: world.first.merge(target.id, source.id, actor="usr_ana"),
        lambda: world.second.link_alerts(source.id, [alert.id], actor="detect"))
    good(merged)
    holder = world.one.get("alerts", alert.id).body.get("case_id")
    in_source = alert.id in world.body(source.id)["alerts"]
    in_target = alert.id in world.body(target.id)["alerts"]
    if isinstance(linked, Exception):
        assert holder is None and not in_source and not in_target
    else:
        assert (holder, in_source, in_target) in ((source.id, True, False),
                                                  (target.id, False, True))
    assert world.body(source.id)["merged_into"] == target.id


def test_two_status_changes_at_the_same_moment_are_both_in_the_history(world):
    case = world.case()
    good(*world.race(
        lambda: world.first.update(case.id, {"status": "resolved",
                                             "resolution": "Key revoked"}, actor="usr_ana"),
        lambda: world.second.update(case.id, {"status": "in_progress"}, actor="usr_ben")))
    body = world.body(case.id)
    changes = [entry["detail"] for entry in body["activity"]
               if entry["kind"] == "status_changed"]
    assert changes == [
        {"from": "open", "to": "resolved", "resolution": "Key revoked"},
        {"from": "resolved", "to": "in_progress", "previous_resolution": "Key revoked"}]
    assert body["status"] == "in_progress" and "resolution" not in body


def test_a_change_that_names_the_version_it_read_is_refused_after_another_change(world):
    case = world.case()
    resolved, late = world.race(
        lambda: world.first.update(case.id, {"status": "resolved",
                                             "resolution": "Key revoked"},
                                   actor="usr_ana", version=case.version),
        lambda: world.second.update(case.id, {"status": "in_progress", "severity": "low"},
                                    actor="usr_ben", version=case.version))
    good(resolved)
    assert isinstance(late, VersionConflictError) and late.status == 409
    body = world.body(case.id)
    assert body["status"] == "resolved" and body["severity"] == "medium"
    assert world.kinds(case.id) == ["created", "status_changed"]


def test_a_case_deleted_while_a_note_is_written_ends_deleted_and_its_alert_is_free(world):
    alert = world.alert()
    case = world.case(alerts=[alert.id])
    noted, deleted = world.race(
        lambda: world.first.add_note(case.id, "Rotated the key.", actor="usr_ana"),
        lambda: world.second.delete(case.id, actor="usr_ben"))
    good(noted, deleted)
    assert world.one.find("cases", case.id) is None
    assert world.one.get("alerts", alert.id).body.get("case_id") is None


def holders(world, alert_id):
    """(the case the alert names, the cases that list it)."""
    listing = world.one.list("cases", {"alerts": {"contains": alert_id}}).items
    return (world.one.get("alerts", alert_id).body.get("case_id"),
            [record.id for record in listing])


def test_an_alert_put_in_one_case_from_its_side_and_in_another_from_the_case_is_in_one(world):
    """The alert's side (`case_id` on the alert) and the case's side at the same moment:
    one of them wins, the other is refused, and the alert and the cases say the same."""
    alert = world.alert()
    one, two = world.case(), world.case(title="Second key")
    moved, linked = world.race(
        lambda: world.first.move_alert(alert.id, one.id, actor="usr_ana"),
        lambda: world.second.link_alerts(two.id, [alert.id], actor="detect"))
    good(moved)
    assert isinstance(linked, CaseConflict) and linked.status == 409
    assert holders(world, alert.id) == (one.id, [one.id])


def test_an_alert_put_in_one_case_from_the_case_and_in_another_from_its_side_is_in_one(world):
    alert = world.alert()
    one, two = world.case(), world.case(title="Second key")
    linked, moved = world.race(
        lambda: world.first.link_alerts(one.id, [alert.id], actor="detect"),
        lambda: world.second.move_alert(alert.id, two.id, actor="usr_ben"))
    good(linked)
    assert isinstance(moved, CaseConflict) and moved.status == 409
    assert holders(world, alert.id) == (one.id, [one.id])


def test_an_alert_taken_out_from_its_side_while_another_case_takes_it_ends_in_that_case(world):
    alert = world.alert()
    one = world.case(alerts=[alert.id])
    two = world.case(title="Second key")
    good(*world.race(
        lambda: world.first.move_alert(alert.id, None, actor="usr_ana"),
        lambda: world.second.link_alerts(two.id, [alert.id], actor="usr_ben")))
    assert holders(world, alert.id) == (two.id, [two.id])
    assert world.kinds(one.id)[-1] == "alert_unlinked"
