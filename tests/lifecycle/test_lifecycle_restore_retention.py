"""What the lifecycle service removes in its first round after a restore, without a hold
in play: nothing that the restored store alone asks for.

"A shorter period deletes data, so it needs `confirm`", "On no engine is an event
removed before its period is over" (docs/site/admin/data-lifecycle.md), and "Once a
deletion is `applied` it is over: events that are ingested again later are new events"
(`trailgrep.lifecycle.deletions`). The restored `trailgrep.db` holds the period and the
deletions as they were when the backup was written; the engine holds the events as they
were when the server stopped. So after a restore the period of the engine stays in
force where it is the longer one, and a deletion that was pending in the backup waits
for an administrator.

A whole server on a temp data directory with the built-in engine; no socket.
"""

from trailgrep.engine import EngineError

from lifecycle_restore_testlib import (DANA, DAY, DELETIONS, Caller, Clock, audited,
                                       backfill, backup, cli, count, health_kinds, index_of,
                                       ok, open_parts, refused, restore, server_with_events,
                                       shown, start, tick)

MINE = {"holds", "retention", "deletions"}


def longer(caller):
    """An administrator decides to keep the index for a year. No `confirm` is needed:
    a longer period removes nothing."""
    answer = ok(caller.patch("/v1/indexes/main", {"retention_days": 365}))
    assert answer["retention_days"] == 365 and answer["retention_engine_days"] == 365
    assert answer["retention_applied"] is True


def made_longer_then_restored(tmp_path, logs=None):
    """The index was kept for 30 days when the backup was written and for 365 since.
    The old events are 31 days old. Returns `(app, caller, clock, restore's words)`."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    longer(caller)
    clock.advance(2 * DAY)
    tick(app)
    assert count(app) == 15           # inside the 365 days
    app.close()
    said = restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock, logs)
    return app, Caller(app), clock, said


def deleted_then_restored(tmp_path, events=7, logs=None):
    """A deletion of dana's events was asked for a moment before the backup, which
    holds it as `pending`, and was `applied` a minute later. `events` of dana came in
    again afterwards. Returns `(app, caller, clock, restore's words)`."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    assert ok(caller.post(DELETIONS, dict(DANA, dry_run=True)))["count"] == 10
    made = ok(caller.post(DELETIONS, dict(DANA, reason="Erasure request ER-88", confirm=10)))
    assert made["state"] == "pending"
    backup(data, tmp_path / "night.tar.gz")           # before the once-a-minute check
    clock.advance(60)
    assert tick(app)["deletions"]["applied"] == 1
    assert ok(caller.get(DELETIONS))["items"][0]["state"] == "applied"
    assert count(app) == 5
    if events:
        backfill(app, clock, events)
    clock.advance(3600)
    tick(app)
    assert count(app) == 5 + events   # a finished deletion is over
    app.close()
    said = restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock, logs)
    return app, Caller(app), clock, said


def test_events_inside_the_retention_period_in_force_are_not_removed_after_a_restore(tmp_path):
    """An administrator set 365 days after the backup (200, applied), and the engine
    has kept everything since. The restored record asks for 30 days. Nobody sent
    `confirm`, so the 365 days stay in force and nothing is removed."""
    logs = []
    app, caller, clock, said = made_longer_then_restored(tmp_path, logs)
    try:
        assert index_of(caller)["retention_days"] == 30          # the restored record
        round_ = tick(app)
        assert count(app) == 15, (round_, said, logs)
        assert round_["retention"]["kept"] == ["main"] and not round_["expiry"]
        now = index_of(caller)
        assert now["retention_days"] == 365 and now["retention_engine_days"] == 365
        assert now["retention_applied"] is True
        assert now["retention_restored"]["days"] == 30
        assert now["retention_restored"]["engine_days"] == 365
        assert now["retention_restored"]["backup"] == "night.tar.gz"
        assert "retention_restored" in health_kinds(app) and not MINE & set(open_parts(app))
        assert any("The backup asked for 30 days: that was not applied" in line
                   for line in logs)
        clock.advance(2 * DAY)                    # and in every later round
        assert not tick(app)["expiry"] and count(app) == 15
    finally:
        app.close()


def test_a_deletion_that_was_over_is_not_run_again_after_a_restore(tmp_path):
    """The restored store holds the finished deletion as pending again. Its delete
    request is not sent a second time: the events that match now came in afterwards."""
    logs = []
    app, caller, clock, said = deleted_then_restored(tmp_path, logs=logs)
    try:
        round_ = tick(app)
        listed = ok(caller.get(DELETIONS))["items"]
        assert count(app) == 12, (round_, listed, said, logs)
        assert round_["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
        assert listed[0]["state"] == "pending" and listed[0]["would_remove"] == 7
        assert listed[0]["restored"]["backup"] == "night.tar.gz"
        assert "not sent again by itself. It would remove 7 events" in listed[0]["note"]
        assert "deletion_waiting" in health_kinds(app) and not MINE & set(open_parts(app))
        assert "1 deletion the backup holds as pending is not sent again" in said
        assert any("1 deletion that was pending in the backup waits" in line for line in logs)
        for _ in range(3):                        # nor in any later round
            clock.advance(3600)
            assert tick(app)["deletions"]["pending"] == 1 and count(app) == 12
    finally:
        app.close()


def test_control_without_a_restore_the_longer_period_and_the_finished_deletion_stand(tmp_path):
    """The same steps without the restore: the server is stopped and started again on
    its own databases. The period stays 365 days, the deletion stays `applied`, and
    the first round removes nothing."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    ok(caller.post(DELETIONS, dict(DANA, reason="Erasure request ER-88", confirm=10)))
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(60)
    assert tick(app)["deletions"]["applied"] == 1
    backfill(app, clock)
    longer(caller)
    clock.advance(2 * DAY)
    tick(app)
    assert count(app) == 12
    app.close()

    app = start(data, clock)
    try:
        round_ = tick(app)
        assert index_of(Caller(app))["retention_days"] == 365
        assert count(app) == 12, round_
    finally:
        app.close()


def test_control_a_period_that_is_in_the_backup_is_kept_by_the_restore(tmp_path):
    """The same steps with the backup written after the change: the restore brings the
    365 days back with the record and nothing is removed, kept or shown."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    longer(caller)
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(2 * DAY)
    tick(app)
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        round_ = tick(app)
        found = index_of(Caller(app))
        assert found["retention_days"] == 365 and "retention_restored" not in found
        assert count(app) == 15 and "kept" not in round_["retention"], round_
        assert "retention_restored" not in health_kinds(app)
    finally:
        app.close()


def test_the_shorter_period_of_the_backup_is_set_with_confirm_like_any_other(tmp_path):
    """Who wants the 30 days of the backup back says so as for any shorter period:
    without `confirm` nothing changes, with it the period is set, the events go at
    the next expiry and the index no longer says what the backup asked for."""
    app, caller, clock, _ = made_longer_then_restored(tmp_path)
    try:
        tick(app)
        refused(caller.patch("/v1/indexes/main", {"retention_days": 30}),
                400, "confirm_required")
        assert count(app) == 15 and index_of(caller)["retention_days"] == 365
        set_ = ok(caller.patch("/v1/indexes/main", {"retention_days": 30,
                                                    "confirm": "main"}))
        assert set_["retention_days"] == 30 and "retention_restored" not in set_
        assert "retention_restored" not in health_kinds(app)
        clock.advance(3600)
        assert tick(app)["expiry"] == {"main": 10} and count(app) == 5
    finally:
        app.close()


def test_a_period_that_was_taken_off_since_the_backup_stays_off(tmp_path):
    """The index was to be kept for ever since the backup: the engine holds no period,
    and the 30 days of the restored record are not put back."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    ok(caller.patch("/v1/indexes/main", {"retention_days": None}))
    clock.advance(2 * DAY)
    app.close()
    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        round_ = tick(app)
        found = index_of(Caller(app))
        assert count(app) == 15 and round_["retention"]["kept"] == ["main"], round_
        assert found["retention_days"] is None and found["retention_engine_days"] is None
        assert found["retention_restored"]["days"] == 30
    finally:
        app.close()


def test_a_period_the_backup_asks_longer_for_goes_to_the_engine(tmp_path):
    """The other way round: the period was cut from 365 to 30 days since the backup,
    with `confirm`, and the old events went. The restored record asks for 365 days,
    which removes nothing: it is pushed as a change that had not reached the engine."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    longer(caller)
    backup(data, tmp_path / "night.tar.gz")
    ok(caller.patch("/v1/indexes/main", {"retention_days": 30, "confirm": "main"}))
    clock.advance(2 * DAY)
    assert tick(app)["expiry"] == {"main": 10}
    app.close()
    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        round_ = tick(app)
        found = index_of(Caller(app))
        assert count(app) == 5 and "kept" not in round_["retention"], round_
        assert round_["retention"]["changed"] == ["main"]
        assert found["retention_engine_days"] == 365 and "retention_restored" not in found
    finally:
        app.close()


def test_an_index_made_again_since_the_backup_keeps_the_period_it_was_made_with(tmp_path):
    """The index of the backup was deleted and made again under its name, for a year.
    The restored record is of the index that is gone, and its 30 days are not applied
    to the events of the new one."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    ok(caller.delete("/v1/indexes/main"))
    ok(caller.post("/v1/indexes", {"name": "main", "retention_days": 365}))
    backfill(app, clock, 4)
    clock.advance(11 * DAY)                       # they are 31 days old now
    app.close()
    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        round_ = tick(app)
        assert count(app) == 4 and round_["retention"]["kept"] == ["main"], round_
        assert index_of(Caller(app))["retention_days"] == 365
    finally:
        app.close()


def test_while_the_engine_cannot_say_its_period_nothing_is_pushed_or_removed(tmp_path):
    """The engine cannot say which period it holds for the index. Then it is not known
    whether the restored record would cut it back: no period is pushed and no old
    event is removed, the note stays open, and the next round tries again."""
    app, caller, clock, _ = made_longer_then_restored(tmp_path)
    try:
        real = app.engine.retention

        def silent(name):
            raise EngineError("the settings could not be read", status=503)

        app.engine.retention = silent
        round_ = tick(app)
        assert round_["retention"] is None and round_["expiry"] is None, round_
        assert count(app) == 15 and "retention" in open_parts(app)
        assert "restore_unsettled" in health_kinds(app)
        app.engine.retention = real
        assert real("main") == 365
        clock.advance(60)
        assert tick(app)["retention"]["kept"] == ["main"] and count(app) == 15
        assert "retention" not in open_parts(app)
    finally:
        app.close()


def test_a_waiting_deletion_is_sent_when_an_administrator_asks_for_it_again(tmp_path):
    """The administrator looks at what the deletion would remove now and asks for it
    again with that count: then its delete request goes, as any other's."""
    app, caller, clock, _ = deleted_then_restored(tmp_path)
    try:
        tick(app)
        seen = audited(app)
        waiting = ok(caller.get(DELETIONS))["items"][0]
        assert shown(caller, "user.name=dana") == 0           # hidden, as it was
        look = ok(caller.post(DELETIONS, {"again": waiting["id"], "dry_run": True}))
        assert look["count"] == 7 and look["dry_run"] is True
        assert look["deletion_id"] == waiting["id"] and look["waiting_since"]
        refused(caller.post(DELETIONS, {"again": waiting["id"], "confirm": 10,
                                        "reason": "ER-88 again"}), 409, "confirm_mismatch")
        refused(caller.post(DELETIONS, {"again": waiting["id"], "confirm": 7}),
                400, "reason")
        refused(caller.post(DELETIONS, {"again": waiting["id"], "confirm": 7,
                                        "reason": "ER-88 again", "query": "user.name=lee"}),
                400, "query")
        refused(caller.post(DELETIONS, {"again": "del_none", "dry_run": True}),
                404, "not_found")
        assert count(app) == 12 and tick(app)["deletions"]["pending"] == 1
        sent = ok(caller.post(DELETIONS, {"again": waiting["id"], "confirm": 7,
                                          "reason": "ER-88 again"}), 201)
        assert sent["state"] == "pending" and not sent.get("restored")
        assert sent["again"]["reason"] == "ER-88 again" and sent["note"] is None
        assert count(app) == 12                   # the next check sends it
        assert [action for action, _ in seen][-1] == "events.delete_again"
        assert seen[-1][1]["count"] == 7 and seen[-1][1]["deletion_id"] == waiting["id"]
        refused(caller.post(DELETIONS, {"again": waiting["id"], "confirm": 7,
                                        "reason": "twice"}), 409, "not_waiting")
        clock.advance(60)
        tick(app)
        clock.advance(60)
        tick(app)
        assert count(app) == 5
        assert ok(caller.get(DELETIONS))["items"][0]["state"] == "applied"
        assert "deletion_waiting" not in health_kinds(app)
    finally:
        app.close()


def test_a_waiting_deletion_is_ended_with_keep_and_its_events_are_shown_again(tmp_path):
    """The administrator knows that the deletion was finished before the restore:
    `keep` ends it without a delete request, and the events that came in since are
    shown again."""
    app, caller, clock, _ = deleted_then_restored(tmp_path)
    try:
        tick(app)
        seen = audited(app)
        waiting = ok(caller.get(DELETIONS))["items"][0]
        refused(caller.post(DELETIONS, {"again": waiting["id"], "keep": "yes",
                                        "reason": "done before"}), 400, "keep")
        refused(caller.post(DELETIONS, {"keep": True, "reason": "done before"}),
                400, "again")
        ended = ok(caller.post(DELETIONS, {"again": waiting["id"], "keep": True,
                                           "reason": "It was applied before the restore"}),
                   201)
        assert ended["state"] == "failed" and "without a delete request" in ended["note"]
        assert ended["kept"]["reason"] == "It was applied before the restore"
        assert [action for action, _ in seen] == ["events.delete_kept"]
        assert shown(caller, "user.name=dana") == 7
        clock.advance(3600)
        assert tick(app)["deletions"] == {"applied": 0, "requeued": 0, "pending": 0}
        assert count(app) == 12 and "deletion_waiting" not in health_kinds(app)
    finally:
        app.close()


def test_a_waiting_deletion_ends_by_itself_when_nothing_matches_it(tmp_path):
    """No matching event came in since the deletion was finished. The restored store
    has it as pending again; a count finds nothing, which ends it and removes
    nothing."""
    app, caller, clock, said = deleted_then_restored(tmp_path, events=0)
    try:
        assert ok(caller.get(DELETIONS))["items"][0]["restored"]["at"]   # from the restore
        assert tick(app)["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
        ended = ok(caller.get(DELETIONS))["items"][0]
        assert ended["state"] == "applied" and "a count found none" in ended["note"]
        assert count(app) == 5
    finally:
        app.close()


def test_a_deletion_made_after_the_restore_is_sent_as_ever(tmp_path):
    """Only what the backup held as pending waits. A deletion an administrator makes
    on the restored server, before its first round or after, is sent at once."""
    app, caller, clock, _ = deleted_then_restored(tmp_path, events=0)
    try:
        lee = {"query": "user.name=lee", "start": "-2d"}
        assert ok(caller.post(DELETIONS, dict(lee, dry_run=True)))["count"] == 5
        made = ok(caller.post(DELETIONS, dict(lee, reason="ER-90", confirm=5)), 201)
        assert not made.get("restored") and count(app) == 0
        clock.advance(60)
        assert tick(app)["deletions"]["applied"] == 2
    finally:
        app.close()


def test_restore_and_its_check_say_what_happens_to_holds_periods_and_deletions(tmp_path):
    """`trailgrep restore --check` says it before anything is written, and the restore
    says it with the number of deletions that wait."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    app.close()
    code, out, err = cli("--data-dir", str(data), "restore", str(tmp_path / "night.tar.gz"),
                         "--check")
    assert code == 0, (out, err)
    for said in (out, restore(data, tmp_path / "night.tar.gz")):
        assert "removes no event on the word of this backup" in said
        assert "Legal holds: a hold that was placed after the backup is put back" in said
        assert "the engine's period stays in force" in said and "`confirm`" in said
        assert "Deletions: " in said and "`restore_unsettled`" in said
    assert "it waits for an administrator" in out
    assert "The backup holds no pending deletion." in said
