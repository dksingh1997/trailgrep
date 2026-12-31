"""A legal hold that was placed after the last backup, and a restore of that backup.

"Nothing ends a hold but a release" (docs/site/admin/data-lifecycle.md). The record of
a hold is in `trailgrep.db`, which a restore puts back as it was when the backup was
written; the events are in the engine, which a restore leaves as it is. So the hold is
kept a second time, as a mark with the index itself, and the server goes by the mark
where its store knows no hold: the first round of the lifecycle service after a
restore puts the hold back into the store before anything is removed, and whatever
removes events looks at the mark as well.

A whole server on a temp data directory with the built-in engine; no socket.
"""

import pytest

from trailgrep.engine import EngineError

from lifecycle_restore_testlib import (DANA, DAY, DELETIONS, HOLD, Caller, Clock, audited,
                                       backfill, backup, count, health_kinds, index_of, ok,
                                       open_parts, refused, restore, server_with_events,
                                       start, tick)


def held_then_restored(tmp_path, logs=None):
    """A server whose index `main` was put under legal hold after the nightly backup,
    stopped, restored from that backup and started again. The old events are past
    their 30 days. Returns `(app, caller, clock, what the restore said)`."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    held = ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
    assert held["legal_hold"]["on"] is True and "notes" not in held
    assert held["retention"] == {"days": 30, "engine_days": None, "applied": True}
    clock.advance(2 * DAY)
    tick(app)
    assert count(app) == 15           # the hold does what it says
    app.close()
    said = restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock, logs)
    return app, Caller(app), clock, said


def test_events_under_a_legal_hold_are_not_removed_after_a_restore(tmp_path):
    """The hold answered 200 and nobody released it. After `trailgrep restore` of last
    night's backup the restored record knows no hold and asks for 30 days; the first
    round puts the hold back from the mark of the index and removes nothing."""
    logs = []
    app, caller, clock, said = held_then_restored(tmp_path, logs)
    try:
        seen = audited(app)
        assert index_of(caller)["legal_hold"]["on"] is False     # the restored record
        assert "holds" in open_parts(app)
        round_ = tick(app)
        assert count(app) == 15, (round_, said, logs)
        assert round_["holds"]["recovered"] == ["main"] and not round_["expiry"]
        hold = index_of(caller)["legal_hold"]
        assert hold["on"] is True and hold["reason"] == HOLD["reason"]
        assert hold["reference"] == HOLD["reference"] and hold["by"] and hold["at"]
        events = [detail for action, detail in seen if action == "index.hold"]
        assert len(events) == 1 and events[0]["recovered"] is True
        assert events[0]["held_since"] == hold["at"] and events[0]["retention_days"] == 30
        assert "holds" not in open_parts(app)
        assert any("legal hold that the store did not know" in line for line in logs)
        # The hold stands for every later round, and is recovered once.
        clock.advance(2 * DAY)
        assert tick(app)["holds"]["recovered"] == [] and count(app) == 15
        assert len([1 for action, _ in seen if action == "index.hold"]) == 1
    finally:
        app.close()


def test_a_deletion_from_the_backup_removes_nothing_from_an_index_held_since(tmp_path):
    """A deletion was asked for a moment before the backup, which holds it as
    `pending`; the engine finished it and the server called it `applied`. Events of
    the same person that came in afterwards are new events, and the index was put
    under legal hold for them. The restored store has the deletion as pending again
    and no hold: nothing is sent."""
    data, clock, logs = tmp_path / "data", Clock(), []
    app, caller = server_with_events(data, clock)
    assert ok(caller.post(DELETIONS, dict(DANA, dry_run=True)))["count"] == 10
    made = ok(caller.post(DELETIONS, dict(DANA, reason="Erasure request ER-88", confirm=10)))
    assert made["state"] == "pending"
    backup(data, tmp_path / "night.tar.gz")           # before the once-a-minute check
    clock.advance(60)
    assert tick(app)["deletions"]["applied"] == 1 and count(app) == 5
    backfill(app, clock)
    clock.advance(60)
    tick(app)
    assert count(app) == 12           # a finished deletion is over
    ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
    clock.advance(3600)
    tick(app)
    assert count(app) == 12
    app.close()

    said = restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock, logs)
    caller = Caller(app)
    try:
        round_ = tick(app)
        listed = ok(caller.get(DELETIONS))["items"]
        assert count(app) == 12, (round_, listed, said, logs)
        assert listed[0]["state"] == "pending" and listed[0]["restored"]["at"]
        assert index_of(caller)["legal_hold"]["on"] is True
        # Asked for again, it is refused by the hold, and it stays refused later.
        refused(caller.post(DELETIONS, {"again": listed[0]["id"], "confirm": 7,
                                        "reason": "Erasure request ER-88"}),
                409, "legal_hold")
        clock.advance(2 * DAY)
        tick(app)
        assert count(app) == 12
    finally:
        app.close()


def test_control_without_a_restore_the_hold_keeps_the_events(tmp_path):
    """The same steps without the restore: the server is stopped and started again on
    its own databases, and nothing is removed."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    backup(data, tmp_path / "night.tar.gz")
    ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
    clock.advance(2 * DAY)
    tick(app)
    app.close()

    app = start(data, clock)
    try:
        round_ = tick(app)
        assert index_of(Caller(app))["legal_hold"]["on"] is True
        assert count(app) == 15, round_
    finally:
        app.close()


def test_control_a_hold_that_is_in_the_backup_holds_after_the_restore(tmp_path):
    """The same steps with the backup made after the hold: the restore brings the hold
    back with the record, and nothing is removed."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
    backup(data, tmp_path / "night.tar.gz")
    clock.advance(2 * DAY)
    tick(app)
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    try:
        round_ = tick(app)
        assert index_of(Caller(app))["legal_hold"]["on"] is True
        assert count(app) == 15, round_
    finally:
        app.close()


def test_before_the_first_round_nothing_of_the_held_index_can_be_removed(tmp_path):
    """Between the start of the restored server and its first round the store knows no
    hold. The index itself does: its deletion, a deletion of its events and the
    expiry of its old events are refused by the mark."""
    app, caller, clock, _ = held_then_restored(tmp_path)
    try:
        error = refused(caller.delete("/v1/indexes/main"), 409, "legal_hold")
        assert error["legal_hold"]["reason"] == HOLD["reason"]
        refused(caller.post(DELETIONS, dict(DANA, dry_run=True)), 409, "legal_hold")
        refused(caller.post(DELETIONS, dict(DANA, reason="again", confirm=10)),
                409, "legal_hold")
        # A shorter period, confirmed by someone who goes by the restored record.
        ok(caller.patch("/v1/indexes/main", {"retention_days": 7, "confirm": "main"}))
        assert app.services["lifecycle"].expire(clock.now) in ({}, None)
        assert count(app) == 15
        assert tick(app)["holds"]["recovered"] == ["main"] and count(app) == 15
        assert app.engine.retention("main") is None
    finally:
        app.close()


def test_a_hold_only_the_index_knows_is_not_placed_twice_and_can_be_released(tmp_path):
    """Whoever places or releases a hold before the first round meets the hold that is
    in force: a second one is refused with it, and the release is of that hold."""
    app, caller, clock, _ = held_then_restored(tmp_path)
    try:
        seen = audited(app)
        error = refused(caller.post("/v1/indexes/main/legal-hold", {"reason": "again"}),
                        409, "legal_hold")
        assert error["legal_hold"]["reason"] == HOLD["reason"]
        assert [action for action, _ in seen] == ["index.hold"] and seen[0][1]["recovered"]
        assert app.engine.legal_hold("main")["reason"] == HOLD["reason"]
        freed = ok(caller.delete("/v1/indexes/main/legal-hold", {"reason": "Matter closed"}))
        assert freed["legal_hold"]["on"] is False
        assert app.engine.legal_hold("main") is None
        assert tick(app)["holds"]["recovered"] == []      # released is released
        assert index_of(caller)["legal_hold"]["on"] is False
    finally:
        app.close()


def test_the_engine_removes_nothing_from_an_index_that_carries_the_mark(tmp_path):
    """The mark is kept by the engine with the settings of the index, and the engine
    itself goes by it, whoever asks: no expiry, no deletion of events, no deletion of
    the index. Without the mark all three work."""
    data, clock = tmp_path / "data", Clock()
    app, _ = server_with_events(data, clock)
    try:
        engine = app.engine
        assert engine.legal_hold("main") is None
        with pytest.raises(EngineError) as none:
            engine.set_legal_hold("main", {"reason": "no time"})
        assert none.value.status == 400
        mark = {"reason": "kept", "reference": None, "by": "dana", "until": None,
                "at": "2026-12-24T10:00:00Z", "retention_days": 30, "other": "dropped"}
        kept = engine.set_legal_hold("main", mark)
        assert kept == {"v": 1, "reason": "kept", "by": "dana", "retention_days": 30,
                        "at": "2026-12-24T10:00:00Z"}
        assert engine.set_retention("main", 45) == 45     # the settings still change
        assert engine.legal_hold("main") == kept          # and keep the mark
        assert engine.apply_retention("main", clock.now + 40 * DAY) == 0
        with pytest.raises(EngineError) as matching:
            engine.delete_matching("main", 'user.name:"dana"')
        with pytest.raises(EngineError) as whole:
            engine.delete_index("main")
        assert matching.value.status == 409 and whole.value.status == 409
        assert "under legal hold since 2026-12-24T10:00:00Z" in str(whole.value)
        assert count(app) == 15
        assert engine.set_legal_hold("main", None) is None
        assert engine.apply_retention("main", clock.now + 20 * DAY) == 10
        assert count(app) == 5
    finally:
        app.close()


def test_a_hold_that_was_released_since_the_backup_holds_again_and_gets_its_mark(tmp_path):
    """The other way round: the backup holds the index, the hold was released since.
    The restored record says "held", which keeps events and removes none, so it
    stands, and the index gets the mark of it again; a release ends it as ever."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
    backup(data, tmp_path / "night.tar.gz")
    ok(caller.delete("/v1/indexes/main/legal-hold", {"reason": "Matter closed"}))
    assert app.engine.legal_hold("main") is None and app.engine.retention("main") == 30
    app.close()

    restore(data, tmp_path / "night.tar.gz")
    app = start(data, clock)
    caller = Caller(app)
    try:
        clock.advance(2 * DAY)
        round_ = tick(app)
        assert round_["holds"]["marked"] == ["main"] and count(app) == 15
        assert app.engine.legal_hold("main")["reason"] == HOLD["reason"]
        assert app.engine.retention("main") is None
        ok(caller.delete("/v1/indexes/main/legal-hold", {"reason": "Matter closed"}))
        clock.advance(3600)
        assert tick(app)["expiry"] == {"main": 10}
    finally:
        app.close()


def test_while_the_holds_cannot_be_checked_nothing_is_removed(tmp_path):
    """The engine cannot say whether its indexes carry a mark (its bucket does not
    answer). Then nothing is known of a hold placed since the backup: no old event
    is removed, no period is pushed and no deletion is moved on, the note of the
    restore stays open and health says so, round after round, until the engine
    answers."""
    logs = []
    app, caller, clock, _ = held_then_restored(tmp_path, logs)
    try:
        real = app.engine.legal_hold

        def silent(name):
            raise EngineError("the bucket did not answer", status=503)

        app.engine.legal_hold = silent
        for _ in range(2):
            round_ = tick(app)
            assert round_["holds"]["failed"] == ["main"], round_
            assert round_["deletions"] is None and round_["retention"] is None
            assert round_["expiry"] is None and count(app) == 15
            assert open_parts(app)[:3] == ["holds", "retention", "deletions"]
            assert "restore_unsettled" in health_kinds(app)
            clock.advance(3600)
        refused(caller.delete("/v1/indexes/main"), 503, "hold_unknown")
        refused(caller.post(DELETIONS, dict(DANA, dry_run=True)), 503, "hold_unknown")
        assert count(app) == 15
        app.engine.legal_hold = real
        round_ = tick(app)
        assert round_["holds"]["recovered"] == ["main"] and count(app) == 15
        assert not {"holds", "retention", "deletions"} & set(open_parts(app))
    finally:
        app.close()


def test_a_mark_that_could_not_be_written_is_written_by_the_next_round(tmp_path):
    """The hold is placed while the engine cannot write the settings of the index: it
    is recorded and says that its mark is missing, and the next round writes it."""
    data, clock = tmp_path / "data", Clock()
    app, caller = server_with_events(data, clock)
    try:
        real = app.engine.set_legal_hold

        def failing(name, mark):
            raise EngineError("the settings could not be written", status=503)

        app.engine.set_legal_hold = failing
        held = ok(caller.post("/v1/indexes/main/legal-hold", HOLD))
        assert held["legal_hold"]["on"] is True
        assert "could not keep its mark with the index" in held["notes"][0]
        assert app.engine.legal_hold("main") is None
        app.engine.set_legal_hold = real
        clock.advance(60)
        assert tick(app)["holds"]["marked"] == ["main"]
        assert app.engine.legal_hold("main")["reason"] == HOLD["reason"]
        assert tick(app)["holds"]["marked"] == []
    finally:
        app.close()


def test_an_engine_that_keeps_no_mark_still_loses_nothing_after_a_restore(tmp_path):
    """An engine without the two methods (Quickwit) cannot say that the index was held
    since the backup. The hold itself is not known then, and the restore says so; the
    events stay all the same, because the engine keeps them longer than the backup
    asks for and that period stays in force."""
    logs = []
    app, caller, clock, said = held_then_restored(tmp_path, logs)
    try:
        app.engine.legal_hold = None
        app.engine.set_legal_hold = None
        round_ = tick(app)
        assert round_["holds"]["marks"] is False and count(app) == 15, round_
        assert round_["retention"]["kept"] == ["main"]
        shown = index_of(caller)
        assert shown["legal_hold"]["on"] is False and shown["retention_days"] is None
        assert shown["retention_restored"]["days"] == 30
        assert any("keeps no mark of a legal hold" in line for line in logs)
        assert "Quickwit keeps no such mark" in said
    finally:
        app.close()
