"""Every stored event is counted once, whichever line a process is gone at.

Usage is two records: the daily counters of the metadata store, which the bill and the
ingest budget are made from, and the figures of the connection in its own state. A
request is counted in both after the engine has answered. A process can be gone before
the first, between the two, in the middle of one (the bytes are written, the events are
not), or after both and before the files of the request are written down as read.

Before this, a request was written down as "counted" first and counted after that: a
process gone in between left it out of the usage for good. A backfill wrote the
position of a file down and counted what a restart had found stored after that: a
backfill gone in between left that out as well. And what no file led to any more (a
file that was removed before the next run, a count that failed when the engine
answered) was never counted.

Here the usage record is the real one: `record_usage` of the test app adds to the
counters of the store, in the transaction of whoever calls it, as the server's does.
"""

import os
import sqlite3
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir,
                                "ingest"))

from connections_interrupted import (ENGINE_STEPS, INDEX, Dying, Killed, Site,  # noqa: E402
                                     die_at_checkpoint, stored, write_source)
from trailgrep.connections import metering  # noqa: E402
from trailgrep.connections.metering import MeteredEngine, source_bytes  # noqa: E402
from trailgrep.engine.chunk.engine import ChunkEngine  # noqa: E402


def killed():
    raise Killed()


def held(root, index=INDEX):
    """`(events, source bytes)` of what the index holds: what a deployment is billed
    when every event is counted once."""
    engine = ChunkEngine(str(root / "chunks"), scan_workers=0)
    if index not in engine.list_indexes():
        return 0, 0
    hits = engine.search([index], {"size": 10000, "track_total_hits": True,
                                   "query": {"match_all": {}}})["hits"]
    assert hits["total"]["value"] == len(hits["hits"]), "more than one search returns"
    return len(hits["hits"]), sum(source_bytes(hit["_source"]) for hit in hits["hits"])


def process(root, **options):
    """One Trailgrep process over the folder (`Site`) whose usage record is the
    counters of the metadata store. options: `step`, `at` of `Dying`, and what `Site`
    takes."""
    dying = dict((name, options.pop(name)) for name in ("step", "at") if name in options)
    made = Site(root, Dying(root, **dying), **options)
    store, clock = made.app.store, made.clock

    def record(metric, amount, **dimensions):
        store.add_usage(index=dimensions.get("index"), source=dimensions.get("source_type"),
                        when=clock(), **{metric: int(amount)})

    made.app.record_usage = record
    return made


def live(root, **options):
    """A process whose connection reads the files of the source as they arrive. The
    first such process makes the connection, before the source has a file."""
    made = process(root, **options)
    if not made.svc.store.list_all("connections"):
        (root / "source").mkdir(exist_ok=True)
        answer = made.api("POST", "/v1/connections", {
            "source_type": "custom:json", "method": "s3", "name": "Audit", "prefix": "",
            "key_regex": r"\.log$",
            "storage_account": {"type": "local", "path": str(root / "source")}})
        assert answer.status == 201, answer.json_body()
    return made


def picked_up(root, **options):
    """The process that starts after another is gone: it runs the backfill that was
    left. Returns `(the site, the backfill as the API shows it)`."""
    made = process(root, **options)
    left = made.pick_up()
    assert len(left) == 1, "one backfill was left half done"
    made.tick()
    return made, made.backfill(left[0])


def counters(root):
    """`(events, bytes)` in the usage counters of the data folder: what the bill and
    the budget read. They are in the store, and outlive every process."""
    db = sqlite3.connect(str(root / "data" / "trailgrep.db"))
    try:
        found = dict(db.execute("SELECT metric, SUM(value) FROM usage_counters "
                                "GROUP BY metric").fetchall())
    finally:
        db.close()
    return int(found.get("events_ingested") or 0), int(found.get("bytes_ingested") or 0)


def totals(site):
    """`(events, bytes)` the connection of the folder has ingested, as its state says."""
    connection = site.svc.store.list_all("connections")[0]
    state = site.svc.state.get(connection.id)
    return int(state.get("events_total") or 0), int(state.get("bytes_total") or 0)


def waiting(site):
    """The names that are written down and not counted: in the store, and in the
    state of the connection."""
    connection = site.svc.store.list_all("connections")
    state = site.svc.state.get(connection[0].id) if connection else {}
    return ([key for key, _entry in metering.owed(site.svc.store).waiting()],
            list(state.get(metering.OWED_KEY) or []))


#: Where a process is gone while it counts one request: before anything is counted;
#: when the figures of the connection are being written; when the first counter of
#: the usage record is to be written, and when the second is; after everything.
WHERE = ("before", "hour", "usage-1", "usage-2", "after")


def die_while_counting(site, number, where):
    """End the process of `site` at one line of the count of its `number`-th request
    (from 1) that holds events."""
    worker, app, state = site.svc.worker, site.app, site.svc.state
    on_batch, record, add_hour = worker.on_batch, app.record_usage, state.add_hour
    seen, inside, calls = [0], [False], [0]

    def counting(connection_id, source_type, batch, *more):
        if not batch.events:
            return on_batch(connection_id, source_type, batch, *more)
        seen[0] += 1
        inside[0], calls[0] = seen[0] == number, 0
        if inside[0] and where == "before":
            raise Killed()
        try:
            return on_batch(connection_id, source_type, batch, *more)
        finally:
            if inside[0] and where == "after":
                inside[0] = False
                raise Killed()
            inside[0] = False

    def recording(metric, amount, **dimensions):
        calls[0] += 1
        if inside[0] and where == "usage-%d" % calls[0]:
            raise Killed()
        return record(metric, amount, **dimensions)

    def hour(*given, **named):
        if inside[0] and where == "hour":
            raise Killed()
        return add_hour(*given, **named)

    worker.on_batch, app.record_usage, state.add_hour = counting, recording, hour


# -- a connection that reads files as they arrive ------------------------------------------


@pytest.mark.parametrize("number", [1, 2])
@pytest.mark.parametrize("where", WHERE)
def test_a_connection_gone_while_it_counts_ends_with_every_event_counted_once(
        tmp_path, where, number):
    """Three files of 900 events, which the connection reads in two requests. The
    process is gone at one line of the count of one of them. The process after it
    finds the receipt of that request with its files, asks the engine, and counts
    what the first one did not: in the usage counters and in the figures of the
    connection, each once."""
    first = live(tmp_path)
    numbers = write_source(tmp_path, files=3, per_file=900)
    die_while_counting(first, number, where)
    with pytest.raises(Killed):
        first.tick()
    first.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], []), "nothing is left written down"
    made.tick()
    assert counters(tmp_path) == held(tmp_path) == totals(made), "and once"


@pytest.mark.parametrize("where", WHERE)
def test_a_large_file_gone_while_it_counts_ends_with_every_event_counted_once(tmp_path,
                                                                             where):
    """One file of 4,500 events is three requests. The process is gone while it counts
    the second: the file holds the receipt of that request, and nothing else says
    what became of it."""
    first = live(tmp_path)
    numbers = write_source(tmp_path, files=1, per_file=4500, slim=True)
    die_while_counting(first, 2, where)
    with pytest.raises(Killed):
        first.tick()
    first.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], [])


@pytest.mark.parametrize("at", [1, 2, 3])
@pytest.mark.parametrize("step", ENGINE_STEPS)
def test_a_request_of_several_segments_gone_at_any_step_is_counted_segment_by_segment(
        tmp_path, step, at):
    """The engine stores one request of 2,000 events as three segments, each with a
    receipt of its own. The process is gone at one step of one of them. The
    segments before it are stored whatever became of that one, and the process after
    it counts each stored segment once."""
    first = live(tmp_path, step=step, at=at)
    first.engine.engine.chunk_rows = 50          # a segment for every 800 events
    numbers = write_source(tmp_path, files=1, per_file=2000, slim=True)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    published = (at - 1 if step in ("before", "stored", "saved") else at) * 800
    assert len(stored(tmp_path)) == min(published, 2000) and counters(tmp_path) == (0, 0)

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], [])


@pytest.mark.parametrize("where", ["before", "usage-1"])
def test_a_request_that_two_processes_count_at_once_is_counted_once(tmp_path, where):
    """Two processes over one data folder. The first has stored a request and is
    about to count it, or has counted it for the connection and is in the middle of
    the usage record. The second finds the receipt with the files, asks the engine
    and counts: where the first holds the store, it waits for it, as a process does.
    Whoever comes first to a record counts there, and nobody else."""
    first = live(tmp_path)
    numbers = write_source(tmp_path, files=2, per_file=5)
    other = live(tmp_path)
    connection = first.svc.store.list_all("connections")[0]
    rule_id = connection.body["index_rule_id"]
    worker, record = first.svc.worker, first.app.record_usage
    on_batch, met, failed = worker.on_batch, [], []

    def find(request):
        try:
            finder = MeteredEngine(other.engine, lambda batch: other.svc.worker.on_batch(
                connection.id, "custom:json", batch, None))
            assert finder.resolve(INDEX, request) is True
        except BaseException as err:  # noqa: BLE001 - said to the test
            failed.append(err)

    def meet():
        if met:
            return
        rows = [row for row in other.rows(rule_id).values()
                if row is not None and row.pending is not None]
        assert rows, "the receipt of the request is with its files"
        request = rows[0].pending["request"]
        if where == "before":
            met.append(None)
            find(request)
        else:
            met.append(threading.Thread(target=find, args=(request,)))
            met[0].start()

    def counting(connection_id, source_type, batch, *more):
        if where == "before":
            meet()
        return on_batch(connection_id, source_type, batch, *more)

    def recording(metric, amount, **dimensions):
        if where == "usage-1":
            meet()
        return record(metric, amount, **dimensions)

    worker.on_batch, first.app.record_usage = counting, recording
    first.tick()
    if met and met[0] is not None:
        met[0].join(60)
        assert not met[0].is_alive()
    assert met and not failed, failed
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(first)
    assert waiting(first) == ([], [])


# -- a backfill ----------------------------------------------------------------------------


@pytest.mark.parametrize("number", [1, 2])
@pytest.mark.parametrize("where", WHERE)
def test_a_backfill_gone_while_it_counts_ends_with_every_event_counted_once(tmp_path, where,
                                                                           number):
    """Six files of 700 events, one worker. The process of the backfill is gone at
    one line of the count of one of its requests. The backfill that picks it up
    counts the rest."""
    numbers = write_source(tmp_path, files=6, per_file=700)
    first = process(tmp_path, workers=1)
    first.connect()
    die_while_counting(first, number, where)
    with pytest.raises(Killed):
        first.tick()
    first.close()

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], [])


def test_a_backfill_gone_after_it_saved_a_position_has_counted_what_it_found_stored(tmp_path):
    """One file of five events. The first process is gone when its request is part of
    the index. The second asks about the receipt, is told "stored", saves the
    position of the file without the receipt, and is gone. Nothing leads to those
    five events any more: they are counted before the position is saved."""
    numbers = write_source(tmp_path, files=1, per_file=5)
    first = process(tmp_path, step="published", at=1, workers=1)
    first.connect()
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert stored(tmp_path) == numbers and counters(tmp_path) == (0, 0)

    second = process(tmp_path, workers=1)
    die_at_checkpoint(second, 1, killed)
    assert len(second.pick_up()) == 1
    with pytest.raises(Killed):
        second.tick()
    second.close()

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)


def test_a_backfill_gone_before_it_saved_a_position_does_not_count_twice(tmp_path):
    """The same, and the second process is gone before the position is saved: the
    receipt is still with the file, the third process asks about it again, and the
    five events are counted once between them."""
    numbers = write_source(tmp_path, files=1, per_file=5)
    first = process(tmp_path, step="published", at=1, workers=1)
    first.connect()
    with pytest.raises(Killed):
        first.tick()
    first.close()

    second = process(tmp_path, workers=1)
    second.svc.file_state.checkpoint = lambda records: killed()
    assert len(second.pick_up()) == 1
    with pytest.raises(Killed):
        second.tick()
    second.close()

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)


def test_a_backfill_of_a_rule_without_a_connection_keeps_nothing_among_the_connections(
        tmp_path):
    """An index rule that no connection uses. What its backfill is still to count is
    written down in the store alone: no state is made for a connection that is not
    there."""
    numbers = write_source(tmp_path, files=3, per_file=5)
    first = process(tmp_path, step="published", at=1, workers=1)
    account = first.api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(tmp_path / "source")}).json_body()
    rule = first.api("POST", "/v1/index-rules", {
        "name": "Audit", "source_type": "custom:json", "index": INDEX, "prefix": "",
        "key_regex": r"\.log$", "storage_account_id": account["id"]})
    assert rule.status == 201, rule.json_body()
    started = first.api("POST", "/v1/backfills", {"index_rule_id": rule.json_body()["id"]})
    assert started.status == 201
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert len(metering.owed(first.svc.store).waiting()) == 1

    made, shown = picked_up(tmp_path, workers=2)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert (shown["progress"]["events"], shown["progress"]["bytes"]) == held(tmp_path)
    assert counters(tmp_path) == held(tmp_path)
    assert metering.owed(made.svc.store).waiting() == []
    db = sqlite3.connect(str(tmp_path / "data" / "connections.db"))
    try:
        assert db.execute("SELECT id FROM connection_state").fetchall() == []
    finally:
        db.close()


# -- what no file leads to any more ---------------------------------------------------------


def test_a_request_whose_files_are_gone_before_the_next_run_is_counted_by_the_pass(tmp_path):
    """The process is gone when a request of two files is part of the index, and the
    files are removed from the source before another process runs: no run reads them
    again, so nobody asks about their receipt. The request waits, written down. When
    it has waited long enough, the next count asks the engine about it and counts
    it."""
    first = live(tmp_path, step="published", at=1)
    numbers = write_source(tmp_path, files=2, per_file=5)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    for name in os.listdir(str(tmp_path / "source")):
        os.unlink(str(tmp_path / "source" / name))

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers and counters(tmp_path) == (0, 0)
    assert [len(names) for names in waiting(made)] == [1, 1]
    # A file arrives before the request has waited long enough: it is not asked about.
    write_source(tmp_path, files=1, per_file=3, name="early-%02d.log")
    made.tick()
    assert counters(tmp_path)[0] == 3 and [len(names) for names in waiting(made)] == [1, 1]

    made.clock.advance(metering.SETTLE_SECONDS)
    write_source(tmp_path, files=1, per_file=4, name="late-%02d.log")
    made.tick()
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert counters(tmp_path)[0] == 10 + 3 + 4 and waiting(made) == ([], [])
    made.clock.advance(metering.SETTLE_SECONDS)
    made.tick()
    assert counters(tmp_path) == held(tmp_path) == totals(made), "and once"


def test_a_segment_that_was_never_published_is_taken_out_by_the_pass(tmp_path):
    """Gone when the positions are saved and the segment is not part of the index,
    and the files are removed. The pass asks the engine, which cancels the segment
    for good: the name is taken out and nothing is counted."""
    first = live(tmp_path, step="saved", at=1)
    write_source(tmp_path, files=2, per_file=5)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    for name in os.listdir(str(tmp_path / "source")):
        os.unlink(str(tmp_path / "source" / name))

    made = live(tmp_path)
    made.clock.advance(metering.SETTLE_SECONDS)
    numbers = write_source(tmp_path, files=1, per_file=4, name="late-%02d.log")
    assert [len(names) for names in waiting(made)] == [1, 1]
    made.tick()
    assert stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert counters(tmp_path)[0] == 4 and waiting(made) == ([], [])


@pytest.mark.parametrize("what", ["state", "usage"])
def test_a_count_that_failed_is_made_up_by_the_pass(tmp_path, what):
    """The state of the connection, or the store, cannot be written when the engine
    answers the first request (another process holds the file). The events are
    stored and the request is not failed for it. Its name stays written down, and
    the pass counts it later; before this such a request was said in the log and
    left out for good."""
    made = live(tmp_path)
    numbers = write_source(tmp_path, files=2, per_file=5)
    worker, state, record = made.svc.worker, made.svc.state, made.app.record_usage
    on_batch, mutate = worker.on_batch, state.mutate
    busy = [False]

    def counting(connection_id, source_type, batch, *more):
        busy[0] = not counted and bool(batch.events)
        try:
            return on_batch(connection_id, source_type, batch, *more)
        finally:
            if busy[0]:
                counted.append(True)
            busy[0] = False

    def changing(connection_id, change):
        if busy[0] and what == "state":
            raise sqlite3.OperationalError("database is locked")
        return mutate(connection_id, change)

    def recording(metric, amount, **dimensions):
        if busy[0] and what == "usage":
            raise sqlite3.OperationalError("database is locked")
        return record(metric, amount, **dimensions)

    counted = []
    worker.on_batch, state.mutate, made.app.record_usage = counting, changing, recording
    made.tick()
    assert stored(tmp_path) == numbers and counted
    assert counters(tmp_path) == (0, 0), "the usage record waits for the name"
    assert len(waiting(made)[0]) == 1
    assert any("counted later" in line or "recorded later" in line for line in made.app.logs)

    made.clock.advance(metering.SETTLE_SECONDS)
    more = write_source(tmp_path, files=1, per_file=4, name="late-%02d.log")
    made.tick()
    assert len(stored(tmp_path)) == len(numbers) + len(more)
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], [])


def test_what_a_deleted_connection_left_is_counted_in_the_usage_and_makes_no_state(tmp_path):
    """The process is gone when a request is part of the index, and the connection is
    deleted before anything reads its files again. The events are stored: the pass
    counts them in the usage record, and makes no state for a connection that is not
    there."""
    first = live(tmp_path, step="published", at=1)
    numbers = write_source(tmp_path, files=2, per_file=5)
    with pytest.raises(Killed):
        first.tick()
    first.close()

    made = process(tmp_path)
    gone = made.svc.store.list_all("connections")[0]
    assert made.api("DELETE", "/v1/connections/%s" % gone.id,
                    {"name": "Audit"}).status in (200, 204)
    assert made.svc.state.get(gone.id) == {}
    (tmp_path / "other").mkdir()
    answer = made.api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "s3", "name": "Other", "prefix": "",
        "key_regex": r"\.log$",
        "storage_account": {"type": "local", "path": str(tmp_path / "other")}})
    assert answer.status == 201, answer.json_body()
    made.clock.advance(metering.SETTLE_SECONDS)
    (tmp_path / "other" / "a.log").write_text(
        '{"timestamp":"2026-12-20T11:00:00Z","n":100}\n')
    made.tick()
    assert len(numbers) == 10 and held(tmp_path)[0] == 11
    assert counters(tmp_path) == held(tmp_path)
    assert metering.owed(made.svc.store).waiting() == []
    assert made.svc.state.get(gone.id) == {}


# -- a name that cannot be written down ----------------------------------------------------


@pytest.mark.parametrize("what", ["store", "state"])
def test_a_request_whose_name_cannot_be_written_down_is_counted_when_it_is_answered(
        tmp_path, monkeypatch, what):
    """The store, or the state of the connection, cannot be written when the engine
    hands out the receipt. The engine publishes all the same, and the request is
    counted when it answers: once in each record."""
    made = live(tmp_path)
    numbers = write_source(tmp_path, files=2, per_file=5)
    write_down, failed = metering.write_down, []

    class Away(object):
        def mutate(self, connection_id, change):
            raise sqlite3.OperationalError("database is locked")

    def writing(store, state, connection_id, key, entry, now):
        failed.append(key)
        if what == "store":
            raise sqlite3.OperationalError("database is locked")
        return write_down(store, Away(), connection_id, key, entry, now)

    monkeypatch.setattr(metering, "write_down", writing)
    made.tick()
    assert failed and stored(tmp_path) == numbers
    assert counters(tmp_path) == held(tmp_path) == totals(made)
    assert waiting(made) == ([], [])


# -- the pass by itself --------------------------------------------------------------------


class Asked(object):
    """An engine that is asked about what waits: `verdicts` by the segment in the
    words, None for what it cannot tell of."""

    def __init__(self, verdicts):
        self.verdicts, self.asked = verdicts, []

    def resolve(self, name, words):
        self.asked.append(words["segment"])
        found = self.verdicts.get(words["segment"])
        if isinstance(found, Exception):
            raise found
        return found


def entry(segment, events=3):
    return {"index": "trail", "events": events, "bytes": events * 10, "rejected": 0,
            "newest": None, "words": {"kind": "receipt", "segment": segment}}


@pytest.fixture
def waits(tmp_path):
    from trailgrep.store import Store
    return metering.Owed(Store(str(tmp_path / "trailgrep.db")))


def test_the_pass_asks_about_what_has_waited_and_leaves_the_rest(waits):
    """What was written down less than `SETTLE_SECONDS` ago is left to whoever sent
    it, and so is what a request of this process is storing right now, however long
    it takes."""
    long = metering.SETTLE_SECONDS
    waits.add("old", entry("s1"), 1000.0)
    waits.add("flying", entry("s2"), 1000.0)
    waits.add("young", entry("s3"), 1000.0 + long)
    engine, settled = Asked({"s1": True, "s2": True, "s3": True}), []
    metering._FLYING.add("flying")
    try:
        done = metering.settle_waiting(waits, engine, 1000.0 + long + 1.0,
                                       lambda key, found, stored: settled.append(
                                           (key, found["events"], stored)))
    finally:
        metering._FLYING.discard("flying")
    assert done == 1 and settled == [("old", 3, True)] and engine.asked == ["s1"]
    # The caller counts by the name; the pass itself takes nothing out.
    assert sorted(key for key, _entry in waits.waiting()) == ["flying", "old", "young"]


def test_the_pass_runs_when_it_is_due_and_not_at_every_count(waits):
    waits.add("old", entry("s1"), 1000.0)
    engine = Asked({})
    now = 1000.0 + 2 * metering.SETTLE_SECONDS
    assert metering.settle_waiting(waits, engine, now, lambda *given: None) == 0
    assert engine.asked == ["s1"]
    for later in (0.5, metering.SETTLE_SECONDS / 20.0):
        metering.settle_waiting(waits, engine, now + later, lambda *given: None)
    assert engine.asked == ["s1"], "not due yet"
    metering.settle_waiting(waits, engine, now + metering.SETTLE_SECONDS / 10.0,
                            lambda *given: None)
    assert engine.asked == ["s1", "s1"]


def test_what_the_engine_cannot_tell_of_is_asked_about_last_the_next_time(waits):
    """A part the engine cannot tell of, or raises for, stays written down. The next
    pass asks about the others first, so that one such part does not keep the pass
    from all that is behind it."""
    for number in range(4):
        waits.add("k%d" % number, entry("s%d" % number), 1000.0 + number)
    engine = Asked({"s0": None, "s1": OSError("the store is away"), "s2": True, "s3": False})
    settled = []

    def settle(key, found, stored):
        settled.append((key, stored))
        waits.take(key)

    now = 1000.0 + 2 * metering.SETTLE_SECONDS
    assert metering.settle_waiting(waits, engine, now, settle, limit=2) == 0
    assert engine.asked == ["s0", "s1"] and settled == []
    now += metering.SETTLE_SECONDS
    assert metering.settle_waiting(waits, engine, now, settle, limit=2) == 2
    assert engine.asked == ["s0", "s1", "s2", "s3"]
    assert settled == [("k2", True), ("k3", False)]
    assert sorted(key for key, _entry in waits.waiting()) == ["k0", "k1"]


def test_an_engine_that_cannot_be_asked_leaves_everything_written_down(waits):
    waits.add("old", entry("s1"), 1000.0)
    assert metering.settle_waiting(waits, object(), 1000.0 + 2 * metering.SETTLE_SECONDS,
                                   lambda *given: None) == 0
    assert [key for key, _entry in waits.waiting()] == ["old"]


@pytest.mark.parametrize("text,seconds", [
    ("", 300.0), ("45", 45.0), ("0.2", 1.0), ("-5", 1.0), ("1e9", 86400.0),
    ("nan", 300.0), ("soon", 300.0), (" 120 ", 120.0)])
def test_how_long_a_part_waits_is_a_setting_with_a_range(monkeypatch, text, seconds):
    monkeypatch.setenv(metering.SETTLE_VARIABLE, text)
    assert metering._settle_seconds() == seconds
