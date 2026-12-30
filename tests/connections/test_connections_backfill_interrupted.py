"""A backfill whose process is gone between the engine's write and its own record of it.

A backfill keeps the outcome of every object in the record of finished files, and a
later backfill skips what that record calls done. Between the moment the engine makes
a segment part of the index and the moment the outcome is written down, the only
thing that says "these events are stored" is the position the runner saves just before
the engine publishes (`IngestRunner._checkpoint`).

A worker process hands those positions to the backfill, which writes them down. The
other two ways to run a chunk did not: with one worker (`inline`) and with threads the
positions stayed in the memory of the process, and for a byte range of a large file
they were dropped in every mode. A process that was gone at that moment left nothing
behind, the next backfill read the same objects from their first event, and every
event was stored twice: 20 events for 10, and 12 for the 6 of a file read in ranges.

Here the process is gone at every step of a publication, in every mode, for whole
objects and for byte ranges, and the backfill that follows has to end with exactly the
events of the source: each one once, under the `_id` an uninterrupted backfill gives it.
"""

import os
import signal
import sqlite3
import threading

import pytest

from connections_interrupted import (ENGINE_STEPS, GONE, STEPS, Dying, Killed, Site,
                                     die_at_outcome, events_stored, start_process, stored,
                                     workers_left, write_source)
from trailgrep.connections import backfill as backfills
from trailgrep.connections import parallel, pieces
from trailgrep.ingest import DONE
from trailgrep.ingest import runner as ingest_runner

MODES = ("inline", "threads", "processes")
SHAPES = ("objects", "ranges")
WORKERS = {"inline": 1, "threads": 2, "processes": 2}
RANGE_KB = 128
#: How many byte ranges of that size the file of the shape `ranges` is read as.
RANGES = 3
#: The publication at which the process is gone: one in the middle, so that some of
#: the source is done, some half done and some not begun. Counted over the process
#: with one worker and with threads, and in each worker process by itself.
AT = {("inline", "objects"): 2, ("threads", "objects"): 3, ("processes", "objects"): 2,
      ("inline", "ranges"): 4, ("threads", "ranges"): 3, ("processes", "ranges"): 2}
#: The publication of the file one worker keeps back and sends last: the five other
#: files of the shape `objects` go in two requests before it.
LAST = 3
ENDED = (GONE, -signal.SIGKILL)


def write_shape(root, shape):
    """Write the source of a shape. Returns how a site is set to read it that way.

    objects: six files of 700 events. One worker sends five of them in two requests
    (the sixth waits, to be sent last); two workers take one file at a time.
    ranges: one file of 8,500 events that two workers read as three byte ranges of
    128 KiB, each in two requests, with a line across both boundaries.
    whole: that file, read from its first line to its last by one worker."""
    if shape == "objects":
        write_source(root, files=6, per_file=700)
        return {}
    write_source(root, files=1, per_file=8500, slim=True)
    if shape == "whole":
        return {}
    data = (root / "source" / "part-00.log").read_bytes()
    edge = RANGE_KB * 1024
    assert (RANGES - 1) * edge < len(data) < RANGES * edge
    assert data[edge - 1:edge] != b"\n" and data[2 * edge - 1:2 * edge] != b"\n"
    return {"split_kb": RANGE_KB}


def site(root, mode, options, **dying):
    """A process over the folder whose backfills run in `mode`."""
    engine = Dying(root, process_safe=mode == "processes", **dying)
    return Site(root, engine, workers=WORKERS[mode], **options)


@pytest.fixture(scope="module")
def expected(tmp_path_factory):
    """What the index holds when nothing interrupts the backfill of each shape:
    `(n, _id)` of every event."""
    found = {}
    for shape in SHAPES + ("whole",):
        root = tmp_path_factory.mktemp("clean-" + shape)
        made = site(root, "threads" if shape == "ranges" else "inline",
                    write_shape(root, shape))
        backfill_id = made.connect()
        made.tick()
        shown = made.backfill(backfill_id)
        assert shown["status"] == "done", shown
        found[shape] = events_stored(root)
        made.close()
    assert [number for number, _id in found["objects"]] == list(range(4200))
    for shape in ("ranges", "whole"):
        assert [number for number, _id in found[shape]] == list(range(8500))
    # A range numbers its events from its first byte: other ids than the whole file's.
    assert found["ranges"] != found["whole"]
    return found


@pytest.fixture(autouse=True)
def no_worker_is_left(tmp_path):
    """A worker process that outlived its test is ended: a test that found one has
    failed by then, and the process is not left on the machine."""
    yield
    for pid in workers_left(tmp_path, within=0):
        os.kill(pid, signal.SIGKILL)


def exactly(root, wanted):
    """The index holds the events of the source, each once, under its own `_id`."""
    found = events_stored(root)
    numbers = [number for number, _id in found]
    twice = sorted({number for number in numbers if numbers.count(number) > 1})
    lost = sorted(set(number for number, _id in wanted) - set(numbers))
    assert not twice and not lost, "stored twice: %d event(s) from %s; lost: %d from %s" % (
        len(twice), twice[:1], len(lost), lost[:1])
    assert found == wanted


def all_done(made, shown, wanted, mode=None):
    """The backfill says done, and every object of the source is recorded done with
    nothing in doubt."""
    assert shown["status"] == "done", shown["progress"]
    rows = made.rows(shown["index_rule_id"])
    assert rows and all(row is not None and row.status == DONE and not row.pending
                        for row in rows.values()), rows
    assert sum(row.events for row in rows.values()) == len(wanted)
    if mode is not None:
        assert shown["progress"]["mode"] == mode


def prepare(root, mode, options):
    """Save the connection of the folder and its backfill, which waits for a process
    to run it."""
    made = site(root, mode, options)
    made.connect()
    made.close()


def killed():
    raise Killed()


def interrupt(root, mode, step, shape, options, at=None):
    """Run the backfill that waits, or go on with the one that was left, in a process
    that is gone at `step` of a publication. With one worker the test stays in its
    own process (`Killed`); with threads and with worker processes a process of its
    own is ended for real, and with worker processes the worker that is publishing
    ends the backfill and then itself."""
    engine_step = step if step in ENGINE_STEPS else None
    at = AT[mode, shape] if at is None else at
    if mode == "inline":
        made = site(root, mode, options, step=engine_step, at=at)
        if step == "answered":
            die_at_outcome(made, 2, killed)
        made.pick_up()
        with pytest.raises(Killed):
            made.tick()
        made.close()
        return
    code = start_process(root, workers=WORKERS[mode], process_safe=mode == "processes",
                         workers_only=mode == "processes",
                         how="all" if mode == "processes" else "exit",
                         step=engine_step, at=at,
                         outcome=2 if step == "answered" else None, **options)
    assert code in ENDED, "the process was to be gone at %s: %r" % (step, code)


def again(root, mode, options):
    """The process that starts after the first is gone: it picks the backfill up and
    runs it to its end. Returns `(the site, the backfill as the API shows it)`."""
    made = site(root, mode, options)
    left = made.pick_up()
    assert len(left) == 1, "one backfill was left half done"
    made.tick()
    return made, made.backfill(left[0])


def begun_in_ranges(root, options):
    """An earlier backfill with two workers began to read the file in byte ranges and
    failed at its first request, because the engine was down. The file is marked as
    read in ranges and none is read. The next backfill waits. Returns the id of the
    rule the rows of the file are kept under."""
    made = site(root, "threads", options, step="down")
    first = made.connect()
    made.tick()
    shown = made.backfill(first)
    assert shown["status"] == "failed", shown["progress"]
    assert stored(root) == []
    assert all(pieces.unfinished(row) for row in made.rows(shown["index_rule_id"]).values())
    made.start_another()
    made.close()
    return shown["index_rule_id"]


def tick_within(made, seconds=60.0):
    """A tick that has to end. A backfill that waits for ever fails the test, and its
    workers are ended so that it does end."""
    ended = []
    running = threading.Thread(target=lambda: ended.append(made.tick()), daemon=True)
    running.start()
    running.join(seconds)
    if running.is_alive():
        for pid in workers_left(made.root, within=0):
            os.kill(pid, signal.SIGKILL)
        running.join(60.0)
        raise AssertionError("the backfill did not end in %d seconds" % seconds)


# -- the two shapes of the review -------------------------------------------------------


def test_an_inline_backfill_that_is_gone_after_publishing_stores_nothing_twice(tmp_path):
    """Three files of five events, one worker. Two of them share the first request
    (the smallest file waits, to be sent last). The process is gone when the engine
    has made that request part of the index: 10 events are stored, and the record of
    finished files knows of none."""
    numbers = write_source(tmp_path, files=3, per_file=5)
    prepare(tmp_path, "inline", {})
    assert start_process(tmp_path, workers=1, step="published", at=1) == GONE
    assert stored(tmp_path) == numbers[5:], "the engine had published before the end"

    made, shown = again(tmp_path, "inline", {})
    assert stored(tmp_path) == numbers            # and not those 10 twice
    all_done(made, shown, numbers, "inline")


def test_a_backfill_in_byte_ranges_that_is_gone_after_publishing_stores_nothing_twice(
        tmp_path):
    """One file of six lines read as four byte ranges by two workers. The process is
    gone when the last range has been published and no range is written down."""
    numbers = write_source(tmp_path, files=1, per_file=6, pad=40000)
    prepare(tmp_path, "threads", {"split_kb": 64})
    assert start_process(tmp_path, workers=2, split_kb=64, step="published", at=4,
                         outcome=0) == GONE
    assert stored(tmp_path) == numbers, "every range was published before the end"

    made, shown = again(tmp_path, "threads", {"split_kb": 64})
    assert stored(tmp_path) == numbers            # 6 events, not 12
    all_done(made, shown, numbers, "threads")
    assert len({_id for _number, _id in events_stored(tmp_path)}) == len(numbers)


# -- every mode, every step, whole objects and byte ranges ---------------------------------


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("mode", MODES)
def test_gone_at_any_step_the_next_backfill_stores_every_event_once(
        tmp_path, expected, mode, step, shape):
    """The process of the backfill is gone at one step of a publication in the middle
    of the source, or when the engine has answered and the outcome is not written
    down. The backfill that follows ends with the events of the source and no more."""
    options = write_shape(tmp_path, shape)
    if mode == "inline" and shape == "ranges":
        begun_in_ranges(tmp_path, options)      # one worker goes on with ranges, begins none
    else:
        prepare(tmp_path, mode, options)
    interrupt(tmp_path, mode, step, shape, options)
    assert workers_left(tmp_path) == []          # no worker outlives its backfill

    made, shown = again(tmp_path, mode, options)
    exactly(tmp_path, expected[shape])
    all_done(made, shown, expected[shape], mode)
    assert workers_left(tmp_path) == []


@pytest.mark.parametrize("mode,shape", [("inline", "objects"), ("threads", "objects"),
                                        ("threads", "ranges"), ("processes", "ranges")])
def test_gone_a_second_time_while_it_recovers_stores_every_event_once(
        tmp_path, expected, mode, shape):
    """The process that picks the backfill up is gone as well: when it has asked the
    engine about what the first one left, sent the next request and saved where to go
    on, and the engine has not published."""
    options = write_shape(tmp_path, shape)
    prepare(tmp_path, mode, options)
    interrupt(tmp_path, mode, "published", shape, options)
    assert workers_left(tmp_path) == []
    (tmp_path / "gone").unlink()                 # the next process to get there is gone
    interrupt(tmp_path, mode, "saved", shape, options, at=1)
    assert workers_left(tmp_path) == []

    made, shown = again(tmp_path, mode, options)
    exactly(tmp_path, expected[shape])
    all_done(made, shown, expected[shape], mode)


def test_gone_when_the_file_that_is_sent_last_is_published_stores_every_event_once(
        tmp_path, expected):
    """One worker keeps the smallest file back and sends it last, in a request of its
    own that returns when the engine has committed. The process is gone when that
    request is part of the index: every event of the source is stored, and that
    file has no outcome."""
    options = write_shape(tmp_path, "objects")
    prepare(tmp_path, "inline", options)
    interrupt(tmp_path, "inline", "published", "objects", options, at=LAST)
    exactly(tmp_path, expected["objects"])

    made, shown = again(tmp_path, "inline", options)
    exactly(tmp_path, expected["objects"])
    all_done(made, shown, expected["objects"], "inline")


def test_gone_between_the_last_range_and_the_row_of_the_file_sends_no_range_again(
        tmp_path, expected):
    """Every range of the file is stored and written down, and the process is gone
    before the file has a row of its own. The backfill that follows makes that row
    from the rows of the ranges, and sends the engine nothing."""
    options = write_shape(tmp_path, "ranges")
    rule_id = begun_in_ranges(tmp_path, options)
    made = site(tmp_path, "inline", options)
    die_at_outcome(made, RANGES + 1, killed)             # each range, then the file
    made.pick_up()
    with pytest.raises(Killed):
        made.tick()
    assert all(pieces.unfinished(row) for row in made.rows(rule_id).values())
    made.close()
    exactly(tmp_path, expected["ranges"])

    made, shown = again(tmp_path, "inline", options)
    assert made.engine.count == 0, "a range that was done was sent again"
    exactly(tmp_path, expected["ranges"])
    all_done(made, shown, expected["ranges"], "inline")


# -- worker processes: the worker alone, the backfill alone ------------------------------


@pytest.mark.parametrize("step,shape", [(step, "ranges") for step in ENGINE_STEPS]
                         + [("saved", "objects"), ("published", "objects")])
def test_a_worker_process_gone_at_any_step_fails_the_backfill_and_the_next_one_is_exact(
        tmp_path, expected, step, shape):
    """One of two worker processes is gone at a step of its second publication. The
    backfill says so and fails; the next one ends with exactly the source."""
    options = write_shape(tmp_path, shape)
    made = site(tmp_path, "processes", options, step=step, at=2, how="exit",
                workers_only=True)
    first = made.connect()
    made.tick()
    shown = made.backfill(first)
    assert shown["status"] == "failed", shown["progress"]
    assert "worker process stopped" in shown["progress"]["error"]
    assert workers_left(tmp_path) == []

    second = made.start_another()
    made.tick()
    exactly(tmp_path, expected[shape])
    all_done(made, made.backfill(second), expected[shape], "processes")


#: When the process of the backfill is gone and its workers are not: what the worker
#: that is publishing has got from it by then.
MOMENTS = {
    "nothing: its positions are not written down":
        dict(step="stored", how="parent", at=2, workers_only=True),
    "its positions are written down, and it has no answer":
        dict(checkpoint=3),
    "the answer: it publishes, and nobody takes its result":
        dict(step="saved", how="parent", at=2, workers_only=True),
}


@pytest.mark.parametrize("moment,shape", [(moment, "ranges") for moment in sorted(MOMENTS)]
                         + [(moment, "objects") for moment in sorted(MOMENTS)[:2]])
def test_a_backfill_gone_from_under_its_worker_processes_loses_and_doubles_nothing(
        tmp_path, expected, moment, shape):
    """Only the process of the backfill is gone. Its workers publish nothing that it
    did not write down, end by themselves, and the next backfill is exact."""
    options = write_shape(tmp_path, shape)
    prepare(tmp_path, "processes", options)
    code = start_process(tmp_path, workers=2, process_safe=True,
                         **dict(MOMENTS[moment], **options))
    assert code in ENDED, code
    assert workers_left(tmp_path) == []          # they do not wait for a backfill that is gone

    made, shown = again(tmp_path, "processes", options)
    exactly(tmp_path, expected[shape])
    all_done(made, shown, expected[shape], "processes")


# -- an engine that does not know ---------------------------------------------------------


@pytest.mark.parametrize("mode,shape,fate", [
    ("inline", "objects", "unsure"), ("inline", "objects", "lost"),
    ("inline", "ranges", "unsure"), ("threads", "objects", "lost"),
    ("threads", "ranges", "unsure"), ("threads", "ranges", "lost"),
    ("processes", "objects", "unsure"), ("processes", "ranges", "lost")])
def test_an_engine_that_cannot_tell_fails_the_backfill_until_it_can(
        tmp_path, expected, monkeypatch, mode, shape, fate):
    """The engine answers a request with "unknown" and cannot say later either. The
    backfill fails: it does not report done, and it sends nothing again. So does the
    next one, for as long as the engine cannot tell. When it can, the backfill ends
    with exactly the source, whether the request had been stored (`unsure`) or not
    (`lost`)."""
    monkeypatch.setattr(ingest_runner, "RESOLVE_SECONDS", 0.0)
    monkeypatch.setenv("TRAILGREP_INGEST_RESOLVE_SECONDS", "0")     # for worker processes
    options = write_shape(tmp_path, shape)
    if mode == "inline" and shape == "ranges":
        begun_in_ranges(tmp_path, options)
    else:
        prepare(tmp_path, mode, options)
    (tmp_path / "silent").touch()
    made = site(tmp_path, mode, options, step=fate, at=AT[mode, shape],
                workers_only=mode == "processes")
    waiting = [record.id for record in made.svc.store.list_all("backfills")
               if record.body.get("status") == "pending"]
    assert len(waiting) == 1
    made.tick()
    shown = made.backfill(waiting[0])
    assert shown["status"] == "failed", shown["progress"]
    assert shown["progress"]["error"] and not shown["searchable"]
    held = stored(tmp_path)
    assert len(set(held)) == len(held)

    second = made.start_another()                # the engine still cannot tell
    made.tick()
    shown = made.backfill(second)
    assert shown["status"] == "failed", shown["progress"]
    held = stored(tmp_path)
    assert len(set(held)) == len(held), "sent again while the engine could not tell"
    if fate == "lost":
        assert len(held) < len(expected[shape]), "sent again, and stored this time"

    (tmp_path / "silent").unlink()               # now it can
    third = made.start_another()
    made.tick()
    exactly(tmp_path, expected[shape])
    all_done(made, made.backfill(third), expected[shape], mode)


# -- positions that cannot be written down -------------------------------------------------


@pytest.mark.parametrize("mode,shape", [("inline", "objects"), ("threads", "ranges"),
                                        ("processes", "objects"), ("processes", "ranges")])
def test_positions_that_cannot_be_written_down_publish_nothing_and_fail_the_backfill(
        tmp_path, expected, mode, shape):
    """From its second request on the record of finished files takes no position (a
    full disk). No request is published whose position is not written down, the
    backfill fails and does not wait for ever, and the next one is exact."""
    options = write_shape(tmp_path, shape)
    made = site(tmp_path, mode, options)
    first = made.connect()
    files = made.svc.file_state
    save, calls = files.checkpoint, [0]

    def full(records):
        calls[0] += 1
        if calls[0] >= 2:
            raise sqlite3.OperationalError("database or disk is full")
        save(records)

    files.checkpoint = full
    tick_within(made)
    shown = made.backfill(first)
    assert shown["status"] == "failed", shown["progress"]
    assert calls[0] >= 2
    held = stored(tmp_path)
    assert len(set(held)) == len(held) and len(held) < len(expected[shape])

    files.checkpoint = save
    second = made.start_another()
    made.tick()
    exactly(tmp_path, expected[shape])
    all_done(made, made.backfill(second), expected[shape], mode)


# -- byte ranges ---------------------------------------------------------------------------


def test_a_range_hands_its_positions_over_under_its_own_key(tmp_path):
    """The positions of a byte range go to the backfill under the key of the range,
    which is where a later backfill looks for them. Under the key of the file is the
    row that says the file is read in ranges, and it must stay."""
    options = write_shape(tmp_path, "ranges")
    made = site(tmp_path, "threads", options)
    made.connect()
    rule = made.svc.store.list_all("index_rules")[0]
    plan, store, _account = backfills.resolve(made.svc, rule)
    info = list(store.list(plan.rule.prefix))[0]
    second = pieces.cut(info, RANGE_KB * 1024)[1]
    handed = []

    result = parallel.run_chunk(store, made.engine, plan, [(second, None)],
                                checkpoint=handed.append)

    name = pieces.piece_key(info.key, second.start, second.end)
    assert [[record.key for record in records] for records in handed] == [[name], [name]]
    first, last = handed[0][0], handed[1][0]
    assert (first.events, first.pending["end"]) == (0, 2000)       # its two requests
    assert (last.events, last.pending["end"]) == (2000, result["records"][-1].events)
    assert result["piece"] == pieces.as_tuple(second) and result["stopped"] is None


def test_a_large_file_with_a_receipt_in_doubt_is_not_cut_into_ranges(tmp_path, expected):
    """One worker reads a large file whole and is gone when its first request is
    published: the row of the file counts no event yet and holds the receipt to ask
    about. The next process has two workers, which read a file of this size in
    ranges. It goes on with the file as a whole: cut into ranges, the file would be
    read from its first line and those events stored twice."""
    options = write_shape(tmp_path, "whole")
    made = site(tmp_path, "inline", options, step="published", at=1)
    made.connect()
    with pytest.raises(Killed):
        made.tick()
    made.close()
    assert stored(tmp_path) == list(range(2000))

    made, shown = again(tmp_path, "threads", {"split_kb": RANGE_KB})
    exactly(tmp_path, expected["whole"])
    all_done(made, shown, expected["whole"])
    key, row = list(made.rows(shown["index_rule_id"]).items())[0]
    assert made.svc.file_state.get(row.rule_id, pieces.piece_key(key, 0, RANGE_KB * 1024),
                                   row.etag) is None
