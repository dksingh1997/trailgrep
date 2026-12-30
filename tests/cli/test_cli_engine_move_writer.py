"""`trailgrep engine move` beside something that still writes to the engine in use.

The page tells whoever runs the command to stop the server first, and says what a
writer they forgot (a second server, a `trailgrep ingest` on a timer) leads to: the
command says that the engine in use changed while it was copied, names the days, does
not call the index verified and ends with exit status 1.

Both engines are the built-in one, each in a folder of its own. The moment the writer
writes is forced, not timed: the engine in use is wrapped, and the event arrives just
before it answers the first page of a day the test picks.
"""

import calendar
import time

from cli_testlib import Cli, one_error

from trailgrep.engine.chunk.engine import ChunkEngine

FIRST_DAY = calendar.timegm((2026, 12, 20, 0, 0, 0))
LAST_DAY = calendar.timegm((2026, 12, 22, 0, 0, 0))


def stamp(moment):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


class Watched(object):
    """The engine in use, with a writer beside it: when the command asks for the first
    page of the day `when_reading`, `event` is ingested into `main`, once, before the
    page is read."""

    def __init__(self, engine, when_reading=None, event=None):
        self._engine, self._when, self._event = engine, when_reading, event
        self.wrote = False

    def __getattr__(self, name):
        return getattr(self._engine, name)

    def search(self, names, body, start=None, end=None):
        if self._event is not None and not self.wrote and body.get("size") \
                and start == self._when:
            self.wrote = True
            assert self._engine.ingest("main", [self._event]) == {"ingested": 1, "rejected": 0}
        return self._engine.search(names, body, start, end)


def in_use(tmp_path):
    """The engine in use with the index `main`: 50 events on each of two UTC days."""
    engine = ChunkEngine(str(tmp_path / "in-use"), scan_workers=0)
    engine.create_index("main")
    found = [{"_time": stamp(day + number * 60), "msg": "event %d" % number}
             for day in (FIRST_DAY, LAST_DAY) for number in range(50)]
    assert engine.ingest("main", found) == {"ingested": 100, "rejected": 0}
    return engine


def late(day):
    return {"_time": stamp(day + 7200), "msg": "arrived while the index was copied"}


def move(tmp_path, source, *more):
    """`trailgrep engine move --to chunk --to-url <new>` with `source` as the engine in
    use: `(the result, the new engine)`."""
    new = str(tmp_path / "new")
    cli = Cli(tmp_path, engine_factory=lambda url: source)
    result = cli.run("--engine", "chunk", "--engine-url", str(tmp_path / "in-use"),
                     "engine", "move", "--to", "chunk", "--to-url", new, *more)
    return result, ChunkEngine(new, scan_workers=0)


def count(engine):
    found = engine.search(["main"], {"size": 0, "track_total_hits": True,
                                     "query": {"match_all": {}}})
    return int(found["hits"]["total"]["value"])


def rows(result):
    return [line.split() for line in result.out.splitlines()]


def test_a_copy_that_lacks_an_event_of_the_engine_in_use_is_not_called_verified(tmp_path):
    """The event reaches a day that was read already. The copy does not hold it, and
    the count the command took before the copy does not either: the two were equal,
    the command said "Every index verified" and named the settings to switch to."""
    engine = in_use(tmp_path)
    result, new = move(tmp_path, Watched(engine, when_reading=LAST_DAY, event=late(FIRST_DAY)))

    assert count(engine) == 101 and count(new) == 100
    one_error(result, 1, "did not verify", "main")
    assert "Every index verified" not in result.out
    assert ["main", "moved", "101", "100", "2", "NOT", "VERIFIED"] in rows(result)
    assert ("main: the source changed while the index was copied: it held 100 events when "
            "the move began and holds 101 now (2026-12-20: 50 then, 51 now). Something "
            "still writes to it or deletes from it. Stop that and run the move again"
            ) in result.out
    assert "main: the source holds 101 events and the target 100" in result.out


def test_the_days_that_changed_are_in_the_json_answer(tmp_path):
    engine = in_use(tmp_path)
    result, _ = move(tmp_path, Watched(engine, when_reading=LAST_DAY, event=late(FIRST_DAY)),
                     "--json")

    assert result.code == 1
    answer = result.json()
    assert answer["ok"] is False
    report = answer["indexes"][0]
    assert report["ok"] is False and report["status"] == "moved"
    assert (report["source_documents"], report["target_documents"]) == (101, 100)
    assert report["source_changes"] == [{"day": "2026-12-20", "then": 50, "now": 51}]


def test_an_event_that_reaches_a_day_not_yet_copied_is_in_the_copy_and_is_told(tmp_path):
    """The copy holds the event. Something writes to the engine in use all the same,
    so the index is not called verified."""
    engine = in_use(tmp_path)
    result, new = move(tmp_path, Watched(engine, when_reading=FIRST_DAY, event=late(LAST_DAY)))

    assert count(engine) == 101 and count(new) == 101
    one_error(result, 1, "did not verify", "main")
    assert ["main", "moved", "101", "101", "2", "NOT", "VERIFIED"] in rows(result)
    assert "(2026-12-22: 50 then, 51 now)" in result.out


def test_without_a_writer_the_move_is_verified_and_whole(tmp_path):
    engine = in_use(tmp_path)
    result, new = move(tmp_path, Watched(engine))

    assert result.code == 0 and "Every index verified" in result.out, result
    assert ["main", "moved", "100", "100", "2", "verified"] in rows(result)
    assert count(engine) == 100 and count(new) == 100


def test_run_again_when_the_writer_is_stopped(tmp_path):
    """What the page says to do. A day that the copy holds in part cannot be completed
    without doubling events, so the second run names the index as one that differs,
    and `--force` copies it whole."""
    engine = in_use(tmp_path)
    result, new = move(tmp_path, Watched(engine, when_reading=LAST_DAY, event=late(FIRST_DAY)))
    assert result.code == 1

    again, new = move(tmp_path, engine)
    one_error(again, 1, "did not verify", "main")
    assert ["main", "differs", "101", "100", "0", "NOT", "VERIFIED"] in rows(again)
    assert "--force" in again.out and count(new) == 100

    forced, new = move(tmp_path, engine, "--force")
    assert forced.code == 0 and "Every index verified" in forced.out, forced
    assert count(new) == 101


def test_run_again_when_the_copy_holds_what_arrived(tmp_path):
    engine = in_use(tmp_path)
    result, new = move(tmp_path, Watched(engine, when_reading=FIRST_DAY, event=late(LAST_DAY)))
    assert result.code == 1

    again, new = move(tmp_path, engine)
    assert again.code == 0 and "Every index verified" in again.out, again
    assert ["main", "skipped", "101", "101", "2", "verified"] in rows(again)
    assert count(new) == 101
