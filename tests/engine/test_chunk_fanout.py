"""The chunk engine's two ways of reading many chunks give one answer.

A search is answered by column where it can (`search._by_column`), row by row where it
cannot, and by worker processes when it has to read every chunk (`fanout`). These tests
run the same bodies down each path and against the in-memory engine.
"""

import multiprocessing
import sys

import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import fanout, prune, search
from trailgrep.engine.fake import FakeEngine, plan_search

INDEX = "fan"
LONG = "x" * 300


def _events(count=2400):
    names = ["ConsoleLogin", "AssumeRole", "GetObject", "PutObject", "DeleteTrail",
             "RunInstances", "CreateUser"]
    out = []
    for number in range(count):
        minute, second = divmod(number * 7 % 3600, 60)
        event = {
            "_id": "e%05d" % number,
            "_time": "2026-12-20T%02d:%02d:%02d.%03dZ" % (9 + number % 3, minute, second,
                                                           number % 1000),
            "_type": "aws:cloudtrail" if number % 5 else "okta:system",
            "eventName": names[number % len(names)],
            "sourceIPAddress": "203.0.%d.%d" % (number % 4, number % 250),
            "user": {"name": "user%d" % (number % 40), "admin": number % 9 == 0},
            "bytes": number % 13 * 1000,
            "ratio": [0.0, -0.0, 1.5, 2][number % 4],
            "message": "request %d was not authorized to perform the call" % number
            if number % 3 == 0 else "ok",
        }
        if number % 11 == 0:
            event["errorCode"] = "AccessDenied"
        if number % 97 == 0:
            event["blob"] = LONG + str(number)
        if number % 50 == 0:
            event["tags"] = ["a", "b", number % 3]
        out.append(event)
    return out


BODIES = [
    {"query": {"match_all": {}}, "size": 0, "track_total_hits": True},
    {"query": {"match_phrase": {"eventName": "GetObject"}}, "size": 0,
     "track_total_hits": True},
    {"query": {"bool": {"must": [{"match_phrase": {"eventName": "RunInstances"}},
                                 {"term": {"user.name": "user5"}}]}},
     "size": 25, "track_total_hits": True, "sort": [{"_time": "desc"}, {"_doc": "desc"}]},
    {"query": {"match_phrase": {"_all": "not authorized to perform"}}, "size": 10,
     "track_total_hits": True, "sort": [{"_time": "asc"}, {"_doc": "asc"}]},
    {"query": {"match_phrase": {"_all": "203.0.3.7"}}, "size": 5, "track_total_hits": True},
    {"query": {"exists": {"field": "errorCode"}}, "size": 0, "track_total_hits": True},
    {"query": {"exists": {"field": "user"}}, "size": 0, "track_total_hits": True},
    {"query": {"bool": {"must": [{"match_all": {}}],
                        "must_not": [{"exists": {"field": "errorCode"}}]}}, "size": 0,
     "track_total_hits": True},
    {"query": {"term": {"_long": "blob"}}, "size": 3, "track_total_hits": True},
    {"query": {"range": {"bytes": {"gte": 3000, "lt": 9000}}}, "size": 0,
     "track_total_hits": True},
    {"query": {"match_phrase": {"user.admin": "true"}}, "size": 0, "track_total_hits": True},
    {"query": {"range": {"_time": {"gte": "2026-12-20T09:30:00Z", "lt": "2026-12-20T11:10:00Z"}}},
     "size": 0, "track_total_hits": True,
     "aggs": {"names": {"terms": {"field": "eventName", "size": 20}},
              "when": {"date_histogram": {"field": "_time", "fixed_interval": "15m"}}}},
    {"query": {"bool": {"filter": [
        {"range": {"_time": {"gte": "2026-12-20T09:10:00Z", "lt": "2026-12-20T11:50:00Z"}}},
        {"term": {"_type": "aws:cloudtrail"}}]}},
     "size": 0, "track_total_hits": True,
     "aggs": {"users": {"terms": {"field": "user.name", "size": 50},
                        "aggs": {"sent": {"sum": {"field": "bytes"}},
                                 "ips": {"cardinality": {"field": "sourceIPAddress"}}}}}},
    {"query": {"match_all": {}}, "size": 0,
     "aggs": {"ratios": {"terms": {"field": "ratio", "size": 10}},
              "first": {"min": {"field": "_time"}}, "last": {"max": {"field": "_time"}}}},
    {"query": {"wildcard": {"eventName": {"value": "delete*"}}}, "size": 4,
     "track_total_hits": True, "sort": [{"_time": "desc"}, {"_doc": "desc"}]},
]


def _same(left, right):
    """Two answers without the time they took."""
    left, right = dict(left), dict(right)
    left.pop("took", None)
    right.pop("took", None)
    return left == right


def _ids(found):
    return [hit["_source"]["_id"] for hit in found["hits"]["hits"]]


@pytest.fixture(scope="module")
def engines(tmp_path_factory):
    root = str(tmp_path_factory.mktemp("chunks"))
    alone = open_engine("chunk", root, chunk_rows=200, scan_workers=0)
    alone.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    events = _events()
    for start in range(0, len(events), 800):
        alone.ingest(INDEX, events[start:start + 800])
        fake.ingest(INDEX, events[start:start + 800])
    fanned = open_engine("chunk", root, chunk_rows=200, scan_workers=2, scan_min_rows=0)
    yield alone, fanned, fake
    fanned.close()


@pytest.mark.parametrize("number", range(len(BODIES)))
def test_workers_and_one_process_give_the_same_answer(engines, number):
    alone, fanned, fake = engines
    body = BODIES[number]
    want = alone.search([INDEX], body)
    got = fanned.search([INDEX], body)
    assert _same(want, got), body
    assert fanned._fan is not None and fanned._fan.workers == 2, "the workers were used"
    known = fake.search([INDEX], body)
    assert want["hits"]["total"] == known["hits"]["total"], body
    assert want["hits"]["total"]["value"] > 0, "the body finds something: %r" % (body,)
    assert want.get("aggregations") == known.get("aggregations"), body
    if "sort" in body:
        assert [hit["sort"][0] for hit in want["hits"]["hits"]] == \
            [hit["sort"][0] for hit in known["hits"]["hits"]], body
    else:
        assert len(_ids(want)) == len(_ids(known))


def test_a_page_after_a_page_is_the_same_with_workers(engines):
    alone, fanned, _ = engines
    body = {"query": {"term": {"_type": "aws:cloudtrail"}}, "size": 40,
            "track_total_hits": True, "sort": [{"_time": "desc"}, {"_doc": "desc"}]}
    seen = []
    for _ in range(4):
        want = alone.search([INDEX], body)
        got = fanned.search([INDEX], body)
        assert _same(want, got)
        seen.extend(_ids(want))
        body = dict(body, search_after=want["hits"]["hits"][-1]["sort"])
    assert len(seen) == len(set(seen)) == 160, "no event twice, none left out"


def test_the_workers_were_asked(engines):
    _, fanned, _ = engines
    fanned.search([INDEX], BODIES[0])       # counted from the footers: no chunk is read
    before = fanned._fan._jobs if fanned._fan is not None else 0
    fanned.search([INDEX], BODIES[1])
    assert fanned._fan._jobs == before + 1


def test_the_rows_of_a_page_are_read_by_the_workers(engines, monkeypatch):
    alone, fanned, fake = engines
    body = BODIES[2]
    fanned.search([INDEX], BODIES[1])       # the pool is there
    asked = []
    real = fanned._fan.page

    def page(items):
        asked.append(items)
        read = real(items)
        assert read is not None and len(read) == len(items), "the workers answered"
        return read

    monkeypatch.setattr(fanned._fan, "page", page)
    got = fanned.search([INDEX], body)
    assert len(asked) == 1 and len(asked[0]) > 1, "the page is spread over several chunks"
    assert all(rows == sorted(set(rows)) and rows for _, _, _, rows in asked[0])
    assert _same(alone.search([INDEX], body), got)
    assert _ids(got) == _ids(fake.search([INDEX], body))


def test_a_page_the_workers_cannot_read_is_read_here(engines, monkeypatch):
    alone, fanned, _ = engines
    body = BODIES[2]
    fanned.search([INDEX], BODIES[1])
    monkeypatch.setattr(fanned._fan, "page", lambda items: None)
    assert _same(alone.search([INDEX], body), fanned.search([INDEX], body))


def test_a_merge_under_a_search_with_workers(tmp_path, monkeypatch):
    """A worker process opens a segment file by its path. When a merge removes the file
    after the search listed the folder, the search still answers, from the process that
    has the file open, and the workers stay in use for the next search. In a bucket the
    object is gone for everyone and the engine runs the search again."""
    events = [{"_id": "m%04d" % number, "_time": "2026-12-21T10:%02d:%02d.000Z" % (
        number // 60, number % 60), "eventName": ["GetObject", "PutObject"][number % 2],
        "n": number} for number in range(600)]
    engine = open_engine("chunk", str(tmp_path / "chunks"), chunk_rows=50, scan_workers=2,
                         scan_min_rows=0)
    engine.create_index(INDEX)
    for start in range(0, len(events), 100):
        engine.ingest(INDEX, events[start:start + 100])
    body = {"size": 20, "sort": [{"_time": "desc"}], "track_total_hits": True,
            "query": {"match_phrase": {"eventName": "PutObject"}},
            "aggs": {"names": {"terms": {"field": "eventName"}}}}
    real = search.targets
    merges = []

    def targets(*args, **kwargs):
        found = real(*args, **kwargs)
        if not merges:
            merges.append(engine.compact(INDEX))    # between the listing and the reads
        return found

    try:
        before = engine.search([INDEX], body)
        assert before["hits"]["total"]["value"] == 300
        scans = []
        scan = fanout.Fan.scan
        monkeypatch.setattr(fanout.Fan, "scan", lambda self, *args: scans.append(1) or
                            scan(self, *args))
        monkeypatch.setattr(search, "targets", targets)
        assert _same(before, engine.search([INDEX], body))
        assert merges[0] >= 1 and scans
        del scans[:]
        assert _same(before, engine.search([INDEX], body))
        assert scans and engine._fan.workers == 2, "the workers are still in use"
    finally:
        engine.close()


def test_a_page_reads_only_the_chunks_that_can_be_on_it(tmp_path, monkeypatch):
    """With the exact total asked for, the chunks every event of which matches are
    counted from their footers; only those whose events can be among the first `size`
    are read for the page. Without that, a page of the newest events reads every chunk
    of the time range when worker processes or a bucket are in use."""
    events = [{"_id": "e%05d" % number, "_time": "2026-12-20T%02d:%02d:%02d.%03dZ" % (
        9 + number // 3600, number // 60 % 60, number % 60, number % 1000),
        "eventName": ["GetObject", "PutObject", "ConsoleLogin"][number % 3], "n": number}
        for number in range(2000)]
    root = str(tmp_path / "chunks")
    alone = open_engine("chunk", root, chunk_rows=100, scan_workers=0)
    alone.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    for start in range(0, len(events), 500):
        alone.ingest(INDEX, events[start:start + 500])
        fake.ingest(INDEX, events[start:start + 500])
    fanned = open_engine("chunk", root, chunk_rows=100, scan_workers=2, scan_min_rows=0)
    seen = []
    real = search._reads

    def reads(*args, **kwargs):
        out = real(*args, **kwargs)
        seen.append(out)
        return out

    monkeypatch.setattr(search, "_reads", reads)

    def check(body, counted, read, paged):
        single = alone.search([INDEX], body)
        del seen[:]
        got = fanned.search([INDEX], body)
        assert _same(single, got), body
        known = fake.search([INDEX], body)
        assert got["hits"]["total"] == known["hits"]["total"], body
        assert [hit["sort"][0] for hit in got["hits"]["hits"]] == \
            [hit["sort"][0] for hit in known["hits"]["hits"]], body
        assert [hit["_source"]["n"] for hit in got["hits"]["hits"]] == \
            [hit["_source"]["n"] for hit in known["hits"]["hits"]], body
        # Asked once, or once more for what to fetch when the index is in a bucket.
        assert seen and all(item == seen[0] for item in seen)
        assert seen[0][0] == counted, "rows counted from the footers"
        assert len(seen[0][1]) == read, "chunks read"
        assert sum(1 for item in seen[0][1] if item[3]) == paged, "chunks read for the page"
        return got

    try:
        newest = {"size": 30, "sort": [{"_time": "desc"}], "track_total_hits": True}
        got = check(newest, 1900, 1, 1)
        assert [hit["_source"]["n"] for hit in got["hits"]["hits"]] == list(range(1999, 1969, -1))
        check(dict(newest, size=150), 1800, 2, 2)                 # two chunks fill the page
        check({"size": 30, "sort": [{"_time": "asc"}], "track_total_hits": True}, 1900, 1, 1)
        # The page after: the chunk the page starts in, of which it is not known how
        # many events lie beyond that place, and the one before it.
        after = dict(newest, search_after=got["hits"]["hits"][-1]["sort"])
        got = check(after, 1800, 2, 2)
        assert got["hits"]["hits"][0]["_source"]["n"] == 1969
        deep = dict(newest, size=90, search_after=got["hits"]["hits"][-1]["sort"])
        check(deep, 1800, 2, 2)
        # A time range that cuts a chunk: that chunk is read, and the one before it,
        # since how many events of the cut chunk are in the range is not known.
        cut = dict(newest, query={"range": {"_time": {"lt": "2026-12-20T09:20:50.000Z"}}})
        check(cut, 1100, 2, 2)
        # A filter leaves nothing to count from the footers, so every chunk is read;
        # none is left out of the page, since how many match is not known beforehand.
        got = check(dict(newest, query={"match_phrase": {"eventName": "GetObject"}}), 0, 20, 20)
        assert got["hits"]["total"]["value"] == 667
        # Aggregations read every chunk, but only one of them for the page.
        check(dict(newest, aggs={"names": {"terms": {"field": "eventName"}}}), 0, 20, 1)
    finally:
        fanned.close()


def test_a_pool_that_cannot_start_is_not_an_error(tmp_path, monkeypatch):
    engine = open_engine("chunk", str(tmp_path), chunk_rows=100, scan_workers=3,
                         scan_min_rows=0)
    engine.create_index(INDEX)
    engine.ingest(INDEX, _events(500))

    def refuse(_method):
        raise OSError("no processes here")

    monkeypatch.setattr(multiprocessing, "get_context", refuse)
    found = engine.search([INDEX], BODIES[1])
    assert found["hits"]["total"] == {"value": 72, "relation": "eq"}
    assert engine._fan.workers == 0, "it is not tried again"
    assert engine.search([INDEX], BODIES[1])["hits"]["total"]["value"] == 72


def test_how_many_workers_an_engine_starts_with(monkeypatch):
    monkeypatch.delenv(fanout.MIN_ROWS_VARIABLE, raising=False)
    monkeypatch.setenv(fanout.WORKERS_VARIABLE, "3")
    assert fanout.default_workers() == 3
    monkeypatch.setenv(fanout.WORKERS_VARIABLE, "0")
    assert fanout.default_workers() == 0
    monkeypatch.setenv(fanout.WORKERS_VARIABLE, "many")
    assert fanout.default_workers() == 0
    monkeypatch.delenv(fanout.WORKERS_VARIABLE)
    main = sys.modules["__main__"]
    monkeypatch.setattr(main, "__spec__", None, raising=False)
    assert fanout.default_workers() == 0, "a script of your own gets none unless it asks"
    assert not fanout.Fan(1).worth(100, 10 ** 9)
    assert not fanout.Fan(4).worth(2, 10 ** 9) and fanout.Fan(4).worth(4, 40000)


def test_a_query_without_its_time_range():
    inner = {"term": {"eventName": "GetObject"}}
    stamp = {"range": {"_time": {"gte": "2026-12-20T09:00:00Z"}}}
    assert prune.strip_time(inner) is inner
    assert prune.strip_time(stamp) == {"match_all": {}}
    both = {"bool": {"must": [inner], "filter": [stamp]}}
    assert prune.strip_time(both) == {"bool": {"must": [inner], "filter": [{"match_all": {}}]}}
    assert both["bool"]["filter"] == [stamp], "the query itself is left as it was"
    nested = {"bool": {"must": {"bool": {"filter": stamp}}, "should": [stamp]}}
    assert prune.strip_time(nested) == {
        "bool": {"must": {"bool": {"filter": {"match_all": {}}}}, "should": [stamp]}}
    other = {"bool": {"must_not": [stamp]}}
    assert prune.strip_time(other) is other, "only a range the query requires is taken out"


def test_a_narrow_document_refuses_what_columns_cannot_answer():
    narrow = search._Narrow({"eventName": ["GetObject"], "gone": []})
    assert narrow.raw_values("eventName") == ["GetObject"]
    assert narrow.column("gone") == [] and narrow.present("eventName")
    with pytest.raises(search._Need) as asked:
        narrow.column("user.name")
    assert asked.value.name == "user.name"
    for refused in (lambda: narrow.present("gone"), lambda: narrow.text_tokens("_all"),
                    lambda: narrow.raw_values("_long"), lambda: narrow.datetime("_ingest_time"),
                    lambda: list(narrow.leaves), lambda: narrow.source):
        with pytest.raises(search._Beyond):
            refused()


def test_the_commit_timeout_an_index_was_made_with_is_read_back(tmp_path):
    engine = open_engine("chunk", str(tmp_path))
    engine.create_index("five", commit_timeout_secs=5)
    engine.create_index("usual")
    assert engine.commit_timeout("five") == 5.0
    assert engine.commit_timeout("usual") == 10.0
    assert engine.commits_immediately is True


def _square(number):
    return number * number


def test_a_pool_whose_workers_were_killed_does_not_hold_up_a_stop(monkeypatch):
    """`systemctl stop` and Ctrl-C signal the whole process group: the workers die at
    once, one of them holding the lock of the task queue, and `Pool.terminate` waits
    for that lock for ever. A stop must not."""
    import os
    import signal
    import time

    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    if pool is None:
        pytest.skip("no worker processes here")
    assert pool.map(_square, [1, 2, 3]) == [1, 4, 9]
    workers = list(pool._pool)
    for process in workers:
        os.kill(process.pid, signal.SIGTERM)
    time.sleep(0.3)
    began = time.monotonic()
    fan.close()
    assert time.monotonic() - began < 6, "the stop came back"
    assert fan._pool is None
    deadline = time.monotonic() + 5
    while any(process.is_alive() for process in pool._pool) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(process.is_alive() for process in pool._pool), "no worker is left"
    # A pool that is fine ends at once.
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    assert pool.map(_square, [4]) == [16]
    began = time.monotonic()
    fan.close()
    assert time.monotonic() - began < 0.9


def _part(number):
    return [number]


def _sleeps(seconds):
    import time

    time.sleep(seconds)
    return [seconds]


def _killed(pool):
    """Kill one worker process of a pool, as the system does when memory runs out."""
    import os
    import signal

    os.kill(list(pool._pool)[0].pid, signal.SIGKILL)


def test_a_worker_that_is_killed_under_a_search_does_not_hold_it(monkeypatch):
    """A pool starts another process for one that ended, and never hands out again what
    was with it: the search waited `PATIENCE_SECONDS` for chunks nobody read."""
    import threading
    import time

    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    if pool is None:
        pytest.skip("no worker processes here")
    try:
        assert fan._map(pool, _part, [1, 2, 3]) == [1, 2, 3]
        answers = []
        searches = [threading.Thread(target=lambda: answers.append(
            fan._map(pool, _sleeps, [60.0, 60.0]))) for _ in range(2)]
        began = time.monotonic()
        for thread in searches:
            thread.start()
        time.sleep(0.7)             # both workers have a task of the first search
        _killed(pool)
        for thread in searches:
            thread.join(15)
        assert not any(thread.is_alive() for thread in searches)
        assert time.monotonic() - began < 10, "nobody waited for the chunks that were lost"
        # Each of the two reads its chunks itself; the workers are not given up.
        assert answers == [None, None]
        assert fan.workers == 2 and fan.replaced == 1 and fan._pool is None
        # The next search gets a new pool, and it works.
        again, _ = fan._begin()
        assert again is not None and again is not pool
        assert fan._map(again, _part, [4, 5]) == [4, 5]
        assert fan.replaced == 1
        # The processes of the pool that was left do not stay behind.
        deadline = time.monotonic() + 8
        while any(process.is_alive() for process in pool._pool) \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not any(process.is_alive() for process in pool._pool)
    finally:
        fan.close()


def test_workers_that_were_killed_between_two_searches_do_not_hold_the_next(monkeypatch):
    """A worker that waits for a task holds the lock the others take a task under. One
    that is killed then (by the system, when memory runs out) never gives it back, the
    pool starts another process in its place, and no task of that pool is taken again:
    every search waited `PATIENCE_SECONDS`, and nothing had ended under any of them."""
    import os
    import signal
    import time

    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    if pool is None:
        pytest.skip("no worker processes here")
    try:
        assert fan._map(pool, _part, [1, 2, 3]) == [1, 2, 3]
        time.sleep(0.3)                     # both wait for a task; one holds the lock
        first = fanout._workers_of(pool)
        for process in list(pool._pool):
            os.kill(process.pid, signal.SIGKILL)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:  # the pool has started others in their place
            now = fanout._workers_of(pool)
            if len(now) == 2 and not (now & first):
                break
            time.sleep(0.05)
        assert not (fanout._workers_of(pool) & first)
        # That pool is of no use: its new processes wait for a lock nobody gives back.
        with pytest.raises(multiprocessing.TimeoutError):
            pool.map_async(_part, [7]).get(1.5)
        began = time.monotonic()
        again, _ = fan._begin()
        assert again is not None and again is not pool, "the next search gets a new pool"
        assert fan._map(again, _part, [4, 5, 6]) == [4, 5, 6]
        assert time.monotonic() - began < 15, "and does not wait for the old one"
        assert fan.workers == 2 and fan.replaced == 1
        # A pool whose processes are the ones it was started with is kept.
        once_more, _ = fan._begin()
        assert once_more is again and fan.replaced == 1
        deadline = time.monotonic() + 8
        while any(process.is_alive() for process in pool._pool) \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not any(process.is_alive() for process in pool._pool), "none is left behind"
    finally:
        fan.close()


def test_a_worker_that_ended_just_before_a_search_is_seen_at_its_first_look(monkeypatch):
    """Between the look of `_begin` and the wait of `_map` a pool can start a process
    for one that ended. The search compares with the processes the pool was started
    with, not with the ones it has when the search begins."""
    import time

    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    monkeypatch.setattr(fanout, "WATCH_SECONDS", 0.2)
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    if pool is None:
        pytest.skip("no worker processes here")
    try:
        assert fan._map(pool, _part, [1]) == [1]
        fan._members = frozenset([0])       # as if another process had been there
        began = time.monotonic()
        assert fan._map(pool, _sleeps, [30.0]) is None
        assert time.monotonic() - began < 5
        assert fan.workers == 2 and fan.replaced == 1 and fan._pool is None
    finally:
        fan.close()


def test_workers_that_take_too_long_are_given_up_as_before(monkeypatch):
    import time

    monkeypatch.setattr(fanout, "PATIENCE_SECONDS", 0.3)
    monkeypatch.setattr(fanout, "CLOSE_SECONDS", 1.0)
    fan = fanout.Fan(2)
    pool, _ = fan._begin()
    if pool is None:
        pytest.skip("no worker processes here")
    try:
        began = time.monotonic()
        assert fan._map(pool, _sleeps, [30.0]) is None
        assert time.monotonic() - began < 5
        # Nothing ended: the pool is one that does not answer, and is not tried again.
        assert fan.workers == 0 and fan.replaced == 0 and fan._pool is None
    finally:
        fan.close()


def test_a_pool_that_does_not_show_its_processes_is_waited_for():
    assert fanout._workers_of(object()) is None

    class Shown(object):
        _pool = [multiprocessing.current_process()]

    assert fanout._workers_of(Shown()) == frozenset([multiprocessing.current_process().pid])


@pytest.mark.parametrize("direction", ["asc", "desc"])
@pytest.mark.parametrize("case", ["ordered", "tied", "sparse", "fallback"])
def test_exact_filtered_page_counts_the_tail_without_losing_hits(tmp_path, direction, case):
    """Scan noncompetitive chunks for counts only, retaining ties and fallback."""
    events = []
    for i in range(400):
        second = 17 if case == "tied" else i // 10
        events.append({"_id": str(i), "_time": "2026-12-20T09:00:%02dZ" % second,
                       "text": "yes" if case != "sparse" or 160 <= i < 230 else "no"})
    alone = open_engine("chunk", str(tmp_path), chunk_rows=10, scan_workers=0)
    alone.create_index(INDEX)
    alone.ingest(INDEX, events)
    body = {"query": {"exists": {"field": "text"}} if case != "sparse"
            else {"wildcard": {"text": {"value": "*es"}}},
            "sort": [{"_time": direction}, {"_doc": direction}],
            "track_total_hits": True, "size": 12}
    want = alone.search([INDEX], body)
    calls = []

    class Inline:
        workers = 2
        min_chunks = 1000

        def worth(self, chunks, rows):
            return True

        def scan(self, request, items):
            calls.append([item[-1] for item in items])
            if len(calls) == 2 and case == "fallback":
                return None
            job = search.Job(plan_search(request), request, alone.formats.decode,
                             alone.formats.token_hash)
            segments = {segment.locator: segment for segment in alone._folder(INDEX).live()}
            return [search.scan_chunk(job, segments[locator], *args)
                    for locator, *args in items]

    alone._fan = Inline()
    try:
        got = alone.search([INDEX], body)
        assert _same(got, want)
        assert len(calls) == 2
        assert len(calls[0]) == 8 and all(calls[0])
        assert len(calls[1]) == 32
        if case in ("tied", "sparse"):
            assert all(calls[1])
        else:
            assert not any(calls[1])
    finally:
        alone._fan = None
        alone.close()


def test_concurrent_first_searches_start_one_fan(tmp_path, monkeypatch):
    import concurrent.futures
    import threading
    import time

    engine = open_engine("chunk", str(tmp_path), scan_workers=2)
    barrier = threading.Barrier(8)
    made = []
    original = fanout.Fan

    def slow_start(*args):
        made.append(original(*args))
        time.sleep(0.05)
        return made[-1]

    def start(_):
        barrier.wait(timeout=10)
        return engine._fanned()

    monkeypatch.setattr(fanout, "Fan", slow_start)
    try:
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(start, range(8)))
        assert len(made) == 1
        assert all(fan is made[0] for fan in answers)
    finally:
        engine.close()


def test_deadline_retires_a_frozen_pool_and_new_work_can_run():
    from trailgrep import searchguard

    fan = fanout.Fan(2, False)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _part, [42]) == [42]
        with searchguard.budget(0.1):
            with pytest.raises(searchguard.SearchTimeout):
                fan._map(pool, _sleeps, [30.0, 30.0])
        import time
        until = time.monotonic() + 5
        while fan._pool is pool and time.monotonic() < until:
            time.sleep(0.05)
        assert fan.replaced == 1 and fan._pool is None
        again, _ = fan._begin()
        assert fan._map(again, _part, [43]) == [43]
    finally:
        fan.close()


def test_retired_pool_error_cannot_disable_its_replacement(monkeypatch):
    """A concurrent cancellation can retire this pool just before submission."""
    fan = fanout.Fan(2)
    ended = []
    monkeypatch.setattr(fanout, "_end", ended.append)
    replacement = object()

    class Retired:
        def map_async(self, *args):
            # Model a cancellation and another caller's _begin between the
            # ownership check and multiprocessing's call to _check_running.
            with fan._lock:
                fan._pool = replacement
            raise ValueError("Pool not running")

    pool = fan._pool = Retired()
    assert fan._map(pool, _part, [1]) is None
    assert fan._pool is replacement and fan.workers == 2
    assert ended == []


def test_client_disconnect_during_worker_processing_retires_abandoned_work():
    import threading

    from trailgrep import searchguard

    fan = fanout.Fan(2)
    cancelled = threading.Event()
    timer = threading.Timer(0.05, cancelled.set)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _part, [12]) == [12]
        with searchguard.budget(5, cancelled.is_set):
            timer.start()
            with pytest.raises(searchguard.SearchCancelled):
                fan._map(pool, _sleeps, [30.0, 30.0])
        import time
        until = time.monotonic() + 5
        while fan._pool is pool and time.monotonic() < until:
            time.sleep(0.05)
        assert fan.replaced == 1 and fan._pool is None
        again, _ = fan._begin()
        assert fan._map(again, _part, [13]) == [13]
    finally:
        timer.cancel()
        fan.close()


def _busy_scan(pipe):
    import time

    pipe.send("started")
    time.sleep(30)
    pipe.send("orphan continued")


def _reader_with_busy_child(pipe):
    # Exercise the very same spawn factory that starts pooled scan workers.
    context = multiprocessing.get_context("spawn")
    worker = fanout._ScanPool.Process(context, target=_busy_scan, args=(pipe,))
    worker.start()
    pipe.close()
    worker.join()


def test_killing_a_reader_stops_a_busy_scan_without_waiting_for_its_result():
    context = multiprocessing.get_context("spawn")
    read, write = context.Pipe(duplex=False)
    reader = context.Process(target=_reader_with_busy_child, args=(write,))
    try:
        reader.start()
        write.close()
        assert read.poll(15) and read.recv() == "started"
        reader.kill()
        reader.join(5)
        assert not reader.is_alive()
        # Only the worker holds the write end. It must exit long before the
        # 30-second scan would have returned a result to its dead parent.
        assert read.poll(5)
        with pytest.raises(EOFError):
            read.recv()
    finally:
        read.close()
        write.close()
        if reader.is_alive():
            reader.kill()
            reader.join(5)


def test_live_reader_still_receives_broken_pipe_errors(monkeypatch):
    from types import SimpleNamespace

    # Do not start an orphan watcher in this test process.
    monkeypatch.setattr(fanout.threading, "Thread", lambda **kw: SimpleNamespace(start=lambda: None))
    monkeypatch.setattr(multiprocessing, "parent_process", lambda: SimpleNamespace(
        join=lambda timeout: None, is_alive=lambda: True))

    def broken():
        raise BrokenPipeError("still attached")

    with pytest.raises(BrokenPipeError, match="still attached"):
        fanout._while_reader_lives(broken)


@pytest.mark.parametrize("disconnect", [False, True])
def test_abandoned_batches_do_not_retire_healthy_concurrent_search(disconnect):
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    from trailgrep import searchguard

    fan = fanout.Fan(4)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _part, [3]) == [3]
        with ThreadPoolExecutor(1) as runner:
            healthy = runner.submit(fan._map, pool, _sleeps, [0.6, 0.6])
            until = time.monotonic() + 2
            while not fan._running and time.monotonic() < until:
                time.sleep(0.005)
            cancel = threading.Event()
            timer = threading.Timer(0.12, cancel.set)
            if disconnect:
                timer.start()
            error = searchguard.SearchCancelled if disconnect else searchguard.SearchTimeout
            with pytest.raises(error), searchguard.budget(4 if disconnect else 0.12, cancel.is_set):
                fan._map(pool, _sleeps, [0.4] * 100)
            assert healthy.result(timeout=3) == [0.6, 0.6]
            # Abandoned batches would keep four workers busy for ten seconds.
            assert runner.submit(fan._map, pool, _part, [7]).result(timeout=3) == [7]
            assert fan._pool is pool and fan.replaced == 0
    finally:
        fan.close()


def test_live_worker_deadline_cannot_turn_a_chunk_into_an_empty_result(monkeypatch):
    from trailgrep import searchguard

    monkeypatch.setattr(fanout, "_TICKETS", [4])
    monkeypatch.setattr(fanout, "_worker_time", lambda: 12.0)
    with pytest.raises(searchguard.SearchTimeout) as fault:
        fanout._guarded((0, 4, 11.0, _part, 42))
    assert fault.value.status == 504
    # A late batch from an already abandoned generation does no work.
    assert fanout._guarded((0, 3, 20.0, _part, 42)) == []


def test_one_permanently_stuck_worker_is_recovered_when_the_pool_is_idle(monkeypatch):
    from types import SimpleNamespace

    fan = fanout.Fan(4)
    pool = fan._pool = object()
    ended = []
    monkeypatch.setattr(fanout, "_end", ended.append)
    ticks = iter(range(5))
    monkeypatch.setattr(fanout, "time", SimpleNamespace(
        monotonic=lambda: 42.0, sleep=lambda _: next(ticks)))
    fan._draining[pool] = [(SimpleNamespace(ready=lambda: False), 1, 5.0, 42)]
    fan._drain(pool)
    assert fan.replaced == 1 and fan._pool is None and ended == [pool]
    assert pool not in fan._draining


def test_every_worker_stranded_is_replaced_even_with_a_waiting_peer():
    from trailgrep import searchguard

    fan = fanout.Fan(2)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _sleeps, [.1, .1]) == [.1, .1]
        with pytest.raises(searchguard.SearchTimeout), searchguard.budget(.5):
            fan._map(pool, _sleeps, [20.0, 20.0])
        with searchguard.budget(8):
            assert fan._map(pool, _part, [1, 2, 3]) == [1, 2, 3]
        assert fan.replaced == 1 and fan._pool is not pool
    finally:
        fan.close()


def test_one_healthy_worker_prevents_retirement_even_if_many_batches_expire():
    from trailgrep import searchguard
    from types import SimpleNamespace

    import time

    fan = fanout.Fan(2)
    pool = fan._pool = type("Pool", (), {"active_generations": [3, 4]})()
    fan._running[pool] = 1
    intervals = iter((False, True))
    # Abandoned 37 seconds ago by the clock the monitor reads: overdue however long
    # this machine has been up.
    fan._draining[pool] = [(SimpleNamespace(ready=lambda: next(intervals)), 55,
                            time.monotonic() - 37.0, 3)]
    fan._drain(pool)
    assert fan._pool is pool and not fan.replaced
    pool.tickets = [1, 2]
    with pytest.raises(fanout.EngineError) as error, searchguard.budget(5):
        fan._map(pool, _part, [7])
    assert error.value.status == 429


def _scan_budget(_):
    from trailgrep import searchguard
    return [searchguard.remaining()]


def test_spawned_scan_worker_sees_the_remaining_budget():
    from trailgrep import searchguard

    fan = fanout.Fan(2)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _part, [3]) == [3]
        with searchguard.budget(10):
            before = searchguard.remaining()
            left, = fan._map(pool, _scan_budget, [None])
            assert 0 < left <= before + .01
    finally:
        fan.close()


def test_reused_ticket_cancels_a_batch_already_in_progress(monkeypatch):
    from trailgrep import searchguard

    tickets = [11]
    monkeypatch.setattr(fanout, "_TICKETS", tickets)

    def work(_):
        searchguard.check()
        tickets[0] = 12
        searchguard.check()

    with pytest.raises(searchguard.SearchCancelled):
        fanout._guarded((0, 11, fanout._worker_time() + 10, work, None))


def _one_look_of_the_drain_monitor(monkeypatch, workers, pool, running, count, age, generation):
    """One look of the drain monitor at a batch that was abandoned `age` seconds ago,
    on a clock that stands still; a second look finds the batch finished. Returns the
    fan and what was ended."""
    from types import SimpleNamespace

    fan = fanout.Fan(workers)
    fan._pool = pool
    if running:
        fan._running[pool] = 1
    ended = []
    monkeypatch.setattr(fanout, "_end", ended.append)
    monkeypatch.setattr(fanout, "time", SimpleNamespace(monotonic=lambda: 42.0,
                                                        sleep=lambda _: None))
    states = iter((False, True))
    fan._draining[pool] = [(SimpleNamespace(ready=lambda: next(states)), count, 42.0 - age,
                            generation)]
    fan._drain(pool)
    return fan, ended


def test_a_running_pool_gets_a_second_before_abandoned_work_counts(monkeypatch):
    pool = type("Pool", (), {"active_generations": [3, 3]})()
    fan, ended = _one_look_of_the_drain_monitor(monkeypatch, 2, pool, True, 2, 0.5, 3)
    assert fan._pool is pool and not fan.replaced and not ended
    assert not getattr(pool, "stranded", False)


def test_one_healthy_worker_prevents_retirement_whatever_the_clock_says(monkeypatch):
    pool = type("Pool", (), {"active_generations": [3, 4]})()
    fan, ended = _one_look_of_the_drain_monitor(monkeypatch, 2, pool, True, 55, 37.0, 3)
    assert fan._pool is pool and not fan.replaced and not ended
    assert not getattr(pool, "stranded", False)


def test_a_pool_without_an_activity_table_is_not_retired_under_a_peer(monkeypatch):
    pool = type("Pool", (), {})()
    fan, ended = _one_look_of_the_drain_monitor(monkeypatch, 2, pool, True, 55, 37.0, 3)
    assert fan._pool is pool and not fan.replaced and not ended
    assert not getattr(pool, "stranded", False)


def test_an_idle_pool_gets_a_second_before_abandoned_batches_retire_it(monkeypatch):
    pool = type("Pool", (), {})()
    fan, ended = _one_look_of_the_drain_monitor(monkeypatch, 4, pool, False, 100, 0.5, 42)
    assert fan._pool is pool and not fan.replaced and not ended


def _pid_after(seconds):
    import os
    import time

    time.sleep(seconds)
    return [os.getpid()]


def test_a_finished_abandoned_batch_does_not_count_against_its_worker():
    from trailgrep import searchguard

    fan = fanout.Fan(2)
    try:
        pool, _ = fan._begin()
        assert fan._map(pool, _sleeps, [.1, .1]) == [.1, .1]
        members = fanout._workers_of(pool)
        with pytest.raises(searchguard.SearchTimeout), searchguard.budget(.5):
            fan._map(pool, _sleeps, [20.0, .01, .01])
        # One worker is stuck. The other served the abandoned search and is free: a
        # peer without a deadline must finish on it, in the same pool.
        served = fan._map(pool, _pid_after, [.4] * 5)
        assert served and set(served) <= members
    finally:
        fan.close()
