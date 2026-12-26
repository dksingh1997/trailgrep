import gzip
import json
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.push import PushBuffer, object_key
from trailgrep.ingest.runner import IngestRunner, MemoryFileState
from trailgrep.objstore import LocalStore
from test_ingest_support import RecordingEngine

# 2026-12-20T10:59:58Z
START = 1797764398.0
KEY = re.compile(r"^collect/okta_system/2026/12/20/10/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ndjson\.gz$")


class Clock(object):
    def __init__(self, now=START):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path))


def read(store, key):
    with store.open(key) as stream:
        return [json.loads(line) for line in gzip.decompress(stream.read()).splitlines()]


def keys(store):
    return [info.key for info in store.list()]


def test_object_key_follows_the_spec():
    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    key = object_key("collect", "okta:system", when)
    prefix, name = key.rsplit("/", 1)
    assert prefix == "collect/okta_system/2026/01/02/03"
    assert name.endswith(".ndjson.gz") and uuid.UUID(name[:-len(".ndjson.gz")])
    assert object_key("collect", "okta:system", when) != key  # a new uuid every time
    assert object_key("/a/b/", "github:audit", when, "fixed") == (
        "a/b/github_audit/2026/01/02/03/fixed.ndjson.gz")
    assert object_key("", "src", when, "n") == "src/2026/01/02/03/n.ndjson.gz"
    # The folders are in UTC, and the source cannot add path segments.
    plus_two = datetime(2026, 1, 2, 3, 30, tzinfo=timezone(timedelta(hours=2)))
    assert object_key("c", "s", plus_two, "n") == "c/s/2026/01/02/01/n.ndjson.gz"
    assert object_key("c", "../../etc", when, "n") == "c/_.._etc/2026/01/02/03/n.ndjson.gz"
    assert object_key("c", "..", when, "n") == "c/_/2026/01/02/03/n.ndjson.gz"


def test_flush_writes_gzipped_ndjson(store):
    buffer = PushBuffer(store, "collect", "okta:system", clock=Clock())
    events = [{"n": number, "actor": "caf\u00e9", "nested": {"ok": True}} for number in range(5)]
    for event in events:
        assert buffer.add(event) is None
    assert len(buffer) == 5 and keys(store) == []
    key = buffer.flush()
    assert KEY.match(key) and keys(store) == [key]
    assert read(store, key) == events
    with store.open(key) as stream:
        raw = gzip.decompress(stream.read())
    assert raw.endswith(b"\n") and raw.count(b"\n") == 5 and "caf\u00e9".encode("utf-8") in raw
    assert len(buffer) == 0
    assert buffer.flush() is None and keys(store) == [key]


def test_flushes_by_size(store):
    buffer = PushBuffer(store, "collect", "okta:system", max_bytes=1000, max_age=3600,
                        clock=Clock())
    events = [{"n": number, "pad": "x" * 80} for number in range(50)]
    written = buffer.add_many(events)
    assert len(written) >= 4 and sorted(written) == keys(store)
    for key in written:
        with store.open(key) as stream:
            # Flushed as soon as the limit was reached, not long after.
            assert 1000 <= len(gzip.decompress(stream.read())) < 1200
    stored = [event for key in written for event in read(store, key)]
    assert stored == events[:len(stored)] and len(stored) + len(buffer) == 50
    assert stored + read(store, buffer.flush()) == events


def test_flushes_by_age_when_an_event_arrives(store):
    clock = Clock()
    buffer = PushBuffer(store, "collect", "okta:system", max_age=5.0, clock=clock)
    assert buffer.add({"n": 0}) is None
    clock.now += 4.9
    assert buffer.add({"n": 1}) is None
    clock.now += 0.2  # the oldest event has now waited 5.1 seconds
    key = buffer.add({"n": 2})
    assert KEY.match(key) and read(store, key) == [{"n": 0}, {"n": 1}, {"n": 2}]
    # The age of the next object counts from its own first event.
    clock.now += 4.0
    assert buffer.add({"n": 3}) is None
    clock.now += 4.0
    assert buffer.add({"n": 4}) is None
    assert len(buffer) == 2


def test_flush_if_due_is_for_quiet_sources(store):
    clock = Clock()
    buffer = PushBuffer(store, "collect", "okta:system", max_age=5.0, clock=clock)
    assert buffer.flush_if_due() is None  # empty
    buffer.add({"n": 0})
    clock.now += 3
    assert buffer.flush_if_due() is None
    clock.now += 3
    key = buffer.flush_if_due()
    assert read(store, key) == [{"n": 0}]
    assert buffer.flush_if_due() is None


def test_the_hour_folder_is_that_of_the_first_buffered_event(store):
    clock = Clock(START)  # 10:59:58
    buffer = PushBuffer(store, "collect", "okta:system", max_age=3600, clock=clock)
    buffer.add({"n": 0})
    clock.now += 10       # 11:00:08
    buffer.add({"n": 1})
    assert "/2026/12/20/10/" in buffer.flush()
    buffer.add({"n": 2})
    assert "/2026/12/20/11/" in buffer.flush()


def test_events_are_kept_when_the_store_refuses_the_write(store):
    class Flaky(LocalStore):
        broken = True

        def put(self, key, data):
            if self.broken:
                raise OSError("disk full")
            LocalStore.put(self, key, data)

    flaky = Flaky(store.root)
    buffer = PushBuffer(flaky, "collect", "okta:system", clock=Clock())
    buffer.add({"n": 0})
    buffer.add({"n": 1})
    with pytest.raises(OSError):
        buffer.flush()
    assert len(buffer) == 2
    flaky.broken = False
    assert read(store, buffer.flush()) == [{"n": 0}, {"n": 1}]


def test_an_event_that_is_not_json_is_refused_and_nothing_is_buffered(store):
    buffer = PushBuffer(store, "collect", "okta:system", clock=Clock())
    with pytest.raises(TypeError):
        buffer.add({"when": datetime(2026, 12, 20)})
    assert len(buffer) == 0


def test_adding_from_several_threads_loses_nothing(store):
    buffer = PushBuffer(store, "collect", "okta:system", max_bytes=2000, max_age=3600)

    def work(worker):
        for number in range(200):
            buffer.add({"worker": worker, "n": number})

    threads = [threading.Thread(target=work, args=(worker,)) for worker in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    buffer.flush()
    stored = [(event["worker"], event["n"]) for key in keys(store) for event in read(store, key)]
    assert sorted(stored) == [(worker, number) for worker in range(4) for number in range(200)]


def test_pushed_events_are_picked_up_by_an_index_rule(store):
    buffer = PushBuffer(store, "collect", "okta:system", max_bytes=600, clock=Clock())
    buffer.add_many({"published": "2026-12-20T10:59:%02dZ" % number,
                     "eventType": "user.session.start", "n": number} for number in range(30))
    buffer.flush()
    engine = RecordingEngine()
    rule = IndexRule(id="push", name="Okta push", index="okta", source_type="test:push",
                     prefix="collect/okta_system/", key_regex=r"\.ndjson\.gz$", format="jsonl",
                     compression="gzip",
                     steps=[{"type": "extract_timestamp", "fields": ["published"]}])
    runner = IngestRunner(store, engine, [rule], MemoryFileState())
    totals = runner.run_once()
    assert totals.events == 30 and totals.objects == len(keys(store)) > 1
    events = sorted(engine.events("okta"), key=lambda event: event["n"])
    assert [event["n"] for event in events] == list(range(30))
    assert events[7]["_time"] == "2026-12-20T10:59:07.000Z" and events[7]["_type"] == "test:push"
    assert runner.run_once().events == 0
