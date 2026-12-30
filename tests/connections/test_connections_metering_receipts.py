"""Usage after a process is gone between the engine's write and its own record of it.

The chunk engine hands the runner a receipt before it makes a segment part of the
index, and the runner saves it with the files of the request. The process that starts
after a restart asks the engine about that receipt and does not send the events again.
The events are in the index, then, and were stored by a process that never counted
them: the meter counted a request when the engine answered, and that answer never
came. The next process found them stored and counted nothing either. A backfill that
was picked up said `progress.events: 5` with 15 events in the index.

Here a process is gone at every step of a publication: a backfill with one worker,
with threads and with worker processes, a bucket that is read as files arrive, an API
that is polled and a stream. Whatever the step, the usage of the connection ends as
what the index holds: every event once.
"""

import contextlib
import json
import os
import signal
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir,
                                "ingest"))

from connections_conftest import FakeTransport  # noqa: E402
from connections_flows import stream_readers  # noqa: E402
from connections_interrupted import (ENGINE_STEPS, GONE, INDEX, STEPS, Dying, Killed,  # noqa: E402
                                     Site, die_at_outcome, start_process, stored,
                                     write_source)
from trailgrep.connections import metering, parallel  # noqa: E402
from trailgrep.connections.metering import MeteredEngine, source_bytes  # noqa: E402
from trailgrep.engine.chunk.engine import ChunkEngine  # noqa: E402
from trailgrep.ingest import compile_rule  # noqa: E402
from trailgrep.ingest.pipeline import IndexRule  # noqa: E402
from trailgrep.ingest.runner import (DONE, IngestRunner, RunAborted,  # noqa: E402
                                     SqliteFileState)
from trailgrep.objstore import LocalStore  # noqa: E402
from trailgrep.streams.runner import StreamBatch  # noqa: E402
from test_ingest_support import cloudtrail_file, sample_event  # noqa: E402

ENDED = (GONE, -signal.SIGKILL)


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


def usage(*sites):
    """`(events, bytes)` the processes recorded as ingested, together."""
    rows = [row for site in sites for row in site.app.usage_log]
    return (sum(row["amount"] for row in rows if row["metric"] == "events_ingested"),
            sum(row["amount"] for row in rows if row["metric"] == "bytes_ingested"))


def totals(site):
    """`(events, bytes)` the connection of the folder has ingested, as its state says:
    that is kept in the data folder, and outlives a process."""
    connection = site.svc.store.list_all("connections")[0]
    state = site.svc.state.get(connection.id)
    return int(state.get("events_total") or 0), int(state.get("bytes_total") or 0)


def picked_up(root, **options):
    """The process that starts after the first is gone: it runs the backfill that was
    left to its end. Returns `(the site, the backfill as the API shows it)`."""
    made = Site(root, Dying(root, process_safe=options.pop("process_safe", False)),
                **options)
    left = made.pick_up()
    assert len(left) == 1, "one backfill was left half done"
    made.tick()
    return made, made.backfill(left[0])


# -- a backfill ---------------------------------------------------------------------------


def test_a_backfill_counts_the_events_the_process_before_it_published(tmp_path):
    """Three files of five events, one worker. Two of them share the first request,
    and the process is gone when the engine has made that request part of the index.
    The process that picks the backfill up finds those ten events stored by their
    receipt and sends the third file: its `progress.events` is the 15 of the index."""
    numbers = write_source(tmp_path, files=3, per_file=5)
    first = Site(tmp_path, Dying(tmp_path, step="published", at=1), workers=1)
    first.connect()
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert stored(tmp_path) == numbers[5:] and usage(first) == (0, 0)

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert (shown["progress"]["events"], shown["progress"]["bytes"]) == held(tmp_path)
    assert usage(first, made) == held(tmp_path) == totals(made)
    assert shown["progress"]["events"] == len(numbers)


@pytest.mark.parametrize("at", [1, 2, 3])
@pytest.mark.parametrize("step", STEPS)
def test_a_backfill_gone_at_any_step_ends_with_the_usage_of_what_is_stored(tmp_path, step,
                                                                           at):
    """Six files of 700 events, one worker: five of them go in two requests, the
    smallest one last in a request of its own. The process is gone at one step of one
    of the three publications, or when the engine has answered and the outcome is not
    written down. Both processes together count what the index holds."""
    numbers = write_source(tmp_path, files=6, per_file=700)
    first = Site(tmp_path, Dying(tmp_path, step=step if step in ENGINE_STEPS else None,
                                 at=at), workers=1)
    first.connect()
    if step == "answered":
        die_at_outcome(first, at, killed)
    with pytest.raises(Killed):
        first.tick()
    counted = totals(first)
    first.close()

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert usage(first, made) == held(tmp_path) == totals(made)
    # What the second process counted is its progress: the rest of the index.
    assert shown["progress"]["events"] == len(numbers) - counted[0]
    assert shown["progress"]["bytes"] == held(tmp_path)[1] - counted[1]


@pytest.mark.parametrize("at", [1, 3, 5])
@pytest.mark.parametrize("step", ["saved", "published"])
def test_a_large_file_of_a_backfill_that_is_gone_is_counted_whole(tmp_path, step, at):
    """One file of 8,500 events, which one worker reads as five requests. The process
    is gone at one of them. The requests before it were answered, and are counted by
    then: nothing but the receipt of the last one is left to say that they are
    stored, and that receipt speaks of its own request alone."""
    numbers = write_source(tmp_path, files=1, per_file=8500, slim=True)
    first = Site(tmp_path, Dying(tmp_path, step=step, at=at), workers=1)
    first.connect()
    with pytest.raises(Killed):
        first.tick()
    counted = totals(first)
    assert counted[0] == 2000 * (at - 1) and usage(first) == counted
    first.close()

    made, shown = picked_up(tmp_path, workers=1)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert usage(first, made) == held(tmp_path) == totals(made)
    assert shown["progress"]["events"] == len(numbers) - counted[0]


@pytest.mark.parametrize("mode,shape", [("threads", "objects"), ("threads", "ranges"),
                                        ("processes", "objects"), ("processes", "ranges")])
@pytest.mark.parametrize("step", ["published", "answered"])
def test_a_backfill_of_several_workers_that_is_gone_counts_every_event_once(
        tmp_path, mode, shape, step):
    """Two workers, as threads and as processes, over six files and over one file that
    is read in byte ranges. The process of the backfill is ended for real, with its
    workers. What it had counted is in the state of the connection, and the backfill
    that follows adds what it had not."""
    options = {}
    if shape == "objects":
        numbers = write_source(tmp_path, files=6, per_file=700)
    else:
        numbers = write_source(tmp_path, files=1, per_file=8500, slim=True)
        options["split_kb"] = 128
    safe = mode == "processes"
    made = Site(tmp_path, Dying(tmp_path, process_safe=safe), workers=2, **options)
    made.connect()
    made.close()
    code = start_process(tmp_path, workers=2, process_safe=safe, workers_only=safe,
                         how="all" if safe else "exit",
                         step="published" if step == "published" else None, at=2,
                         outcome=2 if step == "answered" else None, **options)
    assert code in ENDED, code

    made, shown = picked_up(tmp_path, workers=2, process_safe=safe, **options)
    assert shown["status"] == "done", shown["progress"]
    assert stored(tmp_path) == numbers
    assert totals(made) == held(tmp_path)


def test_a_backfill_that_runs_to_its_end_counts_as_it_did(tmp_path):
    """Nothing is gone: the backfill counts each request once, as the engine answers
    it, and a second backfill of the same files counts nothing."""
    numbers = write_source(tmp_path, files=6, per_file=700)
    made = Site(tmp_path, Dying(tmp_path), workers=1)
    first = made.connect()
    made.tick()
    shown = made.backfill(first)
    assert shown["status"] == "done" and stored(tmp_path) == numbers
    assert (shown["progress"]["events"], shown["progress"]["bytes"]) == held(tmp_path)
    assert usage(made) == held(tmp_path) == totals(made)
    second = made.start_another()
    made.tick()
    assert made.backfill(second)["progress"]["events"] == 0
    assert usage(made) == held(tmp_path)


def test_a_backfill_of_a_rule_without_a_connection_counts_a_request_once(tmp_path):
    """An index rule that no connection uses, and its backfill, which is gone when the
    request of two files is published. The next backfill has two workers, and each of
    them gets one of the two files: both ask about the receipt, both are told
    "stored", and the request is counted once. Which requests are counted is kept
    under the rule, where there is no connection to keep it under."""
    numbers = write_source(tmp_path, files=3, per_file=5)
    first = Site(tmp_path, Dying(tmp_path, step="published", at=1), workers=1)
    account = first.api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(tmp_path / "source")}).json_body()
    rule = first.api("POST", "/v1/index-rules", {
        "name": "Audit", "source_type": "custom:json", "index": INDEX, "prefix": "",
        "key_regex": r"\.log$", "storage_account_id": account["id"]})
    assert rule.status == 201, rule.json_body()
    started = first.api("POST", "/v1/backfills", {"index_rule_id": rule.json_body()["id"]})
    assert started.status == 201 and "connection_id" not in started.json_body()
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert stored(tmp_path) == numbers[5:] and usage(first) == (0, 0)

    made, shown = picked_up(tmp_path, workers=2)
    assert shown["status"] == "done", shown["progress"]
    assert shown["progress"]["mode"] == "threads" and stored(tmp_path) == numbers
    assert (shown["progress"]["events"], shown["progress"]["bytes"]) == held(tmp_path)
    assert usage(first, made) == held(tmp_path)


# -- a bucket that is read as files arrive ------------------------------------------------


def live(root, **dying):
    """A process over the folder whose connection reads the files of the source as
    they arrive, without a backfill. The first such process makes the connection:
    before the source has a file, since it reads what arrives after it was made."""
    made = Site(root, Dying(root, **dying))
    if not made.svc.store.list_all("connections"):
        (root / "source").mkdir()
        answer = made.api("POST", "/v1/connections", {
            "source_type": "custom:json", "method": "s3", "name": "Audit", "prefix": "",
            "key_regex": r"\.log$",
            "storage_account": {"type": "local", "path": str(root / "source")}})
        assert answer.status == 201, answer.json_body()
    return made


@pytest.mark.parametrize("at", [1, 2])
@pytest.mark.parametrize("step", ENGINE_STEPS)
def test_a_connection_gone_at_any_step_ends_with_the_usage_of_what_is_stored(tmp_path,
                                                                             step, at):
    """Three files of 900 events, which the connection reads in two requests. The
    process is gone at one step of one of them; the process after it reads on."""
    first = live(tmp_path, step=step, at=at)
    numbers = write_source(tmp_path, files=3, per_file=900)
    with pytest.raises(Killed):
        first.tick()
    first.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert usage(first, made) == held(tmp_path) == totals(made)


@pytest.mark.parametrize("outcome", [1, 2, 3])
def test_a_connection_gone_after_it_counted_a_request_does_not_count_it_again(tmp_path,
                                                                              outcome):
    """The engine has answered, the request is counted, and the process is gone before
    the files of the request are written down as read: their receipt is still with
    them. The process after it asks about that receipt, is told "stored", and counts
    nothing for it."""
    first = live(tmp_path)
    numbers = write_source(tmp_path, files=3, per_file=900)
    die_at_outcome(first, outcome, killed)
    with pytest.raises(Killed):
        first.tick()
    counted = usage(first)
    assert counted[0] in (2000, 2700), "a request was counted before the process was gone"
    first.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert usage(first, made) == held(tmp_path) == totals(made)


@pytest.mark.parametrize("step", ENGINE_STEPS)
def test_a_file_that_is_read_as_several_requests_keeps_a_receipt_that_is_counted(tmp_path,
                                                                                 step):
    """One file of 4,500 events is three requests. While the second is gathered, the
    file still holds the receipt of the first, which was counted when the engine
    answered. The process is gone at the second request: the receipt it leaves is one
    of a counted request (gone before the second is saved) or of the second."""
    first = live(tmp_path, step=step, at=2)
    numbers = write_source(tmp_path, files=1, per_file=4500, slim=True)
    with pytest.raises(Killed):
        first.tick()
    assert usage(first)[0] == 2000
    first.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert usage(first, made) == held(tmp_path) == totals(made)


def test_a_connection_that_is_gone_twice_counts_every_event_once(tmp_path):
    """The process that reads on is gone as well, when it has asked about the receipt
    the first one left and has published its own request."""
    first = live(tmp_path, step="published", at=1)
    numbers = write_source(tmp_path, files=3, per_file=900)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    (tmp_path / "gone").unlink()
    second = live(tmp_path, step="published", at=1)
    with pytest.raises(Killed):
        second.tick()
    assert usage(first, second)[0] == 2000, "the first request, found by its receipt"
    second.close()

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert usage(first, second, made) == held(tmp_path) == totals(made)


def test_a_receipt_the_engine_cannot_tell_of_yet_is_counted_when_it_can(tmp_path):
    """After the restart the engine does not know what became of the receipt. Nothing
    is sent and nothing is counted until it does."""
    first = live(tmp_path, step="published", at=1)
    numbers = write_source(tmp_path, files=2, per_file=5)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    (tmp_path / "silent").write_text("")

    made = live(tmp_path)
    made.tick()
    assert usage(first, made) == (0, 0) and stored(tmp_path) == numbers
    (tmp_path / "silent").unlink()
    made.tick()
    assert usage(first, made) == held(tmp_path) == totals(made)
    made.tick()
    assert usage(first, made) == held(tmp_path), "and once"


def test_a_segment_that_was_never_published_is_counted_when_it_is_sent_again(tmp_path):
    """Gone when the positions are saved and the segment is not part of the index:
    the receipt is void, the events are sent again and counted with that request."""
    first = live(tmp_path, step="saved", at=1)
    numbers = write_source(tmp_path, files=2, per_file=5)
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert stored(tmp_path) == [] and usage(first) == (0, 0)

    made = live(tmp_path)
    made.tick()
    assert stored(tmp_path) == numbers
    assert usage(made) == held(tmp_path) == totals(made)


# -- an API that is polled, and a stream --------------------------------------------------

OKTA = {"source_type": "okta:system", "method": "pull", "name": "Okta", "skip_checks": True,
        "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
STREAM = {"source_type": "custom:json", "method": "stream", "name": "Audit stream",
          "skip_checks": True,
          "config": {"kind": "kinesis", "stream": "audit", "region": "us-east-1"}}


def okta_event(number):
    return {"uuid": "uuid-%d" % number,
            "published": "2026-12-20T11:%02d:00.000Z" % (50 + number),
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "user-%d" % number, "displayName": "Example User"},
            "client": {"ipAddress": "198.51.100.24"}, "outcome": {"result": "SUCCESS"}}


def polling(root, transport, **dying):
    """A process over the folder whose pull connections ask `transport`."""
    made = Site(root, Dying(root, **dying))
    made.svc.clients.collector_transport = transport
    return made


@pytest.mark.parametrize("step", ["saved", "published"])
def test_a_poll_whose_process_is_gone_is_counted_by_the_process_after_it(tmp_path, step):
    """A pull connection polls five events and indexes them. The process is gone when
    the positions are saved, or when the segment is part of the index. The process
    after it indexes what the poll had buffered: by the receipt, or by sending it."""
    events = [okta_event(number) for number in range(5)]
    transport = FakeTransport().quiet()
    transport.add(200, events)
    first = polling(tmp_path, transport, step=step, at=1)
    assert first.api("POST", "/v1/connections", OKTA).status == 201
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert held(tmp_path, "okta-system")[0] == (5 if step == "published" else 0)
    assert usage(first) == (0, 0)

    made = polling(tmp_path, transport)
    made.tick()
    assert held(tmp_path, "okta-system")[0] == 5
    assert usage(first, made) == (5, billed(events)) == totals(made)
    made.tick()
    assert usage(first, made) == (5, billed(events)), "and once"


def test_a_poll_gone_after_it_was_counted_is_not_counted_again(tmp_path):
    """The poll is indexed and counted, and the process is gone before the object
    the poll was buffered in is written down as read."""
    events = [okta_event(number) for number in range(5)]
    transport = FakeTransport().quiet()
    transport.add(200, events)
    first = polling(tmp_path, transport)
    assert first.api("POST", "/v1/connections", OKTA).status == 201
    die_at_outcome(first, 1, killed)
    with pytest.raises(Killed):
        first.tick()
    assert usage(first) == (5, billed(events))
    first.close()

    made = polling(tmp_path, transport)
    made.tick()
    assert held(tmp_path, "okta-system")[0] == 5
    assert usage(first, made) == (5, billed(events)) == totals(made)


def streaming(root, **dying):
    """A process over the folder, and the stream its stream connections read."""
    made = Site(root, Dying(root, **dying))
    return made, stream_readers(made.svc)


@pytest.mark.parametrize("step", ["saved", "published"])
def test_a_stream_whose_process_is_gone_is_counted_by_the_process_after_it(tmp_path, step):
    """A stream connection takes six records off the stream, buffers them and indexes
    them. The process is gone at the publication."""
    first, stream = streaming(tmp_path, step=step, at=1)
    assert first.api("POST", "/v1/connections", STREAM).status == 201
    first.tick()                                  # the reader is opened
    stream.put(StreamBatch([{"timestamp": "2026-12-20T11:00:%02dZ" % number, "n": number}
                            for number in range(6)], {"shard-1": "6"}))
    with pytest.raises(Killed):
        first.tick()
    first.close()
    assert stored(tmp_path) == (list(range(6)) if step == "published" else [])
    assert usage(first) == (0, 0)

    made, _stream = streaming(tmp_path)
    made.tick()
    made.tick()
    assert stored(tmp_path) == list(range(6))
    assert usage(first, made) == held(tmp_path) == totals(made)
    made.tick()
    assert usage(first, made) == held(tmp_path), "and once"


# -- the meter by itself ------------------------------------------------------------------


class Receipts(object):
    """An engine that goes by receipts, as the chunk engine does. It stores a request
    in segments of `cut` events, and before it makes one part of the index it hands
    out the receipt to ask about (`checkpoint_publication`).

    gone: `(segment number from 1, step)`: at that segment the process is gone
    (`Killed`), when the receipt is `saved` or when the segment is `published`.
    refuse: this many events of each segment, the first ones, are rejected.
    """

    def __init__(self, cut=1000, refuse=0):
        self.cut, self.refuse = cut, refuse
        self.gone = None
        self.written = 0
        self.published = {}         # the receipt's segment -> its events
        self.void = set()
        self.asked = []
        self._save = None

    @contextlib.contextmanager
    def checkpoint_publication(self, save):
        self._save = save
        try:
            yield
        finally:
            self._save = None

    def events(self):
        return [event for part in self.published.values() for event in part]

    def ingest(self, name, events):
        events = list(events)
        rejected = 0
        for start in range(0, len(events), self.cut):
            part = events[start:start + self.cut]
            self.written += 1
            segment = "segment-%d" % self.written
            refused = min(self.refuse, len(part))
            if self._save is not None:
                try:
                    self._save({"kind": "receipt", "segment": segment, "index": name,
                                "accepted": start + len(part),
                                "rejected": rejected + refused}, start, rejected)
                except Exception as err:
                    # Not published. The segments before it are, and the error says so.
                    self.void.add(segment)
                    err.accepted, err.rejected = start, rejected
                    raise
            if self.gone == (self.written, "saved"):
                self.void.add(segment)
                raise Killed()
            self.published[segment] = part[refused:]
            rejected += refused
            if self.gone == (self.written, "published"):
                raise Killed()
        return {"ingested": len(events) - rejected, "rejected": rejected}

    def resolve(self, name, pending):
        self.asked.append(dict(pending))
        assert metering.TOKEN_KEY not in pending, "the engine is asked with its own words"
        return pending["segment"] in self.published


def trail_rule():
    return IndexRule(id="trail", name="Trail", index="trail", source_type="test:meter",
                     prefix="trail/", format="cloudtrail", compression="gzip",
                     steps=[{"type": "extract_timestamp", "fields": ["eventTime"]}])


def trail(tmp_path, files, per_file):
    """Files of CloudTrail records in a store. Returns `(the store, the path of a
    file state that outlives a runner)`."""
    store = LocalStore(str(tmp_path / "landed"))
    number = 0
    for index in range(files):
        store.put("trail/part-%02d.json.gz" % index, cloudtrail_file(
            [sample_event(sequence) for sequence in range(number, number + per_file)]))
        number += per_file
    return store, str(tmp_path / "files.db")


class Process(object):
    """One process that reads the store: a runner, its meter, and what the meter was
    told. `ledger`, when given, is the state of a connection as `metering.first_time`
    and `metering.claim` keep it (a dict that outlives the process)."""

    def __init__(self, store, path, engine, ledger=None, **limits):
        self.told = []
        self.files = SqliteFileState(path)
        more = {}
        if ledger is not None:
            state = Ledger(ledger)
            more = dict(first_time=lambda request: metering.first_time(state, "c", request),
                        claim=lambda meter, request: metering.claim(state, "c", meter,
                                                                    request))
        self.meter = MeteredEngine(engine, self.told.append, **more)
        self.runner = IngestRunner(store, self.meter, [trail_rule()], self.files, **limits)

    def run(self):
        try:
            return self.runner.run_once()
        finally:
            self.files.close()

    def counted(self):
        return sum(batch.events for batch in self.told)


class Ledger(object):
    """The part of `connections.state.RuntimeState` the meter writes to."""

    def __init__(self, body):
        self.body = body

    def mutate(self, connection_id, change):
        body = json.loads(json.dumps(self.body))    # as a state gives it back
        change(body)
        self.body.clear()
        self.body.update(json.loads(json.dumps(body)))
        return body


def billed(events):
    return sum(source_bytes(event) for event in events)


@pytest.mark.parametrize("ledger", [None, {}])
def test_the_meter_counts_a_published_request_when_the_next_process_asks(tmp_path, ledger):
    """Two files of four events in one request. The process is gone when the segment
    is published. The next one asks once for each file and counts the request once,
    with its bytes; a third process finds nothing to ask or count."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine = Receipts()
    engine.gone = (1, "published")
    first = Process(store, path, engine, ledger)
    with pytest.raises(Killed):
        first.run()
    assert first.told == [] and len(engine.events()) == 8

    engine.gone = None
    second = Process(store, path, engine, ledger)
    assert second.run().events == 0
    assert len(engine.asked) == 2 and len(engine.events()) == 8
    assert [(batch.events, batch.bytes, batch.rejected) for batch in second.told] == [
        (8, billed(engine.events()), 0)]
    assert second.told[0].request and second.told[0].newest is not None
    third = Process(store, path, engine, ledger)
    assert third.run().events == 0 and third.told == [] and len(engine.asked) == 2


def test_the_meter_counts_nothing_for_a_segment_that_was_not_published(tmp_path):
    store, path = trail(tmp_path, files=2, per_file=4)
    engine = Receipts()
    engine.gone = (1, "saved")
    first = Process(store, path, engine, {})
    with pytest.raises(Killed):
        first.run()
    engine.gone = None
    second = Process(store, path, engine, {})
    assert second.run().events == 8 and len(engine.asked) == 2
    assert [batch.events for batch in second.told] == [8] and second.told[0].request is None
    assert len(engine.events()) == 8


@pytest.mark.parametrize("step,counted", [("saved", [(4, None)]), ("published", [])])
def test_the_segments_before_the_one_in_doubt_are_counted_whatever_became_of_it(
        tmp_path, step, counted):
    """One request of eight events that the engine stores as three segments of three.
    The process is gone at the second. The first segment is stored whatever became of
    the second: the receipt of the second says so, and the next process counts it,
    with the second when that is stored and without it when it is not."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine = Receipts(cut=3)
    engine.gone = (2, step)
    first = Process(store, path, engine, {})
    with pytest.raises(Killed):
        first.run()
    assert first.told == []
    engine.gone = None
    second = Process(store, path, engine, {})
    second.run()
    events = engine.events()
    assert len(events) == 8 and second.counted() == 8
    assert sum(batch.bytes for batch in second.told) == billed(events)
    after_the_fact = [batch for batch in second.told if batch.request]
    assert [batch.events for batch in after_the_fact] == [3 if step == "saved" else 6]


def test_rejected_events_of_a_receipt_are_not_billed(tmp_path):
    """The engine rejects one event of each segment. What the next process counts for
    the receipt says so, and bills the others."""
    store, path = trail(tmp_path, files=1, per_file=8)
    engine = Receipts(cut=4, refuse=1)
    engine.gone = (2, "published")
    first = Process(store, path, engine, {})
    with pytest.raises(Killed):
        first.run()
    engine.gone = None
    second = Process(store, path, engine, {})
    second.run()
    assert [(batch.events, batch.rejected) for batch in second.told] == [(6, 2)]
    assert 0 < second.told[0].bytes < billed(engine.events()) * 8 // 6 + 8


@pytest.mark.parametrize("ledger", [None, {}])
def test_a_request_that_was_counted_leaves_a_receipt_that_counts_only_with_no_ledger(
        tmp_path, ledger):
    """The engine answers, the meter counts, and the process is gone before the files
    are written down. With the state of a connection behind it the meter has written
    the request down, and the next process counts nothing for its receipt. A meter
    without one (a backfill worker) counts it: whoever uses such a meter counts a
    request only after the files are written down, so no such receipt is left."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine = Receipts()
    first = Process(store, path, engine, ledger)
    put = first.files.put

    def gone(record):
        raise Killed()

    first.files.put = gone
    with pytest.raises(Killed):
        first.run()
    first.files.put = put
    assert first.counted() == 8

    second = Process(store, path, engine, ledger)
    assert second.run().events == 0 and len(engine.asked) == 2
    assert second.counted() == (0 if ledger is not None else 8)
    if ledger is not None:
        assert list(ledger[metering.CLAIMS_KEY]) == [first.meter._meter]


def test_what_the_meter_writes_into_a_receipt_holds_nothing_of_an_event(tmp_path):
    store, path = trail(tmp_path, files=1, per_file=6)
    engine = Receipts(cut=4)
    engine.gone = (2, "published")
    with pytest.raises(Killed):
        Process(store, path, engine, {}).run()
    files = SqliteFileState(path)
    info = list(store.list("trail/"))[0]
    request = files.get("trail", info.key, info.etag).pending["request"]
    files.close()
    note = request[metering.TOKEN_KEY]
    assert sorted(note) == ["bytes", "events", "id", "newest", "rejected", "settled"]
    assert sorted(note["settled"]) == ["bytes", "events", "newest", "rejected"]
    assert (note["events"], note["settled"]["events"]) == (2, 4)
    assert all(isinstance(value, (int, float)) for name, value in note.items()
               if name not in ("id", "settled"))
    assert len(note["id"]) == 16 and request["segment"] == "segment-2"


def test_an_engine_without_receipts_has_none_through_the_meter():
    class Plain(object):
        def ingest(self, name, events):
            return {"ingested": len(list(events)), "rejected": 0}

    assert getattr(MeteredEngine(Plain(), lambda batch: None), "checkpoint_publication",
                   None) is None
    assert callable(MeteredEngine(Receipts(), lambda batch: None).checkpoint_publication)


def test_an_event_the_meter_cannot_measure_does_not_stop_the_publication():
    """The meter fails on an event when the receipt is handed out. The receipt goes to
    the runner as the engine made it, the engine publishes, and the failure is counted
    and said once, when the engine answers."""
    engine, saved, said = Receipts(), [], []
    meter = MeteredEngine(engine, lambda batch: None,
                          on_failure=lambda err, index, batch: said.append(type(err).__name__))
    events = [{"_time": "2026-12-20T11:00:00Z", "n": 1}, {"n": {1, 2}, 3: "x"}]
    with meter.checkpoint_publication(lambda pending, known, rejected: saved.append(pending)):
        assert meter.ingest("trail", events) == {"ingested": 2, "rejected": 0}
    assert len(saved) == 1 and metering.TOKEN_KEY not in saved[0]
    assert meter.failures == 1 and said == ["TypeError"]
    assert len(engine.events()) == 2


def test_a_receipt_that_says_what_cannot_be_is_handed_on_as_it_is():
    """The runner refuses a receipt that counts more events than the request has. The
    meter writes nothing into one, so that the runner sees what the engine made."""
    meter = MeteredEngine(Receipts(), lambda batch: None)
    events = [{"n": number} for number in range(3)]
    for pending, known, rejected in [({"accepted": 4, "rejected": 0}, 0, 0),
                                     ({"accepted": 2, "rejected": 3}, 0, 0),
                                     ({"accepted": 2, "rejected": 0}, 2, 0),
                                     ({"accepted": 2, "rejected": 0}, 1, 2),
                                     ({"accepted": True, "rejected": 0}, 0, 0),
                                     ({"rejected": 0}, 0, 0), ("receipt", 0, 0),
                                     ({"accepted": 2}, None, 0)]:
        request = metering._Request("trail", events)
        assert meter._note(request, pending, known, rejected) is pending


def test_the_newest_request_of_each_meter_is_kept_and_no_more_meters_than_the_bound():
    state = Ledger({})
    metering.claim(state, "c", "meter-a", "one")
    metering.claim(state, "c", "meter-b", "two")
    metering.claim(state, "c", "meter-a", "three")
    assert state.body[metering.CLAIMS_KEY] == {"meter-b": ["two"], "meter-a": ["three"]}
    assert list(state.body[metering.CLAIMS_KEY]) == ["meter-b", "meter-a"]
    assert metering.first_time(state, "c", "two") is False
    assert metering.first_time(state, "c", "three") is False
    assert metering.first_time(state, "c", "one") is True, "its receipt is with no file"
    assert metering.first_time(state, "c", "one") is False
    for number in range(metering.REQUESTS_KEPT + 5):
        metering.claim(state, "c", "meter-%d" % number, "request-%d" % number)
    kept = state.body[metering.CLAIMS_KEY]
    assert len(kept) == metering.REQUESTS_KEPT and "meter-a" not in kept
    assert list(kept)[-1] == "meter-%d" % (metering.REQUESTS_KEPT + 4)
    # A backfill writes several down at once, and lets go of them.
    metering.claim(state, "c", "backfill", ["six", "seven"])
    assert metering.first_time(state, "c", "seven") is False
    metering.release(state, "c", "backfill")
    assert "backfill" not in state.body[metering.CLAIMS_KEY]
    assert metering.first_time(state, "c", "seven") is True
    metering.release(state, "c", "backfill")       # nothing to let go of
    # What is there and is no table of names is not read, and is replaced.
    state.body[metering.CLAIMS_KEY] = ["one"]
    assert metering.first_time(state, "c", "four") is True
    metering.claim(state, "c", "meter-a", "five")
    assert state.body[metering.CLAIMS_KEY] == {"meter-a": ["five"]}
    state.body[metering.CLAIMS_KEY] = {"meter-a": "five", "meter-b": [5, "nine"]}
    assert metering.first_time(state, "c", "five") is True
    assert metering.first_time(state, "c", "nine") is False


def test_a_request_is_not_counted_when_it_cannot_be_written_down_first(tmp_path):
    """The state of the connection cannot be written when the engine answers. The
    request is not counted, the failure is said with what was not counted, and the
    engine's answer stands. Its receipt is still with the files: a process that finds
    it there counts the request then."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine, said, told = Receipts(), [], []

    def refuse(meter, request):
        raise OSError("the state cannot be written")

    files = SqliteFileState(path)
    meter = MeteredEngine(engine, told.append, claim=refuse,
                          on_failure=lambda err, index, batch: said.append(
                              (str(err), batch.events)))
    assert IngestRunner(store, meter, [trail_rule()], files).run_once().events == 8
    files.close()
    assert told == [] and said == [("the state cannot be written", 8)] and meter.failures == 1
    assert len(engine.events()) == 8


def test_two_requests_of_one_run_are_each_counted_once_after_the_second_is_gone(tmp_path):
    """Three files of four events in requests of five: the first request is answered
    and counted, the process is gone when the second is published. The next process
    counts the second by its receipt and sends the rest."""
    store, path = trail(tmp_path, files=3, per_file=4)
    engine, ledger = Receipts(), {}
    engine.gone = (2, "published")
    first = Process(store, path, engine, ledger, batch_events=5)
    with pytest.raises(Killed):
        first.run()
    assert first.counted() == 5
    engine.gone = None
    second = Process(store, path, engine, ledger, batch_events=5)
    assert second.run().events == 2
    assert [batch.events for batch in second.told] == [5, 2]
    assert len(engine.events()) == 12 == first.counted() + second.counted()
    records = SqliteFileState(path)
    rows = [records.get("trail", info.key, info.etag) for info in store.list("trail/")]
    records.close()
    assert all(row.status == DONE and row.pending is None for row in rows)


def test_a_receipt_the_engine_cannot_tell_of_stops_the_run_and_counts_nothing(tmp_path):
    store, path = trail(tmp_path, files=1, per_file=4)
    engine = Receipts()
    engine.gone = (1, "published")
    with pytest.raises(Killed):
        Process(store, path, engine, {}).run()
    engine.gone = None
    engine.resolve = lambda name, pending: None
    second = Process(store, path, engine, {})
    with pytest.raises(RunAborted):
        second.run()
    assert second.told == []
    del engine.resolve
    third = Process(store, path, engine, {})
    assert third.run().events == 0 and third.counted() == 4


def test_a_chunk_reports_what_it_found_stored_under_the_name_of_the_request(tmp_path):
    """A worker of a backfill has no state of a connection. What it counts for a
    receipt it reports with the name of the request, and the backfill, which has the
    state, counts a request once however many chunks found it."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine = Receipts()
    engine.gone = (1, "published")
    with pytest.raises(Killed):
        Process(store, path, engine).run()
    engine.gone = None
    files = SqliteFileState(path)
    tasks = [(info, files.get("trail", info.key, info.etag)) for info in store.list("trail/")]
    files.close()
    plan = compile_rule(trail_rule())
    reports = [parallel.run_chunk(store, engine, plan, [task]) for task in tasks]
    names = [report["batches"][0][5] for report in reports]
    assert [report["batches"][0][1] for report in reports] == [8, 8]
    assert names[0] and names[0] == names[1]
    state = Ledger({})
    assert [metering.first_time(state, "c", name) for name in names] == [True, False]


def test_a_request_without_events_has_no_receipt_and_no_count():
    engine, saved, told = Receipts(), [], []
    meter = MeteredEngine(engine, told.append, claim=lambda meter, names: saved.append(names))
    with meter.checkpoint_publication(lambda *given: saved.append(given)):
        assert meter.ingest("trail", []) == {"ingested": 0, "rejected": 0}
    assert saved == [] and told == [] and meter.failures == 0


def test_a_process_gone_between_the_note_and_the_count_leaves_a_request_out_not_in_twice(
        tmp_path):
    """The limit that is left: the meter has written down that it counts the request,
    and the process is gone before the usage is written. The next process finds the
    receipt, is told "stored", and counts nothing: the request is missing from the
    usage, and it is not there twice."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine, ledger = Receipts(), {}
    first = Process(store, path, engine, ledger)

    def gone(batch):
        raise Killed()

    first.meter._on_batch = gone
    with pytest.raises(Killed):
        first.run()
    assert len(engine.events()) == 8 and ledger[metering.CLAIMS_KEY]
    second = Process(store, path, engine, ledger)
    assert second.run().events == 0 and len(engine.asked) == 2
    assert second.told == []


def test_a_receipt_that_two_processes_find_is_counted_by_the_first_to_ask(tmp_path):
    """The reader of a connection and a worker of its backfill come to the two files
    of one request that a process before them published. The reader asks first and
    counts it; what the worker reports under the same name is not counted."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine, ledger = Receipts(), {}
    engine.gone = (1, "published")
    with pytest.raises(Killed):
        Process(store, path, engine, ledger).run()
    engine.gone = None
    files = SqliteFileState(path)
    rows = [files.get("trail", info.key, info.etag) for info in store.list("trail/")]
    files.close()
    told, state = [], Ledger(ledger)
    reader = MeteredEngine(engine, told.append,
                           first_time=lambda name: metering.first_time(state, "c", name))
    assert reader.resolve("trail", rows[0].pending["request"]) is True
    assert [batch.events for batch in told] == [8]
    chunk = []
    worker = MeteredEngine(engine, chunk.append)
    assert worker.resolve("trail", rows[1].pending["request"]) is True
    assert [batch.request for batch in chunk] == [told[0].request]
    assert metering.first_time(state, "c", chunk[0].request) is False
    # And the reader, asked for the second file as well, counts nothing more.
    assert reader.resolve("trail", rows[1].pending["request"]) is True and len(told) == 1


def test_a_receipt_that_could_not_be_saved_is_written_down_with_the_one_before_it(tmp_path):
    """One request of eight events in three segments. The positions of the second
    cannot be saved (a full disk), so it is not published and the request fails with
    the first segment stored. Those three events are counted with the failure. Which
    receipt the files hold then, nobody knows: the meter writes both names down, so
    that neither counts the three events again, and the run after it sends the rest."""
    store, path = trail(tmp_path, files=2, per_file=4)
    engine, ledger = Receipts(cut=3), {}
    first = Process(store, path, engine, ledger)
    save, calls = first.files.checkpoint, [0]

    def full(records):
        calls[0] += 1
        if calls[0] == 2:
            raise OSError("database or disk is full")
        save(records)

    first.files.checkpoint = full
    with pytest.raises(RunAborted):
        first.run()
    assert [batch.events for batch in first.told] == [3] and len(engine.events()) == 3
    assert len(first.told[0].receipt) == 2
    assert ledger[metering.CLAIMS_KEY] == {first.meter._meter: first.told[0].receipt}
    second = Process(store, path, engine, ledger)
    assert second.run().events == 5
    assert [batch.events for batch in second.told] == [5] and len(engine.events()) == 8
    assert engine.asked == [], "the failed run wrote the positions down as it stopped"
