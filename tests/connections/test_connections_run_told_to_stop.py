"""A run that is under way when the service is asked to stop ends at its next page or
batch.

The server stops its connections service when it stops, and when it finds that it lost
the worker lease: another process runs the connections from then on. A run that was
under way went on all the same, to its end: every page of the vendor, every read of the
stream, every file of the listing, beside the process that had taken over.

Now the run is told, and ends where its next page or batch would begin. These tests
stop the service at a known place inside a run: in an answer of the vendor, at an event,
in a read of the stream, in a listing. Then a second service on the same data
directory, which stands for the process that took over, does what is left. Nothing may
be indexed twice and nothing may be lost.

Nothing here is timed. Most tests stop the service from inside the run, which is the
same for the run as a stop from another thread; three do it from another thread.
"""

import gzip
import json
import os
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from connections_conftest import (ACCOUNT, AWS_ENVIRON, Detect, FakeAws, no_feed_network,
                                  trail_records, write_trail)

from trailgrep.collect.okta import OktaSystemLogCollector
from trailgrep.collect.transport import Response
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections import service as service_module
from trailgrep.objstore import LocalStore
from trailgrep.sources import get_source
from trailgrep.streams.runner import StreamBatch

OKTA, TRAIL, NOTION, K8S = "okta-system", "aws-cloudtrail", "notion-audit", "k8s-audit"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
PAGE = 2            # events to a page of the vendor
WAIT = 20.0         # a deadline that only a failure reaches
ROLE = "arn:aws:iam::111122223333:role/trailgrep-log-access"
EXTERNAL_ID = "0123456789abcdef0123456789abcdef"
QUEUE = "https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-log-access-events"
PREFIX = "AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/" % ACCOUNT
#: What a run writes about how it went. A run that was told to stop writes none of it.
VERDICT = ("last_run_at", "last_error", "consecutive_errors", "next_run_at")


def okta_event(number):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % number,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice.example", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


class Pages(object):
    """The vendor: the events of an Okta System Log at or after the `since` a request
    names, `page` to a page, with the link to the next page.

    at: request number to a call that is made while that request is answered.
    refuse: statuses that are answered first, one to a request."""

    def __init__(self, events=(), page=PAGE):
        self.events = list(events)
        self.page = page
        self.requests = []
        self.at = {}
        self.refuse = []

    def __call__(self, request):
        self.requests.append(request)
        during = self.at.pop(len(self.requests), None)
        if during is not None:
            during()
        if self.refuse:
            return Response(self.refuse.pop(0), {}, b'{"errorSummary": "not now"}')
        query = parse_qs(urlsplit(request.url).query)
        since = (query.get("since") or [""])[0]
        first = int((query.get("after") or ["0"])[0])
        found = [event for event in self.events if event["published"][:19] >= since[:19]]
        page = found[first:first + self.page]
        headers = {}
        if len(page) == self.page:
            headers["link"] = '<https://example.okta.com/api/v1/logs?%s>; rel="next"' % (
                urlencode({"since": since, "after": str(first + self.page)}),)
        return Response(200, headers, json.dumps(page).encode("utf-8"))


class StopsAt(Detect):
    """A detect service, which is handed every event before it is sent to the engine.
    It makes `call` when it is handed its `number`-th event."""

    def __init__(self, number, call):
        Detect.__init__(self)
        self.number, self.call = number, call

    def observe(self, event):
        Detect.observe(self, event)
        if len(self.seen) == self.number:
            self.call()
        return 0


class Listed(LocalStore):
    """A folder of files. `at`: `(listing, position)` to a call that is made before the
    file at that position of that listing is handed out, both counted from 1."""

    def __init__(self, root):
        LocalStore.__init__(self, root)
        self.at = {}
        self.listings = 0

    def list(self, prefix=""):
        self.listings += 1
        listing = self.listings
        for position, info in enumerate(LocalStore.list(self, prefix), 1):
            during = self.at.pop((listing, position), None)
            if during is not None:
                during()
            yield info


@pytest.fixture
def vendor(monkeypatch):
    monkeypatch.setattr(OktaSystemLogCollector, "page_size", PAGE)
    return Pages()


@pytest.fixture
def rules(tmp_path):
    """A folder without rule packs: nothing here is about them, and reading the
    shipped ones takes seconds."""
    folder = tmp_path / "rules"
    folder.mkdir()
    return str(folder)


def _service(app, clock, vendor, rules, **clients):
    made = Clients(app.config, collector_transport=vendor, clock=clock,
                   **dict({"sleep": lambda seconds: None}, **clients))
    made.feed_transport = no_feed_network
    return ConnectionsService(app, clients=made, rules_dir=rules)


@pytest.fixture
def svc(app, clock, vendor, rules):
    service = _service(app, clock, vendor, rules)
    app.services["connections"] = service
    return service


@pytest.fixture
def holder(app, clock, vendor, rules):
    """The connections service of the process that took over: a second one on the same
    data directory, with its own worker and its own handle on the runtime state."""
    return _service(app, clock, vendor, rules)


def stored(app, index, name="uuid"):
    return [event[name] for event in app.engine.events(index)]


def verdict(svc, connection_id):
    """What the runs of a connection wrote about how they went."""
    state = svc.state.get(connection_id)
    return {name: state[name] for name in VERDICT if name in state}


def buffer_files(svc):
    return [info.key for info in svc.clients.system_store().list("collect/")]


def _pull(api, vendor, events=8):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True))
    assert made.status == 201, made.json_body()
    vendor.events = [okta_event(number) for number in range(1, events + 1)]
    return made.json_body()["id"]


def _uuids(count):
    return ["uuid-%d" % number for number in range(1, count + 1)]


# --- pull: between the pages of the vendor ------------------------------------------------


def test_a_pull_that_is_told_to_stop_asks_for_no_further_page(
        app, api, svc, holder, vendor, clock):
    """Four pages wait at the vendor. The service is stopped while the first one is
    answered."""
    connection_id = _pull(api, vendor)
    vendor.at[1] = svc.stop
    svc.tick(clock.advance(10))
    assert len(vendor.requests) == 1, (
        "the run asked the vendor for %d more page(s) after it was told to stop"
        % (len(vendor.requests) - 1,))
    # The page it had read is not kept: nothing is saved, so nothing is half done.
    state = svc.state.get(connection_id)
    assert "pending" not in state and "cursor" not in state and "next_poll_at" not in state
    assert stored(app, OKTA) == [] and buffer_files(svc) == []
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert sorted(stored(app, OKTA)) == sorted(_uuids(8))
    assert verdict(holder, connection_id) == {"last_run_at": clock.now}


def test_a_poll_that_came_back_as_the_run_was_told_to_stop_is_not_kept(
        app, api, svc, holder, vendor, clock):
    """The vendor has one page, and the service is stopped while it is answered. A poll
    that was saved now would be one this run does not index any more, beside the poll
    of the process that took over: so it is not saved, and is asked for again."""
    connection_id = _pull(api, vendor, events=1)
    vendor.at[1] = svc.stop
    svc.tick(clock.advance(10))
    state = svc.state.get(connection_id)
    assert "pending" not in state and "cursor" not in state and "next_poll_at" not in state
    assert stored(app, OKTA) == [] and buffer_files(svc) == []
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert stored(app, OKTA) == _uuids(1) and len(vendor.requests) == 2


class OwnCollector(object):
    """A collector that is not one of `trailgrep.collect`: it has no transport through
    which the service could refuse a request. `during` is called inside a poll."""

    errors = ()

    def __init__(self, events):
        self.events = events
        self.polls = 0
        self.during = None

    def poll(self, cursor):
        self.polls += 1
        if self.during is not None:
            self.during()
        return list(self.events), {"read": len(self.events)}


def test_a_collector_of_another_kind_is_polled_whole_and_its_answer_not_kept(
        app, api, svc, holder, vendor, clock):
    connection_id = _pull(api, vendor)
    own = OwnCollector([okta_event(1), okta_event(2)])
    svc.clients.collector_factory = holder.clients.collector_factory = (
        lambda source_type, config: own)
    own.during = svc.stop
    svc.tick(clock.advance(10))
    assert own.polls == 1
    state = svc.state.get(connection_id)
    assert "pending" not in state and "cursor" not in state
    assert stored(app, OKTA) == [] and buffer_files(svc) == []

    # A run that was told to stop before it came to its poll does not ask such a
    # collector at all.
    told = threading.Event()
    told.set()
    svc.worker.run(svc.store.get("connections", connection_id), clock.advance(10), told)
    assert own.polls == 1

    own.during = None
    holder.tick(clock.advance(10))
    assert stored(app, OKTA) == _uuids(2) and own.polls == 2


def test_a_pull_on_a_run_thread_is_told_by_a_stop_from_another_thread(
        app, api, svc, holder, vendor, clock):
    """As the server does it: the service is started, the run is on one of its threads
    and `stop` is called from another. `stop` comes back when the run has ended, and
    that is now at once."""
    connection_id = _pull(api, vendor)
    entered, release, told = threading.Event(), threading.Event(), threading.Event()
    vendor.at[1] = lambda: (entered.set(), release.wait(WAIT))
    svc.start()
    stopper = threading.Thread(target=svc.stop, daemon=True)
    try:
        shutdown = svc._pool.shutdown
        svc._pool.shutdown = lambda *args, **kwargs: (told.set(), shutdown(*args, **kwargs))
        assert svc.tick(clock.advance(10))["ran"] == 1
        assert entered.wait(WAIT), "the run never asked the vendor"
        stopper.start()
        assert told.wait(WAIT), "stop() never came to its runs"
    finally:
        release.set()
    stopper.join(WAIT)
    assert not stopper.is_alive(), "stop() was still waiting for the run"
    assert len(vendor.requests) == 1
    assert not [line for line in app.logs if "still going" in line]
    assert stored(app, OKTA) == [] and verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert sorted(stored(app, OKTA)) == sorted(_uuids(8))


def test_a_run_that_was_told_to_stop_stays_told_when_the_service_starts_again(
        app, api, svc, vendor, clock, monkeypatch):
    """The process lost the lease and has it back before the run came to its next page.
    Another process ran the connection in between, so what the run knows is old: it
    still ends, and the next tick runs the connection from what is saved."""
    monkeypatch.setattr(service_module, "STOP_SECONDS", 0.0)
    connection_id = _pull(api, vendor)
    entered, release = threading.Event(), threading.Event()
    vendor.at[1] = lambda: (entered.set(), release.wait(WAIT))
    run = threading.Thread(target=svc.tick, args=(clock.advance(10),), daemon=True)
    run.start()
    try:
        assert entered.wait(WAIT), "the run never asked the vendor"
        svc.stop()
        svc.start()
    finally:
        release.set()
    try:
        run.join(WAIT)
        assert not run.is_alive()
        assert len(vendor.requests) == 1
        assert stored(app, OKTA) == [] and verdict(svc, connection_id) == {}
    finally:
        svc.stop()
    svc.tick(clock.advance(10))
    assert sorted(stored(app, OKTA)) == sorted(_uuids(8))


def test_a_run_that_begins_as_the_service_stops_is_one_that_was_told(
        app, api, svc, vendor, clock):
    """A run thread looks whether the service is stopping and then begins its run. A
    stop that falls between the two must not be missed by both."""
    connection_id = _pull(api, vendor)
    record = svc.store.get("connections", connection_id)
    run_safely = svc._run_safely

    def between(*args):
        svc.stop()
        return run_safely(*args)
    svc._run_safely = between
    svc._run_queued(record, clock.advance(10))
    assert vendor.requests == [], "the run went on as if nobody had stopped the service"
    assert verdict(svc, connection_id) == {}


def test_a_tick_on_a_stopped_service_does_its_work(app, api, svc, vendor, clock):
    """Only a run that was under way is told. A service that was stopped and not
    started does what a tick asks of it, as before it was ever started."""
    connection_id = _pull(api, vendor)
    svc.stop()
    assert svc.tick(clock.advance(10))["ran"] == 1
    assert sorted(stored(app, OKTA)) == sorted(_uuids(8))
    assert verdict(svc, connection_id) == {"last_run_at": clock.now}


# --- what such a run says about the connection --------------------------------------------


def test_a_run_that_is_told_to_stop_leaves_the_error_streak_as_it_was(
        app, api, svc, holder, vendor, clock):
    """It neither went well nor failed. The streak and the wait that the last failure
    left belong to the process that runs the connection next."""
    connection_id = _pull(api, vendor)
    vendor.refuse = [500, 500, 500, 500]            # one request and its three retries
    svc.tick(clock.advance(10))
    before = verdict(svc, connection_id)
    assert before["consecutive_errors"] == 1 and before["last_error"]["kind"] == "other"

    vendor.at[5] = svc.stop
    svc.tick(clock.advance(10))                     # the wait after one failure is over
    assert len(vendor.requests) == 5
    assert stored(app, OKTA) == []
    assert verdict(svc, connection_id) == before

    holder.tick(clock.advance(10))
    assert sorted(stored(app, OKTA)) == sorted(_uuids(8))
    assert verdict(holder, connection_id) == {"last_run_at": clock.now}


def test_a_request_that_fails_as_the_run_is_told_to_stop_is_not_tried_again(
        app, api, svc, vendor, clock):
    """The vendor answers 500 to the request that is under way. The run would try it
    three more times and then write the failure down, with a wait before the next run."""
    connection_id = _pull(api, vendor)
    vendor.refuse = [500]
    vendor.at[1] = svc.stop
    svc.tick(clock.advance(10))
    assert len(vendor.requests) == 1
    assert verdict(svc, connection_id) == {}


def test_a_pause_of_the_collector_ends_when_the_run_is_told_to_stop(
        app, api, vendor, clock, rules):
    """A collector sits out up to a minute when the vendor says "later". With the real
    `sleep` that pause is over the moment the run is told to stop; a `sleep` that was
    handed in (here, by every other test) is left alone."""
    svc = _service(app, clock, vendor, rules, sleep=None)       # the real one
    app.services["connections"] = svc
    connection_id = _pull(api, vendor, events=1)
    svc.tick(clock.advance(10))
    live = svc.worker.live(connection_id)
    assert live.collector.sleep is not time.sleep, (
        "the collector of a run pauses with time.sleep, which nothing can end")
    live.stop.set()
    live.collector.sleep(3600.0)            # comes back at once

    handed = lambda seconds: None           # noqa: E731
    other = _service(app, clock, vendor, rules, sleep=handed)
    other.tick(clock.advance(1000))
    assert other.worker.live(connection_id).collector.sleep is handed


# --- inside a file: between two events ----------------------------------------------------


def test_a_pull_that_is_told_to_stop_inside_a_buffer_file_is_read_on_from_there(
        app, api, svc, holder, vendor, clock, monkeypatch):
    """One page of six events is saved as a poll and written to a buffer file. The
    service is stopped when the third event of the file is taken."""
    monkeypatch.setattr(OktaSystemLogCollector, "page_size", 1000)
    vendor.page = 1000
    connection_id = _pull(api, vendor, events=6)
    detect = app.services["detect"] = StopsAt(3, svc.stop)
    svc.tick(clock.advance(10))
    assert stored(app, OKTA) == _uuids(3), "the events it had read are sent, and no more"
    assert [event["uuid"] for event in detect.seen] == _uuids(3)
    state = svc.state.get(connection_id)
    assert state["pending"]["keys"] == buffer_files(svc) and "cursor" not in state
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert stored(app, OKTA) == _uuids(6)
    assert [event["uuid"] for event in detect.seen] == _uuids(6), (
        "an event was handed to the detections twice, or not at all")
    state = holder.state.get(connection_id)
    assert "pending" not in state and state["cursor"]["value"]
    assert len(vendor.requests) == 1        # the poll is not asked for a second time


def notion_event(number):
    event = json.loads(json.dumps(get_source("notion:audit").samples[0]))
    event["event"]["id"] = "notion-%d" % number
    event["event"]["timestamp"] = "2026-12-20T11:59:%02d.000Z" % number
    return event


def _pushed(api, files=3):
    """A push connection with `files` buffer files of two events each. Returns its id."""
    made = api("POST", "/v1/connections",
               {"source_type": "notion:audit", "method": "push", "name": "Notion"})
    assert made.status == 201, made.json_body()
    receiver = made.json_body()["receiver"]
    for number in range(files):
        sent = api("POST", urlsplit(receiver["hec_url"]).path,
                   body=(json.dumps(notion_event(2 * number + 1))
                         + json.dumps(notion_event(2 * number + 2))).encode("utf-8"),
                   headers={"Authorization": "Splunk %s" % receiver["token"]})
        assert sent.status == 200, sent.json_body()
    return made.json_body()["id"]


def notion_ids(app):
    return [(event.get("event") or event)["id"] for event in app.engine.events(NOTION)]


def test_a_push_run_that_is_told_to_stop_leaves_the_other_buffer_files_waiting(
        app, api, svc, holder, clock):
    """Three buffer files of two events. The service is stopped at the first event of
    the second file."""
    connection_id = _pushed(api)
    files = svc.state.pending(connection_id)
    assert len(files) == 3
    app.services["detect"] = StopsAt(3, svc.stop)
    svc.tick(clock.advance(10))
    assert notion_ids(app) == ["notion-1", "notion-2", "notion-3"]
    assert svc.state.pending(connection_id) == files[1:], (
        "the first file is done; the one the run stopped in and the last still wait")
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert notion_ids(app) == ["notion-%d" % number for number in range(1, 7)]
    assert holder.state.pending(connection_id) == []


def test_a_push_run_that_is_told_to_stop_looks_for_no_further_buffer_file(
        app, api, svc, holder, clock):
    """A run first looks each waiting file up in the store. The service is stopped
    during the second look. The third file was not looked for, and must not pass for
    one that is gone."""
    connection_id = _pushed(api)
    files = svc.state.pending(connection_id)
    store = svc.clients.system_store()
    looked, real = [], store.list

    def look(prefix=""):
        looked.append(prefix)
        if len(looked) == 2:
            svc.stop()
        return real(prefix)
    store.list = look
    svc.tick(clock.advance(10))
    assert looked == files[:2]
    assert notion_ids(app) == []
    assert svc.state.pending(connection_id) == files
    assert "gone_buffers" not in svc.state.get(connection_id)
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert notion_ids(app) == ["notion-%d" % number for number in range(1, 7)]


# --- a stream: between two reads ----------------------------------------------------------

RECORDS = 6


def audit_event(number):
    event = json.loads(json.dumps(get_source("k8s:audit").samples[0]))
    event["auditID"] = "audit-%d" % number
    return event


class Reader(object):
    """The reader of a stream that holds `records` records and gives one to a read. As
    the readers of Kinesis and Kafka do, it keeps its position in the state it is
    given and starts behind it, and the run keeps there what it wrote into each buffer
    file. `at`: read number to a call that is made during that read."""

    def __init__(self, state, records=RECORDS, at=None):
        self.state = state
        self.records = records
        self.next = int(state.get("shard-1") or 0) + 1
        self.polls = 0
        self.at = dict(at or {})

    def poll(self):
        self.polls += 1
        during = self.at.pop(self.polls, None)
        if during is not None:
            during()
        if self.next > self.records:
            return []
        number, self.next = self.next, self.next + 1
        return [StreamBatch([audit_event(number)], {"shard-1": str(number)})]

    def commit(self, positions):
        self.state.put_many(positions)

    def close(self):
        pass


def _stream(api, svc, **reader):
    """A stream connection of `svc`. Returns its id and the readers the service makes."""
    readers = []

    def factory(config, state):
        readers.append(Reader(state, **reader))
        return readers[-1]
    svc.clients.stream_factory = factory
    made = api("POST", "/v1/connections", {
        "source_type": "k8s:audit", "method": "stream", "name": "EKS audit",
        "skip_checks": True,
        "config": {"kind": "kinesis", "stream": "eks-audit", "region": "us-east-1"}})
    assert made.status == 201, made.json_body()
    return made.json_body()["id"], readers


def _audit_ids(count):
    return ["audit-%d" % number for number in range(1, count + 1)]


def test_a_stream_run_that_is_told_to_stop_reads_no_further(app, api, svc, holder, clock):
    """Six records wait in the stream. The service is stopped during the second read."""
    connection_id, readers = _stream(api, svc, at={2: svc.stop})
    svc.tick(clock.advance(10))
    reader = readers[0]
    assert reader.polls == 2, "the run read the stream %d more time(s)" % (reader.polls - 2,)
    # What it read is kept: two buffer files that wait, and the position behind them.
    assert len(svc.state.pending(connection_id)) == 2
    assert reader.state.get("shard-1") == "2"
    assert stored(app, K8S, "auditID") == []
    assert verdict(svc, connection_id) == {}

    holder.clients.stream_factory = lambda config, state: Reader(state)
    holder.tick(clock.advance(10))
    assert sorted(stored(app, K8S, "auditID")) == _audit_ids(RECORDS)
    assert holder.state.pending(connection_id) == []


def test_a_stream_run_that_is_told_to_stop_looks_for_no_further_buffer_file(
        app, api, svc, holder, clock, engine):
    """Three buffer files wait since a run in which the engine did not answer. A run
    looks each of them up in the store before it indexes them. The service is stopped
    during the second look."""
    connection_id, _ = _stream(api, svc, records=3)
    engine.down = True
    svc.tick(clock.advance(10))
    files = svc.state.pending(connection_id)
    before = verdict(svc, connection_id)
    assert len(files) == 3 and before["consecutive_errors"] == 1
    engine.down = False
    store = svc.clients.system_store()
    looked, real = [], store.list

    def look(prefix=""):
        looked.append(prefix)
        if len(looked) == 2:
            svc.stop()
        return real(prefix)
    store.list = look
    svc.tick(clock.advance(10))                     # the wait after one failure is over
    assert looked == files[:2]
    assert stored(app, K8S, "auditID") == []
    assert svc.state.pending(connection_id) == files
    assert verdict(svc, connection_id) == before

    holder.clients.stream_factory = lambda config, state: Reader(state, records=3)
    holder.tick(clock.advance(10))
    assert sorted(stored(app, K8S, "auditID")) == _audit_ids(3)
    assert holder.state.pending(connection_id) == []


# --- storage: between the files of a listing, and before it -------------------------------


def _trail(api, svc, name="Trail"):
    made = api("POST", "/v1/connections", dict(
        {"source_type": "aws:cloudtrail", "method": "s3", "prefix": "AWSLogs/",
         "storage_account": {"type": "local", "path": svc.bucket.root}}, name=name))
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


@pytest.fixture
def listed(svc, bucket):
    """The folder of every storage account of `svc` is one `Listed` store."""
    svc.bucket = Listed(str(bucket))
    svc.clients.object_store_factory = lambda account: svc.bucket
    return svc.bucket


def test_a_listing_that_is_cut_short_is_made_again_from_the_same_place(
        app, api, svc, holder, listed, bucket, clock):
    """Four files came in half an hour ago, while nothing ran the connection. The
    service is stopped before the third is handed out. A listing passes over what is
    older than a quarter of an hour before the last one, so a listing that was cut
    short must not count as one."""
    connection_id = _trail(api, svc)
    svc.tick(clock.advance(10))                         # nothing there yet
    ago = time.time() - 1800.0
    for number in range(4):
        key = write_trail(bucket, "20261220T11%02dZ_file%d" % (number, number),
                          trail_records(2, start_minute=number))
        os.utime(os.path.join(str(bucket), key), (ago, ago))
    svc.state.update(connection_id, live_since=ago - 1800.0, list_floor=ago - 1800.0)
    before = svc.state.get(connection_id)
    listed.at[(listed.listings + 1, 3)] = svc.stop
    svc.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == [
        "event-0-0", "event-0-1", "event-1-0", "event-1-1"]
    state = svc.state.get(connection_id)
    assert (state["list_floor"], state["next_list_at"]) == (
        before["list_floor"], before["next_list_at"])
    assert verdict(svc, connection_id) == {"last_run_at": before["last_run_at"]}

    holder.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == sorted(
        "event-%d-%d" % (minute, number) for minute in range(4) for number in range(2))
    assert holder.state.get(connection_id)["list_floor"] > before["list_floor"]


def test_a_new_connection_that_is_told_to_stop_looks_for_its_first_file_again(
        app, api, svc, holder, listed, bucket, clock):
    """A new storage connection reads the newest file that is already there. The
    service is stopped while the run looks for it."""
    write_trail(bucket, "20261220T1100Z_older", trail_records(2, start_minute=10))
    write_trail(bucket, "20261220T1115Z_newest", trail_records(2, start_minute=20))
    connection_id = _trail(api, svc)
    listed.at[(listed.listings + 1, 1)] = svc.stop
    svc.tick(clock.advance(10))
    assert stored(app, TRAIL, "eventID") == []
    assert "warm_started" not in svc.state.get(connection_id)
    assert verdict(svc, connection_id) == {}

    holder.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == ["event-20-0", "event-20-1"]
    assert holder.state.get(connection_id)["warm_started"] is True


# --- storage with a notification queue ----------------------------------------------------


@pytest.fixture
def aws():
    return FakeAws()


def _aws_service(app, clock, aws, rules, tmp_path):
    clients = Clients(app.config, aws_transport=aws, clock=clock, sleep=lambda seconds: None,
                      environ=dict(AWS_ENVIRON, HOME=str(tmp_path)))
    clients.feed_transport = no_feed_network
    return ConnectionsService(app, clients=clients, rules_dir=rules)


def _queue(app, api, aws, clock, rules, tmp_path, files):
    """A storage connection with a notification queue on which `files` files of two
    events are announced. Returns its service, its id and what its runs said so far."""
    svc = app.services["connections"] = _aws_service(app, clock, aws, rules, tmp_path)
    made = api("POST", "/v1/connections", {
        "source_type": "aws:cloudtrail", "method": "s3", "name": "Production CloudTrail",
        "prefix": "AWSLogs/", "storage_account": {
            "bucket": "logs-example", "region": "us-east-1", "role_arn": ROLE,
            "external_id": EXTERNAL_ID, "queue_url": QUEUE}})
    assert made.status == 201, made.json_body()
    connection_id = made.json_body()["id"]
    svc.tick(clock.advance(10))                         # nothing announced yet
    for number in range(files):
        key = "%s%s_CloudTrail_us-east-1_20261220T11%02dZ_new.json.gz" % (
            PREFIX, ACCOUNT, 30 + number)
        aws.objects[key] = gzip.compress(json.dumps(
            {"Records": trail_records(2, start_minute=30 + number)}).encode("utf-8"))
        aws.notify(key, "receipt-%d" % number)
    return svc, connection_id, verdict(svc, connection_id)


def _trail_ids(minutes):
    return sorted("event-%d-%d" % (minute, number) for minute in minutes
                  for number in range(2))


def _receives(aws):
    return len([request for request in aws.requests
                if request.headers.get("X-Amz-Target", "").endswith("ReceiveMessage")])


def test_a_queue_run_that_is_told_to_stop_gives_the_other_notifications_back(
        app, api, aws, clock, rules, tmp_path):
    """Three files are announced. The service is stopped at the first event of the
    second. Its notification and the third are back on the queue at once, not after the
    five minutes they would stay hidden."""
    svc, connection_id, before = _queue(app, api, aws, clock, rules, tmp_path, files=3)
    app.services["detect"] = StopsAt(3, svc.stop)
    svc.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == ["event-30-0", "event-30-1", "event-31-0"]
    for receipt in ("receipt-1", "receipt-2"):
        assert receipt not in aws.deleted
        assert receipt not in aws.hidden, "a notification that was not worked off is hidden"
    assert verdict(svc, connection_id) == before

    holder = _aws_service(app, clock, aws, rules, tmp_path)
    holder.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == _trail_ids((30, 31, 32))


def test_a_queue_run_that_is_told_to_stop_does_not_ask_the_queue_again(
        app, api, aws, clock, rules, tmp_path):
    """Twelve files are announced and the queue hands out ten notifications at a time.
    The service is stopped at the last event of the tenth file. The other two are not
    received: they stay as they are, for the process that took over."""
    svc, connection_id, before = _queue(app, api, aws, clock, rules, tmp_path, files=12)
    asked = _receives(aws)
    app.services["detect"] = StopsAt(20, svc.stop)
    svc.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == _trail_ids(range(30, 40))
    assert _receives(aws) == asked + 1, "the run asked the queue again"
    assert aws.released == [] and "receipt-10" not in aws.hidden
    assert verdict(svc, connection_id) == before

    holder = _aws_service(app, clock, aws, rules, tmp_path)
    holder.tick(clock.advance(10))
    assert sorted(stored(app, TRAIL, "eventID")) == _trail_ids(range(30, 42))
