"""What the Quickwit client does when the engine answers less than it was asked, when
two clients act in the same moment, and when a call fails half way. No network: the
requests are answered from a table, or from a stand-in for `urlopen`.

Each test says what must never happen. The answers of the engine are shaped as this
repository records them where it does: the statistics of an index as in the benchmark
results; splits, delete tasks, search totals and `index_uid` as in the lifecycle tests;
the refusal of a second create as in the tests of the ingest node. The receipt of an
ingest is written from the two counters the client has always read. None of them was
read from a live node while this was written.
"""

import copy
import http.client
import json
import os
import socket
import urllib.parse

import pytest
import yaml

import trailgrep.engine.quickwit as quickwit
from trailgrep.engine import (
    MAX_BATCH_BYTES,
    PROVIDER_VARIABLE,
    URL_VARIABLE,
    EngineError,
    QuickwitEngine,
    batches,
    engine_index_id,
    index_config,
    open_engine,
    resolve_provider,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAIN = engine_index_id("main")     # the prefix is a deployment setting
INDEX = "/indexes/" + MAIN
INGEST = "/%s/ingest?commit=auto" % MAIN
SEARCH = "/_elastic/%s/_search" % MAIN
SPLITS = "/indexes/%s/splits" % MAIN
TASKS = "/%s/delete-tasks" % MAIN
MISSING = EngineError("engine returned 404 for GET %s: not found" % INDEX, status=404)
#: The refusal of a second create: 400 and "already exists", as tests/cluster has it.
EXISTS = EngineError("engine returned 400 for POST /indexes: index `%s` already exists" % MAIN,
                     status=400, body={"message": "index `%s` already exists" % MAIN})


class Recorded(QuickwitEngine):
    """The client with `_request` answered from a table: `{(method, path): answer}`. An
    answer that is an exception is raised; one that can be called is called with the
    body of the request."""

    def __init__(self, answers):
        QuickwitEngine.__init__(self, "http://engine.invalid:7280")
        self.answers = answers
        self.sent = []

    def _request(self, method, path, body=None, content_type="application/json"):
        self.sent.append((method, path, body))
        answer = self.answers[(method, path)]
        if isinstance(answer, Exception):
            raise answer
        return answer(body) if callable(answer) else answer


def in_turn(*answers):
    """An answer that is the next of `answers` each time it is asked for."""
    left = list(answers)

    def answer(body):
        found = left.pop(0)
        if isinstance(found, Exception):
            raise found
        return found(body) if callable(found) else found
    return answer


def metadata(profile=None, **changes):
    """What `GET /indexes/{id}` answers for an index of this profile."""
    config = index_config("main", profile=profile)
    config.update(changes)
    return {"version": "0.9", "index_uid": MAIN + ":01JG4T7Z3M8Q5W2X9K6B0YHDRC",
            "index_config": config, "checkpoint": {}, "create_timestamp": 1798110000,
            "sources": []}


def says(caught):
    """The message of a caught EngineError."""
    return str(caught.value)


# ---------------------------------------------------------------- two creates at once


@pytest.mark.parametrize("refusal", [
    EXISTS, EngineError("engine returned 409 for POST /indexes: conflict", status=409)],
    ids=["400 as Quickwit says it", "409"])
@pytest.mark.parametrize("profile", [None, "full", "lean", "slim"])
def test_a_create_that_another_client_got_ahead_of_succeeds(refusal, profile):
    """Two clients find no index and both create it; the engine refuses the second. With
    `exist_ok` the second must never fail for that: the index it asked for is there."""
    engine = Recorded({("GET", INDEX): in_turn(MISSING, metadata(profile), metadata(profile)),
                       ("POST", "/indexes"): refusal})
    engine._caps["main"] = (1e18, "what was known of an index of this name before")
    assert engine.create_index("main", profile=profile) is None
    assert [item[:2] for item in engine.sent] == [
        ("GET", INDEX), ("POST", "/indexes"), ("GET", INDEX), ("GET", INDEX)]
    assert "main" not in engine._caps, "the index is a new one: nothing is known of it yet"


def test_an_index_that_cannot_be_read_after_the_race_is_still_the_index_asked_for():
    """The look at the other client's index is a check, not a condition: a create with
    `exist_ok` must never fail because the index that is there could not be read."""
    engine = Recorded({
        ("GET", INDEX): in_turn(MISSING, {}, EngineError("busy", status=503)),
        ("POST", "/indexes"): EXISTS})
    assert engine.create_index("main", profile="lean") is None
    # An answer without a config is no reason either: only a profile that was read and
    # is another one is.
    engine = Recorded({("GET", INDEX): in_turn(MISSING, {}, {}), ("POST", "/indexes"): EXISTS})
    assert engine.create_index("main", profile="lean") is None


@pytest.mark.parametrize("asked, made, said", [
    ("full", metadata("lean"), "the profile lean"),
    (None, metadata("compact"), "the profile compact"),
    ("slim", metadata("full"), "the profile full"),
    ("lean", metadata("lean", doc_mapping={"mode": "strict", "field_mappings": []}),
     "a strict mapping"),
])
def test_the_index_the_other_client_made_must_be_of_the_profile_asked_for(asked, made, said):
    """A create that lost the race must never report success for an index of another
    profile: the caller would write to, and plan queries for, an index it did not ask
    for. The error names both profiles and changes nothing."""
    engine = Recorded({("GET", INDEX): in_turn(MISSING, made, made),
                       ("POST", "/indexes"): EXISTS})
    with pytest.raises(EngineError) as caught:
        engine.create_index("main", profile=asked)
    assert caught.value.status == 409
    assert said in says(caught) and "the profile %s." % (asked or "full") in says(caught)
    assert [item[0] for item in engine.sent] == ["GET", "POST", "GET", "GET"]


def test_a_create_the_engine_refused_for_another_reason_is_still_an_error():
    """Only "it is there now" turns a refused create into a success."""
    refused = EngineError("engine returned 400 for POST /indexes: bad config", status=400)
    engine = Recorded({("GET", INDEX): MISSING, ("POST", "/indexes"): refused})
    with pytest.raises(EngineError) as caught:
        engine.create_index("main")
    assert caught.value is refused
    assert [item[0] for item in engine.sent] == ["GET", "POST", "GET"]
    # A failure that is not a refusal of this kind is not looked into at all.
    for status in (500, 503, None):
        failed = EngineError("no", status=status)
        engine = Recorded({("GET", INDEX): MISSING, ("POST", "/indexes"): failed})
        with pytest.raises(EngineError) as caught:
            engine.create_index("main")
        assert caught.value is failed and [item[0] for item in engine.sent] == ["GET", "POST"]


def test_without_exist_ok_an_index_that_is_there_is_refused_as_before():
    engine = Recorded({("GET", INDEX): metadata(), ("POST", "/indexes"): EXISTS})
    with pytest.raises(EngineError) as caught:
        engine.create_index("main", exist_ok=False)
    assert caught.value is EXISTS and [item[0] for item in engine.sent] == ["POST"]


# ---------------------------------------------------------------- the identity of an index


def test_the_identity_of_an_index_is_the_one_quickwit_gave_it():
    """`index_uid` is the engine's own, so an index made again under the name has
    another one. An answer without it is "cannot tell" (None) and never a made-up text;
    a missing index is the 404 it is everywhere."""
    first = metadata()
    again = dict(first, index_uid=MAIN + ":01JG4V0C7R4N1P8S5T2E9AWXYZ")
    engine = Recorded({("GET", INDEX): in_turn(first, again)})
    assert engine.index_uid("main") == MAIN + ":01JG4T7Z3M8Q5W2X9K6B0YHDRC"
    assert engine.index_uid("main") == MAIN + ":01JG4V0C7R4N1P8S5T2E9AWXYZ"
    for answer in ({"index_config": {}}, {"index_uid": None}, {"index_uid": ""},
                   {"index_uid": 7}, {"index_uid": {"index_id": MAIN}}, None, []):
        assert Recorded({("GET", INDEX): answer}).index_uid("main") is None, answer
    with pytest.raises(EngineError) as caught:
        Recorded({("GET", INDEX): MISSING}).index_uid("main")
    assert caught.value.status == 404


# ---------------------------------------------------------------- the receipt of an ingest


def receipt(events, rejected=0):
    """A receipt for an ingest request of `events` lines that accounts for all of them."""
    return {"num_docs_for_processing": events, "num_ingested_docs": events - rejected,
            "num_rejected_docs": rejected}


def numbered(count, pad=0):
    """`count` events whose lines are all of one length."""
    return [{"_time": "2026-12-20T10:00:00Z", "_id": "e-%03d" % number, "pad": "x" * pad}
            for number in range(count)]


def ids_of(payload):
    return [json.loads(line).get("_id") for line in payload.split(b"\n")]


class Taking(Recorded):
    """The client whose ingest requests are answered by `plan`, one entry for each
    request: a number is how many of its events the engine refuses, an exception is
    raised, anything else is the receipt as it is. `requests` is the `_id`s of each."""

    def __init__(self, plan):
        Recorded.__init__(self, {("POST", INGEST): self.take})
        self.plan, self.requests = list(plan), []

    def take(self, payload):
        self.requests.append(ids_of(payload))
        answer = self.plan.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return receipt(len(self.requests[-1]), answer)
        return answer


@pytest.fixture
def two_a_request(monkeypatch):
    """Requests that hold two of the events of `numbered` each, in place of 8 MiB."""
    line = len(json.dumps(numbered(1)[0], separators=(",", ":")))
    monkeypatch.setattr(quickwit, "batches",
                        lambda events: batches(events, max_bytes=2 * (line + 1)))


def test_a_receipt_that_accounts_for_every_event_is_counted(two_a_request):
    engine = Taking([0, 1, 0])
    assert engine.ingest("main", numbered(5)) == {"ingested": 4, "rejected": 1}
    assert engine.requests == [["e-000", "e-001"], ["e-002", "e-003"], ["e-004"]]
    assert Taking([2]).ingest("main", numbered(2)) == {"ingested": 0, "rejected": 2}
    assert Taking([]).ingest("main", []) == {"ingested": 0, "rejected": 0}


@pytest.mark.parametrize("answer", [
    {}, None, [], "ok", 3,
    {"num_docs_for_processing": 3},                         # the older ingest service
    {"num_ingested_docs": 3},
    {"num_rejected_docs": 0},
    {"num_ingested_docs": 3, "num_rejected_docs": None},
    {"num_ingested_docs": "3", "num_rejected_docs": 0},
    {"num_ingested_docs": 3.0, "num_rejected_docs": 0},
    {"num_ingested_docs": True, "num_rejected_docs": 2},
    {"num_ingested_docs": 4, "num_rejected_docs": -1},
    {"num_ingested_docs": 2, "num_rejected_docs": 0},        # one event unaccounted for
    {"num_ingested_docs": 3, "num_rejected_docs": 1},        # one more than was sent
    {"num_ingested_docs": 0, "num_rejected_docs": 0},
])
def test_a_receipt_that_does_not_account_for_every_event_is_an_error(answer):
    """An ingest must never be counted as "0 ingested, 0 rejected", or as any other
    figure, on a receipt that does not say so: the caller marks the source done on it
    and nobody looks again. The error shows what the engine did answer."""
    engine = Recorded({("POST", INGEST): answer})
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", numbered(3))
    assert len(engine.sent) == 1, "the request is not sent again: it may have been taken"
    assert "3 events" in says(caught) and repr(answer)[:40] in says(caught)
    assert caught.value.body == answer and caught.value.status is None
    assert (caught.value.accepted, caught.value.rejected) == (0, 0)


def test_an_event_is_one_line_of_its_request_whatever_it_holds():
    """The client counts the events of a request by its lines and holds the receipt
    against that count. An event must never span two lines or leave an empty one, or a
    true receipt would be refused and a short one could pass."""
    events = [{"_id": "a", "text": "one\ntwo\r\nthree\n"}, {"_id": "b", "text": "\u2028\u2029\x85"},
              {"_id": "c", "nested": {"list": ["\n", {"k\n": "\x0b\x0c\x1c\x1e"}]}}, {},
              {"_id": "e", "text": "caf\u00e9 \U0001f512 \u65e5\u672c"}, {"_id": "f", "n": None}]
    [payload] = list(batches(events))
    lines = payload.split(b"\n")
    assert len(lines) == len(events) and all(line.strip() for line in lines)
    assert [json.loads(line) for line in lines] == events
    engine = Taking([0])
    assert engine.ingest("main", events) == {"ingested": len(events), "rejected": 0}


# ---------------------------------------------------------------- a call that fails half way


def test_an_error_in_a_later_request_says_how_many_events_are_settled(two_a_request):
    """One call goes out in several requests. When the first is taken and a later one
    fails, the error must never leave the caller to send the first again: it says how
    many events, from the first given, are settled, and a caller that sends the rest
    has then sent every event once."""
    events = numbered(7)
    engine = Taking([1, 0, EngineError("unavailable", status=503)])
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", events, retries=0)
    assert (caught.value.accepted, caught.value.rejected) == (4, 1)
    assert caught.value.status == 503
    engine.plan = [0, 0]
    rest = events[caught.value.accepted:]
    assert engine.ingest("main", rest) == {"ingested": 3, "rejected": 0}
    sent = [name for request in engine.requests for name in request]
    # The request that failed went out twice, as it must; nothing that was taken did.
    assert sent == ["e-000", "e-001", "e-002", "e-003", "e-004", "e-005", "e-004", "e-005",
                    "e-006"]


@pytest.mark.parametrize("plan, accepted, rejected", [
    ([EngineError("unavailable", status=503)], 0, 0),
    ([0, EngineError("no such index", status=404)], 2, 0),
    ([2, {}], 2, 2),
    ([0, 1, {"num_docs_for_processing": 2}], 4, 1),
    ([0, 0, EngineError("cannot reach the engine")], 4, 0),
    ([0, 0, 0, {"num_ingested_docs": 2, "num_rejected_docs": 0}], 6, 0),
])
def test_the_request_that_failed_is_not_among_the_settled_events(two_a_request, plan, accepted,
                                                                 rejected):
    """Whether the engine stored the events of a request whose answer was an error, was
    lost or cannot be read is not known. They must never be counted as taken, or the
    caller would skip events that are not in the index."""
    engine = Taking(plan)
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", numbered(7), retries=0)
    assert (caught.value.accepted, caught.value.rejected) == (accepted, rejected)
    assert len(engine.requests) == len(plan)


def test_an_event_that_cannot_be_written_stops_the_call_with_the_count_so_far(two_a_request):
    """Not every failure is the engine's. An error of any kind that stops the call
    after a request was taken must carry the count as well."""
    events = numbered(4)
    events[3]["pad"] = "\ud800"                       # not a character: it has no bytes
    engine = Taking([0])
    with pytest.raises(UnicodeEncodeError) as caught:
        engine.ingest("main", events)
    assert engine.requests == [["e-000", "e-001"]]
    assert (caught.value.accepted, caught.value.rejected) == (2, 0)

    def broken():
        yield events[0]
        yield events[1]
        yield events[0]
        raise KeyError("the source of the events failed")
    engine = Taking([1])
    with pytest.raises(KeyError) as caught:
        engine.ingest("main", broken())
    assert (caught.value.accepted, caught.value.rejected) == (2, 1)


def test_the_count_holds_for_requests_of_the_real_size():
    """8 MiB a request: two events of 3 MiB fit in one, the third starts the next."""
    events = numbered(3, pad=3 * 1024 * 1024)
    engine = Taking([0, EngineError("unavailable", status=503)])
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", events, retries=0)
    assert engine.requests == [["e-000", "e-001"], ["e-002"]]
    assert caught.value.accepted == 2
    assert all(len(payload) <= MAX_BATCH_BYTES for payload in batches(events))


def test_a_request_the_engine_pushed_back_is_sent_again_and_counted_once(two_a_request,
                                                                         monkeypatch):
    waits = []
    monkeypatch.setattr(quickwit.time, "sleep", waits.append)
    busy = EngineError("too many requests", status=429)
    engine = Taking([0, busy, EngineError("unavailable", status=503), 1])
    assert engine.ingest("main", numbered(4)) == {"ingested": 3, "rejected": 1}
    assert engine.requests == [["e-000", "e-001"]] + [["e-002", "e-003"]] * 3
    assert waits == [0.25, 0.5]
    # When it goes on pushing back, the call ends with what was taken before.
    engine = Taking([0, busy, busy, busy])
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", numbered(4), retries=2)
    assert caught.value is busy and (busy.accepted, busy.rejected) == (2, 0)


# ---------------------------------------------------------------- an answer that is lost


class Answer(object):
    """What `urlopen` returns, with these bytes as the body."""

    def __init__(self, raw):
        self.raw = raw

    def __enter__(self):
        return self

    def __exit__(self, *failure):
        return False

    def read(self):
        return self.raw


def wire(monkeypatch, *answers):
    """Answer the client's HTTP requests with `answers` in turn; returns the requests."""
    left, requests = list(answers), []

    def urlopen(request, timeout=None):
        requests.append(request)
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Answer(answer)
    monkeypatch.setattr(quickwit.urllib.request, "urlopen", urlopen)
    return requests


@pytest.mark.parametrize("failure, said", [
    (socket.timeout("timed out"), "did not answer"),
    (http.client.RemoteDisconnected("Remote end closed connection"), "did not answer"),
    (ConnectionResetError(54, "Connection reset by peer"), "did not answer"),
    (http.client.IncompleteRead(b"{"), "did not answer"),
    (b"<html>502 Bad Gateway</html>", "is not JSON"),
    (b'{"num_ingested_docs": 2, "num_rej', "is not JSON"),
])
def test_an_answer_that_is_lost_or_is_not_json_is_an_engine_error(monkeypatch, failure, said):
    """A request that went out and whose answer did not come back whole must never leave
    the client as anything but an EngineError: callers tell an engine fault by that
    type, and an ingest writes on it how far the call got."""
    wire(monkeypatch, failure)
    engine = QuickwitEngine("http://engine.invalid:7280")
    with pytest.raises(EngineError) as caught:
        engine.index_exists("main")
    assert said in says(caught) and caught.value.status is None
    assert "GET " + INDEX in says(caught)
    # The second request of an ingest: the first one's events are settled, its own not.
    line = len(json.dumps(numbered(1)[0], separators=(",", ":")))
    monkeypatch.setattr(quickwit, "batches",
                        lambda events: batches(events, max_bytes=2 * (line + 1)))
    requests = wire(monkeypatch, json.dumps(receipt(2)).encode("utf-8"), failure)
    with pytest.raises(EngineError) as caught:
        engine.ingest("main", numbered(4))
    assert (caught.value.accepted, caught.value.rejected) == (2, 0)
    assert [ids_of(request.data) for request in requests] == [["e-000", "e-001"],
                                                              ["e-002", "e-003"]]


def test_an_answer_that_is_whole_is_read_as_before(monkeypatch):
    wire(monkeypatch, b'{"index_config": {"index_id": "x"}}', b"", b"[]")
    engine = QuickwitEngine("http://engine.invalid:7280")
    assert engine._request("GET", INDEX) == {"index_config": {"index_id": "x"}}
    assert engine._request("DELETE", INDEX) is None
    assert engine.list_indexes() == []


# ---------------------------------------------------------------- counts and lists


def total(value, relation="eq", **more):
    """A whole search answer for `size: 0`, in the Elasticsearch form the engine uses."""
    found = {"took": 3, "timed_out": False,
             "_shards": {"total": 2, "successful": 2, "skipped": 0, "failed": 0},
             "hits": {"total": {"value": value, "relation": relation}, "max_score": None,
                      "hits": []}}
    found.update(more)
    return found


NO_TOTAL = [
    None, {}, [], "0", 0,
    {"hits": None}, {"hits": {}}, {"hits": []}, {"hits": {"hits": []}},
    {"hits": {"total": None}}, {"hits": {"total": {}}}, {"hits": {"total": {"value": None}}},
    {"hits": {"total": {"value": "0"}}}, {"hits": {"total": "0"}},
    {"hits": {"total": {"value": 0.0}}}, {"hits": {"total": {"value": False}}},
    {"hits": {"total": {"value": -1}}}, {"hits": {"total": -1}},
    total(0, "gte"), total(0, None),
    total(0, timed_out=True), total(0, approximate=True), total(0, partial=True),
    total(0, unacknowledged=True),
    total(0, _shards={"total": 2, "successful": 1, "skipped": 0, "failed": 1}),
]


@pytest.mark.parametrize("answer", NO_TOTAL, ids=[repr(item)[:60] for item in NO_TOTAL])
def test_a_count_is_the_exact_total_of_the_engine_or_an_error(answer):
    """A deletion is closed when the count of what is left is 0. That 0 must never come
    from an answer that holds no total, holds one that is not a whole number or is only
    a lower bound, or was made without a part of the index."""
    engine = Recorded({("POST", SEARCH): answer})
    with pytest.raises(EngineError) as caught:
        engine.count_delete_query("main", "*")
    assert caught.value.body == answer and "the engine answered" in says(caught)


@pytest.mark.parametrize("answer, count", [
    (total(0), 0), (total(12), 12),
    ({"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}, 0),
    ({"hits": {"total": {"value": 5}}}, 5),
    ({"hits": {"total": 7}}, 7), ({"hits": {"total": 0}}, 0),
])
def test_a_count_the_engine_did_give_is_returned(answer, count):
    assert Recorded({("POST", SEARCH): answer}).count_delete_query("main", "*") == count


@pytest.mark.parametrize("answer", [
    None, {}, "", 0, {"offset": 0, "size": 0}, {"splits": None}, {"splits": {}},
    {"splits": "none"}, [None], ["s1"], {"splits": [{"split_id": "s1"}, None]},
    [{"split_id": "s1", "delete_opstamp": "4"}], [{"split_id": "s1", "delete_opstamp": -1}],
    [{"split_id": "s1", "delete_opstamp": 1.5}], [{"split_id": "s1", "delete_opstamp": True}],
    [{"split_state": "Published", "split_metadata": {"split_id": "s1", "delete_opstamp": []}}],
])
def test_a_split_list_that_cannot_be_read_is_not_an_index_without_splits(answer):
    """A deletion counts as applied when no split is behind its task. An answer without
    the list, or with a split that cannot be read, must never look like "no split is
    behind"."""
    with pytest.raises(EngineError) as caught:
        Recorded({("GET", SPLITS): answer}).splits("main")
    assert "the engine answered" in says(caught)


def test_a_split_that_names_no_delete_task_is_behind_every_task():
    """Reading a missing `delete_opstamp` as 0 keeps a deletion waiting; it is the one
    missing field that is read as a number, because it cannot close anything."""
    engine = Recorded({("GET", SPLITS): {"offset": 0, "size": 3, "splits": [
        {"split_state": "Published", "split_id": "s1", "delete_opstamp": 3, "num_docs": 5},
        {"split_state": "Staged", "split_id": "s2"},
        {"split_state": "Published", "split_id": "s3", "delete_opstamp": None},
        {"split_state": "MarkedForDeletion", "split_id": "s0", "delete_opstamp": "gone"}]}})
    assert [(split["split_id"], split["delete_opstamp"]) for split in engine.splits("main")] \
        == [("s1", 3), ("s2", 0), ("s3", 0)]
    # An index that has no split says so with an empty list, and that is an answer.
    for empty in ([], {"offset": 0, "size": 0, "splits": []}):
        assert Recorded({("GET", SPLITS): empty}).splits("main") == []


@pytest.mark.parametrize("answer", [
    None, {}, "", {"tasks": []}, [None], [{"create_timestamp": 1}], [{"opstamp": None}],
    [{"opstamp": "1"}], [{"opstamp": 1}, {"opstamp": -2}], [{"opstamp": True}]])
def test_delete_tasks_that_cannot_be_read_are_not_an_index_without_tasks(answer):
    with pytest.raises(EngineError):
        Recorded({("GET", TASKS): answer}).delete_tasks("main")
    assert Recorded({("GET", TASKS): []}).delete_tasks("main") == []


@pytest.mark.parametrize("answer", [
    None, {}, [], {"create_timestamp": 1798110000}, {"opstamp": None}, {"opstamp": "7"},
    {"opstamp": 7.5}, {"opstamp": -7}, {"opstamp": True}])
def test_a_delete_task_without_its_number_is_an_engine_error(answer):
    """The number of the task is what the splits are compared with. A task whose number
    did not come back must never be tracked under a made-up one, and the failure must
    be an EngineError like every other."""
    with pytest.raises(EngineError) as caught:
        Recorded({("POST", TASKS): answer}).delete_matching("main", "*")
    assert "opstamp" in says(caught)


@pytest.mark.parametrize("answer", [
    None, {}, "", {"indexes": []}, [None], ["main"], [{}], [{"index_config": None}],
    [{"index_config": {}}], [{"index_config": {"index_id": None}}],
    [{"index_config": {"index_id": MAIN}}, {"index_uid": "x:01"}]])
def test_a_list_of_indexes_that_cannot_be_read_is_not_an_engine_without_indexes(answer):
    """An index that is not in the list counts as deleted, and a pending deletion of its
    events is closed on that. A list that did not come, or an entry without its id,
    must never look like "the index is gone"."""
    with pytest.raises(EngineError) as caught:
        Recorded({("GET", "/indexes"): answer}).list_indexes()
    assert "the engine answered" in says(caught)


def test_a_list_of_indexes_the_engine_did_give_is_read_as_before():
    answer = [{"index_config": {"index_id": engine_index_id("web")}, "index_uid": "w:01"},
              {"index_config": {"index_id": "another-deployment-main"}},
              {"index_config": {"index_id": MAIN}}]
    assert Recorded({("GET", "/indexes"): answer}).list_indexes() == ["main", "web"]
    assert Recorded({("GET", "/indexes"): []}).list_indexes() == []


#: The answer of Quickwit 0.9.3 as bench/results records it, for another index.
DESCRIBED = {"index_id": MAIN, "index_uri": "file:///data/indexes/" + MAIN,
             "max_timestamp": 1797811199, "min_timestamp": 1795219201,
             "num_published_docs": 9234035, "num_published_splits": 24,
             "size_published_docs_uncompressed": 30754722028,
             "size_published_splits": 3832408646, "timestamp_field_name": "_time"}


@pytest.mark.parametrize("answer", [
    None, {}, [], {"index_id": MAIN}, dict(DESCRIBED, num_published_docs=None),
    dict(DESCRIBED, num_published_docs="9234035"), dict(DESCRIBED, num_published_docs=-1),
    dict(DESCRIBED, size_published_splits=None), dict(DESCRIBED, size_published_splits=1.5),
    {"num_published_docs": 3}, {"size_published_splits": 3}])
def test_statistics_without_the_count_or_the_size_are_not_an_empty_index(answer):
    """The event count and the size are shown, summed and used for estimates. Statistics
    that lack them must never read as an index with no events."""
    with pytest.raises(EngineError) as caught:
        Recorded({("GET", INDEX + "/describe"): answer}).describe("main")
    assert "the engine answered" in says(caught)


def test_statistics_the_engine_did_give_are_passed_on():
    assert Recorded({("GET", INDEX + "/describe"): DESCRIBED}).describe("main") == DESCRIBED
    empty = {"num_published_docs": 0, "size_published_splits": 0, "min_timestamp": None,
             "max_timestamp": None}
    assert Recorded({("GET", INDEX + "/describe"): empty}).describe("main") == empty


@pytest.mark.parametrize("answer", [None, {}, [], {"index_config": None},
                                    {"index_config": "none"}, {"index_uid": MAIN + ":01"}])
def test_an_answer_without_the_config_of_the_index_is_not_an_index_with_nothing_set(answer):
    """Read as an empty config, such an answer would say that the index keeps its events
    for ever, that every field has its tokens and that the commit timeout is the
    engine's default. None of these may be said on no evidence."""
    for read in ("retention", "index_caps", "commit_timeout"):
        with pytest.raises(EngineError) as caught:
            getattr(Recorded({("GET", INDEX): answer}), read)("main")
        assert "no config" in says(caught), read
    with pytest.raises(EngineError):
        Recorded({("GET", INDEX): answer}).set_retention("main", 30)


def test_a_config_the_engine_did_give_is_read_as_before():
    engine = Recorded({("GET", INDEX): metadata("lean", retention={"period": "90 days"})})
    assert engine.retention("main") == 90 and engine.commit_timeout("main") == 10.0
    assert engine.index_caps("main").profile == "lean"
    bare = Recorded({("GET", INDEX): {"index_config": {}}})
    assert bare.retention("main") is None and bare.commit_timeout("main") == 60.0


# ---------------------------------------------------------------- what a deletion is closed on


class Settings(object):
    """The store, as far as the list of deletions needs it."""

    def __init__(self, items):
        self.value = {"items": items}

    def get_setting(self, name, default=None):
        # Only the list of deletions is kept here: asked for anything else (the note a
        # restore leaves, say) this store has nothing.
        return self.value if name == "lifecycle.deletions" else default

    def set_setting(self, name, value, actor=None):
        assert name == "lifecycle.deletions", name
        self.value = value


class Server(object):
    """The server, as far as `Deletions.tick` needs it."""

    def __init__(self, engine, items):
        self.engine, self.store, self.logged = engine, Settings(items), []

    def now(self):
        return 1798110000.0

    def log(self, text):
        self.logged.append(text)

    def audit(self, *args, **more):
        pass


def pending_deletion(answers):
    """A server with one deletion whose task (opstamp 3) the engine has yet to confirm,
    on a Quickwit that answers from `answers`."""
    item = {"id": "del-1", "index": "main", "engine_index": "main", "state": "pending",
            "opstamp": 3, "rounds": 1, "engine_query": 'user:"u1"', "start_epoch": None,
            "end_epoch": 1798110000, "exclusion": "user=u1", "count": 4,
            "query": "user=u1", "created_at": "2026-12-24T12:00:00Z"}
    return Server(Recorded(answers), [item])


def confirmed():
    """The answers on which the deletion is rightly closed because its events are gone:
    the index is there, its one split has had the task, and nothing that matches is
    left."""
    return {("GET", "/indexes"): [{"index_config": {"index_id": MAIN}}],
            ("GET", INDEX): metadata(),
            ("GET", SPLITS): {"offset": 0, "size": 1, "splits": [
                {"split_state": "Published", "split_id": "s1", "delete_opstamp": 3}]},
            ("GET", TASKS): [{"opstamp": 3, "create_timestamp": 1798100000}],
            ("POST", SEARCH): total(0)}


#: The answers on which it is rightly closed because the index was deleted.
GONE = {("GET", INDEX): MISSING, ("GET", "/indexes"): []}


@pytest.mark.parametrize("known, path, answer", [
    ({}, ("POST", SEARCH), {}),
    ({}, ("POST", SEARCH), {"hits": {"hits": []}}),
    ({}, ("POST", SEARCH), total(0, _shards={"total": 2, "successful": 1, "failed": 1})),
    ({}, ("GET", SPLITS), {}),
    ({}, ("GET", SPLITS), None),
    (GONE, ("GET", "/indexes"), None),
    (GONE, ("GET", "/indexes"), [{"index_uid": MAIN + ":01"}]),
], ids=["no total", "no total in hits", "a split not searched", "no split list",
        "empty answer for the splits", "empty answer for the indexes", "an index without id"])
def test_a_deletion_is_not_closed_on_an_answer_that_holds_no_evidence(known, path, answer):
    """The events of a pending deletion are hidden until the engine has removed them.
    The deletion must never be marked applied, and the events shown again, because an
    answer of the engine lacked the count, the splits or the indexes it was asked for."""
    from trailgrep.lifecycle.deletions import Deletions
    answers = confirmed()
    answers.update(known)
    app = pending_deletion(answers)
    whole = answers[path]
    answers[path] = answer
    assert Deletions(app).tick() == {"applied": 0, "requeued": 0, "pending": 1}
    [item] = app.store.value["items"]
    assert item["state"] == "pending" and item["exclusion"] == "user=u1"
    assert app.logged, "the log says that the deletion could not be checked"
    # With that answer whole the same deletion is closed: the check above is not passed
    # by a deletion that could never finish.
    answers[path] = whole
    assert Deletions(app).tick() == {"applied": 1, "requeued": 0, "pending": 0}
    [item] = app.store.value["items"]
    assert item["state"] == "applied" and item["exclusion"] is None


# ---------------------------------------------------------------- the live job of CI


def workflow():
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def live_tests(flow, name="live"):
    """`(job, step, environment)` of the step that runs the integration tests in the job
    `live`. The environment is what GitHub gives the step: the `env` of the workflow,
    then of the job, then of the step."""
    job = flow["jobs"][name]
    steps = [step for step in job["steps"] if "-m integration" in str(step.get("run") or "")]
    assert len(steps) == 1, "the job %s has one step that runs the integration tests" % name
    environ = {}
    for level in (flow, job, steps[0]):
        environ.update(level.get("env") or {})
    return job, steps[0], environ


def test_the_live_job_of_ci_runs_its_tests_on_the_quickwit_node_it_starts():
    """The job starts a Quickwit node. Its tests must never run on another engine and
    pass: with no engine named they run on the built-in one, which needs no node, and
    nothing in the job would have asked Quickwit anything."""
    job, step, environ = live_tests(workflow())
    assert resolve_provider(None, environ) == "quickwit", (
        "The step %r of the job live must set %s to quickwit in its env; it resolves to %s."
        % (step.get("name"), PROVIDER_VARIABLE, resolve_provider(None, environ)))
    assert environ.get(URL_VARIABLE), "the step must name the address of the node as well"
    engine = open_engine(environ=environ)
    assert type(engine) is QuickwitEngine and engine.name == "quickwit"
    assert engine.base == environ[URL_VARIABLE].rstrip("/") + "/api/v1"
    # The address is that of the node the job started, and the node is the version the
    # client was measured against.
    started = [str(item.get("run")) for item in job["steps"]
               if "docker run" in str(item.get("run") or "")]
    assert len(started) == 1 and "quickwit/quickwit:0.9.3" in started[0]
    address = urllib.parse.urlsplit(environ[URL_VARIABLE])
    assert "-p %s:%d:%d" % (address.hostname, address.port, address.port) in started[0]
    assert "%s/health/livez" % environ[URL_VARIABLE].rstrip("/") in started[0]


def test_ci_runs_the_live_tests_on_the_built_in_engine_as_well():
    """The built-in engine is what a deployment starts with. Since the job `live` names
    Quickwit, no live test would run on the built-in engine without a job of its own."""
    flow = workflow()
    job, step, environ = live_tests(flow, "live-chunk")
    assert resolve_provider(None, environ) == "chunk"
    assert step["env"].get(PROVIDER_VARIABLE) == "chunk", "named, not left to the default"
    assert str(environ.get(URL_VARIABLE)).startswith("${{ runner.temp }}/"), \
        "a folder of the run, not one in the checkout"
    assert not [item for item in job["steps"] if "docker" in str(item.get("run") or "")], \
        "the built-in engine needs no node"
    assert step["run"] == live_tests(flow)[1]["run"], "the same tests as on Quickwit"


def test_ci_builds_the_rust_reader_and_runs_the_engine_tests_on_it():
    """The unit tests of CI have no library, so they read every chunk with the Python
    reader and skip the tests that need the other. The job `native` runs the tests of
    the crate, builds the library where a source checkout looks for it, and then runs
    the engine tests, which find it there."""
    flow = workflow()
    job = flow["jobs"]["native"]
    runs = [str(step.get("run") or "") for step in job["steps"]]
    build = [at for at, run in enumerate(runs) if run.split()[:1] == ["native/build.sh"]]
    tests = [at for at, run in enumerate(runs) if "pytest" in run and "tests/engine" in run]
    assert len(build) == 1 and len(tests) == 1 and build[0] < tests[0]
    assert "--test" in runs[build[0]].split(), "the unit tests of the crate run as well"
    assert '-m "not integration"' in runs[tests[0]]
    environ = {}
    for level in (flow, job, job["steps"][tests[0]]):
        environ.update(level.get("env") or {})
    # Neither a library from somewhere else nor a reader: the default finds the build.
    assert "TRAILGREP_NATIVE_LIB" not in environ and "TRAILGREP_CHUNK_NATIVE" not in environ
    unit = [str(step.get("run") or "") for step in flow["jobs"]["unit"]["steps"]]
    assert not [run for run in unit if "build.sh" in run or "cargo" in run], \
        "the unit tests stay on the Python reader"


def test_the_check_of_the_live_job_notices_a_step_that_names_no_engine():
    """The workflow as it was: the same step without its `env`."""
    flow = copy.deepcopy(workflow())
    live_tests(flow)[1].pop("env", None)
    environ = live_tests(flow)[2]
    assert resolve_provider(None, environ) == "chunk"
    # A name for another job or step does not reach this one.
    flow["jobs"]["unit"]["env"] = {PROVIDER_VARIABLE: "quickwit"}
    flow["jobs"]["live"]["steps"][0]["env"] = {PROVIDER_VARIABLE: "quickwit"}
    assert resolve_provider(None, live_tests(flow)[2]) == "chunk"
    flow["jobs"]["live"]["env"] = {PROVIDER_VARIABLE: "quickwit"}
    assert resolve_provider(None, live_tests(flow)[2]) == "quickwit"
