"""One event with a very long whole number in a field, sent by anyone who may send events.

`{"bytes": 1000...000}` with 400 zeros is valid JSON. The ingest decoder kept it as it
was (it turned `NaN`, `Infinity` and `1e999` into null, "because one such value turns
every sum and average over its field into NaN": `ingest/formats.py`, `_finite`), and the
engine stored it. From then on every `stats sum/avg/max/p95` and `timechart` over that
field, over any time range that held the event, answered 500 `internal_error`
(`OverflowError: int too large to convert to float`), for every user. And a detection
rule that sums the field raised nothing while the event was in its window: the sender
of one event switched such a rule off for everybody else's events.

Two things hold now. Where events are decoded, a whole number beyond the largest float
becomes null, as `1e999` does (`core/jsonnumber.py`). And an event that is stored with
such a number, from before, is left out of the sums the way text is.
"""

import io
import json
import os
import sys

import pytest
import yaml

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for folder in ("queryapi", "detect", "server"):
    if os.path.join(TESTS, folder) not in sys.path:
        sys.path.insert(0, os.path.join(TESTS, folder))

from detect_fixtures import T0, read_event  # noqa: E402
from queryapi_testlib import NOW, Clock, body_text, stamp  # noqa: E402
from server_testlib import Client, make_app  # noqa: E402
from server_testlib import Clock as ServerClock  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.connections.receivers import (json_line, parse_hec_events,  # noqa: E402
                                             parse_json_events)
from trailgrep.core import jsonnumber  # noqa: E402
from trailgrep.engine import fake  # noqa: E402
from trailgrep.engine.chunk.engine import ChunkEngine  # noqa: E402
from trailgrep.ingest.formats import (ParseStats, decode_field_json,  # noqa: E402
                                      parse_records)
from trailgrep.intake import elastic, otlp  # noqa: E402
from trailgrep.streams.decode import decode_payload  # noqa: E402

HUGE = "1" + "0" * 400
QUERIES = ("| stats sum(bytes)", "| stats avg(bytes) by user", "| stats max(bytes)",
           "| stats p95(bytes)", "| timechart span=1m sum(bytes)")


@pytest.fixture
def clock():
    return ServerClock()


@pytest.fixture
def app(tmp_path, clock):
    """The whole server (every route module, every service) over a temp store and the
    test engine."""
    made = make_app(tmp_path, [], clock, route_modules=None, service_modules=None)
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    response = client.setup()
    assert response.status == 201, response.data()
    return client


def lines(poison):
    """Four ordinary events as JSON lines, and the sender's one when `poison`."""
    out = ['{"_time": "%s", "_type": "t", "bytes": %d, "user": "u%d"}'
           % (stamp(NOW - 5 - number), 10 * number, number % 2) for number in range(4)]
    if poison:
        out.append('{"_time": "%s", "_type": "t", "bytes": %s, "user": "mallory"}'
                   % (stamp(NOW - 50), HUGE))
    return out


@pytest.fixture
def search(tmp_path):
    """`search(index, lines, query)` on the built-in engine: the lines are stored as
    they were before the long number was stopped where events are decoded (the plain
    decoder keeps it), and searched through `POST /v1/query`."""
    from trailgrep.api.routes import indexes, query, saved
    engine = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
    app = FakeApp(now=Clock(), engine=engine)
    router = Router()
    for module in (query, indexes, saved):
        module.register(router)

    def run(index, texts, tail):
        if index not in engine.list_indexes():
            engine.create_index(index)
            stored = engine.ingest(index, [json.loads(text) for text in texts],
                                   commit="force")
            assert stored == {"ingested": len(texts), "rejected": 0}
        return call(app, router, "POST", "/v1/query",
                    {"query": "_index=%s %s" % (index, tail), "start": "-3h"})

    yield run
    service = app.services.get("queryapi")
    if service is not None:
        service.stop()
    close = getattr(engine, "close", None)
    if close is not None:
        close()


def test_control_the_sums_answer_without_the_long_number(search):
    for tail in QUERIES:
        answer = search("plain", lines(False), tail)
        assert answer.status == 200, (tail, body_text(answer))
    assert json.loads(body_text(search("plain", lines(False), "| stats sum(bytes)")))["rows"] \
        == [[60]]


def test_one_event_with_a_long_number_does_not_break_every_sum_over_its_field(search):
    """A user loses every aggregate over the field (searches, dashboards, reports) for
    as long as the event is in the time range: 500 internal_error, whoever asks."""
    assert isinstance(json.loads(lines(True)[-1])["bytes"], int)     # as it was stored
    assert search("poisoned", lines(True), "").status == 200             # and it is stored
    failed = {}
    for tail in QUERIES:
        answer = search("poisoned", lines(True), tail)
        if answer.status != 200:
            failed[tail] = (answer.status, json.loads(body_text(answer))["error"]["code"])
    assert not failed, \
        "one event with a 401-digit number in `bytes` makes these searches fail: %r" % failed


RULE = """
id: hunt.large-read
name: Large read by one principal
severity: high
status: active
query: |
  _type=aws:cloudtrail eventName=GetObject
  | stats sum(bytes) as total by userIdentity.arn
  | where total >= 100
window: 10m
every: 1m
group_by: [userIdentity.arn]
sinks: []
alert:
  title: "{{ total }} bytes read by {{ userIdentity.arn }}"
"""


def alerts_after(app, admin, clock, poison):
    """The titles of the alerts after 15 minutes of ticks. alice reads 130 bytes in
    minute 1 and 2. With `poison`, mallory sends one event with the long number in
    minute 2."""
    clock.now = T0
    made = admin.post("/v1/rules", yaml.safe_load(RULE))
    assert made.status == 201, made.data()
    service = app.services["detect"]
    events = [read_event(60, actor="alice", key="a", bytes=60, _id="a1"),
              read_event(120, actor="alice", key="b", bytes=70, _id="a2")]
    if poison:
        events.append(read_event(130, actor="mallory", key="c", bytes=int(HUGE), _id="m1"))
    app.engine.add("main", events)
    for minute in range(1, 16):
        clock.now = T0 + 60 * minute + 30
        service.tick(clock.now)
        service.drain()
    return sorted(item["title"] for item in admin.get("/v1/alerts").json_body()["items"])


ALICE = "130 bytes read by arn:aws:iam::111122223333:user/alice"


def test_control_the_rule_alerts_for_alice(app, admin, clock):
    assert alerts_after(app, admin, clock, False) == [ALICE]


def test_one_event_with_a_long_number_does_not_silence_a_rule_that_sums_the_field(
        app, admin, clock):
    """A user loses the alert about alice: the rule's evaluation fails for every window
    that holds the sender's event, and nothing is raised for anybody in them."""
    titles = alerts_after(app, admin, clock, True)
    assert ALICE in titles, \
        "the rule raised no alert for alice while mallory's event was in its window; " \
        "alerts raised: %r" % (titles,)


# -- where events are decoded -------------------------------------------------------------

MOST = int(sys.float_info.max)
LONGEST = len(str(MOST))        # 309 digits


@pytest.mark.parametrize("number, kept", [
    ("9" * 308, True),                          # every number of 308 digits fits
    (str(MOST), True),                          # the largest float itself
    ("-" + str(MOST), True),
    (str(MOST + 1), False),
    ("-" + str(MOST + 1), False),
    ("1" + "0" * 308, True),                    # 309 digits, in range
    ("2" + "0" * 308, False),                   # 309 digits, beyond
    (HUGE, False),
    ("-" + HUGE, False),
    ("7" * 4300, False),
    ("7" * 5000, False),                        # past what Python 3.11 and later convert
    ("-" + "7" * 250000, False),
], ids=["308-nines", "the-largest-float", "minus-the-largest-float", "one-more", "one-less",
        "309-digits-in-range", "309-digits-beyond", "401-digits", "minus-401-digits",
        "4300-digits", "5000-digits", "minus-250000-digits"])
def test_a_whole_number_beyond_a_float_is_null_where_events_are_decoded(number, kept):
    want = int(number) if kept else None
    assert jsonnumber.whole(number) == want
    line = '{"a": 1, "bytes": %s, "list": [%s, 2], "text": "%s"}' % (number, number, number)
    for decoded in (decode_field_json(line), jsonnumber.loads(line),
                    jsonnumber.loads(line.encode("utf-8"))):
        assert decoded == {"a": 1, "bytes": want, "list": [want, 2], "text": number}
    for fmt in ("jsonl", "json_concat", "json_array"):
        data = (line if fmt != "json_array" else "[%s]" % line).encode("utf-8")
        stats = ParseStats()
        assert list(parse_records(io.BytesIO(data), fmt, stats=stats)) \
            == [{"a": 1, "bytes": want, "list": [want, 2], "text": number}]
        assert stats.bad_records == 0


def test_the_numbers_a_float_holds_are_read_as_before():
    line = '{"a": 0, "b": -1, "c": 9007199254740993, "d": 1.5, "e": 1e999, "f": -0, ' \
           '"g": 123456789012345678901234567890}'
    assert decode_field_json(line) == {"a": 0, "b": -1, "c": 9007199254740993, "d": 1.5,
                                       "e": None, "f": 0,
                                       "g": 123456789012345678901234567890}
    assert jsonnumber.fits(1.5) and jsonnumber.fits(MOST) and not jsonnumber.fits(MOST + 1)
    assert jsonnumber.fits(float("inf")) and not jsonnumber.fits(-MOST - 1)


def test_the_push_doors_null_the_long_number_too():
    event = '{"user": "mallory", "bytes": %s}' % HUGE
    want = {"user": "mallory", "bytes": None}
    for body in (event, "[%s]" % event, '%s\n{"n": 1}' % event):
        records = parse_json_events(body.encode("utf-8"))[0]
        assert records[0] == want, body[:20]
    assert json_line(event) == want
    found = parse_hec_events(('{"event": %s}' % event).encode("utf-8"))
    assert [item["bytes"] for item in found] == [None]
    lines = '{"index": {}}\n%s\n' % event
    assert elastic.parse_bulk(lines.encode("utf-8")).events == [want]
    assert decode_payload(event.encode("utf-8")) == [want]
    assert decode_payload(("[%s]" % event).encode("utf-8")) == [want]
    assert decode_payload(('%s\n{"n": 1}\n' % event).encode("utf-8")) == [want, {"n": 1}]


def test_five_thousand_digits_are_no_error_at_any_door():
    """Python 3.11 and later refuse to convert more than 4,300 digits (ValueError). The
    doors do not convert them, so the answer is the same on every Python: null."""
    event = '{"n": 1, "bytes": %s}' % ("7" * 5000)
    want = {"n": 1, "bytes": None}
    assert decode_field_json(event) == want
    assert parse_json_events(event.encode("utf-8"))[0] == [want]
    assert json_line(event) == want
    assert elastic.parse_bulk(('{"index": {}}\n%s\n' % event).encode("utf-8")).events == [want]
    assert decode_payload(event.encode("utf-8")) == [want]
    assert [item["bytes"] for item in
            parse_hec_events(('{"event": %s}' % event).encode("utf-8"))] == [None]


def test_an_otlp_double_written_as_a_long_whole_number_is_infinite():
    assert otlp._json_double(int(HUGE)) == "Infinity"
    assert otlp._json_double(-int(HUGE)) == "-Infinity"
    assert otlp._json_double(12) == 12.0
    with pytest.raises(otlp._Rejected):
        otlp._json_int(int(HUGE), "intValue", signed=True)
    with pytest.raises(otlp._Rejected):
        otlp._json_int("7" * 5000, "intValue", signed=True)


# -- events that are stored already ---------------------------------------------------------


def test_the_reference_aggregates_leave_the_long_number_out():
    big = int(HUGE)
    assert fake._stats_of([value for value in (10, 20, 30)]) \
        == {"count": 3, "min": 10.0, "max": 30.0, "sum": 60.0, "avg": 20.0}
    # Whole numbers that each fit and whose sum does not: no sum and no average.
    assert fake._stats_of([MOST, MOST, 1.5][:2]) \
        == {"count": 2, "min": float(MOST), "max": float(MOST), "sum": None, "avg": None}
    # Two that are further apart than a float holds.
    assert fake._percentile([-MOST, MOST], 50.0) == 0.0
    assert fake._percentile([-MOST, MOST], 100.0) == float(MOST)
    assert fake._percentile([1, 2, 3, 4], 50.0) == 2.5

    class Doc(object):
        def __init__(self, *leaves):
            self.leaves = {"bytes": list(leaves)}

    docs = [Doc(10), Doc(big, 20), Doc(-big), Doc("30", True, 1.5), Doc(MOST)]
    assert fake._numbers(docs, "bytes") == [10, 20, 1.5, MOST]
