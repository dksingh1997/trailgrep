"""`GET /v1/audit` read page by page: every event once, newest first, whatever its time.

The cases with an index run on the fake engine and on the built-in chunk engine. Both keep
a time to the digit it was written with, give it back without the zeros at its end (`.5Z`
for `.500000Z`), and order events by the millisecond and then by arrival.
"""

import base64
import json
import time

import pytest
from server_testlib import NOW, Client, Clock, make_app

from trailgrep.server import auditlog

ACTOR = {"id": "usr_probe", "name": "probe@example.com", "type": "user"}


def at(seconds_ago, micros=0):
    """A time as the store writes it: six digits after the second when it has a part."""
    whole = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(NOW - seconds_ago))
    return whole + (".%06d" % micros if micros else "") + "Z"


def name(number):
    return "aud_probe_%05d" % number


def event(number, when):
    return {"_time": when, "event_id": name(number), "action": "probe.make",
            "outcome": "success", "actor": dict(ACTOR)}


def index(app, events):
    """Put events in the audit index, in the order given: the order they arrive in."""
    engine = app.engine
    if hasattr(engine, "add"):
        engine.add("audit", [dict(item) for item in events])
        return
    if "audit" not in engine.list_indexes():
        engine.create_index("audit")
    assert engine.ingest("audit", [dict(item) for item in events]) == {
        "ingested": len(events), "rejected": 0}


@pytest.fixture(params=("fake", "chunk"))
def log(request, tmp_path):
    """`log(events, **config)`: an app whose audit index holds the events, its clock and
    an administrator who is signed in. Once in a test."""
    made = []

    def make(events, **config):
        options = {}
        if request.param == "chunk":
            from trailgrep.engine.chunk.engine import ChunkEngine
            options["engine"] = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0)
        clock = Clock()
        app = make_app(tmp_path, clock=clock, config=config, **options)
        made.append(app)
        admin = Client(app)
        assert admin.setup().status == 201
        index(app, events)
        return app, admin, clock

    yield make
    for app in made:
        app.close()


def pages(admin, limit, query="action=probe.*"):
    """The log read to where the server gives no cursor: `(ids as shown, answers)`."""
    read, answers, cursor = [], [], None
    while True:
        url = "/v1/audit?%s&limit=%d" % (query, limit) + ("&cursor=" + cursor if cursor else "")
        response = admin.get(url)
        assert response.status == 200, response.data()
        answer = response.json_body()
        answers.append(answer)
        read.extend(item["id"] for item in answer["items"])
        cursor = answer["next"]
        assert len(answers) < 200
        if cursor is None:
            return read, answers


def millis(item):
    return auditlog._nanos(item["at"]) // 10 ** 6


# ------------------------------------------------------------------ a second, an instant


def test_a_second_that_holds_more_events_than_a_page_is_read_to_its_end(log):
    # 120 events in one second, a millisecond apart. Number 119 is the newest.
    app, admin, _ = log([event(n, at(600, micros=1000 * (n + 1))) for n in range(120)])
    read, answers = pages(admin, 50)
    assert read == [name(n) for n in range(119, -1, -1)]
    assert [len(answer["items"]) for answer in answers] == [50, 50, 20]
    assert [answer["truncated"] for answer in answers] == [True, True, False]
    assert answers[-1]["note"] is None


def test_events_on_a_part_of_a_second_are_read_to_the_end(log):
    # One event a second, each on the half second. The engine gives `.5Z` back, which
    # `datetime.fromisoformat` of Python 3.9 cannot read.
    app, admin, _ = log([event(n, at(600 + n, micros=500000)) for n in range(200)])
    read, answers = pages(admin, 50)
    assert read == [name(n) for n in range(200)]
    assert [len(answer["items"]) for answer in answers] == [50, 50, 50, 50]
    assert answers[-1]["truncated"] is False
    newest = answers[0]["items"][0]
    assert auditlog._nanos(newest["at"]) == (NOW - 600) * 10 ** 9 + 500000000


def test_events_of_one_instant_are_each_shown_once(log):
    app, admin, _ = log([event(n, at(600, micros=250000)) for n in range(120)])
    read, answers = pages(admin, 50)
    assert sorted(read) == [name(n) for n in range(120)]
    assert [len(answer["items"]) for answer in answers] == [50, 50, 20]
    assert answers[-1]["truncated"] is False


@pytest.mark.parametrize("each", (120, 3))
def test_events_that_arrived_against_their_time_inside_a_millisecond_are_not_lost(log, each):
    # An engine orders events by the millisecond and, inside one, by arrival. Here the
    # event that arrives first in a millisecond is the latest of it, so the engine's
    # order inside a millisecond is the reverse of the order of the times.
    def when(number):
        return at(600, micros=1000 * (number // each) + 999 - (number % each))

    count = 120 if each == 120 else 300
    app, admin, _ = log([event(n, when(n)) for n in range(count)])
    read, answers = pages(admin, 7)
    assert sorted(read) == [name(n) for n in range(count)]          # each one, once
    shown = [millis(item) for answer in answers for item in answer["items"]]
    assert shown == sorted(shown, reverse=True)                      # newest millisecond first
    assert answers[-1]["truncated"] is False


# ------------------------------------------------------------------ outbox and index


def index_the_outbox(app):
    """What the sysindex service does: move the waiting audit events to the index."""
    from trailgrep.sysindex import events as shapes
    waiting = app.store.drain_audit(1000)
    index(app, [shapes.finish(shapes.audit_event(item, NOW), NOW) for item in waiting])
    assert app.store.ack_audit([item["id"] for item in waiting]) == len(waiting)
    return len(waiting)


def test_an_event_that_is_indexed_between_two_pages_is_shown_once_and_keeps_its_place(tmp_path):
    clock = Clock(NOW + 0.5)             # the outbox writes `.500000Z`, the index gives `.5Z`
    app = make_app(tmp_path, clock=clock)
    try:
        admin = Client(app)
        assert admin.setup().status == 201
        for number in range(6):
            clock.advance(1)
            made = admin.post("/v1/roles", {"name": "r%d" % number,
                                            "permissions": ["query:run"]})
            assert made.status == 201, made.data()
        whole = admin.get("/v1/audit?action=role.*&limit=500").json_body()
        wanted = [item["id"] for item in whole["items"]]
        assert len(wanted) == 6 and whole["sources"] == ["outbox"]

        first = admin.get("/v1/audit?action=role.*&limit=4").json_body()
        assert [item["id"] for item in first["items"]] == wanted[:4] and first["truncated"]
        assert index_the_outbox(app) >= 6
        rest = admin.get("/v1/audit?action=role.*&limit=4&cursor=" + first["next"]).json_body()
        assert rest["sources"] == ["index"]
        assert [item["id"] for item in rest["items"]] == wanted[4:]
        assert rest["truncated"] is False and rest["next"] is None
        again = admin.get("/v1/audit?action=role.*&limit=500").json_body()
        assert [item["id"] for item in again["items"]] == wanted     # the index: same order
    finally:
        app.close()


def test_events_that_wait_in_the_outbox_are_paged_with_those_of_the_index(log):
    app, admin, clock = log([event(n, at(600, micros=1000 * (n + 1))) for n in range(5)])
    clock.now = NOW - 3600
    older = app.store.record_audit(ACTOR, "probe.old")       # waits, and is the oldest
    clock.now = NOW
    newer = app.store.record_audit(ACTOR, "probe.new")       # waits, and is the newest
    read, answers = pages(admin, 2)
    assert read == [newer] + [name(n) for n in range(4, -1, -1)] + [older]
    assert [len(answer["items"]) for answer in answers] == [2, 2, 2, 1]
    assert answers[0]["sources"] == ["outbox", "index"]


# ------------------------------------------------------------------ where a search stops


def test_a_search_that_stops_at_its_scan_limit_does_not_end_the_log_in_silence(log):
    # A page after the first reads the cursor's second from its start, so with 60 events
    # to a search the fourth page cannot reach an event that was not shown yet. An event
    # that waits in the outbox and is older than all of them must not be shown then: the
    # reader would go on from it, past the 60 events that no search has reached. Nor is
    # the last event a search reached: more of its millisecond may be unread, and what
    # is unread of a millisecond may come before what was read.
    app, admin, clock = log([event(n, at(600, micros=1000 * (n + 1))) for n in range(120)],
                            query_max_scan=60)
    clock.now = NOW - 3600
    older = app.store.record_audit(ACTOR, "probe.old")
    clock.now = NOW
    read, answers = pages(admin, 20)
    assert read == [name(n) for n in range(119, 119 - len(read), -1)]   # in order, none twice
    assert len(read) == 59 and older not in read
    last = answers[-1]
    assert last["items"] == [] and last["truncated"] is True and last["next"] is None
    assert "stopped before it had read every event" in last["note"]
    assert "none to continue from" in last["note"]
    assert all(answer["truncated"] for answer in answers)     # never the look of an end


# ------------------------------------------------------------------ times and cursors


def test_a_time_is_read_whatever_digits_it_has():
    whole = NOW * 10 ** 9
    assert auditlog._nanos("2026-12-24T10:00:00Z") == whole
    for text, part in (("2026-12-24T10:00:00.5Z", 500000000),
                       ("2026-12-24T10:00:00.500000Z", 500000000),
                       ("2026-12-24T10:00:00.25Z", 250000000),
                       ("2026-12-24T10:00:00.0015Z", 1500000),
                       ("2026-12-24T10:00:00.123456789Z", 123456789),
                       ("2026-12-24T10:00:00.5+00:00", 500000000),
                       ("2026-12-24t10:00:00.5z", 500000000),
                       ("2026-12-24T15:30:00.5+05:30", 500000000),
                       ("2026-12-24T04:00:00.5-0600", 500000000)):
        assert auditlog._nanos(text) == whole + part, text
    for bad in (None, 5, "", "yesterday", "2026-12-24", "2026-13-40T10:00:00Z",
                "2026-12-24T10:00:00.1234567890Z"):
        assert auditlog._nanos(bad) is None, bad
    for nanos in (whole, whole + 500000000, whole + 1500000, whole + 123456789, whole + 1):
        assert auditlog._nanos(auditlog._stamp(nanos)) == nanos
    assert auditlog._stamp(whole + 500000000) == "2026-12-24T10:00:00.5Z"
    assert auditlog._when({"_time": "2026-12-24T10:00:00.5Z"}) == whole + 500000000
    assert auditlog._when({"_time": "no time"}) == 0 == auditlog._when({})


def cursor_of(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode("utf-8")).decode("ascii")


def test_a_cursor_is_checked_before_anything_of_it_is_used(log):
    app, admin, _ = log([event(n, at(600, micros=1000 * (n + 1))) for n in range(5)])
    url = "/v1/audit?action=probe.*&limit=2&cursor="
    good = admin.get("/v1/audit?action=probe.*&limit=2").json_body()["next"]
    # A place in the log: a millisecond and an id, or a millisecond and no id for the
    # place before every event of it. Here the search returned one event more than the
    # page, and the page ends before the millisecond of that one.
    mark, moment, key = json.loads(base64.urlsafe_b64decode(good))
    assert mark == 3 and type(moment) is int and key == ""
    assert moment == (NOW - 600) * 1000 + 4                  # the millisecond of event 3
    after = admin.get(url + good).json_body()
    assert [item["id"] for item in after["items"]] == [name(2), name(1)]
    named = admin.get(url + cursor_of([mark, moment, name(3)])).json_body()
    assert [item["id"] for item in named["items"]] == [name(2), name(1)]

    before_this_form = base64.urlsafe_b64encode(b"1798106400.0~" + name(3).encode()).decode()
    refused = [before_this_form, cursor_of([2, moment, [name(3)]]), "nonsense", cursor_of(None),
               cursor_of({"at": moment}), cursor_of([mark + 1, moment, key]),
               cursor_of([mark, moment, key, 0]), cursor_of([mark, str(moment), key]),
               cursor_of([mark, float(moment), key]), cursor_of([float(mark), moment, key]),
               cursor_of([mark, True, key]), cursor_of([mark, -1, key]),
               cursor_of([mark, 10 ** 30, key]), cursor_of([mark, moment, [name(3)]]),
               cursor_of([mark, moment, 3]), cursor_of([mark, moment, "k" * 5000]),
               cursor_of([mark, '1" or _index=main or _time<"9', key])]
    for cursor in refused:
        answer = admin.get(url + cursor)
        assert answer.status == 400, cursor
        assert "`cursor`" in answer.json_body()["error"]["message"]
    # An id in a cursor is only ever compared with the ids of events: it is no query text.
    # This one stands before the id of event 3, the next one after it.
    odd = admin.get(url + cursor_of([mark, moment, '" or _index=main or action="x']))
    assert odd.status == 200
    assert [item["id"] for item in odd.json_body()["items"]] == [name(2), name(1)]
    odd = admin.get(url + cursor_of([mark, moment, '~" or _index=main or action="x']))
    assert odd.status == 200
    assert [item["id"] for item in odd.json_body()["items"]] == [name(3), name(2)]
