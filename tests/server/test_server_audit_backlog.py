"""`GET /v1/audit` when many audit events wait in the outbox.

An audit event waits in the store's outbox until the `sysindex` service has moved it to
the `_audit` index. Where that service does not run, or is behind, thousands wait, and
the newest of them are the ones a reader came for.

The read used to take the oldest 5,000 waiting events and look no further. With 5,001
waiting, a search for the newest answered with no event, `truncated` false and no cursor:
the look of a log that does not hold the event. The first page of the log showed events
that were not the newest, and nothing led to the ones that were.

Every case here reads through the route, as a caller does.
"""

from datetime import datetime, timedelta, timezone

import pytest
from server_testlib import NOW, Client, Clock, make_app

from trailgrep.server import auditlog
from trailgrep.server.auditlog import QUIET_ACTIONS
from trailgrep.store.errors import ValidationError

ACTOR = {"id": "usr_probe", "name": "probe@example.com", "type": "user"}
#: Where the waiting events of a case start: a day before the clock of the server.
START = NOW - 86400


def wait(app, clock, count, step=1.0, start=START, actions=None, backwards=False):
    """`count` audit events in the outbox, written in one transaction, number 0 first:
    their event ids in that order. Their times are `step` seconds apart; with 0 they
    share one instant. `backwards`: each is written with an earlier time than the one
    before it, as after a clock that was set back."""
    keep = clock.now
    ids = []
    with app.store.transaction() as conn:
        for number in range(count):
            clock.now = start + step * (count - 1 - number if backwards else number)
            action = (actions or {}).get(number, "probe.make")
            ids.append(app.store._audit_event(conn, dict(ACTOR), action, None, "success"))
    clock.now = keep
    return ids


def moment(number, step=1.0, start=START):
    """The time of waiting event `number`, as a `start` or `end` of the route."""
    micros = int(round((start + step * number) * 10 ** 6))
    return (datetime(1970, 1, 1, tzinfo=timezone.utc)
            + timedelta(microseconds=micros)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def looks_take(monkeypatch, count):
    """Have one look at the outbox take `count` waiting events."""
    monkeypatch.setattr(auditlog, "OUTBOX_SCAN", count, raising=False)


@pytest.fixture
def log(tmp_path):
    """`(app, admin, clock)`: a server with no audit index and an administrator who is
    signed in. The outbox holds the few events of the setup, at the time of the clock."""
    clock = Clock()
    app = make_app(tmp_path, clock=clock)
    admin = Client(app)
    assert admin.setup().status == 201
    yield app, admin, clock
    app.close()


def read(admin, query):
    response = admin.get("/v1/audit?" + query)
    assert response.status == 200, response.data()
    return response.json_body()


def pages(admin, limit, query="action=probe.*", cursor=None):
    """The log read to where the server gives no cursor, from its start or from a
    cursor: `(ids as shown, answers)`."""
    shown, answers = [], []
    while True:
        answer = read(admin, "%s&limit=%d" % (query, limit)
                      + ("&cursor=" + cursor if cursor else ""))
        answers.append(answer)
        shown.extend(item["id"] for item in answer["items"])
        cursor = answer["next"]
        assert len(answers) < 400, "the read does not come to an end"
        if cursor is None:
            return shown, answers


def index(app, events):
    app.engine.add("audit", [dict(item) for item in events])


def indexed(name, when, action="probe.make"):
    return {"_time": when, "event_id": name, "action": action, "outcome": "success",
            "actor": dict(ACTOR)}


def index_the_outbox(app):
    """What the sysindex service does: move the waiting audit events to the index."""
    from trailgrep.sysindex import events as shapes
    moved = 0
    while True:
        waiting = app.store.drain_audit(1000)
        if not waiting:
            return moved
        index(app, [shapes.finish(shapes.audit_event(item, NOW), NOW) for item in waiting])
        moved += app.store.ack_audit([item["id"] for item in waiting])


# ------------------------------------------------------------------ the reported failure


@pytest.mark.parametrize("step", (1.0, 0.0), ids=("a second apart", "one instant"))
@pytest.mark.parametrize("count", (1, 2, 4999, 5000, 5001, 12000))
def test_an_event_that_waits_is_found_however_many_wait_with_it(log, count, step):
    app, admin, clock = log
    places = {0: "probe.first", count // 2: "probe.middle", count - 1: "probe.last"}
    ids = wait(app, clock, count, step, actions=places)
    for action in ("probe.last", "probe.first", "probe.middle"):
        wanted = [ids[number] for number, name in places.items() if name == action]
        answer = read(admin, "action=" + action)
        assert [item["id"] for item in answer["items"]] == wanted, action
        assert answer["truncated"] is False and answer["next"] is None
        assert answer["sources"] == ["outbox"] and answer["note"] is None
    # The newest event of all is the one written last: by its time, or by the order of
    # writing where the times are one.
    newest = read(admin, "action=probe.*&limit=1")
    assert [item["id"] for item in newest["items"]] == [ids[-1]]
    assert newest["truncated"] is (count > 1)


def test_a_log_with_no_event_that_waits_ends_where_it_says(log):
    app, admin, clock = log
    # None of the events that wait is the one searched for.
    answer = read(admin, "action=probe.*")
    assert answer["items"] == [] and answer["sources"] == ["outbox"]
    assert answer["truncated"] is False and answer["next"] is None
    # No event waits and there is no index: the log is empty, and the answer says why.
    assert app.store.ack_audit([item["id"] for item in app.store.drain_audit(1000)]) > 0
    assert app.store.audit_backlog() == 0
    answer = read(admin, "limit=500")
    assert answer["items"] == [] and answer["sources"] == []
    assert answer["truncated"] is False and answer["next"] is None
    assert answer["note"] == "The audit index has no events yet."
    # No event waits because the sysindex service has moved every one to the index.
    ids = wait(app, clock, 3)
    assert index_the_outbox(app) == 3 and app.store.audit_backlog() == 0
    answer = read(admin, "action=probe.*")
    assert [item["id"] for item in answer["items"]] == ids[::-1]
    assert answer["sources"] == ["index"] and answer["note"] is None
    assert answer["truncated"] is False and answer["next"] is None


def test_the_log_starts_with_the_newest_events_that_wait(log):
    app, admin, clock = log
    ids = wait(app, clock, 6000)
    answer = read(admin, "action=probe.*&limit=5")
    assert [item["id"] for item in answer["items"]] == ids[:-6:-1]
    assert answer["truncated"] is True and answer["next"]
    # Without a filter the events of the setup come first: they are a day newer.
    whole = read(admin, "limit=500")
    times = [item["at"] for item in whole["items"]]
    assert times == sorted(times, reverse=True) and len(times) == 500
    assert ids[-1] in [item["id"] for item in whole["items"]]


def test_a_time_range_is_read_whole_behind_thousands_of_older_events(log):
    app, admin, clock = log
    ids = wait(app, clock, 6000)
    answer = read(admin, "action=probe.*&start=%s&end=%s" % (moment(5990), moment(5995)))
    assert [item["id"] for item in answer["items"]] == ids[5994:5989:-1]
    assert answer["truncated"] is False and answer["next"] is None
    oldest = read(admin, "action=probe.*&end=%s" % moment(3))
    assert [item["id"] for item in oldest["items"]] == ids[2::-1]
    assert oldest["truncated"] is False


def test_home_shows_the_newest_activity_behind_thousands_of_quiet_events(log):
    app, admin, clock = log
    quiet = {number: QUIET_ACTIONS[0] for number in range(6000)}
    quiet.update({6000: "rule.update", 6001: "role.create", 6002: "user.delete"})
    wait(app, clock, 6003, start=NOW - 7000, actions=quiet)
    recent = admin.get("/v1/home").json_body()["recent_activity"]
    # The events of the setup are newer still, and Home shows ten.
    late = ("user.delete", "role.create", "rule.update")
    assert [item["action"] for item in recent["items"] if item["action"] in late] == list(late)


# ------------------------------------------------------------------ page by page


def test_twelve_thousand_waiting_events_are_paged_each_once_newest_first(log):
    app, admin, clock = log
    ids = wait(app, clock, 12000, step=0.001)
    shown, answers = pages(admin, 500)
    assert shown == ids[::-1]
    assert [len(answer["items"]) for answer in answers] == [500] * 24
    assert [answer["truncated"] for answer in answers] == [True] * 23 + [False]
    assert all(answer["note"] is None for answer in answers)


@pytest.mark.parametrize("scan", (None, 100), ids=("a look takes all", "a look takes 100"))
def test_events_of_one_instant_that_wait_are_paged_each_once(log, monkeypatch, scan):
    # More events in one millisecond than a look takes: the look stops inside the
    # millisecond, and the read after it goes on inside it.
    app, admin, clock = log
    if scan:
        looks_take(monkeypatch, scan)
    ids = wait(app, clock, 1200, step=0.0)
    shown, answers = pages(admin, 100)
    assert shown == ids[::-1]
    assert answers[-1]["truncated"] is False


def test_events_written_against_the_clock_are_read_by_their_time(log, monkeypatch):
    # The outbox is kept in the order of writing. After a clock was set back that is
    # not the order of the times, and the log is read by time.
    app, admin, clock = log
    looks_take(monkeypatch, 100)
    ids = wait(app, clock, 700, backwards=True)       # number 0 is the newest
    shown, answers = pages(admin, 30)
    assert shown == ids
    one = read(admin, "action=probe.*&limit=1")
    assert [item["id"] for item in one["items"]] == [ids[0]]


def test_events_that_are_written_while_the_log_is_read_do_not_disturb_the_read(log):
    app, admin, clock = log
    ids = wait(app, clock, 300)
    first = read(admin, "action=probe.*&limit=100")
    assert [item["id"] for item in first["items"]] == ids[:199:-1]
    later = wait(app, clock, 50, start=START + 1000)            # newer than all of them
    rest, answers = pages(admin, 100, cursor=first["next"])
    assert rest == ids[199::-1]
    assert answers[-1]["truncated"] is False
    again, _ = pages(admin, 100)
    assert again == later[::-1] + ids[::-1]


# ------------------------------------------------------------------ where a look stops


def test_a_look_that_stops_says_so_and_the_cursor_reaches_the_event(log, monkeypatch):
    # One event matches, behind 999 that do not, and a look takes 100. Every answer
    # before the one with the event says that older events may match and how to go on.
    app, admin, clock = log
    looks_take(monkeypatch, 100)
    ids = wait(app, clock, 1000, actions={0: "probe.first"})
    shown, answers = pages(admin, 50, "action=probe.first")
    assert shown == [ids[0]]
    assert 9 <= len(answers) <= 12
    for answer in answers[:-1]:
        assert answer["items"] == [] and answer["truncated"] is True and answer["next"]
        assert "audit events wait to be indexed" in answer["note"]
        assert "`next` goes on where this read stopped" in answer["note"]
    assert answers[-1]["truncated"] is False and answers[-1]["note"] is None
    # The same search with one look that takes them all.
    looks_take(monkeypatch, 20000)
    assert [item["id"] for item in read(admin, "action=probe.first")["items"]] == [ids[0]]


def test_a_look_that_stops_shows_what_it_found_and_goes_on_after_it(log, monkeypatch):
    # Every seventh event matches: a look of 64 finds nine, fewer than a page of 20.
    app, admin, clock = log
    looks_take(monkeypatch, 64)
    sevens = {number: "probe.seven" for number in range(0, 1000, 7)}
    ids = wait(app, clock, 1000, actions=sevens)
    shown, answers = pages(admin, 20, "action=probe.seven")
    assert shown == [ids[number] for number in sorted(sevens, reverse=True)]
    assert all(answer["truncated"] for answer in answers[:-1])
    assert answers[-1]["truncated"] is False
    assert all(0 < len(answer["items"]) < 20 for answer in answers[:-1])
    # No event is read twice by the server either: each answer goes on where the one
    # before it stopped, so the answers are about as many as the looks the outbox needs.
    assert len(answers) <= 1000 // 64 + 3


def test_a_page_that_fills_before_the_look_ends_is_not_called_cut_short(log, monkeypatch):
    app, admin, clock = log
    looks_take(monkeypatch, 100)
    ids = wait(app, clock, 1000)
    shown, answers = pages(admin, 30)
    assert shown == ids[::-1]
    assert all(answer["note"] is None for answer in answers)
    assert [answer["truncated"] for answer in answers] == [True] * 33 + [False]


def test_the_number_of_events_a_look_takes_is_a_setting(monkeypatch):
    for text, wanted in ((None, 20000), ("", 20000), ("500", 500), ("7", 100),
                         ("99999999", 1000000), ("many", 20000), ("2.5", 20000)):
        if text is None:
            monkeypatch.delenv("TRAILGREP_AUDIT_OUTBOX_SCAN", raising=False)
        else:
            monkeypatch.setenv("TRAILGREP_AUDIT_OUTBOX_SCAN", text)
        assert auditlog._outbox_scan() == wanted, text
    assert auditlog.OUTBOX_SCAN_VARIABLE == "TRAILGREP_AUDIT_OUTBOX_SCAN"


# ------------------------------------------------------------------ outbox and index


@pytest.mark.parametrize("scan", (None, 4), ids=("a look takes all", "a look takes 4"))
def test_waiting_and_indexed_events_of_the_same_times_are_each_shown_once(log, monkeypatch, scan):
    app, admin, clock = log
    if scan:
        looks_take(monkeypatch, scan)
    ids = wait(app, clock, 10)
    index(app, [indexed("aud_indexed_%02d" % number, moment(number)) for number in range(10)])
    shown, answers = pages(admin, 3)
    # At one time the events stand by their ids, whether they wait or are indexed: here
    # the indexed one comes first. It is the order they keep once all are indexed.
    wanted = []
    for number in range(9, -1, -1):
        wanted += ["aud_indexed_%02d" % number, ids[number]]
    assert shown == wanted
    assert answers[0]["sources"] == ["outbox", "index"]
    assert answers[-1]["truncated"] is False
    index_the_outbox(app)
    assert pages(admin, 3)[0] == wanted


def test_an_indexed_event_is_not_shown_before_newer_ones_that_wait_unread(log, monkeypatch):
    # The outbox: 1,000 events of which numbers 10 and 500 match. The index: one event
    # between the two, one before both and one after both. A look takes 100, so the
    # first pages cannot know yet what waits between the indexed events.
    app, admin, clock = log
    looks_take(monkeypatch, 100)
    others = {number: "other.make" for number in range(1000)}
    others.update({10: "probe.make", 500: "probe.make"})
    ids = wait(app, clock, 1000, actions=others)
    index(app, [indexed("aud_after", moment(700.5)), indexed("aud_between", moment(200.5)),
                indexed("aud_before", moment(-5000))])
    shown, answers = pages(admin, 50)
    assert shown == ["aud_after", ids[500], "aud_between", ids[10], "aud_before"]
    assert all(answer["truncated"] for answer in answers[:-1])
    assert answers[-1]["truncated"] is False


def test_an_index_that_holds_more_than_a_search_returns_and_a_look_that_stops(log, monkeypatch):
    # 60 indexed events are newer than everything that waits; one waiting event, the
    # oldest of 40, matches. Both sources give their events a part at a time.
    app, admin, clock = log
    looks_take(monkeypatch, 5)
    others = {number: "other.make" for number in range(1, 40)}
    ids = wait(app, clock, 40, actions=others)
    index(app, [indexed("aud_indexed_%02d" % number, moment(100 + number)) for number in range(60)])
    shown, answers = pages(admin, 10)
    assert shown == ["aud_indexed_%02d" % number for number in range(59, -1, -1)] + [ids[0]]
    assert answers[-1]["truncated"] is False


def test_events_that_are_indexed_while_the_outbox_is_read_are_still_shown_once(log, monkeypatch):
    # Between two lots of one look at the outbox, the sysindex service moves every
    # waiting event to the index: the rest of the look finds nothing, the index has all.
    app, admin, clock = log
    marks = {number: "probe.mark" for number in range(0, 300, 10)}
    ids = wait(app, clock, 300, actions=marks)
    lots = app.store.waiting_audit
    sizes = []

    def then_the_move(*bounds):
        lot = lots(*bounds)
        sizes.append(len(lot))
        if len(sizes) == 1:
            assert index_the_outbox(app) >= 300
        return lot

    monkeypatch.setattr(app.store, "waiting_audit", then_the_move)
    answer = read(admin, "action=probe.mark&limit=50")
    assert sizes[0] > 0 and sizes[1:] == [0]
    assert [item["id"] for item in answer["items"]] == [ids[number]
                                                        for number in sorted(marks, reverse=True)]
    assert answer["truncated"] is False and answer["sources"] == ["outbox", "index"]


def test_an_event_that_is_indexed_between_two_looks_that_stop_is_shown_once(log, monkeypatch):
    app, admin, clock = log
    looks_take(monkeypatch, 50)
    sevens = {number: "probe.seven" for number in range(0, 400, 7)}
    ids = wait(app, clock, 400, actions=sevens)
    wanted = [ids[number] for number in sorted(sevens, reverse=True)]
    first = read(admin, "action=probe.seven&limit=20")
    assert first["truncated"] and first["next"] and first["items"]
    assert index_the_outbox(app) >= 400
    rest, answers = pages(admin, 20, "action=probe.seven", first["next"])
    assert [item["id"] for item in first["items"]] + rest == wanted
    assert answers[-1]["sources"] == ["index"] and answers[-1]["truncated"] is False


# ------------------------------------------------------------------ the store


def test_the_store_gives_the_waiting_events_in_the_order_of_the_log(log):
    app, admin, clock = log
    store = app.store

    def names(events):
        return [event["event_id"] for event in events]

    setup = store.waiting_audit(limit=100)
    ids = wait(app, clock, 5, start=NOW + 10)                  # newer than the setup
    events = store.waiting_audit(limit=100)
    assert names(events[:5]) == ids[::-1] and events[5:] == setup
    # Each is what `drain_audit` gives, and nothing is taken out by a read.
    assert sorted(events, key=lambda event: event["id"]) == store.drain_audit(100)
    assert [event["_time"] for event in events[:5]] == [moment(14 - number, start=NOW)
                                                        for number in range(5)]
    # After a place: the events that follow it in the log.
    place = ((NOW + 12) * 1000, ids[2])
    assert names(store.waiting_audit(place, limit=2)) == [ids[1], ids[0]]
    assert names(store.waiting_audit(((NOW + 12) * 1000, ""), limit=2)) == [ids[1], ids[0]]
    assert names(store.waiting_audit(((NOW + 12) * 1000 + 1, ""), limit=1)) == [ids[2]]
    assert names(store.waiting_audit(((NOW + 12) * 1000, "~"), limit=1)) == [ids[2]]
    # From a millisecond on, and between a place and a millisecond.
    since = (NOW + 13) * 1000
    assert names(store.waiting_audit(since=since)) == [ids[4], ids[3]]
    assert names(store.waiting_audit(place, (NOW + 11) * 1000)) == [ids[1]]
    assert store.waiting_audit(place, since) == []
    # Events of one time: the last written first.
    same = wait(app, clock, 3, step=0.0, start=NOW + 100)
    top = store.waiting_audit(limit=3)
    assert names(top) == same[::-1]
    # An event that was acknowledged is gone.
    assert store.ack_audit([top[0]["id"]]) == 1
    assert names(store.waiting_audit(limit=2)) == same[1::-1]
    assert store.audit_backlog() == len(events) + 2
    # Bounds outside the times an outbox can hold.
    assert store.waiting_audit((-5, "")) == [] and store.waiting_audit(since=10 ** 18) == []
    assert len(store.waiting_audit((10 ** 18, ""), -5, 1000)) == len(events) + 2
    for bad in ({"limit": 0}, {"limit": True}, {"limit": 2.5}, {"below": 5},
                {"below": (1.5, "")}, {"below": (5, None)}, {"below": [5, ""]},
                {"below": (True, "")}, {"since": "2026"}, {"since": True}, {"since": 1.5}):
        with pytest.raises(ValidationError):
            store.waiting_audit(**bad)


def test_a_time_of_the_outbox_is_made_of_whole_numbers():
    from trailgrep.store.audit import outbox_time
    whole = NOW * 10 ** 6
    assert outbox_time(whole) == "2026-12-24T10:00:00.000000Z"
    assert outbox_time(whole + 1) == "2026-12-24T10:00:00.000001Z"
    assert outbox_time(whole + 999999) == "2026-12-24T10:00:00.999999Z"
    assert outbox_time(whole - 1) == "2026-12-24T09:59:59.999999Z"
    # What the store writes for a time, digit for digit.
    from trailgrep.store import timestamp
    from trailgrep.store.audit import outbox_micros
    for part in (0, 250000, 500000, 123456, 999999, 1):
        assert outbox_time(whole + part) == timestamp(NOW + part / 10 ** 6)
        assert outbox_time(outbox_micros(NOW + part / 10 ** 6)) == timestamp(NOW + part / 10 ** 6)
