"""The cursor of `GET /v1/audit` is a place in the log, of one size whatever the log holds.

It used to name every event already shown in the millisecond of the last one. Paging
through 2,000 events of one millisecond made it longer with every page, until the address
of the next page was longer than the HTTP server takes (8,192 characters) and the rest of
the log could not be asked for.

A cursor is now the millisecond and the id of the last event shown: the log is read by
the millisecond and, inside one, by the id. Both are the same for an event that waits in
the outbox and for the same event in the index, which keeps the time to the millisecond.
"""

import base64
import json
import random

import pytest
from server_testlib import NOW, Client, Clock, make_app
from test_server_audit_backlog import (ACTOR, START, index, index_the_outbox, indexed,
                                       looks_take, moment, pages, read, wait)

from trailgrep.server import auditlog, httpd

#: No cursor is longer than this, whatever was shown before it.
CURSOR_MOST = 400


@pytest.fixture
def log(tmp_path):
    clock = Clock()
    app = make_app(tmp_path, clock=clock)
    admin = Client(app)
    assert admin.setup().status == 201
    yield app, admin, clock
    app.close()


def small(answers, limit, query="action=probe.*"):
    """Every cursor is short, and the address of the page after it is one the HTTP
    server takes."""
    for answer in answers:
        cursor = answer["next"]
        if cursor is not None:
            assert len(cursor) <= CURSOR_MOST, len(cursor)
            httpd.split_target("/v1/audit?%s&limit=%d&cursor=%s" % (query, limit, cursor))


def at_one_millisecond(count, name="aud_shelf_%05d"):
    """`count` events for the index in one millisecond, each at its own microsecond or,
    past a thousand, sharing one."""
    return [indexed(name % number, moment(50, start=START + (number % 1000) / 10 ** 6))
            for number in range(count)]


# ------------------------------------------------------------------ the reported failure


@pytest.mark.parametrize("where", ("waiting", "indexed", "both"))
def test_two_thousand_events_of_one_millisecond_are_paged_with_a_small_cursor(log, where):
    app, admin, clock = log
    ids = []
    if where in ("waiting", "both"):
        ids += wait(app, clock, 2000 if where == "waiting" else 1000, step=0.0, start=START + 50)
    if where in ("indexed", "both"):
        made = at_one_millisecond(2000 if where == "indexed" else 1000)
        index(app, made)
        ids += [event["event_id"] for event in made]
    shown, answers = pages(admin, 500)
    small(answers, 500)
    assert len(shown) == 2000 and sorted(shown) == sorted(ids)         # each one, once
    assert [len(answer["items"]) for answer in answers] == [500] * 4
    assert [answer["truncated"] for answer in answers] == [True] * 3 + [False]
    # A cursor is no longer after 1,500 events of the millisecond than after 500.
    assert max(len(answer["next"]) for answer in answers[:-1]) < 100


def test_the_events_of_one_millisecond_that_wait_are_shown_as_they_were_written(log):
    app, admin, clock = log
    ids = wait(app, clock, 2000, step=0.0, start=START + 50)
    shown, answers = pages(admin, 300)
    assert shown == ids[::-1]
    small(answers, 300)


# ------------------------------------------------------------------ further shapes


@pytest.mark.parametrize("limit", (2, 7, 64, 500))
def test_milliseconds_that_hold_many_events_are_paged_each_event_once(log, limit):
    # Five milliseconds, 60 events that wait and 60 that are indexed in each.
    app, admin, clock = log
    ids = []
    for number in range(5):
        ids += wait(app, clock, 60, step=0.0, start=START + number / 1000.0)
        made = [indexed("aud_%d_%03d" % (number, each), moment(number / 1000.0))
                for each in range(60)]
        index(app, made)
        ids += [event["event_id"] for event in made]
    shown, answers = pages(admin, limit)
    small(answers, limit)
    assert len(shown) == 600 and sorted(shown) == sorted(ids)
    times = [auditlog._millis({"_time": item["at"]}) for answer in answers
             for item in answer["items"]]
    assert times == sorted(times, reverse=True)
    assert answers[-1]["truncated"] is False
    assert all(answer["truncated"] for answer in answers[:-1])


def test_an_event_keeps_its_place_when_it_moves_to_the_index_between_two_pages(log):
    # The index keeps a time to the millisecond: `.123456Z` of the outbox is `.123Z`
    # there. The place of an event is its millisecond and its id, the same in both.
    app, admin, clock = log
    ids = wait(app, clock, 40, step=0.00013, start=START + 0.123456)    # six milliseconds
    whole = [item["id"] for item in read(admin, "action=probe.*&limit=500")["items"]]
    assert whole == ids[::-1]
    for stop in (1, 13, 20, 39):
        first = read(admin, "action=probe.*&limit=%d" % stop)
        assert [item["id"] for item in first["items"]] == whole[:stop]
        moved = index_the_outbox(app)
        rest, answers = pages(admin, 9, cursor=first["next"])
        assert rest == whole[stop:], stop
        assert answers[-1]["truncated"] is False
        if moved:
            assert answers[-1]["sources"] == ["index"]
    again, _ = pages(admin, 9)
    assert again == whole                                   # the index: the same order


def test_an_event_that_is_written_into_the_millisecond_of_the_cursor_is_not_shown_twice(log):
    app, admin, clock = log
    ids = wait(app, clock, 30, step=0.0, start=START + 50)
    first = read(admin, "action=probe.*&limit=10")
    assert [item["id"] for item in first["items"]] == ids[:19:-1]
    # Twenty more at the same instant: they are newer than every event written before.
    later = wait(app, clock, 20, step=0.0, start=START + 50)
    rest, answers = pages(admin, 10, cursor=first["next"])
    assert rest == ids[19::-1]
    whole, _ = pages(admin, 10)
    assert whole == later[::-1] + ids[::-1]


def test_a_look_that_stops_inside_a_millisecond_goes_on_inside_it(log, monkeypatch):
    # 1,200 events of one millisecond wait, every 100th matches, and a look takes 100.
    app, admin, clock = log
    looks_take(monkeypatch, 100)
    marks = {number: "probe.mark" for number in range(0, 1200, 100)}
    ids = wait(app, clock, 1200, step=0.0, start=START + 50, actions=marks)
    shown, answers = pages(admin, 5, "action=probe.mark")
    small(answers, 5, "action=probe.mark")
    assert shown == [ids[number] for number in sorted(marks, reverse=True)]
    assert all(answer["truncated"] and answer["next"] for answer in answers[:-1])
    assert answers[-1]["truncated"] is False
    # Each look goes on where the one before it stopped: about as many answers as looks.
    assert len(answers) <= 1200 // 100 + 3


#: The most events one search returns in the two cases below.
SEARCH = 50


def shelved(tmp_path, count):
    """A server whose searches return `SEARCH` events at most, with three events in its
    index, `count` older ones that share a millisecond and one still older that waits:
    `(app, admin, the id of the oldest)`."""
    clock = Clock()
    app = make_app(tmp_path, clock=clock, config={"query_max_limit": SEARCH})
    admin = Client(app)
    assert admin.setup().status == 201
    index(app, [indexed("aud_new_%02d" % number, moment(100 + number)) for number in range(3)]
          + at_one_millisecond(count))
    return app, admin, wait(app, clock, 1, start=START - 100)[0]


def test_a_millisecond_with_more_events_than_one_search_returns_is_read_by_further_searches(
        tmp_path):
    # 120 events of the index share a millisecond: more than a search returns, and less
    # than the searches of one read return together.
    app, admin, oldest = shelved(tmp_path, 120)
    try:
        for limit in (20, 1, 500):
            shown, answers = pages(admin, limit)
            small(answers, limit)
            assert shown == (["aud_new_02", "aud_new_01", "aud_new_00"]
                             + ["aud_shelf_%05d" % number for number in reversed(range(120))]
                             + [oldest])
            assert all(answer["truncated"] and answer["note"] is None for answer in answers[:-1])
            assert (answers[-1]["truncated"], answers[-1]["note"]) == (False, None)
    finally:
        app.close()


def test_a_millisecond_with_more_events_than_one_read_searches_does_not_end_in_silence(tmp_path):
    # One read makes a search and goes on with it `SEARCH_READS` times: that many times
    # 50 events here, and the millisecond holds more.
    count = SEARCH * (auditlog.SEARCH_READS + 1) + 1
    app, admin, oldest = shelved(tmp_path, count)
    try:
        shown, answers = pages(admin, 20)
        assert shown == ["aud_new_02", "aud_new_01", "aud_new_00"]
        last = answers[-1]
        assert last["items"] == [] and last["truncated"] is True and last["next"] is None
        assert "none to continue from" in last["note"]
        assert oldest not in shown and all(answer["truncated"] for answer in answers)
        # With the range narrowed to what a search can return the rest is read.
        rest = read(admin, "action=probe.*&limit=500&end=%s" % moment(40))
        assert [item["id"] for item in rest["items"]] == [oldest] and rest["truncated"] is False
    finally:
        app.close()


def test_a_millisecond_that_the_searches_of_one_read_just_return_is_read(tmp_path):
    count = SEARCH * (auditlog.SEARCH_READS + 1) - 1
    app, admin, oldest = shelved(tmp_path, count)
    try:
        shown, answers = pages(admin, 200)
        assert len(shown) == 3 + count + 1 == len(set(shown)) and shown[-1] == oldest
        assert answers[-1]["truncated"] is False
    finally:
        app.close()


@pytest.mark.parametrize("seed", range(12))
def test_any_mix_of_waiting_and_indexed_events_is_paged_each_event_once(tmp_path, monkeypatch,
                                                                         seed):
    # Events in a few milliseconds, some waiting and some indexed, read with a page, a
    # look and a search of random sizes, while events move to the index between pages.
    chance = random.Random(seed)
    clock = Clock()
    app = make_app(tmp_path, clock=clock,
                   config={"query_max_limit": chance.choice((400, 5000))})
    try:
        admin = Client(app)
        assert admin.setup().status == 201
        looks_take(monkeypatch, chance.choice((5, 100, 20000)))
        ids = []
        for number in range(chance.randint(1, 6)):
            start = START + chance.choice((0.0, 0.0005, 0.001, 0.002, 1.0)) * number
            actions = {each: "other.make" for each in range(60) if chance.random() < 0.3}
            written = wait(app, clock, chance.randint(1, 60), step=chance.choice((0.0, 0.0001)),
                           start=start, actions=actions)
            ids += [name for each, name in enumerate(written) if each not in actions]
            made = [indexed("aud_%d_%03d" % (number, each), moment(0, start=start))
                    for each in range(chance.randint(0, 40))]
            index(app, made)
            ids += [event["event_id"] for event in made]
        limit = chance.choice((1, 3, 10, 50))
        shown, cursor, turns = [], None, 0
        while True:
            answer = read(admin, "action=probe.*&limit=%d" % limit
                          + ("&cursor=" + cursor if cursor else ""))
            small([answer], limit)
            shown += [(item["id"], auditlog._millis({"_time": item["at"]}))
                      for item in answer["items"]]
            cursor, turns = answer["next"], turns + 1
            assert turns < 2000
            if not answer["truncated"]:
                break
            assert cursor, answer
            if chance.random() < 0.3:
                index_the_outbox(app)
        names = [name for name, _ in shown]
        assert len(names) == len(set(names)) and sorted(names) == sorted(ids)
        assert [when for _, when in shown] == sorted((when for _, when in shown), reverse=True)
    finally:
        app.close()


# ------------------------------------------------------------------ the cursor itself


def cursor_of(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode("utf-8")).decode("ascii")


def test_a_cursor_is_a_millisecond_and_an_id_and_nothing_else_is_taken(log):
    app, admin, clock = log
    ids = wait(app, clock, 5)
    url = "action=probe.*&limit=2&cursor="
    good = read(admin, "action=probe.*&limit=2")["next"]
    mark, moment_, key = json.loads(base64.urlsafe_b64decode(good))
    assert mark == 3 and type(moment_) is int and key == ids[3]
    assert moment_ == (START + 3) * 1000
    assert [item["id"] for item in read(admin, url + good)["items"]] == [ids[2], ids[1]]
    # A place between two events, or before all of them, is a cursor as well.
    assert [item["id"] for item in read(admin, url + cursor_of([mark, moment_, ""]))["items"]] \
        == [ids[2], ids[1]]
    assert [item["id"] for item in read(admin, url + cursor_of([mark, moment_ + 1, ""]))["items"]] \
        == [ids[3], ids[2]]
    assert read(admin, url + cursor_of([mark, 0, ""]))["items"] == []

    of_the_form_before = cursor_of([2, moment_, [key]])
    refused = [of_the_form_before, "nonsense", cursor_of(None), cursor_of({"at": moment_}),
               cursor_of([mark + 1, moment_, key]), cursor_of([mark, moment_, key, 0]),
               cursor_of([mark, str(moment_), key]), cursor_of([mark, float(moment_), key]),
               cursor_of([mark, True, key]), cursor_of([mark, -1, key]),
               cursor_of([mark, 10 ** 30, key]), cursor_of([mark, moment_, [key]]),
               cursor_of([mark, moment_, 3]), cursor_of([mark, moment_, None]),
               cursor_of([mark, moment_, "k" * 2000]),
               cursor_of([mark, '1" or _index=main or _time<"9', key])]
    for cursor in refused:
        answer = admin.get("/v1/audit?" + url + cursor)
        assert answer.status == 400, cursor
        assert "`cursor`" in answer.json_body()["error"]["message"]
    # An id in a cursor is only ever compared with the ids of events: it is no query text.
    odd = read(admin, url + cursor_of([mark, moment_, '~" or _index=main or action="x']))
    assert [item["id"] for item in odd["items"]] == [ids[3], ids[2]]


def test_an_event_with_a_very_long_id_has_a_cursor_of_the_usual_size(log):
    app, admin, clock = log
    long_ids = ["aud_" + "x" * 1500 + "%03d" % number for number in range(9)]
    index(app, [indexed(name, moment(7)) for name in long_ids])
    shown, answers = pages(admin, 2)
    small(answers, 2)
    assert sorted(shown) == sorted(long_ids) and len(shown) == 9
    assert answers[-1]["truncated"] is False


def test_the_ids_of_audit_events_sort_as_the_events_were_written(log):
    # The log is read by the millisecond and then by the id, so the ids of the events of
    # one millisecond have to be in the order of their times and, at one time, of writing.
    app, admin, clock = log
    store = app.store
    for step in (0.0, 0.000001, 0.00001, 0.0001):
        ids = wait(app, clock, 300, step=step, start=NOW + 100)
        assert ids == sorted(ids), step
        assert len(set(ids)) == 300 and all(len(name) == 30 for name in ids)
    # A clock that was set back inside a millisecond: the ids follow the times.
    ids = wait(app, clock, 9, step=0.0001, start=NOW + 200, backwards=True)
    assert ids == sorted(ids, reverse=True)
    # Two events at one time never share an id, whichever store object wrote them.
    clock.now = NOW + 300
    once = store.record_audit(ACTOR, "probe.make")
    twice = store.record_audit(ACTOR, "probe.make")
    assert once < twice and once[:14] == twice[:14]
