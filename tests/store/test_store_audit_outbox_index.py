"""The events that wait in the audit outbox are read by an index, whatever the outbox holds.

`GET /v1/audit` reads the newest events that wait, in the order of the log: by the
millisecond of the time and, inside one, by the event id (`Store.waiting_audit`). The table
had no index for that order, so every read went through the whole outbox and sorted it:
0.2 to 0.5 seconds for one page at a million rows. A migration gives the table that index,
and a read now costs what its page holds.

Cost is counted here in steps of SQLite's virtual machine: the same number on every
machine, however busy it is.
"""

import json
import random
import sqlite3
from datetime import datetime

import pytest
from store_testlib import NOW, Clock

from trailgrep.store import Store, ValidationError, new_id, timestamp
from trailgrep.store.schema import MIGRATIONS, migrate

LATEST = MIGRATIONS[-1].version
INDEX = "audit_outbox_place"
#: A read takes fewer steps than this for each event it returns, and this many besides.
STEPS_AN_EVENT, STEPS_A_READ = 9, 60
#: Two reads of the same events differ by fewer steps than this, whatever else the two
#: outboxes hold. They take the same number; the room is for a version of SQLite that
#: counts otherwise.
SAME = 5
ACTOR = "usr_probe"


def write(store, clock, count, start=NOW, step=0.001):
    """`count` audit events, `step` seconds apart, in one transaction. Their ids in the
    order of writing."""
    ids = []
    with store.transaction():
        for number in range(count):
            clock.now = start + number * step
            ids.append(store.record_audit(ACTOR, "probe.make"))
    return ids


def counted(store, call, *given, **named):
    """`(steps, result)` of `call`: how many steps SQLite's virtual machine takes."""
    conn = store._conn()
    taken = [0]

    def tick():
        taken[0] += 1
        return 0

    conn.set_progress_handler(tick, 1)
    try:
        found = call(*given, **named)
    finally:
        conn.set_progress_handler(None, 0)
    return taken[0], found


def steps(store, *bounds, **named):
    """`(steps, events)` of `store.waiting_audit` with these bounds."""
    return counted(store, store.waiting_audit, *bounds, **named)


def millisecond(event):
    return event["_time"][:23]


def milli_number(event):
    """The millisecond of an event since 1970, in whole numbers."""
    spent = datetime.strptime(event["_time"], "%Y-%m-%dT%H:%M:%S.%fZ") - datetime(1970, 1, 1)
    return (spent.days * 86400 + spent.seconds) * 1000 + spent.microseconds // 1000


def place(event):
    """Where an event stands: what `waiting_audit` takes as `below`."""
    return milli_number(event), event["event_id"]


def by_sorting(store, below=None, since=None, limit=500):
    """What `waiting_audit` must give, from the whole outbox sorted here."""
    events = []
    for outbox_id, body in store._conn().execute("SELECT id, event FROM audit_outbox"):
        events.append(dict(json.loads(body), id=outbox_id))
    events.sort(key=place, reverse=True)
    if below is not None:
        events = [event for event in events if place(event) < tuple(below)]
    if since is not None:
        events = [event for event in events if milli_number(event) >= since]
    return events[:limit]


@pytest.fixture
def stores(tmp_path):
    """A way to open stores in files of their own, each with a clock, closed afterwards."""
    opened = []

    def make(name):
        clock = Clock()
        store = Store(str(tmp_path / (name + ".db")), env={}, clock=clock)
        opened.append(store)
        return store, clock

    yield make
    for store in opened:
        store.close()


def small_and_large(stores, older=40000, newest=3000):
    """Two outboxes whose newest events are at the same times; the second holds `older`
    events before them as well."""
    small, clock = stores("small")
    write(small, clock, newest)
    large, clock = stores("large")
    write(large, clock, older, start=NOW - 86400)
    write(large, clock, newest)
    return small, large


# ------------------------------------------------------------------ the reported cost


def test_the_newest_page_costs_the_same_in_an_outbox_fourteen_times_as_large(stores):
    small, large = small_and_large(stores)
    few, first = steps(small, limit=51)
    many, second = steps(large, limit=51)
    assert len(first) == len(second) == 51
    assert [millisecond(event) for event in first] == [millisecond(event) for event in second]
    assert abs(many - few) < SAME, (few, many)
    assert few < STEPS_AN_EVENT * 51 + STEPS_A_READ, few


# ------------------------------------------------------------------ further shapes


def bounds(store):
    """Reads of every form `waiting_audit` has, around the 300th newest event."""
    newest = store.waiting_audit(limit=600)
    middle, later = newest[299], newest[150]
    milli = milli_number(middle)
    return {
        "one event": {"limit": 1},
        "a lot of two thousand": {"limit": 2000},
        "after an event": {"below": place(middle), "limit": 51},
        "before a millisecond": {"below": (milli, ""), "limit": 51},
        "from a time on": {"since": milli, "limit": 51},
        "after an event, from a time on": {"below": place(later), "since": milli,
                                           "limit": 500},
        "after an event that is not there": {"below": (milli, "aud_zz"), "limit": 51},
        "nothing: before the oldest": {"below": (milli - 10 ** 9, ""), "limit": 51},
        "nothing: from a time after the newest": {"since": milli + 10 ** 9, "limit": 51},
        "nothing: a time after the place": {"below": place(middle), "since": milli + 5,
                                            "limit": 51},
    }


FORMS = ("one event", "a lot of two thousand", "after an event", "before a millisecond",
         "from a time on", "after an event, from a time on", "after an event that is not there",
         "nothing: before the oldest", "nothing: from a time after the newest",
         "nothing: a time after the place")


def test_every_form_of_read_costs_the_same_in_a_small_and_in_a_large_outbox(stores):
    small, large = small_and_large(stores)
    one, other = bounds(small), bounds(large)
    assert sorted(one) == sorted(FORMS)
    for form in FORMS:
        few, first = steps(small, **one[form])
        many, second = steps(large, **other[form])
        assert len(first) == len(second), form
        assert [millisecond(event) for event in first] == [millisecond(event) for event in second]
        assert bool(first) is not form.startswith("nothing"), form
        assert abs(many - few) < SAME, (form, few, many)
        assert few < STEPS_AN_EVENT * len(first) + STEPS_A_READ, (form, few)


@pytest.mark.parametrize("held", (40, 20000))
def test_a_read_inside_one_millisecond_costs_the_same_however_many_events_it_holds(stores, held):
    # The place of a cursor is inside a millisecond that holds `held` events: the read
    # goes on right after it, not from the start of the millisecond.
    store, clock = stores("one")
    write(store, clock, 500, start=NOW - 60)
    ids = write(store, clock, held, step=0.0)
    milli = int(NOW * 1000)
    for after in (ids[held // 2], ids[1], ids[-1]):
        took, found = steps(store, (milli, after), limit=30)
        assert len(found) == 30 and found == by_sorting(store, (milli, after), limit=30), after
        assert took < STEPS_AN_EVENT * 30 + STEPS_A_READ, (after, took)
    # The events of the millisecond, each once, in lots that go on where the last ended.
    seen, spot = [], (milli + 1, "")
    while True:
        lot = store.waiting_audit(spot, milli, 700)
        seen += [event["event_id"] for event in lot]
        if len(lot) < 700:
            break
        spot = place(lot[-1])
    assert seen == ids[::-1]


def test_every_statement_of_a_read_follows_the_index(stores):
    store, clock = stores("one")
    write(store, clock, 2000)
    conn = store._conn()
    statements = []
    conn.set_trace_callback(statements.append)
    try:
        every = bounds(store)
        for form in FORMS:
            store.waiting_audit(**every[form])
    finally:
        conn.set_trace_callback(None)
    reads = [text for text in statements if "audit_outbox" in text]
    assert len(reads) >= len(FORMS)
    for text in reads:
        plan = " | ".join(row[3] for row in conn.execute(
            "EXPLAIN QUERY PLAN " + text, ["0"] * text.count("?")))
        assert "USING INDEX " + INDEX in plan, (text, plan)
        assert "TEMP B-TREE" not in plan and "SCAN audit_outbox |" not in plan + " |", (text, plan)


@pytest.mark.parametrize("seed", range(8))
def test_a_read_gives_what_sorting_the_whole_outbox_gives(stores, seed):
    # Events crowded into a few milliseconds, some taken out again, and reads with
    # bounds of every kind: the index changes the cost of a read and nothing else.
    chance = random.Random(seed)
    store, clock = stores("one")
    for number in range(chance.randint(1, 5)):
        write(store, clock, chance.randint(1, 80),
              start=NOW + chance.choice((0, 0.001, 0.002, 1)) * number,
              step=chance.choice((0.0, 0.00001, 0.0004, 0.5)))
    store.ack_audit([event["id"] for event in store.drain_audit(5000) if chance.random() < 0.3])
    write(store, clock, chance.randint(0, 30), start=NOW + 0.001, step=0.0001)
    events = by_sorting(store)
    assert store.waiting_audit(limit=5000) == events and events
    millis = sorted({milli_number(event) for event in events})
    for _ in range(60):
        some = chance.choice(events)
        below = chance.choice((None, place(some), (milli_number(some), ""),
                               (milli_number(some) + 1, ""), (milli_number(some), "~"),
                               (milli_number(some), some["event_id"][:-3]),
                               (chance.choice(millis) + chance.randint(-2, 2), "aud_01")))
        since = chance.choice((None, None, chance.choice(millis) + chance.randint(-2, 2)))
        limit = chance.choice((1, 2, 7, 50, 5000))
        assert store.waiting_audit(below, since, limit) == by_sorting(store, below, since, limit), \
            (below, since, limit)
    assert store._conn().execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_the_events_that_wait_are_counted_up_to_a_number_at_the_cost_of_that_number(stores):
    # A read that says how many events wait must not take longer the more there are.
    small, large = small_and_large(stores, older=40000, newest=3000)
    assert (small.audit_backlog(), large.audit_backlog()) == (3000, 43000)
    for most, few, many in ((1, 1, 1), (2999, 2999, 2999), (3000, 3000, 3000),
                            (3001, 3000, 3001), (43000, 3000, 43000), (10 ** 9, 3000, 43000)):
        assert (small.audit_backlog(most), large.audit_backlog(most)) == (few, many), most
    for most in (1, 500, 2500):
        one, other = counted(small, small.audit_backlog, most), \
            counted(large, large.audit_backlog, most)
        assert one[1] == other[1] == most
        assert abs(one[0] - other[0]) < SAME and one[0] < STEPS_AN_EVENT * most + STEPS_A_READ
    for bad in (0, -3, True, 2.5, "7"):
        with pytest.raises(ValidationError):
            small.audit_backlog(bad)


def test_the_events_under_some_outbox_ids_are_read_whether_or_not_all_still_wait(stores):
    # The system index service asks whether the events it is about to publish still wait.
    store, clock = stores("one")
    write(store, clock, 1200)
    waiting = store.drain_audit(1200)
    ids = [event["id"] for event in waiting]
    assert store.audit_events(ids) == {event["id"]: event for event in waiting}
    assert store.audit_events(iter(ids[:3])) == {event["id"]: event for event in waiting[:3]}
    assert store.ack_audit(ids[:700]) == 700
    assert sorted(store.audit_events(ids)) == ids[700:]
    assert store.audit_events([]) == {} and store.audit_events([10 ** 9]) == {}
    for bad in (["7"], [True], [2.5]):
        with pytest.raises(ValidationError):
            store.audit_events(bad)


# ------------------------------------------------------------------ an outbox from before


def step_of_the_index():
    """The migration that gives the outbox its index, whatever its number is."""
    found = [step for step in MIGRATIONS if step.name == "order of the audit outbox"]
    assert len(found) == 1
    return found[0]


def old_database(path, events, step=0.0004):
    """A database as the build before the index left it, with waiting events as that
    build wrote them: ids of `new_id`, which are in no order inside a millisecond."""
    before = [each for each in MIGRATIONS if each.version < step_of_the_index().version]
    conn = sqlite3.connect(path, isolation_level=None)
    assert migrate(conn, "2026-01-01T00:00:00.000000Z", before) == [each.version for each in before]
    written = []
    conn.execute("BEGIN")
    for number in range(events):
        now = NOW + number * step
        event = {"event_id": new_id("aud", now), "_time": timestamp(now),
                 "_type": "trailgrep:audit", "actor": {"id": ACTOR, "type": "user"},
                 "action": "probe.make", "outcome": "success"}
        conn.execute("INSERT INTO audit_outbox (event_id, time, event) VALUES (?, ?, ?)",
                     (event["event_id"], event["_time"], json.dumps(event, separators=(",", ":"))))
        written.append(event)
    conn.execute("COMMIT")
    assert conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name=?",
                        (INDEX,)).fetchone() is None
    conn.close()
    return written


@pytest.mark.parametrize("events", (0, 1, 2500))
def test_an_outbox_from_before_the_index_opens_and_keeps_its_events(db_path, events):
    written = old_database(db_path, events)
    clock = Clock(NOW + 3600)
    with Store(db_path, env={}, clock=clock) as store:
        assert store.applied_migrations == [each.version for each in MIGRATIONS
                                            if each.version >= step_of_the_index().version]
        assert store.schema_version() == LATEST
        assert store._conn().execute("SELECT tbl_name FROM sqlite_master WHERE type='index' "
                                     "AND name=?", (INDEX,)).fetchone() == ("audit_outbox",)
        # Nothing of the events changed, and they are drained as before: oldest first.
        assert store.audit_backlog() == events
        drained = store.drain_audit(5000)
        assert [dict(event, id=None) for event in drained] == [dict(event, id=None)
                                                              for event in written]
        # They are read newest first, at the cost of what is read.
        expected = sorted(written, key=lambda event: (event["_time"][:23], event["event_id"]),
                          reverse=True)
        took, found = steps(store, limit=40)
        assert [event["event_id"] for event in found] == [event["event_id"]
                                                          for event in expected[:40]]
        assert took < STEPS_AN_EVENT * len(found) + STEPS_A_READ
        assert [event["event_id"] for event in store.waiting_audit(limit=5000)] \
            == [event["event_id"] for event in expected]
        # The index follows what is written and what is taken out from now on.
        new = store.record_audit(ACTOR, "probe.make")
        assert store.waiting_audit(limit=1)[0]["event_id"] == new
        assert store.ack_audit([event["id"] for event in drained]) == events
        assert [event["event_id"] for event in store.waiting_audit(limit=5000)] == [new]
        assert store._conn().execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    with Store(db_path, env={}) as store:                    # and nothing runs twice
        assert store.applied_migrations == []


def test_an_outbox_from_before_is_paged_through_at_the_cost_of_each_page(db_path):
    # Old ids are in no order of time inside a millisecond: the events are paged by
    # millisecond and id all the same, each once.
    written = old_database(db_path, 6000, step=0.00005)          # twenty to a millisecond
    with Store(db_path, env={}) as store:
        seen, spot, most = [], None, 0
        while True:
            took, lot = steps(store, spot, None, 250)
            most = max(most, took)
            seen += [event["event_id"] for event in lot]
            if len(lot) < 250:
                break
            spot = place(lot[-1])
        assert sorted(seen) == sorted(event["event_id"] for event in written)
        assert len(seen) == len(set(seen)) == 6000
        assert most < STEPS_AN_EVENT * 250 + STEPS_A_READ, most


def test_the_build_before_the_index_does_not_open_a_database_that_has_it(db_path):
    # An older build must not write to an outbox whose index it knows nothing of: the
    # schema version says so, as for every migration.
    from trailgrep.store import MigrationError
    Store(db_path, env={}).close()
    before = [each for each in MIGRATIONS if each.version < step_of_the_index().version]
    with pytest.raises(MigrationError, match="upgrade Trailgrep"):
        Store(db_path, env={}, migrations=before)
