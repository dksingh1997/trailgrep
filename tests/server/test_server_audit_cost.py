"""A page of `GET /v1/audit` costs what the page holds, however many events wait.

Every read of the log used to go through all the events that wait in the outbox and sort
them, whichever page was asked for: 0.2 to 0.5 seconds at a million events. The outbox
has an index for the order of the log now
(`tests/store/test_store_audit_outbox_index.py`), and a read follows it.

Each case reads through the route, as a caller does, and counts the whole request in
steps of SQLite's virtual machine: the same number on every machine, however busy it is.
"""

import pytest
from server_testlib import Client, Clock, make_app
from test_server_audit_backlog import START, looks_take, moment, read, wait

#: The newest events of the two servers of a case: the same number at the same times.
NEWEST = 1200
#: The events the large server holds before them.
OLDER = 30000
#: Two requests that read the same events differ by fewer steps than this. They take
#: the same number; the room is for a version of SQLite that counts otherwise.
SAME = 5
#: A request takes fewer steps than this for each event it looks at in the outbox, and
#: this many besides, for the session of the caller and the rest of its work.
STEPS_AN_EVENT, STEPS_A_REQUEST = 9, 600


def server(tmp_path, name, older):
    """`(app, admin)`: a server with `older` waiting events and then `NEWEST` more, a
    second apart, every 50th of them a `probe.mark`."""
    clock = Clock()
    app = make_app(tmp_path / name, clock=clock)
    admin = Client(app)
    assert admin.setup().status == 201
    if older:
        wait(app, clock, older, step=0.5, start=START - 30 * 86400)
    wait(app, clock, NEWEST, start=START,
         actions={number: "probe.mark" for number in range(0, NEWEST, 50)})
    return app, admin


def counted(app, admin, query, path="/v1/audit?"):
    """`(steps, answer)` of one request."""
    conn = app.store._conn()
    taken = [0]

    def tick():
        taken[0] += 1
        return 0

    conn.set_progress_handler(tick, 1)
    try:
        if path == "/v1/audit?":
            answer = read(admin, query)
        else:
            response = admin.get(path)
            assert response.status == 200
            answer = response.json_body()
    finally:
        conn.set_progress_handler(None, 0)
    return taken[0], answer


@pytest.fixture
def two(tmp_path):
    """`(small, large)`: two servers as `server` makes them, the second with `OLDER`
    events more."""
    small, large = server(tmp_path, "small", 0), server(tmp_path, "large", OLDER)
    yield small, large
    small[0].close()
    large[0].close()


def same_page(one, other):
    """Two answers show the same events: the ids differ, since each server made its own."""
    assert [item["at"] for item in one["items"]] == [item["at"] for item in other["items"]]
    assert [item["action"] for item in one["items"]] == [item["action"] for item in other["items"]]
    assert one["truncated"] is other["truncated"]
    assert (one["next"] is None) is (other["next"] is None)
    assert one["sources"] == other["sources"] == ["outbox"]


# ------------------------------------------------------------------ the reported cost


def test_the_first_page_costs_the_same_with_1200_and_with_31200_events_waiting(two):
    (small, admin), (large, other) = two
    assert large.store.audit_backlog() - small.store.audit_backlog() == OLDER
    few, first = counted(small, admin, "action=probe.*&limit=50")
    many, second = counted(large, other, "action=probe.*&limit=50")
    same_page(first, second)
    assert len(first["items"]) == 50 and first["truncated"] is True and first["next"]
    assert abs(many - few) < SAME, (few, many)
    assert few < STEPS_AN_EVENT * 64 + STEPS_A_REQUEST, few


# ------------------------------------------------------------------ further shapes


QUERIES = {
    "a page of 500": "limit=500",
    "a page of one": "limit=1",
    "between two times": "action=probe.*&limit=50&start=%s&end=%s" % (moment(100), moment(400)),
    "up to a time": "limit=20&end=%s" % moment(350),
    "one actor": "actor=usr_probe&limit=50",
    "an action that few events are": "action=probe.mark&limit=5",
    "an outcome no event has": "outcome=denied&limit=50&start=%s" % moment(200),
}


@pytest.mark.parametrize("shape", sorted(QUERIES))
def test_a_page_costs_the_same_however_many_events_wait_before_it(two, shape):
    (small, admin), (large, other) = two
    few, first = counted(small, admin, QUERIES[shape])
    many, second = counted(large, other, QUERIES[shape])
    same_page(first, second)
    assert abs(many - few) < SAME, (few, many)
    # And the page after it, by the cursor of each.
    if first["next"]:
        few, first = counted(small, admin, QUERIES[shape] + "&cursor=" + first["next"])
        many, second = counted(large, other, QUERIES[shape] + "&cursor=" + second["next"])
        same_page(first, second)
        assert abs(many - few) < SAME, (few, many)


def test_a_look_that_stops_costs_what_it_looked_at(two, monkeypatch):
    # No event matches, and a look takes 200: both servers hold more than that.
    (small, admin), (large, other) = two
    looks_take(monkeypatch, 200)
    few, first = counted(small, admin, "action=probe.none&limit=50")
    many, second = counted(large, other, "action=probe.none&limit=50")
    same_page(first, second)
    assert first["items"] == [] and first["truncated"] is True and first["next"]
    assert abs(many - few) < SAME, (few, many)
    # The note counts the events that wait up to five times what a look takes, and no
    # further: a count of all of them would cost more the more there are.
    assert first["note"] == second["note"]
    assert first["note"].startswith("More than 1000 audit events wait to be indexed")
    assert few < STEPS_AN_EVENT * (200 + 1000) + STEPS_A_REQUEST, few
    looks_take(monkeypatch, 300)
    counted_all = read(admin, "action=probe.none&limit=50")["note"]
    assert 1200 < small.store.audit_backlog() < 1500
    assert counted_all.startswith("%d audit events wait to be indexed"
                                  % small.store.audit_backlog())


def test_home_shows_the_newest_activity_at_the_same_cost(two):
    (small, admin), (large, other) = two
    few, first = counted(small, admin, None, path="/v1/home")
    many, second = counted(large, other, None, path="/v1/home")
    assert abs(many - few) < SAME, (few, many)


def test_no_page_of_a_long_log_costs_more_than_its_events(two):
    # The whole outbox of the large server, 500 events to a page: 62 pages.
    (small, admin), (large, other) = two
    cursor, shown, most = None, 0, 0
    while True:
        took, answer = counted(large, other, "limit=500" + ("&cursor=" + cursor if cursor else ""))
        shown, most = shown + len(answer["items"]), max(most, took)
        cursor = answer["next"]
        if not answer["truncated"]:
            break
        assert cursor and len(answer["items"]) == 500
    assert shown == large.store.audit_backlog() and shown > OLDER + NEWEST
    assert most < STEPS_AN_EVENT * 501 + STEPS_A_REQUEST, most
