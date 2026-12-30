"""`GET /v1/audit` when the index holds an audit event more than once.

An event is in the `_audit` index twice when a server stored a batch and was killed
before it removed the batch from the store, and what started next knew nothing of it:
it sent the batch again. Nothing is wrong with the events themselves, and a reader of
the log is shown each of them once. The read used to ask the index for one page and the
events its cursor named. The copies came back in the place of the events of the page,
so a page was short or empty while older events were left, and a page without an event
had no cursor to go on from: `next` was null with the rest of the log unread.

The copies of these tests are written as a second sending writes them (the whole batch
again, after the first) and next to each other.
"""

import pytest
from server_testlib import Client, Clock, make_app
from test_server_audit_backlog import START, index, index_the_outbox, indexed, moment, wait

#: How many events the logs of these tests hold.
EVENTS = 40
SPACINGS = {"a second apart": 1.0, "five in a millisecond": 0.0002, "one millisecond": 0.0}


@pytest.fixture
def log(tmp_path):
    clock = Clock()
    app = make_app(tmp_path, clock=clock)
    admin = Client(app)
    assert admin.setup().status == 201
    yield app, admin, clock
    app.close()


def made(count, step, name="aud_copy_%03d", start=START):
    """`count` events for the index, number 0 the oldest, `step` seconds apart."""
    return [indexed(name % number, moment(number, step, start)) for number in range(count)]


def sent_again(events, copies):
    """The events as a sending that is made `copies` times leaves them in the index."""
    return [dict(event) for _ in range(copies) for event in events]


def side_by_side(events, copies):
    return [dict(event) for event in events for _ in range(copies)]


def followed(admin, limit, query="action=probe.*"):
    """The log read by its cursors until an answer says that nothing older is left:
    `(ids as shown, answers)`. An answer that says more is left and gives no cursor
    ends the read too, and the caller sees it as the last answer."""
    shown, answers, cursor = [], [], None
    while True:
        response = admin.get("/v1/audit?%s&limit=%d" % (query, limit)
                             + ("&cursor=" + cursor if cursor else ""))
        assert response.status == 200, response.data()
        answer = response.json_body()
        answers.append(answer)
        shown.extend(item["id"] for item in answer["items"])
        cursor = answer["next"]
        assert len(answers) < 400, "the read does not come to an end"
        if cursor is None or not answer["truncated"]:
            return shown, answers


def whole(shown, answers, ids):
    """Every event is shown once, newest first, and no answer but the last stops."""
    assert shown == ids, (len(shown), len(ids))
    for answer in answers[:-1]:
        assert answer["truncated"] is True and answer["next"]
    last = answers[-1]
    assert (last["truncated"], last["next"], last["note"]) == (False, None, None), last


@pytest.mark.parametrize("limit", (1, 2, 3, 7, 50))
@pytest.mark.parametrize("copies", (2, 3))
@pytest.mark.parametrize("spacing", sorted(SPACINGS))
@pytest.mark.parametrize("order", (sent_again, side_by_side), ids=lambda made: made.__name__)
def test_a_log_whose_events_are_in_the_index_more_than_once_is_read_to_its_end(
        log, order, spacing, copies, limit):
    app, admin, _ = log
    events = made(EVENTS, SPACINGS[spacing])
    index(app, order(events, copies))
    shown, answers = followed(admin, limit)
    # Inside a millisecond the log is read by the id, the greater first.
    whole(shown, answers, [event["event_id"] for event in reversed(events)])
    assert all(len(answer["items"]) == limit for answer in answers[:-1])


@pytest.mark.parametrize("limit", (1, 2, 5))
@pytest.mark.parametrize("copies", (2, 5, 30))
def test_copies_of_the_event_a_cursor_names_do_not_end_the_log(log, copies, limit):
    # Only the event that a page ends with is there more than once.
    app, admin, _ = log
    events = made(12, 1.0)
    ending = events[len(events) - limit]              # the last event of the first page
    index(app, events + [dict(ending) for _ in range(copies - 1)])
    shown, answers = followed(admin, limit)
    whole(shown, answers, [event["event_id"] for event in reversed(events)])


@pytest.mark.parametrize("limit", (1, 4, 50))
def test_events_that_wait_and_are_in_the_index_twice_are_shown_once(log, limit):
    # A batch is in the index twice and has not been taken out of the outbox yet.
    app, admin, clock = log
    older = made(10, 1.0, "aud_older_%03d", START - 100)
    index(app, sent_again(older, 2))
    ids = wait(app, clock, 15)
    from trailgrep.sysindex import events as shapes
    waiting = [shapes.finish(shapes.audit_event(item, START), START)
               for item in app.store.drain_audit(1000)
               if item.get("action") == "probe.make"]
    assert len(waiting) == 15
    index(app, sent_again(waiting, 2))
    expected = list(reversed(ids)) + [event["event_id"] for event in reversed(older)]
    shown, answers = followed(admin, limit)
    whole(shown, answers, expected)
    # The same once the outbox has been emptied into the index, a third time.
    index_the_outbox(app)
    shown, answers = followed(admin, limit)
    whole(shown, answers, expected)


@pytest.mark.parametrize("order", (sent_again, side_by_side), ids=lambda made: made.__name__)
def test_copies_in_a_millisecond_that_one_search_cannot_return_are_read_through(tmp_path, order):
    # A search returns 50 events at most here. A millisecond holds 30 events, which one
    # search returns, and each of them twice, which it does not.
    clock = Clock()
    app = make_app(tmp_path, clock=clock, config={"query_max_limit": 50})
    try:
        admin = Client(app)
        assert admin.setup().status == 201
        newer = made(3, 1.0, "aud_newer_%03d", START + 100)
        shelf = made(30, 0.0, "aud_shelf_%03d", START + 50)
        older = made(3, 1.0, "aud_older_%03d", START)
        index(app, newer + order(shelf, 2) + older)
        for limit in (20, 7, 1):
            shown, answers = followed(admin, limit)
            whole(shown, answers, [event["event_id"] for event in
                                   reversed(newer)] + [event["event_id"] for event in
                                                       reversed(shelf)]
                  + [event["event_id"] for event in reversed(older)])
    finally:
        app.close()
