"""An iterator of the SDK gives every item of a list, or says that it did not.

`iter(...)` yields the items of all pages and keeps nothing else of an answer. So what
an answer says about itself has to stop the iterator, or it is lost:

- the entity list marks itself `partial` when a field held more values than the list
  reads: entities are then missing from it;
- an entity's timeline marks itself `partial` when the read stopped at the scan limit;
- a page can say that items are missing (`truncated`, `more`, `incomplete`, `cut`) and
  give no cursor to read on with;
- a server can give the cursor of an earlier page again;
- the live tail says when it left events out (`skipped`) or began again (`reset`).

Each of these raises `ApiError` with the code `incomplete_result`, and
`allow_partial=True` takes what there is. The entity tests go through the real app
(`LocalTransport`) on the fake engine; the others script what a server says.
"""

import pytest
from sdk_testlib import SECRET_KEY, Clock, FakeTransport, stamp

from trailgrep.engine.fake import FakeEngine
from trailgrep.sdk import ApiError, Client, LocalTransport
from trailgrep.server import App

RANGE = "-3h"                  # holds every event
LISTED = 1000                  # values of one field the entity list reads
ADDRESSES = LISTED + 100       # more addresses than that, one event each
A_FEW = 6                      # addresses of the list that is whole
OF_ALICE = 20                  # events that name the user alice
SCAN_LIMIT = 3                 # where the reads of the short server stop
PER_BLOCK = 250                # addresses in one /24 of the test range


def address(number):
    return "198.18.%d.%d" % (number // PER_BLOCK, number % PER_BLOCK)


def make_app(tmp_path, addresses, **config):
    """A server whose index holds one event for each of `addresses` source addresses and
    OF_ALICE events of the user alice, ten seconds apart, event 0 the newest."""
    events = [{"_time": stamp(10 + number), "_type": "custom:json",
               "ecs": {"source": {"ip": address(number)}}} for number in range(addresses)]
    events += [{"_time": stamp(10 * (number + 1)), "_type": "custom:json", "n": number,
                "ecs": {"user": {"name": "alice"}}} for number in range(OF_ALICE)]
    engine = FakeEngine()
    engine.add("main", events)
    return App(dict({"data_dir": str(tmp_path / "data")}, **config), engine=engine,
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY}, clock=Clock(), log=lambda *_, **__: None,
               auth_overrides={"password_iterations": 1000})


@pytest.fixture
def many(tmp_path):
    """A client of a server with more addresses than the entity list reads."""
    app = make_app(tmp_path, ADDRESSES)
    yield Client(transport=LocalTransport(app))
    app.close()


@pytest.fixture
def few(tmp_path):
    """A client of a server whose lists are whole."""
    app = make_app(tmp_path, A_FEW)
    yield Client(transport=LocalTransport(app))
    app.close()


@pytest.fixture
def short(tmp_path):
    """A client of a server whose reads stop after SCAN_LIMIT events."""
    app = make_app(tmp_path, A_FEW, query_max_scan=SCAN_LIMIT)
    yield Client(transport=LocalTransport(app))
    app.close()


def taken(items):
    """The items an iterator handed over and the error that ended it, or None."""
    got = []
    try:
        for item in items:
            got.append(item)
    except ApiError as error:
        return got, error
    return got, None


def is_incomplete(error):
    return error is not None and (error.status, error.code) == (0, "incomplete_result")


# -- the entity list, through the real app ---------------------------------------------------


def test_the_server_says_that_the_entity_list_is_made_from_part_of_the_values(many):
    """What the iterator has to carry: the page says so, the items do not."""
    page = many.entities.search(kind="ip", start=RANGE, limit=500)
    assert page["partial"] is True and page["capped"][0]["what"] == "values"
    assert any("is missing" in note for note in page["notes"])
    assert not any("partial" in item or "capped" in item for item in page["items"])


def test_entities_iter_raises_for_a_list_that_misses_entities(many):
    got, error = taken(many.entities.iter(kind="ip", start=RANGE))
    assert is_incomplete(error)
    assert got == []                                   # not 1,000 of the 1,100 as "every entity"
    assert error.details["partial"] is True and error.details["path"] == "/v1/entities"
    assert "An entity seen less often than those is missing" in error.message
    assert "allow_partial=True" in error.message


@pytest.mark.parametrize("limit", [1, 50, None])
def test_a_limit_does_not_excuse_a_list_made_from_part_of_the_values(many, limit):
    """The first entities of a list that misses some need not be its first entities."""
    got, error = taken(many.entities.iter(kind="ip", start=RANGE, limit=limit))
    assert is_incomplete(error) and got == []


def test_entities_iter_takes_the_partial_list_when_asked_to(many):
    found = list(many.entities.iter(kind="ip", start=RANGE, allow_partial=True))
    assert len(found) == LISTED and len(found) < ADDRESSES
    assert len(list(many.entities.iter(kind="ip", start=RANGE, limit=7, allow_partial=True))) == 7


def test_entities_iter_yields_a_whole_list_as_before(few):
    found = list(few.entities.iter(kind="ip", start=RANGE))
    assert sorted(item["value"] for item in found) == [address(number) for number in range(A_FEW)]
    assert [item["value"] for item in few.entities.iter(kind="user", start=RANGE)] == ["alice"]
    assert len(list(few.entities.iter(kind="ip", start=RANGE, limit=2))) == 2


# -- an entity's timeline, through the real app -----------------------------------------------


def test_the_server_says_that_the_timeline_read_stopped(short):
    page = short.entities.timeline("user", "alice", start=RANGE)
    assert page["partial"] is True and "stopped at the scan limit" in page["note"]
    assert len(page["items"]) == SCAN_LIMIT and page["next"] is None


@pytest.mark.parametrize("limit", [SCAN_LIMIT, SCAN_LIMIT + 1, None])
def test_iter_timeline_raises_for_a_read_that_stopped_at_the_scan_limit(short, limit):
    got, error = taken(short.entities.iter_timeline("user", "alice", start=RANGE, limit=limit))
    assert is_incomplete(error)
    assert got == []                                   # not 3 events of 20 as the timeline
    assert "stopped at the scan limit after %d events" % SCAN_LIMIT in error.message
    assert error.details["partial"] is True


def test_iter_timeline_gives_the_newest_event_of_a_read_that_did_not_stop(short):
    """One event asked for: the server reads two, which the scan limit allows."""
    found = list(short.entities.iter_timeline("user", "alice", start=RANGE, limit=1))
    assert len(found) == 1 and found[0]["time"] == stamp(10)


def test_iter_timeline_takes_the_events_that_were_read_when_asked_to(short):
    found = list(short.entities.iter_timeline("user", "alice", start=RANGE, allow_partial=True))
    assert len(found) == SCAN_LIMIT


def test_iter_timeline_reads_a_whole_timeline_page_by_page(few):
    found = list(few.entities.iter_timeline("user", "alice", start=RANGE))
    assert len(found) == OF_ALICE
    path = "/v1/entities/user/alice/timeline"
    paged = list(few.paginate(path, {"start": RANGE}, page_size=3))
    assert paged == found                               # seven pages, each event once
    assert len(list(few.entities.iter_timeline("user", "alice", start=RANGE, limit=4))) == 4


# -- the pager, scripted ------------------------------------------------------------------------

NOTE = "The read stopped at the scan limit after 3 events."


def scripted(*answers, **options):
    transport = FakeTransport(*answers)
    return Client(transport=transport, api_key=None, env={}, **options), transport


def test_a_page_that_says_partial_stops_the_items_before_it():
    client, transport = scripted(
        (200, {"items": [{"id": 1}, {"id": 2}], "next": "c1"}),
        (200, {"items": [{"id": 3}], "next": "c2", "partial": True, "note": NOTE}),
        (200, {"items": [{"id": 4}], "next": None}))
    got, error = taken(client.paginate("/v1/things"))
    assert [item["id"] for item in got] == [1, 2] and is_incomplete(error)
    assert error.details == {"path": "/v1/things", "partial": True, "rows": 2, "notes": [NOTE]}
    assert error.message == (
        "The list at /v1/things was made from part of the data and not from all of it, so "
        "it is not the whole list. " + NOTE + " Pass `allow_partial=True` to take what "
        "there is.")
    assert len(transport.calls) == 2                    # the third page is not asked for

    client, _ = scripted(
        (200, {"items": [{"id": 1}], "next": "c1", "meta": {"partial": True, "notes": [NOTE]}}),
        (200, {"items": [{"id": 2}], "next": None}))
    got, error = taken(client.paginate("/v1/things"))
    assert got == [] and is_incomplete(error) and NOTE in error.message
    client, _ = scripted(
        (200, {"items": [{"id": 1}], "next": "c1", "partial": True}),
        (200, {"items": [{"id": 2}], "next": None}))
    assert [item["id"] for item in client.paginate("/v1/things", allow_partial=True)] == [1, 2]


@pytest.mark.parametrize("flag", ["truncated", "more", "incomplete", "cut"])
def test_a_last_page_that_says_items_are_missing_raises(flag):
    answers = ((200, {"items": [{"id": 1}], "next": "c1", flag: True}),
               (200, {"items": [{"id": 2}], "next": None, flag: True, "notes": [NOTE]}))
    client, _ = scripted(*answers)
    got, error = taken(client.paginate("/v1/things"))
    assert [item["id"] for item in got] == [1, 2]       # with a cursor the flag is read on
    assert is_incomplete(error) and error.details[flag] is True and error.details["rows"] == 2
    assert "`%s`" % flag in error.message and NOTE in error.message
    client, _ = scripted(*answers)
    assert len(list(client.paginate("/v1/things", allow_partial=True))) == 2
    # Two items were asked for and two were given: that cut is the caller's own.
    client, _ = scripted(*answers)
    assert len(list(client.paginate("/v1/things", limit=2))) == 2


@pytest.mark.parametrize("value", [False, None, 0, [], {}, ""])
def test_a_flag_that_says_nothing_is_missing_does_not_raise(value):
    """Answers use these names for a count and for a list of what was cut as well: no
    count and an empty list say that the list is whole."""
    client, _ = scripted((200, {"items": [{"id": 1}], "next": None, "truncated": value,
                                "more": value, "incomplete": value, "cut": value}))
    assert [item["id"] for item in client.paginate("/v1/things")] == [1]


@pytest.mark.parametrize("value", [True, 1, 9, "rows", {"of": 9}, ["rows"]])
def test_a_count_or_a_list_of_what_was_cut_says_that_items_are_missing(value):
    client, _ = scripted((200, {"items": [{"id": 1}], "next": None, "cut": value}))
    got, error = taken(client.paginate("/v1/things"))
    assert [item["id"] for item in got] == [1] and is_incomplete(error)
    assert error.details == {"path": "/v1/things", "cut": value, "rows": 1, "notes": []}


def test_the_error_carries_every_flag_the_last_page_set():
    client, _ = scripted((200, {"items": [], "next": None, "truncated": True, "more": False,
                                "incomplete": 2, "cut": []}))
    got, error = taken(client.paginate("/v1/things"))
    assert got == [] and is_incomplete(error)
    assert error.details == {"path": "/v1/things", "truncated": True, "incomplete": 2,
                             "rows": 0, "notes": []}
    assert "ends after 0 items" in error.message and "`truncated`" in error.message


def test_pages_that_hold_no_item_are_read_on_from():
    client, transport = scripted(
        (200, {"items": [], "next": "c1"}), (200, {"items": [], "next": "c2"}),
        (200, {"items": [{"id": 1}], "next": "c3"}), (200, {"items": [], "next": None}))
    assert [item["id"] for item in client.paginate("/v1/things")] == [1]
    assert [call["query"].get("cursor") for call in transport.calls] == [None, "c1", "c2", "c3"]


def test_an_iter_method_carries_the_rule_of_the_pager():
    client, _ = scripted((200, {"items": [{"id": "alr_1"}], "next": None, "truncated": True}))
    got, error = taken(client.alerts.iter(status="open"))
    assert [item["id"] for item in got] == ["alr_1"] and is_incomplete(error)
    assert error.details["path"] == "/v1/alerts"


# -- the live tail, scripted ----------------------------------------------------------------------

LEFT_OUT = ("2 events became searchable too late to be shown; a search finds them.")
BEGAN_AGAIN = ("The tail was more than 300 seconds behind, so it starts again at the newest "
               "events. The events in between are not shown here; a search finds them.")


def tail(ids, following, **more):
    answer = {"items": [{"_id": name} for name in ids], "next": following, "more": False,
              "poll_after_ms": 2000, "skipped": 0, "reset": False,
              "meta": {"exact": True, "partial": False, "notes": []}}
    answer.update(more)
    return (200, answer)


def follow(client, **options):
    return client.query.follow("team=a", index="main", last=1, **options)


def test_follow_raises_when_the_tail_left_events_out():
    answers = (tail(["1"], "c1"), tail(["2"], "c2"),
               tail(["5"], "c3", skipped=2,
                    meta={"exact": False, "partial": True, "notes": [LEFT_OUT]}),
               tail(["6"], "c4"))
    client, transport = scripted(*answers, sleep=lambda seconds: None)
    got, error = taken(follow(client, polls=4))
    assert [event["_id"] for event in got] == ["1", "2"]    # the hole lies before event 5
    assert is_incomplete(error) and error.message == (
        "The live tail left out 2 events that matched. " + LEFT_OUT
        + " Pass `allow_partial=True` to take what there is.")
    assert error.details == {"skipped": 2, "reset": False, "partial": True, "rows": 2,
                             "notes": [LEFT_OUT]}
    assert len(transport.calls) == 3

    client, _ = scripted(*answers, sleep=lambda seconds: None)
    found = list(follow(client, polls=4, allow_partial=True))
    assert [event["_id"] for event in found] == ["1", "2", "5", "6"]


def test_follow_raises_when_the_tail_began_again():
    answers = (tail(["1"], "c1"),
               tail(["9"], "c2", reset=True, meta={"exact": True, "partial": False,
                                                   "notes": [BEGAN_AGAIN]}))
    client, _ = scripted(*answers, sleep=lambda seconds: None)
    got, error = taken(follow(client, polls=2))
    assert [event["_id"] for event in got] == ["1"] and is_incomplete(error)
    assert "began again at the newest events" in error.message and BEGAN_AGAIN in error.message
    # What the server said, as it said it: begun again, and no count of what was left out.
    assert error.details == {"skipped": 0, "reset": True, "partial": False, "rows": 1,
                             "notes": [BEGAN_AGAIN]}

    client, _ = scripted(*answers, sleep=lambda seconds: None)
    assert [event["_id"] for event in follow(client, polls=2, allow_partial=True)] == ["1", "9"]


def test_follow_goes_on_through_answers_that_left_nothing_out():
    client, _ = scripted(tail(["1"], "c1"), tail([], "c2", more=True), tail(["2", "3"], "c3"),
                         sleep=lambda seconds: None)
    assert [event["_id"] for event in follow(client, polls=3)] == ["1", "2", "3"]
