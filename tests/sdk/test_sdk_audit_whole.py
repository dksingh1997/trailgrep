"""`client.audit.iter` reads the whole audit trail, or says that it did not.

The server reads the audit events that still wait in the outbox as well as the `_audit`
index. One read looks at a limited number of waiting events. When the filters match few
of them, a page can hold no event and still say `truncated`, with a `next` that goes on
where the look stopped. The iterator follows `next` for as long as there is one, from an
empty page too. When the server says that older events match and gives no way to read
on, it raises instead of ending as if the trail were whole.

The first tests go through the real app (`LocalTransport`) with events that wait in its
outbox. The others script what a server says.
"""

import pytest
from sdk_testlib import NOW, Clock, FakeTransport, make_app

from trailgrep.sdk import ApiError, Client, LocalTransport
from trailgrep.server import auditlog

ACTOR = {"id": "usr_probe", "name": "probe@example.com", "type": "user"}
START = NOW - 86400            # the first waiting event: a day before the server's clock
WAITING = 400                  # audit events in the outbox
LOOK = 50                      # waiting events one read of the server looks at
RARE = (3, 180, 396)           # which of them the filter matches: few, far apart
A_SECOND = 1.0


@pytest.fixture
def log(tmp_path, monkeypatch):
    """`(client, ids)`: a server whose outbox holds WAITING events a second apart, number
    0 the oldest, and whose reads look at LOOK of them at a time. `ids[number]` is the id
    of event `number`. The events numbered in RARE are `probe.rare`, the rest
    `probe.make`."""
    monkeypatch.setattr(auditlog, "OUTBOX_SCAN", LOOK, raising=False)
    clock = Clock()
    app = make_app(tmp_path, clock=clock)
    keep = clock.now
    ids = []
    with app.store.transaction() as conn:
        for number in range(WAITING):
            clock.now = START + A_SECOND * number
            action = "probe.rare" if number in RARE else "probe.make"
            ids.append(app.store._audit_event(conn, dict(ACTOR), action, None, "success"))
    clock.now = keep
    yield Client(transport=LocalTransport(app)), ids
    app.close()


def scripted(*answers):
    transport = FakeTransport(*answers)
    return Client(transport=transport, api_key=None, env={}), transport


# -- through the real app ------------------------------------------------------------------


def test_the_first_page_can_hold_no_event_and_still_go_on(log):
    """What the iterator has to cope with: nothing on the page, and more to read."""
    client, _ = log
    page = client.audit.list(action="probe.rare", limit=2)
    assert page["truncated"] is True and page["next"]
    assert len(page["items"]) < 2                      # the look stopped before the page was full
    assert "wait to be indexed" in page["note"]


@pytest.mark.parametrize("page_size", [1, 2, 500])
def test_iter_reads_every_matching_event_through_the_pages_that_hold_none(log, page_size):
    client, ids = log
    wanted = [ids[number] for number in sorted(RARE, reverse=True)]     # newest first
    read = [item["id"] for item in client.audit.iter(action="probe.rare", page_size=page_size)]
    assert read == wanted


def test_iter_reads_the_whole_backlog_each_event_once(log):
    client, ids = log
    read = [item["id"] for item in client.audit.iter(action="probe.*", page_size=30)]
    assert read == list(reversed(ids))
    some = [item["id"] for item in client.audit.iter(action="probe.*", page_size=30, limit=70)]
    assert some == list(reversed(ids))[:70]


def test_iter_with_a_limit_reads_on_until_it_has_that_many(log):
    client, ids = log
    wanted = [ids[number] for number in sorted(RARE, reverse=True)]
    assert [item["id"] for item in client.audit.iter(action="probe.rare", limit=2)] == wanted[:2]
    # More than there are: the trail is read to its end and that is all of them.
    assert [item["id"] for item in client.audit.iter(action="probe.rare", limit=9)] == wanted


# -- what a server says, scripted ------------------------------------------------------------

NOTE = "Older audit events are not on this page, and it holds none to continue from."


def page(items, truncated, following, note=None):
    return (200, {"items": [{"id": name} for name in items], "total": len(items),
                  "truncated": truncated, "next": following, "sources": ["outbox"],
                  "note": note})


def test_iter_follows_next_from_empty_pages():
    client, transport = scripted(
        page([], True, "c-1"), page([], True, "c-2"), page(["a2"], True, "c-3"),
        page([], True, "c-4"), page(["a1"], False, None))
    assert [item["id"] for item in client.audit.iter(action="rule.*")] == ["a2", "a1"]
    assert [call["query"].get("cursor") for call in transport.calls] == [
        None, "c-1", "c-2", "c-3", "c-4"]
    assert all(call["query"]["action"] == "rule.*" for call in transport.calls)


def test_iter_follows_a_next_the_server_gives_whatever_truncated_says():
    """A cursor is the server saying that there is more to read."""
    client, transport = scripted(
        page(["a3"], False, "c-1"), page([], None, "c-2"), page(["a2"], False, None))
    assert [item["id"] for item in client.audit.iter()] == ["a3", "a2"]
    assert len(transport.calls) == 3


def test_iter_raises_where_the_trail_is_cut_and_cannot_be_read_on():
    client, _ = scripted(page(["a3"], True, "c-1"), page([], True, None, NOTE))
    read = []
    with pytest.raises(ApiError) as caught:
        for item in client.audit.iter():
            read.append(item["id"])
    assert read == ["a3"]
    assert (caught.value.status, caught.value.code) == (0, "incomplete_result")
    assert NOTE in caught.value.message and "allow_partial=True" in caught.value.message
    assert caught.value.details == {"truncated": True, "rows": 1, "notes": [NOTE]}
    # The very first page: nothing was read, and the trail is not empty.
    client, _ = scripted(page([], True, None, NOTE))
    with pytest.raises(ApiError) as caught:
        list(client.audit.iter(action="rule.*"))
    assert "after 0 events" in caught.value.message and NOTE in caught.value.message

    # A cursor that comes back a second time would be asked for ever.
    client, transport = scripted(page(["a3"], True, "c-1"))
    with pytest.raises(ApiError) as caught:
        list(client.audit.iter())
    assert caught.value.code == "incomplete_result" and len(transport.calls) == 2
    assert "after 2 events the server gave the cursor of an earlier page again" in (
        caught.value.message)
    assert caught.value.details == {"cursor": "c-1", "rows": 2, "notes": []}


def test_iter_says_which_of_the_two_stopped_it():
    """The error names what the server did, and not more than it said: a cursor that
    repeats on a page that is not marked `truncated` is not reported as one that was."""
    client, _ = scripted(page(["a3"], False, "c-1"))
    with pytest.raises(ApiError) as caught:
        list(client.audit.iter())
    assert caught.value.code == "incomplete_result"
    assert "truncated" not in caught.value.details
    assert caught.value.details["cursor"] == "c-1"
    assert "holds older events that match" not in caught.value.message


def test_iter_takes_the_cut_trail_when_asked_to():
    client, transport = scripted(page(["a3"], True, "c-1"), page(["a2"], True, None, NOTE))
    assert [item["id"] for item in client.audit.iter(allow_partial=True)] == ["a3", "a2"]
    assert len(transport.calls) == 2
    # A cursor that comes back a second time ends the read as well.
    client, transport = scripted(page(["a3"], True, "c-1"))
    assert [item["id"] for item in client.audit.iter(allow_partial=True)] == ["a3", "a3"]
    assert len(transport.calls) == 2
