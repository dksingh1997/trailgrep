"""`Guarded.query` and `after`: a request to read on after a cursor is passed on or
refused, never dropped.

`Guarded` drops the options an app's `query` does not take. For `after` that would
answer with the first events again, and a caller that pages (an export) would send
them twice and stop short of the rest.
"""

import pytest
from lifecycle_testlib import data
from test_lifecycle_deletions import delete

from trailgrep.auth import Principal
from trailgrep.lifecycle.guard import Guarded
from trailgrep.queryapi.errors import QueryApiError


class Plain(object):
    """An app that leaves out pending deletions itself and whose `query` cannot read on."""
    applies_pending_exclusions = True

    def __init__(self):
        self.calls = []

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api"):
        self.calls.append(text)
        return "the first events"


class ReadsOn(Plain):
    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api", after=None):
        self.calls.append((text, after))
        return "the events after %r" % (after,)


def test_an_app_that_cannot_read_on_is_not_asked_to_as_if_it_could():
    app = Plain()
    guarded = Guarded(app)
    with pytest.raises(TypeError):
        guarded.query(None, "team=a", after=[1798113600000, "a:7"])
    assert app.calls == []                             # it was never called
    # Without a cursor nothing changes, and other options it does not take are dropped.
    assert guarded.query(None, "team=a", after=None) == "the first events"
    assert guarded.query(None, "team=a", record=False) == "the first events"


def test_an_app_that_can_read_on_gets_the_cursor():
    app = ReadsOn()
    found = Guarded(app).query(None, "team=a", after=[1798113600000, "a:7"])
    assert found == "the events after [1798113600000, 'a:7']"
    assert app.calls == [("team=a", [1798113600000, "a:7"])]


def keys(found):
    return [event["_id"] for event in found.events]


def test_reading_on_leaves_out_the_events_of_a_pending_deletion(api, app):
    who = Principal.system()
    guarded = Guarded(app)
    delete(api, {"query": "user.name=alice"})          # ten of the thirty events of `main`
    first = guarded.query(who, "_index=main", limit=8)
    second = guarded.query(who, "_index=main", limit=8, after=first.cursor)
    third = guarded.query(who, "_index=main", limit=8, after=second.cursor)
    read = keys(first) + keys(second) + keys(third)
    assert len(read) == 20 == len(set(read)) and third.cursor is None
    assert not [event for found in (first, second, third) for event in found.events
                if event["user"]["name"] == "alice"]


def test_reading_on_is_refused_once_the_indexes_must_be_read_apart(api, app):
    """The result with the cursor was one read. Then a deletion starts in one of the two
    indexes, and the next page would be put together from two reads."""
    who = Principal.system()
    guarded = Guarded(app)
    first = guarded.query(who, "*", limit=5)
    assert first.cursor is not None
    delete(api, {"query": "eventName=ConsoleLogin sourceIPAddress=198.51.100.2"})
    with pytest.raises(QueryApiError) as caught:
        guarded.query(who, "*", limit=5, after=first.cursor)
    assert caught.value.status == 409 and caught.value.code == "cursor_invalid"
    # Run again from the start, it is answered, and has no cursor to read on from.
    again = guarded.query(who, "*", limit=5)
    assert len(again.events) == 5 and again.cursor is None
    assert data(api("POST", "/v1/query", {"query": "*", "start": "all", "limit": 5}))["events"]
