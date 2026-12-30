"""`App.query(..., after=cursor)`: reading on after the last event of a result, inside
the caller's data scope.

An export uses it when more events share one second than one query returns. The next
call is scoped like any other: the caller's indexes, restriction filter and masked
fields apply to it. A query that is put together in memory from several reads has no
cursor, and asking it to read on is a 409, never the first events again.
"""

import pytest
from server_testlib import make_app, stamp

from trailgrep.api import ApiError
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import QueryError

PERMISSIONS = ["query:run", "indexes:read"]


@pytest.fixture
def app(tmp_path):
    engine = FakeEngine()
    engine.add("main", [{"_time": stamp(600), "team": "a" if number % 2 == 0 else "b",
                         "key": "m-%02d" % number,
                         "user": {"email": "u%d@example.com" % number}}
                        for number in range(40)])
    engine.add("other", [{"_time": stamp(600), "team": "a", "key": "o-%02d" % number}
                         for number in range(10)])
    made = make_app(tmp_path, engine=engine)
    yield made
    made.close()


def person(app, username, *roles):
    """A user whose roles are made here from `{indexes, restriction_filter, masked_fields}`."""
    names = []
    for number, role in enumerate(roles):
        body = dict({"name": "role-%s-%d" % (username, number), "permissions": PERMISSIONS},
                    **role)
        app.store.create("roles", body)
        names.append(body["name"])
    record = app.auth.create_user(username, roles=names)
    return Principal("user", user_id=record.id, username=username)


def read_all(app, who, text, limit):
    events, after = [], None
    for _ in range(100):
        found = app.query(who, text, "-1h", None, limit=limit, after=after)
        events.extend(found.events)
        after = found.cursor
        if after is None:
            return events
    raise AssertionError("the read does not end")


def test_reading_on_returns_each_event_of_a_full_second_once(app):
    who = person(app, "ann", {"indexes": ["main", "other"]})
    events = read_all(app, who, "*", 7)
    assert sorted(event["key"] for event in events) == sorted(
        ["m-%02d" % n for n in range(40)] + ["o-%02d" % n for n in range(10)])


def test_reading_on_stays_inside_the_callers_scope(app):
    """One index, a restriction filter and a masked field: each call applies them."""
    who = person(app, "bea", {"indexes": ["main"], "restriction_filter": "team=a",
                              "masked_fields": ["user.email"]})
    first = app.query(who, "*", "-1h", None, limit=6)
    assert len(first.events) == 6 and first.cursor is not None
    events = read_all(app, who, "*", 6)
    assert sorted(event["key"] for event in events) == ["m-%02d" % n for n in range(0, 40, 2)]
    assert all(event["team"] == "a" for event in events)
    assert not [event for event in events if "example.com" in str(event.get("user"))]


def test_a_query_put_together_in_memory_has_no_cursor_and_refuses_one(app):
    """Two indexes that the caller's roles restrict in different ways."""
    who = person(app, "cy", {"indexes": ["main"], "restriction_filter": "team=a"},
                 {"indexes": ["other"]})
    found = app.query(who, "*", "-1h", None, limit=5)
    assert len(found.events) == 5 and found.meta["more"] is True and found.cursor is None
    whole = person(app, "dee", {"indexes": ["main", "other"]})
    cursor = app.query(whole, "*", "-1h", None, limit=5).cursor
    with pytest.raises(ApiError) as caught:
        app.query(who, "*", "-1h", None, limit=5, after=cursor)
    assert caught.value.status == 409 and caught.value.code == "cursor_invalid"
    # One index is one read again.
    assert app.query(who, "_index=main", "-1h", None, limit=5).cursor is not None


def test_a_cursor_that_is_not_one_is_refused(app):
    who = person(app, "eve", {"indexes": ["main"]})
    for broken in ("x", [1], 7):
        with pytest.raises(QueryError) as caught:
            app.query(who, "*", "-1h", None, limit=5, after=broken)
        assert "`after`" in str(caught.value)
    with pytest.raises(QueryError):                    # a table is not read on
        app.query(who, "* | stats count()", "-1h", None, limit=5, after=[1, "main:1"])
