"""The row cap of an export says that rows were left out, whoever asks.

200 events match and the export may hold 30 rows. The file then holds 30, and the
headers say before the first byte that it is cut: `X-Trailgrep-More: true` and a note.
That must hold for a caller whose data scope is narrowed in any of the ways the server
knows (a restriction filter, masked fields, roles that restrict the indexes read in
different ways, a pending deletion), for a filter and for a query with stages, and for
a cap that comes from the request or from the workspace setting.

The case that was wrong: a caller whose query the server puts together in memory
(roles that restrict two indexes in different ways, or a free-text term under masked
fields). Such a result said `exact` with `matched` set to the events it had read, a page
of them, and the export took that for the number of events that match: 25 read, a cap
of 30, so "the file holds them all", and the file was cut at 30 of 205 with
`X-Trailgrep-More: false` and no note.

The real server app (`trailgrep.server.App`), on the test engine and on the chunk
engine. Nothing here opens a socket.
"""

import pytest
from queryapi_testlib import NOW, header

from test_queryapi_export_whole import (ENGINES, PERMISSIONS, admin, at, download, load,  # noqa: F401
                                        make, member, rows)
from trailgrep.auth import Principal

MATCHING = 200
CAP = 30


def events(count=MATCHING, tag="e"):
    """One event every 30 seconds, going back from one second before NOW."""
    return [{"_time": at(NOW - 1 - number * 30), "_type": "test:cap",
             "key": "%s-%05d" % (tag, number), "who": "alice" if number % 2 else "bob",
             "secret": "s%d" % number, "message": "login ok"}
            for number in range(count)]


def masked(app, username, fields, restriction=None):
    body = {"name": "role-%s" % username, "permissions": PERMISSIONS, "indexes": ["prod"],
            "masked_fields": list(fields)}
    if restriction:
        body["restriction_filter"] = restriction
    app.store.create("roles", body)
    record = app.auth.create_user(username, roles=[body["name"]])
    return Principal("user", user_id=record.id, username=username)


def callers(app):
    """Every kind of caller, by name."""
    return {
        "admin": admin(app),
        "plain": member(app, "plain", (["prod"], None)),
        "restricted": member(app, "restricted", (["prod"], "who=alice or who=bob")),
        "masked": masked(app, "masked", ["secret"]),
        "masked-restricted": masked(app, "maskres", ["secret"], "who=alice or who=bob"),
        "two-roles": member(app, "two", (["prod"], "who=alice or who=bob"), (["other"], None)),
    }


CALLERS = ["admin", "plain", "restricted", "masked", "masked-restricted", "two-roles"]
#: Queries that match all 200 events of `prod` and return events.
EVENT_QUERIES = [
    "_index=prod",
    "_index=prod _type=test:cap",
    "_index=prod login",                       # a free-text term: checked again under a mask
    "_index=prod | where who=\"alice\" or who=\"bob\"",
    "_index=prod | sort key",
    "_index=prod | head 150",
]
#: Queries that make a table of 200 rows out of them.
TABLE_QUERIES = [
    "_index=prod | stats count() by key",
    "_index=prod | fields key, who",
    "_index=prod | table key, who",
]


def said(sent):
    return header(sent, "X-Trailgrep-More"), header(sent, "X-Trailgrep-Note")


def check_cut(sent, what="events"):
    assert sent.status == 200
    more, note = said(sent)
    found = rows(sent)
    assert len(found) == CAP
    assert more == "true", (more, note)
    assert note and "Only the first %d %s are in the file" % (CAP, what) in note, note


@pytest.mark.parametrize("query", EVENT_QUERIES)
@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("kind", ENGINES)
def test_the_cap_of_the_request_cuts_the_file_and_says_so(make, kind, who, query):
    app = make(kind, events())
    load(app.engine, "other", events(5, "o"))
    check_cut(download(app, callers(app)[who], query=query, limit=CAP))


@pytest.mark.parametrize("query", EVENT_QUERIES)
@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("kind", ENGINES)
def test_the_cap_of_the_workspace_cuts_the_file_and_says_so(make, kind, who, query):
    app = make(kind, events())
    load(app.engine, "other", events(5, "o"))
    app.store.set_setting("query", {"export_max_rows": CAP})
    sent = download(app, callers(app)[who], query=query)
    assert header(sent, "X-Trailgrep-Row-Cap") == str(CAP)
    check_cut(sent)


@pytest.mark.parametrize("query", TABLE_QUERIES)
@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_table_with_more_rows_than_the_cap_says_so(make, kind, who, query):
    app = make(kind, events())
    load(app.engine, "other", events(5, "o"))
    check_cut(download(app, callers(app)[who], query=query, limit=CAP), "rows")


@pytest.mark.parametrize("query", EVENT_QUERIES)
@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_page_smaller_than_what_matches_still_says_so(make, kind, who, query):
    """The most events one query returns is below the cap: 20 a page, 30 rows. The
    headers say that the file is cut, or that the first page cannot tell and how many
    rows the file holds at most. They never say that it holds everything."""
    app = make(kind, events(), query_max_limit=20)
    load(app.engine, "other", events(5, "o"))
    sent = download(app, callers(app)[who], query=query, limit=CAP)
    assert sent.status == 200
    more, note = said(sent)
    found = rows(sent)
    assert len(found) <= CAP
    assert more in ("true", "unknown"), (more, note, len(found))
    assert note and ("Only the first" in note or "at most %d events" % CAP in note
                     or "stopped before" in note), note


@pytest.mark.parametrize("who", CALLERS)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_file_that_holds_everything_says_so_too(make, kind, who):
    app = make(kind, events(CAP))
    load(app.engine, "other", events(5, "o"))
    sent = download(app, callers(app)[who], query="_index=prod", limit=CAP)
    assert said(sent) == ("false", None)
    assert len(rows(sent)) == CAP


# --------------------------------------------------------------------------- the finding

#: `(caller, query, cap, events that match)`: each is answered from several reads.
IN_MEMORY = [
    ("two-roles", "_type=test:cap", CAP, MATCHING + 5),   # two indexes, two restrictions
    ("two-roles", "_type=test:cap", 100, MATCHING + 5),
    ("masked", "login", 100, MATCHING),                   # a free-text term under a mask
    ("masked-restricted", "login", 100, MATCHING),
]


@pytest.mark.parametrize("who,query,cap,matching", IN_MEMORY)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_count_of_the_events_read_is_not_taken_for_the_events_that_match(
        make, kind, who, query, cap, matching):
    """20 events a page. The first page counts what it read, which is below the cap."""
    app = make(kind, events(), query_max_limit=20)
    load(app.engine, "other", events(5, "o"))
    sent = download(app, callers(app)[who], query=query, limit=cap)
    more, note = said(sent)
    found = rows(sent)
    assert matching > cap and len(found) == cap        # the file is cut at the cap
    assert len(set(row["key"] + row["_index"] for row in found)) == cap
    # It cannot be known from the first page, and the headers say exactly that.
    assert more == "unknown", (more, note)
    assert note == ("The file holds at most %d events. If it has that many, more may "
                    "match; narrow the time range or add a filter." % cap)


@pytest.mark.parametrize("who,query,cap,matching", IN_MEMORY)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_file_put_together_in_memory_that_holds_everything_says_so(
        make, kind, who, query, cap, matching):
    """The same callers and queries with room for every event: nothing is cut, and the
    count of a read that came to the end of what matches is still the whole count."""
    app = make(kind, events(), query_max_limit=20)
    load(app.engine, "other", events(5, "o"))
    sent = download(app, callers(app)[who], query=query, limit=matching + 10)
    found = rows(sent)
    assert len(found) == matching
    assert said(sent)[0] in ("false", "unknown")       # never "true": no row is left out
    whole = make(kind, events())                        # one page holds them all
    load(whole.engine, "other", events(5, "o"))
    assert said(download(whole, callers(whole)[who], query=query, limit=matching + 10)) \
        == ("false", None)


@pytest.mark.parametrize("who,query,cap,matching", IN_MEMORY)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_query_put_together_in_memory_says_what_its_count_is(
        make, kind, who, query, cap, matching):
    """`matched` is the number of matching events only when every one of them was read.
    Otherwise the result is not `exact` (`trailgrep.query.Result`)."""
    app = make(kind, events())
    load(app.engine, "other", events(5, "o"))
    caller = callers(app)[who]
    cut = app.query(caller, query, "-3h", None, limit=20, record=False)
    assert len(cut.events) == 20
    assert cut.meta["more"] is True and cut.meta["partial"] is False
    assert cut.meta["exact"] is False and cut.meta["matched"] < matching
    whole = app.query(caller, query, "-3h", None, limit=matching + 10, record=False)
    assert len(whole.events) == matching
    assert whole.meta["more"] is False and whole.meta["partial"] is False
    assert whole.meta["exact"] is True and whole.meta["matched"] == matching
