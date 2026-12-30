"""An export never ends short without saying so.

One query returns at most `query_max_limit` events, and an export moves the end of its
time range back a page at a time, in whole seconds. When one second held more matching
events than one query returns, the rest of that second was dropped and the header
`X-Trailgrep-More` still said `false`. Now the export reads on after the last event of
the page, inside the second. Where it cannot, and the headers have not said that the
file is cut, the download fails part way instead of ending like a whole file.

The real server app (`trailgrep.server.App`), on the test engine and on the chunk
engine, CSV and JSONL. Nothing here opens a socket.
"""

import csv
import io
import json
import time

import pytest
from queryapi_testlib import NOW, Clock, body_text, header

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query.result import Result
from trailgrep.queryapi import export as exporter

server = pytest.importorskip("trailgrep.server")

ENGINES = ["fake", "chunk"]
FORMATS = ["jsonl", "csv"]
#: A second that none of the `spread` events falls in.
SECOND = NOW - 600
PERMISSIONS = ["query:run", "indexes:read"]


def at(second, milliseconds=None):
    text = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(second))
    return text + ("Z" if milliseconds is None else ".%03dZ" % milliseconds)


def spread(count=120):
    """One event a minute, going back from one second before NOW."""
    return [{"_time": at(NOW - 1 - number * 60), "_type": "test:spread",
             "key": "s-%05d" % number, "who": "alice" if number % 3 == 0 else "bob"}
            for number in range(count)]


def burst(count, second, tag="b", fractions=False, who=None):
    """`count` events of one second. With `fractions` their times differ by milliseconds."""
    return [{"_time": at(second, number % 7 if fractions else None), "_type": "test:burst",
             "key": "%s-%05d" % (tag, number),
             "who": who or ("alice" if number % 3 == 0 else "bob")}
            for number in range(count)]


def load(engine, index, events):
    if isinstance(engine, FakeEngine):
        engine.add(index, [dict(event) for event in events])
        return
    if index not in engine.list_indexes():
        engine.create_index(index)
    for offset in range(0, len(events), 4000):
        part = events[offset:offset + 4000]
        assert engine.ingest(index, [dict(event) for event in part]) == {
            "ingested": len(part), "rejected": 0}


@pytest.fixture
def make(tmp_path):
    """`make(kind, events, **config)`: the server app over an engine that holds `events`
    in the index `prod`. `config` adds server settings such as `query_max_limit`."""
    made = []

    def build(kind, events, **config):
        folder = tmp_path / ("app%d" % len(made))
        engine = FakeEngine() if kind == "fake" else ChunkEngine(
            str(folder / "chunks"), scan_workers=0)
        load(engine, "prod", events)
        logs = []
        app = server.App(dict({"data_dir": str(folder / "data")}, **config), engine=engine,
                         clock=Clock(), log=logs.append,
                         route_modules=("query", "indexes", "saved"),
                         service_modules=("trailgrep.queryapi.service",),
                         auth_overrides={"password_iterations": 1000},
                         env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
        app.test_logs = logs
        made.append(app)
        return app

    yield build
    for app in made:
        found = app.services.get("queryapi")
        if found is not None:
            found.stop()
        app.close()


def admin(app):
    record = app.auth.create_user("root", roles=["admin"])
    return Principal("user", user_id=record.id, username="root")


def member(app, username, *roles):
    """A user whose roles are made here: each is `(indexes, restriction filter or None)`."""
    names = []
    for number, (indexes, restriction) in enumerate(roles):
        body = {"name": "role-%s-%d" % (username, number), "permissions": PERMISSIONS,
                "indexes": list(indexes)}
        if restriction:
            body["restriction_filter"] = restriction
        app.store.create("roles", body)
        names.append(body["name"])
    record = app.auth.create_user(username, roles=names)
    return Principal("user", user_id=record.id, username=username)


def download(app, who, fmt="jsonl", **body):
    asked = {"query": "_index=prod", "format": fmt, "start": "-3h"}
    asked.update(body)
    return call(app, app.router, "POST", "/v1/query/export", asked, principal=who)


def rows_of(text, fmt):
    if fmt == "csv":
        return list(csv.DictReader(io.StringIO(text)))
    return [json.loads(line) for line in text.splitlines()]


def rows(sent, fmt="jsonl"):
    assert sent.status == 200, body_text(sent)
    return rows_of(body_text(sent), fmt)


def keys(found):
    return sorted(row["key"] for row in found)


def said(sent):
    return header(sent, "X-Trailgrep-More"), header(sent, "X-Trailgrep-Note")


def newest_first(found):
    seconds = [row["_time"][:19] for row in found]
    return seconds == sorted(seconds, reverse=True)


# --------------------------------------------------------------------------- the finding


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("kind", ENGINES)
def test_a_second_with_more_events_than_one_query_returns_is_exported_whole(make, kind, fmt):
    events = spread() + burst(51, SECOND)
    app = make(kind, events, query_max_limit=50)
    sent = download(app, admin(app), fmt)
    assert said(sent) == ("false", None)
    found = rows(sent, fmt)
    assert keys(found) == keys(events)                 # 171 rows: none lost, none twice
    assert newest_first(found)


@pytest.mark.parametrize("kind", ENGINES)
def test_ten_thousand_and_one_events_in_one_second_with_the_limits_as_shipped(make, kind):
    """The case as the review states it: the server's own `query_max_limit` of 10,000."""
    events = spread() + burst(10001, SECOND)
    app = make(kind, events)
    assert app.config["query_max_limit"] == 10000
    who = admin(app)
    for fmt in FORMATS:
        sent = download(app, who, fmt)
        assert said(sent) == ("false", None), fmt
        assert keys(rows(sent, fmt)) == keys(events), fmt      # 10,121 rows


CASES = {
    "ten times fuller than one query": lambda: burst(500, SECOND),
    "two full seconds side by side": lambda: burst(120, SECOND, "x") + burst(130, SECOND - 1, "y"),
    "three full seconds apart": lambda: (burst(70, SECOND, "x") + burst(80, SECOND - 90, "y")
                                         + burst(90, SECOND - 4000, "z")),
    "milliseconds inside the second": lambda: burst(170, SECOND, fractions=True),
    "whole and fractional times in one second": lambda: (burst(60, SECOND, "x")
                                                        + burst(60, SECOND, "y", fractions=True)),
    "the newest second of the range": lambda: burst(90, NOW - 1),
    "the oldest second of the range": lambda: burst(90, NOW - 3 * 3600),
    "exactly as many as one query returns": lambda: burst(50, SECOND),
    "one more than two queries return": lambda: burst(101, SECOND),
}


@pytest.mark.parametrize("case", sorted(CASES))
@pytest.mark.parametrize("kind", ENGINES)
def test_full_seconds_wherever_they_fall_are_exported_whole(make, kind, case):
    events = spread() + CASES[case]()
    app = make(kind, events, query_max_limit=50)
    sent = download(app, admin(app))
    assert said(sent) == ("false", None)
    found = rows(sent)
    assert keys(found) == keys(events)
    assert newest_first(found)


@pytest.mark.parametrize("kind", ENGINES)
def test_a_filter_on_a_field_and_one_checked_row_by_row_are_exported_whole(make, kind):
    events = spread() + burst(400, SECOND)
    wanted = sorted(event["key"] for event in events if event["who"] == "alice")
    app = make(kind, events, query_max_limit=50)
    who = admin(app)
    exact = download(app, who, query="_index=prod who=alice")
    assert said(exact) == ("false", None) and keys(rows(exact)) == wanted
    # The engine cannot count this one, so the first page cannot tell whether the row
    # cap will cut the file: `unknown`, and then fewer rows than the cap means whole.
    checked = download(app, who, query="_index=prod wh*:alice")
    assert said(checked)[0] == "unknown" and "at most 100000 events" in said(checked)[1]
    assert keys(rows(checked)) == wanted


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("kind", ENGINES)
def test_the_row_cap_inside_a_full_second_cuts_there_and_says_so(make, kind, fmt):
    events = spread() + burst(200, SECOND)
    app = make(kind, events, query_max_limit=50)
    sent = download(app, admin(app), fmt, limit=70)
    assert said(sent) == ("true", "Only the first 70 events are in the file; narrow the time "
                                  "range or add a filter.")
    found = rows(sent, fmt)
    # The 70 newest: the ten events newer than the full second, then sixty of its own.
    assert len(found) == 70 and len(set(keys(found))) == 70
    assert keys(found)[:60] == sorted(set(keys(found)) & set(keys(burst(200, SECOND))))
    assert sorted(row["key"] for row in found if row["key"].startswith("s-")) == [
        "s-%05d" % number for number in range(10)]


@pytest.mark.parametrize("kind", ENGINES)
def test_events_that_arrive_while_the_file_is_read_do_not_disturb_it(make, kind):
    events = spread() + burst(300, SECOND)
    app = make(kind, events, query_max_limit=50)
    late = burst(40, SECOND, "late") + burst(40, NOW - 30, "new")
    real, calls = app.query, []

    def query(request, text, start=None, end=None, **options):
        calls.append(options.get("after"))
        if len(calls) == 4:
            load(app.engine, "prod", late)
        if kind == "chunk" and len(calls) in (3, 6):
            app.engine.compact("prod")                 # a merge between two pages
        return real(request, text, start, end, **options)

    app.query = query
    sent = download(app, admin(app))
    found = keys(rows(sent))
    assert said(sent) == ("false", None)
    assert len(found) == len(set(found))                                   # none twice
    assert [key for key in found if key[0] in "sb"] == keys(events)        # none lost
    assert any(after is not None for after in calls)   # the full second was read on from


# --------------------------------------------------------------------------- where it cannot


def read(sent):
    """The body as far as it goes: (text, the error that ended it or None)."""
    pieces, ended = [], None
    try:
        for piece in sent.body:
            pieces.append(piece)
    except Exception as error:  # noqa: BLE001 - the test looks at what it is
        ended = error
    return b"".join(pieces).decode("utf-8"), ended


@pytest.mark.parametrize("kind", ENGINES)
def test_a_query_put_together_in_memory_fails_the_download_at_a_full_second(make, kind):
    """Roles that restrict two indexes in different ways: such a query is answered from
    several reads, and there is no event in it to read on from."""
    app = make(kind, burst(60, SECOND, "p"), query_max_limit=50)
    load(app.engine, "other", burst(60, SECOND, "o"))
    who = member(app, "two", (["prod"], "who=alice or who=bob"), (["other"], None))
    sent = download(app, who, query="_type=test:burst")
    assert sent.status == 200 and said(sent)[0] != "true"   # the headers promise no cut
    text, ended = read(sent)
    assert isinstance(ended, exporter.Cut)
    assert "More than 50 matching events share the second %s" % at(SECOND) in str(ended)
    assert "stopped after 50 rows" in str(ended) and "_index=<name>" in str(ended)
    found = keys(rows_of(text, "jsonl"))
    assert len(found) == 50 == len(set(found))         # what was sent holds no event twice
    # One index at a time is one read each, and whole.
    for index, tag in (("prod", "p"), ("other", "o")):
        whole = download(app, who, query="_index=%s _type=test:burst" % index)
        assert said(whole) == ("false", None)
        assert keys(rows(whole)) == keys(burst(60, SECOND, tag))


@pytest.mark.parametrize("kind", ENGINES)
def test_a_later_page_that_stops_at_the_scan_limit_fails_the_download(make, kind):
    """Thirty matching events, then two hundred that the engine finds and the row check
    drops (the name is in another field), then five that match. The page that reaches
    the two hundred reads forty of them and stops."""
    newest = [{"_time": at(NOW - 10 - 10 * number), "key": "new-%02d" % number, "who": "alice"}
              for number in range(30)]
    between = [{"_time": at(NOW - 400 - 10 * number), "key": "mid-%03d" % number, "who": "bob",
                "seen": "alice"} for number in range(200)]
    oldest = [{"_time": at(NOW - 3000 - 10 * number), "key": "old-%02d" % number, "who": "alice"}
              for number in range(5)]
    app = make(kind, newest + between + oldest, query_max_limit=10, query_max_scan=40)
    sent = download(app, admin(app), query="_index=prod wh*:alice")
    assert said(sent)[0] == "unknown"                  # the first page could not tell
    text, ended = read(sent)
    assert isinstance(ended, exporter.Cut) and "scan limit" in str(ended)
    assert keys(rows_of(text, "jsonl")) == keys(newest)
    # When the first page itself stops there, the headers say so and the file just ends.
    said_so = download(app, admin_again(app), query="_index=prod wh*:alice", end=at(NOW - 350))
    assert said_so.status == 200 and said(said_so)[0] == "true"
    text, ended = read(said_so)
    assert ended is None and rows_of(text, "jsonl") == []


def admin_again(app):
    record = app.auth.create_user("root2", roles=["admin"])
    return Principal("user", user_id=record.id, username="root2")


@pytest.mark.parametrize("kind", ENGINES)
def test_the_scan_limit_of_the_request_holds_for_each_page(make, kind):
    """`max_scan` is one query's limit and a page is one query. A larger one reads the
    pages that the server's default stops in; a smaller one stops them."""
    newest = [{"_time": at(NOW - 10 - 10 * number), "key": "new-%02d" % number, "who": "alice"}
              for number in range(30)]
    between = [{"_time": at(NOW - 400 - 10 * number), "key": "mid-%03d" % number, "who": "bob",
                "seen": "alice"} for number in range(200)]
    oldest = [{"_time": at(NOW - 3000 - 10 * number), "key": "old-%02d" % number, "who": "alice"}
              for number in range(5)]
    app = make(kind, newest + between + oldest, query_max_limit=10, query_max_scan=40)
    who = admin(app)
    whole = download(app, who, query="_index=prod wh*:alice", max_scan=1000)
    text, ended = read(whole)
    assert ended is None and keys(rows_of(text, "jsonl")) == keys(newest + oldest)
    roomy = make(kind, newest + between + oldest, query_max_limit=10)   # 200,000 as shipped
    who = admin(roomy)
    assert keys(rows(download(roomy, who, query="_index=prod wh*:alice"))) == keys(
        newest + oldest)
    small = download(roomy, who, query="_index=prod wh*:alice", max_scan=40)
    assert said(small)[0] == "unknown"
    text, ended = read(small)
    assert isinstance(ended, exporter.Cut) and "the scan limit is 40" in str(ended)
    assert keys(rows_of(text, "jsonl")) == keys(newest)


class Canned(object):
    """An app that answers each call with the next of the results it was given."""

    def __init__(self, results, **config):
        self.results, self.calls, self.config = list(results), [], config

    def query(self, request, text, start=None, end=None, limit=100, max_scan=None,
              source="api", after=None):
        self.calls.append({"start": start, "end": end, "limit": limit, "after": after})
        return self.results.pop(0) if self.results else Result(events=[], meta={})


def page(count, first=0, second=SECOND, cursor=None, timed=True, **meta):
    events = [{"key": "k-%03d" % (first + number)} for number in range(count)]
    if timed:
        for event in events:
            event["_time"] = at(second)
    return Result(events=events, meta=dict({"more": True, "exact": True, "matched": 9}, **meta),
                  cursor=cursor)


def test_a_first_page_that_is_full_and_stopped_early_says_the_file_is_cut():
    """A read the engine cut short can still fill the page. The engine's count of the
    matches then says nothing about what is in the file."""
    stopped = ("The query stopped before it had read every matching event; narrow the time "
               "range or add a filter.")
    app = Canned([page(5, partial=True, cursor=[7, "a"]), page(2, first=5, more=False)],
                 query_max_limit=5)
    found = exporter.export(app, None, "_index=prod", None, None, "jsonl", 100, page=5)
    assert (found.more, found.note) == (True, stopped)
    assert b"".join(found.chunks).count(b"\n") == 7      # the pages after it are still sent
    # The headers said that the query stopped early, and nothing about how many rows
    # there are. So a page that cannot be read on ends the file; it does not fail it.
    app = Canned([page(5, partial=True)], query_max_limit=5)
    found = exporter.export(app, None, "_index=prod", None, None, "jsonl", 100, page=5)
    assert (found.more, found.note) == (True, stopped)
    assert b"".join(found.chunks).count(b"\n") == 5


def test_a_file_that_cannot_hold_the_rows_its_note_names_fails_the_download():
    """Five hundred match and the cap is a hundred, so the note says that the first
    hundred are in the file. A full second after five rows makes that untrue."""
    app = Canned([page(5, matched=500)], query_max_limit=5)
    found = exporter.export(app, None, "_index=prod", None, None, "jsonl", 100, page=5)
    assert found.more is True and "first 100 events" in found.note
    with pytest.raises(exporter.Cut):
        list(found.chunks)


def test_a_full_second_in_a_result_without_a_cursor_fails_the_download():
    app = Canned([page(5), page(5, first=5)], query_max_limit=5)
    found = exporter.export(app, None, "_index=prod", None, None, "jsonl", 100, page=5)
    assert found.more is False                         # nine match, the cap is a hundred
    sent = []
    with pytest.raises(exporter.Cut) as caught:
        for piece in found.chunks:
            sent.append(piece)
    assert b"".join(sent).count(b"\n") == 5
    assert str(caught.value).startswith(
        "More than 5 matching events share the second %s and this query cannot be read on "
        "from an event inside it, so the export stopped after 5 rows." % at(SECOND))
    assert [asked["after"] for asked in app.calls] == [None]   # it never asked again


def test_a_full_second_is_read_on_from_the_cursor_of_its_page():
    app = Canned([page(5, cursor=[7, "a"]), page(5, first=5, cursor=[7, "b"]),
                  page(2, first=10, more=False)], query_max_limit=5)
    found = exporter.export(app, None, "_index=prod", 100, 900, "jsonl", 100, page=5)
    lines = b"".join(found.chunks).decode("utf-8").splitlines()
    assert [json.loads(line)["key"] for line in lines] == ["k-%03d" % n for n in range(12)]
    # The same range each time: only the place inside it moves.
    assert app.calls == [{"start": 100, "end": 900, "limit": 5, "after": after}
                         for after in (None, [7, "a"], [7, "b"])]


def test_a_full_page_of_events_without_a_time_is_read_on_or_fails():
    """There is no second to move the time range to. Such a page used to end the file."""
    app = Canned([page(3, timed=False, cursor=[1, "x"]), page(1, first=3, timed=False,
                                                              more=False)], query_max_limit=9)
    found = exporter.export(app, None, "_index=prod", None, None, "jsonl", 100, page=3)
    assert b"".join(found.chunks).count(b"\n") == 4
    assert [asked["after"] for asked in app.calls] == [None, [1, "x"]]
    stuck = Canned([page(3, timed=False)], query_max_limit=9)
    found = exporter.export(stuck, None, "_index=prod", None, None, "jsonl", 100, page=3)
    with pytest.raises(exporter.Cut) as caught:
        list(found.chunks)
    assert "no time to read on from" in str(caught.value)
