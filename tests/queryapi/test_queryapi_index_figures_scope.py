"""The figures of an index are the caller's own when a restriction filter hides rows.

`GET /v1/indexes` shows how many events an index holds and from when to when. With an
engine that describes its indexes (Quickwit, and the built-in engine too) those figures
are the engine's, for the whole index. A caller whose role reads the index through a
restriction filter was shown them: the number of events they may not see, and the time
of the newest one. Such a caller now gets figures counted by queries run as themselves,
as on an engine that describes nothing.

On the real server app; no socket is opened.
"""

import calendar
import time

import pytest
from queryapi_testlib import NOW, Clock

from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine import open_engine
from trailgrep.engine.fake import FakeEngine

server = pytest.importorskip("trailgrep.server")

READ = ["query:run", "indexes:read"]
ADMIN = READ + ["events:delete", "settings:write"]


def stamp(seconds_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def events():
    """Seven events: three of team a, four of team b. The newest and the oldest are of
    team b."""
    teams = ("b", "a", "b", "a", "b", "a", "b")
    return [{"_time": stamp(60 * (number + 1)), "_id": "main-%d" % number,
             "_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "team": team,
             "user": {"name": "user%d" % number, "email": "u%d@example.com" % number}}
            for number, team in enumerate(teams)]


class Describing(FakeEngine):
    """Describes its indexes, as the real engines do."""

    def describe(self, name):
        found = self.events(name)
        times = sorted(calendar.timegm(time.strptime(event["_time"], "%Y-%m-%dT%H:%M:%SZ"))
                       for event in found)
        return {"num_published_docs": len(found), "size_published_splits": 4096,
                "min_timestamp": times[0] if times else None,
                "max_timestamp": times[-1] if times else None}


def serve(tmp_path, engine):
    return server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=Clock(),
                      log=[].append, route_modules=("query", "indexes", "lifecycle"),
                      service_modules=("trailgrep.queryapi.service",
                                       "trailgrep.lifecycle.service"),
                      auth_overrides={"password_iterations": 1000},
                      env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})


@pytest.fixture(params=["described", "built-in"])
def real(request, tmp_path):
    if request.param == "described":
        engine = Describing()
        engine.create_index("main", profile="lean")
        engine.add("main", events())
    else:
        engine = open_engine("chunk", str(tmp_path / "chunks"), scan_workers=0)
        engine.create_index("main")
        engine.ingest("main", events(), commit="force")
    app = serve(tmp_path, engine)
    yield app
    found = app.services.get("queryapi")
    if found is not None:
        found.stop()
    app.close()


def person(app, username, permissions=READ, **scope):
    body = {"name": "role-%s" % username, "permissions": permissions, "indexes": ["main"]}
    body.update(scope)
    app.store.create("roles", body)
    record = app.auth.create_user(username, roles=[body["name"]])
    return Principal("user", user_id=record.id, username=username)


def shown(app, who):
    """What the list and the page of the index say to `who`, which must be the same."""
    def get(url):
        answer = call(app, app.router, "GET", url, None, principal=who)
        assert answer.status == 200, answer.status
        return answer.json_body()
    listed = [item for item in get("/v1/indexes")["items"] if item["name"] == "main"][0]
    one = get("/v1/indexes/main")
    keys = ("events", "earliest_at", "latest_at", "size_bytes", "pending_deletion_events")
    assert [listed[key] for key in keys] == [one[key] for key in keys]
    return one


def counted(app, who, text="_index=main | stats count() as n"):
    answer = call(app, app.router, "POST", "/v1/query", {"query": text, "start": "all"},
                  principal=who)
    assert answer.status == 200, answer.json_body()
    return answer.json_body()["rows"][0][0]


def test_someone_who_reads_every_row_is_shown_the_engine_s_figures(real):
    """The control: the whole index, and its size."""
    for who in (person(real, "sam"), person(real, "max", masked_fields=["user.email"])):
        one = shown(real, who)
        assert (one["events"], one["latest_at"], one["earliest_at"]) \
            == (7, stamp(60), stamp(420)), who.username
        assert one["size_bytes"] is not None


def test_a_filtered_caller_is_shown_what_a_search_as_them_counts(real):
    ann = person(real, "ann", restriction_filter="team=a")
    assert counted(real, ann) == 3
    one = shown(real, ann)
    assert (one["events"], one["latest_at"], one["earliest_at"]) \
        == (3, stamp(120), stamp(360)), one
    # The bytes of an index cannot be counted for a part of its rows: not shown.
    assert one["size_bytes"] is None and one["pending_deletion_events"] == 0


def test_a_filter_that_hides_every_row_shows_an_empty_index(real):
    none = person(real, "ned", restriction_filter="team=z")
    one = shown(real, none)
    assert (one["events"], one["latest_at"], one["earliest_at"], one["size_bytes"]) \
        == (0, None, None, None), one
    assert one["sources"] == []


def test_two_roles_are_judged_together(real):
    """A second role that reads the index without a filter lifts the first one's."""
    real.store.create("roles", {"name": "rows", "permissions": READ, "indexes": ["main"],
                                "restriction_filter": "team=a"})
    real.store.create("roles", {"name": "all-rows", "permissions": READ, "indexes": ["m*"]})
    record = real.auth.create_user("two", roles=["rows", "all-rows"])
    both = Principal("user", user_id=record.id, username="two")
    assert shown(real, both)["events"] == 7


def test_events_being_deleted_are_not_counted_for_a_filtered_caller(tmp_path):
    """The engine counts an event until its deletion is applied, and the index says how
    many of its events are on their way out. That is a count of the whole index too."""
    engine = Describing()
    engine.create_index("main", profile="lean")
    engine.add("main", events())
    app = serve(tmp_path, engine)
    try:
        root = person(app, "root", permissions=ADMIN)
        ann = person(app, "ann", restriction_filter="team=a")
        made = call(app, app.router, "POST", "/v1/indexes/main/deletions",
                    {"query": "team=b", "reason": "Erasure request 7", "confirm": 4},
                    principal=root)
        assert made.status == 201, made.json_body()
        assert shown(app, root)["pending_deletion_events"] == 4
        one = shown(app, ann)
        assert (one["events"], one["pending_deletion_events"]) == (3, 0), one
    finally:
        found = app.services.get("queryapi")
        if found is not None:
            found.stop()
        app.close()
