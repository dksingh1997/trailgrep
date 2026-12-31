"""`SavedQueries.update` and `SavedQueries.delete` when the query changes at the same
moment.

The routes hand `PUT` and `DELETE /v1/saved-queries/{id}` to the class with sharing by
roles (`trailgrep.dashboards.savedsharing`), which is tested with the dashboards. This is
the class beneath it, the one the query API service holds as `saved`. It decides who
may change a query (its owner, or for a query shared with the workspace somebody who
may change the workspace settings) and then writes the query whole.

The decision used to be made on a copy read before the write. A query its owner had
just made private was written back as shared, or deleted, by an administrator who
could no longer see it, and the owner had been told that it was private. The look and
the write are one store transaction now.

Each test stops the first request when it has read the query and not yet written,
starts the second on a thread of its own, and lets the first go on when the second has
finished or has found the store's write lock taken. Nothing is timed. "Two processes"
are two apps, each with its own store connection, on one database file.
"""

import threading

import pytest

from trailgrep.api import Request
from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.queryapi.errors import QueryApiError
from trailgrep.queryapi.saved import SAVED, SavedQueries
from trailgrep.store.errors import BusyError

WAIT = 30              # seconds until a stuck test gives up; a good run waits for none
SHARED = {"name": "Server errors", "query": "status>=500", "sharing": "workspace"}
PRIVATE = dict(SHARED, sharing="private")
REPLACED = dict(SHARED, query="status>=400")


class World(object):
    """One app, or two on one database file, with a query shared with the workspace,
    its owner `ann` (an analyst) and an administrator `root`. The first request of a
    race goes to `saved`, the second to `elsewhere`."""

    def __init__(self, tmp_path, processes):
        self.app = FakeApp(tmp_path)
        self.other = FakeApp(tmp_path) if processes == 2 else self.app
        self.ann, self.root = self._person("ann", "analyst"), self._person("root", "admin")
        self.saved, self.elsewhere = SavedQueries(self.app), SavedQueries(self.other)
        self.id = self.saved.create(self.asks(self.app, self.ann), dict(SHARED))["id"]

    def _person(self, name, role):
        record = self.app.auth.create_user(name, roles=[role])
        return Principal("user", user_id=record.id, username=name)

    @staticmethod
    def asks(app, principal):
        """A request of `principal` as a route hands it on: the access control of the
        app says what they may do."""
        request = Request.build("PUT", "/v1/saved-queries/x")
        request.principal = principal
        request.access = app.access.context(principal)
        return request

    def stored(self):
        return self.app.store.find(SAVED, self.id)

    def race(self, first, second):
        """What the two requests gave: a result, or the error it was refused with."""
        reached, go, moved = threading.Event(), threading.Event(), threading.Event()
        real_row, real_begin = self.app.store._need_row, self.other.store._begin
        held, out = [], {}

        def need_row(conn, spec, record_id):
            row = real_row(conn, spec, record_id)
            if spec.name == SAVED and not held and threading.current_thread().name == "first":
                held.append(True)
                reached.set()
                assert go.wait(WAIT), "the first request was never let go"
            return row

        def begin(conn, wait):
            if not wait or threading.current_thread().name != "second":
                return real_begin(conn, wait)
            try:
                return real_begin(conn, False)
            except BusyError:
                moved.set()
            return real_begin(conn, True)

        def run(name, request, done):
            try:
                out[name] = request()
            except Exception as err:  # noqa: BLE001 - looked at by the test
                out[name] = err
            finally:
                done.set()

        self.app.store._need_row, self.other.store._begin = need_row, begin
        threads = [threading.Thread(target=run, args=("first", first, reached), name="first"),
                   threading.Thread(target=run, args=("second", second, moved), name="second")]
        threads[0].start()
        assert reached.wait(WAIT), "the first request never read the query"
        threads[1].start()
        assert moved.wait(WAIT), "the second request neither finished nor waited"
        go.set()
        for thread in threads:
            thread.join(WAIT)
            assert not thread.is_alive(), "%s never finished" % thread.name
        assert held == [True]
        for name in ("first", "second"):
            assert isinstance(out[name], (dict, QueryApiError)), repr(out[name])
        return out["first"], out["second"]

    def close(self):
        if self.other is not self.app:
            self.other.store.close()
        self.app.store.close()


@pytest.fixture(params=[1, 2], ids=["one process", "two processes"])
def world(request, tmp_path):
    made = World(tmp_path, request.param)
    yield made
    made.close()


def test_a_query_made_private_while_an_administrator_replaces_it_stays_private(world):
    replaced, private = world.race(
        lambda: world.saved.update(world.asks(world.app, world.root), world.id, dict(REPLACED)),
        lambda: world.elsewhere.update(world.asks(world.other, world.ann), world.id,
                                       dict(PRIVATE)))
    assert isinstance(private, dict) and private["sharing"] == "private", private
    stored = world.stored().body
    assert stored["sharing"] == "private", (
        "the owner was told that the query is private, and it is shared with the "
        "workspace: written back by somebody who could no longer see it")
    assert stored["query"] == PRIVATE["query"] and stored["owner"] == world.ann.user_id
    # the administrator held the write lock from the look, so that change was first
    assert isinstance(replaced, dict) and replaced["query"] == REPLACED["query"]
    with pytest.raises(QueryApiError) as gone:
        world.saved.get(world.asks(world.app, world.root), world.id)
    assert gone.value.status == 404


def test_a_query_made_private_while_an_administrator_deletes_it_is_not_both(world):
    deleted, private = world.race(
        lambda: world.saved.delete(world.asks(world.app, world.root), world.id),
        lambda: world.elsewhere.update(world.asks(world.other, world.ann), world.id,
                                       dict(PRIVATE)))
    gone = world.stored() is None
    assert not (gone and isinstance(private, dict)), (
        "the owner was told that the query is private, and it is gone: deleted by "
        "somebody who could no longer see it")
    # the deletion held the write lock from its look, so it was first and the owner is
    # told that there is no such query
    assert deleted == {"deleted": True, "id": world.id} and gone
    assert isinstance(private, QueryApiError) and private.status == 404


def test_the_same_requests_one_after_the_other(world):
    """The control: no race, the same rules."""
    root, ann = world.asks(world.app, world.root), world.asks(world.other, world.ann)
    assert world.saved.update(root, world.id, dict(REPLACED))["query"] == REPLACED["query"]
    assert world.elsewhere.update(ann, world.id, dict(PRIVATE))["sharing"] == "private"
    for refused in (lambda: world.saved.update(root, world.id, dict(REPLACED)),
                    lambda: world.saved.delete(root, world.id)):
        with pytest.raises(QueryApiError) as caught:
            refused()
        assert caught.value.status == 404
    assert world.stored().body["sharing"] == "private"
    assert world.elsewhere.delete(ann, world.id) == {"deleted": True, "id": world.id}
    assert world.stored() is None
