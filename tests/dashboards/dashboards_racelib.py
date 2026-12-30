"""Two requests on one stored record at the same moment, through the whole server.

`World.race(first, second)` stops the first request when it has read its record and
not yet written it, starts the second, and lets the first go on when the second has
finished or has found the store's write lock taken. Nothing sleeps, so a test built on
it gives the same answer on every run.

A `World` is made for one server process, or for two on one data directory: then the
second request is answered by the other process (`elsewhere[name]` is the same signed-in
person talking to it).
"""

import threading

import dashboards_sharelib as lib

from trailgrep.store.errors import BusyError

__all__ = ["World", "WAIT"]

WAIT = 30              # seconds until a stuck test gives up; a good run waits for none


def hold_first_after_its_read(store, kind):
    """Stop the thread named `first` when it has read a record of `kind` for the first
    time: it holds a copy now and has written nothing. Returns (reached, go)."""
    reached, go = threading.Event(), threading.Event()
    real = store._need_row
    held = []

    def need_row(conn, spec, record_id):
        row = real(conn, spec, record_id)
        if spec.name == kind and not held and threading.current_thread().name == "first":
            held.append(True)
            reached.set()
            assert go.wait(WAIT), "the first request was never let go"
        return row

    store._need_row = need_row
    return reached, go


def tell_when_second_waits(store, moved):
    """Set `moved` when the thread named `second` finds the write lock of `store` taken."""
    real = store._begin

    def begin(conn, wait):
        if not wait or threading.current_thread().name != "second":
            return real(conn, wait)
        try:
            return real(conn, False)
        except BusyError:
            moved.set()
        return real(conn, True)

    store._begin = begin


def race(first, second, first_store, second_store, kind):
    """Run `first` until it has read a record of `kind`, then `second` until it has
    finished or waits for the write lock, then let `first` go on. Returns the two
    responses."""
    reached, go = hold_first_after_its_read(first_store, kind)
    moved = threading.Event()
    tell_when_second_waits(second_store, moved)
    out = {}

    def run(name, call, done):
        try:
            out[name] = call()
        except Exception as err:  # noqa: BLE001 - shown by the check below
            out[name] = err
        finally:
            done.set()

    threads = [threading.Thread(target=run, args=("first", first, reached), name="first"),
               threading.Thread(target=run, args=("second", second, moved), name="second")]
    threads[0].start()
    assert reached.wait(WAIT), "the first request never read its record"
    threads[1].start()
    assert moved.wait(WAIT), "the second request neither finished nor waited"
    go.set()
    for thread in threads:
        thread.join(WAIT)
        assert not thread.is_alive(), "%s never finished" % thread.name
    for name in ("first", "second"):
        assert not isinstance(out[name], Exception), repr(out[name])
    return out["first"], out["second"]


class World(object):
    """The server and four people: `ann` (team-a), `bob` (team-b), `cy` (everything)
    and `admin`. `kind` is the store kind the first request is stopped on."""

    def __init__(self, tmp_path, processes, kind):
        self.kind = kind
        self.app, admin = lib.make(tmp_path)
        self.people = {"admin": admin,
                       "ann": lib.person(self.app, admin, "ann", "team-a"),
                       "bob": lib.person(self.app, admin, "bob", "team-b"),
                       "cy": lib.person(self.app, admin, "cy", "everything")}
        self.other = self.app
        if processes == 2:
            self.other = lib.make_app(tmp_path, route_modules=lib.ROUTES,
                                      service_modules=lib.SERVICES)
        self.elsewhere = {}
        for name, client in self.people.items():
            twin = lib.Client(self.other)
            twin.cookies, twin.csrf = dict(client.cookies), client.csrf
            self.elsewhere[name] = twin

    def race(self, first, second):
        return race(first, second, self.app.store, self.other.store, self.kind)

    def stored(self, made):
        return self.app.store.get(self.kind, made["id"]).body

    def events(self, action):
        return [event for event in lib.audit_events(self.app) if event["action"] == action]

    def close(self):
        if self.other is not self.app:
            self.other.close()
        self.app.close()
