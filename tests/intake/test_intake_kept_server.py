"""Kept lines and the real server: `trailgrep.server.App` with its own service loading
and its own order of stopping, as in `test_intake_gateway.py`.

Two things are settled here. The server stops its services last started first, so the
listeners stop while the connections service still takes lines: what a stop can store,
it stores. And what it cannot store is found by the server that starts next on the
same data directory, which is another `App`, as after an upgrade.
"""

import time

import pytest

from intake_testlib import Clock, FakeLayer, no_threads
from test_intake_gateway import PASSWORD, ROUTES, SECRET_KEY, SERVICES, Browser
from trailgrep.core.timeutil import parse_time
from trailgrep.engine.fake import FakeEngine
from trailgrep.intake.listener import stamp
from trailgrep.intake.spool import Spool
from trailgrep.server import App
from trailgrep.server.httpd import Gateway

#: How long a test waits for the connections service, which works on threads once it
#: is started, to bring stored lines into the engine. The bound of a test that fails.
LIMIT = 60.0
LINES = ["<13>before the stop %d" % number for number in range(3)]


class Site(object):
    """One data directory and one engine, and the servers that run on them one after
    the other."""

    def __init__(self, folder):
        self.folder = str(folder)
        self.engine = FakeEngine()
        self.clock = Clock()
        self.logs = []
        self.apps = []

    def server(self):
        app = App({"data_dir": self.folder, "public_url": "https://trailgrep.example.com",
                   "scheduler": False},
                  engine=self.engine, clock=self.clock, log=self.logs.append,
                  route_modules=ROUTES, service_modules=SERVICES,
                  auth_overrides={"password_iterations": 1000},
                  env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
        intake = app.services["intake"]
        intake.listeners.layer = FakeLayer()             # no real ports
        intake.listeners.spawn = no_threads
        intake._with_flusher = False
        self.apps.append(app)
        return app

    def close(self):
        for app in self.apps:
            app.stop_background()
            app.stop()

    def spool(self):
        return Spool.under(self.folder)

    def events(self, app, index, count):
        """Run the connections' work until `count` events of the index are in the
        engine, and return what is there, oldest first."""
        deadline = time.monotonic() + LIMIT
        while True:
            app.services["connections"].tick(self.clock.advance(10))
            found = self.engine.events(index)
            if len(found) >= count or time.monotonic() >= deadline:
                return sorted(found, key=lambda event: parse_time(
                    event["syslog"]["received_at"]))
            time.sleep(0.05)


@pytest.fixture
def site(tmp_path):
    made = Site(tmp_path / "data")
    yield made
    made.close()


def signed_in(app, first=False):
    browser = Browser(Gateway(app))
    if first:
        browser.sign_up()
    else:
        response = browser.send("POST", "/v1/auth/login", {
            "username": "root@example.com", "password": PASSWORD})
        assert response.status == 200, response.json_body()
        browser.csrf = response.json_body().get("csrf_token")
    return browser


def set_up(admin):
    """A push connection and a UDP listener that hands it its lines."""
    created = admin.send("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "push", "name": "App logs"})
    assert created.status == 201, created.json_body()
    connection = created.json_body()
    made = admin.send("POST", "/v1/intake/listeners", {
        "name": "edge", "protocol": "udp", "port": 5514,
        "receiver_id": connection["receiver"]["id"]})
    assert made.status == 201, made.json_body()
    return connection, made.json_body()


def take_in(app, clock):
    """Three datagrams, a second apart. Returns `(line, peer, when)` of each."""
    (live,) = app.services["intake"].listeners.running()
    expected = []
    for number, line in enumerate(LINES):
        clock.advance(1)
        live.datagram(line.encode("ascii"), "192.0.2.%d" % (7 + number))
        expected.append((line, "192.0.2.%d" % (7 + number), parse_time(stamp(clock.now))))
    return live, expected


def shown(admin, listener):
    return admin.send("GET", "/v1/intake/listeners/" + listener["id"]).json_body()


def test_the_listeners_stop_while_the_connections_service_still_takes_their_lines(
        site, monkeypatch):
    app = site.server()
    admin = signed_in(app, first=True)
    connection, listener = set_up(admin)
    assert [entry.name for entry in app.service_entries] == ["connections", "intake"]
    app.start_background()
    live, expected = take_in(app, site.clock)

    order = []
    for name in ("connections", "intake"):
        service = app.services[name]

        def stop(name=name, real=service.stop):
            order.append(name)
            return real()
        monkeypatch.setattr(service, "stop", stop)
    app.stop_background()
    assert order == ["intake", "connections"]            # last started, first stopped
    view = live.counters.view()
    assert view["stored"] == 3 and view["dropped_total"] == 0
    assert site.spool().idents() == []                   # nothing had to be kept
    assert not any("could not be stored" in line for line in site.logs)

    # The lines are in storage, and the server that starts next brings them in.
    after = site.server()
    after.start_background()
    found = site.events(after, connection["index"], 3)
    assert [(event["message"], event["syslog"]["peer"],
             parse_time(event["syslog"]["received_at"])) for event in found] == expected


def test_what_a_stop_of_the_server_could_not_store_is_stored_by_the_server_that_starts_next(
        site):
    app = site.server()
    admin = signed_in(app, first=True)
    connection, listener = set_up(admin)
    app.start_background()
    assert admin.send("POST", "/v1/connections/%s/pause" % connection["id"]).status == 200
    live, expected = take_in(app, site.clock)
    app.stop_background()                                # an upgrade: this server goes
    app.stop()
    view = live.counters.view()
    assert view["stored"] == 0 and view["dropped_total"] == 0
    assert site.spool().count(listener["id"]) == 3
    assert site.engine.events(connection["index"]) == []

    after = site.server()                                # the new build, same data directory
    admin = signed_in(after)
    before_start = shown(admin, listener)
    assert before_start["status"] == "stopped"
    assert before_start["counters"]["kept"] == 3
    assert before_start["counters"]["dropped_total"] == 0
    assert admin.send("POST", "/v1/connections/%s/resume" % connection["id"]).status == 200
    after.start_background()
    assert shown(admin, listener)["counters"]["kept"] == 3
    assert after.services["intake"].tick(site.clock.advance(1))["stored"] == 3
    counters = shown(admin, listener)["counters"]
    assert (counters["stored"], counters["kept"], counters["dropped_total"]) == (3, 0, 0)
    assert site.spool().idents() == []
    found = site.events(after, connection["index"], 3)
    assert [(event["message"], event["syslog"]["peer"],
             parse_time(event["syslog"]["received_at"])) for event in found] == expected

    after.stop_background()                              # and a stop after that keeps nothing
    after.stop()
    last = site.server()
    last.start_background()
    assert last.services["intake"].tick(site.clock.advance(1))["stored"] == 0
    assert len(site.events(last, connection["index"], 3)) == 3
