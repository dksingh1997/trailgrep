"""A feed refresh and the table that queries read.

A refresh writes the feed's lookup table file. Queries and rules read tables through the
lookups service, which used to notice a new file only on its once-a-minute tick, so a
query right after a refresh, and the check of past events that the refresh starts, read
the rows from before it. These tests run the real server app (`trailgrep.server.App`) with
its lookups and query services and assert that the new rows are readable before the
refresh returns and before the detections service is told.
"""

import json
import time

import pytest

from trailgrep.api import Request
from trailgrep.enrich import threatintel
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App

SECRET_KEY = "test-only-secret-key-0123456789abcdef"
PASSWORD = "walnut-tram-Signal-88"
NOW = 1797768000.0   # 2026-12-20T12:00:00Z
FEED_URL = "https://feeds.example.com/list.txt"
DAY = {"start": "2026-12-20T00:00:00Z", "end": "2026-12-21T00:00:00Z"}
# Who sent requests, and how often: 198.51.100.7 once, 198.51.100.9 twice, 203.0.113.5 once.
SOURCES = ["198.51.100.7", "198.51.100.9", "198.51.100.9", "203.0.113.5"]


class Clock(object):
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


class Admin(object):
    """A browser signed in as the first administrator, through `App.handle`."""

    def __init__(self, app):
        self.app = app
        self.cookies = {}
        self.csrf = None
        made = self.send("POST", "/v1/auth/setup",
                         {"username": "root@example.com", "password": PASSWORD})
        assert made.status in (200, 201), made.json_body()
        self.csrf = made.json_body().get("csrf_token")

    def send(self, method, url, body=None, raw=None, headers=None):
        sent = dict(headers or {})
        if self.cookies and "authorization" not in sent:
            sent["cookie"] = "; ".join("%s=%s" % pair for pair in sorted(self.cookies.items()))
            if self.csrf and method != "GET":
                sent["x-csrf-token"] = self.csrf
        reply = self.app.handle(Request.build(method, url, json_body=body, body=raw,
                                              headers=sent, remote_ip="198.51.100.7"))
        for name, value in reply.headers:
            if name.lower() == "set-cookie":
                cookie, _, content = value.split(";", 1)[0].partition("=")
                self.cookies[cookie.strip()] = content
        return reply


class Web(object):
    """The feed's server: one file, which a test changes between fetches."""

    def __init__(self, *lines):
        self.lines = list(lines)
        self.fetches = 0

    def __call__(self, request):
        assert request.url == FEED_URL
        self.fetches += 1
        return threatintel.Response(200, ("\n".join(self.lines) + "\n").encode("utf-8"))


class Detect(object):
    """Stands in for the detections service. At the moment it is told about a refresh it
    reads the table as a rule would, so the test can see what a hunt would have read."""

    def __init__(self, app):
        self.app = app
        self.calls = []

    def feed_refreshed(self, table, added):
        handle = self.app.services["lookups"].get(table)
        rows = sorted(row["indicator"] for row in handle.rows()) if handle is not None else None
        self.calls.append({"table": table, "added": added, "readable": rows})


@pytest.fixture
def server(tmp_path):
    clock = Clock()
    logs = []
    made = App({"data_dir": str(tmp_path / "data"), "public_url": "https://trailgrep.example.com",
                "scheduler": False},
               engine=FakeEngine(), clock=clock, log=logs.append,
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    made.clock, made.logs = clock, logs
    yield made
    made.stop_background()
    made.stop()


@pytest.fixture
def admin(server):
    return Admin(server)


@pytest.fixture
def index(server, admin):
    """A push connection with the four events of SOURCES stored and searchable."""
    made = admin.send("POST", "/v1/connections", {"source_type": "custom:json",
                                                  "method": "push", "name": "Web"})
    assert made.status == 201, made.json_body()
    receiver = made.json_body()["receiver"]
    lines = "\n".join(json.dumps({"timestamp": "2026-12-20T11:5%d:00Z" % number, "src": address})
                      for number, address in enumerate(SOURCES)).encode("utf-8")
    sent = admin.send("POST", "/v1/collect/http/%s" % receiver["id"], raw=lines,
                      headers={"authorization": "Bearer %s" % receiver["token"]})
    assert sent.status == 200 and sent.json_body()["accepted"] == 4
    server.services["connections"].tick(server.clock.advance(10))
    return made.json_body()["index"]


def listed_sources(admin, index, table="blocklist"):
    """`{address: events}` for the events whose source is in the table, by a query."""
    reply = admin.send("POST", "/v1/query", dict(DAY, index=index, query=(
        'let bad = lookuptable("%s", "indicator");\n'
        'src in $bad | stats count() as n by src' % table)))
    assert reply.status == 200, reply.json_body()
    return {row[0]: row[1] for row in reply.json_body()["rows"]}


def test_a_refresh_is_readable_by_queries_and_rules_before_it_returns(
        server, admin, index, monkeypatch):
    web = Web("198.51.100.7", "192.0.2.200")
    service = server.services["connections"]
    service.clients.feed_transport = web
    detect = Detect(server)
    monkeypatch.setitem(server.services, "detect", detect)

    # Create: the first fetch happens now, and the table is there when it answers.
    made = admin.send("POST", "/v1/threat-feeds", {"name": "blocklist", "type": "plain",
                                                   "url": FEED_URL})
    assert made.status == 201, made.json_body()
    feed = made.json_body()
    assert feed["status"] == "fresh" and feed["indicators"]["total"] == 2
    assert listed_sources(admin, index) == {"198.51.100.7": 1}
    assert detect.calls == [{"table": "blocklist", "added": 2,
                             "readable": ["192.0.2.200", "198.51.100.7"]}]
    table = admin.send("GET", "/v1/lookup-tables/blocklist").json_body()
    assert table["rows"] == 2 and table["version"] == 1
    assert feed["last_refresh"]["wrote_table_at"] == table["updated_at"]

    # A manual refresh that adds one address. No tick of the lookups service in between.
    web.lines.append("198.51.100.9")
    server.clock.advance(30)
    done = admin.send("POST", "/v1/threat-feeds/blocklist/refresh").json_body()
    assert done["ok"] is True and done["result"]["added"] == 1 and done["result"]["total"] == 3
    assert listed_sources(admin, index) == {"198.51.100.7": 1, "198.51.100.9": 2}
    assert detect.calls[-1] == {"table": "blocklist", "added": 1, "readable": [
        "192.0.2.200", "198.51.100.7", "198.51.100.9"]}       # told after, not before
    table = admin.send("GET", "/v1/lookup-tables/blocklist").json_body()
    assert table["rows"] == 3 and table["version"] == 2
    assert table["updated_at"] == "2026-12-20T12:00:40.000Z"
    assert done["feed"]["last_refresh"]["wrote_table_at"] == table["updated_at"]

    # The scheduled refresh, an hour later, with one more address.
    web.lines.append("203.0.113.5")
    service.configured._next_feeds = 0.0
    service.tick(server.clock.advance(3600))
    assert web.fetches == 3
    assert listed_sources(admin, index) == {"198.51.100.7": 1, "198.51.100.9": 2,
                                            "203.0.113.5": 1}
    assert detect.calls[-1]["added"] == 1 and "203.0.113.5" in detect.calls[-1]["readable"]
    assert len(detect.calls) == 3
    # An address the feed drops stays for its expiry time, and nothing new means no call.
    assert admin.send("POST", "/v1/threat-feeds/blocklist/refresh").json_body()["ok"] is True
    assert len(detect.calls) == 3


RULE = {
    "id": "test.request-from-a-listed-address", "name": "Request from a listed address",
    "severity": "high", "status": "active",
    "query": 'let bad = lookuptable("blocklist", "indicator");\n_type=custom:json src in $bad',
    "window": "5m", "every": "1m", "group_by": ["src"], "dedup": "1h",
    "alert": {"title": "Request from {{ src }}"},
}


def test_the_check_of_past_events_that_a_refresh_starts_finds_the_added_indicator(
        server, admin, index):
    """The defect as it was seen: the check started by the refresh read the table from
    before the refresh and so missed exactly the address that started it. Here with the
    real detections service and a rule that reads the feed's table."""
    web = Web("198.51.100.7")
    server.services["connections"].clients.feed_transport = web
    made = admin.send("POST", "/v1/threat-feeds", {"name": "blocklist", "type": "plain",
                                                   "url": FEED_URL})
    assert made.status == 201 and made.json_body()["status"] == "fresh"
    assert admin.send("POST", "/v1/rules", RULE).status == 201

    detect = server.services["detect"]
    started = []
    real = detect.feed_refreshed

    def noted(table, added=0, actor="system"):
        started.append(real(table, added, actor))
        return started[-1]
    detect.feed_refreshed = noted

    web.lines.append("198.51.100.9")
    server.clock.advance(30)
    done = admin.send("POST", "/v1/threat-feeds/blocklist/refresh").json_body()
    assert done["ok"] is True and done["result"]["added"] == 1
    assert len(started) == 1 and started[0], "the refresh did not start a check"
    deadline = time.time() + 60
    job = detect.hunts.get(started[0])
    while not job.over and time.time() < deadline:
        time.sleep(0.02)
    found = job.view()
    assert found["state"] == "done", found
    assert found["request"]["trigger"] == {"feed_table": "blocklist", "added": 1}
    groups = sorted(group["group"]["src"] for group in found["rules"][0]["groups"])
    assert groups == ["198.51.100.7", "198.51.100.9"]         # the added one is among them
    assert not [line for line in server.logs if "could not start its check" in str(line)]


class OlderLookups(object):
    """A lookups service whose `reconcile` takes no table name."""

    def __init__(self, files):
        self.files = files
        self.calls = 0
        self.fail = False

    def reconcile(self):
        self.calls += 1
        if self.fail:
            raise RuntimeError("the store is locked")
        return 1

    def info(self, name):
        return {"name": name, "updated_at": "2026-12-20T12:00:07.000Z"}


def test_a_lookups_service_that_cannot_take_the_table_at_once_does_not_fail_the_refresh(
        tmp_path):
    from trailgrep.api.testing import FakeApp
    from trailgrep.connections import ConnectionsService
    from trailgrep.connections import feeds
    from trailgrep.connections.clients import Clients

    app = FakeApp(str(tmp_path / "data"), now=lambda: NOW)
    service = ConnectionsService(app, clients=Clients(app.config, clock=lambda: NOW))
    app.services["connections"] = service
    lookups = OlderLookups(LookupTableStore(str(tmp_path / "data" / "lookups")))
    app.services["lookups"] = lookups
    service.clients.feed_transport = Web("198.51.100.7")
    told = []

    class Hook(object):
        def feed_refreshed(self, table, added):
            told.append((table, added, lookups.calls))
    app.services["detect"] = Hook()

    made = feeds.create_feed(service, {"name": "blocklist", "type": "plain", "url": FEED_URL})
    assert made["status"] == "fresh" and lookups.calls == 1        # asked once, for all tables
    assert told == [("blocklist", 1, 1)]                           # and before the hook
    assert made["last_refresh"]["wrote_table_at"] == "2026-12-20T12:00:07.000Z"

    lookups.fail = True
    service.clients.feed_transport = Web("198.51.100.7", "198.51.100.8")
    done = feeds.refresh_feed(service, "blocklist")
    assert done["ok"] is True and done["result"]["added"] == 1
    assert told[-1][:2] == ("blocklist", 1)
    assert any("queries read the earlier rows" in line and "the store is locked" in line
               for line in app.logs)
