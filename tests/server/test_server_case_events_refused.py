"""A change of a case whose event cannot be written is not made.

The event is written to the outbox in the transaction of the change. When that write
failed, the store used to count the failure and let the change through: the case was
opened, resolved or merged, and no destination was ever told. Now the change fails
with the error of the write and nothing of it is kept, so a change of a case is told
or is not made.

The store keeps its rule for every other listener: one that raises is counted and the
change goes through. Only a listener that was registered as one that must succeed
fails the change.

Every request goes through `App.handle`; the transport is a stand-in. Nothing is timed.
"""

import sqlite3

import pytest
from server_testlib import Client, Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response
from trailgrep.store import Store
from trailgrep.store.outbox import Outbox

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service", "trailgrep.health.service")
ROUTES = ("core", "auth", "admin", "cases")
FULL = "database or disk is full"


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


class Server(object):
    def __init__(self, tmp_path):
        self.said = []
        self.app = make_app(tmp_path, logs=self.said, clock=Clock(),
                            config={"scheduler": False}, service_modules=SERVICES,
                            route_modules=ROUTES)
        for name in ("detect", "cases"):
            if name not in self.app.services:
                pytest.skip("the app runs without the %s service here" % name)
        if self.app.route_report.get("cases") != "ok":
            pytest.skip("the app runs without the case routes here")
        self.app.store.create("sinks", {
            "name": "secops-hook", "type": "webhook",
            "config": {"url": "https://hooks.example.com/secops-hook"}}, actor="usr_test")
        self.sent = Recorder()
        deliverer = self.app.services["detect"].deliverer
        deliverer.transport = self.sent
        deliverer.sleep = lambda seconds: None
        self.client = Client(self.app)
        assert self.client.setup().status == 201
        self.box = casenotify.outbox(self.app)
        self._add = self.box.add

    def refuse_events(self):
        """The outbox takes no event, as a full disk would have it."""
        def refused(topic, body, now=None):
            raise sqlite3.OperationalError(FULL)
        self.box.add = refused

    def take_events(self):
        self.box.add = self._add

    def waiting(self):
        return self.box.backlog("case_event")

    def told(self):
        casenotify.drain(self.app)
        self.app.services["detect"].deliverer.drain()
        found = [request.json().get("title") for request in self.sent.requests]
        del self.sent.requests[:]
        return found

    def case(self, case_id):
        answer = self.client.get("/v1/cases/%s" % case_id)
        assert answer.status == 200, answer.data()
        return answer.json_body()

    def cases(self):
        answer = self.client.get("/v1/cases")
        assert answer.status == 200, answer.data()
        return [item["title"] for item in answer.json_body()["items"]]

    def refused_lines(self):
        return [line for line in self.said if "was refused" in line]


@pytest.fixture
def server(tmp_path):
    found = Server(tmp_path)
    yield found
    found.take_events()
    found.app.close()


def test_a_case_whose_opening_cannot_be_told_is_not_opened(server):
    server.refuse_events()
    answer = server.client.post("/v1/cases", {"title": "Key leak", "severity": "high"})
    assert answer.status >= 500, answer.data()             # the request failed, and said so
    assert server.cases() == [] and server.waiting() == 0
    assert len(server.refused_lines()) == 1 and FULL in server.refused_lines()[0]
    server.take_events()
    answer = server.client.post("/v1/cases", {"title": "Key leak", "severity": "high"})
    assert answer.status == 201, answer.data()
    assert server.cases() == ["Key leak"] and server.waiting() == 1
    assert server.told() == ["Case opened: Key leak"]


def test_a_status_change_that_cannot_be_told_leaves_the_case_as_it_was(server):
    made = server.client.post("/v1/cases", {"title": "Key leak", "severity": "high"}).json_body()
    assert server.told() == ["Case opened: Key leak"]
    server.refuse_events()
    change = {"status": "resolved", "resolution": "Rotated."}
    answer = server.client.patch("/v1/cases/%s" % made["id"], change)
    assert answer.status >= 500, answer.data()
    now = server.case(made["id"])
    assert (now["status"], now["version"]) == ("open", made["version"])
    assert "resolution" not in now or now["resolution"] is None
    assert [entry["kind"] for entry in now["activity"]] == ["created"]
    server.take_events()
    assert server.told() == []                              # nothing was half told
    answer = server.client.patch("/v1/cases/%s" % made["id"], change)
    assert answer.status == 200 and answer.json_body()["status"] == "resolved"
    assert server.told() == ["Case resolved: Key leak"]     # once


def test_a_change_that_makes_no_event_is_made_whatever_the_outbox_says(server):
    """A note, a new title: nothing to tell, so nothing that could not be written."""
    made = server.client.post("/v1/cases", {"title": "Key leak"}).json_body()
    server.told()
    server.refuse_events()
    noted = server.client.post("/v1/cases/%s/notes" % made["id"], {"text": "Seen again."})
    assert noted.status == 201, noted.data()
    renamed = server.client.patch("/v1/cases/%s" % made["id"], {"title": "Key leak, again"})
    assert renamed.status == 200, renamed.data()
    assert server.case(made["id"])["title"] == "Key leak, again"
    assert server.refused_lines() == [] and server.app.store.change_hook_errors == 0


def test_a_merge_that_cannot_be_told_changes_neither_case(server):
    source = server.client.post("/v1/cases", {"title": "Phishing wave"}).json_body()
    target = server.client.post("/v1/cases", {"title": "Stolen session"}).json_body()
    server.client.post("/v1/cases/%s/notes" % source["id"], {"text": "From the other case."})
    server.told()
    server.refuse_events()
    answer = server.client.post("/v1/cases/%s/merge" % target["id"], {"source": source["id"]})
    assert answer.status >= 500, answer.data()
    gone, kept = server.case(source["id"]), server.case(target["id"])
    assert gone["status"] == "open" and not gone.get("merged_into")
    assert kept["notes"] == [] and not kept.get("merged_from")
    server.take_events()
    assert server.told() == []
    answer = server.client.post("/v1/cases/%s/merge" % target["id"], {"source": source["id"]})
    assert answer.status == 200, answer.data()
    assert server.told() == ["Case resolved: Phishing wave"]


def test_a_delete_is_not_held_back(server):
    """A deleted case has no event, so its deletion asks nothing of the outbox."""
    made = server.client.post("/v1/cases", {"title": "Key leak"}).json_body()
    server.told()
    server.refuse_events()
    answer = server.client.delete("/v1/cases/%s" % made["id"])
    assert answer.status in (200, 204), answer.data()
    assert server.cases() == []


# --- the store's rule ---------------------------------------------------------------------


@pytest.fixture
def store(tmp_path):
    found = Store(str(tmp_path / "trailgrep.db"), secret_key="k" * 32)
    yield found
    found.close()


CASE = {"title": "Kept or not", "severity": "low", "status": "open"}


def test_a_listener_that_must_succeed_fails_the_change(store):
    box = Outbox(store)

    def told(change):
        box.add("t", {"id": change["id"], "op": change["op"]})
        raise ValueError("the event cannot be written")

    store.on_change("cases", told, must=True)
    with pytest.raises(ValueError):
        store.create("cases", dict(CASE), actor="usr_1")
    assert store.count("cases") == 0 and box.backlog() == 0     # nothing of it is kept
    assert store.change_hook_errors == 1


def test_an_update_and_a_delete_fail_too_and_leave_the_record(store):
    record = store.create("cases", dict(CASE), actor="usr_1")
    refuse = []

    def told(change):
        if refuse:
            raise ValueError("the event cannot be written")

    store.on_change("cases", told, must=True)
    refuse.append(True)
    with pytest.raises(ValueError):
        store.update("cases", record.id, dict(record.body, status="in_progress"), actor="usr_1")
    with pytest.raises(ValueError):
        store.delete("cases", record.id, actor="usr_1")
    kept = store.get("cases", record.id)
    assert (kept.body["status"], kept.version) == ("open", record.version)
    del refuse[:]
    assert store.update("cases", record.id, dict(record.body, status="in_progress"),
                        actor="usr_1").body["status"] == "in_progress"


def test_what_the_other_listeners_wrote_is_undone_with_the_change(store):
    """An ordinary listener ran first and wrote a row. The change fails after it: the
    row goes with the change."""
    box = Outbox(store)
    store.on_change("cases", lambda change: box.add("seen", {"id": change["id"]}))

    def told(change):
        raise ValueError("the event cannot be written")

    store.on_change("cases", told, must=True)
    with pytest.raises(ValueError):
        store.create("cases", dict(CASE), actor="usr_1")
    assert box.backlog() == 0 and store.count("cases") == 0


def test_an_ordinary_listener_that_raises_still_never_fails_the_change(store):
    seen = []
    store.on_change("cases", lambda change: 1 / 0)
    store.on_change("cases", lambda change: seen.append(change["op"]), must=True)
    record = store.create("cases", dict(CASE), actor="usr_1")
    assert store.get("cases", record.id).body["title"] == "Kept or not"
    assert seen == ["create"] and store.change_hook_errors == 1


def test_a_failed_change_inside_a_longer_transaction_undoes_the_whole_of_it(store):
    def told(change):
        if change["after"] and change["after"]["title"] == "Second":
            raise ValueError("the event cannot be written")

    store.on_change("cases", told, must=True)
    with pytest.raises(ValueError):
        with store.transaction():
            store.create("cases", dict(CASE, title="First"), actor="usr_1")
            store.create("cases", dict(CASE, title="Second"), actor="usr_1")
    assert store.count("cases") == 0
