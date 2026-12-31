"""The lifecycle features on the real server app (`trailgrep.server.App`) with the fake
engine: the service is loaded and ticked, real roles decide who may do what, and a
deletion is hidden from every role, whatever its data scope. Nothing opens a socket."""

import json

import pytest
from lifecycle_testlib import Clock, data, error, make_events

from trailgrep.api.services import SERVICE_MODULES
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.engine.fake import FakeEngine

server = pytest.importorskip("trailgrep.server")

READ = ["query:run", "indexes:read"]
URL = "/v1/indexes/main/deletions"


@pytest.fixture
def real(tmp_path):
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    engine.add("main", make_events())
    engine.add("other", make_events(6, tag="other"))
    logs = []
    app = server.App({"data_dir": str(tmp_path / "data")}, engine=engine, clock=Clock(),
                     log=logs.append, route_modules=("query", "indexes", "lifecycle"),
                     service_modules=("trailgrep.queryapi.service", "trailgrep.lifecycle.service"),
                     auth_overrides={"password_iterations": 1000},
                     env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
    app.test_logs = logs
    yield app
    found = app.services.get("queryapi")
    if found is not None:
        found.stop()
    app.close()


@pytest.fixture
def person(real):
    def make(username, *roles, **custom):
        names = list(roles)
        if custom:
            body = {"name": "role-%s" % username, "permissions": custom.pop("permissions", READ),
                    "indexes": custom.pop("indexes", ["main"])}
            body.update(custom)
            real.store.create("roles", body)
            names.append(body["name"])
        record = real.auth.create_user(username, roles=names)
        return Principal("user", user_id=record.id, username=username)
    return make


@pytest.fixture
def ask(real):
    def send(method, url, body=None, principal=None):
        return call(real, real.router, method, url, body, principal=principal)
    return send


def audited(app):
    events = app.store.drain_audit(10000)
    app.store.ack_audit([event["id"] for event in events])
    return events


def names(ask, principal, query="*"):
    """The user names in what `principal` can read."""
    found = data(ask("POST", "/v1/query", {"query": query, "start": "all", "limit": 1000},
                     principal=principal))
    return sorted({event["user"]["name"] for event in found["events"]})


def delete_alice(ask, admin):
    preview = data(ask("POST", URL, {"query": "user.name=alice", "dry_run": True},
                       principal=admin))
    done = ask("POST", URL, {"query": "user.name=alice", "reason": "Erasure request 7",
                             "confirm": preview["count"]}, principal=admin)
    assert done.status == 201, data(done)
    return data(done)


def test_the_server_loads_the_service_and_its_tick(real):
    assert "trailgrep.lifecycle.service" in SERVICE_MODULES
    assert real.route_report == {"query": "ok", "indexes": "ok", "lifecycle": "ok"}
    entries = dict((entry.name, entry) for entry in real.service_entries)
    assert sorted(entries) == ["lifecycle", "queryapi"]
    assert entries["lifecycle"].tick_seconds == 60
    found = entries["lifecycle"].service.tick(real.now())
    assert found == {"holds": {"marks": False, "checked": [], "recovered": [], "marked": [],
                               "failed": []},
                     "deletions": {"applied": 0, "requeued": 0, "pending": 0},
                     "budget": {"fired": [], "paused": [], "resumed": []},
                     "retention": {"checked": [], "changed": [], "failed": []},
                     "expiry": None}
    assert real.test_logs == []


def test_a_deletion_is_hidden_from_every_role_at_once(real, ask, person):
    admin = person("root", "admin")
    analyst = person("ann", "analyst")
    scoped = person("sam", indexes=["main"])
    filtered = person("fay", indexes=["main"], restriction_filter="eventName=ConsoleLogin")
    masked = person("max", indexes=["main"], masked_fields=["sourceIPAddress"])
    everyone = (admin, analyst, scoped, filtered, masked)
    for who in everyone:
        assert names(ask, who, "_index=main") == ["alice", "bob", "carol"]
    deletion = delete_alice(ask, admin)
    assert deletion["state"] == "pending" and deletion["count"] == 10
    # The engine still has every event; nobody can read the deleted ones.
    assert len(real.engine.events("main")) == 30
    for who in everyone:
        assert names(ask, who, "_index=main") == ["bob", "carol"], who.username
        assert names(ask, who, "_index=main user.name=alice") == []
        assert names(ask, who, "_index=main alice") == []
        count = data(ask("POST", "/v1/query", {
            "query": "_index=main user.name=alice | stats count() as n", "start": "all"},
            principal=who))
        assert count["rows"] == [[0]]
    chart = data(ask("POST", "/v1/query/histogram", {"query": "_index=main", "start": "-2h"},
                     principal=analyst))
    assert chart["total"] == 20
    exported = ask("POST", "/v1/query/export", {"query": "_index=main", "format": "jsonl",
                                               "start": "all"}, principal=scoped)
    body = exported.body if isinstance(exported.body, (bytes, bytearray)) \
        else b"".join(exported.body)
    lines = [json.loads(line) for line in body.decode("utf-8").splitlines() if line]
    assert len(lines) == 20 and {line["user"]["name"] for line in lines} == {"bob", "carol"}
    job = data(ask("POST", "/v1/query/jobs", {"query": "_index=main", "start": "-2h"},
                   principal=filtered))
    assert real.services["queryapi"].jobs.wait(job["job_id"])
    done = data(ask("GET", "/v1/query/jobs/%s?limit=1000" % job["job_id"], principal=filtered))
    assert {event["user"]["name"] for event in done["result"]["events"]} == {"bob", "carol"}
    fields = data(ask("GET", "/v1/indexes/main/fields", principal=masked))
    by_name = dict((item["name"], item) for item in fields["fields"])
    assert sorted(item["value"] for item in by_name["user.name"]["top"]) == ["bob", "carol"]
    # The other index was not touched, and a query over both reads it as before.
    assert names(ask, admin, "_index=other") == ["alice", "bob", "carol"]
    both = data(ask("POST", "/v1/query", {"query": "alice", "start": "all", "limit": 1000},
                    principal=admin))
    assert sorted(event["_id"] for event in both["events"]) == ["other-0000", "other-0003"]
    assert names(ask, scoped, "alice") == []          # sees only `main`

    # The engine catches up; the scheduler's tick ends the deletion and the exclusion.
    assert real.engine.mature() == 10
    ticked = real.services["lifecycle"].tick(real.now())
    assert ticked["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    from trailgrep import lifecycle
    assert lifecycle.pending_exclusions(["main"], app=real) == []
    for who in everyone:
        assert names(ask, who, "_index=main") == ["bob", "carol"]
    listed = data(ask("GET", URL, principal=analyst))["items"]
    assert [(item["state"], item["count"]) for item in listed] == [("applied", 10)]


def test_the_audit_log_has_the_query_the_count_and_who(real, ask, person):
    admin = person("root", "admin")
    audited(real)
    delete_alice(ask, admin)
    real.engine.mature()
    real.services["lifecycle"].tick(real.now())
    events = dict((event["action"], event) for event in audited(real)
                  if event["action"].startswith("events."))
    assert sorted(events) == ["events.delete", "events.delete_applied", "events.delete_preview"]
    done = events["events.delete"]
    assert done["resource"] == {"id": "main"} and done["actor"]["name"] == "root"
    assert done["detail"]["query"] == "user.name=alice" and done["detail"]["count"] == 10
    assert done["detail"]["reason"] == "Erasure request 7"
    assert events["events.delete_applied"]["actor"]["type"] == "system"


class Killed(BaseException):
    """The process dies here: no `except Exception` may clean up."""


def deletions_audited(app):
    return [event for event in audited(app) if event["action"] == "events.delete"]


def later(app):
    """The time of a check that comes when the request of a deletion has had its time.
    Until then a check leaves the audit event to the request: it cannot see whether
    the request is still at work, in this process or in another one."""
    from trailgrep.lifecycle import deletions
    return app.now() + deletions.AUDIT_WAIT_SECONDS


def test_a_deletion_whose_request_died_gets_its_audit_event_from_the_check(real, ask, person):
    """The request is cut short when the engine has the delete request and before the
    audit event: the deletion goes on, and the audit log must still say who and why."""
    admin = person("root", "admin")
    preview = data(ask("POST", URL, {"query": "user.name=alice", "dry_run": True},
                       principal=admin))
    audited(real)
    written = real.audit

    def audit(request, action, *args, **kwargs):
        if action == "events.delete":
            raise Killed()
        return written(request, action, *args, **kwargs)

    real.audit = audit
    with pytest.raises(Killed):
        ask("POST", URL, {"query": "user.name=alice", "reason": "Erasure request 7",
                          "confirm": preview["count"]}, principal=admin)
    real.audit = written
    assert deletions_audited(real) == []
    real.engine.mature()
    real.services["lifecycle"].tick(real.now())
    # The deletion is carried out, and its event is left to the request for now.
    assert data(ask("GET", URL, principal=admin))["items"][0]["state"] == "applied"
    assert deletions_audited(real) == []
    real.services["lifecycle"].tick(later(real))
    [event] = deletions_audited(real)
    assert event["resource"] == {"id": "main"} and event["outcome"] == "success"
    assert event["actor"]["name"] == "root" and event["actor"]["type"] == "user"
    assert event["actor"]["user_id"] == admin.user_id and "ip" not in event["actor"]
    detail = event["detail"]
    assert detail["reason"] == "Erasure request 7" and detail["count"] == 10
    assert detail["query"] == "user.name=alice" and detail["recovered"] is True
    assert data(ask("GET", URL, principal=admin))["items"][0]["state"] == "applied"
    real.services["lifecycle"].tick(later(real))
    assert deletions_audited(real) == [], "the event was written a second time"


def test_an_audit_event_the_server_could_not_write_is_written_by_the_check(real, ask, person):
    """The server does not fail a request over its audit line: it logs the event it
    lost and counts it. For a deletion the event is not lost: the check writes it."""
    admin = person("root", "admin")
    preview = data(ask("POST", URL, {"query": "user.name=alice", "dry_run": True},
                       principal=admin))
    audited(real)
    record = real.store.record_audit
    failing = [True]

    def record_audit(actor, action, *args, **kwargs):
        if action == "events.delete" and failing:
            raise OSError("database or disk is full")
        return record(actor, action, *args, **kwargs)

    real.store.record_audit = record_audit
    done = ask("POST", URL, {"query": "user.name=alice", "reason": "Erasure request 7",
                             "confirm": preview["count"]}, principal=admin)
    assert done.status == 201, data(done)
    assert deletions_audited(real) == [] and real.audit_state["failed"] == 1
    failing.pop()
    real.services["lifecycle"].tick(real.now())
    assert deletions_audited(real) == []        # the request may still be at work
    real.services["lifecycle"].tick(later(real))
    [event] = deletions_audited(real)
    assert event["actor"]["name"] == "root" and event["detail"]["recovered"] is True
    assert event["detail"]["reason"] == "Erasure request 7"
    real.services["lifecycle"].tick(later(real))
    assert deletions_audited(real) == []


def test_built_in_roles_other_than_admin_cannot_delete_or_hold(real, ask, person):
    admin, analyst = person("root", "admin"), person("ann", "analyst")
    for body in ({"query": "user.name=alice", "dry_run": True},
                 {"query": "user.name=alice", "reason": "x", "confirm": 10}):
        assert ask("POST", URL, body, principal=analyst).status == 403
    assert ask("POST", "/v1/indexes/main/legal-hold", {"reason": "Matter 17"},
               principal=analyst).status == 403
    assert ask("PATCH", "/v1/indexes/main", {"retention_days": 30, "confirm": "main"},
               principal=analyst).status == 403
    assert ask("PUT", "/v1/usage/budget", {"monthly_gb": 10}, principal=analyst).status == 403
    assert real.engine.delete_tasks("main") == [] and real.engine.retention("main") is None
    # The administrator can do all of it.
    assert ask("PATCH", "/v1/indexes/main", {"retention_days": 30, "confirm": "main"},
               principal=admin).status == 200
    assert real.engine.retention("main") == 30
    held = ask("POST", "/v1/indexes/main/legal-hold", {"reason": "Matter 17"}, principal=admin)
    assert held.status == 200 and data(held)["legal_hold"]["by"] == "root"
    assert real.engine.retention("main") is None
    refused = ask("POST", URL, {"query": "user.name=alice", "dry_run": True}, principal=admin)
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert ask("PUT", "/v1/usage/budget", {"monthly_gb": 10}, principal=admin).status == 200
    assert data(ask("GET", "/v1/usage/budget", principal=admin))["state"] == "ok"


def test_a_caller_who_sees_only_part_of_the_index_cannot_delete_from_it(real, ask, person):
    # May change indexes, but reads only the console logins: a deletion by this caller
    # would remove events the caller cannot see.
    partial = person("pat", indexes=["main"], restriction_filter="eventName=ConsoleLogin",
                     permissions=READ + ["settings:write"])
    refused = ask("POST", URL, {"query": "user.name=alice", "dry_run": True}, principal=partial)
    assert refused.status == 403, data(refused)
    outside = person("oz", indexes=["other"], permissions=READ + ["settings:write"])
    assert ask("POST", URL, {"query": "user.name=alice", "dry_run": True},
               principal=outside).status == 403
    assert real.engine.delete_tasks("main") == []


def test_the_hold_is_shown_to_every_role_that_sees_the_index(real, ask, person):
    admin, scoped = person("root", "admin"), person("sam", indexes=["main"])
    ask("POST", "/v1/indexes/main/legal-hold", {"reason": "Matter 17", "reference": "M-17"},
        principal=admin)
    shown = [item for item in data(ask("GET", "/v1/indexes", principal=scoped))["items"]
             if item["name"] == "main"][0]
    assert shown["legal_hold"]["on"] is True and shown["legal_hold"]["reference"] == "M-17"


# --------------------------------------------------------------------------- audit trail


class Describing(FakeEngine):
    """Describes its indexes, as the real engine does: an index view then needs no query
    for its counts, and counts an event until its deletion is applied."""

    def describe(self, name):
        return {"num_published_docs": len(self.events(name))}


@pytest.fixture
def wire(real):
    """`wire(method, url, body)` -> `(response body, audit events)`: one request through
    the whole server (`App.handle`: API key, dispatch, the automatic audit record), and
    every audit event it left, in the shape the `_audit` index gets."""
    from trailgrep.api import Request
    from trailgrep.sysindex.events import audit_event
    real.engine.__class__ = Describing
    owner = real.auth.create_user("root", roles=["admin"])
    key, _ = real.auth.keys.create(owner.id, "audit test")

    def send(method, url, body=None, expect=(200, 201)):
        audited(real)
        response = real.handle(Request.build(
            method, url, json_body=body, headers={"authorization": "Bearer " + key},
            remote_ip="198.51.100.7"))
        found = json.loads(response.body.decode("utf-8")) if response.body else None
        assert response.status in expect, found
        shaped = [audit_event(raw, real.now()) for raw in audited(real)]
        mine = [item for item in shaped if item["action"] not in ("query.run", "auth.key_use")]
        assert len({item["request_id"] for item in mine}) <= 1, mine   # all of this request
        assert all(item["actor"].get("name") == "root" for item in mine), \
            [(item["action"], item["actor"]) for item in mine]
        return found, mine
    return send


def of(events, prefix):
    return [item for item in events if item["action"].startswith(prefix)]


def said(event):
    """The detail of an audit event without the labels the server adds to every one."""
    return dict((name, value) for name, value in (event.get("detail") or {}).items()
                if name not in ("method", "path"))


def test_a_retention_change_leaves_one_audit_record_that_says_what_changed(wire):
    # The first change of an index the server has stored nothing about makes its record.
    _, events = wire("PATCH", "/v1/indexes/main", {"retention_days": 365, "confirm": "main"})
    assert [item["action"] for item in events] == ["index.create", "index.update"]
    _, events = wire("PATCH", "/v1/indexes/main", {"retention_days": 90, "confirm": "main"})
    assert [item["action"] for item in events] == ["index.update"]          # exactly one
    record = events[0]
    assert record["target"] == {"id": "main", "kind": "indexes", "name": "main"}
    assert (record["before"]["retention_days"], record["after"]["retention_days"]) == (365, 90)
    assert "retention_days" in record["changed"]
    assert said(record) == {"retention_in_force": 365, "legal_hold": False, "applied": True}
    assert record["source"] == "api" and record["outcome"] == "success"
    # The same period again, a description, and a refused change: one, one and none.
    _, events = wire("PATCH", "/v1/indexes/main", {"retention_days": 90})
    assert [item["action"] for item in events] == ["index.update"]
    _, events = wire("PATCH", "/v1/indexes/main", {"description": "Sign-ins"})
    assert [(item["action"], item["changed"]) for item in events] == [
        ("index.update", ["description"])]
    assert events[0]["after"]["description"] == "Sign-ins"
    _, events = wire("PATCH", "/v1/indexes/main", {"retention_days": 30}, expect=(400,))
    assert events == []


def test_creating_and_deleting_an_index_leave_one_record_each(wire):
    _, events = wire("POST", "/v1/indexes", {"name": "cold", "retention_days": 30})
    assert [item["action"] for item in events] == ["index.create"]
    assert events[0]["after"]["retention_days"] == 30
    assert events[0]["after"]["retention_engine_days"] == 30
    _, events = wire("POST", "/v1/indexes", {"name": "plain"})
    assert [item["action"] for item in events] == ["index.create"]
    _, events = wire("DELETE", "/v1/indexes/cold?confirm=cold")
    assert [item["action"] for item in events] == ["index.delete"]
    assert events[0]["before"]["retention_days"] == 30
    # An index the server has stored nothing about: the handler's own record.
    _, events = wire("DELETE", "/v1/indexes/other?confirm=other")
    assert [(item["action"], item["target"]) for item in events] == [
        ("index.delete", {"id": "other"})]


def test_a_hold_and_its_release_are_recorded_with_the_reason_and_the_reference(wire):
    wire("PATCH", "/v1/indexes/main", {"retention_days": 365, "confirm": "main"})
    _, events = wire("POST", "/v1/indexes/main/legal-hold",
                     {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"})
    hold = of(events, "index.hold")
    assert len(hold) == 1 and hold[0]["action"] == "index.hold"
    assert hold[0]["target"] == {"id": "main"}
    assert hold[0]["detail"]["reason"] == "Litigation notice 2026-17"
    assert hold[0]["detail"]["reference"] == "MATTER-17"
    assert hold[0]["detail"]["engine_keeps_everything"] is True
    # The store writes `index.update` for the change of the record (it cannot be told
    # another action or to stay quiet): one, not two, and it says what it belongs to.
    beside = [item for item in events if item not in hold]
    assert [item["action"] for item in beside] == ["index.update"]
    assert said(beside[0]) == {"legal_hold": "placed", "reason": "Litigation notice 2026-17",
                               "reference": "MATTER-17", "engine_keeps_everything": True}
    assert beside[0]["after"]["legal_hold"] is True and "legal_hold" in beside[0]["changed"]
    _, events = wire("DELETE", "/v1/indexes/main/legal-hold", {"reason": "Matter closed"})
    release = of(events, "index.hold")
    assert [item["action"] for item in release] == ["index.hold_release"]
    assert release[0]["detail"]["reason"] == "Matter closed"
    assert release[0]["detail"]["reference"] == "MATTER-17"
    assert release[0]["detail"]["hold_reason"] == "Litigation notice 2026-17"
    beside = [item for item in events if item not in release]
    assert [item["action"] for item in beside] == ["index.update"]
    assert beside[0]["detail"]["legal_hold"] == "released"
    # A refused hold (already released) leaves no record of a change.
    _, events = wire("DELETE", "/v1/indexes/main/legal-hold", {"reason": "again"}, expect=(409,))
    assert events == []


def test_a_deletion_is_recorded_once_with_its_query_range_count_and_id(wire):
    preview, events = wire("POST", URL, {"query": "user.name=alice", "dry_run": True,
                                         "start": "2026-12-01T00:00:00Z"})
    assert [item["action"] for item in events] == ["events.delete_preview"]
    made, events = wire("POST", URL, {"query": "user.name=alice", "reason": "Erasure request 7",
                                      "start": "2026-12-01T00:00:00Z",
                                      "confirm": preview["count"]})
    done = of(events, "events.")
    assert [item["action"] for item in done] == ["events.delete"]           # exactly one
    record = done[0]
    assert record["target"] == {"id": "main"}
    # The `_audit` index keeps the query and its range under `query`.
    assert record["query"]["text"] == "user.name=alice"
    assert record["query"]["start"] == "2026-12-01T00:00:00Z"
    assert record["query"]["end"] == made["end"]
    assert record["detail"]["deletion_id"] == made["id"]
    assert record["detail"]["count"] == preview["count"] == 10
    assert record["detail"]["reason"] == "Erasure request 7"
    # What the store wrote beside it is the stored list of deletions, not an index change.
    assert sorted({item["action"] for item in events if item not in done}) <= [
        "setting.create", "setting.update"]
    # While the deletion is pending the index says how many of its events are going.
    shown, _ = wire("GET", "/v1/indexes/main")
    assert (shown["events"], shown["pending_deletion_events"]) == (30, 10)


# -- old events on an engine that does not remove them by itself -------------------------

class Expiring(FakeEngine):
    """An engine that leaves the removal of old events to its caller, as the chunk
    engine does: it offers `apply_retention`."""

    def __init__(self):
        super().__init__()
        self.asked = []
        self.broken = set()

    def apply_retention(self, name, now=None):
        self.asked.append((name, now))
        if name in self.broken:
            raise RuntimeError("the node is busy")
        return {"web": 7}.get(name, 0)


def _service(engine, lines):
    from trailgrep.lifecycle.service import Lifecycle

    class Stub(object):
        def __init__(self):
            self.engine = engine

        def log(self, message, **fields):
            lines.append(message)

        def now(self):
            return 1000.0

    return Lifecycle(Stub())


def test_an_engine_that_keeps_old_events_is_asked_to_remove_them_once_an_hour():
    from trailgrep.lifecycle.service import EXPIRY_SECONDS

    engine, lines = Expiring(), []
    for name in ("web", "dns"):
        engine.create_index(name)
    service = _service(engine, lines)
    assert service.expire(5000.0) == {"web": 7}
    assert sorted(engine.asked) == [("dns", 5000.0), ("web", 5000.0)]
    assert any("removed 7 events of web" in line for line in lines)
    assert service.expire(5000.0 + EXPIRY_SECONDS - 1) is None      # not yet
    assert len(engine.asked) == 2
    assert service.expire(5000.0 + EXPIRY_SECONDS) == {"web": 7}
    assert len(engine.asked) == 4


def test_one_index_that_fails_does_not_stop_the_others():
    engine, lines = Expiring(), []
    for name in ("dns", "web"):
        engine.create_index(name)
    engine.broken.add("dns")
    assert _service(engine, lines).expire(5000.0) == {"web": 7}
    assert any("old events of dns could not be removed" in line and "the node is busy" in line
               for line in lines)


def test_an_engine_that_removes_old_events_itself_is_left_alone():
    engine = FakeEngine()
    engine.create_index("web")
    assert not hasattr(engine, "apply_retention")
    assert _service(engine, []).expire(5000.0) is None
