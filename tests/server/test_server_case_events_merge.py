"""A merge of two cases sends one message: the case that was merged in is closed, and
into which case. Nothing of its past is told again.

Before, the destinations got the whole past of the merged case a second time, under
the name of the case that was kept ("Case opened", "Case resolved", "Case reopened",
"Case assigned to bo" for a case that is open and somebody else's), one new delivery
each, and were never told that the merged case was resolved.

One process, the real routes, the real `cases` and `detect` services; the transport is
a recorder. Nothing is timed.
"""

import calendar
import json

import pytest

from trailgrep.api.testing import call
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import casenotify
from trailgrep.server.app import App
from trailgrep.sinks import cases as messages
from trailgrep.sinks.model import Response

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))


class Clock(object):
    def __init__(self):
        self.now = float(NOW)

    def __call__(self):
        return self.now


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


@pytest.fixture
def running(tmp_path):
    clock = Clock()
    app = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(), clock=clock, env={},
              log=lambda message: None)
    for name in ("detect", "cases"):
        if name not in app.services:
            app.close()
            pytest.skip("the app runs without the %s service here" % name)
    app.store.create("sinks", {"name": "secops-hook", "type": "webhook",
                               "config": {"url": "https://hooks.example.com/secops"}},
                     actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    yield app, sent, clock
    app.close()


def flush(app):
    """One round of the scheduler's job `housekeeping.cases`."""
    moved = casenotify.drain(app)
    app.services["detect"].deliverer.drain()
    return moved


def told(sent):
    """What the destination received since the last look: (event, title)."""
    found = [(request.headers.get("X-Trailgrep-Event"), request.json().get("title"))
             for request in sent.requests]
    del sent.requests[:]
    return found


def ok(response, status=200):
    assert response.status == status, response.json_body()
    return response.json_body()


def two_cases(app, clock):
    """S was opened for ana, resolved, reopened and given to bo. T is open and cy's."""
    source = ok(call(app, app.router, "POST", "/v1/cases",
                     {"title": "Phishing wave", "severity": "high", "owner": "ana"}), 201)
    clock.now += 60
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % source["id"],
            {"status": "resolved", "resolution": "Mailbox rules removed."}))
    clock.now += 60
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % source["id"],
            {"status": "open", "owner": "bo"}))
    clock.now += 60
    target = ok(call(app, app.router, "POST", "/v1/cases",
                     {"title": "Stolen session", "severity": "critical", "owner": "cy"}), 201)
    clock.now += 60
    return source["id"], target["id"]


def merge(app, target, source):
    return ok(call(app, app.router, "POST", "/v1/cases/%s/merge" % target, {"source": source}))


def test_each_thing_that_happened_to_the_two_cases_is_told_once(running):
    """Before the merge the destination hears each event of each case once, and a note
    on the case that will be kept tells it nothing."""
    app, sent, clock = running
    _source, target = two_cases(app, clock)
    assert flush(app) == 5
    assert told(sent) == [
        ("case.created", "Case opened: Phishing wave"),
        ("case.status_changed", "Case resolved: Phishing wave"),
        ("case.status_changed", "Case reopened: Phishing wave"),
        ("case.assigned", "Case assigned to bo: Phishing wave"),
        ("case.created", "Case opened: Stolen session")]
    ok(call(app, app.router, "POST", "/v1/cases/%s/notes" % target, {"text": "Same actor."}),
       201)
    assert flush(app) == 0 and told(sent) == []


def test_a_merge_does_not_tell_the_destinations_the_past_of_the_other_case_again(running):
    """After the merge the case that was kept is open, cy's, and was opened once. The
    destination must not be told that it was opened again, resolved, reopened, or given
    to bo: the one message of the merge is about the case that was merged in."""
    app, sent, clock = running
    source, target = two_cases(app, clock)
    flush(app)
    told(sent)
    merged = merge(app, target, source)
    assert (merged["status"], merged["owner"]) == ("open", "cy")
    flush(app)
    after = told(sent)
    kept = [message for message in after if "Stolen session" in str(message[1])]
    assert kept == [], (
        "the merge sent %d message(s) about the case that was kept (status %s, owner %s, "
        "opened once): %r" % (len(kept), merged["status"], merged["owner"], kept))
    assert after == [("case.status_changed", "Case resolved: Phishing wave")]


def test_a_merge_tells_the_destinations_that_the_merged_case_is_resolved(running):
    """The other side of the same merge. The source case goes from `open` to `resolved`
    ("Merged into ..."), which is a change of its status."""
    app, sent, clock = running
    source, target = two_cases(app, clock)
    flush(app)
    told(sent)
    merge(app, target, source)
    now = ok(call(app, app.router, "GET", "/v1/cases/%s" % source))
    assert now["status"] == "resolved" and now["merged_into"] == target
    flush(app)
    about_source = [(request.headers.get("X-Trailgrep-Event"), request.json().get("title"))
                    for request in sent.requests
                    if "Phishing wave" in str(request.json().get("title"))]
    assert ("case.status_changed", "Case resolved: Phishing wave") in about_source, (
        "the case Phishing wave went from open to %s (resolution %r) and the destination "
        "was told %r about it; everything it was sent after the merge: %r"
        % (now["status"], now["resolution"], about_source, told(sent)))


def test_the_message_of_a_merge_says_what_was_merged_into_what(running):
    app, sent, clock = running
    source, target = two_cases(app, clock)
    flush(app)
    told(sent)
    merge(app, target, source)
    assert flush(app) == 1
    request, = sent.requests
    body = json.dumps(request.json(), ensure_ascii=False)
    assert request.json()["title"] == "Case resolved: Phishing wave"
    assert "Merged into Stolen session (%s)" % target in body
    assert "Status changed from open to resolved" in body
    assert source in body                       # it is a message of the merged case


def test_a_case_that_was_being_worked_on_says_so_when_it_is_merged(running):
    app, sent, clock = running
    source, target = two_cases(app, clock)
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % source, {"status": "in_progress"}))
    flush(app)
    told(sent)
    merge(app, target, source)
    assert flush(app) == 1
    body = json.dumps(sent.requests[0].json(), ensure_ascii=False)
    assert "Status changed from in progress to resolved" in body
    assert told(sent) == [("case.status_changed", "Case resolved: Phishing wave")]


def test_a_case_that_was_resolved_before_is_not_said_to_be_resolved_again(running):
    """Its closing was told when it was resolved. The merge sends its one message, and
    that one says merged, not resolved."""
    app, sent, clock = running
    source, target = two_cases(app, clock)
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % source,
            {"status": "resolved", "resolution": "Same wave as before."}))
    flush(app)
    resolved = [message for message in told(sent)
                if message == ("case.status_changed", "Case resolved: Phishing wave")]
    assert len(resolved) == 2                   # once before it was reopened, once now
    merge(app, target, source)
    assert flush(app) == 1
    body = json.dumps(sent.requests[0].json(), ensure_ascii=False)
    assert "Merged into Stolen session (%s)" % target in body
    assert "Status changed" not in body
    assert told(sent) == [("case.status_changed", "Case merged: Phishing wave")]


def test_a_second_merge_tells_only_the_closing_of_the_case_merged_then(running):
    """S into T, then T into U: the second merge tells that T is closed, and nothing
    of what S or T went through."""
    app, sent, clock = running
    source, target = two_cases(app, clock)
    last = ok(call(app, app.router, "POST", "/v1/cases", {"title": "Token theft"}), 201)["id"]
    clock.now += 60
    merge(app, target, source)
    clock.now += 60
    flush(app)
    told(sent)
    merged = merge(app, last, target)
    assert merged["status"] == "open"
    assert flush(app) == 1
    assert told(sent) == [("case.status_changed", "Case resolved: Stolen session")]


def test_a_merge_that_is_refused_sends_nothing(running):
    app, sent, clock = running
    source, target = two_cases(app, clock)
    merge(app, target, source)
    flush(app)
    told(sent)
    again = call(app, app.router, "POST", "/v1/cases/%s/merge" % target, {"source": source})
    assert again.status == 409, again.json_body()
    assert flush(app) == 0 and told(sent) == []


def test_the_case_that_was_kept_is_told_as_before_after_a_merge(running):
    """What happens to the kept case after the merge is told once, under its own name."""
    app, sent, clock = running
    source, target = two_cases(app, clock)
    merge(app, target, source)
    flush(app)
    told(sent)
    clock.now += 60
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % target, {"status": "in_progress"}))
    ok(call(app, app.router, "PATCH", "/v1/cases/%s" % target, {"owner": "dee"}))
    assert flush(app) == 2
    assert told(sent) == [("case.status_changed", "Case in progress: Stolen session"),
                          ("case.assigned", "Case assigned to dee: Stolen session")]
    records = app.services["detect"].detections.list_deliveries()
    ids = [record.get("detection_id") for record in records]
    assert len(ids) == len(set(ids))            # one delivery an event, none twice


def test_the_past_of_a_merged_case_is_no_event_of_the_case_that_holds_it_now():
    before = {"activity": [{"id": "act_1", "kind": "created", "detail": {}}]}
    after = {"activity": [
        {"id": "act_0", "kind": "created", "detail": {}, "from_case": "case_s"},
        {"id": "act_1", "kind": "created", "detail": {}},
        {"id": "act_2", "kind": "status_changed", "from_case": "case_s",
         "detail": {"from": "open", "to": "resolved"}},
        {"id": "act_3", "kind": "owner_changed", "from_case": "case_s",
         "detail": {"from": None, "to": "bo"}},
        {"id": "act_4", "kind": "merged", "detail": {"from_case": "case_s"}},
        {"id": "act_5", "kind": "status_changed", "detail": {"from": "open",
                                                             "to": "in_progress"}}]}
    assert [(event, entry["id"]) for event, entry in messages.events_of(before, after)] == [
        ("case.status_changed", "act_5")]


def test_the_entry_of_the_merged_case_is_its_one_event():
    before = {"status": "open", "activity": [{"id": "act_1", "kind": "created"}]}
    after = {"status": "resolved", "title": "Phishing wave",
             "resolution": "Merged into Stolen session (case_t)",
             "activity": [{"id": "act_1", "kind": "created"},
                          {"id": "act_2", "kind": "merged_into", "actor": "usr_1",
                           "detail": {"into_case": "case_t", "title": "Stolen session",
                                      "from": "open"}}]}
    (event, entry), = messages.events_of(before, after)
    assert (event, entry["id"]) == ("case.status_changed", "act_2")
    made = messages.case_message(event, "case_s", after, entry)
    assert made["title"] == "Case resolved: Phishing wave"
    assert made["detection_id"] == "case_case_s_act_2"
    assert made["dedup_key"] == "case:case_s"
    assert made[messages.TEXT_KEY] == ("Status changed from open to resolved by usr_1.\n\n"
                                       "Resolution: Merged into Stolen session (case_t)")
