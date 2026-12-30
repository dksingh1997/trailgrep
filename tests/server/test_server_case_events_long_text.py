"""A case event whose texts are long and in a script other than Latin is written to the
outbox shortened, with a mark, and told. It never vanishes.

A resolution may be 50,000 characters. The outbox counts the bytes of the JSON it
stores, six for a Cyrillic, Greek, Devanagari or CJK character and twelve for an
emoji, and takes 256 KiB a message. An event that carried the resolution whole was
refused there, the store let the change of the case through, and no destination was
ever told that the case was resolved or reopened.

One process, the real routes and services, a recorder as the transport. Nothing is
timed.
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
from trailgrep.store import outbox as boxes

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
ZHE = u"\u0436"                 # one Cyrillic letter
SCRIPTS = {"cyrillic": u"\u0436", "greek": u"\u03bb", "devanagari": u"\u0915",
           "cjk": u"\u6f22", "emoji": u"\U0001F512"}
MARK = u"\u2026"


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


@pytest.fixture
def running(tmp_path):
    logs = []
    app = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(), clock=lambda: NOW,
              env={}, log=logs.append)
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
    yield app, sent, logs
    app.close()


def flush(app):
    """One round of the scheduler's job `housekeeping.cases`."""
    moved = casenotify.drain(app)
    app.services["detect"].deliverer.drain()
    return moved


def told(sent):
    found = [(request.headers.get("X-Trailgrep-Event"), request.json().get("title"))
             for request in sent.requests]
    del sent.requests[:]
    return found


def waiting(app):
    return casenotify.outbox(app).backlog("case_event")


def resolved_and_reopened(app, sent, resolution):
    """Open a case, resolve it with this resolution, reopen it. What the destination
    was told about the two changes, and how the two requests were answered."""
    made = call(app, app.router, "POST", "/v1/cases", {"title": "Key leak", "severity": "high"})
    assert made.status == 201, made.json_body()
    case_id = made.json_body()["id"]
    flush(app)
    told(sent)
    closed = call(app, app.router, "PATCH", "/v1/cases/%s" % case_id,
                  {"status": "resolved", "resolution": resolution})
    flush(app)
    first = told(sent)
    opened = call(app, app.router, "PATCH", "/v1/cases/%s" % case_id, {"status": "open"})
    flush(app)
    return first + told(sent), (closed.status, closed.json_body().get("status"),
                                opened.status, opened.json_body().get("status"))


def test_a_resolution_of_50000_latin_characters_is_told(running):
    app, sent, _logs = running
    messages_, answers = resolved_and_reopened(app, sent, "a" * 50000)
    assert answers == (200, "resolved", 200, "open")
    assert messages_ == [("case.status_changed", "Case resolved: Key leak"),
                         ("case.status_changed", "Case reopened: Key leak")]


def test_a_resolution_of_45000_cyrillic_characters_is_told(running):
    app, sent, logs = running
    messages_, answers = resolved_and_reopened(app, sent, ZHE * 45000)
    assert answers == (200, "resolved", 200, "open")    # both changes were made
    assert messages_ == [("case.status_changed", "Case resolved: Key leak"),
                         ("case.status_changed", "Case reopened: Key leak")], (
        "the case was resolved and reopened (both PATCH answered 200) and the "
        "destination was told %r; %d event(s) wait in the outbox, the delivery log has "
        "%d record(s) in all (one is of the opening), and the server log says: %r"
        % (messages_, waiting(app),
           len(app.services["detect"].detections.list_deliveries()),
           [line for line in logs if "will not be told" in line][:1]))


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_longest_resolution_in_any_script_is_told(running, script):
    app, sent, logs = running
    messages_, answers = resolved_and_reopened(app, sent, SCRIPTS[script] * 50000)
    assert answers == (200, "resolved", 200, "open")
    assert messages_ == [("case.status_changed", "Case resolved: Key leak"),
                         ("case.status_changed", "Case reopened: Key leak")]
    assert app.store.change_hook_errors == 0
    assert not [line for line in logs if "will not be told" in line]


def test_22000_emoji_are_told(running):
    app, sent, _logs = running
    messages_, _answers = resolved_and_reopened(app, sent, SCRIPTS["emoji"] * 22000)
    assert messages_ == [("case.status_changed", "Case resolved: Key leak"),
                         ("case.status_changed", "Case reopened: Key leak")]


def test_the_event_waits_in_the_outbox_from_the_change_on(running):
    """Written with the change of the case, not later and not never."""
    app, sent, _logs = running
    case_id = call(app, app.router, "POST", "/v1/cases", {"title": "Key leak"}).json_body()["id"]
    flush(app)
    assert waiting(app) == 0
    call(app, app.router, "PATCH", "/v1/cases/%s" % case_id,
         {"status": "resolved", "resolution": ZHE * 50000})
    assert waiting(app) == 1
    call(app, app.router, "PATCH", "/v1/cases/%s" % case_id, {"status": "open"})
    assert waiting(app) == 2
    assert app.store.change_hook_errors == 0
    assert flush(app) == 2 and waiting(app) == 0


def test_the_resolution_that_is_told_is_shortened_with_a_mark(running):
    app, sent, _logs = running
    case_id = call(app, app.router, "POST", "/v1/cases", {"title": "Key leak"}).json_body()["id"]
    flush(app)
    told(sent)
    call(app, app.router, "PATCH", "/v1/cases/%s" % case_id,
         {"status": "resolved", "resolution": ZHE * 50000})
    flush(app)
    assert len(sent.requests) == 1
    body = json.dumps(sent.requests[0].json(), ensure_ascii=False)
    assert ZHE * (messages.MAX_TEXT - 1) + MARK in body      # the start of it, and the mark
    assert ZHE * messages.MAX_TEXT not in body               # and no more than that
    # The case keeps the whole resolution: only the message is shortened.
    kept = call(app, app.router, "GET", "/v1/cases/%s" % case_id).json_body()
    assert kept["resolution"] == ZHE * 50000


def test_every_text_of_a_case_at_its_longest_is_told(running):
    """Title, description, owner, tags and resolution, each as long as the case takes
    it, in a script that costs the most bytes."""
    app, sent, _logs = running
    one = SCRIPTS["emoji"]
    title = one * 300
    tags = [one * 63 + chr(ord("a") + index % 26) + str(index // 26) for index in range(50)]
    tags = [tag[-64:] for tag in tags]
    made = call(app, app.router, "POST", "/v1/cases", {
        "title": title, "description": one * 50000, "owner": one * 255, "tags": tags})
    assert made.status == 201, made.json_body()
    case_id = made.json_body()["id"]
    assert flush(app) == 1
    assert told(sent) == [("case.created", "Case opened: " + title)]
    for change, title_word in (
            ({"status": "resolved", "resolution": one * 50000}, "Case resolved: "),
            ({"status": "open"}, "Case reopened: "),
            ({"owner": SCRIPTS["cjk"] * 255}, "Case assigned to ")):
        answer = call(app, app.router, "PATCH", "/v1/cases/%s" % case_id, change)
        assert answer.status == 200, answer.json_body()
        assert waiting(app) == 1, change.keys()
        assert flush(app) == 1
        (event, said), = told(sent)
        assert said.startswith(title_word) and said.endswith(title), said[:40]
    assert app.store.change_hook_errors == 0


@pytest.mark.parametrize("field,value,event", [
    ("title", SCRIPTS["cjk"] * 300, "case.created"),
    ("description", SCRIPTS["devanagari"] * 50000, "case.created"),
    ("owner", SCRIPTS["greek"] * 255, "case.created"),
    ("tags", [SCRIPTS["emoji"] * 60 + "%04d" % index for index in range(50)], "case.created"),
])
def test_a_long_text_of_a_new_case_is_told(running, field, value, event):
    app, sent, _logs = running
    body = {"title": "Key leak"}
    body[field] = value
    made = call(app, app.router, "POST", "/v1/cases", body)
    assert made.status == 201, made.json_body()
    assert waiting(app) == 1 and flush(app) == 1
    assert [name for name, _title in told(sent)] == [event]
    assert app.store.change_hook_errors == 0


def test_a_long_note_tells_nothing_and_holds_nothing_back(running):
    """A note is no part of a case message: the longest one sends nothing, and the next
    event of the case is told."""
    app, sent, _logs = running
    case_id = call(app, app.router, "POST", "/v1/cases", {"title": "Key leak"}).json_body()["id"]
    flush(app)
    told(sent)
    noted = call(app, app.router, "POST", "/v1/cases/%s/notes" % case_id,
                 {"text": SCRIPTS["emoji"] * 50000})
    assert noted.status == 201, noted.json_body()
    assert waiting(app) == 0 and flush(app) == 0 and told(sent) == []
    call(app, app.router, "PATCH", "/v1/cases/%s" % case_id, {"owner": ZHE * 255})
    assert flush(app) == 1
    assert told(sent) == [("case.assigned",
                           "Case assigned to %s: Key leak" % (ZHE * 119 + MARK))]
    assert app.store.change_hook_errors == 0


# --- the body that is written -------------------------------------------------------------


def size(body):
    """As the outbox counts it."""
    return len(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def entry(detail, kind="status_changed"):
    return {"id": "act_1", "time": "2026-12-24T10:00:00Z", "kind": kind, "actor": "usr_1",
            "detail": detail}


def test_the_resolution_in_the_entry_is_shortened_as_the_one_of_the_case():
    text = ZHE * 50000
    body = messages.outbox_body(
        "case.status_changed", "case_1", {"title": "Key leak", "status": "resolved",
                                          "resolution": text},
        entry({"from": "open", "to": "resolved", "resolution": text}))
    short = ZHE * (messages.MAX_TEXT - 1) + MARK
    assert body["case"]["resolution"] == short
    assert body["entry"]["detail"] == {"from": "open", "to": "resolved", "resolution": short}
    assert size(body) < boxes.MAX_BODY_BYTES
    body = messages.outbox_body(
        "case.status_changed", "case_1", {"title": "Key leak", "status": "open"},
        entry({"from": "resolved", "to": "open", "previous_resolution": text}))
    assert body["entry"]["detail"]["previous_resolution"] == short


def test_a_short_text_is_written_as_it_is():
    case = {"title": u"Schl\u00fcssel", "description": "Found in a repository.",
            "severity": "high", "status": "resolved", "owner": "ana", "tags": ["keys", "aws"],
            "resolution": "Rotated.", "opened_at": "2026-12-24T10:00:00Z",
            "opened_by": "usr_1", "alerts": ["a", "b"], "notes": [{"text": "x"}]}
    detail = {"from": "open", "to": "resolved", "resolution": "Rotated."}
    body = messages.outbox_body("case.status_changed", "case_1", case, entry(detail),
                                boxes.MAX_BODY_BYTES)
    assert body == {
        "event": "case.status_changed", "case_id": "case_1",
        "case": {"title": u"Schl\u00fcssel", "description": "Found in a repository.",
                 "severity": "high", "status": "resolved", "owner": "ana",
                 "tags": ["keys", "aws"], "resolution": "Rotated.",
                 "opened_at": "2026-12-24T10:00:00Z", "opened_by": "usr_1", "alert_count": 2},
        "entry": entry(detail)}


@pytest.mark.parametrize("most", [boxes.MAX_BODY_BYTES, 64 * 1024, 16 * 1024])
def test_a_body_above_the_bound_is_shortened_further_until_it_fits(most):
    """Whatever a case record holds, what is written fits the outbox: every text is
    cut again, by half each time, and each still ends with the mark."""
    one = SCRIPTS["emoji"]
    case = {"title": one * 100000, "description": one * 100000, "owner": one * 100000,
            "resolution": one * 100000, "opened_by": one * 100000, "status": "resolved",
            "severity": "high", "tags": [one * 100000 + str(index) for index in range(5000)]}
    detail = {"from": "open", "to": "resolved", "resolution": one * 100000,
              "previous_resolution": one * 100000, "title": one * 100000}
    body = messages.outbox_body("case.status_changed", "case_1", case,
                                dict(entry(detail), actor=one * 100000), most)
    assert size(body) <= most
    for text in (body["case"]["title"], body["case"]["description"], body["case"]["owner"],
                 body["case"]["resolution"], body["entry"]["detail"]["resolution"],
                 body["entry"]["actor"], body["case"]["tags"][0]):
        assert text.startswith(one) and text.endswith(MARK), text[:8]
    # What says which event of which case this is stays whole.
    assert (body["event"], body["case_id"]) == ("case.status_changed", "case_1")
    assert (body["entry"]["id"], body["entry"]["kind"]) == ("act_1", "status_changed")
    assert (body["case"]["status"], body["entry"]["detail"]["to"]) == ("resolved", "resolved")
    made = messages.case_message(body["event"], body["case_id"], body["case"], body["entry"])
    assert made["title"].startswith("Case resolved: " + one)


def test_the_outbox_takes_what_is_written_for_the_worst_case(tmp_path):
    from trailgrep.store.store import Store
    one = SCRIPTS["emoji"]
    case = {"title": one * 300, "description": one * 50000, "owner": one * 255,
            "resolution": one * 50000, "opened_by": one * 255, "status": "resolved",
            "severity": "critical", "tags": [one * 64] * 50}
    detail = {"from": "in_progress", "to": "resolved", "resolution": one * 50000}
    body = messages.outbox_body("case.status_changed", "case_1", case, entry(detail),
                                boxes.MAX_BODY_BYTES)
    store = Store(str(tmp_path / "meta.db"))
    try:
        box = boxes.Outbox(store)
        box.add(messages.TOPIC, body)
        assert box.backlog(messages.TOPIC) == 1
    finally:
        store.close()
