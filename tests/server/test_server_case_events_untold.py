"""`casenotify.untold`: changes of cases that are not news write no event.

The block is for one thread, the one that makes the changes (the loader of the demo
data). What other threads change meanwhile is told, and so is what the same thread
changes after the block, also when the block ended with an error.

One process, the real `cases` and `detect` services, a recorder as the transport. The
second thread is joined before anything is asserted: nothing is timed.
"""

import calendar
import threading

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.server import casenotify
from trailgrep.server.app import App
from trailgrep.sinks.model import Response

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
#: How long a wait on the other thread may take before the test gives up. Nothing
#: depends on it: every wait ends when the other thread says so.
WAIT = 60.0


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


@pytest.fixture
def running(tmp_path):
    app = App({"data_dir": str(tmp_path / "data"), "scheduler": False}, engine=FakeEngine(),
              clock=lambda: NOW, env={}, log=lambda message: None)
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
    yield app, sent
    app.close()


def waiting(app):
    return casenotify.outbox(app).backlog("case_event")


def told(app, sent):
    casenotify.drain(app)
    app.services["detect"].deliverer.drain()
    found = [request.json().get("title") for request in sent.requests]
    del sent.requests[:]
    return found


def open_case(app, title):
    return app.services["cases"].create({"title": title, "severity": "high"}, actor="usr_1").id


def test_a_change_inside_the_block_writes_no_event(running):
    app, sent = running
    with casenotify.untold(app):
        case_id = open_case(app, "Quiet")
        app.services["cases"].update(case_id, {"status": "resolved", "resolution": "Done."},
                                     actor="usr_1")
        app.services["cases"].update(case_id, {"status": "open", "owner": "ana"},
                                     actor="usr_1")
        assert waiting(app) == 0
    assert waiting(app) == 0 and told(app, sent) == []
    assert app.store.change_hook_errors == 0
    assert app.store.get("cases", case_id).body["owner"] == "ana"      # the change was made


def test_the_app_offers_the_block_to_code_that_imports_nothing_of_the_server(running):
    app, sent = running
    with app.cases_untold():
        open_case(app, "Quiet")
    assert told(app, sent) == []


def test_a_change_after_the_block_is_told(running):
    app, sent = running
    with casenotify.untold(app):
        case_id = open_case(app, "Quiet")
    app.services["cases"].update(case_id, {"owner": "bo"}, actor="usr_1")
    open_case(app, "Loud")
    assert told(app, sent) == ["Case assigned to bo: Quiet", "Case opened: Loud"]


def test_a_block_that_ends_with_an_error_does_not_stay_quiet(running):
    app, sent = running
    with pytest.raises(RuntimeError):
        with casenotify.untold(app):
            open_case(app, "Quiet")
            raise RuntimeError("the load failed")
    open_case(app, "Loud")
    assert told(app, sent) == ["Case opened: Loud"]


def test_a_block_inside_a_block_leaves_the_outer_one_quiet(running):
    app, sent = running
    with casenotify.untold(app):
        with casenotify.untold(app):
            open_case(app, "Inner")
        open_case(app, "Outer")
    open_case(app, "Loud")
    assert told(app, sent) == ["Case opened: Loud"]


def test_what_another_thread_changes_meanwhile_is_told(running):
    """The block is the thread's own. A user who opens a case while the demo is loaded
    is told about."""
    app, sent = running
    errors = []

    def other():
        try:
            open_case(app, "From another thread")
        except Exception as err:  # noqa: BLE001 - shown by the assertion below
            errors.append(err)

    with casenotify.untold(app):
        thread = threading.Thread(target=other)
        thread.start()
        thread.join()
        open_case(app, "Quiet")
    assert errors == []
    assert told(app, sent) == ["Case opened: From another thread"]


def test_a_block_in_another_thread_does_not_quiet_this_one(running):
    app, sent = running
    inside, leave, errors = threading.Event(), threading.Event(), []

    def other():
        try:
            with casenotify.untold(app):
                inside.set()
                leave.wait(WAIT)
        except Exception as err:  # noqa: BLE001 - shown by the assertion below
            errors.append(err)
        finally:
            inside.set()                    # never leave the test waiting

    thread = threading.Thread(target=other)
    thread.start()
    assert inside.wait(WAIT)
    try:
        open_case(app, "Loud")
    finally:
        leave.set()
        thread.join(WAIT)
    assert errors == [] and not thread.is_alive()
    assert told(app, sent) == ["Case opened: Loud"]


def test_a_merge_inside_the_block_is_told_to_nobody(running):
    app, sent = running
    with casenotify.untold(app):
        kept, gone = open_case(app, "Kept"), open_case(app, "Gone")
        app.services["cases"].merge(kept, gone, actor="usr_1")
    assert waiting(app) == 0 and told(app, sent) == []
