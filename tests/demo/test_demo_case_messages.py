"""Nothing of the demo is sent to an alert destination, and that holds for its cases.

The loader opens two cases and resolves one of them, at moments that are days ago. The
server tells the alert destinations when a case is opened or changes its status. It
would tell every destination of the installation about the demo's cases, as if they
were news, and until that was done its health would say that case messages have
waited for days.

The real server app on the fake engine, with a destination of the installation's own
that is switched on. Its transport is a recorder: no request leaves the machine, and
every request that would have is seen. Nothing is timed.
"""

import pytest

from trailgrep import demo
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.sinks.model import Response

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday
LATER = 90.0                # how long after the load the visitor arrives
CASE_RULE = "trailgrep.case"


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


@pytest.fixture(scope="module")
def loaded(tmp_path_factory):
    """The demo on a server that has a destination of its own, switched on, which takes
    alerts and case messages of every severity. The tests run in the order of this
    file: the last ones change the demo and then remove it."""
    logs = []
    clock = [NOW]
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server import App, casenotify
        app = App({"data_dir": str(tmp_path_factory.mktemp("demo-told")), "scheduler": False},
                  engine=FakeEngine(), clock=lambda: clock[0],
                  env={"TRAILGREP_SECRET_KEY": "k" * 40}, log=logs.append,
                  auth_overrides={"password_iterations": 1000})
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    if "detect" not in app.services or "cases" not in app.services:
        app.close()
        pytest.skip("the app runs without the detect or the cases service here")
    app.store.create("sinks", {"name": "On-call", "type": "webhook", "min_severity": "info",
                               "config": {"url": "https://hooks.example.com/on-call"}},
                     actor="usr_test")
    sent = Recorder()
    deliverer = app.services["detect"].deliverer
    deliverer.transport = sent
    deliverer.sleep = lambda seconds: None
    summary = demo.seed(app, days=3, events=1500, now=NOW, seed=1)
    clock[0] = NOW + LATER
    yield {"app": app, "summary": summary, "sent": sent, "logs": logs, "drain": casenotify.drain}
    app.close()


def _case_records(app):
    return [record for record in app.services["detect"].detections.list_deliveries()
            if record.get("rule_id") == CASE_RULE]


def _admin(app):
    record = app.store.get_by_unique("users", "demo-admin")
    return Principal("user", user_id=record.id, username="demo-admin")


def test_the_demo_made_cases_and_one_of_them_changed_its_status(loaded):
    """What would have been told: the opening of each case and one resolution."""
    cases = loaded["summary"]["cases"]
    assert len(cases) >= 2
    assert sorted(entry["status"] for entry in cases)[-1] == "resolved"


def test_no_case_message_waits_after_the_load(loaded):
    waiting = loaded["app"].case_events()
    assert (waiting["waiting"], waiting["begun"], waiting["late"]) == (0, 0, False), waiting
    assert waiting["oldest_seconds"] == 0


def test_the_destinations_part_of_health_is_not_about_the_demo(loaded):
    part = call(loaded["app"], loaded["app"].router, "GET", "/v1/health/sinks").json_body()
    assert part["case_events"]["waiting"] == 0
    assert "case message" not in part["summary"], part["summary"]


def test_the_job_that_sends_case_messages_sends_nothing_of_the_demo(loaded):
    """The scheduler's job `housekeeping.cases`, run by hand: the destination that is
    switched on gets no request, and the delivery log holds no case message."""
    app, sent = loaded["app"], loaded["sent"]
    assert loaded["drain"](app) == 0
    app.services["detect"].deliverer.drain()
    told = [(request.headers.get("X-Trailgrep-Event"), request.json().get("title"))
            for request in sent.requests]
    assert told == [], "the demo's cases were told to a real destination: %r" % (told,)
    assert _case_records(app) == []
    assert not [line for line in loaded["logs"] if "will not be told" in line]


def test_what_a_visitor_does_to_a_demo_case_is_told(loaded):
    """Only the load is quiet. A change that someone makes afterwards is news."""
    app, sent = loaded["app"], loaded["sent"]
    open_case = [entry for entry in loaded["summary"]["cases"]
                 if entry["status"] != "resolved"][0]
    answer = call(app, app.router, "PATCH", "/v1/cases/%s" % open_case["id"],
                  {"owner": "demo-detection-engineer"}, principal=_admin(app))
    assert answer.status == 200, answer.json_body()
    assert app.case_events()["waiting"] == 1
    assert loaded["drain"](app) == 1
    app.services["detect"].deliverer.drain()
    told = [(request.headers.get("X-Trailgrep-Event"), request.json().get("title"))
            for request in sent.requests]
    del sent.requests[:]
    assert told == [("case.assigned",
                     "Case assigned to demo-detection-engineer: %s" % open_case["title"])]
    # One record a destination: the one that is switched on got the message, and the
    # demo's own example, which is switched off, was passed over.
    assert sorted((record["sink_name"], record["status"])
                  for record in _case_records(app)) == [
        (loaded["summary"]["sink"], "skipped"), ("On-call", "delivered")]


def test_removing_the_demo_tells_nothing(loaded):
    app, sent = loaded["app"], loaded["sent"]
    removed = demo.unseed(app)["removed"]
    assert removed["cases"] == len(loaded["summary"]["cases"])
    assert app.case_events()["waiting"] == 0
    assert loaded["drain"](app) == 0
    assert sent.requests == []
