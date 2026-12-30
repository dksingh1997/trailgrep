"""A server process that opens a case and is then killed. Not a test: the helper of
test_server_case_events_kill.py, which starts it, waits for the file `ready` and sends
SIGKILL.

    python case_events_kill_child.py <folder> <scenario>

The data folder of the server is `<folder>/data`. Every request a destination accepted
is one line of `<folder>/sent.jsonl`, written and synced before the transport returns,
so the test can read what went out of a process that no longer exists.
"""

import json
import os
import pathlib
import sys
import time

from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.sinks.model import Response

folder, scenario = sys.argv[1], sys.argv[2]
SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.com/"


def wait_to_be_killed(*_ignored):
    with open(os.path.join(folder, "ready"), "w") as out:
        out.write("ready\n")
        out.flush()
        os.fsync(out.fileno())
    while True:
        time.sleep(1)


def accept(request):
    """The destination has the message: one synced line."""
    with open(os.path.join(folder, "sent.jsonl"), "a") as out:
        out.write(json.dumps({"url": request.url,
                              "key": request.headers.get("Idempotency-Key"),
                              "name": request.json()["name"]}) + "\n")
        out.flush()
        os.fsync(out.fileno())
    return Response(200, {}, b"ok")


def accept_first_only(request):
    """The first destination takes the message; the process dies on its way to the
    second."""
    if request.url.endswith("second"):
        wait_to_be_killed()
    return accept(request)


app = make_app(pathlib.Path(folder), clock=Clock(), config={"scheduler": False},
               service_modules=SERVICES)
for name in ("first", "second") if scenario == "between" else ("first",):
    app.store.create("sinks", {"name": name, "type": "webhook",
                               "config": {"url": HOOK + name}}, actor="usr_test")
deliverer = app.services["detect"].deliverer
deliverer.sleep = lambda seconds: None
deliverer.transport = {"sending": wait_to_be_killed,
                       "between": accept_first_only}.get(scenario, accept)
if scenario == "unrecorded":
    # The destination has it; the process dies before the delivery record is written.
    deliverer.store.record_delivery = wait_to_be_killed
if scenario == "unacknowledged":
    # It is sent and recorded; the process dies before the event leaves the outbox.
    casenotify.outbox(app).ack = wait_to_be_killed

app.services["cases"].create({"title": "Suspicious key use", "severity": "high"},
                             actor="usr_root")
if scenario == "waiting":
    wait_to_be_killed()                 # the change is committed, nothing looked at it
casenotify.drain(app)                   # the scheduler's job
deliverer.drain()                       # and what the delivery thread does
raise SystemExit("the scenario %s did not reach its moment" % scenario)
