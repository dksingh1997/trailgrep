"""A server process that is killed when it has held a case event for a destination and
has not yet written down that it did. Not a test: the helper of
test_server_case_events_held.py, which starts it, waits for the file `ready` and sends
SIGKILL.

    python case_events_held_child.py <folder> <scenario>

`digest`: the destination collects what it gets for an hour. The event of a first case
is held for the digest and has its record. The process dies when the event of a second
case is held and has none.

`limited`: the destination takes one message a minute. The event of a first case goes
out, the event of a second one is held back for the summary and has its record. The
process dies when the event of a third case is held back and has none.

The data folder of the server is `<folder>/data`. Every request the destination
accepted is one line of `<folder>/sent.jsonl`, written and synced before the transport
returns.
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
HOOK = "https://hooks.example.test/"
#: What the destination does with a message, and how many events have their record
#: when the process dies.
HOW = {"digest": ({"digest_seconds": 3600}, 1),
       "limited": ({"rate_limit_per_minute": 1}, 2)}
TITLES = ("Suspicious key use", "Password spraying", "A new administrator")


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
        out.write(json.dumps({"url": request.url, "body": request.json()}) + "\n")
        out.flush()
        os.fsync(out.fileno())
    return Response(200, {}, b"ok")


options, recorded = HOW[scenario]
app = make_app(pathlib.Path(folder), clock=Clock(), config={"scheduler": False},
               service_modules=SERVICES)
app.store.create("sinks", dict({"name": "first", "type": "webhook",
                                "config": {"url": HOOK + "first"}}, **options),
                 actor="usr_test")
deliverer = app.services["detect"].deliverer
deliverer.sleep = lambda seconds: None
deliverer.transport = accept
for number, title in enumerate(TITLES[:recorded + 1]):
    if number == recorded:
        # The event is held; the process dies before the record of that is written.
        deliverer.store.record_delivery = wait_to_be_killed
    app.services["cases"].create({"title": title, "severity": "high"}, actor="usr_root")
    casenotify.drain(app)               # the scheduler's job
raise SystemExit("the scenario %s did not reach its moment" % scenario)
