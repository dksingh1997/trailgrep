"""A process that holds alerts for delivery and is then killed. Not a test: the helper of
test_detect_digest_kill.py, which starts it, waits for the file `ready` and sends SIGKILL.

    python digest_kill_child.py <folder> <scenario>

The metadata store is `<folder>/meta.db`. Every request a destination accepted is one
line of `<folder>/sent.jsonl`, written and synced before the transport returns, so the
test can read what went out of a process that no longer exists.
"""

import json
import os
import sys
import time

from trailgrep.detect import Deliverer, StoreDetectionStore
from trailgrep.sinks import Response
from trailgrep.store import Store

# 2026-12-20T10:00:00Z
T0 = 1797760800.0
WINDOW = 60

folder, scenario = sys.argv[1], sys.argv[2]
clock = [T0]


def sink(name, **options):
    """A webhook destination; the address is not real and nothing is opened."""
    out = {"id": "snk_" + name, "name": name, "type": "webhook",
           "config": {"url": "https://hooks.example.test/" + name}}
    out.update(options)
    return out


def detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched", "tags": ["test"], "count": 1,
            "_time": "2026-12-20T10:00:00.000Z", "alert_id": "alert_%d" % number}


def ready():
    with open(os.path.join(folder, "ready"), "w") as out:
        out.write("ready\n")
        out.flush()
        os.fsync(out.fileno())


def wait_to_be_killed(*_arguments):
    ready()
    while True:
        time.sleep(1)


def accept(request):
    """The destination has the message: one synced line."""
    with open(os.path.join(folder, "sent.jsonl"), "a") as out:
        out.write(json.dumps({"url": request.url, "headers": dict(request.headers),
                              "body": json.loads(request.body.decode("utf-8"))}) + "\n")
        out.flush()
        os.fsync(out.fileno())


class Transport(object):
    """Accepts every request. `stall_at`: the number of the request during which the
    process is killed; `accepted` says whether the destination has that one."""

    def __init__(self, stall_at=0, accepted=False):
        self.calls = 0
        self.stall_at = stall_at
        self.accepted = accepted

    def __call__(self, request):
        self.calls += 1
        if self.calls == self.stall_at:
            if self.accepted:
                accept(request)
            wait_to_be_killed()
        accept(request)
        return Response(200, {}, b"ok")


def deliverer(sinks, transport):
    store = Store(os.path.join(folder, "meta.db"))
    detections = StoreDetectionStore(store)
    return detections, Deliverer(detections, sinks, transport=transport,
                                 sleep=lambda seconds: None, now=lambda: clock[0])


def held(detections, count):
    """Wait until `count` alerts have the record that says they are held."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        found = [r for r in detections.list_deliveries() if r["status"] in ("queued",
                                                                           "rate_limited")]
        if len(found) >= count:
            return
        time.sleep(0.02)
    raise SystemExit("the alerts were not held in time")


if scenario == "hold":                     # an open digest, the worker running
    detections, worker = deliverer([sink("one", digest_seconds=WINDOW)], Transport())
    worker.start()
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    held(detections, 3)
    wait_to_be_killed()

elif scenario == "hold-two":               # two destinations, each with an open digest
    sinks = [sink("one", digest_seconds=WINDOW), sink("two", digest_seconds=2 * WINDOW)]
    detections, worker = deliverer(sinks, Transport())
    worker.start()
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    held(detections, 6)
    wait_to_be_killed()

elif scenario in ("sending", "accepted", "recorded"):
    # The window is over and the digest goes out. `sending`: killed before the
    # destination has it. `accepted`: after, before the record. `recorded`: after both.
    transport = Transport(stall_at=0 if scenario == "recorded" else 1,
                          accepted=scenario == "accepted")
    detections, worker = deliverer([sink("one", digest_seconds=WINDOW)], transport)
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.drain()
    held(detections, 3)
    clock[0] = T0 + WINDOW + 1
    worker.flush()
    assert [r["status"] for r in detections.list_deliveries()].count("delivered") == 1
    wait_to_be_killed()

elif scenario == "queued":                 # accepted by `submit`, the worker never got to it
    detections, worker = deliverer([sink("one")], Transport())
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    wait_to_be_killed()

elif scenario == "queued-rule":            # as `queued`, and the rule names one destination
    rule = {"id": "rule-one", "name": "Rule one", "sinks": ["two"]}
    detections, worker = deliverer([sink("one"), sink("two")], Transport())
    for number in range(3):
        assert worker.submit(detection(number), rule, "alert_%d" % number)
    wait_to_be_killed()

elif scenario == "between-sinks":
    # Two alerts for a direct destination and one with a digest. The kill comes while
    # the second alert is sent to the first of them: it has accepted, nothing is recorded.
    sinks = [sink("one"), sink("two", digest_seconds=WINDOW)]
    detections, worker = deliverer(sinks, Transport(stall_at=2, accepted=True))
    for number in range(2):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.drain()
    raise SystemExit("the transport did not stall")

elif scenario in ("held", "held-recorded"):
    # Two alerts for a destination with a digest. The first is held and has its record.
    # `held`: the kill comes when the second is held and its record is not written.
    # `held-recorded`: when that record is written and the alert is still in the queue.
    detections, worker = deliverer([sink("one", digest_seconds=WINDOW)], Transport())
    for number in range(2):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.drain(limit=1)
    held(detections, 1)
    if scenario == "held":
        detections.record_delivery = wait_to_be_killed
    else:
        worker.journal.drop = wait_to_be_killed
    worker.drain()
    raise SystemExit("the second alert was not held")

elif scenario == "limited":
    # Three alerts for a destination that takes one a minute. The second is held back
    # and has its record; the kill comes when the third is held back and has none.
    detections, worker = deliverer([sink("one", rate_limit_per_minute=1)], Transport())
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.drain(limit=2)
    held(detections, 1)
    detections.record_delivery = wait_to_be_killed
    worker.drain()
    raise SystemExit("the third alert was not held back")

elif scenario == "summary":                # held back by a rate limit, for the summary
    detections, worker = deliverer([sink("one", rate_limit_per_minute=1)], Transport())
    for number in range(3):
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.drain()
    held(detections, 2)
    wait_to_be_killed()

else:
    raise SystemExit("unknown scenario %r" % scenario)
