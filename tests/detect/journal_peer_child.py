"""A process that delivers, or only accepts, next to the process of a test. Not a test:
the helper of test_detect_journal_look.py and test_detect_journal_claims.py.

    python journal_peer_child.py <folder> <scenario> <name> [numbers...]

    holder          runs the delivery worker, as the process with the worker lease does,
                    until the file `stop-<name>` is there; then it stops and ends
    holder-digest   the same, and its destination has a digest with a window that
                    does not end by itself: the stop sends it
    acceptor        accepts the alerts with the given numbers and ends: no worker
    racer           waits for the file `go`, then sends what the journal holds, a few
                    alerts at a time, until the file `done` is there
    racer-digest    the same, and its destination has a digest, which it sends at once

The metadata store is `<folder>/meta.db`, the clock is the real one, as it is between two
real processes. Every request a destination accepted from this process is one line of
`<folder>/sent-<name>.jsonl`, written and synced before the transport returns.
`ready-<name>` says that the process is at work.
"""

import json
import os
import sys
import time

from trailgrep.detect import Deliverer, StoreDetectionStore
from trailgrep.sinks import Response
from trailgrep.store import Store

LIFE_SECONDS = 120
#: A digest window that does not end while a test runs.
DIGEST_SECONDS = 3600
#: How many alerts a racer takes from the journal at a time, so that two get some each.
RACER_QUEUE = 3

folder, scenario, name = sys.argv[1], sys.argv[2], sys.argv[3]
numbers = [int(number) for number in sys.argv[4:]]


def sink(label, **options):
    """A webhook destination; the address is not real and nothing is opened."""
    out = {"id": "snk_" + label, "name": label, "type": "webhook",
           "config": {"url": "https://hooks.example.test/" + label}}
    out.update(options)
    return out


def detection(number):
    return {"detection_id": "det_%04d" % number, "rule_id": "rule-one", "rule_name": "Rule one",
            "severity": "medium", "title": "Rule one matched", "tags": ["test"], "count": 1,
            "_time": "2026-12-20T10:00:00.000Z", "alert_id": "alert_%d" % number}


def here(label):
    return os.path.join(folder, label)


def mark(label):
    with open(here(label), "w") as out:
        out.write("%d\n" % os.getpid())
        out.flush()
        os.fsync(out.fileno())


def transport(request):
    """The destination has the message: one synced line."""
    with open(here("sent-%s.jsonl" % name), "a") as out:
        out.write(json.dumps({"url": request.url, "headers": dict(request.headers),
                              "body": json.loads(request.body.decode("utf-8"))}) + "\n")
        out.flush()
        os.fsync(out.fileno())
    return Response(200, {}, b"ok")


def deliverer(sinks, **options):
    detections = StoreDetectionStore(Store(here("meta.db")))
    return Deliverer(detections, sinks, transport=transport, sleep=lambda seconds: None,
                     **options)


def wait_for(label):
    deadline = time.monotonic() + LIFE_SECONDS
    while not os.path.exists(here(label)):
        if time.monotonic() > deadline:
            raise SystemExit("nobody wrote %s in %d seconds" % (label, LIFE_SECONDS))
        time.sleep(0.01)


if scenario in ("holder", "holder-digest"):
    options = {"digest_seconds": DIGEST_SECONDS} if scenario == "holder-digest" else {}
    worker = deliverer([sink("one", **options)])
    for number in numbers:              # what it holds itself before anyone else accepts
        assert worker.submit(detection(number), None, "alert_%d" % number)
    worker.start()
    mark("ready-" + name)
    wait_for("stop-" + name)
    worker.stop()
    mark("stopped-" + name)

elif scenario == "acceptor":
    worker = deliverer([sink("one")])
    for number in numbers:
        assert worker.submit(detection(number), None, "alert_%d" % number)
    print("accepted %d" % len(numbers))

elif scenario in ("racer", "racer-digest"):
    worker = deliverer([sink("one", digest_seconds=DIGEST_SECONDS)]
                       if scenario == "racer-digest" else [sink("one")],
                       max_queue=RACER_QUEUE)
    mark("ready-" + name)
    wait_for("go")
    deadline = time.monotonic() + LIFE_SECONDS
    while not os.path.exists(here("done")) and time.monotonic() < deadline:
        worker.drain()
        worker.flush(force=True)
        time.sleep(0.005)

else:
    raise SystemExit("unknown scenario %r" % scenario)
