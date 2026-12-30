"""What the tests of the demo's removal against a legal hold share: a demo that is there
in a moment, and requests that are sent on a thread and can be made to stand still.

`load_light` leaves what a load of the demo leaves for its removal to act on, without
the minute of writing and ingesting logs: the four indexes, their records, the storage
account, the index rules and the connections are made by the demo's own `connect`, and
the two settings that say what was made are written by the demo's own `_save`. Only the
events are put there by hand, a few in each index.
"""

import inspect
import json
import threading

from trailgrep.demo import content, logs, workspace

NOW = 1797775200.0          # 2026-12-20T14:00:00Z
NAMES = [name for name, _, _, _ in workspace.INDEXES]
EVENTS = 3                  # in each index
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
#: How long the second request is given to answer while the first stands still. It must
#: not answer at all; without the gate it answers in a few milliseconds.
EARLY = 0.5
PATIENCE = 60
KINDS = ("indexes", "index_records", "storage_accounts", "index_rules", "connections",
         "rule_packs", "saved_queries", "dashboards", "sinks", "users", "cases", "entities")


def events(name):
    return [{"_time": "2026-12-20T13:%02d:00Z" % number, "_id": "%s-%04d" % (name, number),
             "_type": "aws:cloudtrail", "eventName": "GetObject"} for number in range(EVENTS)]


def load_light(app, root):
    """Put the light demo into `app` (see the module text). `root` is where its log
    files would be. Returns what was made, as the demo wrote it down."""
    created = {kind: [] for kind in KINDS}
    made = {"prefixes": {source: source.replace(":", "-") + "/" for source in logs.SOURCES}}
    content.connect(app, made, str(root), created, NOW)
    for name in created["indexes"]:
        app.engine.ingest(name, events(name))
    workspace._save(app.store, "ready",
                    {"days": 1, "events": EVENTS * len(NAMES), "now": NOW, "seed": 1,
                     "root": str(root)},
                    created, {"rules": [], "detections": [], "alerts": []},
                    {"line": "A light demo for the tests of its removal."})
    return created


def data(response):
    """The JSON body of a response."""
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return json.loads(body.decode("utf-8"))


def error(response):
    return data(response)["error"]


class Killed(BaseException):
    """The thread is gone: nothing after this line of the request runs."""


class Step(object):
    """A method that stands still, the first time it is called, until it is told to go
    on. `target` is a class (every object of it is slowed) or one object."""

    def __init__(self, monkeypatch, target, name, raising=True):
        self.entered, self.leave = threading.Event(), threading.Event()
        self.calls = 0
        real = getattr(target, name, None)
        step = self

        def wait():
            step.calls += 1
            if step.calls == 1:
                step.entered.set()
                assert step.leave.wait(PATIENCE)

        if inspect.isclass(target):
            def slow(thing, *args, **kwargs):
                wait()
                return real(thing, *args, **kwargs) if real is not None else 0
        else:
            def slow(*args, **kwargs):
                wait()
                return real(*args, **kwargs)

        monkeypatch.setattr(target, name, slow, raising=raising)


class Sent(object):
    """A request sent on a thread of its own."""

    def __init__(self, api, method, url, body=None):
        self.response = None
        self.error = None

        def run():
            try:
                self.response = api(method, url, body)
            except BaseException as err:  # noqa: BLE001 - kept for the test to look at
                self.error = err

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def answered_within(self, seconds):
        self.thread.join(seconds)
        return not self.thread.is_alive()

    def done(self):
        self.thread.join(PATIENCE)
        assert not self.thread.is_alive(), "the request never came back"
        assert self.error is None, self.error
        return self.response
