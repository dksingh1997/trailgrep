"""Shared values for the lifecycle tests: a fixed clock and a small synthetic corpus in
which every count is known."""

import calendar
import json
import time

#: 2026-12-24T12:00:00Z
NOW = calendar.timegm((2026, 12, 24, 12, 0, 0))
USERS = ["alice", "bob", "carol"]


def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def make_events(count=30, step=60, tag="main", newest=NOW - 1):
    """`count` events, one every `step` seconds going back from `newest`. Event 0 is the
    newest. A third each belong to alice, bob and carol."""
    events = []
    for number in range(count):
        user = USERS[number % len(USERS)]
        events.append({
            "_time": stamp(newest - number * step),
            "_id": "%s-%04d" % (tag, number),
            "_type": "aws:cloudtrail",
            "eventName": "ConsoleLogin" if number % 2 else "GetObject",
            "user": {"name": user, "email": "%s@example.com" % user},
            "sourceIPAddress": "198.51.100.%d" % (number % 4 + 1),
            "status": 200 if number % 10 else 500,
        })
    return events


def lose_index(engine, name):
    """The engine loses an index behind the server's back, as a storage does that was
    emptied or replaced: the index goes with everything that is kept with it, the mark
    of a legal hold too. (Asked to delete an index that carries that mark, the built-in
    engine refuses.)"""
    unmark = getattr(engine, "set_legal_hold", None)
    if callable(unmark):
        unmark(name, None)
    engine.delete_index(name)


class Clock(object):
    def __init__(self, now=NOW):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def data(response):
    """The JSON body of a response."""
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return json.loads(body.decode("utf-8"))


def store_audit(app, action=None):
    """The audit events the store wrote for its own changes since the last call, oldest
    first. They carry `changed`, `before` and `after`; on the server they are the same
    log as what handlers record with `app.audit`."""
    events = app.store.drain_audit(10000)
    app.store.ack_audit([event["id"] for event in events])
    return [event for event in events if action is None or event["action"] == action]


def error(response):
    return data(response)["error"]


# --------------------------------------------------------------------------- live tests

LIVE_CHILD = "TRAILGREP_LIVE_CHILD"


def in_live_child():
    """True in the process `run_under_own_prefix` starts."""
    import os
    return os.environ.get(LIVE_CHILD) == "1"


def run_under_own_prefix(test_file):
    """Run the integration tests of `test_file` in a child process whose engine index
    prefix is random, so that they never touch the indexes of another deployment on the
    same node (its `_audit`, `_usage` and `_detections` too). The prefix is read when
    `trailgrep.engine` is imported, so it has to be in the environment before the process
    starts; a hook in a conftest would depend on what was imported first and would
    change the prefix of the unit tests as well. Returns the prefix. Fails with the
    child's output when a test in it fails. Indexes the child left under its prefix are
    removed, and nothing else."""
    import os
    import secrets
    import subprocess
    import sys
    prefix = "it%s-" % secrets.token_hex(4)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(test_file))))
    env = dict(os.environ, TRAILGREP_ENGINE_INDEX_PREFIX=prefix)
    env[LIVE_CHILD] = "1"
    try:
        done = subprocess.run(
            [sys.executable, "-m", "pytest", os.path.abspath(test_file), "-m", "integration",
             "-p", "no:cacheprovider", "-o", "addopts=", "-q", "-s",
             "-k", "not under_an_engine_prefix_of_their_own"],
            cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=900)
    finally:
        if os.environ.get("TRAILGREP_LIVE_DRY_RUN") != "1":
            sweep = ("from trailgrep.engine import INDEX_PREFIX, open_engine\n"
                     "engine = open_engine()\n"
                     "assert INDEX_PREFIX == %r\n"
                     "for name in engine.list_indexes():\n"
                     "    engine.delete_index(name)\n"
                     "    print('removed a leftover index: ' + INDEX_PREFIX + name)\n" % prefix)
            swept = subprocess.run(
                [sys.executable, "-c", sweep], cwd=root, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, universal_newlines=True, timeout=120,
                env=dict(env, PYTHONPATH=os.path.join(root, "src")))
            print(swept.stdout.strip())
    print("engine index prefix of this run: %s" % prefix)
    print(done.stdout)
    assert done.returncode == 0, "the live tests failed under the prefix %s:\n%s" % (
        prefix, done.stdout[-6000:])
    assert " passed" in done.stdout and " skipped" not in done.stdout.splitlines()[-1], \
        done.stdout[-2000:]
    return prefix
