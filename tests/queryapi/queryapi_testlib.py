"""Shared values for the query API tests: a fixed clock and a small synthetic corpus in
which every count is known."""

import calendar
import time

#: 2026-12-24T12:00:00Z
NOW = calendar.timegm((2026, 12, 24, 12, 0, 0))

USERS = ["alice", "bob", "carol"]
ACTIONS = ["ConsoleLogin", "AssumeRole", "GetObject", "PutObject", "CreateAccessKey"]


def stamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def make_events(count=120, step=60, index_tag="prod"):
    """`count` events, one every `step` seconds going back from one second before NOW.
    Event 0 is the newest. Values cycle, so every count below is known exactly."""
    events = []
    for number in range(count):
        event = {
            "_time": stamp(NOW - 1 - number * step),
            "_id": "%s-%04d" % (index_tag, number),
            "_type": "aws:cloudtrail",
            "eventName": ACTIONS[number % len(ACTIONS)],
            "userIdentity": {"userName": USERS[number % len(USERS)],
                             "arn": "arn:aws:iam::111122223333:user/%s" % USERS[number % len(USERS)]},
            "sourceIPAddress": "198.51.100.%d" % (number % 4 + 1),
            "status": 200 if number % 10 else 500,
            "bytes": number * 10,
        }
        if number % 2 == 0:
            event["errorCode"] = "AccessDenied"
        events.append(event)
    return events


class Clock(object):
    def __init__(self, now=NOW):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def data(response):
    """The JSON body of a response."""
    import json
    return json.loads(body_text(response))


def body_text(response):
    """The body of a response as text; a streamed body is read to its end."""
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return bytes(body).decode("utf-8")


def header(response, name):
    for key, value in response.headers:
        if key.lower() == name.lower():
            return value
    return None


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
