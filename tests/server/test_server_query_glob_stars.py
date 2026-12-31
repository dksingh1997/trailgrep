"""A wildcard filter with many stars is answered, over the server and the in-memory engine.

`msg:*w*w*w*w*w*z` is a glob of 16 characters, not a regular expression the caller wrote.
The row matcher and the in-memory engine each turned it into one regular expression with
`.*` for every star, and `re` tried every way to place the letters before it said no: for a
word of n such letters and k stars n**k steps, under no deadline and with no other thread
of the server running, so not `/healthz` either. Both now match the glob piece by piece.

The search with five stars runs in a process of its own with a generous limit: a matcher
that goes back over the text would not end it, and must not hold the whole test run.
"""
import json
import os
import subprocess
import sys

from server_testlib import PASSWORD, SECRET_KEY, Client, Clock

from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App

SLOW_LIMIT_SECONDS = 300
QUERIES = ("msg:%s", "msg=%s", "%s")

SLOW = r"""
import json
import sys

sys.path.insert(0, sys.argv[2])
import test_server_query_glob_stars as here

print(json.dumps(here.counts(sys.argv[1], sys.argv[3], 200, 15)))
"""


def counts(data_dir, glob, letters, words):
    """How many of two events each query finds: one event of `words` words of `letters`
    times the letter w, and one that holds a further such word with a z at its end."""
    engine = FakeEngine()
    text = " ".join(["w" * letters] * words)
    engine.add("main", [
        {"_time": "2026-12-24T09:00:00Z", "msg": text},
        {"_time": "2026-12-24T09:00:01Z", "msg": text + " " + "w" * letters + "z"},
    ])
    app = App({"data_dir": data_dir}, clock=Clock(), log=[].append, engine=engine,
              auth_overrides={"password_iterations": 1000},
              env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    try:
        assert Client(app).setup().status in (200, 201)
        app.auth.create_user("ana@example.com", PASSWORD, roles=["analyst"])
        caller = Client(app)
        assert caller.login("ana@example.com").status == 200
        out = []
        for query in QUERIES:
            response = caller.post("/v1/query", {"query": query % glob, "start": "all"})
            assert response.status == 200, response.status
            body = response.body
            if not isinstance(body, (bytes, bytearray)):
                body = b"".join(body)
            out.append(json.loads(bytes(body).decode("utf-8"))["meta"]["matched"])
        return out
    finally:
        app.close()


def test_control_two_stars_find_the_event_that_ends_in_z(tmp_path):
    assert counts(str(tmp_path / "data"), "*w*w*z", 200, 15) == [1, 1, 1]


def test_five_stars_find_the_same_event(tmp_path):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
    done = subprocess.run(
        [sys.executable, "-c", SLOW, str(tmp_path / "data"),
         os.path.dirname(os.path.abspath(__file__)), "*w*w*w*w*w*z"],
        env=env, timeout=SLOW_LIMIT_SECONDS, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert json.loads(done.stdout.decode("utf-8").splitlines()[-1]) == [1, 1, 1]
