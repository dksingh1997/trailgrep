"""A restore and the access it gives back, across processes.

What `trailgrep restore` does with the keys, users and sessions of a backup is done in
the copy of the store before the copy gets its place in the data directory
(`trailgrep.server.restoreaccess`). So nothing of it waits for a server: two server
processes that start on the restored directory together find it done, a restore that is
killed before the store has its place leaves the data directory as it was, a server
that is killed at its first start leaves nothing half done, and a backup that was
written by the release before this one is restored like any other.

Each test here starts processes of its own; none opens a socket.
"""

import json
import os
import signal

import pytest
from server_restorelib import (ADMIN_KEY, OPERATOR, PASSWORD, SECRET_KEY, Caller, Clock,
                               backup, ok, python_script, restore, start, waiting)
from trailgrep.server import backup as engine
from trailgrep.store.schema import MIGRATIONS

ANN = "ann@example.com"
PATIENCE = 120
#: The source of the release before this one: its store has one migration less.
OLD_SOURCE = os.environ.get("TRAILGREP_TEST_OLD_SOURCE", "")

SERVER = r"""
import json
import sys

from trailgrep.api import Request
from trailgrep.server import App, restored

data, admin, key, secret, ticks = sys.argv[1:6]
sys.stdout.write("ready\n")
sys.stdout.flush()
sys.stdin.readline()                    # every process starts on the same word
app = App({"data_dir": data}, log=lambda line: None,
          env={"TRAILGREP_SECRET_KEY": secret, "TRAILGREP_ADMIN_API_KEY": admin},
          auth_overrides={"password_iterations": 1000})


def send(who, url):
    return app.handle(Request.build("GET", url, headers={"authorization": "Bearer " + who},
                                    remote_ip="198.51.100.7"))


found = {"key": send(key, "/v1/me").status,
         "reasons": sorted(send(admin, "/v1/status").json_body()["reasons"]),
         "open": (restored.pending(app.store) or {}).get("open"),
         "sessions": app.store.count("sessions")}
for _ in range(int(ticks)):
    app.services["sysindex"].tick()
sys.stdout.write(json.dumps(found) + "\n")
sys.stdout.flush()
sys.stdin.readline()                    # and stays up until it is told, or killed
app.close()
"""

RESTORE = r"""
import sys

from trailgrep.server import backup

def stand(*args):
    sys.stdout.write("ready\n")
    sys.stdout.flush()
    sys.stdin.read()

backup._set_aside = stand               # the copy is ready; nothing has its place yet
backup.restore(sys.argv[1], sys.argv[2], force=True, by=sys.argv[3])
"""

OLD_RELEASE = r"""
import io
import json
import sys

from trailgrep.api import Request
from trailgrep.cli.main import main
from trailgrep.server import App

data, target, admin, secret, password = sys.argv[1:6]
env = {"TRAILGREP_SECRET_KEY": secret, "TRAILGREP_ADMIN_API_KEY": admin}


def serve():
    return App({"data_dir": data}, log=lambda line: None, env=dict(env),
               auth_overrides={"password_iterations": 1000})


def send(app, method, url, body=None):
    answer = app.handle(Request.build(method, url, json_body=body, remote_ip="198.51.100.7",
                                      headers={"authorization": "Bearer " + admin}))
    assert answer.status in (200, 201), (url, answer.status, answer.json_body())
    return answer.json_body()


app = serve()
user = send(app, "POST", "/v1/users", {"username": "ann@example.com", "password": password,
                                       "roles": ["admin"]})
made = send(app, "POST", "/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                          "roles": ["admin"]})
kept = send(app, "POST", "/v1/api-keys", {"name": "kept", "user_id": user["id"],
                                          "roles": ["admin"]})
app.close()
out, err = io.StringIO(), io.StringIO()
code = main(["--data-dir", data, "backup", target], env=dict(env), stdout=out, stderr=err,
            stdin=io.StringIO(""))
assert code == 0, err.getvalue()
app = serve()
send(app, "DELETE", "/v1/api-keys/" + made["id"])       # revoked after the backup
schema = app.store.schema_version()
app.close()
print(json.dumps({"id": made["id"], "key": made["key"], "kept": kept["key"],
                  "schema": schema}))
"""


def _workspace(tmp_path, clock):
    """A data directory whose nightly backup holds a key of `ann` that was revoked
    after the backup, and a session of hers. Returns `(data, key id, key)`."""
    data = tmp_path / "data"
    app = start(data, clock)
    root = Caller(app)
    user = ok(root.post("/v1/users", {"username": ANN, "password": PASSWORD,
                                      "roles": ["admin"]}))
    made = ok(root.post("/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                         "roles": ["admin"]}))
    from server_testlib import Client
    assert Client(app).login(ANN, PASSWORD).status == 200
    backup(data, tmp_path / "night.tar.gz")
    assert root.delete("/v1/api-keys/%s" % made["id"]).status == 200
    app.close()
    return data, made["id"], made["key"]


def _server(data, key, ticks=0):
    """A server process on `data` that waits for the word to start."""
    process = python_script(SERVER, str(data), ADMIN_KEY, key, SECRET_KEY, str(ticks),
                            wait=False)
    assert process.stdout.readline() == "ready\n", process.stderr.read()
    return process


def _go(process):
    process.stdin.write("go\n")
    process.stdin.flush()


def _said(process):
    line = process.stdout.readline()
    assert line, process.stderr.read()
    return json.loads(line)


def _end(*processes):
    for process in processes:
        if process.poll() is None:
            try:
                process.stdin.write("stop\n")
                process.stdin.flush()
                process.wait(PATIENCE)
            except (OSError, ValueError):
                process.kill()
                process.wait()
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()


def _kill(process):
    process.kill()                      # nothing of the process gets to tidy up
    process.wait(PATIENCE)
    for pipe in (process.stdin, process.stdout, process.stderr):
        pipe.close()
    assert process.returncode == -signal.SIGKILL


def test_two_servers_that_start_together_on_a_restored_directory_find_it_done(tmp_path):
    clock = Clock()
    data, key_id, key = _workspace(tmp_path, clock)
    restore(data, tmp_path / "night.tar.gz")
    first, second = _server(data, key, ticks=3), _server(data, key, ticks=3)
    try:
        _go(first)
        _go(second)
        answers = [_said(first), _said(second)]
    finally:
        _end(first, second)
    for answer in answers:
        assert answer["key"] == 401, answer
        assert answer["sessions"] == 0
        assert "restore.access" not in answer["reasons"]
        assert "credentials" not in answer["open"]

    app = start(data, clock)
    try:
        # One event of the restore and one of the removal: in the outbox still, or in
        # the audit log already, and never two of either.
        for action in ("workspace.restored", "api_key.delete"):
            left = [event for event in waiting(app, action)
                    if action == "workspace.restored" or event["actor"]["id"] == "restore"]
            assert len(left) <= 1, (action, left)
        assert Caller(app, key).get("/v1/me").status == 401
    finally:
        app.close()


def test_a_restore_killed_before_the_store_has_its_place_changes_nothing(tmp_path):
    clock = Clock()
    data, key_id, key = _workspace(tmp_path, clock)
    process = python_script(RESTORE, str(tmp_path / "night.tar.gz"), str(data), OPERATOR,
                            wait=False)
    assert process.stdout.readline() == "ready\n", process.stderr.read()
    _kill(process)

    # The store of the data directory is the one that was there: the key is revoked in
    # it, no restore is recorded in it and nothing waits.
    app = start(data, clock)
    try:
        assert Caller(app, key).get("/v1/me").status == 401
        assert waiting(app, "workspace.restored") == []
        assert "restore.access" not in ok(Caller(app).get("/v1/status"))["reasons"]
    finally:
        app.close()
    # The restore is run again and does all of it.
    said = restore(data, tmp_path / "night.tar.gz")
    assert "API key ci (%s) of %s: revoked since the backup; it stays revoked." % (
        key_id, ANN) in said
    app = start(data, clock)
    try:
        assert Caller(app, key).get("/v1/me").status == 401
        assert len(waiting(app, "workspace.restored")) == 1
    finally:
        app.close()


def test_a_server_killed_at_its_first_start_after_a_restore_leaves_nothing_undone(tmp_path):
    clock = Clock()
    data, key_id, key = _workspace(tmp_path, clock)
    restore(data, tmp_path / "night.tar.gz")
    process = _server(data, key)
    try:
        _go(process)
        assert _said(process)["key"] == 401
    finally:
        _kill(process)

    app = start(data, clock)
    try:
        assert Caller(app, key).get("/v1/me").status == 401
        assert app.store.count("sessions") == 0
        assert len(waiting(app, "workspace.restored")) == 1
        gone = [event for event in waiting(app, "api_key.delete")
                if event["actor"]["id"] == "restore"]
        assert len(gone) == 1 and gone[0]["resource"]["id"] == key_id
    finally:
        app.close()


def _old_source():
    """The `src` folder of the release before this one, which `TRAILGREP_TEST_OLD_SOURCE`
    names. The test is skipped where it is not set."""
    if not os.path.isfile(os.path.join(OLD_SOURCE, "trailgrep", "store", "schema.py")):
        pytest.skip("set TRAILGREP_TEST_OLD_SOURCE to the src folder of the release "
                    "before this one")
    return OLD_SOURCE


def test_a_backup_and_a_store_of_the_release_before_are_compared_like_any_other(tmp_path):
    """The backup was written by the release before this one, and the store that is in
    the data directory was last opened by it: neither has this release's schema, and
    neither holds a word about restores."""
    source, data, clock = _old_source(), tmp_path / "data", Clock()
    code, out, err = python_script(OLD_RELEASE, str(data), str(tmp_path / "night.tar.gz"),
                                   ADMIN_KEY, SECRET_KEY, PASSWORD, source=source)
    assert code == 0, err
    old = json.loads(out.strip().splitlines()[-1])
    newest = MIGRATIONS[-1].version
    assert old["schema"] < newest
    assert engine.read_manifest(str(tmp_path / "night.tar.gz"))["store_schema_version"] \
        == old["schema"]

    said = restore(data, tmp_path / "night.tar.gz")
    assert "API key ci (%s) of %s: revoked since the backup; it stays revoked." % (
        old["id"], ANN) in said
    app = start(data, clock)
    try:
        assert app.store.schema_version() == newest
        assert Caller(app, old["key"]).get("/v1/me").status == 401
        assert Caller(app, old["kept"]).get("/v1/me").status == 200
        assert len(waiting(app, "workspace.restored")) == 1
        assert "restore.access" not in ok(Caller(app).get("/v1/status"))["reasons"]
    finally:
        app.close()
