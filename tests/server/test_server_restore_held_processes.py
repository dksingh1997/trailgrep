"""The hold on the credentials of a backup, across processes.

After `trailgrep restore` into a data directory without a store, the keys and users of
the backup are held until an administrator releases them
(`test_server_restore_held.py`). The hold and its release are in the store, written by
the restore into the copy before the copy gets its place, and asked of the store at
every use. So two server processes on one data directory refuse the same credentials
and let them in at the same moment, without a restart; a restore that is killed before
the store has its place leaves no store at all, and never one without the hold; a
server that is killed at its first start changes nothing of it; and a store that the
release before this one restored, or a backup that it wrote, is held when this release
gets to it.

Each test here starts processes of its own; none opens a socket.
"""

import json
import os
import signal

import pytest
from server_restorelib import (ADMIN_KEY, OPERATOR, PASSWORD, SECRET_KEY, Caller, Clock,
                               backup, cli, ok, python_script, restore, start, status_of,
                               waiting)
from server_testlib import Client
from trailgrep.store.schema import MIGRATIONS

ANN = "ann@example.com"
HELD = "credentials_held"
PATIENCE = 120
#: The source of the release before this one, which knows no hold.
OLD_SOURCE = os.environ.get("TRAILGREP_TEST_OLD_SOURCE", "")

#: A server that answers questions on its input, one line each, until it is told to
#: stop: `ask` (what the key of the test and the key of the environment are answered),
#: `release` (the key of the environment acknowledges the restore).
SERVER = r"""
import json
import sys

from trailgrep.api import Request
from trailgrep.server import App

data, admin, key, secret = sys.argv[1:5]
app = App({"data_dir": data}, log=lambda line: None,
          env={"TRAILGREP_SECRET_KEY": secret, "TRAILGREP_ADMIN_API_KEY": admin},
          auth_overrides={"password_iterations": 1000})


def send(who, method, url, body=None):
    answer = app.handle(Request.build(
        method, url, json_body=body, headers={"authorization": "Bearer " + who},
        remote_ip="198.51.100.7"))
    return answer.status, answer.json_body() or {}


def say(found):
    sys.stdout.write(json.dumps(found) + "\n")
    sys.stdout.flush()


say("ready")
for line in sys.stdin:
    word = line.strip()
    if word == "ask":
        status, body = send(key, "GET", "/v1/me")
        say({"key": status, "code": (body.get("error") or {}).get("code"),
             "admin": send(admin, "GET", "/v1/me")[0],
             "reasons": sorted(send(admin, "GET", "/v1/status")[1].get("reasons") or {})})
    elif word == "release":
        status, body = send(admin, "POST", "/v1/admin/restore/acknowledge", {})
        say({"status": status, "acknowledged": body.get("acknowledged"),
             "released": (body.get("restore") or {}).get("released")})
    else:
        break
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
backup.restore(sys.argv[1], sys.argv[2], by=sys.argv[3])
"""

#: What the release before this one is asked to do: a workspace with `ann`, her key and
#: a nightly backup, written by it; with `restore`, also its own restore of that backup
#: into the empty folder `new`, which it leaves waiting for an acknowledgement.
OLD_RELEASE = r"""
import io
import json
import sys

from trailgrep.api import Request
from trailgrep.cli.main import main
from trailgrep.server import App

data, new, target, admin, secret, password, restore = sys.argv[1:8]
env = {"TRAILGREP_SECRET_KEY": secret, "TRAILGREP_ADMIN_API_KEY": admin,
       "USER": "operator@example.com"}


def serve(folder):
    return App({"data_dir": folder}, log=lambda line: None, env=dict(env),
               auth_overrides={"password_iterations": 1000})


def send(app, who, method, url, body=None):
    return app.handle(Request.build(method, url, json_body=body, remote_ip="198.51.100.7",
                                    headers={"authorization": "Bearer " + who}))


def command(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), env=dict(env), stdout=out, stderr=err, stdin=io.StringIO(""))
    assert code == 0, err.getvalue()


app = serve(data)
user = send(app, admin, "POST", "/v1/users", {
    "username": "ann@example.com", "password": password, "roles": ["admin"]}).json_body()
made = send(app, admin, "POST", "/v1/api-keys", {
    "name": "ci", "user_id": user["id"], "roles": ["admin"]}).json_body()
schema = app.store.schema_version()
app.close()
command("--data-dir", data, "backup", target)
found = {"id": made["id"], "key": made["key"], "schema": schema}
if restore == "restore":
    command("--data-dir", new, "restore", target)
    app = serve(new)
    # What the release before did while it waited: the key of the backup was let in.
    found["answered"] = send(app, made["key"], "GET", "/v1/me").status
    app.close()
print(json.dumps(found))
"""


def _workspace(tmp_path, clock):
    """A data directory with `ann`, her key and her password, and a nightly backup of
    it. Returns the key."""
    app = start(tmp_path / "data", clock)
    try:
        root = Caller(app)
        user = ok(root.post("/v1/users", {"username": ANN, "password": PASSWORD,
                                          "roles": ["admin"]}))
        made = ok(root.post("/v1/api-keys", {"name": "ci", "user_id": user["id"],
                                             "roles": ["admin"]}))
        backup(tmp_path / "data", tmp_path / "night.tar.gz")
    finally:
        app.close()
    return made["key"]


def _server(data, key):
    """A server process on `data` that has started and waits for a question."""
    process = python_script(SERVER, str(data), ADMIN_KEY, key, SECRET_KEY, wait=False)
    assert _said(process) == "ready"
    return process


def _asked(process, word):
    process.stdin.write(word + "\n")
    process.stdin.flush()
    return _said(process)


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


def test_two_servers_on_one_data_directory_hold_and_release_together(tmp_path):
    clock = Clock()
    key = _workspace(tmp_path, clock)
    new = tmp_path / "new"
    restore(new, tmp_path / "night.tar.gz", force=False)
    first, second = _server(new, key), _server(new, key)
    try:
        for process in (first, second):
            answer = _asked(process, "ask")
            assert (answer["key"], answer["code"], answer["admin"]) == (401, HELD, 200)
            assert "restore.access" in answer["reasons"]
        # One of them is told to release: the other lets the key in at its next request.
        done = _asked(first, "release")
        assert done == {"status": 200, "acknowledged": True,
                        "released": {"api_keys": 1, "users": 2}}
        for process in (second, first):
            answer = _asked(process, "ask")
            assert (answer["key"], answer["admin"]) == (200, 200), answer
            assert "restore.access" not in answer["reasons"]
        # And of two who release, one did.
        again = _asked(second, "release")
        assert again["status"] == 200 and again["acknowledged"] is False
    finally:
        _end(first, second)

    app = start(new, clock)
    try:
        assert len(waiting(app, "workspace.restore_acknowledged")) <= 1
        assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()


def test_a_release_on_the_machine_reaches_a_server_that_runs(tmp_path):
    """`trailgrep admin acknowledge-restore` is a process of its own beside the server."""
    clock = Clock()
    key = _workspace(tmp_path, clock)
    new = tmp_path / "new"
    restore(new, tmp_path / "night.tar.gz", force=False)
    server = _server(new, key)
    try:
        assert _asked(server, "ask")["code"] == HELD
        code, out, err = cli("--data-dir", str(new), "admin", "acknowledge-restore")
        assert code == 0 and "Released, and no longer held: 1 API key and 2 users." in out, err
        answer = _asked(server, "ask")
        assert answer["key"] == 200 and "restore.access" not in answer["reasons"]
    finally:
        _end(server)


def test_a_restore_killed_before_the_store_has_its_place_leaves_no_store_without_the_hold(
        tmp_path):
    clock = Clock()
    key = _workspace(tmp_path, clock)
    new = tmp_path / "new"
    process = python_script(RESTORE, str(tmp_path / "night.tar.gz"), str(new), OPERATOR,
                            wait=False)
    assert process.stdout.readline() == "ready\n", process.stderr.read()
    _kill(process)
    # The hold was written into the copy; the copy never got its place.
    assert not (new / "trailgrep.db").exists()

    # The restore is run again and does all of it. What the killed one left is its work
    # folder, which is no store to compare with: --force, and the hold as before.
    said = restore(new, tmp_path / "night.tar.gz")
    assert "The data directory held no store, so nothing says what was revoked or " \
           "removed since then. The keys and users of the backup are held" in said
    app = start(new, clock)
    try:
        assert Caller(app, key).get("/v1/me").json_body()["error"]["code"] == HELD
        assert len(waiting(app, "workspace.restored")) == 1
    finally:
        app.close()


def test_a_server_killed_at_its_first_start_after_the_restore_leaves_the_hold(tmp_path):
    clock = Clock()
    key = _workspace(tmp_path, clock)
    new = tmp_path / "new"
    restore(new, tmp_path / "night.tar.gz", force=False)
    process = _server(new, key)
    try:
        assert _asked(process, "ask")["code"] == HELD
    finally:
        _kill(process)

    app = start(new, clock)
    try:
        assert Caller(app, key).get("/v1/me").json_body()["error"]["code"] == HELD
        assert Client(app).login(ANN, PASSWORD).json_body()["error"]["code"] == HELD
        assert status_of(Caller(app))["status"] == "degraded"
        ok(Caller(app).post("/v1/admin/restore/acknowledge", {}))
        assert Caller(app, key).get("/v1/me").status == 200
    finally:
        app.close()


def _old_release(tmp_path, restores):
    """Let the release before this one, which `TRAILGREP_TEST_OLD_SOURCE` names, make
    the workspace and its backup, and with `restores` restore it into `new` too. The
    test is skipped where the variable is not set. Returns what it said."""
    if not os.path.isfile(os.path.join(OLD_SOURCE, "trailgrep", "store", "schema.py")):
        pytest.skip("set TRAILGREP_TEST_OLD_SOURCE to the src folder of the release "
                    "before this one")
    code, out, err = python_script(
        OLD_RELEASE, str(tmp_path / "data"), str(tmp_path / "new"),
        str(tmp_path / "night.tar.gz"), ADMIN_KEY, SECRET_KEY, PASSWORD,
        "restore" if restores else "backup", source=OLD_SOURCE)
    assert code == 0, err
    return json.loads(out.strip().splitlines()[-1])


def test_a_store_the_release_before_restored_is_held_when_this_release_starts_on_it(
        tmp_path):
    """The upgrade. The release before restored the backup on the new machine and let
    its credentials in while it waited; nobody acknowledged. This release is installed
    and started on that data directory."""
    clock = Clock()
    old = _old_release(tmp_path, restores=True)
    assert old["answered"] == 200               # what the release before did
    app = start(tmp_path / "new", clock)
    try:
        root = Caller(app)
        assert app.store.schema_version() == MIGRATIONS[-1].version
        assert Caller(app, old["key"]).get("/v1/me").json_body()["error"]["code"] == HELD
        assert Client(app).login(ANN, PASSWORD).json_body()["error"]["code"] == HELD
        assert "are held" in status_of(root)["reasons"]["restore.access"]
        done = ok(root.post("/v1/admin/restore/acknowledge", {}))
        assert done["restore"]["released"] == {"api_keys": 1, "users": 2}
        assert Caller(app, old["key"]).get("/v1/me").status == 200
    finally:
        app.close()


def test_a_backup_the_release_before_wrote_is_held_when_this_release_restores_it(tmp_path):
    clock = Clock()
    old = _old_release(tmp_path, restores=False)
    said = restore(tmp_path / "new", tmp_path / "night.tar.gz", force=False)
    assert "The keys and users of the backup are held" in said
    app = start(tmp_path / "new", clock)
    try:
        assert Caller(app, old["key"]).get("/v1/me").json_body()["error"]["code"] == HELD
        ok(Caller(app).post("/v1/admin/restore/acknowledge", {}))
        assert Caller(app, old["key"]).get("/v1/me").status == 200
    finally:
        app.close()
