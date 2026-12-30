"""Two server processes that start together on one empty data directory, both with
`TRAILGREP_ADMIN_API_KEY` (a server and a worker of one install, say).

`Auth.bootstrap` looks whether the key exists and, if not, creates the `admin` service
account and the key. Both processes can look before either has written. The one whose
turn to write comes second must find the key the first one made and do nothing, not
fail on it.

A "process" is what a process has of its own: a `Store` on the shared database file and
an `Auth` on it. One test starts a real second process inside the gap."""

import os
import subprocess
import sys
import threading

import auth_flowlib as flow

import trailgrep
from trailgrep.auth import Auth
from trailgrep.auth.apikeys import key_hash
from trailgrep.store import Store
from trailgrep.store import store as store_module

WAIT = 30
KEY = "tgk_" + "0f" * 16                      # the documented shape; not a real key
OTHER_KEY = "tgk_" + "1e" * 16
SECRET = "test-only-secret-key-0123456789abcdef"
FAST = {"password_iterations": 1000}

BOOTSTRAP = """
import sys
from trailgrep.auth import Auth
from trailgrep.store import Store
env = {"TRAILGREP_ADMIN_API_KEY": sys.argv[2], "TRAILGREP_SECRET_KEY": sys.argv[3]}
with Store(sys.argv[1], env=env) as store:
    made = Auth(store, {"password_iterations": 1000}).bootstrap(env)
print("created the key" if made is not None else "found the key")
"""


def environment(key=KEY):
    return {"TRAILGREP_ADMIN_API_KEY": key, "TRAILGREP_SECRET_KEY": SECRET}


def first_look_together(monkeypatch, parties=2):
    """Hold every thread at its first look for an API key that is not there, until
    `parties` of them stand at that place: each has then seen that there is no key."""
    real = Store.get_by_unique
    looked = threading.Barrier(parties)
    waited = threading.local()

    def get_by_unique(self, kind, value, private=False):
        found = real(self, kind, value, private)
        if kind == "api_keys" and found is None and not getattr(waited, "once", False):
            waited.once = True
            looked.wait(WAIT)
        return found

    monkeypatch.setattr(store_module.Store, "get_by_unique", get_by_unique)


def what_is_stored(path):
    with Store(path, env=environment()) as store:
        keys = store.list_all("api_keys")
        admins = [user for user in store.list_all("users")
                  if user.body.get("username") == "admin"]
        return keys, admins


def test_two_processes_starting_together_both_come_up_with_the_admin_key(
        tmp_path, monkeypatch):
    path = str(tmp_path / "data" / "trailgrep.db")
    Store(path, env=environment()).close()     # the schema is there before either starts
    first_look_together(monkeypatch)
    outcome = {}

    def process(name):
        try:
            with Store(path, env=environment()) as store:
                made = Auth(store, FAST).bootstrap(environment())
            outcome[name] = "created the key" if made is not None else "found the key"
        except Exception as err:  # noqa: BLE001 - what the start of the process dies of
            outcome[name] = "%s: %s" % (type(err).__name__, err)

    threads = [threading.Thread(target=process, args=(name,)) for name in ("server", "worker")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    assert not any(thread.is_alive() for thread in threads)

    assert sorted(outcome.values()) == ["created the key", "found the key"], outcome
    keys, admins = what_is_stored(path)
    assert len(keys) == 1 and len(admins) == 1
    assert keys[0].body["user_id"] == admins[0].id and admins[0].body["roles"] == ["admin"]


def test_a_real_second_process_makes_the_key_between_the_look_and_the_write(tmp_path):
    """This process has looked and found no key. Before its turn to write comes, another
    process starts on the same data directory and runs its whole bootstrap."""
    path = str(tmp_path / "data" / "trailgrep.db")
    source = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
    told = {}

    with Store(path, env=environment()) as store:
        real = store.get_by_unique

        def get_by_unique(kind, value, private=False):
            found = real(kind, value, private)
            if kind == "api_keys" and found is None and not told:
                done = subprocess.run(
                    [sys.executable, "-B", "-c", BOOTSTRAP, path, KEY, SECRET],
                    env=dict(os.environ, PYTHONPATH=source, PYTHONDONTWRITEBYTECODE="1"),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
                told["other"] = done.stdout.decode("utf-8").strip() or \
                    done.stderr.decode("utf-8", "replace")
            return found

        store.get_by_unique = get_by_unique
        made = Auth(store, FAST).bootstrap(environment())

    assert told["other"] == "created the key"
    assert made is None                        # this one found it and did nothing
    keys, admins = what_is_stored(path)
    assert len(keys) == 1 and len(admins) == 1


def test_two_servers_built_at_the_same_moment_both_start(tmp_path, monkeypatch):
    """The same through `App`, which runs the bootstrap when it is built: neither
    server fails to start, and both accept the key."""
    first_look_together(monkeypatch)
    apps, failed = {}, {}

    def build(name):
        try:
            apps[name] = flow.make_app(tmp_path, env=environment())
        except Exception as err:  # noqa: BLE001 - what the start of the server dies of
            failed[name] = "%s: %s" % (type(err).__name__, err)

    threads = [threading.Thread(target=build, args=(name,)) for name in ("server", "worker")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    try:
        assert not any(thread.is_alive() for thread in threads)
        assert failed == {} and sorted(apps) == ["server", "worker"]
        for app in apps.values():
            me = flow.Client(app, key=KEY).get("/v1/me")
            assert me.status == 200 and me.json_body()["user"]["username"] == "admin"
        assert len(apps["server"].store.list_all("api_keys")) == 1
    finally:
        for app in apps.values():
            app.close()


def test_two_processes_with_different_keys_each_get_theirs(tmp_path, monkeypatch):
    """Not the same key in both (a mistake in the deployment, or a key being replaced):
    one `admin` account, and each key works."""
    path = str(tmp_path / "data" / "trailgrep.db")
    Store(path, env=environment()).close()
    first_look_together(monkeypatch)
    outcome = {}

    def process(key):
        try:
            with Store(path, env=environment(key)) as store:
                outcome[key] = Auth(store, FAST).bootstrap(environment(key)) is not None
        except Exception as err:  # noqa: BLE001
            outcome[key] = "%s: %s" % (type(err).__name__, err)

    threads = [threading.Thread(target=process, args=(key,)) for key in (KEY, OTHER_KEY)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    assert not any(thread.is_alive() for thread in threads)

    assert outcome == {KEY: True, OTHER_KEY: True}
    keys, admins = what_is_stored(path)
    assert len(admins) == 1 and len(keys) == 2
    with Store(path, env=environment()) as store:
        for key in (KEY, OTHER_KEY):
            assert store.get_by_unique("api_keys", key_hash(key)) is not None
