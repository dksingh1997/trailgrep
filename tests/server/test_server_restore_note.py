"""The note a restore leaves in the store it restored (`trailgrep.server.restored`).

A restored store is older than the events, the keys and the buffers around it. The parts
of the server that would otherwise take it for the truth read the note, do their work
and settle. These are the tests of the note itself: restore writes it once, before the
store gets its place in the data directory; two processes read the same one; a part
settles once, with the work of its caller or not at all; the note is there when the
restore command was killed right after it; only the module writes it; and health names
the open parts until the last one has settled.

The second process of these tests is a real one. It says on its output where it stands
and waits for its input, so no sleep decides an outcome.
"""

import json
import os
import signal
import sqlite3
import subprocess
import sys

import pytest
from server_testlib import NOW, SECRET_KEY
from test_server_platform_backup import make_db, run
from test_server_restore_replaced import everything

import trailgrep
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.core.tenancy import TENANT_ID
from trailgrep.server import backup as engine
from trailgrep.server import restored
from trailgrep.server.backup import BackupError
from trailgrep.store import MigrationError, Store, StoreError, ValidationError, timestamp
from trailgrep.store.schema import MIGRATIONS

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
#: When the restore runs: an hour after the backup was written.
LATER = NOW + 3600
MADE = "2026-12-24T10:00:00Z"
PARTS = ["holds", "retention", "deletions", "audit", "credentials", "buffers"]
#: How long a second process may take before the test gives up.
PATIENCE = 60
WORKSPACE = {"name": "Night shift"}
#: Who runs the restores of these tests. A note says who as its caller says it.
OPERATOR = "operator@example.com"
SECOND = "second-operator@example.com"


def a_store(folder, **options):
    """A data directory with a real store that holds one setting of the workspace."""
    options.setdefault("secret_key", SECRET_KEY)
    store = Store(str(folder / "trailgrep.db"), clock=lambda: float(NOW), **options)
    store.set_setting("workspace", WORKSPACE)
    return store


def backed_up(tmp_path, **options):
    """A backup of such a data directory, written at `NOW`."""
    a_store(tmp_path / "live", **options).close()
    target = tmp_path / "monday.tar.gz"
    engine.backup(str(tmp_path / "live"), str(target), now=NOW)
    return target


def opened(data_dir, **options):
    """What a server that starts on a data directory opens."""
    options.setdefault("secret_key", SECRET_KEY)
    return Store(str(data_dir / "trailgrep.db"), clock=lambda: float(LATER + 60), **options)


def whole(by=OPERATOR, backup="monday.tar.gz", at=LATER):
    """The note of a restore nobody has settled a part of."""
    return {"restored_at": timestamp(at), "backup_made_at": MADE, "backup": backup,
            "by": by or OPERATOR, "open": list(PARTS)}


def parts_in(path):
    """The open parts of the note in a database file, read without the store."""
    conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    try:
        row = conn.execute("SELECT body FROM settings WHERE id = ?",
                           (restored.SETTING,)).fetchone()
    finally:
        conn.close()
    return None if row is None else json.loads(row[0])["value"]["open"]


def audited(store):
    """The audit events of the note that the store has to write, in order."""
    return [event["action"] for event in store.drain_audit()
            if (event.get("resource") or {}).get("id") == restored.SETTING]


@pytest.fixture
def store(tmp_path, clock):
    made = Store(str(tmp_path / "data" / "trailgrep.db"), secret_key=SECRET_KEY, clock=clock)
    yield made
    made.close()


@pytest.fixture
def noted(store):
    """A store with the note of a restore in it."""
    restored.note(store, backup_made_at=MADE, backup="monday.tar.gz", by=OPERATOR)
    return store


# -- restore writes it -------------------------------------------------------------------

def test_the_parts_are_listed_in_one_place():
    assert list(restored.NAMES) == PARTS == [name for name, _ in restored.PARTS]
    assert all(words and words[0].islower() for _, words in restored.PARTS)


def test_restore_writes_the_note_once_with_every_part_open(tmp_path):
    target = backed_up(tmp_path)
    new = tmp_path / "new"
    found = engine.restore(str(target), str(new), now=LATER, by=OPERATOR)

    assert found["note"] == whole()
    # One file: nothing of the store that wrote the note is left beside it.
    assert os.listdir(str(new)) == ["trailgrep.db"]
    with opened(new) as store:
        assert restored.pending(store) == whole()
        assert store.setting_version(restored.SETTING) == 1
        assert [restored.waits(store, part) for part in PARTS] == [True] * len(PARTS)
        assert store.get_setting("workspace") == WORKSPACE
        assert audited(store) == ["setting.create"]


def test_the_note_is_in_the_store_before_the_store_gets_its_place(tmp_path, monkeypatch):
    target = backed_up(tmp_path)
    seen = []
    real = os.replace

    def replace(source, final):
        if os.path.basename(final) == "trailgrep.db":
            seen.append((parts_in(source), os.listdir(os.path.dirname(source)),
                         os.path.exists(final)))
        return real(source, final)

    monkeypatch.setattr(engine.os, "replace", replace)
    engine.restore(str(target), str(tmp_path / "new"), now=LATER, by=OPERATOR)
    # The copy that is moved into place holds the note already, and is one plain file.
    assert seen == [(PARTS, ["db-0"], False)]


@pytest.mark.parametrize("failure", [
    StoreError("the store could not be written"),
    sqlite3.OperationalError("disk I/O error")])
def test_a_store_that_cannot_take_its_note_is_not_restored(tmp_path, monkeypatch, failure):
    target = backed_up(tmp_path)
    live = tmp_path / "live"            # still holds the store the backup was made from
    before = everything(live)

    def fails(store, **said):
        raise failure

    monkeypatch.setattr(restored, "note", fails)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=LATER)
    assert "the note of this restore" in str(caught.value).lower()
    assert str(failure) in str(caught.value) and "Nothing was restored." in str(caught.value)
    # Nothing was moved aside, and no work folder is left.
    assert everything(live) == before


def test_a_database_that_is_not_a_store_gets_no_note_and_stays_as_it_was(tmp_path):
    make_db(tmp_path / "old" / "trailgrep.db", 3, version=2).close()
    target = tmp_path / "old.tar.gz"
    manifest = engine.backup(str(tmp_path / "old"), str(target), now=NOW)
    found = engine.restore(str(target), str(tmp_path / "new"), now=LATER)
    assert found["note"] is None
    assert engine._sha256(str(tmp_path / "new" / "trailgrep.db")) \
        == manifest["databases"][0]["sha256"]


def test_a_backup_of_an_older_schema_is_brought_to_this_one_for_its_note(tmp_path):
    target = backed_up(tmp_path, migrations=MIGRATIONS[:-1])
    assert engine.read_manifest(str(target))["store_schema_version"] == MIGRATIONS[-2].version
    found = engine.restore(str(target), str(tmp_path / "new"), now=LATER, by=OPERATOR)
    assert found["note"] == whole()
    with opened(tmp_path / "new") as store:
        assert store.schema_version() == MIGRATIONS[-1].version
        assert store.applied_migrations == []       # nothing was left for the first start
        assert store.get_setting("workspace") == WORKSPACE


def test_a_store_bound_to_a_tenant_takes_its_note_whatever_the_environment_says(
        tmp_path, monkeypatch):
    target = backed_up(tmp_path, env={TENANT_ID: "acme"})
    monkeypatch.setenv(TENANT_ID, "another")        # the environment of the command
    found = engine.restore(str(target), str(tmp_path / "new"), now=LATER, by=OPERATOR)
    assert found["note"] == whole()
    with opened(tmp_path / "new", env={TENANT_ID: "acme"}) as store:
        assert restored.pending(store) == whole()
    with pytest.raises(MigrationError):             # the binding is as it was
        opened(tmp_path / "new", env={})


def test_a_later_restore_opens_every_part_again(tmp_path):
    target = backed_up(tmp_path)
    new = tmp_path / "new"
    engine.restore(str(target), str(new), now=LATER, by=OPERATOR)
    with opened(new) as store:
        assert [restored.settle(store, part) for part in PARTS] == [True] * len(PARTS)
        assert restored.pending(store) is None
        assert [item["part"] for item in restored.last(store)["settled"]] == PARTS
    # A backup of the restored data directory carries its note, settled.
    second = tmp_path / "tuesday.tar.gz"
    engine.backup(str(new), str(second), now=NOW + 86400)
    found = engine.restore(str(second), str(tmp_path / "newer"), now=LATER + 86400, by=SECOND)
    assert found["note"] == dict(whole(SECOND, "tuesday.tar.gz", LATER + 86400),
                                 backup_made_at="2026-12-25T10:00:00Z")
    with opened(tmp_path / "newer") as store:
        assert restored.last(store)["settled"] == []
        assert restored.pending(store) == found["note"]


@pytest.mark.parametrize("accounts, by", [
    ({"USER": OPERATOR}, OPERATOR),
    ({"SUDO_USER": OPERATOR, "USER": "root", "LOGNAME": "root"}, OPERATOR),
    ({"LOGNAME": SECOND, "USER": " "}, SECOND),
    ({}, None)])
def test_the_command_says_the_note_it_left_and_who_ran_it(tmp_path, accounts, by):
    target = backed_up(tmp_path)
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "new"), "--json", "restore",
                         str(target), **accounts)
    assert code == 0, err
    left = json.loads(out)["note"]
    assert left["open"] == PARTS and left["backup"] == "monday.tar.gz"
    assert left["backup_made_at"] == MADE and left["restored_at"] == timestamp(NOW)
    # The account the environment of the command names, never one that is looked up.
    assert left["by"] == by
    with opened(tmp_path / "new") as store:
        assert restored.pending(store) == left


def test_a_restore_that_is_told_nobody_writes_nobody(tmp_path):
    target = backed_up(tmp_path)
    found = engine.restore(str(target), str(tmp_path / "new"), now=LATER)
    assert found["note"] == dict(whole(), by=None)
    with opened(tmp_path / "new") as store:
        assert "by unknown from the backup" in restored.health_item(store)["detail"]


# -- read by two processes, settled once -------------------------------------------------

CHILD = r"""
import json
import sys

from trailgrep.server import restored
from trailgrep.store import Store

store = Store(sys.argv[1], secret_key=sys.argv[2])
before = restored.pending(store)
done = [restored.settle(store, part) for part in sys.argv[3:]]
print(json.dumps({"before": before, "settled": done, "after": restored.pending(store)}))
store.close()
"""

RESTORE = r"""
import sys

from trailgrep.server import backup

if sys.argv[4] == "halfway":
    def stand(*args):
        sys.stdout.write("noted\n")
        sys.stdout.flush()
        sys.stdin.read()

    backup._set_aside = stand
backup.restore(sys.argv[1], sys.argv[2], now=float(sys.argv[3]), by=sys.argv[5])
sys.stdout.write("restored\n")
sys.stdout.flush()
sys.stdin.read()
"""


def environment():
    return dict(os.environ, PYTHONPATH=SOURCE, PYTHONDONTWRITEBYTECODE="1")


def other_process(path, *parts):
    """A second process on the same store: what it reads, settles and reads again."""
    ran = subprocess.run([sys.executable, "-B", "-c", CHILD, str(path), SECRET_KEY]
                         + list(parts), env=environment(), stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, timeout=PATIENCE)
    assert ran.returncode == 0, ran.stderr.decode()
    return json.loads(ran.stdout.decode())


def restore_and_be_killed(target, data_dir, where):
    """Run a restore in a process of its own and kill it where it stands: `halfway`,
    when the note is written and nothing has its place yet, or `after` the restore."""
    child = subprocess.Popen(
        [sys.executable, "-B", "-c", RESTORE, str(target), str(data_dir), str(LATER), where,
         OPERATOR],
        env=environment(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)
    try:
        said = child.stdout.readline()
        assert said == (b"noted\n" if where == "halfway" else b"restored\n"), \
            child.stderr.read().decode()
        child.kill()                    # nothing of the process gets to tidy up
        child.wait(PATIENCE)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        for pipe in (child.stdin, child.stdout, child.stderr):
            pipe.close()
    assert child.returncode == -signal.SIGKILL


def test_two_processes_read_the_same_note_and_one_settles_for_both(tmp_path):
    target = backed_up(tmp_path)
    new = tmp_path / "new"
    engine.restore(str(target), str(new), now=LATER, by=OPERATOR)
    path = new / "trailgrep.db"
    with opened(new) as here:
        assert restored.pending(here) == whole()
        # The other process reads the same, and settles two parts while this one has
        # the store open.
        there = other_process(path, "audit", "holds")
        assert there["before"] == whole() and there["settled"] == [True, True]
        left = ["retention", "deletions", "credentials", "buffers"]
        assert there["after"] == dict(whole(), open=left) == restored.pending(here)
        # They are settled here: this process has nothing to write.
        version = here.setting_version(restored.SETTING)
        assert restored.settle(here, "audit") is False
        assert here.setting_version(restored.SETTING) == version

        # And the other way round.
        assert restored.settle(here, "retention") is True
        there = other_process(path, "retention", "buffers")
        assert there["before"]["open"] == ["deletions", "credentials", "buffers"]
        assert there["settled"] == [False, True]
        assert restored.pending(here)["open"] == ["deletions", "credentials"]


def test_a_part_that_settles_twice_changes_nothing_the_second_time(noted, clock):
    clock.advance(30)
    assert restored.settle(noted, "deletions") is True
    first = restored.last(noted)
    assert first["settled"] == [{"part": "deletions", "at": timestamp(NOW + 30)}]
    assert first["open"] == [part for part in PARTS if part != "deletions"]
    version = noted.setting_version(restored.SETTING)

    clock.advance(30)
    assert restored.settle(noted, "deletions") is False
    assert restored.last(noted) == first
    assert noted.setting_version(restored.SETTING) == version
    assert audited(noted) == ["setting.create", "setting.update"]


def test_a_part_settles_with_the_work_of_its_caller_or_not_at_all(noted):
    with pytest.raises(RuntimeError):
        with noted.transaction():
            noted.set_setting("workspace", WORKSPACE)
            assert restored.settle(noted, "holds") is True
            assert not restored.waits(noted, "holds")       # as the caller sees it
            raise RuntimeError("the work failed after it said that it was done")
    assert restored.waits(noted, "holds")
    assert noted.get_setting("workspace") is None

    with noted.transaction():
        noted.set_setting("workspace", WORKSPACE)
        assert restored.settle(noted, "holds") is True
    assert not restored.waits(noted, "holds")
    assert noted.get_setting("workspace") == WORKSPACE


def test_the_note_is_kept_with_the_work_of_its_caller_or_not_at_all(store):
    # A restore that has more to write into the store it restores does both in one
    # transaction, on the copy that is not in its place yet.
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.set_setting("workspace", WORKSPACE)
            left = restored.note(store, backup_made_at=MADE, backup="monday.tar.gz",
                                 by=OPERATOR)
            assert left == restored.pending(store) and left["open"] == PARTS
            raise RuntimeError("the rest of the caller's work failed")
    assert restored.last(store) is None and store.get_setting("workspace") is None
    assert store.setting_version(restored.SETTING) == 0

    with store.transaction():
        store.set_setting("workspace", WORKSPACE)
        restored.note(store, backup_made_at=MADE, backup="monday.tar.gz", by=OPERATOR)
    assert restored.pending(store) == whole(at=NOW)
    assert store.get_setting("workspace") == WORKSPACE


def test_the_last_part_ends_the_wait_and_the_note_stays_to_be_read(noted, clock):
    for number, part in enumerate(PARTS):
        assert restored.pending(noted)["open"] == PARTS[number:]
        clock.advance(1)
        restored.settle(noted, part)
    assert restored.pending(noted) is None
    assert restored.health_item(noted) is None
    assert restored.last(noted) == dict(
        whole(at=NOW), open=[],
        settled=[{"part": part, "at": timestamp(NOW + number + 1)}
                 for number, part in enumerate(PARTS)])


def test_the_note_survives_a_kill_between_the_restore_and_the_first_start(tmp_path):
    target = backed_up(tmp_path)
    new = tmp_path / "new"
    restore_and_be_killed(target, new, "after")
    assert os.listdir(str(new)) == ["trailgrep.db"]
    with opened(new) as store:          # the first start
        assert restored.pending(store) == whole()


def test_a_restore_killed_before_the_store_got_its_place_leaves_no_store_without_a_note(
        tmp_path):
    target = backed_up(tmp_path)
    new = tmp_path / "new"
    restore_and_be_killed(target, new, "halfway")
    # What is left is the work folder of the restore: no server finds a store in it.
    assert not (new / "trailgrep.db").exists()
    assert engine.find_databases(str(new))[0] == []

    found = engine.restore(str(target), str(new), force=True, now=LATER, by=OPERATOR)
    assert found["note"] == whole()
    with opened(new) as store:
        assert restored.pending(store) == whole()


# -- a store without a note, and a note out of its form ----------------------------------

def test_a_store_restored_before_there_was_a_note_has_none_and_nothing_waits(store):
    assert restored.pending(store) is None and restored.last(store) is None
    assert [restored.waits(store, part) for part in PARTS] == [False] * len(PARTS)
    assert restored.health_item(store) is None
    assert restored.settle(store, "holds") is False
    assert store.setting_version(restored.SETTING) == 0     # and nothing was written


def test_the_note_needs_no_secret_key_and_keeps_no_part_as_the_name_of_a_field(
        tmp_path, clock):
    # A field named `credentials` below a setting is a secret to the store: a note that
    # kept its parts as fields could not be written by a restore, which has no key.
    with Store(str(tmp_path / "trailgrep.db"), env={}, clock=clock) as store:
        assert not store.box.configured
        restored.note(store, backup_made_at=MADE, backup="monday.tar.gz", by=OPERATOR)
        assert restored.settle(store, "credentials") is True
        assert store.get_setting(restored.SETTING) == dict(
            whole(at=NOW), open=[part for part in PARTS if part != "credentials"],
            settled=[{"part": "credentials", "at": timestamp(NOW)}])


def test_a_part_this_release_does_not_know_stays_open_and_is_named(noted):
    value = dict(noted.get_setting(restored.SETTING), open=["tomorrow", "holds", "holds"])
    with restored._writing():
        noted.set_setting(restored.SETTING, value)
    assert restored.pending(noted)["open"] == ["holds", "tomorrow"]
    assert "holds (legal holds" in restored.health_item(noted)["detail"]
    assert restored.health_item(noted)["detail"].endswith("; tomorrow.")
    for name in ("tomorrow", "hold", "", None):
        with pytest.raises(ValueError):
            restored.settle(noted, name)
        with pytest.raises(ValueError):
            restored.waits(noted, name)
    assert restored.settle(noted, "holds") is True
    assert restored.pending(noted)["open"] == ["tomorrow"]


@pytest.mark.parametrize("value", ["restored", 7, [], {}, {"open": "all"}])
def test_a_note_that_is_not_in_its_form_leaves_every_part_open(store, value):
    with restored._writing():
        store.set_setting(restored.SETTING, value)
    found = restored.pending(store)
    assert found["open"] == PARTS and found["restored_at"] is None
    assert restored.settle(store, "audit") is True
    assert restored.pending(store)["open"] == [part for part in PARTS if part != "audit"]


# -- only the module writes it -----------------------------------------------------------

def test_the_store_refuses_a_write_or_a_delete_of_the_note_from_anywhere_else(noted):
    before = restored.last(noted)
    for value in ({"open": []}, None, dict(before, open=["holds"])):
        with pytest.raises(ValidationError) as caught:
            noted.set_setting(restored.SETTING, value)
        assert str(caught.value) == restored.REFUSAL
    with pytest.raises(ValidationError):
        noted.update("settings", restored.SETTING,
                     {"name": restored.SETTING, "value": {"open": []}})
    with pytest.raises(ValidationError):
        noted.patch("settings", restored.SETTING, {"value": {"open": []}})
    with pytest.raises(ValidationError):
        noted.delete("settings", restored.SETTING)
    assert restored.last(noted) == before
    assert audited(noted) == ["setting.create"]
    # Any other setting is written and deleted as before.
    noted.set_setting("workspace", WORKSPACE)
    noted.delete("settings", "workspace")


def test_a_note_cannot_be_put_into_a_store_that_was_not_restored(store):
    with pytest.raises(ValidationError):
        store.set_setting(restored.SETTING, {"open": ["holds"]})
    assert restored.pending(store) is None


def test_the_settings_api_shows_the_note_and_refuses_to_change_it(app, admin):
    restored.note(app.store, backup_made_at=MADE, backup="monday.tar.gz", by=OPERATOR)
    # While the part `credentials` is open and nothing says that the accounts were
    # compared, no account of the store signs in (`test_server_restore_held.py`). This
    # is the note after that part has settled.
    assert restored.settle(app.store, "credentials")
    still = [part for part in PARTS if part != "credentials"]
    url = "/v1/settings/%s" % restored.SETTING
    shown = admin.get(url)
    assert shown.status == 200, shown.data()
    assert shown.json_body()["value"]["open"] == still

    for refused in (admin.put(url, {"value": {"open": []}}), admin.delete(url)):
        assert refused.status == 400, refused.data()
        assert refused.json_body()["error"]["message"] == restored.REFUSAL
    assert restored.pending(app.store)["open"] == still


# -- health ------------------------------------------------------------------------------

def test_health_names_the_open_parts_until_the_last_one_has_settled():
    from trailgrep import lifecycle
    from trailgrep.api.routes import health as routes
    from trailgrep.health import service as health_service

    app = FakeApp(now=lambda: float(LATER))
    app.services["health"] = health_service.create(app)
    app.services["lifecycle"] = lifecycle.get(app)
    router = Router()
    routes.register(router)

    def read():
        body = call(app, router, "GET", "/v1/health?refresh=true").json_body()
        return [item for item in body["lifecycle"]["items"]
                if item["kind"] == restored.KIND], body

    listed, before = read()
    assert listed == []

    left = restored.note(app.store, backup_made_at=MADE, backup="monday.tar.gz", by=OPERATOR)
    (item,), body = read()
    assert item["severity"] == "warning" and item["count"] == len(PARTS)
    assert item["title"] == ("This server was restored from a backup and 6 parts are not "
                             "settled yet")
    assert item["since"] == left["restored_at"]
    for said in ["restored %s by %s from the backup monday.tar.gz, written %s"
                 % (left["restored_at"], OPERATOR, MADE)] + ["%s (" % part for part in PARTS]:
        assert said in item["detail"], item["detail"]
    # Like the other items of this list, it is said beside the status and is not a fault.
    assert (body["level"], body["status"]) == (before["level"], before["status"])

    for part in PARTS[:-1]:
        restored.settle(app.store, part)
    (item,), _ = read()
    assert item["count"] == 1
    assert item["title"] == ("This server was restored from a backup and 1 part is not "
                             "settled yet")
    assert "buffers (" in item["detail"] and "holds (" not in item["detail"]

    restored.settle(app.store, PARTS[-1])
    assert read()[0] == []
