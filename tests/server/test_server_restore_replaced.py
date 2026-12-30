"""A forced restore leaves no database of the state it replaces in use, and keeps that state.

`restore --force` moved aside only the databases the backup named. A database the
backup did not hold (it was first written after the backup, or a later release added
it) stayed where it was, and the restored server opened it beside the restored ones: a
state that never existed. Now every database of the data directory is moved aside.

The folder for what was replaced was named to the second and written into again by a
second restore in that second, or by a restore run again after one that failed part
way: the first restore's copy then lay over the state from before it, which was
nowhere any more. Now every restore makes a folder of its own.
"""

import builtins
import errno
import json
import os
import sqlite3

import pytest
from server_testlib import NOW
from test_server_backup_unreadable import refusing, unlistable
from test_server_backup_whole import damage_header
from test_server_platform_backup import make_db, names_of, run  # noqa: F401

from trailgrep.server import backup as engine
from trailgrep.server.backup import BackupError

FIRST = "replaced-20261224T100000Z"


def named(path, names, version=None):
    """A database whose rows are `names`."""
    conn = make_db(path, 0, version=version)
    for name in names:
        conn.execute("INSERT INTO things (name) VALUES (?)", (name,))
    conn.commit()
    conn.close()


def monday(tmp_path):
    """A backup that holds the store and the connections, and no detection state."""
    old = tmp_path / "old"
    named(old / "trailgrep.db", ["rule-1"], version=2)
    named(old / "connections.db", ["file-1"])
    target = tmp_path / "monday.tar.gz"
    engine.backup(str(old), str(target), now=NOW)
    return target


def live_state(tmp_path):
    live = tmp_path / "live"
    named(live / "trailgrep.db", ["rule-1", "rule-2"], version=2)
    named(live / "connections.db", ["file-1", "file-2", "file-3"])
    named(live / "detect.db", ["rule-2 ran until 12:00"])            # not in monday's backup
    return live


def databases_in(folder):
    """The databases in a folder and under it, by the walk a backup makes."""
    return sorted(engine.find_databases(str(folder))[0])


def everything(folder):
    """Every file under a folder with its bytes, and every link with where it points:
    what "untouched" means."""
    out = {}
    for base, _, names in os.walk(str(folder)):
        for name in names:
            path = os.path.join(base, name)
            if os.path.islink(path):
                out[os.path.relpath(path, str(folder))] = os.readlink(path)
                continue
            with open(path, "rb") as handle:
                out[os.path.relpath(path, str(folder))] = handle.read()
    return out


# -- the reported shape: a database the backup does not hold -------------------------------

def test_a_forced_restore_leaves_no_database_of_the_replaced_state_in_place(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    code, out, err = run(tmp_path, "--data-dir", str(live), "restore", str(target), "--force")
    assert code == 0, err
    assert names_of(live / "trailgrep.db") == ["rule-1"]
    assert names_of(live / "connections.db") == ["file-1"]
    assert sorted(name for name in os.listdir(str(live)) if name.endswith(".db")) == [
        "connections.db", "trailgrep.db"]
    aside = live / FIRST
    assert names_of(aside / "detect.db") == ["rule-2 ran until 12:00"]    # kept, not in use
    assert names_of(aside / "trailgrep.db") == ["rule-1", "rule-2"]
    assert "What was there before is in %s" % aside in out
    assert "detect.db is not in the backup and was moved there too" in out


def test_the_result_says_what_was_set_aside_and_what_the_backup_does_not_hold(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    named(live / "reports" / "reports.db", ["a run"])
    (live / "reports" / "notes.txt").write_text("stays")
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert found["restored"] == ["connections.db", "trailgrep.db"]
    assert found["replaced_into"] == str(live / FIRST)
    assert found["set_aside"] == ["connections.db", "trailgrep.db", "detect.db",
                                  "reports/reports.db"]
    assert found["not_in_backup"] == ["detect.db", "reports/reports.db"]
    assert names_of(live / FIRST / "reports" / "reports.db") == ["a run"]
    assert databases_in(live) == ["connections.db", "trailgrep.db"]
    assert (live / "reports" / "notes.txt").read_text() == "stays"         # no database
    code, out, err = run(tmp_path, "--data-dir", str(live), "--json", "restore", str(target),
                         "--force")
    assert code == 0 and json.loads(out)["not_in_backup"] == []            # nothing left over


def test_the_log_of_a_database_the_backup_does_not_hold_goes_with_it(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    writer = sqlite3.connect(str(live / "detect.db"))
    try:
        writer.execute("PRAGMA journal_mode = WAL")
        writer.execute("INSERT INTO things (name) VALUES ('in the log')")
        writer.commit()
        assert os.path.isfile(str(live / "detect.db-wal"))
        found = engine.restore(str(target), str(live), force=True, now=NOW)
    finally:
        writer.close()
    assert "detect.db-wal" in found["set_aside"] and found["not_in_backup"] == ["detect.db"]
    assert not [name for name in os.listdir(str(live)) if name.startswith("detect.db")]


def test_a_damaged_database_of_the_replaced_state_is_not_left_for_the_server(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    damage_header(live / "detect.db")                    # why the operator restores at all
    named(live / "plugins" / "state", ["theirs"])
    damage_header(live / "plugins" / "state")
    (live / "reports.db").write_text("emptied by a full disk")
    (live / "ingest.db-wal").write_text("what is left of a database")
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert found["not_in_backup"] == ["detect.db", "ingest.db-wal", "plugins/state",
                                      "reports.db"]
    assert sorted(os.listdir(str(live))) == [
        "connections.db", "plugins", FIRST, "trailgrep.db"]
    assert os.listdir(str(live / "plugins")) == []


def test_files_that_are_no_databases_and_earlier_replaced_states_stay(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    (live / "lookups").mkdir()
    (live / "lookups" / "assets.csv").write_text("host,owner\n")
    named(live / "replaced-20261201T000000Z" / "detect.db", ["of an earlier restore"])
    engine.restore(str(target), str(live), force=True, now=NOW)
    assert (live / "lookups" / "assets.csv").read_text() == "host,owner\n"
    assert names_of(live / "replaced-20261201T000000Z" / "detect.db") == [
        "of an earlier restore"]
    assert not (live / FIRST / "replaced-20261201T000000Z").exists()


def test_a_folder_where_the_backup_has_a_database_is_set_aside(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    os.unlink(str(live / "connections.db"))
    (live / "connections.db").mkdir()
    (live / "connections.db" / "inside.txt").write_text("odd")
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert names_of(live / "connections.db") == ["file-1"]
    assert (live / FIRST / "connections.db" / "inside.txt").read_text() == "odd"
    assert "connections.db" in found["set_aside"]


def test_a_restore_into_an_empty_folder_sets_nothing_aside(tmp_path):
    target = monday(tmp_path)
    found = engine.restore(str(target), str(tmp_path / "new"), now=NOW)
    assert found["replaced_into"] is None and found["set_aside"] == []
    assert found["not_in_backup"] == []
    only_notes = tmp_path / "notes"
    only_notes.mkdir()
    (only_notes / "readme.txt").write_text("mine")
    found = engine.restore(str(target), str(only_notes), force=True, now=NOW)
    assert found["replaced_into"] is None and found["set_aside"] == []
    assert sorted(os.listdir(str(only_notes))) == ["connections.db", "readme.txt",
                                                   "trailgrep.db"]


# -- what a forced restore cannot look at ---------------------------------------------------

def test_a_file_that_cannot_be_read_stops_a_forced_restore_before_it_moves_anything(
        tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)
    (live / "state-of-a-plugin").write_text("may be a database: nobody can say")
    before = everything(live)
    refusing(monkeypatch, "state-of-a-plugin")
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    said = str(caught.value)
    assert "state-of-a-plugin (Permission denied)" in said and "Nothing was restored" in said
    monkeypatch.undo()
    assert everything(live) == before and sorted(before) == [
        "connections.db", "detect.db", "state-of-a-plugin", "trailgrep.db"]


def test_a_folder_that_cannot_be_listed_stops_a_forced_restore(tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)
    named(live / "reports" / "reports.db", ["a run"])
    before = everything(live)
    unlistable(monkeypatch, "reports")
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    assert "reports/ (Permission denied)" in str(caught.value)
    monkeypatch.undo()
    assert everything(live) == before
    code, out, err = run(tmp_path, "--data-dir", str(live), "restore", str(target), "--force")
    assert code == 0 and "reports/reports.db" in out


def test_a_link_that_leads_nowhere_stops_a_forced_restore_unless_it_is_a_database(tmp_path):
    """A disk that is not mounted: what the link led to may hold databases of the state
    to replace. A link that has the name of a database is one, and is set aside."""
    target, live = monday(tmp_path), live_state(tmp_path)
    os.symlink(str(tmp_path / "not-mounted" / "objects"), str(live / "objects"))
    before = everything(live)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    assert "objects (a link to " in str(caught.value) and "Nothing was restored" in str(
        caught.value)
    assert everything(live) == before and os.path.islink(str(live / "objects"))
    os.unlink(str(live / "objects"))
    os.symlink(str(tmp_path / "not-mounted" / "reports.db"), str(live / "reports.db"))
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert found["not_in_backup"] == ["detect.db", "reports.db"]
    assert os.readlink(str(live / FIRST / "reports.db")) == str(
        tmp_path / "not-mounted" / "reports.db")
    assert not os.path.lexists(str(live / "reports.db"))


def test_a_database_that_cannot_be_read_is_set_aside_like_the_others(tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)

    def opened(path, *args, **kwargs):
        if os.path.basename(str(path)) == "detect.db" and FIRST not in str(path):
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(engine, "open", opened, raising=False)
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert found["not_in_backup"] == ["detect.db"]
    assert names_of(live / FIRST / "detect.db") == ["rule-2 ran until 12:00"]


def test_a_database_on_another_file_system_stops_a_forced_restore(tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)
    before = everything(live)
    real = os.lstat

    class Elsewhere(object):
        def __init__(self, info):
            self.info = info

        def __getattr__(self, name):
            value = getattr(self.info, name)
            return value + 1 if name == "st_dev" else value

    monkeypatch.setattr(os, "lstat", lambda path, *args, **kwargs: (
        Elsewhere(real(path, *args, **kwargs)) if os.path.basename(str(path)) == "detect.db"
        else real(path, *args, **kwargs)))
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    said = str(caught.value)
    assert "on another file system" in said and "detect.db" in said
    assert "Nothing was restored" in said
    monkeypatch.undo()
    assert everything(live) == before


def test_a_file_where_the_backup_has_a_folder_stops_a_forced_restore(tmp_path):
    old = tmp_path / "old"
    named(old / "trailgrep.db", ["rule-1"], version=2)
    named(old / "reports" / "reports.db", ["a run"])
    target = tmp_path / "with-folder.tar.gz"
    engine.backup(str(old), str(target), now=NOW)
    live = live_state(tmp_path)
    (live / "reports").write_text("a file of that name")
    before = everything(live)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    assert "reports in the data directory" in str(caught.value)
    assert "Nothing was restored" in str(caught.value) and everything(live) == before


# -- a linked database of the replaced state ------------------------------------------------

@pytest.mark.parametrize("relative", [False, True])
def test_a_linked_database_is_set_aside_as_a_link_to_the_same_place(tmp_path, relative):
    target, live = monday(tmp_path), live_state(tmp_path)
    disk = tmp_path / "bigger-disk"
    disk.mkdir()
    os.replace(str(live / "connections.db"), str(disk / "connections.db"))
    os.symlink("../bigger-disk/connections.db" if relative else str(disk / "connections.db"),
               str(live / "connections.db"))
    engine.restore(str(target), str(live), force=True, now=NOW)
    assert not os.path.islink(str(live / "connections.db"))
    assert names_of(live / "connections.db") == ["file-1"]                  # the backup's
    kept = live / FIRST / "connections.db"
    assert os.path.islink(str(kept))
    assert names_of(kept) == ["file-1", "file-2", "file-3"]                 # still reachable
    assert names_of(disk / "connections.db") == ["file-1", "file-2", "file-3"]


# -- the folder of what was replaced is a new one every time --------------------------------

def test_two_forced_restores_in_one_second_keep_the_state_the_first_one_replaced(tmp_path):
    source = tmp_path / "source"
    named(source / "trailgrep.db", ["from-the-backup"], version=2)
    target = tmp_path / "b.tar.gz"
    engine.backup(str(source), str(target), now=NOW)
    live = tmp_path / "live"
    named(live / "trailgrep.db", ["the-state-before-the-restore"], version=2)

    first = engine.restore(str(target), str(live), force=True, now=NOW)
    second = engine.restore(str(target), str(live), force=True, now=NOW)   # run again, a retry
    third = engine.restore(str(target), str(live), force=True, now=NOW + 0.4)
    assert [os.path.basename(found["replaced_into"]) for found in (first, second, third)] == [
        FIRST, FIRST + "-2", FIRST + "-3"]
    assert names_of(live / FIRST / "trailgrep.db") == ["the-state-before-the-restore"]
    assert names_of(live / (FIRST + "-2") / "trailgrep.db") == ["from-the-backup"]
    assert names_of(live / "trailgrep.db") == ["from-the-backup"]


def test_the_command_names_the_folder_it_made(tmp_path):
    target, live = monday(tmp_path), live_state(tmp_path)
    for expected in (FIRST, FIRST + "-2"):
        code, out, err = run(tmp_path, "--data-dir", str(live), "restore", str(target),
                             "--force")
        assert code == 0, err
        assert "What was there before is in %s." % (live / expected) in out
    assert names_of(live / FIRST / "detect.db") == ["rule-2 ran until 12:00"]
    assert sorted(os.listdir(str(live / (FIRST + "-2")))) == ["connections.db", "trailgrep.db"]


def test_a_restore_run_again_after_one_that_failed_part_way_keeps_the_first_state(
        tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)
    real, failed = os.replace, []

    def replace(source, to):
        if os.path.basename(str(to)) == "trailgrep.db" and "db-" in os.path.basename(
                str(source)) and not failed:
            failed.append(to)
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(to))
        return real(source, to)

    monkeypatch.setattr(os, "replace", replace)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    assert "failed part way" in str(caught.value) and "restore again with --force" in str(
        caught.value)
    assert failed and not (live / "trailgrep.db").exists()           # half restored
    found = engine.restore(str(target), str(live), force=True, now=NOW)     # the same second
    assert os.path.basename(found["replaced_into"]) == FIRST + "-2"
    assert names_of(live / FIRST / "trailgrep.db") == ["rule-1", "rule-2"]
    assert names_of(live / FIRST / "connections.db") == ["file-1", "file-2", "file-3"]
    assert names_of(live / FIRST / "detect.db") == ["rule-2 ran until 12:00"]
    assert names_of(live / (FIRST + "-2") / "connections.db") == ["file-1"]  # the half one
    assert names_of(live / "trailgrep.db") == ["rule-1"]
    assert not [name for name in os.listdir(str(live)) if name.startswith(".trailgrep-")]


@pytest.mark.parametrize("kind", ["file", "folder", "link"])
def test_a_name_that_is_taken_is_never_written_into(tmp_path, kind):
    target, live = monday(tmp_path), live_state(tmp_path)
    taken = live / FIRST
    if kind == "file":
        taken.write_text("somebody's notes")
    elif kind == "folder":
        named(taken / "trailgrep.db", ["set aside by an earlier restore"])
    else:
        (tmp_path / "elsewhere").mkdir()
        os.symlink(str(tmp_path / "elsewhere"), str(taken))
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert os.path.basename(found["replaced_into"]) == FIRST + "-2"
    if kind == "file":
        assert taken.read_text() == "somebody's notes"
    elif kind == "folder":
        assert names_of(taken / "trailgrep.db") == ["set aside by an earlier restore"]
        assert sorted(os.listdir(str(taken))) == ["trailgrep.db"]
    else:
        assert os.readlink(str(taken)) == str(tmp_path / "elsewhere")
        assert os.listdir(str(tmp_path / "elsewhere")) == []


def test_names_that_run_out_stop_the_restore_before_it_moves_anything(tmp_path, monkeypatch):
    target, live = monday(tmp_path), live_state(tmp_path)
    monkeypatch.setattr(engine, "_ASIDE_NAMES", 2)
    (live / FIRST).mkdir()
    (live / (FIRST + "-2")).mkdir()
    before = everything(live)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(live), force=True, now=NOW)
    assert "Nothing was replaced" in str(caught.value) and everything(live) == before


# -- two restores at once --------------------------------------------------------------------

def test_a_second_restore_at_the_same_time_is_refused_and_touches_nothing(tmp_path):
    fcntl = pytest.importorskip("fcntl")
    target, live = monday(tmp_path), live_state(tmp_path)
    before = everything(live)
    other = os.open(str(live), os.O_RDONLY)                 # the restore that is at work
    try:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BackupError) as caught:
            engine.restore(str(target), str(live), force=True, now=NOW)
        assert "Another restore is at work" in str(caught.value)
        code, out, err = run(tmp_path, "--data-dir", str(live), "restore", str(target),
                             "--force")
        assert code == 1 and "Another restore is at work" in err and out == ""
        assert everything(live) == before
    finally:
        os.close(other)
    found = engine.restore(str(target), str(live), force=True, now=NOW)
    assert found["not_in_backup"] == ["detect.db"]
    # And the lock is given back: the next restore is not refused.
    assert engine.restore(str(target), str(live), force=True, now=NOW)["restored"] == [
        "connections.db", "trailgrep.db"]
