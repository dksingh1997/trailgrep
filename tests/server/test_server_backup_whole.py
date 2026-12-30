"""A backup holds every database of the data directory, or it is not written.

A database used to be recognised by its first bytes alone. One whose header was
damaged was therefore "another file", like a lookup table: the backup left it out,
said so nowhere, passed its own verification, which only looked at what had been
copied, and replaced the backup of the day before, the last one that still held the
database.

Now a file that has the name of a database has to be one. What cannot be copied stops
the backup and is named, the backup that is already there stays as it was, and a
backup says which databases the data directory held, so that a check of the file
compares it with that and not only with itself.
"""

import io
import json
import os
import sqlite3
import tarfile

import pytest
from server_testlib import NOW
from test_server_platform_backup import (  # noqa: F401 - `data` is a fixture
    data, make_db, members, names_of, rewrite, run)

from trailgrep.server import backup as engine
from trailgrep.server.backup import BackupError

FIVE = ["thing-%d" % number for number in range(5)]


def damage_header(path):
    """What a bad sector or a stray write leaves: the first bytes are not SQLite's."""
    with open(str(path), "r+b") as handle:
        handle.write(b"\x00" * 16)


def earlier(data, tmp_path, name="nightly.tar.gz"):
    """A good backup of the data directory as it is: `(its path, its bytes)`."""
    target = tmp_path / name
    engine.backup(str(data), str(target), now=NOW)
    assert engine.verify(str(target)) == []
    return target, target.read_bytes()


def still_good(target, before, tmp_path):
    """The earlier backup is the same file, verifies, and gives the database back."""
    assert target.read_bytes() == before
    assert engine.verify(str(target)) == []
    restored = tmp_path / ("restored-%d" % len(os.listdir(str(tmp_path))))
    engine.restore(str(target), str(restored))
    assert names_of(restored / "detect.db") == FIVE
    return restored


def leftovers(folder):
    return sorted(name for name in os.listdir(str(folder)) if name.startswith("."))


# -- the reported shape -------------------------------------------------------------------

def test_a_database_with_a_damaged_header_stops_the_backup_and_the_earlier_one_stays(
        data, tmp_path):
    target, before = earlier(data, tmp_path)
    damage_header(data / "detect.db")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), now=NOW + 86400, force=True)
    said = str(caught.value)
    assert "detect.db" in said and "Nothing was written" in said
    still_good(target, before, tmp_path)
    assert leftovers(tmp_path) == []


@pytest.mark.parametrize("name", ["trailgrep.db", "detect.db", "reports/reports.db"])
def test_every_database_is_held_to_it_wherever_it_is(data, tmp_path, name):
    target, before = earlier(data, tmp_path)
    damage_header(data.joinpath(*name.split("/")))
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert name in str(caught.value) and "does not start as a SQLite database" in str(caught.value)
    assert target.read_bytes() == before and engine.verify(str(target)) == []


def test_without_an_earlier_backup_nothing_is_written(data, tmp_path):
    damage_header(data / "detect.db")
    target = tmp_path / "first.tar.gz"
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target))
    assert "detect.db" in str(caught.value)
    assert sorted(os.listdir(str(tmp_path))) == ["data"]


def test_the_command_fails_and_names_the_damaged_database(data, tmp_path):
    target = tmp_path / "nightly.tar.gz"
    assert run(tmp_path, "--data-dir", str(data), "backup", str(target))[0] == 0
    before = target.read_bytes()
    damage_header(data / "reports" / "reports.db")
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target), "--force")
    assert code == 1 and "reports/reports.db" in err and "Backup written" not in out
    assert target.read_bytes() == before
    code, out, err = run(tmp_path, "restore", str(target), "--check")
    assert code == 0 and "is complete" in out


# -- other things a damaged or missing database looks like -------------------------------

def test_an_emptied_database_is_not_passed_over(data, tmp_path):
    target, before = earlier(data, tmp_path)
    with open(str(data / "detect.db"), "wb"):
        pass
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "detect.db (it is empty)" in str(caught.value)
    still_good(target, before, tmp_path)


@pytest.mark.parametrize("name", ["connections.db", "ingest.db", "cache.sqlite", "Audit.DB",
                                  "state.sqlite3", "reports/reports.db"])
def test_a_file_with_the_name_of_a_database_has_to_be_one(data, tmp_path, name):
    target, before = earlier(data, tmp_path)
    path = data.joinpath(*name.split("/"))
    path.write_text("this is not a database, whatever its name says")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    said = str(caught.value)
    assert name in said and "has the name of a database" in said
    assert "If it is a damaged database, stop the server" in said
    assert "move it out of the data directory" in said
    still_good(target, before, tmp_path)


def test_every_file_that_is_no_database_is_named_at_once(data, tmp_path):
    damage_header(data / "detect.db")
    (data / "connections.db").write_text("no database")
    with open(str(data / "reports" / "reports.db"), "wb"):
        pass
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "three.tar.gz"))
    said = str(caught.value)
    assert said.startswith("These files in ") and "have the name of a database" in said
    assert ("connections.db (it does not start as a SQLite database does), detect.db (it "
            "does not start as a SQLite database does), reports/reports.db (it is empty)"
            in said)
    assert "If they are damaged databases, stop the server" in said
    assert "move them out of the data directory" in said and "Nothing was written" in said
    assert sorted(os.listdir(str(tmp_path))) == ["data"]


def test_a_name_says_nothing_about_files_trailgrep_did_not_name(data, tmp_path):
    """Deeper down are collected objects and lookup tables, named by whoever made them."""
    (data / "lookups" / "assets.db").write_text("host,owner\n")
    (data / "objects" / "bucket").mkdir(parents=True)
    (data / "objects" / "bucket" / "export.sqlite").write_text("a log file")
    (data / "objects" / "bucket" / "export.sqlite-journal").write_text("another log file")
    (data / "notes-wal").write_text("somebody's notes")
    target = tmp_path / "fine.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db"]
    # Counted with the other files; a `-journal` beside its file goes with it, as ever.
    assert manifest["not_included"]["files"] == 5
    assert engine.verify(str(target)) == []


def test_what_is_left_of_a_database_that_is_gone_stops_the_backup(data, tmp_path):
    target, before = earlier(data, tmp_path)
    open_one = make_db(data / "connections.db", 4, wal=True)
    try:
        assert os.path.isfile(str(data / "connections.db-wal"))
        os.unlink(str(data / "connections.db"))
        with pytest.raises(BackupError) as caught:
            engine.backup(str(data), str(target), force=True)
        said = str(caught.value)
        assert "connections.db-wal" in said and "is not there" in said
        assert "Nothing was written" in said
    finally:
        open_one.close()
    still_good(target, before, tmp_path)


def test_a_database_that_is_gone_is_not_dropped_from_the_backup_that_has_it(data, tmp_path):
    target, before = earlier(data, tmp_path)
    os.unlink(str(data / "detect.db"))
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    said = str(caught.value)
    assert "holds detect.db" in said and "Nothing was written" in said
    assert "is as it was" in said
    still_good(target, before, tmp_path)
    assert leftovers(tmp_path) == []
    # Removed on purpose: the backup goes to another file, or the earlier one is moved.
    apart = tmp_path / "without-detect.tar.gz"
    manifest = engine.backup(str(data), str(apart))
    assert "detect.db" not in [entry["path"] for entry in manifest["databases"]]
    assert engine.verify(str(apart)) == []
    os.replace(str(target), str(tmp_path / "kept.tar.gz"))
    engine.backup(str(data), str(target))
    assert engine.verify(str(target)) == []
    assert (tmp_path / "kept.tar.gz").read_bytes() == before


def test_a_backup_that_holds_more_than_the_earlier_one_takes_its_place(data, tmp_path):
    target, before = earlier(data, tmp_path)
    make_db(data / "connections.db", 2).close()
    manifest = engine.backup(str(data), str(target), force=True)
    assert "connections.db" in [entry["path"] for entry in manifest["databases"]]
    assert target.read_bytes() != before and engine.verify(str(target)) == []


def test_a_database_that_fails_the_integrity_check_stops_the_backup(data, tmp_path):
    make_db(data / "connections.db", 4000).close()
    target, before = earlier(data, tmp_path)
    size = os.path.getsize(str(data / "connections.db"))
    assert size > 8 * 4096
    with open(str(data / "connections.db"), "r+b") as handle:
        handle.seek(2 * 4096)
        handle.write(b"\xff" * 4096)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "connections.db" in str(caught.value) and "Nothing was written" in str(caught.value)
    still_good(target, before, tmp_path)
    assert leftovers(tmp_path) == []


def test_a_database_that_cannot_be_read_leaves_the_earlier_backup(data, tmp_path, monkeypatch):
    from test_server_backup_unreadable import refusing
    target, before = earlier(data, tmp_path)
    refusing(monkeypatch, "detect.db")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "detect.db" in str(caught.value) and "cannot be read" in str(caught.value)
    monkeypatch.undo()
    still_good(target, before, tmp_path)


# -- a data directory that changes while it is backed up ----------------------------------

def test_a_database_that_appears_while_the_others_are_copied_is_taken(data, tmp_path,
                                                                     monkeypatch):
    copy_one, made = engine._snapshot, []

    def snapshot(source, copy):
        if not made:
            made.append(source)
            make_db(data / "connections.db", 4).close()
        copy_one(source, copy)

    monkeypatch.setattr(engine, "_snapshot", snapshot)
    target = tmp_path / "late.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db", "connections.db"]
    assert manifest[engine.FOUND_KEY] == ["connections.db", "detect.db", "reports/reports.db",
                                          "trailgrep.db"]
    assert "databases/connections.db" in members(target)
    assert engine.verify(str(target)) == []
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert len(names_of(restored / "connections.db")) == 4


def test_databases_that_keep_appearing_stop_the_backup(data, tmp_path, monkeypatch):
    target, before = earlier(data, tmp_path)
    copy_one, made = engine._snapshot, []

    def snapshot(source, copy):
        made.append(source)
        make_db(data / ("late-%d.db" % len(made)), 1).close()
        copy_one(source, copy)

    monkeypatch.setattr(engine, "_snapshot", snapshot)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "keep appearing" in str(caught.value) and "Nothing was written" in str(caught.value)
    monkeypatch.undo()
    assert target.read_bytes() == before and engine.verify(str(target)) == []
    assert leftovers(tmp_path) == []


def test_a_database_that_goes_before_its_copy_is_no_database_of_the_directory(data, tmp_path,
                                                                             monkeypatch):
    copy_one = engine._snapshot

    def snapshot(source, copy):
        if os.path.basename(source) == "detect.db":
            os.unlink(source)
        copy_one(source, copy)

    monkeypatch.setattr(engine, "_snapshot", snapshot)
    target = tmp_path / "gone.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "trailgrep.db", "reports/reports.db"]
    assert manifest[engine.FOUND_KEY] == ["reports/reports.db", "trailgrep.db"]
    assert engine.verify(str(target)) == []


def test_a_database_that_goes_before_its_copy_stays_in_the_backup_that_has_it(data, tmp_path,
                                                                             monkeypatch):
    target, before = earlier(data, tmp_path)
    copy_one = engine._snapshot

    def snapshot(source, copy):
        if os.path.basename(source) == "detect.db":
            os.unlink(source)
        copy_one(source, copy)

    monkeypatch.setattr(engine, "_snapshot", snapshot)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "holds detect.db" in str(caught.value)
    monkeypatch.undo()
    still_good(target, before, tmp_path)


def test_a_database_that_is_written_while_it_is_backed_up_is_whole(data, tmp_path, monkeypatch):
    copy_one, written = engine._snapshot, []

    def snapshot(source, copy):
        copy_one(source, copy)
        for name in ("detect.db", "trailgrep.db"):
            with sqlite3.connect(str(data / name)) as db:
                db.execute("INSERT INTO things (name) VALUES ('meanwhile')")
            written.append(name)

    monkeypatch.setattr(engine, "_snapshot", snapshot)
    target = tmp_path / "busy.tar.gz"
    engine.backup(str(data), str(target))
    assert len(written) == 6 and engine.verify(str(target)) == []
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert names_of(restored / "detect.db") == FIVE                    # copied first
    assert names_of(restored / "trailgrep.db")[3:] == ["meanwhile"]   # copied second
    for name in ("detect.db", "trailgrep.db"):
        with sqlite3.connect(str(restored / name)) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


# -- a backup that is stopped part way ----------------------------------------------------

KILLED = """
import os, sys
from trailgrep.server import backup as engine
copy_one, seen = engine._snapshot, []
def snapshot(source, copy):
    seen.append(source)
    if len(seen) == 2:
        os._exit(9)                 # no `finally` runs: the process is gone
    copy_one(source, copy)
engine._snapshot = snapshot
engine.backup(sys.argv[1], sys.argv[2], force=True)
"""


def killed_part_way(data, target):
    import subprocess
    import sys
    source = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(engine.__file__))))
    env = dict(os.environ, PYTHONPATH=source, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-c", KILLED, str(data), str(target)],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=120)
    assert done.returncode == 9, done.stdout


def test_a_backup_killed_between_two_databases_leaves_the_earlier_one(data, tmp_path):
    target, before = earlier(data, tmp_path)
    killed_part_way(data, target)
    still_good(target, before, tmp_path)
    left = leftovers(tmp_path)
    assert len(left) == 1 and left[0].startswith(".trailgrep-backup-")
    assert os.stat(str(tmp_path / left[0])).st_mode & 0o777 == 0o700
    # The next backup is whole, and leaves alone what may be another backup at work.
    engine.backup(str(data), str(target), force=True)
    assert engine.verify(str(target)) == [] and leftovers(tmp_path) == left


def test_what_a_killed_backup_left_is_removed_once_it_is_old(data, tmp_path):
    import time
    target, before = earlier(data, tmp_path)
    killed_part_way(data, target)
    left = leftovers(tmp_path)
    assert len(left) == 1
    folder = tmp_path / left[0]
    assert sorted(os.listdir(str(folder))) != []                # copies of databases
    old = time.time() - engine.LEFTOVER_SECONDS - 60
    for path in [folder] + list(folder.iterdir()):
        os.utime(str(path), (old, old))
    (tmp_path / ".trailgrep-backup-notes").write_text("a file, not a work folder")
    os.utime(str(tmp_path / ".trailgrep-backup-notes"), (old, old))
    engine.backup(str(data), str(target), force=True)
    assert leftovers(tmp_path) == [".trailgrep-backup-notes"]
    assert engine.verify(str(target)) == []


def test_the_leftover_age_is_a_setting_with_limits(monkeypatch):
    assert engine.LEFTOVER_VARIABLE == "TRAILGREP_BACKUP_LEFTOVER_SECONDS"
    assert engine.DEFAULT_LEFTOVER_SECONDS == 86400.0
    for text, expected in (("", 86400.0), ("3600", 3600.0), ("1", 60.0), ("nonsense", 86400.0),
                           ("nan", 86400.0), ("1e12", 30 * 86400.0), ("-5", 60.0)):
        monkeypatch.setenv(engine.LEFTOVER_VARIABLE, text)
        assert engine._leftover_seconds() == expected, text


# -- the file is checked before it gets its name -------------------------------------------

def test_the_file_is_read_back_before_it_takes_the_place_of_the_earlier_one(data, tmp_path,
                                                                           monkeypatch):
    target, before = earlier(data, tmp_path)
    monkeypatch.setattr(engine, "verify", lambda path: ["the tape is torn"])
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    assert "the tape is torn" in str(caught.value) and "Nothing was replaced" in str(caught.value)
    monkeypatch.undo()
    still_good(target, before, tmp_path)
    assert leftovers(tmp_path) == []


def test_the_file_is_on_the_disk_before_it_gets_its_name(data, tmp_path, monkeypatch):
    order, sync, rename = [], os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda handle: (order.append("sync"), sync(handle))[1])
    monkeypatch.setattr(os, "replace",
                        lambda old, new: (order.append("name"), rename(old, new))[1])
    engine.backup(str(data), str(tmp_path / "synced.tar.gz"))
    assert order.count("name") == 1 and "sync" in order[:order.index("name")]


def test_a_folder_that_cannot_be_synced_does_not_fail_a_backup_that_is_in_place(
        data, tmp_path, monkeypatch):
    import errno
    sync = os.fsync

    def fsync(handle):
        import stat
        if stat.S_ISDIR(os.fstat(handle).st_mode):
            raise OSError(errno.EINVAL, "Invalid argument")
        return sync(handle)

    monkeypatch.setattr(os, "fsync", fsync)
    target = tmp_path / "share.tar.gz"
    engine.backup(str(data), str(target))
    monkeypatch.undo()
    assert engine.verify(str(target)) == []


# -- the file is held to its manifest ------------------------------------------------------

def edited(change):
    """For `rewrite`: let `change(manifest)` alter the manifest of a backup."""
    def apply(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        change(manifest)
        return json.dumps(manifest).encode("utf-8")
    return apply


def refused(bad, tmp_path, words):
    """The file fails `verify` with `words`, and `restore` writes nothing."""
    problems = engine.verify(str(bad))
    assert any(words in problem for problem in problems), problems
    into = tmp_path / "never"
    with pytest.raises(BackupError) as caught:
        engine.restore(str(bad), str(into))
    assert words in str(caught.value) and "Nothing was restored" in str(caught.value)
    assert not into.exists() or os.listdir(str(into)) == []
    code, out, err = run(tmp_path, "restore", str(bad), "--check")
    assert code == 1 and words in err


def test_the_manifest_says_which_databases_the_data_directory_held(data, tmp_path):
    target, _ = earlier(data, tmp_path)
    manifest = engine.read_manifest(str(target))
    assert manifest["databases_found"] == ["detect.db", "reports/reports.db", "trailgrep.db"]
    assert sorted(entry["path"] for entry in manifest["databases"]) == manifest["databases_found"]


def test_a_manifest_that_drops_a_database_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)

    def drop(manifest):
        manifest["databases"] = [entry for entry in manifest["databases"]
                                 if entry["path"] != "detect.db"]

    bad = tmp_path / "dropped.tar.gz"
    rewrite(good, bad, edited(drop))
    refused(bad, tmp_path, "the data directory held detect.db when the backup was made")
    assert any("its manifest does not name" in problem for problem in engine.verify(str(bad)))


def test_a_file_without_a_database_the_data_directory_held_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)

    def drop(manifest):
        manifest["databases"] = [entry for entry in manifest["databases"]
                                 if entry["path"] != "detect.db"]

    def without(name, content):
        return None if name == "databases/detect.db" else edited(drop)(name, content)

    bad = tmp_path / "short.tar.gz"
    rewrite(good, bad, without)
    refused(bad, tmp_path, "the data directory held detect.db when the backup was made")


def test_a_database_the_manifest_does_not_name_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)

    def forget(manifest):
        manifest["databases"] = [entry for entry in manifest["databases"]
                                 if entry["path"] != "detect.db"]
        manifest["databases_found"].remove("detect.db")

    bad = tmp_path / "extra.tar.gz"
    rewrite(good, bad, edited(forget))
    refused(bad, tmp_path, "the backup holds detect.db, which its manifest does not name")


def test_a_database_named_twice_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)
    bad = tmp_path / "twice.tar.gz"
    rewrite(good, bad, edited(lambda manifest: manifest["databases"].append(
        dict(manifest["databases"][0]))))
    refused(bad, tmp_path, "the manifest names detect.db more than once")


def test_a_database_that_is_in_the_file_twice_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)
    bad = tmp_path / "doubled.tar.gz"
    with tarfile.open(str(good)) as old, tarfile.open(str(bad), "w:gz") as new:
        for member in old.getmembers():
            content = old.extractfile(member).read()
            for _ in range(2 if member.name == "databases/detect.db" else 1):
                info = tarfile.TarInfo(member.name)
                info.size = len(content)
                new.addfile(info, io.BytesIO(content))
    refused(bad, tmp_path, "the backup holds detect.db more than once")


def test_a_list_of_found_databases_that_is_no_list_is_refused(data, tmp_path):
    good, _ = earlier(data, tmp_path)
    bad = tmp_path / "odd.tar.gz"
    rewrite(good, bad, edited(lambda manifest: manifest.update(databases_found="all of them")))
    refused(bad, tmp_path, "is not a list of names")


def test_a_backup_without_the_store_does_not_verify(data, tmp_path):
    good, _ = earlier(data, tmp_path)

    def drop(manifest):
        manifest["databases"] = [entry for entry in manifest["databases"]
                                 if entry["path"] != "trailgrep.db"]
        manifest["databases_found"].remove("trailgrep.db")

    def without(name, content):
        return None if name == "databases/trailgrep.db" else edited(drop)(name, content)

    bad = tmp_path / "storeless.tar.gz"
    rewrite(good, bad, without)
    assert any("holds no trailgrep.db" in problem for problem in engine.verify(str(bad)))
    code, out, err = run(tmp_path, "restore", str(bad), "--check")
    assert code == 1 and "holds no trailgrep.db" in err


def test_a_backup_made_before_the_list_was_recorded_still_verifies_and_restores(data, tmp_path):
    good, _ = earlier(data, tmp_path)
    older = tmp_path / "older.tar.gz"
    rewrite(good, older, edited(lambda manifest: manifest.pop("databases_found")))
    assert "databases_found" not in engine.read_manifest(str(older))
    assert engine.verify(str(older)) == []
    restored = tmp_path / "restored"
    engine.restore(str(older), str(restored))
    assert names_of(restored / "detect.db") == FIVE
    # And it still counts as the earlier backup that a new one must not fall short of.
    os.unlink(str(data / "detect.db"))
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(older), force=True)
    assert "holds detect.db" in str(caught.value)


# -- the listing ---------------------------------------------------------------------------

def test_the_listing_names_what_is_broken_only_to_a_caller_that_asks(data):
    damage_header(data / "detect.db")
    (data / "cache.sqlite").write_text("no database")
    found, other = engine.find_databases(str(data))              # as before
    assert found == ["trailgrep.db", "reports/reports.db"] and other["files"] == 4
    broken = []
    found, other = engine.find_databases(str(data), None, broken)
    assert found == ["trailgrep.db", "reports/reports.db"] and other["files"] == 2
    assert broken == ["cache.sqlite (it does not start as a SQLite database does)",
                      "detect.db (it does not start as a SQLite database does)"]


def test_the_side_files_of_a_database_that_is_there_are_its_own(data, tmp_path):
    open_one = make_db(data / "connections.db", 4, wal=True)
    try:
        assert os.path.isfile(str(data / "connections.db-wal"))
        broken = []
        found, other = engine.find_databases(str(data), None, broken)
        assert broken == [] and "connections.db" in found and other["files"] == 2
        target = tmp_path / "wal.tar.gz"
        engine.backup(str(data), str(target))
        assert engine.verify(str(target)) == []
    finally:
        open_one.close()


def test_the_names_trailgrep_gives_its_databases_are_all_known():
    """A service that keeps a file of its own names it in the code. Every such name has
    to be in `DATABASE_NAMES`, or a damaged file of that name in a sub-folder would be
    "another file" to the backup."""
    import re
    from trailgrep.detect.state import FILE_NAME
    assert engine.STORE_FILE in engine.DATABASE_NAMES and FILE_NAME in engine.DATABASE_NAMES
    source = os.path.dirname(os.path.dirname(os.path.abspath(engine.__file__)))
    #: Made by a benchmark in a folder of its own, never in a data directory.
    elsewhere = {"empty.db"}
    named = set()
    for folder, _, files in os.walk(source):
        for name in files:
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    for found in re.findall(r"""["']([\w./-]*\w\.db)["']""", handle.read()):
                        named.add(found.rsplit("/", 1)[-1])
    assert named - elsewhere and named - elsewhere <= set(engine.DATABASE_NAMES), named


# -- the command that keeps a recovery copy fresh -----------------------------------------

def test_the_recovery_copy_stays_until_the_database_is_whole_again(data, tmp_path):
    from trailgrep.cli.context import Deps
    from trailgrep.cli.main import main as cli_main
    target = tmp_path / "warm.tar.gz"
    whole = (data / "detect.db").read_bytes()
    times, copies = [], []

    def sleep(seconds):
        times.append(seconds)
        copies.append(target.read_bytes())
        assert engine.verify(str(target)) == []
        if len(times) == 1:
            damage_header(data / "detect.db")
        if len(times) == 2:
            (data / "detect.db").write_bytes(whole)
            with sqlite3.connect(str(data / "detect.db")) as db:
                db.execute("INSERT INTO things (name) VALUES ('mended')")
        if len(times) == 3:
            raise KeyboardInterrupt

    err = io.StringIO()
    try:
        cli_main(["--data-dir", str(data), "backup", str(target), "--every", "30", "--force"],
                 env={}, stdout=io.StringIO(), stderr=err, stdin=io.StringIO(""),
                 deps=Deps(clock=lambda: NOW + sum(times), sleep=sleep))
    except KeyboardInterrupt:
        pass
    assert times == [30, 30, 30]
    assert "Backup failed" in err.getvalue() and "detect.db" in err.getvalue()
    assert copies[0] == copies[1] and copies[2] != copies[1]
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert names_of(restored / "detect.db") == FIVE + ["mended"]


# -- a link that has the name of a database ------------------------------------------------

def test_a_link_with_the_name_of_a_database_is_not_passed_over(data, tmp_path):
    """The server reads its database through the link; the backup does not follow
    links, and used to write a backup without that database and say nothing."""
    target, before = earlier(data, tmp_path)
    elsewhere = tmp_path / "other-disk"
    elsewhere.mkdir()
    os.replace(str(data / "detect.db"), str(elsewhere / "detect.db"))
    os.symlink(str(elsewhere / "detect.db"), str(data / "detect.db"))
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target), force=True)
    said = str(caught.value)
    assert "detect.db (it is a link" in said and "Nothing was written" in said
    still_good(target, before, tmp_path)
    # A link of another name, deeper down, is still passed over.
    os.unlink(str(data / "detect.db"))
    os.replace(str(elsewhere / "detect.db"), str(data / "detect.db"))
    os.symlink(str(data / "notes.txt"), str(data / "lookups" / "latest.db"))
    engine.backup(str(data), str(target), force=True)
    assert engine.verify(str(target)) == []


def test_a_work_folder_that_is_in_use_is_not_taken_for_a_leftover(data, tmp_path):
    """Only what was put into it last counts, however deep and however old the folder."""
    import time
    old = time.time() - engine.LEFTOVER_SECONDS - 60
    busy = tmp_path / ".trailgrep-backup-busy"
    (busy / ".trailgrep-verify-x").mkdir(parents=True)
    (busy / ".trailgrep-verify-x" / "db-0").write_text("being unpacked")
    for path in (busy, busy / ".trailgrep-verify-x"):
        os.utime(str(path), (old, old))
    engine.backup(str(data), str(tmp_path / "beside.tar.gz"))
    assert leftovers(tmp_path) == [".trailgrep-backup-busy"]
    os.utime(str(busy / ".trailgrep-verify-x" / "db-0"), (old, old))
    engine.backup(str(data), str(tmp_path / "beside.tar.gz"), force=True)
    assert leftovers(tmp_path) == []


# -- a backup that is written into the data directory itself -------------------------------

def test_a_backup_into_the_data_directory_does_not_copy_its_own_copies(data, tmp_path):
    """The directory is listed again while the copies of the first pass are in a work
    folder inside it. They are not databases of the server."""
    target = data / "backups.tar.gz"
    for force in (False, True):
        manifest = engine.backup(str(data), str(target), force=force)
        assert [entry["path"] for entry in manifest["databases"]] == [
            "detect.db", "trailgrep.db", "reports/reports.db"]
        assert engine.verify(str(target)) == [] and leftovers(data) == []


def test_what_a_killed_restore_or_backup_left_in_the_data_directory_is_not_backed_up(
        data, tmp_path):
    for folder in (".trailgrep-restore-k1", ".trailgrep-backup-k2", ".trailgrep-verify-k3"):
        make_db(data / folder / "db-0", 2).close()
    manifest = engine.backup(str(data), str(tmp_path / "clean.tar.gz"))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db"]
