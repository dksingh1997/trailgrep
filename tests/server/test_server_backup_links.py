"""A backup takes the databases behind links, and knows a damaged database wherever it is.

A database that was moved to a bigger disk and linked back is opened by the server
through the link. The backup used to pass links over: a linked database stopped it, and
a database in a linked folder was left out without a word, of a backup that then passed
its check. Links are followed now. A link that leads nowhere stops the backup, because
what it led to may have been a database.

A file that had the name of a database counted as one only directly in the data
directory, or under one of Trailgrep's own names. Deeper down a damaged database of
another name was "another file". Now the name counts everywhere, and so does what is
left of a database's header after its first bytes were overwritten.
"""

import os
import sqlite3

import pytest
from server_testlib import NOW
from test_server_backup_whole import damage_header, earlier, leftovers
from test_server_platform_backup import (  # noqa: F401 - `data` is a fixture
    data, make_db, members, names_of, run)

from trailgrep.server import backup as engine
from trailgrep.server.backup import BackupError

THREE = ["detect.db", "trailgrep.db", "reports/reports.db"]


def paths(manifest):
    return [entry["path"] for entry in manifest["databases"]]


def other_disk(tmp_path):
    disk = tmp_path / "bigger-disk"
    disk.mkdir(exist_ok=True)
    return disk


def move_and_link(data, tmp_path, name, relative=False):
    """What an operator does with a file or a folder that outgrew its disk."""
    disk = other_disk(tmp_path)
    kept = disk / os.path.basename(name)
    os.replace(str(data / name), str(kept))
    aim = os.path.relpath(str(kept), str((data / name).parent)) if relative else str(kept)
    os.symlink(aim, str(data / name))
    return kept


# -- the reported shape -------------------------------------------------------------------

def test_a_database_behind_a_link_is_in_the_backup_that_takes_the_place_of_the_last_one(
        data, tmp_path):
    make_db(data / "connections.db", 5).close()
    recovery, before = earlier(data, tmp_path, "latest.tar.gz")
    assert "databases/connections.db" in members(recovery)          # the last good copy
    move_and_link(data, tmp_path, "connections.db")
    assert len(names_of(data / "connections.db")) == 5              # as the server reads it

    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(recovery), "--force")
    assert code == 0, err
    assert "connections.db" in out
    assert "databases/connections.db" in members(recovery)
    code, out, err = run(tmp_path, "restore", str(recovery), "--check")
    assert code == 0 and "is complete" in out and "connections.db" in out
    restored = tmp_path / "restored"
    engine.restore(str(recovery), str(restored))
    assert len(names_of(restored / "connections.db")) == 5
    assert not os.path.islink(str(restored / "connections.db"))     # a file of its own


@pytest.mark.parametrize("relative", [False, True])
def test_a_database_in_a_linked_folder_is_in_the_backup(data, tmp_path, relative):
    move_and_link(data, tmp_path, "reports", relative)
    target = tmp_path / "tuesday.tar.gz"                            # a new name every night
    manifest = engine.backup(str(data), str(target), now=NOW)
    assert paths(manifest) == THREE
    assert manifest[engine.FOUND_KEY] == sorted(THREE)
    assert "databases/reports/reports.db" in members(target)
    assert engine.verify(str(target)) == []
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert names_of(restored / "reports" / "reports.db") == ["thing-0"]
    assert not os.path.islink(str(restored / "reports"))


def test_the_command_takes_a_linked_folder_and_the_check_agrees(data, tmp_path):
    recovery, before = earlier(data, tmp_path, "latest.tar.gz")
    move_and_link(data, tmp_path, "reports")
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(recovery), "--force")
    assert code == 0, err
    assert "reports/reports.db" in out
    assert "databases/reports/reports.db" in members(recovery)
    assert run(tmp_path, "restore", str(recovery), "--check")[0] == 0


def test_a_link_of_another_name_to_a_database_is_taken_under_the_name_of_the_link(
        data, tmp_path):
    make_db(other_disk(tmp_path) / "state-of-a-plugin", 4).close()
    (data / "plugins").mkdir()
    os.symlink(str(other_disk(tmp_path) / "state-of-a-plugin"), str(data / "plugins" / "state"))
    target = tmp_path / "named.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert paths(manifest) == ["detect.db", "trailgrep.db", "plugins/state",
                               "reports/reports.db"]
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert len(names_of(restored / "plugins" / "state")) == 4


def test_a_link_to_a_link_to_a_database_is_followed(data, tmp_path):
    kept = move_and_link(data, tmp_path, "detect.db")
    os.replace(str(kept), str(kept) + ".real")
    os.symlink(str(kept) + ".real", str(kept))                      # link -> link -> file
    manifest = engine.backup(str(data), str(tmp_path / "chain.tar.gz"))
    assert paths(manifest) == THREE


def test_rows_in_the_write_ahead_log_of_a_linked_database_are_in_the_backup(data, tmp_path):
    kept = other_disk(tmp_path) / "connections.db"
    make_db(kept, 3, wal=True).close()
    os.symlink(str(kept), str(data / "connections.db"))
    writer = sqlite3.connect(str(data / "connections.db"))          # as the server opens it
    try:
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        writer.execute("INSERT INTO things (name) VALUES ('only in the log')")
        writer.commit()
        logs = [log for log in (str(kept) + "-wal", str(data / "connections.db-wal"))
                if os.path.isfile(log)]
        assert logs and os.path.getsize(logs[0]) > 0
        target = tmp_path / "wal.tar.gz"
        engine.backup(str(data), str(target))
    finally:
        writer.close()
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert names_of(restored / "connections.db")[-1] == "only in the log"


def test_files_behind_a_linked_folder_are_counted_with_what_is_not_in_the_backup(data, tmp_path):
    move_and_link(data, tmp_path, "lookups")
    manifest = engine.backup(str(data), str(tmp_path / "counted.tar.gz"))
    assert manifest["not_included"] == {
        "files": 2, "bytes": len("host,owner\nweb-1,team-a\n") + len("not a database")}


def test_two_links_to_one_folder_give_the_database_under_both_names(data, tmp_path):
    kept = move_and_link(data, tmp_path, "reports")
    os.symlink(str(kept), str(data / "reports-too"))
    manifest = engine.backup(str(data), str(tmp_path / "twice.tar.gz"))
    assert paths(manifest) == THREE + ["reports-too/reports.db"]


# -- links that lead back, or nowhere ------------------------------------------------------

def test_a_link_that_leads_back_into_the_data_directory_ends(data, tmp_path):
    os.symlink(str(data), str(data / "self"))
    os.symlink(".", str(data / "here"))
    os.symlink(str(tmp_path), str(data / "up"))                     # the folder above
    os.symlink(str(data), str(data / "reports" / "back"))
    make_db(tmp_path / "beside" / "theirs.db", 2).close()
    target = tmp_path / "loops.tar.gz"
    manifest = engine.backup(str(data), str(target))
    # Everything once where it is, and what the link above leads to that is not the
    # data directory itself.
    assert paths(manifest) == THREE + ["up/beside/theirs.db"]
    assert engine.verify(str(target)) == []
    assert leftovers(tmp_path) == []


def test_a_link_to_itself_stops_the_backup_and_is_named(data, tmp_path):
    os.symlink("round", str(data / "round"))
    target = tmp_path / "round.tar.gz"
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target))
    said = str(caught.value)
    assert "round (" in said and "cannot be read" in said and "Nothing was written" in said
    assert not target.exists() and leftovers(tmp_path) == []


@pytest.mark.parametrize("name", ["connections.db", "objects", "lookups/latest.csv"])
def test_a_link_that_leads_nowhere_stops_the_backup_and_the_earlier_one_stays(
        data, tmp_path, name):
    """A disk that is not mounted looks like this."""
    recovery, before = earlier(data, tmp_path, "latest.tar.gz")
    os.symlink(str(tmp_path / "not-mounted" / "there"), str(data / name))
    for target, force in ((recovery, True), (tmp_path / "tuesday.tar.gz", False)):
        with pytest.raises(BackupError) as caught:
            engine.backup(str(data), str(target), force=force)
        said = str(caught.value)
        assert "%s (a link to " % name in said and "which is not there" in said
        assert "Nothing was written" in said
    assert recovery.read_bytes() == before and engine.verify(str(recovery)) == []
    assert not (tmp_path / "tuesday.tar.gz").exists() and leftovers(tmp_path) == []
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(recovery), "--force")
    assert code == 1 and name in err and out == ""


def test_a_link_whose_target_is_back_is_taken_again(data, tmp_path):
    kept = move_and_link(data, tmp_path, "detect.db")
    os.replace(str(kept), str(kept) + ".away")
    with pytest.raises(BackupError):
        engine.backup(str(data), str(tmp_path / "away.tar.gz"))
    os.replace(str(kept) + ".away", str(kept))
    assert paths(engine.backup(str(data), str(tmp_path / "back.tar.gz"))) == THREE


# -- a damaged database of another name, deeper down ---------------------------------------

@pytest.mark.parametrize("name", ["archive/2025.sqlite", "plugins/own/state.db",
                                  "objects/bucket/Export.SQLITE3", "lookups/assets.db"])
def test_a_damaged_database_of_another_name_in_a_folder_stops_the_backup(data, tmp_path, name):
    make_db(data / name, 6).close()
    monday = tmp_path / "monday.tar.gz"
    assert name in paths(engine.backup(str(data), str(monday), now=NOW))
    before = monday.read_bytes()
    damage_header(data / name)
    tuesday = tmp_path / "tuesday.tar.gz"                           # a new name every night
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tuesday), now=NOW + 86400)
    said = str(caught.value)
    assert "%s (it does not start as a SQLite database does)" % name in said
    assert "has the name of a database" in said and "Nothing was written" in said
    assert not tuesday.exists() and monday.read_bytes() == before
    assert leftovers(tmp_path) == []
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(tuesday))
    assert code == 1 and name in err and out == ""


@pytest.mark.parametrize("name", ["lookups/assets.db", "objects/bucket/export.sqlite"])
def test_a_file_with_the_name_of_a_database_has_to_be_one_in_a_folder_too(data, tmp_path, name):
    (data / name).parent.mkdir(parents=True, exist_ok=True)
    (data / name).write_text("host,owner\n")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "named.tar.gz"))
    assert name in str(caught.value) and "move it out of the data directory" in str(caught.value)


@pytest.mark.parametrize("name,wal", [("plugins/state", False), ("keep/the-ledger", True),
                                      ("journal.bin", False)])
def test_a_database_without_a_database_name_is_known_by_what_is_left_of_its_header(
        data, tmp_path, name, wal):
    make_db(data / name, 6, wal=wal).close()
    monday = tmp_path / "monday.tar.gz"
    assert name in paths(engine.backup(str(data), str(monday), now=NOW))
    damage_header(data / name)
    tuesday = tmp_path / "tuesday.tar.gz"
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tuesday), now=NOW + 86400)
    said = str(caught.value)
    assert said.startswith("This file in ")
    assert "is a database by its name or by what is left of its header" in said
    assert "%s (its first bytes were overwritten" % name in said
    assert "header of a SQLite database" in said and "Nothing was written" in said
    assert not tuesday.exists() and engine.verify(str(monday)) == []


@pytest.mark.parametrize("page", [512, 1024, 4096, 8192, 32768, 65536])
def test_what_is_left_of_a_header_is_known_for_every_page_size(tmp_path, page):
    path = tmp_path / ("p%d" % page)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA page_size = %d" % page)
    conn.execute("CREATE TABLE things (id INTEGER PRIMARY KEY, name TEXT)")
    conn.commit()
    conn.close()
    whole = engine._start_of(str(path))
    assert whole[:16] == b"SQLite format 3\x00" and not engine._was_sqlite(whole)
    damage_header(path)
    assert engine._was_sqlite(engine._start_of(str(path)))


def test_a_file_that_never_was_a_database_is_not_taken_for_what_is_left_of_one(data, tmp_path):
    (data / "zeros").write_bytes(b"\x00" * 8192)
    (data / "short").write_bytes(b"\x00" * 16 + b"\x10\x00\x01\x01")
    (data / "pattern").write_bytes(bytes(range(256)) * 16)
    rest = b"x" * 100
    (data / "nearly").write_bytes(b"\x00" * 16 + b"\x10\x00\x01\x01\x00\x40\x20\x21" + rest)
    (data / "odd-page").write_bytes(b"\x00" * 16 + b"\x10\x01\x01\x01\x00\x40\x20\x20" + rest)
    (data / "version-3").write_bytes(b"\x00" * 16 + b"\x10\x00\x03\x01\x00\x40\x20\x20" + rest)
    manifest = engine.backup(str(data), str(tmp_path / "plain.tar.gz"))
    assert paths(manifest) == THREE and manifest["not_included"]["files"] == 8


# -- what has the name of a database and is no file ------------------------------------------

def test_a_folder_with_the_name_of_one_of_the_databases_stops_the_backup(data, tmp_path):
    (data / "connections.db").mkdir()
    (data / "connections.db" / "inside.txt").write_text("not what the server expects here")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "folder.tar.gz"))
    assert "connections.db (it is a folder)" in str(caught.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_pipe_with_the_name_of_a_database_stops_the_backup_and_is_never_opened(data, tmp_path):
    os.mkfifo(str(data / "connections.db"))
    os.mkfifo(str(data / "lookups" / "feed"))                       # of another name: passed over
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "pipe.tar.gz"))
    said = str(caught.value)
    assert "connections.db (it is not a regular file)" in said and "feed" not in said
    os.unlink(str(data / "connections.db"))
    assert paths(engine.backup(str(data), str(tmp_path / "pipe.tar.gz"))) == THREE


# -- the listing ---------------------------------------------------------------------------

def test_the_listing_follows_links_and_names_what_it_could_not_look_at(data, tmp_path):
    move_and_link(data, tmp_path, "reports")
    os.symlink(str(tmp_path / "gone"), str(data / "lookups" / "feed"))
    make_db(data / "plugins" / "state", 2).close()
    damage_header(data / "plugins" / "state")
    found, other = engine.find_databases(str(data))                 # a caller that asks nothing
    assert found == THREE and other["files"] == 4
    blocked, broken = [], []
    found, other = engine.find_databases(str(data), blocked, broken)
    assert found == THREE and other["files"] == 2
    assert blocked == ["lookups/feed (a link to %s, which is not there)" % (tmp_path / "gone")]
    assert broken == ["plugins/state (its first bytes were overwritten, and what follows them "
                      "is the header of a SQLite database)"]
