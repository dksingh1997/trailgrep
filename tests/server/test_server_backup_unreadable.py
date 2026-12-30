"""A backup never leaves a database out because it could not look at it.

A database is recognised by its first bytes. A file whose first bytes cannot be read,
or a folder that cannot be listed, may be or hold a database: the backup cannot tell.
It used to count such a file with the lookup tables and logs it does not take, write
the rest, and pass its own verification. Now it stops and names what it could not
read, and writes nothing.
"""

import builtins
import errno
import os

import pytest
from test_server_platform_backup import data, make_db, members, run  # noqa: F401 - `data` is a fixture

from trailgrep.server import backup as engine
from trailgrep.server.backup import BackupError

needs_permissions = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="permission bits do not stop this user from reading")


def refusing(monkeypatch, name, error=errno.EACCES):
    """Make the backup module unable to open the file `name`, whoever runs the test."""
    def opened(path, *args, **kwargs):
        if os.path.basename(str(path)) == name:
            raise OSError(error, os.strerror(error), str(path))
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(engine, "open", opened, raising=False)


def unlistable(monkeypatch, name, error=errno.EACCES):
    """Make the folder `name` impossible to list, whoever runs the test."""
    real = os.scandir

    def scandir(path="."):
        if os.path.basename(str(path)) == name:
            raise OSError(error, os.strerror(error), str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


def test_a_database_that_cannot_be_read_stops_the_backup_and_is_named(data, tmp_path,
                                                                     monkeypatch):
    refusing(monkeypatch, "detect.db")
    target = tmp_path / "k.tar.gz"
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target))
    said = str(caught.value)
    assert "detect.db" in said and "Permission denied" in said
    assert "Nothing was written" in said
    assert not target.exists()
    assert sorted(os.listdir(str(tmp_path))) == ["data"]        # no leftovers


def test_a_database_in_a_folder_is_named_with_its_folder(data, tmp_path, monkeypatch):
    refusing(monkeypatch, "reports.db", errno.EIO)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "k.tar.gz"))
    assert "reports/reports.db" in str(caught.value)
    assert not (tmp_path / "k.tar.gz").exists()


def test_a_folder_that_cannot_be_listed_stops_the_backup_and_is_named(data, tmp_path,
                                                                     monkeypatch):
    unlistable(monkeypatch, "reports")
    target = tmp_path / "k.tar.gz"
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target))
    said = str(caught.value)
    assert "reports/" in said and "Permission denied" in said
    assert not target.exists()


def test_an_unreadable_store_is_said_to_be_unreadable_and_not_absent(data, tmp_path,
                                                                    monkeypatch):
    refusing(monkeypatch, "trailgrep.db")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "k.tar.gz"))
    said = str(caught.value)
    assert "trailgrep.db" in said and "cannot be read" in said
    assert "holds no" not in said


def test_every_file_that_cannot_be_read_is_named_at_once(data, tmp_path, monkeypatch):
    def opened(path, *args, **kwargs):
        if os.path.basename(str(path)) in ("detect.db", "assets.csv"):
            raise OSError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(engine, "open", opened, raising=False)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path / "k.tar.gz"))
    said = str(caught.value)
    # Also the lookup file: nobody can say that it is not a database.
    assert "detect.db" in said and "lookups/assets.csv" in said


def test_a_file_that_is_gone_since_the_folder_was_listed_is_no_failure(data, tmp_path,
                                                                      monkeypatch):
    refusing(monkeypatch, "notes.txt", errno.ENOENT)
    target = tmp_path / "k.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db"]
    assert engine.verify(str(target)) == []


def test_the_folder_a_file_system_keeps_for_itself_is_passed_over(data, tmp_path, monkeypatch):
    """`lost+found` is at the top of a volume and readable by root only. A data
    directory that is a volume must still be backed up by the user of the server."""
    (data / "lost+found").mkdir()
    unlistable(monkeypatch, "lost+found")
    target = tmp_path / "k.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert len(manifest["databases"]) == 3
    assert engine.verify(str(target)) == []


def test_finding_databases_tells_a_caller_what_it_could_not_read(data, monkeypatch):
    refusing(monkeypatch, "detect.db")
    unlistable(monkeypatch, "reports")
    blocked = []
    found, other = engine.find_databases(str(data), blocked)
    assert found == ["trailgrep.db"]
    assert blocked == ["detect.db (Permission denied)", "reports/ (Permission denied)"]
    # What could not be read is not counted with the files a backup does not take.
    assert other == {"files": 2, "bytes": len("host,owner\nweb-1,team-a\n")
                     + len("not a database")}


def test_the_command_fails_and_names_the_database(data, tmp_path, monkeypatch):
    refusing(monkeypatch, "detect.db")
    target = tmp_path / "cli.tar.gz"
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target))
    assert code == 1 and out == ""
    assert "detect.db" in err and "cannot be read" in err
    assert not target.exists()


@needs_permissions
def test_a_database_without_read_permission_is_not_left_out(data, tmp_path):
    hidden = data / "detect.db"
    os.chmod(str(hidden), 0)
    try:
        target = tmp_path / "k.tar.gz"
        with pytest.raises(BackupError) as caught:
            engine.backup(str(data), str(target))
        assert "detect.db" in str(caught.value)
        assert not target.exists()
    finally:
        os.chmod(str(hidden), 0o600)
    # Readable again, it is in the backup like the others.
    manifest = engine.backup(str(data), str(tmp_path / "k.tar.gz"))
    assert "detect.db" in [entry["path"] for entry in manifest["databases"]]


@needs_permissions
def test_a_folder_without_permission_is_not_left_out(data, tmp_path):
    folder = data / "reports"
    os.chmod(str(folder), 0)
    try:
        with pytest.raises(BackupError) as caught:
            engine.backup(str(data), str(tmp_path / "k.tar.gz"))
        assert "reports/" in str(caught.value)
    finally:
        os.chmod(str(folder), 0o700)
    assert members(_made(data, tmp_path)) == [
        "databases/detect.db", "databases/reports/reports.db", "databases/trailgrep.db",
        "manifest.json"]


def _made(data, tmp_path):
    target = tmp_path / "again.tar.gz"
    engine.backup(str(data), str(target))
    return target


def test_a_readable_data_directory_is_backed_up_as_before(data, tmp_path):
    make_db(data / "connections.db", 2).close()
    target = tmp_path / "k.tar.gz"
    manifest = engine.backup(str(data), str(target))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "connections.db", "detect.db", "trailgrep.db", "reports/reports.db"]
    assert manifest["not_included"]["files"] == 2
    assert engine.verify(str(target)) == []
