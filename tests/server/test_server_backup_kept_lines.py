"""The syslog lines that are kept on disk over a stop are not part of a backup.

A backup holds the databases of the data directory. The lines a listener could not
store when it stopped lie in `intake-spool/` in the same directory until the server
that starts next stores them. They are events on their way, as collected objects are,
and a file of them is only true for the moment it was written: a line leaves it as
soon as it is stored. A backup that held the folder would, restored a day later, hand
over lines that were stored the day before.

So the folder is counted with the other files a backup does not take, a backup of a
data directory that holds one is written and verifies, and a restore, also one with
`--force`, leaves the folder that is in the data directory as it is.
"""

import os

from server_testlib import NOW
from test_server_platform_backup import (  # noqa: F401 - `data` is a fixture
    data, members, names_of)

from trailgrep.intake.spool import FOLDER, Spool
from trailgrep.server import backup as engine

LISTENER = "lsn_0123456789abcdef"
KEPT = [("<13>kept over the stop %d" % number, "192.0.2.7", 1797768000.0 + number, 24, "udp",
         "cr_0123456789abcdef") for number in range(3)]
OTHER_FILES = 2                                          # what the `data` fixture has


def kept_in(folder):
    """Three kept lines of a listener in a data directory. Returns the file's bytes."""
    spool = Spool.under(str(folder))
    spool.write(LISTENER, KEPT)
    with open(spool.path(LISTENER), "rb") as handle:
        return handle.read()


def test_a_backup_does_not_take_the_kept_lines_and_counts_their_file(data, tmp_path):
    without = engine.backup(str(data), str(tmp_path / "without.tar.gz"), now=NOW)
    written = kept_in(data)
    target = tmp_path / "with.tar.gz"
    manifest = engine.backup(str(data), str(target), now=NOW)

    assert members(target) == members(tmp_path / "without.tar.gz")
    assert not any(FOLDER in name for name in members(target))
    assert manifest["databases"] == without["databases"]
    assert manifest["not_included"] == {
        "files": OTHER_FILES + 1, "bytes": without["not_included"]["bytes"] + len(written)}
    assert engine.verify(str(target)) == []


def test_a_restore_into_an_empty_folder_brings_no_kept_lines(data, tmp_path):
    kept_in(data)
    target = tmp_path / "nightly.tar.gz"
    engine.backup(str(data), str(target), now=NOW)
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert not os.path.exists(str(restored / FOLDER))
    assert Spool.under(str(restored)).idents() == []


def test_a_forced_restore_leaves_the_kept_lines_of_the_data_directory_where_they_are(
        data, tmp_path):
    """The server was stopped for the restore, and what it could not store then is
    still to be stored by the one that starts on the restored state."""
    target = tmp_path / "nightly.tar.gz"
    engine.backup(str(data), str(target), now=NOW)
    written = kept_in(data)                              # kept after the backup was made

    found = engine.restore(str(target), str(data), force=True, now=NOW + 86400)
    spool = Spool.under(str(data))
    with open(spool.path(LISTENER), "rb") as handle:
        assert handle.read() == written
    assert spool.read(LISTENER) == KEPT
    assert not any(FOLDER in path for path in found["set_aside"])
    assert not os.path.exists(os.path.join(found["replaced_into"], FOLDER))
    assert names_of(data / "detect.db") == ["thing-%d" % number for number in range(5)]


def test_a_file_of_kept_lines_that_was_set_aside_does_not_stop_a_backup(data, tmp_path):
    spool = Spool.under(str(data))
    kept_in(data)
    with open(spool.path(LISTENER), "r+b") as handle:
        handle.write(b"\x00" * 16)                       # as a stray write leaves it
    assert spool.set_aside(LISTENER) == LISTENER + ".unreadable-1"
    target = tmp_path / "nightly.tar.gz"
    manifest = engine.backup(str(data), str(target), now=NOW)
    assert manifest["not_included"]["files"] == OTHER_FILES + 1
    assert engine.verify(str(target)) == []
