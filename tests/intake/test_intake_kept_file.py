"""The file a listener's lines are kept in over a stop (`trailgrep.intake.spool`).

What the service does with it is in `test_intake_kept_at_stop.py`. Here: the file is
written whole or not at all, a file that is not what was written is never read as if
it were, and nothing but the name of a listener decides where a file lies.
"""

import errno
import hashlib
import json
import os

import pytest

from trailgrep.intake import buffer as buffer_module
from trailgrep.intake import spool as spool_module
from trailgrep.intake.listener import LINE_OVERHEAD
from trailgrep.intake.spool import Spool, Unreadable, fit

IDENT = "lsn_0123456789abcdef"
RECEIVER = "cr_0123456789abcdef"
MOMENT = 1797768000.25


def line(number, text=None, size=None):
    text = "<13>line %d" % number if text is None else text
    return (text, "192.0.2.%d" % (7 + number % 3), MOMENT + number,
            len(text.encode("utf-8")) if size is None else size, "udp", RECEIVER)


def lines(count):
    return [line(number) for number in range(count)]


@pytest.fixture
def spool(tmp_path):
    return Spool.under(str(tmp_path))


def names(spool):
    return sorted(os.listdir(spool.folder)) if os.path.isdir(spool.folder) else []


def whole(spool, ident=IDENT):
    with open(spool.path(ident), "rb") as handle:
        return handle.read()


def put(spool, data, ident=IDENT):
    os.makedirs(spool.folder, exist_ok=True)
    with open(spool.path(ident), "wb") as handle:
        handle.write(data)


# -- what is written is what is read -----------------------------------------------------


def test_lines_come_back_as_they_were_written_and_in_their_order(spool):
    kept = lines(4) + [
        line(4, "caf\u00e9 \u2603 \U0001f600"),            # not ASCII
        line(5, 'a "quoted" \\ back\tslash\x00\x7f'),      # what JSON has to escape
        line(6, "one line\nthat holds\r\nline ends"),      # must stay one line of the file
        line(7, ""),
        line(8, "half a pair \ud800", 15),                 # no text UTF-8 can hold
    ]
    spool.write(IDENT, kept)
    assert spool.read(IDENT) == kept
    assert spool.count(IDENT) == len(kept) and spool.idents() == [IDENT]
    assert whole(spool).count(b"\n") == len(kept) + 1
    whole(spool).decode("ascii")                           # whatever the lines hold


def test_the_time_a_line_was_received_is_kept_exactly(spool):
    moments = [0.0, 1797768000.123456, 1797768000.1234567, 0.1 + 0.2, 4102444800.999999]
    kept = [("x", "192.0.2.7", moment, 1, "tcp", RECEIVER) for moment in moments]
    spool.write(IDENT, kept)
    assert [found[2] for found in spool.read(IDENT)] == moments


def test_a_listener_that_has_no_file_has_no_lines(spool):
    assert spool.read(IDENT) == [] and spool.count(IDENT) == 0
    assert spool.idents() == [] and spool.aside() == [] and spool.sweep() == 0
    assert not os.path.exists(spool.folder)                # asking makes no folder


def test_writing_no_lines_takes_the_file_away(spool):
    spool.write(IDENT, lines(2))
    spool.write(IDENT, [])
    assert names(spool) == [] and spool.read(IDENT) == []
    spool.write(IDENT, [])                                 # and again, with none there


def test_each_listener_has_its_own_file(spool):
    other = "lsn_fedcba9876543210"
    spool.write(IDENT, lines(2))
    spool.write(other, lines(3))
    assert spool.idents() == sorted([IDENT, other])
    assert len(spool.read(IDENT)) == 2 and len(spool.read(other)) == 3
    spool.write(IDENT, [])
    assert spool.idents() == [other] and len(spool.read(other)) == 3


def test_the_file_does_not_begin_as_a_database_does(spool):
    """A backup tells databases from other files by how they begin."""
    spool.write(IDENT, lines(1))
    assert not whole(spool).startswith(b"SQLite format 3")
    assert whole(spool).startswith(b'{"trailgrep_intake_spool": 1,')


# -- where -------------------------------------------------------------------------------


def test_without_a_data_directory_nothing_is_kept_or_found():
    for nowhere in (Spool.under(None), Spool.under(""), Spool(None)):
        assert nowhere.usable(IDENT) is False
        assert nowhere.read(IDENT) == [] and nowhere.count(IDENT) == 0
        assert nowhere.idents() == [] and nowhere.aside() == [] and nowhere.sweep() == 0


@pytest.mark.parametrize("ident", [
    "../outside", "..", ".", "", "a/b", "a\\b", "lsn .spool", "lsn\x00", "lsn\n",
    "lsn.spool", "l" * 129, None, 7, b"lsn_0123"])
def test_an_id_that_could_leave_the_folder_has_no_file(tmp_path, ident):
    spool = Spool.under(str(tmp_path / "data"))
    assert spool.usable(ident) is False
    assert spool.read(ident) == [] and spool.count(ident) == 0
    assert os.listdir(str(tmp_path)) == []


def test_a_file_under_a_name_that_is_no_listener_id_is_not_a_listeners_file(spool):
    spool.write(IDENT, lines(1))
    for name in ("notes.txt", "a b.spool", ".spool", IDENT + ".spool.bak"):
        with open(os.path.join(spool.folder, name), "wb") as handle:
            handle.write(b"x")
    assert spool.idents() == [IDENT] and spool.aside() == []


# -- whole or not at all -----------------------------------------------------------------


@pytest.mark.parametrize("step", ["fsync", "replace"])
def test_a_write_that_fails_leaves_the_file_that_was_there(spool, monkeypatch, step):
    spool.write(IDENT, lines(3))
    before = whole(spool)

    def fails(*args, **options):
        raise OSError(errno.ENOSPC, "No space left on device")
    with monkeypatch.context() as patch:
        patch.setattr(spool_module.os, step, fails)
        with pytest.raises(OSError):
            spool.write(IDENT, lines(5))
    assert whole(spool) == before and names(spool) == [IDENT + ".spool"]
    assert spool.read(IDENT) == lines(3)


def test_a_write_that_fails_with_no_file_there_leaves_none(spool, monkeypatch):
    def fails(*args, **options):
        raise OSError(errno.EIO, "Input/output error")
    with monkeypatch.context() as patch:
        patch.setattr(spool_module.os, "replace", fails)
        with pytest.raises(OSError):
            spool.write(IDENT, lines(2))
    assert names(spool) == [] and spool.read(IDENT) == []


def test_the_file_is_on_the_disk_before_it_is_given_its_name(spool, monkeypatch):
    done = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(handle):
        done.append("fsync")
        return real_fsync(handle)

    def replace(source, target):
        with open(source, "rb") as handle:
            done.append(("replace", os.path.basename(target), handle.read()))
        return real_replace(source, target)
    monkeypatch.setattr(spool_module.os, "fsync", fsync)
    monkeypatch.setattr(spool_module.os, "replace", replace)
    spool.write(IDENT, lines(2))
    assert done[0] == "fsync" and done[1][:2] == ("replace", IDENT + ".spool")
    assert done[1][2] == whole(spool)                      # complete when it was named
    assert done[2:] in ([], ["fsync"])                     # the folder, where it can be


def test_what_a_killed_write_left_is_not_read_and_is_swept(spool):
    spool.write(IDENT, lines(2))
    left = spool.path(IDENT) + ".4242" + spool_module.SCRATCH
    with open(left, "wb") as handle:
        handle.write(whole(spool)[:40])
    assert spool.idents() == [IDENT] and spool.read(IDENT) == lines(2)
    assert spool.sweep() == 1 and spool.sweep() == 0
    assert names(spool) == [IDENT + ".spool"] and spool.read(IDENT) == lines(2)


# -- a file that is not what was written -------------------------------------------------


def head(count, body, **changes):
    found = {"trailgrep_intake_spool": 1, "listener_id": IDENT, "lines": count,
             "sha256": hashlib.sha256(body).hexdigest()}
    found.update(changes)
    return json.dumps(found).encode("ascii") + b"\n"


def row(*values):
    return json.dumps(list(values)).encode("ascii") + b"\n"


GOOD = row("<13>a line", "192.0.2.7", MOMENT, 10, "udp", RECEIVER)


@pytest.mark.parametrize("what, data, says", [
    ("nothing in it", b"", "first line"),
    ("no first line", GOOD, "first line"),
    ("not JSON", b"{not json\n" + GOOD, "first line"),
    ("not text", b"\xff\xfe\x00" * 20, "first line"),
    ("a list first", b"[1, 2]\n" + GOOD, "first line"),
    ("a newer format", head(1, GOOD, trailgrep_intake_spool=2) + GOOD, "format 2"),
    ("no format", head(1, GOOD, trailgrep_intake_spool=None) + GOOD, "format None"),
    ("true is not 1", head(1, GOOD, lines=True) + GOOD, "how many lines"),
    ("no count", head(1, GOOD, lines="1") + GOOD, "how many lines"),
    ("a count below none", head(1, GOOD, lines=-1) + GOOD, "how many lines"),
    ("no checksum", head(1, GOOD, sha256=None) + GOOD, "how many lines"),
    ("another listener", head(1, GOOD, listener_id="lsn_other") + GOOD, "another listener"),
    ("a wrong checksum", head(1, GOOD, sha256="0" * 64) + GOOD, "checksum"),
    ("a line too few", head(2, GOOD) + GOOD, "holds 1 lines and its first line says 2"),
    ("a line too many", head(1, GOOD + GOOD) + GOOD + GOOD, "holds 2 lines"),
    ("no end of line", head(1, GOOD[:-1]) + GOOD[:-1], "holds 0 lines"),
    ("a line that is no JSON", head(1, b"nope\n") + b"nope\n", "not a kept line"),
    ("a line that is no list", head(1, b"{}\n") + b"{}\n", "not a kept line"),
    ("five values", head(1, row("a", "b", 1.0, 1, "udp")) + row("a", "b", 1.0, 1, "udp"),
     "not a kept line"),
    ("text that is none", head(1, row(1, "b", 1.0, 1, "udp", "cr"))
     + row(1, "b", 1.0, 1, "udp", "cr"), "not a kept line"),
    ("a time that is none", head(1, row("a", "b", "now", 1, "udp", "cr"))
     + row("a", "b", "now", 1, "udp", "cr"), "not a kept line"),
    ("a time that is true", head(1, row("a", "b", True, 1, "udp", "cr"))
     + row("a", "b", True, 1, "udp", "cr"), "not a kept line"),
    ("a time without end", head(1, b'["a","b",Infinity,1,"udp","cr"]\n')
     + b'["a","b",Infinity,1,"udp","cr"]\n', "not a kept line"),
    ("a size below none", head(1, row("a", "b", 1.0, -1, "udp", "cr"))
     + row("a", "b", 1.0, -1, "udp", "cr"), "not a kept line"),
    ("a size that is no whole number", head(1, row("a", "b", 1.0, 1.5, "udp", "cr"))
     + row("a", "b", 1.0, 1.5, "udp", "cr"), "not a kept line"),
    ("nested too deep", head(1, b"[" * 100000 + b"\n") + b"[" * 100000 + b"\n",
     "not a kept line"),
])
def test_a_file_that_is_not_what_was_written_is_not_read(spool, what, data, says):
    put(spool, data)
    with pytest.raises(Unreadable) as caught:
        spool.read(IDENT)
    assert says in str(caught.value), what
    assert whole(spool) == data                            # reading changes nothing


def test_a_file_cut_off_at_any_byte_is_never_read_as_fewer_lines(spool):
    """A power loss on a file system that keeps the name and not all of the bytes."""
    spool.write(IDENT, lines(3))
    complete = whole(spool)
    for length in range(len(complete)):
        put(spool, complete[:length])
        with pytest.raises(Unreadable):
            spool.read(IDENT)
    put(spool, complete)
    assert spool.read(IDENT) == lines(3)


def test_a_file_with_any_one_byte_changed_is_not_read_as_other_lines(spool):
    spool.write(IDENT, lines(2))
    complete = whole(spool)
    for at in range(len(complete)):
        changed = complete[:at] + bytes([complete[at] ^ 0x01]) + complete[at + 1:]
        put(spool, changed)
        with pytest.raises(Unreadable):
            spool.read(IDENT)


def test_a_file_larger_than_one_can_be_is_not_read_into_memory(spool, monkeypatch):
    spool.write(IDENT, lines(3))
    monkeypatch.setattr(spool_module, "READ_MOST", len(whole(spool)) - 1)
    with pytest.raises(Unreadable) as caught:
        spool.read(IDENT)
    assert "larger" in str(caught.value)


def test_a_file_that_cannot_be_opened_is_unreadable_and_not_empty(spool):
    os.makedirs(spool.path(IDENT))                         # a folder under its name
    with pytest.raises(Unreadable):
        spool.read(IDENT)
    assert spool.count(IDENT) == 0


def test_the_count_for_showing_never_raises(spool):
    for data in (b"", b"\xff\xff\n", b"{}\n", head(3, b"", listener_id="lsn_other")):
        put(spool, data)
        assert spool.count(IDENT) == 0
    put(spool, head(3, b"") + b"cut off")                  # says three: not checked here
    assert spool.count(IDENT) == 3


# -- set aside ---------------------------------------------------------------------------


def test_a_file_that_is_set_aside_is_kept_under_a_name_nothing_reads(spool):
    put(spool, b"damaged")
    assert spool.set_aside(IDENT) == IDENT + ".unreadable-1"
    assert names(spool) == [IDENT + ".unreadable-1"]
    assert spool.idents() == [] and spool.read(IDENT) == []
    assert spool.aside() == [IDENT + ".unreadable-1"]
    with open(os.path.join(spool.folder, IDENT + ".unreadable-1"), "rb") as handle:
        assert handle.read() == b"damaged"                 # for whoever wants to look


def test_a_second_file_set_aside_does_not_replace_the_first(spool):
    for number, data in ((1, b"first"), (2, b"second"), (3, b"third")):
        put(spool, data)
        assert spool.set_aside(IDENT) == "%s.unreadable-%d" % (IDENT, number)
    for number, data in ((1, b"first"), (2, b"second"), (3, b"third")):
        with open(os.path.join(spool.folder, "%s.unreadable-%d" % (IDENT, number)), "rb") as handle:
            assert handle.read() == data


def test_a_file_that_cannot_be_moved_stays_where_it_is(spool, monkeypatch):
    put(spool, b"damaged")

    def fails(source, target):
        raise OSError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(spool_module.os, "rename", fails)
    assert spool.set_aside(IDENT) is None
    assert names(spool) == [IDENT + ".spool"] and whole(spool) == b"damaged"


def test_when_every_name_for_setting_aside_is_taken_the_file_stays(spool, monkeypatch):
    monkeypatch.setattr(spool_module, "ASIDE_NAMES", 2)
    for number in (1, 2):
        put(spool, b"damaged %d" % number)
        assert spool.set_aside(IDENT) is not None
    put(spool, b"damaged 3")
    assert spool.set_aside(IDENT) is None and whole(spool) == b"damaged 3"
    spool.write(IDENT, lines(1))                           # the next kept lines replace it
    assert spool.read(IDENT) == lines(1)


# -- the bound ---------------------------------------------------------------------------


def test_a_file_holds_what_a_buffer_holds(spool):
    assert fit([]) == 0
    assert fit(lines(3)) == 3
    assert fit(lines(buffer_module.MAX_LINES)) == buffer_module.MAX_LINES
    assert fit(lines(buffer_module.MAX_LINES + 7)) == buffer_module.MAX_LINES
    assert fit(lines(10), max_lines=4) == 4


def test_the_bound_in_bytes_counts_a_line_as_the_buffer_counts_it():
    each = 100 + LINE_OVERHEAD
    kept = [line(number, size=100) for number in range(10)]
    assert fit(kept, max_bytes=each * 10) == 10
    assert fit(kept, max_bytes=each * 10 - 1) == 9
    assert fit(kept, max_bytes=each * 3) == 3
    # One line of any size, as an empty buffer takes one.
    assert fit(kept, max_bytes=1) == 1
    assert fit([line(0, size=buffer_module.MAX_BYTES * 2)] + kept) == 1


def test_what_the_bound_lets_through_is_never_too_large_to_read(spool):
    """The largest file that is written can be read back: every byte of a line as six
    in the file, and a line of no text at all with what stands beside it."""
    assert spool_module.READ_MOST >= 6 * buffer_module.MAX_BYTES
    empty = len(json.dumps(list(line(0, "")), separators=(",", ":"))) + 1
    assert empty * buffer_module.MAX_LINES < spool_module.READ_MOST - 6 * buffer_module.MAX_BYTES
