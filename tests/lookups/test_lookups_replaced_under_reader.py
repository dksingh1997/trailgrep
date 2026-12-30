"""A table of the lookups service that the file layer replaces (a threat feed, another
process on the same data directory) while the service reads it or changes its options.

Every interleaving is forced at the exact step, as in
`tests/enrich/test_enrich_tables_concurrency.py`: the service's look at a table's
metadata is followed, before it opens the file the metadata names, by what another
store on the same directory does; a writer that is stopped in the middle of its write
goes on when the one beside it has finished or has come to the lock of the store.
"""

import hashlib
import json
import os
import threading

import pytest

from trailgrep.enrich.tables import LookupTableStore

from lookups_testlib import make_service

fcntl = pytest.importorskip("fcntl")


def content(number):
    """A table of 200 rows that all hold `number`."""
    return ("key,value\n" + "".join("k%d,%d\n" % (index, number)
                                    for index in range(200))).encode("ascii")


def version(data):
    return hashlib.sha256(data).hexdigest()[:16]


def values(rows):
    return sorted({row["value"] for row in rows})


@pytest.fixture
def service(tmp_path):
    made = make_service(tmp_path)
    yield made
    made.store.close()


@pytest.fixture
def other(service):
    """Another writer of the same directory, as a threat feed or a second process is."""
    return LookupTableStore(service.root)


def after_each_look(monkeypatch, files, actions):
    """After each look of `files` at a table's metadata, and before it opens the file
    that the metadata names, the next of `actions` runs. Returns those still to run."""
    real = files._read_meta
    waiting = list(actions)

    def read_meta(name):
        found = real(name)
        if waiting:
            waiting.pop(0)()
        return found

    monkeypatch.setattr(files, "_read_meta", read_meta)
    return waiting


def whole(service, name="t"):
    """The table's metadata, after a check that the file it names is there and holds
    what the metadata says."""
    folder = os.path.join(service.root, name)
    with open(os.path.join(folder, "meta.json"), encoding="utf-8") as handle:
        meta = json.load(handle)
    with open(os.path.join(folder, "data-%s.%s" % (meta["version"], meta["kind"])),
              "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == meta["checksum"]
    return meta


def test_a_query_reads_a_table_that_is_replaced_again_and_again_under_it(
        service, other, monkeypatch):
    service.put("t", content(0))
    number = [0]

    def replace_twice():
        for _ in range(2):
            number[0] += 1
            other.put("t", content(number[0]))

    waiting = after_each_look(monkeypatch, service.files, [replace_twice] * 3)
    table = service["t"]
    assert values(table.rows()) == ["6"] and waiting == []
    assert table.version == version(content(6))
    assert table.lookup("k7") == {"key": "k7", "value": "6"}


def test_the_rows_and_the_version_a_query_gets_are_of_one_table(service, other, monkeypatch):
    """One replacement between the service's two looks at the table: it must not keep
    the new rows under the old version."""
    service.put("t", content(0))
    waiting = after_each_look(monkeypatch, service.files, [lambda: other.put("t", content(1))])
    table = service["t"]
    assert values(table.rows()) == ["1"] and waiting == []
    assert table.version == version(content(1))
    assert service.cache_stats()["loaded"] == ["t@%s" % version(content(1))]


def test_rows_are_appended_to_the_table_that_is_there(service, other, monkeypatch):
    service.put("t", content(0))
    waiting = after_each_look(monkeypatch, service.files, [
        lambda: (other.put("t", content(1)), other.put("t", content(2)))])
    saved = service.append("t", b"key,value\nextra,9\n")
    assert waiting == [] and (saved["appended"], saved["rows"]) == (1, 201)
    assert values(service["t"].rows()) == ["2", "9"]
    assert whole(service)["rows"] == 201


def test_a_change_of_options_beside_a_writer_of_the_file_layer_keeps_the_table_whole(
        service, other, monkeypatch):
    """The service is about to write a table's metadata with new options when the file
    layer replaces the table twice. The metadata of the table that is gone must not come
    back: it would name a file that is no longer there."""
    service.put("t", content(0), description="one")
    there = threading.Event()
    result = {}
    real_replace, real_flock = os.replace, fcntl.flock
    owner = threading.current_thread()
    fired = []

    def replace_twice():
        try:
            other.put("t", content(1))
            other.put("t", content(2))
        except BaseException as err:  # noqa: BLE001 - reported below
            result["error"] = err
        finally:
            there.set()

    writer = threading.Thread(target=replace_twice)

    def flock(handle, operation):
        if threading.current_thread() is writer and operation & fcntl.LOCK_EX \
                and not operation & fcntl.LOCK_NB:
            there.set()         # it waits for the change of options to be done
        return real_flock(handle, operation)

    def replace(source, destination, *args, **kwargs):
        if threading.current_thread() is owner and not fired \
                and os.path.basename(os.fspath(destination)) == "meta.json":
            fired.append(True)
            writer.start()
            assert there.wait(120), "the writer neither finished nor came to the lock"
        real_replace(source, destination, *args, **kwargs)

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(os, "replace", replace)
    saved = service.update("t", {"description": "two"})
    writer.join(120)
    assert fired == [True] and not writer.is_alive() and "error" not in result
    assert saved["description"] == "two"
    meta = whole(service)
    assert (meta["version"], meta["description"]) == (version(content(2)), "two")
    assert values(LookupTableStore(service.root).rows("t")) == ["2"]


def test_options_are_kept_in_step_with_the_file_and_a_missing_file_is_no_error(service):
    service.put("t", content(0), description="one")
    service.update("t", {"key_column": "value", "key_type": "ci", "description": "two"})
    info = service.files.info("t")
    assert (info.key_column, info.key_type, info.description) == ("value", "ci", "two")
    assert info.version == version(content(0))
    # The record without its files: the options still change.
    service.files.delete("t")
    assert service.update("t", {"description": "three"})["description"] == "three"
    assert not service.files.exists("t")
