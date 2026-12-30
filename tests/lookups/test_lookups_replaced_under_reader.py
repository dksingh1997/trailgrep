"""A table of the lookups service that the file layer replaces (a threat feed, another
process on the same data directory) while the service reads it or changes it.

The service makes a change with the gate of the table held and calls the file layer
with it held. The file layer has a lock of its own, which every writer of table files
takes, also the ones that take no gate. The gate is always taken first and the lock of
the store inside it, and readers take neither.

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

import trailgrep.lookups.service as module
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import Feed, Response, refresh
from trailgrep.lookups.errors import LookupsError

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


# -- a writer that takes no gate beside a change of the service ---------------------------


def test_rows_are_not_added_over_what_a_writer_of_the_file_layer_put_meanwhile(
        service, other, monkeypatch):
    """The service has read the file to add rows to it when a feed replaces the table.
    The rows are not written over what the feed put: the request is told that the table
    changed, and sent again it adds its rows to the table that is there."""
    service.put("t", content(0))
    waiting = after_each_look(monkeypatch, service.files, [lambda: other.put("t", content(1))])
    with pytest.raises(LookupsError) as refused:
        service.append("t", b"key,value\nextra,9\n")
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert waiting == []
    assert values(LookupTableStore(service.root).rows("t")) == ["1"]
    assert whole(service)["rows"] == 200 and service.info("t")["version"] == 1
    saved = service.append("t", b"key,value\nextra,9\n")
    assert (saved["appended"], saved["rows"]) == (1, 201)
    assert values(service["t"].rows()) == ["1", "9"]


def test_a_feed_refresh_keeps_the_rows_the_service_added_while_the_feed_was_fetched(service):
    """The other way round: the feed has read its table and is being fetched when rows
    are added through the service. The feed is merged into the table that is there when
    it writes."""
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")
    answers = [b"198.51.100.1\n", b"198.51.100.1\n198.51.100.2\n"]
    asked = []

    def transport(request):
        asked.append(request.url)
        if len(asked) == 2:
            added = service.append(
                "blocklist", b"indicator,type,source,first_seen,last_seen\n203.0.113.77,ip,"
                b"by hand,2026-12-01T00:00:00.000Z,2026-12-10T12:00:00.000Z\n")
            assert added["appended"] == 1
        return Response(200, answers[len(asked) - 1])

    refresh(feed, transport, "2026-12-10T00:00:00Z", service.files)
    assert service.reconcile(only="blocklist") == 1
    again = refresh(feed, transport, "2026-12-11T00:00:00Z", service.files)
    assert service.reconcile(only="blocklist") == 1 and len(asked) == 2
    assert sorted(row["indicator"] for row in service["blocklist"].rows()) == [
        "198.51.100.1", "198.51.100.2", "203.0.113.77"]
    assert (again.added, again.kept, again.total) == (1, 1, 3)
    assert whole(service, "blocklist")["extra"]["feed"] == "blocklist"


def test_the_gate_is_taken_before_the_lock_of_the_store_and_readers_take_neither(
        service, other, monkeypatch):
    """A writer of the file layer, which takes no gate, is in the middle of its write
    and holds the lock of the store. A change through the service has the gate of the
    table and waits for that lock. Meanwhile readers are answered, through the service
    and through the store, and another change of the table is refused by the gate and
    does not hang. Then the writer finishes, and the change after it."""
    service.put("t", content(0), description="one")
    monkeypatch.setattr(module, "GATE_WAIT_SECONDS", 0.0)   # refused at once, not after a wait
    reached = threading.Event()
    result, seen = {}, {}
    real_replace, real_flock = os.replace, fcntl.flock
    owner = threading.current_thread()
    fired = []

    def change():
        try:
            result["saved"] = service.update("t", {"description": "two"})
        except BaseException as err:  # noqa: BLE001 - reported below
            result["error"] = err
        finally:
            reached.set()

    changer = threading.Thread(target=change)

    def flock(handle, operation):
        if threading.current_thread() is changer and operation & fcntl.LOCK_EX \
                and not operation & fcntl.LOCK_NB:
            reached.set()       # it has the gate and has come to the lock of the store
        return real_flock(handle, operation)

    def replace(source, destination, *args, **kwargs):
        real_replace(source, destination, *args, **kwargs)
        if threading.current_thread() is owner and not fired \
                and os.path.basename(os.fspath(destination)).startswith("data-"):
            fired.append(True)
            changer.start()
            assert reached.wait(120), "the change neither finished nor came to the lock"
            seen["finished"] = "saved" in result or "error" in result
            seen["through the service"] = values(service["t"].rows())
            seen["a page"] = service.rows("t", limit=1)["total"]
            seen["through the store"] = values(LookupTableStore(service.root).rows("t"))
            seen["metadata"] = service.files.info("t").version
            with pytest.raises(LookupsError) as refused:
                service.append("t", b"key,value\nextra,9\n")
            seen["another change"] = (refused.value.status, refused.value.code)

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(os, "replace", replace)
    assert other.put("t", content(1)).version == version(content(1))
    changer.join(120)
    assert fired == [True] and not changer.is_alive() and "error" not in result
    assert seen == {"finished": False, "through the service": ["0"], "a page": 200,
                    "through the store": ["0"], "metadata": version(content(0)),
                    "another change": (503, "lookup_table_busy")}
    assert result["saved"]["description"] == "two"
    meta = whole(service)
    assert (meta["version"], meta["description"]) == (version(content(1)), "two")
    # Both locks are free again.
    assert service.append("t", b"key,value\nextra,9\n")["rows"] == 201
