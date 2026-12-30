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
from trailgrep.enrich import tables
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import Feed, FeedError, Response, is_due, refresh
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


@pytest.fixture(autouse=True)
def the_longest_wait_for_the_lock(monkeypatch):
    """Where a test has one writer wait for another, it is the test that says when the
    other goes on: a machine that is slow must not turn that into "not in time"."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 3600.0, raising=False)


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


def at_the_lock(monkeypatch, thread_of, arrived):
    """Call `arrived()` when the thread `thread_of()` finds the lock of the store taken
    and waits for it: where writers go one at a time, it cannot get further before the
    one that holds the lock is done."""
    real_flock, real_pause = fcntl.flock, getattr(tables, "_pause", None)

    def pause(seconds):
        if threading.current_thread() is thread_of():
            arrived()
        real_pause(seconds)

    def flock(handle, operation):
        # The same for the code that waited inside the system's call.
        if threading.current_thread() is thread_of() and operation & fcntl.LOCK_EX \
                and not operation & fcntl.LOCK_NB:
            arrived()
        return real_flock(handle, operation)

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(tables, "_pause", pause, raising=False)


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
    real_replace = os.replace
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
    # It waits for the change of options to be done.
    at_the_lock(monkeypatch, lambda: writer, there.set)

    def replace(source, destination, *args, **kwargs):
        if threading.current_thread() is owner and not fired \
                and os.path.basename(os.fspath(destination)) == "meta.json":
            fired.append(True)
            writer.start()
            assert there.wait(120), "the writer neither finished nor came to the lock"
        real_replace(source, destination, *args, **kwargs)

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


def uploads_left(service, name="t"):
    return [entry for entry in os.listdir(os.path.join(service.root, name))
            if entry.startswith("tmp-")]


def test_a_rollback_does_not_undo_what_a_writer_of_the_file_layer_put_meanwhile(
        service, other, monkeypatch):
    """The service has the earlier file in hand and is about to switch the table back to
    it when a feed replaces the table. What the feed put is not rolled away: the request
    is told that the table changed, and neither the record nor the folder holds a trace
    of it. Once the record has followed the file, the rollback that is asked for undoes
    the feed's write, which is the version its caller then sees as the current one."""
    service.put("t", content(1))
    service.put("t", content(2))
    before = service.info("t")
    real = service.files._inspect
    fired = []

    def inspect(name, path, kind):
        # The earlier file has been copied and is checked; the switch comes next.
        if not fired:
            fired.append(True)
            other.put("t", content(5))
        return real(name, path, kind)

    monkeypatch.setattr(service.files, "_inspect", inspect)
    with pytest.raises(LookupsError) as refused:
        service.rollback("t")
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert fired == [True]
    assert whole(service)["version"] == version(content(5))
    assert values(LookupTableStore(service.root).rows("t")) == ["5"]
    assert service.info("t") == before and uploads_left(service) == []
    # The record follows the file, as it does after every refresh of a feed.
    assert service.reconcile(only="t") == 1
    saved = service.rollback("t")
    assert saved["content_version"] == version(content(2))
    assert values(service["t"].rows()) == ["2"]
    assert whole(service)["previous_version"] == version(content(5))


def test_a_rollback_of_a_table_whose_record_has_not_followed_the_file_is_not_made(
        service, other):
    """A feed replaced the table and the record has not followed yet. The version in the
    folder is not the one the caller asks to undo: the answer is that the table changed,
    and not that its earlier version is lost and has to be uploaded again."""
    service.put("t", content(1))
    service.put("t", content(2))
    before = service.info("t")
    other.put("t", content(5))
    with pytest.raises(LookupsError) as refused:
        service.rollback("t")
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert whole(service)["version"] == version(content(5))
    assert service.info("t") == before and uploads_left(service) == []


def test_a_rollback_still_says_when_the_earlier_version_is_really_gone(service, other):
    """The record and the folder agree on the current version, and the file of the
    version before it is not there: a feed replaced the table twice and put the same
    content back, and what was two versions back is not kept. That is not a table that
    changed under the request."""
    service.put("t", content(1))
    service.put("t", content(2))
    other.put("t", content(5))
    other.put("t", content(2))
    with pytest.raises(LookupsError) as gone:
        service.rollback("t")
    assert (gone.value.status, gone.value.code) == (409, "previous_version_gone")
    assert whole(service)["version"] == version(content(2))
    # And a table whose files are all gone has no earlier version either.
    other.delete("t")
    with pytest.raises(LookupsError) as gone:
        service.rollback("t")
    assert (gone.value.status, gone.value.code) == (409, "previous_version_gone")
    assert not os.path.exists(os.path.join(service.root, "t"))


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
    real_replace = os.replace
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
    # It has the gate and has come to the lock of the store.
    at_the_lock(monkeypatch, lambda: changer, reached.set)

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


# -- a change that does not get the lock of the store in time ----------------------------


@pytest.fixture
def no_wait_without_end(monkeypatch):
    """A wait for a lock inside the system's call has no limit. Whoever asks for one
    fails here, at once, and does not hang the test."""
    real = fcntl.flock

    def flock(handle, operation):
        assert operation & fcntl.LOCK_NB or not operation & fcntl.LOCK_EX, \
            "a lock is waited for without a limit"
        return real(handle, operation)

    monkeypatch.setattr(fcntl, "flock", flock)


@pytest.fixture
def in_the_middle(monkeypatch):
    """`in_the_middle(store, name, data)` starts a writer of the file layer on a thread
    of its own. It has put its data file in place, holds the lock of the store, and
    stays there until what was returned is called. None is left there."""
    made = []
    real = os.replace

    def replace(source, destination, *args, **kwargs):
        real(source, destination, *args, **kwargs)
        for writer in made:
            if threading.current_thread() is writer["thread"] and not writer["inside"].is_set() \
                    and os.path.basename(os.fspath(destination)).startswith("data-"):
                writer["inside"].set()
                assert writer["release"].wait(120), "nobody let the writer go on"

    monkeypatch.setattr(os, "replace", replace)

    def make(store, name, data):
        writer = {"inside": threading.Event(), "release": threading.Event(), "result": {}}

        def body():
            try:
                writer["result"]["value"] = store.put(name, data)
            except BaseException as err:  # noqa: BLE001 - reported by go_on()
                writer["result"]["error"] = err
            finally:
                writer["inside"].set()

        def go_on():
            writer["release"].set()
            writer["thread"].join(120)
            assert not writer["thread"].is_alive() and "error" not in writer["result"], writer
            return writer["result"]["value"]

        writer["thread"] = threading.Thread(target=body, daemon=True)
        made.append(writer)
        writer["thread"].start()
        assert writer["inside"].wait(120) and "error" not in writer["result"], writer
        return go_on

    yield make
    for writer in made:
        writer["release"].set()
        writer["thread"].join(120)


REQUESTS = {
    "append": lambda service: service.append("t", b"key,value\nextra,9\n"),
    "put": lambda service: service.put("t", content(7)),
    "update": lambda service: service.update("t", {"description": "two"}),
    "rollback": lambda service: service.rollback("t"),
    "delete": lambda service: service.delete("t"),
}


@pytest.mark.parametrize("request_name", sorted(REQUESTS))
def test_a_change_that_does_not_get_the_lock_of_the_store_in_time_is_told_to_try_again(
        service, other, monkeypatch, no_wait_without_end, in_the_middle, request_name):
    """A writer of the file layer is in the middle of its write, of another table, and
    stays there: the lock is of the folder. A change through the service has its gate,
    does not get the lock of the store within the time of the setting, and answers 503
    `lookup_table_busy`. Neither the files of its table nor its record have changed.
    When the writer has finished, the same request is made."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 0.0, raising=False)   # no waiting
    service.put("t", content(0), description="one")
    service.put("t", content(1))
    go_on = in_the_middle(other, "held", content(5))

    def state():
        return (whole(service), sorted(os.listdir(os.path.join(service.root, "t"))),
                service.info("t"))

    before = state()
    with pytest.raises(LookupsError) as refused:
        REQUESTS[request_name](service)
    assert (refused.value.status, refused.value.code) == (503, "lookup_table_busy")
    assert refused.value.message.endswith("Nothing was changed. Try again.")
    assert state() == before
    assert go_on().version == version(content(5))
    # The gate was given back and the lock is free: sent again, the change is made.
    saved = REQUESTS[request_name](service)
    assert {"append": lambda: saved["rows"] == 201,
            "put": lambda: saved["content_version"] == version(content(7)),
            "update": lambda: whole(service)["description"] == "two",
            "rollback": lambda: saved["content_version"] == version(content(0)),
            "delete": lambda: saved["deleted"] and not service.files.exists("t"),
            }[request_name]()


def test_a_feed_that_does_not_get_the_lock_in_time_is_a_feed_that_failed_this_once(
        service, other, monkeypatch, no_wait_without_end, in_the_middle):
    """A threat feed writes through the file layer. When it does not get the lock in
    time its refresh fails with the reason, the table is as it was, and the feed is
    still due: the next round fetches it again."""
    monkeypatch.setattr(tables, "LOCK_WAIT_SECONDS", 0.0, raising=False)
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain")

    def transport(request):
        return Response(200, b"198.51.100.1\n198.51.100.2\n")

    refresh(feed, lambda request: Response(200, b"198.51.100.1\n"), "2026-12-10T00:00:00Z",
            service.files)
    before = whole(service, "blocklist")
    go_on = in_the_middle(other, "held", content(5))
    with pytest.raises(FeedError) as failed:
        refresh(feed, transport, "2026-12-11T00:00:00Z", service.files)
    assert "nothing was changed, try again" in str(failed.value)
    assert whole(service, "blocklist") == before
    assert is_due(feed, service.files, "2026-12-11T00:00:01Z") is True
    go_on()
    assert refresh(feed, transport, "2026-12-11T00:01:00Z", service.files).total == 2
