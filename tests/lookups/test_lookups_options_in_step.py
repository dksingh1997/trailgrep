"""The options of a lookup table are kept in two places: its record, which the API
shows and queries use, and the metadata in its folder, which ingest-time enrichment
uses. A change of the options writes the folder first and the record after it, with the
gate of the table held. So does a change of the content. These tests are about a change
that is cut off between the two, and about two processes that make changes at once.

The second process in these tests is a real one, with its own connection to the store
and its own service or file layer. Nothing is timed: the first process stops at an
exact step, starts the second, and goes on when the second has said how far it came
(to the lock of the folder, to the gate of the table, or to its end).
"""

import hashlib
import json
import os
import subprocess
import sys

import pytest

from trailgrep.enrich.tables import LookupTableStore
from trailgrep.lookups.errors import LookupsError
from trailgrep.lookups.service import KIND, LookupService
from trailgrep.store import Store

fcntl = pytest.importorskip("fcntl")

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")
KEY = "test-key-not-real-0123456789abcdef"
OPTIONS = ("key_column", "key_type", "description")
#: Where one process waits for another, it is the test that says when the other goes
#: on: a machine that is slow must not turn that into "not in time".
WAITS = {"TRAILGREP_LOOKUP_GATE_WAIT_SECONDS": "3600",
         "TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS": "3600"}

# Another process on the same data directory. It says `at the gate` the first time it
# finds the gate of the table taken and `at the lock` the first time it finds the lock
# of the folder taken, and its last line is how it ended.
OTHER_PROCESS = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import trailgrep.lookups.service as module
from trailgrep.enrich import tables
from trailgrep.lookups.errors import LookupsError
from trailgrep.store import Store

data_dir, key, action = sys.argv[2], sys.argv[3], sys.argv[4]
told = set()


def say(text):
    print(text, flush=True)


def once(text):
    if text not in told:
        told.add(text)
        say(text)


class Clock(object):
    monotonic = staticmethod(time.monotonic)
    time = staticmethod(time.time)

    @staticmethod
    def sleep(seconds):
        once("at the gate")
        time.sleep(seconds)


real_pause = getattr(tables, "_pause", time.sleep)   # code without a wait at the lock


def pause(seconds):
    once("at the lock")
    real_pause(seconds)


module.time = Clock
tables._pause = pause

if action == "a writer of the file layer":
    # As a threat feed is: it takes the lock of the folder and no gate.
    rows = "key,value\n" + "".join("k%d,5\n" % index for index in range(200))
    files = tables.LookupTableStore(os.path.join(data_dir, "lookups"))
    say(json.dumps({"version": files.put("t", rows.encode("ascii")).version}))
    sys.exit(0)

store = Store(os.path.join(data_dir, "trailgrep.db"), secret_key=key)
service = module.LookupService(store, data_dir)
if action == "a writer that takes no gate":
    # As a server of an earlier release is: it writes the record and takes no turn.
    record = service._record("t")
    store.patch(module.KIND, record.id, {"description": "set by the other writer"})
    say(json.dumps({"patched": True}))
elif action == "a server that dies":
    # Between the folder and the record.
    real = service._sync_file_meta

    def and_dies(name, body):
        real(name, body)
        say(json.dumps({"in the folder": True}))
        os._exit(3)

    service._sync_file_meta = and_dies
    service.update("t", {"key_type": "ci", "description": "two"})
else:
    try:
        saved = service.update("t", json.loads(action))
        say(json.dumps({key: saved[key] for key in ("key_column", "key_type", "description")}))
    except LookupsError as err:
        say(json.dumps({"status": err.status, "code": err.code}))
store.close()
"""


def content(number):
    """A table of 200 rows that all hold `number`."""
    return ("key,value\n" + "".join("k%d,%d\n" % (index, number)
                                    for index in range(200))).encode("ascii")


def version(data):
    return hashlib.sha256(data).hexdigest()[:16]


@pytest.fixture
def served(tmp_path):
    """A data directory with one table, `t`, and the service of this process on it."""
    data_dir = str(tmp_path / "data")
    os.makedirs(data_dir)
    store = Store(os.path.join(data_dir, "trailgrep.db"), secret_key=KEY)
    service = LookupService(store, data_dir)
    service.put("t", content(1), description="one")
    yield data_dir, service
    store.close()


def other_process(data_dir, action):
    """Start the other process. Returns it; read what it says from its `stdout`."""
    return subprocess.Popen(
        [sys.executable, "-B", "-c", OTHER_PROCESS, SRC, data_dir, KEY, action],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **WAITS))


def said(child):
    """One line of what the other process says, as soon as it says it."""
    return child.stdout.readline().decode("utf-8").strip()


def ended(child, code=0):
    """Wait for the other process to end. Returns the last line it said."""
    output, errors = child.communicate(timeout=120)
    assert child.returncode == code, errors.decode("utf-8", "replace")
    lines = output.decode("utf-8").strip().splitlines()
    return json.loads(lines[-1]) if lines else None


def in_the_folder(service, name="t"):
    """The table's metadata in its folder, after a check that the file it names is
    there and holds what the metadata says."""
    folder = os.path.join(service.root, name)
    with open(os.path.join(folder, "meta.json"), encoding="utf-8") as handle:
        meta = json.load(handle)
    with open(os.path.join(folder, "data-%s.%s" % (meta["version"], meta["kind"])),
              "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == meta["checksum"]
    return meta


def options(found):
    return {key: found[key] for key in OPTIONS}


def in_step(service, name="t"):
    """The options of the table, after a check that its folder and its record agree on
    them and on the version of the content."""
    folder, record = in_the_folder(service, name), service.info(name)
    assert options(folder) == options(record), (options(folder), options(record))
    assert folder["version"] == record["content_version"]
    return options(record)


def when_the_folder_is_being_written(monkeypatch, step):
    """Run `step()` once, at the moment this process is about to switch the table's
    metadata in its folder: it holds the lock of the folder, and the gate of the table
    when the change is one of the service."""
    real, done = os.replace, []

    def replace(source, destination, *args, **kwargs):
        if not done and os.path.basename(os.fspath(destination)) == "meta.json":
            done.append(True)
            step()
        return real(source, destination, *args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    return done


def between_the_folder_and_the_record(service, step):
    """Run `step()` once, when a change of options has written the folder and has not
    written the record yet."""
    real, done = service._sync_file_meta, []

    def sync(name, body):
        real(name, body)
        if not done:
            done.append(True)
            step()

    service._sync_file_meta = sync
    return done


# -- two processes that take their turns ---------------------------------------------------


def test_a_change_of_options_beside_a_feed_in_another_process_leaves_one_whole_table(
        served, monkeypatch):
    """This process is switching the metadata of the table to its new options when
    another process, which takes no gate, replaces the table. It has to wait for the
    lock of the folder, and then keeps the options it finds: the table is whole, holds
    the rows of the other process and the new options, and the record agrees."""
    data_dir, service = served
    seen = {}

    def the_other_process_writes():
        seen["child"] = other_process(data_dir, "a writer of the file layer")
        seen["first"] = said(seen["child"])

    done = when_the_folder_is_being_written(monkeypatch, the_other_process_writes)
    saved = service.update("t", {"description": "two", "key_type": "ci"})
    assert done == [True] and seen["first"] == "at the lock"
    assert ended(seen["child"]) == {"version": version(content(5))}
    assert (saved["description"], saved["key_type"]) == ("two", "ci")
    folder = in_the_folder(service)
    assert folder["version"] == version(content(5))
    assert options(folder) == {"key_column": "key", "key_type": "ci", "description": "two"}
    # The record follows the content, as it does after every refresh of a feed.
    assert service.reconcile(only="t") == 1
    assert in_step(service) == {"key_column": "key", "key_type": "ci", "description": "two"}
    assert service.reconcile(only="t") == 0


def test_two_servers_that_change_the_options_of_one_table_both_have_their_change(
        served, monkeypatch):
    """This process has the gate and is writing the folder when a second server is
    asked to change another option of the same table. It waits at the gate, reads the
    table again when it has it, and adds its change to what the first one left."""
    data_dir, service = served
    seen = {}

    def the_other_server_is_asked():
        seen["child"] = other_process(data_dir, json.dumps({"key_type": "ci"}))
        seen["first"] = said(seen["child"])

    done = when_the_folder_is_being_written(monkeypatch, the_other_server_is_asked)
    saved = service.update("t", {"description": "two"})
    assert done == [True] and seen["first"] == "at the gate"
    assert (saved["description"], saved["key_type"]) == ("two", "exact")
    both = {"key_column": "key", "key_type": "ci", "description": "two"}
    assert ended(seen["child"]) == both
    assert in_step(service) == both
    assert service.reconcile() == 0 and service.info("t")["version"] == 1


# -- a change of options that is cut off between the folder and the record -----------------


def test_a_change_of_options_that_is_refused_leaves_none_of_its_options_in_the_folder(
        served):
    """Another process, which takes no gate, writes the record after this one has
    written the folder. The change is refused, as it must be: the record is not written
    over. The options it had put in the folder are taken out again, so that ingest does
    not use options that no record has."""
    data_dir, service = served

    def the_record_is_written_by_another_process():
        assert ended(other_process(data_dir, "a writer that takes no gate")) == {
            "patched": True}

    done = between_the_folder_and_the_record(service, the_record_is_written_by_another_process)
    with pytest.raises(LookupsError) as refused:
        service.update("t", {"key_type": "ci", "description": "two"})
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert done == [True]
    kept = {"key_column": "key", "key_type": "exact", "description": "set by the other writer"}
    assert in_step(service) == kept
    assert service.reconcile() == 0
    # Read again and repeated, as the answer says, it is made, in both places.
    service.update("t", {"key_type": "ci"})
    assert in_step(service) == dict(kept, key_type="ci")


def test_options_that_a_server_wrote_to_the_folder_before_it_died_reach_the_record(served):
    """A server dies when it has written the new options to the folder and not to the
    record. Its gate is free at once. The next look at the table files gives the record
    the options of the folder, as it gives it the content of a file that was written
    without its record; it is the same version of the table as before."""
    data_dir, service = served
    before = service.info("t")
    child = other_process(data_dir, "a server that dies")
    assert said(child) == json.dumps({"in the folder": True})
    ended(child, code=3)
    assert options(in_the_folder(service)) == {
        "key_column": "key", "key_type": "ci", "description": "two"}
    assert options(service.info("t")) == options(before)
    assert service.reconcile() == 1
    assert in_step(service) == {"key_column": "key", "key_type": "ci", "description": "two"}
    after = service.info("t")
    assert {key: after[key] for key in ("version", "content_version", "can_rollback", "rows")} \
        == {key: before[key] for key in ("version", "content_version", "can_rollback", "rows")}
    assert after["updated_by"] == "system"
    assert service.reconcile() == 0
    # The gate went with the process that held it.
    assert service.update("t", {"description": "three"})["description"] == "three"
    assert in_step(service)["description"] == "three"


def test_the_record_follows_options_that_a_writer_of_the_file_layer_changed(served):
    """A program that uses the file layer changes the options of a table, or puts the
    rows it already has with other options, as a threat feed does at every refresh.
    The record takes the options of the folder at the next look, and keeps them."""
    _data_dir, service = served
    service.put("t", content(2))
    before = service.info("t")
    files = LookupTableStore(service.root)
    files.update("t", key_column="value", description="by the file layer")
    assert service.reconcile(only="t") == 1
    assert in_step(service) == {"key_column": "value", "key_type": "exact",
                                "description": "by the file layer"}
    files.put("t", content(2), key_column="key", key_type="ci", description="put again")
    assert service.reconcile() == 1 and service.reconcile() == 0
    assert in_step(service) == {"key_column": "key", "key_type": "ci",
                                "description": "put again"}
    after = service.info("t")
    # Still the second version, and the first one is still the one to roll back to.
    assert (after["version"], after["previous_version"]) == (2, 1)
    assert after["content_version"] == before["content_version"]
    assert service.rollback("t")["content_version"] == version(content(1))


# -- a change of the content that is cut off between the folder and the record -------------


def before_the_record_is_written(service, step):
    """Run `step()` once, when a change has switched the files of the table and has not
    written the record yet."""
    real, done = service._save, []

    def save(name, record, body, actor):
        if not done:
            done.append(True)
            step()
        return real(name, record, body, actor)

    service._save = save
    return done


CONTENT_CHANGES = {
    "append": (lambda service: service.append("t", b"key,value\nextra,9\n"),
               lambda: content(2) + b"extra,9\n"),
    "put": (lambda service: service.put("t", content(7)), lambda: content(7)),
    "rollback": (lambda service: service.rollback("t"), lambda: content(1)),
}


@pytest.mark.parametrize("change", sorted(CONTENT_CHANGES))
def test_content_whose_record_was_refused_is_seen_by_whoever_reads_the_table_again(
        served, change):
    """Another process, which takes no gate, writes the record after this one has
    switched the files of the table. The change is refused, and the folder holds its
    content all the same. The record follows the folder at once, and not a minute
    later: the caller is told to read the table again, and what it then reads must be
    the table as it is, or it adds its rows a second time."""
    data_dir, service = served
    service.put("t", content(2))
    request, expected = CONTENT_CHANGES[change]

    def the_record_is_written_by_another_process():
        assert ended(other_process(data_dir, "a writer that takes no gate")) == {
            "patched": True}

    done = before_the_record_is_written(service, the_record_is_written_by_another_process)
    with pytest.raises(LookupsError) as refused:
        request(service)
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert done == [True]
    assert in_the_folder(service)["version"] == version(expected())
    seen = service.info("t")
    assert (seen["content_version"], seen["rows"]) == (
        version(expected()), len(expected().splitlines()) - 1)
    in_step(service)
    assert service.reconcile() == 0


def test_when_the_folder_cannot_be_put_back_the_refusal_stays_and_the_reason_is_logged(
        served):
    """The change is refused and, on top of that, the folder cannot be written to put
    its options back. The caller still gets the refusal; the reason is logged, and the
    next look at the table files brings the record and the folder together."""
    _data_dir, service = served
    lines = []
    service.log = lines.append
    record = service._record("t")
    real, calls = service._sync_file_meta, []

    def sync(name, body):
        calls.append(body.get("key_type"))
        if len(calls) == 2:
            raise LookupsError(503, "lookup_table_busy", "the folder is busy")
        real(name, body)
        service.store.patch(KIND, record.id, {"description": "set by the other writer"})

    service._sync_file_meta = sync
    with pytest.raises(LookupsError) as refused:
        service.update("t", {"key_type": "ci"})
    service._sync_file_meta = real
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    assert calls == ["ci", "exact"]
    assert len(lines) == 1 and "could not be put back" in lines[0] and " t " in lines[0]
    assert service.reconcile() == 1
    assert in_step(service) == {"key_column": "key", "key_type": "ci", "description": "one"}
