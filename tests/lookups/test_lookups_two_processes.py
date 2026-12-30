"""Changes of one lookup table by two server processes on one data directory.

docs/site/operations/running-more-than-one.md says of a process without the worker
lease that it answers API requests "reading and writing the same store as the holder",
and lists several processes on one data directory as safe. `LookupService.append`
promises to add rows at the end of a table and to say how many it added.

Every change of a table reads something and writes it back. The only guard used to be
a lock of one process, so a request answered by a second process between the read and
the write of the first was told `appended: 1`, and its row was then written over. The
gate of a table is now also a lock on a file in the data directory.

The second process here is a real one. It is started when the first has read the table
and has not written it yet. It cannot run in that gap any more, so the tests fix the
order another way: the second process says when it has found the gate taken, and only
then does the first go on; or it is told not to wait and is refused. Nothing is timed.
"""

import json
import os
import subprocess
import sys
import threading

import pytest

import trailgrep.lookups.service as module
from trailgrep.lookups.errors import LookupsError
from trailgrep.lookups.service import KIND, LookupService
from trailgrep.store import Store

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")
KEY = "test-key-not-real-0123456789abcdef"
TABLE = "vpn_allowlist"
WAIT = "TRAILGREP_LOOKUP_GATE_WAIT_SECONDS"
ALICE, BOB, CAROL = "198.51.100.1", "198.51.100.2", "198.51.100.3"

# A second server process: its own store connection and its own service. It adds one
# row, and prints `waiting` the first time it finds the gate of the table taken.
OTHER_PROCESS = r"""
import json, sys, time
sys.path.insert(0, sys.argv[1])
import trailgrep.lookups.service as module
from trailgrep.lookups.errors import LookupsError
from trailgrep.store import Store


class Clock(object):
    told = False
    monotonic = staticmethod(time.monotonic)
    time = staticmethod(time.time)

    @staticmethod
    def sleep(seconds):
        if not Clock.told:
            Clock.told = True
            print("waiting", flush=True)
        time.sleep(seconds)


module.time = Clock
store = Store(sys.argv[2] + "/trailgrep.db", secret_key=sys.argv[3])
service = module.LookupService(store, sys.argv[2])
try:
    saved = service.append(sys.argv[4], b"ip,owner\n198.51.100.2,bob\n", format="csv",
                           actor="usr_on_standby")
    print(json.dumps({"appended": saved["appended"], "rows": saved["rows"]}), flush=True)
except LookupsError as err:
    print(json.dumps({"status": err.status, "code": err.code}), flush=True)
store.close()
"""


def command(data_dir):
    return [sys.executable, "-B", "-c", OTHER_PROCESS, SRC, data_dir, KEY, TABLE]


def environment(**changes):
    found = dict(os.environ)
    found.pop(WAIT, None)
    found.update(changes)
    return found


def last_line(output):
    return json.loads(output.decode("utf-8").strip().splitlines()[-1])


@pytest.fixture
def table(tmp_path):
    data_dir = str(tmp_path / "data")
    os.makedirs(data_dir)
    store = Store(os.path.join(data_dir, "trailgrep.db"), secret_key=KEY)
    service = LookupService(store, data_dir)
    service.put(TABLE, b"ip,owner\n198.51.100.1,alice\n", format="csv", actor="usr_admin")
    yield data_dir, store, service
    store.close()


def keys(service):
    service.cache.discard(TABLE)
    return sorted(row["ip"] for row in service.rows(TABLE, limit=100)["items"])


def before_the_write(service, step):
    """Run `step()` once, when `service` has read the table and built the new content
    and has not written it yet."""
    real, done = service._write, []

    def write(*args, **kwargs):
        if not done:
            done.append(True)
            step()
        return real(*args, **kwargs)

    service._write = write


def test_rows_appended_through_two_processes_are_all_kept(table):
    data_dir, _store, service = table
    seen = {}

    def the_other_process_is_asked():
        child = subprocess.Popen(command(data_dir), stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=environment())
        seen["child"] = child
        # It goes as far as it can and says where that is: the gate, or its end.
        seen["first"] = child.stdout.readline().decode("utf-8").strip()

    before_the_write(service, the_other_process_is_asked)
    mine = service.append(TABLE, b"ip,owner\n198.51.100.3,carol\n", format="csv",
                          actor="usr_on_holder")
    output, errors = seen["child"].communicate(timeout=120)
    assert seen["child"].returncode == 0, errors.decode("utf-8", "replace")
    other = last_line(seen["first"].encode("utf-8") + b"\n" + output)

    found, info = keys(service), service.info(TABLE)
    assert other.get("appended") == 1 and mine["appended"] == 1
    assert found == [ALICE, BOB, CAROL] and info["rows"] == 3, (
        "two appends were each answered `appended: 1`, on a table of 1 row, and the table "
        "now holds %d rows (%s) and says rows=%s: the row added through the other process "
        "is gone" % (len(found), ", ".join(found), info["rows"]))
    # The other process waited for this one and added its row to what this one wrote.
    assert seen["first"] == "waiting"
    assert mine["rows"] == 2 and other == {"appended": 1, "rows": 3}
    assert info["version"] == 3 and info["can_rollback"] is True


def test_a_process_told_not_to_wait_is_refused_and_changes_nothing(table):
    data_dir, _store, service = table
    seen = {}

    def the_other_process_is_asked():
        seen["done"] = subprocess.run(
            command(data_dir), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            env=environment(**{WAIT: "0"}))

    before_the_write(service, the_other_process_is_asked)
    mine = service.append(TABLE, b"ip,owner\n198.51.100.3,carol\n", format="csv",
                          actor="usr_on_holder")
    done = seen["done"]
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert last_line(done.stdout) == {"status": 503, "code": "lookup_table_busy"}
    assert mine["appended"] == 1 and keys(service) == [ALICE, CAROL]
    # Sent again once the first has finished, as the answer says, it is added.
    again = subprocess.run(command(data_dir), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=120, env=environment())
    assert again.returncode == 0, again.stderr.decode("utf-8", "replace")
    assert last_line(again.stdout) == {"appended": 1, "rows": 3}
    assert keys(service) == [ALICE, BOB, CAROL] and service.info(TABLE)["rows"] == 3


def on_another_thread(request):
    """Answer `request()` on a thread of its own, to its end. Returns what it gave."""
    outcome = {}

    def run():
        try:
            outcome["result"] = request()
        except LookupsError as err:
            outcome["error"] = (err.status, err.code)

    thread = threading.Thread(target=run, name="second-request")
    thread.start()
    thread.join(60)
    assert not thread.is_alive(), "the second request did not finish"
    return outcome


@pytest.mark.parametrize("request_name", ["append", "put", "update", "rollback", "delete"])
def test_every_change_of_a_table_waits_for_the_one_that_is_being_made(table, monkeypatch,
                                                                    request_name):
    """Two services of one process on one data directory share the gate as two
    processes do. With no time to wait, the second change is refused, whichever it is."""
    data_dir, store, service = table
    second_store = Store(os.path.join(data_dir, "trailgrep.db"), secret_key=KEY)
    second = LookupService(second_store, data_dir)
    monkeypatch.setattr(module, "GATE_WAIT_SECONDS", 0.0, raising=False)
    requests = {
        "append": lambda: second.append(TABLE, b"ip,owner\n198.51.100.2,bob\n", format="csv"),
        "put": lambda: second.put(TABLE, b"ip,owner\n203.0.113.9,dan\n", format="csv"),
        "update": lambda: second.update(TABLE, {"description": "changed by the other"}),
        "rollback": lambda: second.rollback(TABLE),
        "delete": lambda: second.delete(TABLE),
    }
    seen = {}
    try:
        before_the_write(service, lambda: seen.update(on_another_thread(requests[request_name])))
        mine = service.append(TABLE, b"ip,owner\n198.51.100.3,carol\n", format="csv")
        assert seen == {"error": (503, "lookup_table_busy")}, seen
        assert mine["appended"] == 1 and keys(service) == [ALICE, CAROL]
        info = service.info(TABLE)
        assert info["rows"] == 2 and info["version"] == 2 and info["description"] == ""
        # The gate is free again: the same request now goes through.
        assert "error" not in on_another_thread(requests[request_name])
    finally:
        second_store.close()


def test_the_gate_is_given_back_when_a_change_is_refused(table):
    _data_dir, _store, service = table
    with pytest.raises(LookupsError) as refused:
        service.append(TABLE, b"ip,owner\n", format="csv")           # no rows to add
    assert refused.value.status == 400
    with pytest.raises(LookupsError):
        service.update(TABLE, {"key_column": "nothing"})
    assert service.append(TABLE, b"ip,owner\n198.51.100.2,bob\n", format="csv")["rows"] == 2


def test_a_record_written_by_something_that_takes_no_turn_is_not_written_over(table):
    """The step after the gate: the record is replaced only if it still is the one that
    was read. A writer outside the gate (a server of an earlier release) changes it
    between the read and the write of a change of the options."""
    _data_dir, store, service = table
    record = service._record(TABLE)
    real = service._sync_file_meta

    def then_the_other_writer(name, body):
        real(name, body)
        store.patch(KIND, record.id, {"description": "set by the other writer"})

    service._sync_file_meta = then_the_other_writer
    with pytest.raises(LookupsError) as refused:
        service.update(TABLE, {"key_type": "cidr"}, actor="usr_admin")
    assert (refused.value.status, refused.value.code) == (409, "lookup_table_changed")
    service._sync_file_meta = real
    kept = service.info(TABLE)
    assert kept["description"] == "set by the other writer" and kept["key_type"] == "exact"
    # Read again and repeated, as the answer says, it is made.
    assert service.update(TABLE, {"key_type": "cidr"})["key_type"] == "cidr"
    assert service.info(TABLE)["description"] == "set by the other writer"


def test_the_outcome_of_a_refresh_is_noted_without_writing_the_record_back(table):
    """The holder's refresh notes its outcome in the record as it is at that moment."""
    _data_dir, store, service = table
    service.update(TABLE, {"refresh": {"url": "https://feeds.example.test/vpn.csv",
                                       "every": "1h"}})
    record = service._record(TABLE)
    real = {"update": store.update, "mutate": store.mutate}
    done = []

    def changed_first(method):
        def write(kind, record_id, *args, **kwargs):
            if kind == KIND and not done:
                done.append(True)
                store.patch(KIND, record.id, {"description": "changed meanwhile"})
            return real[method](kind, record_id, *args, **kwargs)
        return write

    store.update, store.mutate = changed_first("update"), changed_first("mutate")
    service._refresh_state(TABLE, "error", "the feed answered 503", None)
    store.update, store.mutate = real["update"], real["mutate"]
    info = service.info(TABLE)
    assert info["refresh"]["last_status"] == "error"
    assert info["refresh"]["last_error"] == "the feed answered 503"
    assert info["description"] == "changed meanwhile"


def test_a_name_that_is_no_table_leaves_no_lock_file(table):
    data_dir, _store, service = table
    folder = os.path.join(data_dir, "lookups", module.GATE_FOLDER)
    for name in ("no_such_table", "../outside", "", "x" * 200):
        for change in (lambda: service.append(name, b"ip\n198.51.100.9\n", format="csv"),
                       lambda: service.update(name, {"description": "x"}),
                       lambda: service.rollback(name), lambda: service.delete(name)):
            with pytest.raises(LookupsError) as refused:
                change()
            assert refused.value.status == 404
    assert sorted(os.listdir(folder)) == ["%s.lock" % TABLE]
    # The folder of the lock files is not a table.
    assert [item["name"] for item in service.list() if not item["builtin"]] == [TABLE]
    assert service.reconcile() == 0


def test_a_deleted_table_keeps_its_lock_file_and_can_be_made_again(table):
    data_dir, _store, service = table
    assert service.delete(TABLE)["deleted"] is True
    assert os.listdir(os.path.join(data_dir, "lookups", module.GATE_FOLDER)) == [
        "%s.lock" % TABLE]
    made = service.put(TABLE, b"ip,owner\n198.51.100.1,alice\n", format="csv")
    assert made["rows"] == 1 and keys(service) == [ALICE]


def test_without_a_data_directory_there_is_no_file_and_reading_still_works(tmp_path):
    store = Store(str(tmp_path / "meta.db"), secret_key=KEY)
    try:
        service = LookupService(store, None)
        with pytest.raises(LookupsError) as refused:
            service.put(TABLE, b"ip\n198.51.100.1\n", format="csv")
        assert refused.value.code == "lookups_read_only"
        assert service._gate(TABLE).path is None and len(service.list()) > 0
    finally:
        store.close()


@pytest.mark.parametrize("text,expected", [
    (None, 30.0), ("", 30.0), ("soon", 30.0), ("nan", 30.0), ("0", 0.0), ("-5", 0.0),
    ("12.5", 12.5), ("3600", 3600.0), ("99999", 3600.0), ("inf", 3600.0)])
def test_the_wait_is_a_setting_with_a_checked_range(monkeypatch, text, expected):
    if text is None:
        monkeypatch.delenv(WAIT, raising=False)
    else:
        monkeypatch.setenv(WAIT, text)
    assert module.GATE_WAIT_VARIABLE == WAIT
    assert module._gate_wait_seconds() == expected
