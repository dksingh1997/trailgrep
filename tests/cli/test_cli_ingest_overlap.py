"""Two `trailgrep ingest` runs for the same files that overlap.

"Files that were ingested before are skipped, so the command can be run again": a
second run may start while the first is still working (the next run of a timer, a
second terminal). A file is claimed in the data directory before it is read, so the
run that comes second leaves the file to the first and says so, and a claim that a
dead run left behind is taken over once it is old enough.
"""

import json
import os
import sqlite3
import subprocess
import sys

import pytest

from cli_testlib import NOW, REPO, Cli

from trailgrep.engine import EngineError
from trailgrep.ingest import state as state_module
from trailgrep.ingest.state import SqliteFileState
from trailgrep.objstore import LocalStore

TEXT = ("--source", "custom:json", "--index", "app-logs")
INGEST = TEXT + ("--json",)
THREE = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]

# A process that claims one object in the database it is given and holds the claim
# until its input ends. It is killed then: it gives nothing back.
HOLDER = r"""
import os, sys
from trailgrep.ingest.state import SqliteFileState
state = SqliteFileState(sys.argv[1])
sys.stdout.write("ready\n")
sys.stdout.flush()
sys.stdin.readline()
held = state.claim(sys.argv[2], sys.argv[3], sys.argv[4], "elsewhere:%d:one" % os.getpid())
sys.stdout.write("%s\n" % ("mine" if held is None else held[0]))
sys.stdout.flush()
sys.stdin.readline()
os._exit(0)
"""


def app_logs(cli, name="app.jsonl", minutes=(10, 20, 30)):
    """A folder with a file of invented sign-in events, as JSON lines."""
    lines = [json.dumps({"timestamp": "2026-12-24T09:%02d:00Z" % minute, "msg": "sign-in",
                         "user": "alice@example.com", "src_ip": "203.0.113.%d" % minute})
             for minute in minutes]
    path = cli.write("logs/" + name, "\n".join(lines) + "\n")
    os.utime(path, (NOW - 1800, NOW - 1800))
    return str(cli.root / "logs")


def addresses(cli):
    return sorted(event["src_ip"] for event in cli.engine.events("app-logs"))


def database(cli):
    return os.path.join(cli.data_dir, "ingest.db")


def rows(cli, sql, *values):
    db = sqlite3.connect(database(cli))
    try:
        found = db.execute(sql, values).fetchall()
        db.commit()
        return found
    finally:
        db.close()


def claims(cli):
    """The files that are claimed now."""
    return [row[0] for row in rows(cli, "SELECT key FROM ingest_files_claims ORDER BY key")]


def kept_under(cli):
    """The id the records of the folder are kept under, after a first run."""
    return rows(cli, "SELECT rule_id FROM ingest_files WHERE key = 'app.jsonl'")[0][0]


def etag(folder, name):
    return [info.etag for info in LocalStore(folder).list("") if info.key == name][0]


def holder(*words):
    return subprocess.Popen(
        [sys.executable, "-B", "-c", HOLDER] + list(words), stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, universal_newlines=True,
        env=dict(os.environ, PYTHONPATH=os.path.join(REPO, "src")))


def during_the_first_request(cli, step):
    """Call `step` once, while a run is inside its first request to the engine.
    Returns a list that holds what `step` returned."""
    real, done = cli.engine.ingest, []

    def ingest(name, events, *more, **options):
        if not done:
            done.append(None)
            done[0] = step()
        return real(name, events, *more, **options)

    cli.engine.ingest = ingest
    return done


def test_a_second_run_that_starts_while_the_first_is_sending_stores_nothing_twice(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    second = during_the_first_request(cli, lambda: cli.run("ingest", folder, *INGEST))
    first = cli.run("ingest", folder, *INGEST)
    assert first.code == 0 and second[0].code == 0
    said = [(run.json()["objects"], run.json()["events"]) for run in (first, second[0])]
    assert addresses(cli) == THREE, (
        "the folder holds one file of 3 events; after two runs that overlapped the "
        "index holds %d: %s. The two commands reported (files, events) %s"
        % (len(addresses(cli)), addresses(cli), said))
    assert said == [(1, 3), (0, 0)]
    answer = second[0].json()
    assert answer["held"] == 1 and answer["held_files"] == ["app.jsonl"]
    assert len(answer["held_by"]) == 1 and "process %d on " % os.getpid() in answer["held_by"][0]
    assert "held" not in first.json()
    assert claims(cli) == []                     # given back when the file was recorded
    third = cli.ok("ingest", folder, *INGEST).json()
    assert third["events"] == 0 and "held" not in third and addresses(cli) == THREE


def test_control_a_second_run_after_the_first_stores_nothing_twice(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 0
    assert addresses(cli) == THREE


def test_a_run_paused_after_it_looked_a_file_up_sends_nothing_a_second_run_sent(
        tmp_path, monkeypatch):
    """The first run has read "no record of this file" and stops there. A second run
    ingests the file from start to end. The first run goes on with what it saw."""
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    real, second = SqliteFileState.get, []

    def get(self, rule_id, key, etag):
        found = real(self, rule_id, key, etag)
        if key == "app.jsonl" and not second:
            second.append(None)
            second[0] = cli.run("ingest", folder, *INGEST)
        return found

    monkeypatch.setattr(SqliteFileState, "get", get)
    first = cli.run("ingest", folder, *INGEST)
    assert first.code == 0 and second[0].code == 0
    assert addresses(cli) == THREE
    assert (second[0].json()["objects"], second[0].json()["events"]) == (1, 3)
    assert (first.json()["objects"], first.json()["events"]) == (0, 0)
    assert claims(cli) == []


def test_the_second_run_says_which_file_it_left_and_to_whom(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    second = during_the_first_request(cli, lambda: cli.run("ingest", folder, *TEXT))
    assert cli.run("ingest", folder, *TEXT).code == 0
    assert second[0].code == 0, second[0]
    assert "1 file was left to another `trailgrep ingest`" in second[0].out
    assert "app.jsonl" in second[0].out and "process %d on " % os.getpid() in second[0].out
    assert "Nothing was ingested from the 1 matching files" in second[0].out
    assert "ingested before" not in second[0].out
    assert "no file was found" not in second[0].out
    # How long a run that died is waited for is said with its number and its setting.
    assert ("a later run reads it once the claim is %d seconds old "
            "(TRAILGREP_INGEST_CLAIM_SECONDS)" % state_module.CLAIM_SECONDS) in second[0].out


def test_the_answer_as_json_says_how_old_a_claim_must_be_to_be_taken_over(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    second = during_the_first_request(cli, lambda: cli.run("ingest", folder, *INGEST))
    first = cli.ok("ingest", folder, *INGEST).json()
    assert second[0].json()["held_seconds"] == int(state_module.CLAIM_SECONDS)
    assert "held_seconds" not in first


def test_of_several_processes_that_claim_one_file_exactly_one_gets_it(tmp_path):
    path = str(tmp_path / "ingest.db")
    SqliteFileState(path).close()
    children = [holder(path, "rule", "app.jsonl", "1-1") for _ in range(4)]
    try:
        for child in children:
            assert child.stdout.readline() == "ready\n"
        for child in children:                   # all of them are let go
            child.stdin.write("claim\n")
            child.stdin.flush()
        answers = [child.stdout.readline().strip() for child in children]
        winners = [child for child, answer in zip(children, answers) if answer == "mine"]
        assert len(winners) == 1, answers
        owner = "elsewhere:%d:one" % winners[0].pid
        assert sorted(answers) == sorted(["mine"] + [owner] * 3)   # the others: who holds it
        db = sqlite3.connect(path)
        assert db.execute("SELECT owner FROM ingest_files_claims").fetchall() == [(owner,)]
        db.close()
    finally:
        for child in children:
            child.stdin.close()
            child.wait()


def test_a_file_another_process_holds_is_left_to_it_and_taken_over_once_the_claim_is_old(
        tmp_path, monkeypatch):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    app_logs(cli, "later.jsonl", (40, 50))
    child = holder(database(cli), kept_under(cli), "later.jsonl", etag(folder, "later.jsonl"))
    try:
        assert child.stdout.readline() == "ready\n"
        child.stdin.write("claim\n")
        child.stdin.flush()
        assert child.stdout.readline() == "mine\n"
        live = cli.run("ingest", folder, *INGEST)
        assert live.code == 0, live
        assert live.json()["held"] == 1 and live.json()["held_files"] == ["later.jsonl"]
        assert live.json()["held_by"] == ["process %d on elsewhere" % child.pid]
        assert live.json()["objects"] == 0 and addresses(cli) == THREE
    finally:
        child.stdin.close()
        child.wait()
    # The process is dead and gave nothing back. For as long as its claim is young
    # the file stays its own, and the command says so.
    clock = [1000.0]
    monkeypatch.setattr(state_module, "time", type("Clock", (), {
        "time": staticmethod(lambda: clock[0])}))
    rows(cli, "UPDATE ingest_files_claims SET claimed_at = 1000.0")
    bound = state_module.CLAIM_SECONDS
    for clock[0] in (1000.0, 1000.0 + bound - 0.5):
        young = cli.run("ingest", folder, *INGEST)
        assert young.code == 0 and young.json()["held_files"] == ["later.jsonl"]
        assert addresses(cli) == THREE
    clock[0] = 1000.0 + bound
    taken = cli.ok("ingest", folder, *INGEST).json()
    assert taken["objects"] == 1 and taken["events"] == 2 and "held" not in taken
    assert addresses(cli) == THREE + ["203.0.113.40", "203.0.113.50"]
    assert claims(cli) == []
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 0


def test_with_workers_a_file_another_run_holds_is_left_to_it(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    for name, minute in (("b.jsonl", 41), ("c.jsonl", 42), ("d.jsonl", 43)):
        app_logs(cli, name, (minute,))
    other = SqliteFileState(database(cli))       # another run: its own state object
    slot = (kept_under(cli), "c.jsonl", etag(folder, "c.jsonl"), "elsewhere:7:two")
    assert other.claim(*slot) is None
    answer = cli.run("ingest", folder, *INGEST, "--workers", "2")
    assert answer.code == 0, answer
    assert answer.json()["objects"] == 2 and answer.json()["events"] == 2
    assert answer.json()["held"] == 1 and answer.json()["held_files"] == ["c.jsonl"]
    assert claims(cli) == ["c.jsonl"]            # the other run's; this run's are given back
    other.release(*slot)
    other.close()
    last = cli.ok("ingest", folder, *INGEST, "--workers", "2").json()
    assert last["objects"] == 1 and "held" not in last and claims(cli) == []


def test_a_run_that_the_engine_stopped_gives_its_claims_back(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    real = cli.engine.ingest

    def away(*args, **options):
        raise EngineError("the engine is away")

    cli.engine.ingest = away
    stopped = cli.run("ingest", folder, *INGEST)
    assert stopped.code == 1, stopped
    assert claims(cli) == []
    cli.engine.ingest = real
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    assert addresses(cli) == THREE


def test_a_claim_left_on_a_file_that_is_recorded_leaves_nothing_to_read_twice(tmp_path):
    """The events are in the index and the record is written, and there is a claim on
    the file all the same: a run of a version that wrote the record first and gave
    the claim back after it died in between. The next run goes by the record."""
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    other = SqliteFileState(database(cli))
    assert other.claim(kept_under(cli), "app.jsonl", etag(folder, "app.jsonl"),
                       "elsewhere:7:dead") is None
    other.close()
    assert claims(cli) == ["app.jsonl"]          # what the dead run left behind
    again = cli.ok("ingest", folder, *INGEST).json()
    assert again["events"] == 0 and "held" not in again
    assert addresses(cli) == THREE


def test_a_run_that_is_interrupted_gives_its_claims_back(tmp_path):
    cli = Cli(tmp_path)
    folder = app_logs(cli)
    real = cli.engine.ingest

    def interrupted(*args, **options):
        raise KeyboardInterrupt()

    cli.engine.ingest = interrupted
    stopped = cli.run("ingest", folder, *INGEST)
    assert stopped.code == 130 and claims(cli) == [], stopped
    cli.engine.ingest = real
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3   # at once
    assert addresses(cli) == THREE


# -- with --watch ----------------------------------------------------------------------


def interrupt(seconds):
    """What a command with `--watch` sleeps with here: its first round is its last."""
    raise KeyboardInterrupt()


def notes(result):
    return [line for line in result.err.splitlines() if line.startswith("note: ")]


@pytest.mark.parametrize("words", [(), ("--watch",)], ids=["a one-off run", "a watcher"])
def test_beside_a_command_that_watches_a_second_one_stores_nothing_twice(tmp_path, words):
    cli = Cli(tmp_path, sleep=interrupt)
    folder = app_logs(cli)
    second = during_the_first_request(
        cli, lambda: cli.run("ingest", folder, *(INGEST + words)))
    first = cli.run("ingest", folder, *INGEST, "--watch")
    assert first.code == 0 and second[0].code == 0, (first, second[0])
    assert addresses(cli) == THREE
    assert (first.json()["objects"], first.json()["events"]) == (1, 3)
    assert (second[0].json()["objects"], second[0].json()["held"]) == (0, 1)
    assert claims(cli) == []


def test_a_command_that_watches_says_which_file_it_left_when_it_leaves_it(tmp_path):
    """Not only in the answer at its end, which may be days away. It is said once,
    and the file is read in the round after the other run let it go."""
    naps = []

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 2:
            other.release(*slot)                 # the other run is done with the file
        if len(naps) == 3:
            raise KeyboardInterrupt()

    cli = Cli(tmp_path, sleep=nap)
    folder = app_logs(cli)
    assert cli.ok("ingest", folder, *INGEST).json()["events"] == 3
    app_logs(cli, "later.jsonl", (40, 50))
    other = SqliteFileState(database(cli))       # another run: its own state object
    slot = (kept_under(cli), "later.jsonl", etag(folder, "later.jsonl"), "elsewhere:7:two")
    assert other.claim(*slot) is None
    watched = cli.run("ingest", folder, *INGEST, "--watch")
    other.close()
    assert watched.code == 0 and len(naps) == 3, watched
    said = notes(watched)
    assert len(said) == 1, (
        "the file was left in the first two rounds of three; the command said so "
        "%d times while it ran: %s" % (len(said), said))
    assert "1 file was left to another `trailgrep ingest`" in said[0]
    assert "later.jsonl" in said[0] and "process 7 on elsewhere" in said[0]
    answer = watched.json()
    assert (answer["objects"], answer["events"]) == (1, 2) and "held" not in answer
    assert addresses(cli) == THREE + ["203.0.113.40", "203.0.113.50"]
