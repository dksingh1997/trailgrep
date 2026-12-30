"""The parts of the failure-drill harness that need no container: what an index of a
set of files has to hold, the plans, what an answer of a client is taken for, what a run
is judged to be, and the words a container of the fleet is started with."""

import argparse
import gzip
import json
import os
import subprocess
import sys
import threading
import time

import pytest

from bench.harness import evidence
from bench.harness import fleet_drills as drills
from bench.harness import s3_standin


def event(number, name, error=None):
    out = {"eventID": "id-%04d" % (number,), "eventName": name,
           "eventTime": "2020-01-01T00:00:%02dZ" % (number % 60,), "other": number}
    if error:
        out["errorCode"] = error
    return out


def write_files(root, files):
    for key, events in files.items():
        path = os.path.join(str(root), key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with gzip.open(path, "wb") as out:
            out.write(json.dumps({"Records": events}).encode("utf-8"))


FILES = {
    "copy-00/a.json.gz": [event(1, "ListBuckets"), event(2, "GetObject", "AccessDenied"),
                          event(3, "ListBuckets")],
    "copy-01/b.json.gz": [event(4, "GetObject", "AccessDenied"), event(5, "RunInstances",
                                                                       "Throttled")],
}


# --------------------------------------------------------------------------- the truth


def test_a_fingerprint_is_32_bytes_of_the_values_in_their_order():
    one = drills.fingerprint(["a", "b", None, None])
    assert len(one) == 32 and one == drills.fingerprint(("a", "b", None, None))
    assert one != drills.fingerprint(["b", "a", None, None])
    # A field an event does not have is not the same as an empty one.
    assert one != drills.fingerprint(["a", "b", "", None])
    assert drills.fingerprint(["1"]) != drills.fingerprint([1])


def test_a_file_is_described_by_its_events_in_their_order():
    events = FILES["copy-00/a.json.gz"]
    count, prints, names, denied = drills.describe(json.dumps({"Records": events}).encode())
    assert (count, denied) == (3, 1)
    assert names == {"ListBuckets": 2, "GetObject": 1}
    assert len(prints) == 3 * 32
    for at, one in enumerate(events):
        want = drills.fingerprint(one.get(name) for name in drills.FIELDS)
        assert prints[32 * at:32 * at + 32] == want
    # A field that is not compared changes nothing, a compared one does.
    other = [dict(events[0], other="else")] + events[1:]
    assert drills.describe(json.dumps({"Records": other}).encode())[1] == prints
    other = [dict(events[0], eventTime="2021-01-01T00:00:00Z")] + events[1:]
    assert drills.describe(json.dumps({"Records": other}).encode())[1] != prints


def test_only_gzipped_files_one_level_down_are_source_files(tmp_path):
    write_files(tmp_path, FILES)
    (tmp_path / "copy-00" / "notes.txt").write_text("not a file of events")
    (tmp_path / "stray.json.gz").write_bytes(b"")
    (tmp_path / "copy-02").mkdir()
    assert drills.source_files(str(tmp_path)) == ["copy-00/a.json.gz", "copy-01/b.json.gz"]


def test_the_oracle_of_a_folder_and_what_it_says_the_answers_are(tmp_path):
    raw, oracle = tmp_path / "raw", tmp_path / "oracle"
    write_files(raw, FILES)
    said = drills.prepare(argparse.Namespace(raw=str(raw), oracle=str(oracle), jobs=1))
    assert said["rows"] == 5 and said["denied"] == 2
    manifest = json.loads((oracle / "manifest.json").read_text())
    assert manifest["fields"] == list(drills.FIELDS)
    assert [line[:2] for line in manifest["files"]] == [["copy-00/a.json.gz", 3],
                                                       ["copy-01/b.json.gz", 2]]
    for key, count, zipped, digest in manifest["files"]:
        assert os.path.getsize(str(oracle / (key + ".sha256"))) == 32 * count
        assert zipped == os.path.getsize(str(raw / key)) and len(digest) == 64
    assert manifest["gzip_bytes"] == sum(line[2] for line in manifest["files"])
    assert manifest["names"] == {"ListBuckets": 2, "GetObject": 2, "RunInstances": 1}

    facts = drills.truth(manifest)
    assert facts["count"] == 5 and facts["denied"] == 2
    # The most frequent first, and of two that are as frequent the one that sorts first.
    assert facts["group"] == [["GetObject", 2], ["ListBuckets", 2], ["RunInstances", 1]]
    assert facts["name:GetObject"] == 2 and facts["name:RunInstances"] == 1
    assert facts["names"] == manifest["names"]


def test_a_folder_without_files_is_said_to_be_one(tmp_path):
    with pytest.raises(drills.DrillError, match="no gzipped file"):
        drills.prepare(argparse.Namespace(raw=str(tmp_path), oracle=str(tmp_path / "o"),
                                          jobs=1))


# --------------------------------------------------------------------------- the plans


def test_the_plans_that_are_written_down_are_given_as_copies():
    ingest, search = drills.plan_of("standard", 1)
    assert ingest == drills.INGEST_PLAN and search == drills.SEARCH_PLAN
    ingest.pop()
    assert len(drills.INGEST_PLAN) == len(ingest) + 1
    assert drills.plan_of("smoke", 9) == (drills.SMOKE_INGEST_PLAN, drills.SMOKE_SEARCH_PLAN)
    with pytest.raises(drills.DrillError, match="no plan is called"):
        drills.plan_of("other", 1)


def test_every_drill_of_a_plan_is_something_the_fleet_can_do():
    kinds = {line[1] for line in drills.INGEST_PLAN + drills.SMOKE_INGEST_PLAN}
    kinds |= {line[0] for line in drills.SEARCH_PLAN + drills.SMOKE_SEARCH_PLAN}
    for kind in sorted(kinds):
        assert callable(getattr(drills.Fleet, "_" + kind)), kind
    # The standard plan does not have two drills on one node at the same time.
    busy = {}
    for at, kind, target, options in drills.INGEST_PLAN:
        assert at >= busy.get(target, 0.0), (at, kind, target)
        busy[target] = at + float(options.get("hold", options.get("back_after", 0.0)))


def test_the_store_away_plan_keeps_the_store_away_for_longer_than_five_attempts_wait():
    """The plan for a fleet that was given more attempts: the store is away for longer
    than the waits of five attempts can add up to, and for less than those of eight
    always add up to. It is also away for a time five attempts can cover."""
    from trailgrep.aws.retries import Retries

    ingest, search = drills.plan_of("store-away", 1)
    assert ingest == drills.AWAY_INGEST_PLAN and search == drills.AWAY_SEARCH_PLAN
    ingest.pop()
    assert len(drills.AWAY_INGEST_PLAN) == len(ingest) + 1
    for plan in ([line[1:] for line in drills.AWAY_INGEST_PLAN], drills.AWAY_SEARCH_PLAN):
        assert set(target for _, target, _ in plan) == {"store"}
        assert sorted(set(kind for kind, _, _ in plan)) == ["kill", "pause", "restart"]
        away = sorted(options["back_after"] for kind, _, options in plan if kind == "kill")
        assert away == [5, 20, 20]
        assert away[-1] > Retries().span()[1] == 7.5
        assert away[-1] + 5 < Retries(attempts=8).span()[0] == 25.75
        for kind, _, _ in plan:
            assert callable(getattr(drills.Fleet, "_" + kind)), kind
    # One drill on the store ends before the next begins, and all of them come while
    # the files go in.
    free = 0.0
    for at, _, _, options in drills.AWAY_INGEST_PLAN:
        assert at >= free
        free = at + drills._length(options)
    assert max(line[0] for line in drills.AWAY_INGEST_PLAN) <= 390


def test_settings_for_the_fleet_are_given_by_name(tmp_path):
    assert drills.settings_of(None) == {} and drills.settings_of([]) == {}
    assert drills.settings_of(["TRAILGREP_BUCKET_ATTEMPTS=8",
                               "TRAILGREP_BUCKET_RETRY_SECONDS=0.25",
                               "TRAILGREP_CHUNK_ROWS="]) == {
        "TRAILGREP_BUCKET_ATTEMPTS": "8", "TRAILGREP_BUCKET_RETRY_SECONDS": "0.25",
        "TRAILGREP_CHUNK_ROWS": ""}
    assert drills.settings_of(["TRAILGREP_X=a=b"]) == {"TRAILGREP_X": "a=b"}
    for word in ("TRAILGREP_BUCKET_ATTEMPTS", "PATH=/tmp", "trailgrep_bucket_attempts=8",
                 "TRAILGREP_=1", "TRAILGREP_A B=1", "=8", "AWS_SECRET_ACCESS_KEY=x"):
        with pytest.raises(drills.DrillError, match="--set takes TRAILGREP_NAME=VALUE"):
            drills.settings_of([word])
    with pytest.raises(drills.DrillError, match="names TRAILGREP_BUCKET_ATTEMPTS twice"):
        drills.settings_of(["TRAILGREP_BUCKET_ATTEMPTS=8", "TRAILGREP_BUCKET_ATTEMPTS=9"])
    # Every container of the fleet gets them, on top of what the harness sets.
    plain = fleet_of(tmp_path)
    fleet = fleet_of(tmp_path, set=["TRAILGREP_BUCKET_ATTEMPTS=8",
                                    "TRAILGREP_BUCKET_REQUEST_SECONDS=20"])
    env = fleet.environment()
    assert env["TRAILGREP_BUCKET_ATTEMPTS"] == "8"
    assert env["TRAILGREP_BUCKET_REQUEST_SECONDS"] == "20"
    assert set(env) - set(plain.environment()) == {"TRAILGREP_BUCKET_ATTEMPTS",
                                                   "TRAILGREP_BUCKET_REQUEST_SECONDS"}
    assert "TRAILGREP_BUCKET_ATTEMPTS" not in plain.environment()
    for name in ("writer1", "reader1", "client1", "store"):
        words = fleet.words(name, ["-m", "trailgrep"])
        assert "TRAILGREP_BUCKET_ATTEMPTS=8" in pairs(words, "-e"), name
    # What the harness sets itself is not for the command line to change.
    for name in ("TRAILGREP_S3_ENDPOINT", "TRAILGREP_ENGINE_URL", "TRAILGREP_CLUSTER_KEY"):
        with pytest.raises(drills.DrillError, match="the harness sets %s itself" % (name,)):
            fleet_of(tmp_path, set=[name + "=x"]).environment()


def test_a_round_can_be_only_the_drills_of_some_kinds():
    ingest, search = drills.plan_of("standard", 1)
    assert drills.only_kinds(ingest, search, "") == (ingest, search)
    some, asked = drills.only_kinds(ingest, search, "kill_process, stop_process")
    assert [line[1:3] for line in some] == [("stop_process", "writer6"),
                                            ("kill_process", "writer6")]
    assert [line[:2] for line in asked] == [("stop_process", "reader2"),
                                            ("kill_process", "reader1")]
    assert [line[0] for line in some] == [196, 386]      # when they come stays as it was
    with pytest.raises(drills.DrillError, match="no drill is called melt"):
        drills.only_kinds(ingest, search, "kill,melt")


def test_a_worker_is_found_by_how_multiprocessing_starts_one():
    # A process started with `spawn` has `spawn_main(tracker_fd=...)` on its command
    # line: a helper that left out every line with "tracker" found no worker at all.
    assert "'spawn_main' not in words" in drills._CHILD
    assert "tracker" not in drills._CHILD
    compile(drills._CHILD, "<child>", "exec")


@pytest.mark.parametrize("seed", range(1, 25))
def test_a_shuffled_plan_is_the_standard_drills_elsewhere(seed):
    ingest, search = drills.plan_of("shuffled", seed)
    assert (ingest, search) == drills.plan_of("shuffled", seed)
    assert sorted(search, key=repr) == sorted(drills.SEARCH_PLAN, key=repr)
    assert [line[0] for line in ingest] == sorted(line[0] for line in ingest)
    standard = sorted(line[1] for line in drills.INGEST_PLAN)
    kinds = sorted(line[1] for line in ingest)
    assert all(kinds.count(kind) <= standard.count(kind) for kind in kinds)
    assert "replace" in kinds and "kill_all" in kinds
    known = {"writers", "store"} | {"writer%d" % (n,) for n in range(1, 7)} \
        | {"reader%d" % (n,) for n in range(1, 4)}
    busy, gone = {}, set()
    for at, kind, target, options in ingest:
        assert target in known and target not in gone, (kind, target)
        # Only the last writer has worker processes: one of them is stopped or killed.
        assert kind.endswith("_process") == (target == "writer6")
        assert at >= busy.get(target, 0.0), "two drills on %s at once" % (target,)
        busy[target] = at + float(options.get("hold", options.get("back_after", 0.0)))
        if kind == "replace":
            gone.add(target)
    # All writers are killed when none of them is in a drill of its own, and no drill
    # on one writer begins while all of them are down.
    (at_once, _, _, how), = [line for line in ingest if line[1] == "kill_all"]
    for at, kind, target, options in ingest:
        if target.startswith("writer") and target != "writers":
            ends = at + float(options.get("hold", options.get("back_after", 0.0)))
            assert ends <= at_once or at >= at_once + how["back_after"], (seed, kind, target)


def test_another_seed_is_another_plan():
    plans = {json.dumps(drills.plan_of("shuffled", seed)) for seed in range(1, 9)}
    assert len(plans) == 8


# --------------------------------------------------------------------------- one answer


FACTS = {"count": 100, "denied": 7, "group": [["A", 60], ["B", 40]],
         "names": {"A": 60, "B": 40}, "name:A": 60}


def verdicts(records, complete=200.0, facts=FACTS):
    seen, last = {}, {}
    return [drills.classify(dict({"client": "c1", "seconds": 0.1, "partial": False, "exact": True}, **record), facts, complete,
                            seen, last) for record in records]


def test_a_count_may_grow_but_not_shrink_and_not_pass_the_truth():
    assert verdicts([{"at": 110, "query": "count", "n": 40},
                     {"at": 120, "query": "count", "n": 80},
                     {"at": 130, "query": "count", "n": 79},        # went down
                     {"at": 140, "query": "count", "n": 101},       # more than there is
                     {"at": 150, "query": "denied", "n": 8},
                     {"at": 160, "query": "denied", "n": None},     # no event yet: no row
                     {"at": 170, "query": "name:A", "n": 60}]) \
        == ["ok", "ok", "wrong", "wrong", "wrong", "ok", "ok"]


def test_after_the_last_file_a_client_has_a_minute_and_then_the_truth_only():
    late = 200 + drills.CONVERGE_SECONDS
    assert verdicts([{"at": 199, "query": "count", "n": 90},
                     {"at": 205, "query": "count", "n": 95},        # not yet seen: stale
                     {"at": 206, "query": "denied", "n": 6},
                     {"at": 210, "query": "count", "n": 100},
                     {"at": 215, "query": "denied", "n": 6},        # seen whole, then less
                     {"at": late + 1, "query": "denied", "n": 7},
                     {"at": late + 2, "query": "name:A", "n": 59}]) \
        == ["ok", "stale", "stale", "ok", "wrong", "ok", "wrong"]
    # A client that never saw every event is wrong once the minute is over.
    assert verdicts([{"at": late + 1, "query": "count", "n": 99}]) == ["wrong"]
    # While the ingest has not finished, less than the truth is what there is.
    assert verdicts([{"at": 900, "query": "count", "n": 99}], complete=None) == ["ok"]


def test_groups_are_within_the_truth_before_and_the_truth_after():
    late = 200 + drills.CONVERGE_SECONDS + 1
    assert verdicts([{"at": 150, "query": "group", "groups": [["A", 30], ["B", 12]]},
                     {"at": 151, "query": "group", "groups": [["A", 61]]},
                     {"at": 152, "query": "fresh:group", "groups": []},
                     {"at": late, "query": "group", "groups": [["B", 40], ["A", 60]]},
                     {"at": late, "query": "fresh:group", "groups": [["A", 60], ["B", 39]]},
                     {"at": late, "query": "group", "groups": [["A", 60]]}]) \
        == ["ok", "wrong", "ok", "ok", "wrong", "wrong"]


def test_what_is_not_a_number_is_judged_by_how_it_ended():
    assert verdicts([{"at": 101, "query": "count", "error": "KeyError: unknown index flaws"},
                     {"at": 102, "query": "word", "rows": 100, "matched": 100},
                     {"at": 103, "query": "id", "rows": 1, "matched": 1, "id_matches": True},
                     {"at": 104, "query": "count", "n": 10, "partial": True},
                     {"at": 105, "query": "count", "n": 10},
                     {"at": 106, "query": "count", "error": "KeyError: unknown index flaws"},
                     {"at": 107, "query": "fresh:denied", "n": 8},
                     {"at": 108, "query": "count", "error": "ScanError: no node answered"}]) \
        == ["early", "ok", "ok", "partial", "ok", "error", "wrong", "error"]


# --------------------------------------------------------------------------- one run


MANIFEST = {"rows": 100, "denied": 7, "names": {"A": 60, "B": 40},
            "files": [["copy-00/a.json.gz", 100, 10, "0" * 64]]}
GOOD_AUDIT = {"expected": 100, "rc": 0, "events": 100, "missing": 0, "extra": 0, "changed": 0, "segments": 3,
              "seconds": 1.0}


def a_run():
    events = [
        {"t": 100, "action": "ingest_start"},
        {"t": 200, "action": "ingest_complete", "seconds": 100.0, "skipped": []},
        {"t": 210, "action": "writers_stopped",
         "states": {"writer1": {"running": False, "exit": 0, "restarts": 2}}},
        {"t": 220, "action": "writers_again",
         "results": {"again1": {"rc": 0, "events": 0, "objects": 0, "ok": True}},
         "status": {"done": 1, "events": 100, "failed": 0, "partial": 0, "left": 0}},
        dict(GOOD_AUDIT, t=230, action="audit", label="after_ingest"),
        {"t": 240, "action": "merged", "rc": 0, "said": ""},
        dict(GOOD_AUDIT, t=245, action="audit", label="after_merge"),
        {"t": 250, "action": "search_start"},
        {"t": 260, "action": "search_quiet_end"},
        {"t": 270, "action": "drill_start", "phase": "search", "kind": "kill",
         "target": "reader1", "options": {"back_after": 6}},
        {"t": 280, "action": "drill_end", "phase": "search", "kind": "kill",
         "target": "reader1", "error": None, "states": {}},
        {"t": 299, "action": "search_end"},
        {"t": 300, "action": "swept", "rc": 0, "said": ""},
        dict(GOOD_AUDIT, t=302, action="audit", label="after_sweep"),
        {"t": 310, "action": "run_end"},
        {"t": 320, "action": "stopped",
         "states": {"writer1": {"running": False, "exit": 0, "restarts": 2},
                    "reader1": {"running": True, "exit": 0, "restarts": 0}}},
    ]
    answers = [
        {"at": 110, "query": "count", "n": 40, "seconds": 0.2},
        {"at": 150, "query": "count", "n": 80, "seconds": 0.2},
        {"at": 205, "query": "denied", "n": 7, "seconds": 0.2},
        {"at": 215, "query": "count", "n": 100, "seconds": 0.2},
        {"at": 255, "query": "denied", "n": 7, "seconds": 0.1},
        {"at": 272, "query": "count", "n": 100, "seconds": 3.0},
        {"at": 276, "query": "count", "n": 100, "seconds": 0.5,
         "fan": {"failed": 1, "moved_chunks": 12}},
        {"at": 290, "query": "group", "groups": [["A", 60], ["B", 40]], "seconds": 0.4},
        {"at": 305, "query": "denied", "n": 7, "seconds": 0.1},
    ]
    return events, [dict(record, client="client1", partial=False, exact=True) for record in answers]


def judged(tmp_path, events, answers, logs=None, plan="smoke", only="kill", limits=None,
           monitor=False, phases=("search", "merge", "sweep"), exits=None):
    out = tmp_path / "run"
    (out / "logs").mkdir(parents=True)
    (out / "events.jsonl").write_text("".join(json.dumps(line) + "\n" for line in events))
    ingest, search = drills.only_kinds(*drills.plan_of(plan, 1), kinds=only)
    plan = dict(plan=plan, seed=1, only=only, writers=1, readers=1, monitor=monitor,
                phases=list(phases), ingest=ingest, search=search,
                merge_kills=[], commit="a" * 40)
    if limits is not None:
        plan["limits"] = limits
    if exits is not None:
        plan["exits"] = exits
    (out / "plan.json").write_text(json.dumps(plan))
    with (out / "events.jsonl").open("a") as stream:
        print(json.dumps(dict(t=90, action="revision", commit=plan["commit"],
                              plan_sha256=evidence.checksum(out / "plan.json"))), file=stream)
    text = "".join(json.dumps(line) + "\n" for line in answers)
    (out / "logs" / "client1.jsonl").write_text(text)
    if answers:
        for who, times in (("client2", [110, 205, 254, 305]), ("client3", [254, 305])):
            extra = [dict(at=t, client=who, query="count", n=40 if t < 200 else 100,
                          seconds=0.1, partial=False, exact=True) for t in times]
            (out / "logs" / (who + ".jsonl")).write_text(
                "".join(json.dumps(line) + "\n" for line in extra))
    for name, said in (logs or {}).items():
        (out / "logs" / name).write_text(said)
    (out / "capture.json").write_text(json.dumps(evidence.capture(out, "plan.json", MANIFEST)))
    report = drills.judge(str(out), MANIFEST)
    assert json.loads((out / "report.json").read_text()) == json.loads(json.dumps(report))
    return report


def test_a_run_in_which_nothing_was_lost_passes_and_says_what_the_drills_cost(tmp_path):
    events, answers = a_run()
    report = judged(tmp_path, events, answers, logs={"ok.log": "fine"})
    assert report["passed"] is True and report["hard_failures"] == [] and not report["notes"]
    summary = report["summary"]
    assert summary["ingest_seconds"] == 100.0
    assert summary["seconds_until_every_client_saw_every_event"] == 15.2
    assert summary["answers"]["answers"] == 15 and summary["answers"]["errors"] == 0
    assert summary["answers"]["stale"] == 0 and summary["answers"]["wrong"] == 0
    assert summary["while_ingesting"]["answers"] == 3
    assert summary["search_quiet"]["answers"] == 3 and summary["search_quiet"]["errors"] == 0
    assert [audit["label"] for audit in summary["audits"]] == ["after_ingest", "after_merge", "after_sweep"]
    assert summary["restarts"] == {"writer1": 2}
    assert summary["tracebacks_in_logs"] == {}
    assert summary["most_memory_bytes"] == {}
    (drill,) = report["drills"]
    assert (drill["kind"], drill["target"], drill["seconds"]) == ("kill", "reader1", 10.0)
    # What was asked from the start of the drill until a little after its end.
    assert (drill["answers"], drill["errors"], drill["ok"]) == (3, 0, 3)
    assert drill["slowest_seconds"] == 3.0 and drill["moved_chunks"] == 12
    assert drill["error_texts"] == {}


def test_a_search_that_failed_fails_the_run_and_is_counted_for_its_drill(tmp_path):
    events, answers = a_run()
    answers = [dict(record, error="EngineError: cannot read s3://b/x.tgs: object body "
                                  "ended after 147696 of 262144 bytes")
               if record["at"] == 272 else record for record in answers]
    for record in answers:
        if record["at"] == 272:
            del record["n"]
    report = judged(tmp_path, events, answers)
    assert report["passed"] is False
    (said,) = report["hard_failures"]
    assert said.startswith("1 searches failed, the first: ")
    first = json.loads(said.split(": ", 1)[1])
    assert first["at"] == 272 and first["client"] == "client1" and first["query"] == "count"
    assert first["error"].startswith("EngineError: cannot read s3://b/x.tgs")
    (drill,) = report["drills"]
    assert (drill["answers"], drill["errors"], drill["ok"]) == (3, 1, 2)
    assert list(drill["error_texts"]) == [answers[5]["error"]]
    assert report["summary"]["answers"]["errors"] == 1


def test_before_there_is_an_index_a_search_may_say_that_there_is_none(tmp_path):
    events, answers = a_run()
    early = {"at": 101, "client": "client1", "query": "count", "seconds": 0.1,
             "error": "QueryError: unknown index trailgrep-flaws"}
    report = judged(tmp_path, events, [early] + answers)
    assert report["passed"] is True and report["hard_failures"] == []
    assert report["summary"]["answers"]["errors"] == 0


def test_the_most_memory_a_node_held_is_in_the_report(tmp_path):
    events, answers = a_run()
    events = events[:3] + [
        {"t": 211, "action": "memory", "bytes": {"reader1": 500, "client1": 70}},
        {"t": 226, "action": "memory", "bytes": {"reader1": 900}},
        {"t": 241, "action": "memory", "bytes": {"reader1": 400, "client1": 90}}] + events[3:]
    report = judged(tmp_path, events, answers)
    assert report["passed"] is True
    assert report["summary"]["most_memory_bytes"] == {"client1": 90, "reader1": 900}


@pytest.mark.parametrize("text, held", [
    ("413.7MiB / 3GiB", int(413.7 * (1 << 20))), ("1.5GiB / 6GiB", 3 << 29), ("0B / 0B", 0),
    ("512kB", 512000), ("2e3B", 2000), ("", None), ("--", None), ("12 parsecs", None)])
def test_what_docker_says_a_container_holds_is_read_as_bytes(text, held):
    assert drills.memory_bytes(text) == held


def test_a_fleet_reads_the_memory_of_its_own_containers_only(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path)
    said = ("tgd-round1-reader1\t1GiB / 6GiB\nother-thing\t5GiB / 8GiB\n"
            "tgd-round1-store\t--\n")
    monkeypatch.setattr(fleet, "docker", lambda *words, **more: said)
    assert fleet.memory() == {"reader1": 1 << 30}


def change(events, action, **fields):
    return [dict(line, **fields) if line["action"] == action else line for line in events]


def test_what_makes_a_run_fail(tmp_path):
    events, answers = a_run()
    cases = {
        "the ingest did not finish": (
            [dict(line, action="ingest_incomplete") if line["action"] == "ingest_complete"
             else line for line in events], answers),
        "1 answers were wrong": (events, answers + [
            {"at": 307, "client": "client1", "query": "count", "n": 99, "seconds": 0.1, "partial": False, "exact": True}]),
        "the audit after_ingest found": (
            [dict(line, missing=1) if line.get("label") == "after_ingest" else line
             for line in events], answers),
        "the audit after_merge found": (
            [dict(line, events=101, extra=1) if line.get("label") == "after_merge" else line
             for line in events], answers),
        "client1 was killed for its memory": (change(events, "stopped", states={
            "client1": {"running": False, "exit": 137, "oom_killed": True}}), answers),
        "client1 ended with status 1": (change(events, "stopped", states={
            "client1": {"running": False, "exit": 1, "oom_killed": False}}), answers),
        "writer1, told to stop, left with status 1": (change(events, "writers_stopped", states={
            "writer1": {"running": False, "exit": 1, "restarts": 0}}), answers),
        "writer1, told to stop, still ran": (change(events, "writers_stopped", states={
            "writer1": {"running": True, "exit": 0, "restarts": 0}}), answers),
        "again1, started when nothing was left": (change(events, "writers_again", results={
            "again1": {"rc": 0, "events": 16000, "objects": 1, "ok": True}}), answers),
        "the job says of itself": (change(events, "writers_again", status={
            "done": 1, "events": 100, "failed": 1, "partial": 0, "left": 0}), answers),
        "merged ended with status 137": (change(events, "merged", rc=137), answers),
        "swept ended with status 1": (change(events, "swept", rc=1), answers),
        "client1 wrote nothing for 295 seconds": (change(events, "run_end", t=600.1), answers),
    }
    for number, (text, (lines, records)) in enumerate(sorted(cases.items())):
        report = judged(tmp_path / str(number), lines, records)
        assert report["passed"] is False, text
        assert any(text in failure for failure in report["hard_failures"]), \
            (text, report["hard_failures"])


def test_a_client_that_was_killed_and_came_back_is_read_line_by_line(tmp_path):
    # It left half a line; started again it writes on a line of its own.
    events, answers = a_run()
    out = tmp_path / "run"
    (out / "logs").mkdir(parents=True)
    (out / "events.jsonl").write_text("".join(json.dumps(line) + "\n" for line in events))
    lines = [json.dumps(dict(record)) for record in answers]
    text = "\n".join(lines[:4]) + '\n{"at": 216, "client": "cli\n\n' + "\n".join(lines[4:])
    (out / "logs" / "client1.jsonl").write_text(text + "\n")
    report = drills.judge(str(out), MANIFEST)
    assert report["summary"]["answers"]["answers"] == 9 and not report["passed"]
    assert "malformed or misattributed client evidence" in report["hard_failures"]
    assert ("kill", "client2", {"back_after": 5}) in drills.SEARCH_PLAN


def test_a_drill_whose_time_came_after_the_last_file_fails_the_run(tmp_path):
    events, answers = a_run()
    events = change(events, "ingest_complete", skipped=[["kill_process", "writer6"]])
    report = judged(tmp_path, events, answers)
    assert not report["passed"]
    assert "incomplete ingest drill schedule" in report["hard_failures"]
    assert report["summary"]["drills_skipped"] == [["kill_process", "writer6"]]


def test_the_drills_of_the_standard_plan_come_while_the_files_go_in():
    # Six writers have 24 GB in after about 450 seconds: the last drill and what it
    # holds a node for are over a minute before that.
    last = max(at for at, _, _, _ in drills.INGEST_PLAN)
    assert last <= 390
    assert len(drills.INGEST_PLAN) == 17
    assert sorted(set(line[1] for line in drills.INGEST_PLAN)) == [
        "burn", "disconnect", "kill", "kill_all", "kill_process", "oom", "pause", "replace",
        "restart", "starve", "stop_process"]
    # Every writer is left alone when all of them are killed at once.
    at_once = [at for at, kind, _, _ in drills.INGEST_PLAN if kind == "kill_all"][0]
    for at, kind, target, options in drills.INGEST_PLAN:
        if target.startswith("writer") and target != "writers" and at < at_once:
            assert at + float(options.get("hold", options.get("back_after", 0.0))) <= at_once


def test_a_writer_that_was_told_to_stop_while_it_started_is_a_note(tmp_path):
    events, answers = a_run()
    report = judged(tmp_path / "a", change(events, "writers_stopped", states={
        "writer1": {"running": False, "exit": 143, "restarts": 0},
        "writer2": {"running": False, "exit": 0, "restarts": 1}}), answers)
    assert report["passed"] is True
    assert report["notes"] == ["writer1 was told to stop while it started and left with "
                               "status 143"]
    # Any other status, and a writer that is still there, stay failures.
    for state, text in (({"running": False, "exit": 137}, "left with status 137"),
                        ({"running": False, "exit": 1}, "left with status 1"),
                        ({"running": True, "exit": 143}, "still ran")):
        report = judged(tmp_path / text.replace(" ", "-"), change(
            events, "writers_stopped", states={"writer1": dict(state, restarts=0)}), answers)
        assert report["passed"] is False and text in report["hard_failures"][0]


def test_a_drill_that_could_not_be_done_fails_the_run(tmp_path):
    events, answers = a_run()
    events = change(events, "drill_end", error="DrillError: docker exec: no such process")
    report = judged(tmp_path, events, answers)
    assert not report["passed"]
    assert report["hard_failures"] == ["the drill kill on reader1 could not be done as planned: "
                               "DrillError: docker exec: no such process"]
    assert report["drills"][0]["error"].startswith("DrillError")


def test_a_run_without_an_answer_fails(tmp_path):
    events, _ = a_run()
    report = judged(tmp_path, events, [])
    assert "no client wrote an answer" in report["hard_failures"]


# --------------------------------------------------------------------------- the containers


def fleet_of(tmp_path, **more):
    oracle = tmp_path / "oracle"
    oracle.mkdir(exist_ok=True)
    (oracle / "manifest.json").write_text(json.dumps(MANIFEST))
    options = dict(out=str(tmp_path / "runs" / "round1"), tag=None, tree="/checkout",
                   raw=str(tmp_path / "raw"), oracle=str(oracle), seed=1, code="tree",
                   library="/built/libtrailgrep_core.so", image="trailgrep:local", readers=3,
                   index="flaws", partitions=64, reader_workers=8)
    options.update(more)
    return drills.Fleet(argparse.Namespace(**options))


def pairs(words, flag):
    return [words[at + 1] for at, word in enumerate(words[:-1]) if word == flag]


def test_a_node_of_the_fleet_is_started_with_its_share_and_this_checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAILGREP_SECRET_OF_THE_HOST", "not for a container")
    fleet = fleet_of(tmp_path)
    words = fleet.words("writer1", ["-m", "trailgrep", "node", "ingest"], cpus=2.0,
                        memory="4g", restart=True)
    assert words[:3] == ["docker", "run", "--pull=never"]
    assert pairs(words, "--name") == ["tgd-round1-writer1"]
    assert pairs(words, "--network") == ["tgd-round1-net"]
    assert pairs(words, "--restart") == ["on-failure"]
    assert pairs(words, "--cpus") == ["2"]
    assert pairs(words, "--memory") == ["4g"] and pairs(words, "--memory-swap") == ["4g"]
    assert pairs(words, "-v") == ["/checkout:/work:ro",
                                  "/built/libtrailgrep_core.so:/native/libtrailgrep_core.so:ro"]
    assert words[-7:] == ["--entrypoint", "python", "trailgrep:local", "-m", "trailgrep",
                          "node", "ingest"]
    env = dict(pair.split("=", 1) for pair in pairs(words, "-e"))
    assert env["PYTHONPATH"] == "/work/src:/work"
    assert env["TRAILGREP_NATIVE_LIB"] == "/native/libtrailgrep_core.so"
    assert env["TRAILGREP_CHUNK_NATIVE"] == "require"
    assert env["TRAILGREP_S3_ENDPOINT"] == "http://store:%d" % (drills.STORE_PORT,)
    # The keys of the stand-in, which are the examples of the documentation, and
    # nothing of the computer the fleet runs on.
    assert env["AWS_ACCESS_KEY_ID"] == s3_standin.ACCESS_KEY
    assert env["AWS_SHARED_CREDENTIALS_FILE"] == "/dev/null"
    assert "TRAILGREP_SECRET_OF_THE_HOST" not in env
    assert set(env) == set(fleet.environment())
    # The key of the cluster is made for the run and is no constant.
    assert len(env["TRAILGREP_CLUSTER_KEY"]) == 48
    assert fleet_of(tmp_path).key != fleet.key


def test_a_container_that_runs_to_its_end_and_one_without_a_network(tmp_path):
    fleet = fleet_of(tmp_path, tag="x")
    words = fleet.words("audit", ["-m", "x"], detach=False, network=False, alias="audit",
                        mounts=["/a:/data:ro"], env={"EXTRA": "1"})
    assert "--rm" in words and "-d" not in words and "--restart" not in words
    assert pairs(words, "--network") == ["none"] and "--network-alias" not in words
    assert "--cpus" not in words and "--memory" not in words
    assert pairs(words, "-v")[-1] == "/a:/data:ro" and "EXTRA=1" in pairs(words, "-e")
    assert pairs(words, "--name") == ["tgd-x-audit"]
    assert pairs(fleet.words("reader1", [], alias="reader1"), "--network-alias") == ["reader1"]


def test_with_the_code_of_the_image_only_the_harness_is_mounted(tmp_path):
    fleet = fleet_of(tmp_path, code="image")
    words = fleet.words("writer1", ["-m", "trailgrep"])
    assert pairs(words, "-v") == ["/checkout/bench:/drill/bench:ro"]
    env = dict(pair.split("=", 1) for pair in pairs(words, "-e"))
    assert env["PYTHONPATH"] == "/drill" and "TRAILGREP_NATIVE_LIB" not in env
    assert env["TRAILGREP_CHUNK_NATIVE"] == "require"
    # The store is the stand-in of the checkout in either case.
    words = fleet.words("store", ["-c", "serve"], tree=True)
    assert pairs(words, "-v") == ["/checkout:/work:ro"]
    env = dict(pair.split("=", 1) for pair in pairs(words, "-e"))
    assert env["PYTHONPATH"] == "/work/src:/work" and "TRAILGREP_CHUNK_NATIVE" not in env


def test_a_kill_starts_every_node_again_also_when_one_was_down_already(tmp_path,
                                                                        monkeypatch):
    fleet = fleet_of(tmp_path, tag="x")
    monkeypatch.setattr(drills.time, "sleep", lambda seconds: None)
    calls = []

    def docker(*words, **more):
        calls.append((words, more.get("check", True)))
        if words[0] == "kill":
            return ("tgd-x-writer1\nError response from daemon: cannot kill container: "
                    "tgd-x-writer2: container 1d58 is not running")
        return ""

    monkeypatch.setattr(fleet, "docker", docker)
    with pytest.raises(drills.DrillError, match="not running"):
        fleet._kill(["writer1", "writer2"], back_after=3)
    assert calls == [(("kill", "tgd-x-writer1", "tgd-x-writer2"), False),
                     (("start", "tgd-x-writer1", "tgd-x-writer2"), True)]
    assert drills.Fleet._kill_all is drills.Fleet._kill
    # Something else that goes wrong is still said, after the nodes are started.
    del calls[:]
    monkeypatch.setattr(fleet, "docker", lambda *words, **more: calls.append(words) or (
        "Error response from daemon: No such container: tgd-x-writer9"
        if words[0] == "kill" else ""))
    with pytest.raises(drills.DrillError, match="No such container"):
        fleet._kill(["writer9"], back_after=3)
    assert [words[0] for words in calls] == ["kill", "start"]


def test_the_words_of_the_job_and_the_addresses_of_the_readers(tmp_path):
    fleet = fleet_of(tmp_path)
    assert fleet.job_words() == ["s3://fleet/raw", "--source", "aws:cloudtrail", "--index",
                                 "flaws", "--all-files", "--partitions", "64", "--json"]
    assert fleet.reader_urls() == ["http://reader1:8321", "http://reader2:8322",
                                   "http://reader3:8323"]
    assert fleet.targets("writers") == [] and fleet.targets("readers") == fleet.readers
    assert fleet.targets("reader1,reader2") == ["reader1", "reader2"]
    assert fleet.finished({"done": 1, "events": 100, "left": 0, "failed": 0, "partial": 0})
    assert not fleet.finished({"done": 1, "events": 100, "left": 0, "failed": 1})
    assert not fleet.finished({"done": 1, "events": 99, "left": 0}) and not fleet.finished(None)


def test_the_command_line_names_what_a_run_needs():
    args = drills._parser().parse_args(["run", "--raw", "r", "--oracle", "o", "--out", "x"])
    assert (args.plan, args.writers, args.readers, args.reader_workers) \
        == ("standard", 6, 3, 8)
    assert args.code == "tree" and args.image == "trailgrep:local"
    assert args.phases.split(",") == ["ingest-drills", "merge", "search", "sweep"]
    assert args.only == "" and args.set == []
    with pytest.raises(SystemExit):
        drills._parser().parse_args(["run", "--raw", "r"])
    args = drills._parser().parse_args([
        "run", "--raw", "r", "--oracle", "o", "--out", "x", "--plan", "store-away",
        "--set", "TRAILGREP_BUCKET_ATTEMPTS=8", "--set", "TRAILGREP_BUCKET_RETRY_SECONDS=1"])
    assert args.plan == "store-away"
    assert drills.settings_of(args.set) == {"TRAILGREP_BUCKET_ATTEMPTS": "8",
                                            "TRAILGREP_BUCKET_RETRY_SECONDS": "1"}


def test_monitoring_gate_fails_on_missing_endpoints_and_unobserved_fault(tmp_path):
    events, answers = a_run()
    judged(tmp_path, events, answers)
    out = tmp_path / "run"
    (out / "plan.json").write_text(json.dumps({"plan": "paired", "monitor": True,
                                               "writers": 2, "readers": 2}))
    verdict = drills.judge(str(out), MANIFEST)
    assert not verdict["passed"]
    assert any("missing metric endpoints" in fail for fail in verdict["hard_failures"])
    assert any("paired drills" in fail for fail in verdict["hard_failures"])


@pytest.mark.parametrize("automatic", [True, False])
def test_paired_modes_are_distinct_and_always_observed(tmp_path, monkeypatch, automatic):
    option = "--paired-auto" if automatic else "--paired"
    fleet = fleet_of(tmp_path, paired_auto=automatic, readers=2)
    command = fleet.words("writer1", ["-m", "trailgrep"], restart=True)
    assert ("--init" in command) is automatic
    assert pairs(command, "--restart") == ["on-failure"]
    assert "--init" not in fleet.words("tools", ["-c", "pass"])
    args = ["run", option, "--revision", "f" * 40, "--raw", fleet.raw, "--oracle", fleet.oracle, "--out", fleet.out,
            "--phases", "ingest-drills,merge,sweep"]
    with pytest.raises(SystemExit):
        drills._parser().parse_args(args + ["--paired" if automatic else "--paired-auto"])

    def stop_before_docker(instance):
        assert instance.args.monitor
        raise RuntimeError("test stops before setup")

    monkeypatch.setattr(drills, "_runtime", lambda instance: {"commit": "f" * 40})
    monkeypatch.setattr(drills.Fleet, "setup", stop_before_docker)
    monkeypatch.setattr(drills.Fleet, "teardown", lambda self: None)
    with pytest.raises(RuntimeError, match="stops before setup"):
        drills.run(drills._parser().parse_args(args))
    plan = json.loads((tmp_path / "runs/round1/plan.json").read_text())
    assert plan["plan"] == option[2:] and plan["monitor"] and not plan["search"]
    assert plan["ingest"] == [
        [t, "auto_crash" if automatic else "kill", f"writer{i},reader{i}",
         {} if automatic else {"back_after": 35}] for i, t in enumerate([20, 145], 1)]


@pytest.mark.parametrize("scenario", ["verified", "host", "not-init", "worker", "wrong-command",
                                      "ambiguous", "pid-reused"])
def test_auto_signal_only_to_verified_direct_application(monkeypatch, capsys, scenario):
    from types import SimpleNamespace

    expected = ["-m", "trailgrep", "node", "search", "--workers", "8"]
    calls, opened = [], []
    proc = {"1": ["/sbin/docker-init" if scenario != "not-init" else "python"],
            "8": ["python", *expected], "11": ["python", "-c", "spawn_main"]}
    if scenario == "wrong-command":
        proc["8"][-1] = "4"
    if scenario == "ambiguous":
        proc["12"] = proc["8"]

    def fake_file(path):
        _, _, pid, field = path.split("/")
        if field == "status":
            worker = scenario == "worker" or (scenario == "pid-reused" and opened)
            return SimpleNamespace(read_text=lambda: "PPid:\t%d\n" % (7 if worker else 1))
        return SimpleNamespace(read_bytes=lambda: bytes(1).join(map(os.fsencode, proc[pid]))
                               + bytes(1))

    def open_pid(pid):
        opened.append(pid)
        return 42

    monkeypatch.setattr(drills, "Path", fake_file)
    monkeypatch.setattr(drills, "os", SimpleNamespace(
        path=SimpleNamespace(isfile=lambda _: scenario != "host", basename=os.path.basename),
        getpid=lambda: 17, fsdecode=os.fsdecode, listdir=lambda _: list(proc) + ["self", "17"],
        pidfd_open=open_pid, close=lambda fd: None))
    monkeypatch.setattr(drills, "signal", SimpleNamespace(
        SIGKILL=9, pidfd_send_signal=lambda *args: calls.append(args)))
    if scenario == "verified":
        drills._crash_application(expected)
        assert json.loads(capsys.readouterr().out)["pid"] == 8
        assert opened == [8] and calls == [(42, 9)]
    else:
        with pytest.raises(drills.DrillError):
            drills._crash_application(expected)
        assert calls == []


def _healthy(restarts):
    return dict(running=True, exit=0, restarts=restarts, oom_killed=False)


def test_auto_crash_executes_in_parallel_then_waits_for_restarts_and_ready(tmp_path, monkeypatch):
    import threading

    fleet = fleet_of(tmp_path, paired_auto=True, monitor=True)
    names = ["writer1", "reader1"]
    fleet.writers = names[:1]
    fleet._auto_nodes = {name: (letter * 64, ["-m", "trailgrep", "node", role])
                         for name, letter, role in zip(names, "ab", ("ingest", "search"))}
    barrier = threading.Barrier(2, timeout=2)
    calls, events, probes = [], [], []
    states = {name: iter([_healthy(3), _healthy(3), _healthy(4), _healthy(4)]) for name in names}

    def fake_docker(*words, **kwargs):
        assert words[0] == "exec" and words[1] in {"a" * 64, "b" * 64}
        assert words[2:4] == ("python", "-c")
        calls.append(words[1])
        barrier.wait()
        return json.dumps({"pid": 7, "at": 100})

    def probe(*words, **kwargs):
        assert words[:3] == ("python", "-m", "bench.harness.node_probe")
        probes.append(json.loads(words[3]))
        return 0, json.dumps({n: dict(up=True, ready=len(probes) > 1) for n in names})

    monkeypatch.setattr(fleet, "docker", fake_docker)
    monkeypatch.setattr(fleet, "tool", probe)
    monkeypatch.setattr(fleet, "state", lambda n: next(states[n]))
    monkeypatch.setattr(fleet, "mark", lambda action, **kw: events.append((action, kw)))
    monkeypatch.setattr(drills.time, "sleep", lambda _: None)
    fleet._auto_crash(names)
    assert sorted(calls) == ["a" * 64, "b" * 64]
    assert len(probes) == 2 and probes[0] == {"writer1": "tgd-round1-writer1:8292",
                                             "reader1": "tgd-round1-reader1:8321"}
    assert [a for a, _ in events] == ["paired_signals", "paired_recovered"]
    assert events[0][1]["before"]["writer1"]["restarts"] == 3
    assert events[1][1]["states"]["reader1"]["restarts"] == 4


def _paired_evidence(automatic):
    from collections import defaultdict

    events = defaultdict(list)
    events["ingest_start"] = [{"t": 100}]
    events["ingest_complete"] = [{"t": 300, "skipped": []}]
    events["writers_again"] = [dict(
        results={k: dict(ok=True, objects=0, events=0, rc=0) for k in ("again1", "again2")},
        status=dict(failed=0, partial=0, held=0, left=0, events=100))]
    events["audit"] = [dict(GOOD_AUDIT, expected=100, label="after_ingest")]
    plan = dict(plan="paired-auto" if automatic else "paired", monitor=True, writers=2, readers=2)
    records = [dict(client=name, at=at, seconds=0.2, query="count", n=100, exact=True,
                    partial=False, verdict="ok")
               for name in ("client1", "client2") for at in (121, 246, 305)]
    for offset, kind, target, options in drills._paired_plan(automatic):
        at = 100 + offset
        names = target.split(",")
        state = {n: _healthy(int(automatic)) for n in names}
        ready = {n: dict(up=True, ready=True) for n in names}
        events["node_sample"].append(dict(t=at - 5, nodes=ready))
        events["drill_start"].append(dict(t=at, phase="ingest", target=target, kind=kind,
                                          options=options))
        events["drill_end"].append(dict(t=at + (4 if automatic else 36), phase="ingest",
                                        kind=kind, target=target, states=state, error=None))
        if automatic:
            events["paired_signals"].append(dict(t=at + 1, target=target,
                                                 before={n: _healthy(0) for n in names},
                                                 signals={n: dict(pid=8, at=at) for n in names}))
            events["paired_recovered"].append(dict(t=at + 3, target=target, states=state,
                                                   nodes={n: dict(ready[n]) for n in names}))
        else:
            events["node_sample"].append(dict(t=at + 10, nodes={n: dict(up=False) for n in names}))
            events["node_sample"].append(dict(t=at + 40, nodes=ready))
    return plan, events, records


@pytest.mark.parametrize("automatic", [True, False])
def test_paired_judgment_needs_each_fault_audit_and_exact_answers(automatic):
    plan, events, records = _paired_evidence(automatic)
    hard = []
    proof = drills._check_pairs(plan, events, records, 100, hard)
    assert not hard and len(proof) == (2 if automatic else 0)
    if automatic:
        assert proof[0]["restarts"]["reader1"] == {"before": 0, "after": 1}
    for key in ("drill_start", "drill_end", "audit", "node_sample", "writers_again"):
        altered = events.copy()
        altered[key] = []
        failures = []
        drills._check_pairs(plan, altered, records, 100, failures)
        assert failures
    records[-1]["partial"] = True
    drills._check_pairs(plan, events, records, 100, hard)
    assert any("exact" in fail for fail in hard)


@pytest.mark.parametrize("missing", ["signal", "pid", "restart", "ready", "recovery", "error"])
def test_auto_proof_fails_closed_even_when_every_node_is_running(missing):
    plan, events, records = _paired_evidence(True)
    if missing == "signal":
        events["paired_signals"].pop()
    elif missing == "pid":
        events["paired_signals"][0]["signals"]["reader1"].pop("pid")
    elif missing == "restart":
        events["paired_recovered"][0]["states"]["reader1"]["restarts"] = 0
    elif missing == "ready":
        events["paired_recovered"][0]["nodes"]["writer1"]["ready"] = False
    elif missing == "recovery":
        events["paired_recovered"].pop()
    else:
        events["drill_end"][0]["error"] = "restart failed"
    hard = []
    drills._check_pairs(plan, events, records, 100, hard)
    assert hard


def test_monitor_waits_for_publication_but_does_not_swallow_storage_errors(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, monitor=True)
    codes = iter([3, 0, 2])
    calls = []
    monkeypatch.setattr(fleet, "tool", lambda *args, **kw: (next(codes), ""))
    monkeypatch.setattr(fleet, "mark", lambda event, **values: calls.append(event))
    fleet.wait_index()
    assert calls == ["index_ready"]
    with pytest.raises(drills.DrillError, match="discovery failed"):
        fleet.wait_index()
    with pytest.raises(drills.DrillError, match="not published"):
        fleet.wait_index(0)


def test_full_count_before_completion_poll_cannot_prove_convergence(tmp_path):
    events, answers = a_run()
    answers[2]["query"] = "count"
    answers[1]["n"] = answers[2]["n"] = 100
    report = judged(tmp_path, events, answers)
    assert report["summary"]["seconds_until_every_client_saw_every_event"] == 5.2


@pytest.mark.parametrize("defect", [dict(partial=True), dict(exact=False),
                                    dict(error="unknown index after readiness"), dict(exact=None)])
def test_published_index_requires_complete_verified_answers(tmp_path, defect):
    events, answers = a_run()
    events.insert(1, dict(t=101, action="index_ready"))
    answers = [dict(answer, partial=False, exact=True) for answer in answers]
    answers[0].update(defect)
    report = judged(tmp_path, events, answers)
    assert not report["passed"]
    totals = report["summary"]["answers"]
    assert totals["partial"] + totals["errors"] == 1


@pytest.mark.parametrize("record,expect", [
    (dict(query="id", rows=1, matched=1, id_matches=False), "wrong"),
    (dict(query="id", rows=1, matched=1, id_matches=True), "ok"),
    (dict(query="id", rows=0, matched=0), "wrong"),
    (dict(query="id", rows=1, matched=True), "wrong"),
    (dict(query="word", rows=99, matched=101), "wrong"),
    (dict(query="word", rows=100, matched=201), "wrong"),
    (dict(query="word", rows=100, matched=199), "wrong"),
    (dict(query="word", rows=100, matched=200), "ok"),
])
def test_page_counts_and_requested_id_are_checked_after_convergence(record, expect):
    facts = dict(names={"CreateKeyPair": 200})
    assert drills.classify(dict(record, at=201, client="one", exact=True, partial=False), facts, 200,
                           {"one": True}, {}) == expect


def test_report_does_not_copy_credentials_or_untrusted_values_from_settings():
    settings = drills.settings_of(["TRAILGREP_CHUNK_ROWS=8000", "TRAILGREP_CHUNK_COMPRESSION=auto",
                                   "TRAILGREP_BUCKET_RETRY_SECONDS=0.25", "TRAILGREP_PASSWORD=123",
                                   "TRAILGREP_BUCKET_ATTEMPTS=private", "TRAILGREP_FUTURE=url?sig=private"])
    assert drills._public_settings(settings) == {
        "TRAILGREP_CHUNK_ROWS": "8000", "TRAILGREP_CHUNK_COMPRESSION": "auto",
        "TRAILGREP_BUCKET_RETRY_SECONDS": "0.25", "TRAILGREP_PASSWORD": "[hidden]",
        "TRAILGREP_BUCKET_ATTEMPTS": "[hidden]", "TRAILGREP_FUTURE": "[hidden]"}
    with pytest.raises(drills.DrillError) as caught:
        drills.settings_of(["invalid=private"])
    assert "private" not in str(caught.value)

@pytest.mark.parametrize("defect", ["absent", "audit", "phase", "start", "end", "drill", "client",
                                    "identity", "convergence", "stale", "metric"])
def test_evidence_removed_from_otherwise_good_run_fails(tmp_path, defect):
    events, answers = a_run()
    assert judged(tmp_path, events, answers)["passed"]
    out = tmp_path / "run"
    if defect == "absent":
        (out / "plan.json").unlink()
    elif defect == "client":
        (out / "logs/client2.jsonl").write_text("")
    elif defect == "identity":
        (out / "logs/client3.jsonl").write_text((out / "logs/client1.jsonl").read_text())
    elif defect == "convergence":
        (out / "logs/client1.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in answers if r["at"] < 200))
    elif defect == "stale":
        answers[2].update(query="count", n=99)
        (out / "logs/client1.jsonl").write_text("".join(json.dumps(r) + "\n" for r in answers))
    elif defect == "metric":
        plan = json.loads((out / "plan.json").read_text())
        (out / "plan.json").write_text(json.dumps(dict(plan, monitor=True)))
        events.append(dict(t=101, action="node_sample", rc=0, nodes={
            name: dict(up=True, ready=True) for name in ("writer1", "reader1")}))
        events.extend(dict(t=t, action="node_sample", rc=1, nodes={}) for t in range(102, 300, 5))
    else:
        drop = {"audit": ["audit"], "phase": ["merged"], "start": ["drill_start"],
                "end": ["drill_end"], "drill": ["drill_start", "drill_end"]}[defect]
        events = [e for e in events if e["action"] not in drop]
    (out / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    assert not drills.judge(str(out), MANIFEST)["passed"]


@pytest.mark.parametrize("record", [
    dict(query="id", rows=1, matched=1), dict(query="word", rows=1),
    dict(query="name:Unknown", n=7), dict(query="count"), dict(query="count", n=True),
    dict(query="group", groups=[["A", 1]]), dict(query="group", groups=[["A", 1], ["A", 1]]),
])
def test_incomplete_or_unknown_answers_never_count_as_verified(record):
    assert verdicts([dict(record, at=218)]) != ["ok"]


@pytest.mark.parametrize("kind,target,options", [
    ("oom", "writer5", {"hold": 0}), ("kill", "writer1", {"back_after": 0}),
    ("stall", "reader9", {"hold": 0}), ("burn", "writer2", {"hold": 0.01}),
])
def test_fault_must_actually_have_been_applied(tmp_path, monkeypatch, kind, target, options):
    fleet = fleet_of(tmp_path)
    events = []
    monkeypatch.setattr(fleet, "mark", lambda action, **details: events.append((action, details)))
    monkeypatch.setattr(fleet, "docker", lambda *words, **kwargs:
                        "true 0 0 false" if words[0] == "inspect" else "")
    fleet.limits["writer5"] = (2, "4g")
    fleet.drill("ingest", kind, target, options)
    assert events[-1][0] == "drill_end" and events[-1][1]["error"] == "DrillError"


def test_truncated_event_stream_replaces_old_verdict(tmp_path):
    out = tmp_path / "run"
    out.mkdir()
    (out / "report.json").write_text('{"passed":true}')
    (out / "events.jsonl").write_text('{"action":')
    assert not drills.judge(str(out), MANIFEST)["passed"]
    assert json.loads((out / "report.json").read_text())["passed"] is False

@pytest.mark.parametrize("filename,text,key", [
    ("reader3.log", "Traceback (most recent call last):\n" * 2, "tracebacks_in_logs"),
    ("writer6.log", '{"ok": true, "errors": [\n "private file"]}', "writer_error_reports"),
])
def test_report_refuses_container_errors_without_copying_them(tmp_path, filename, text, key):
    report = judged(tmp_path, *a_run(), logs={filename: text})
    assert not report["passed"] and report["summary"][key][filename] > 0
    assert "private file" not in json.dumps(report)


# --------------------------------------------------------------------------- what a writer said

LOST = "the lease of part 9 was lost"
HALTED = ("ingest stopped at copy-03/flaws_cloudtrail07.json.gz: _Halted: the lease ended "
          "before the publication checkpoint")
SAVING = "_Halted: the lease ended while saving the publication checkpoint"
UNREADABLE = ("ValueError: the state of an ingest job cannot be read: "
              "_ingest/flaws-7a2d80fb/parts/p3.g2.state.json")
REFUSED = ("S3Error: XMinioStorageFull (HTTP 507): Storage backend has reached its minimum "
           "free drive threshold. Please delete a few objects to proceed.")
WRITER_FAILED = "writer reported one or more errors"


def said(*errors, ok=True, **more):
    """What a writer prints when it ends, as `trailgrep node ingest` prints it."""
    report = {"objects": 12, "events": 1102414, "raw_bytes": 1470669746, "failed": 0,
              "bad_records": 0, "rejected": 0, "changed": 0, "parts": 6,
              "busy_seconds": 282.942, "errors": list(errors), "files_seen": 200,
              "files_matching": 200, "cpu_seconds": 188.205, "seconds": 348.894,
              "workers": 1, "restarted": 0, "ok": ok, "job": "flaws-7a2d80fb",
              "index": "flaws", "path": "s3://fleet/raw"}
    report.update(more)
    return json.dumps(report, indent=2) + "\n"


def test_the_notices_of_a_writer_are_the_words_the_product_prints():
    import inspect
    from trailgrep.cluster import ingestnode
    from trailgrep.ingest import runner

    # If the product words one of these differently, the judge has to as well.
    source = inspect.getsource(ingestnode)
    for words in ('"the lease of part %d was lost"',
                  '"the lease ended before the publication checkpoint"',
                  '"the lease ended while saving the publication checkpoint"'):
        assert words in source, words
    assert ingestnode._Halted.__name__ == "_Halted"
    assert '"ingest stopped at %s: %s"' in inspect.getsource(runner)
    for text in (LOST, HALTED, SAVING, "the lease of part 63 was lost",
                 HALTED.replace("before", "while saving"), SAVING.replace("while saving", "before")):
        assert drills.LEASE_NOTICE.fullmatch(text), text
    for text in (UNREADABLE, REFUSED, LOST + " and more", "ValueError: " + LOST, "",
                 "the lease of part x was lost", "_Halted: stopped before the request was sent",
                 "ingest stopped at a b: " + SAVING, "StaleJob: " + SAVING):
        assert not drills.LEASE_NOTICE.fullmatch(text), text
    # A store without room, as the store of the fleet answers and as the product says it.
    from trailgrep.aws.s3 import S3Error
    refused = S3Error(s3_standin.FULL_CODE, "no room", s3_standin.FULL_STATUS)
    assert drills.STORE_FULL_NOTICE in "%s: %s" % (type(refused).__name__, refused)
    assert drills.STORE_FULL_NOTICE in REFUSED and drills.STORE_FULL_NOTICE not in "S3Error: 507"


@pytest.mark.parametrize("notices", [[LOST], [HALTED], [SAVING], [LOST, HALTED, LOST]])
def test_a_writer_that_lost_a_lease_says_so_and_the_run_passes(tmp_path, notices):
    # The seventeenth drill of the standard plan freezes a writer for longer than its
    # lease: what it says then is what the plan asked for.
    report = judged(tmp_path, *a_run(), logs={
        "writer4.log": said(*notices), "writer1.log": said() + said(),
        "again1.out": said(objects=0, events=0, parts=0), "again1.err": ""})
    assert report["passed"] is True and report["hard_failures"] == []
    summary = report["summary"]
    assert summary["writer_error_reports"] == {}
    assert summary["writer_lease_notices"] == {"writer4.log": len(notices)}
    assert "writer_store_full_notices" not in summary
    # What a writer said is counted and not copied.
    for private in ("was lost", "_Halted", "copy-03", "flaws-7a2d80fb"):
        assert private not in json.dumps(report)


@pytest.mark.parametrize("name", ["writer4.log", "writer12.log", "again1.out", "again1.log"])
@pytest.mark.parametrize("text, lease", [
    (said(UNREADABLE), 0),
    (said(LOST, UNREADABLE), 1),                   # a notice does not excuse what is beside it
    (said(ok=False), 0),                           # no error named, and not ok
    (said(LOST, ok=False), 1),
    (said(ok=None), 0), (said(ok=1), 0), (said(ok="true"), 0),
    (said().replace('  "ok": true,\n', ""), 0),    # a report that does not say
    (said() + said(UNREADABLE) + said(), 0),       # the second of three, after a restart
    (said(REFUSED), 0),                            # a full store in a run that made none
    (said(LOST + " and the state was not read"), 0),
    (said("ValueError: " + LOST), 0),
    (said(7), 0), (said(None), 0), (said([LOST]), 0),
    (said().replace('"errors": []', '"errors": "' + LOST + '"'), 0),
    (said().replace('"errors": []', '"errors": {"0": "' + LOST + '"}'), 0),
    (said()[:120] + '"errors": [\n    "boom', 0),  # cut short while it was written
    ('{"said": ' + said(UNREADABLE) + "}", 0),     # inside something else
    (said(parts=[{"errors": [UNREADABLE]}]), 0),   # and inside a report
    (said().replace('"errors": []', '"errors": ["boom"], "errors": []'), 0),
    ('WARNING {"errors": [' + json.dumps(UNREADABLE) + "]\n" + said(), 0),
])
def test_a_writer_that_said_it_failed_fails_the_run(tmp_path, name, text, lease):
    report = judged(tmp_path, *a_run(), logs={name: text, "writer1.log": said()})
    assert report["passed"] is False and report["hard_failures"] == [WRITER_FAILED]
    summary = report["summary"]
    assert summary["writer_error_reports"] == {name: 1}
    assert summary.get("writer_lease_notices", {}) == ({name: lease} if lease else {})
    assert "writer_store_full_notices" not in summary
    # What a writer said can name files and addresses: only counts are in the report.
    for private in ("state.json", "flaws-7a2d80fb", "boom", "Storage backend"):
        assert private not in json.dumps(report)


def test_every_report_of_a_writer_that_failed_is_counted(tmp_path):
    report = judged(tmp_path, *a_run(), logs={
        "writer2.log": said(UNREADABLE) + "started again\n" + said(LOST) + said(ok=False),
        "writer3.log": "", "writer5.log": "no report at all\n", "again2.out": said(UNREADABLE),
        "reader1.log": said(UNREADABLE), "client1.log": said(ok=False),
        "merge.out": said(UNREADABLE)})
    assert report["hard_failures"] == [WRITER_FAILED]
    # Only the logs of writers hold the reports of writers.
    assert report["summary"]["writer_error_reports"] == {"again2.out": 1, "writer2.log": 2}
    assert report["summary"]["writer_lease_notices"] == {"writer2.log": 1}


@pytest.mark.parametrize("kind", drills.SHORTAGE_KINDS)
def test_a_write_the_store_refused_is_expected_only_of_a_run_that_made_it_full(tmp_path, kind):
    events, answers, limits = short_run(kind)
    logs = {"writer1.log": said(REFUSED, REFUSED), "writer2.log": said(LOST, REFUSED),
            "again1.out": said(objects=0, events=0)}
    report = short_judged(tmp_path, kind, events, answers, limits, logs=logs)
    summary = report["summary"]
    assert summary["writer_lease_notices"] == {"writer2.log": 1}
    if kind == "store_full":
        assert report["passed"] is True and report["hard_failures"] == []
        assert summary["writer_error_reports"] == {}
        assert summary["writer_store_full_notices"] == {"writer1.log": 2, "writer2.log": 1}
    else:
        assert report["passed"] is False and report["hard_failures"] == [WRITER_FAILED]
        assert summary["writer_error_reports"] == {"writer1.log": 1, "writer2.log": 1}
        assert "writer_store_full_notices" not in summary
    # Also in a run that made the store full: a writer that did not get past it, and
    # anything else a writer says.
    for number, text in enumerate([said(REFUSED, ok=False), said(REFUSED, UNREADABLE),
                                   said("S3Error: SlowDown (HTTP 503): try again"),
                                   said("S3Error: 507")]):
        report = short_judged(tmp_path / str(number), kind, events, answers, limits,
                              logs={"writer1.log": text})
        assert report["hard_failures"] == [WRITER_FAILED], text
        assert report["summary"]["writer_error_reports"] == {"writer1.log": 1}


def test_a_store_is_made_full_only_by_a_drill_that_is_played():
    ingest, search = drills.plan_of("shortage", 1)
    plan = dict(ingest=json.loads(json.dumps(ingest)), search=json.loads(json.dumps(search)),
                phases=["ingest-drills", "merge", "search", "sweep"])
    assert drills._makes_store_full(plan) is True
    assert drills._makes_store_full(dict(plan, phases=["merge", "sweep"])) is False
    for kinds in ("store_full", "throttle,store_full"):
        only = drills.only_kinds(ingest, search, kinds=kinds)
        assert drills._makes_store_full(dict(plan, ingest=only[0], search=only[1])) is True
        assert drills._makes_store_full(dict(plan, ingest=only[0], search=[],
                                             phases=["search"])) is False
    only = drills.only_kinds(ingest, search, kinds="throttle,squeeze,kill")
    assert drills._makes_store_full(dict(plan, ingest=only[0], search=only[1])) is False
    for name in ("standard", "smoke", "store-away"):
        ingest, search = drills.plan_of(name, 1)
        assert drills._makes_store_full(dict(plan, ingest=ingest, search=search)) is False
    for broken in ({}, dict(plan, ingest=None), dict(plan, search=[7]), dict(plan, phases=3),
                   dict(ingest=[], search=[])):
        assert drills._makes_store_full(broken) is False


@pytest.mark.parametrize("defect", ["plan", "client", "events", "oracle", "revision"])
def test_rejudging_cannot_relabel_or_change_recorded_inputs(tmp_path, defect):
    root = tmp_path / "run"
    assert judged(tmp_path, *a_run())["passed"]
    manifest = MANIFEST.copy()
    if defect == "plan":
        path = root / "plan.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), commit="d" * 40)))
    elif defect == "oracle":
        manifest["denied"] = 77
    elif defect == "revision":
        path = root / "events.jsonl"
        path.write_text(path.read_text().replace("a" * 40, "b" * 40))
        # Even recomputing the capture checksums must not fix a conflicting revision.
        (root / "capture.json").write_text(json.dumps(evidence.capture(root, "plan.json", manifest)))
    else:
        path = root / ("events.jsonl" if defect == "events" else "logs/client2.jsonl")
        path.write_text(path.read_text().replace(":", ": ", 1))
    assert not drills.judge(str(root), manifest)["passed"]


def test_unusable_revision_is_refused_independently_of_checksums():
    from collections import defaultdict
    events, answers = a_run()
    grouped = defaultdict(list)
    for item in events:
        grouped[item["action"]].append(item)
    ingest, search = drills.only_kinds(*drills.plan_of("smoke", 1), kinds="kill")
    plan = dict(plan="smoke", seed=1, only="kill", writers=1, readers=1, monitor=False,
                phases=["search", "merge", "sweep"], ingest=ingest, search=search,
                merge_kills=[], commit="0" * 40)
    failures = []
    drills._check_plan(plan, grouped, [dict(r, verdict="ok") for r in answers], MANIFEST, failures)
    assert "missing tested revision" in failures


@pytest.mark.parametrize("defect", ["missing", "dead", "restarts", "early", "last sample"])
def test_all_members_must_be_ready_at_shutdown(defect):
    from collections import defaultdict
    plan = dict(readers=2, writers=1)
    states = dict(writer1=dict(_healthy(0), running=False), reader1=_healthy(0),
                  reader2=_healthy(0), store=_healthy(0))
    nodes = {name: dict(up=True, ready=True) for name in states}
    events = defaultdict(list, stopped=[dict(states=states)],
                         writers_stopped=[dict(t=150, states={"writer1": states["writer1"]})],
                         run_end=[dict(t=200)], node_sample=[dict(t=145, nodes=nodes),
                                                              dict(t=199, nodes=nodes)])
    failures = []
    drills._fleet_health(plan, events, failures)
    assert not failures
    if defect == "missing":
        del states["writer1"]
    elif defect == "dead":
        states["reader2"]["running"] = False
    elif defect == "restarts":
        states["writer1"]["restarts"] = 40
    elif defect == "last sample":
        events["node_sample"].append(dict(t=200, nodes=dict(nodes, reader2=dict(up=False))))
    else:
        events["node_sample"][-1]["t"] = 146
    drills._fleet_health(plan, events, failures)
    assert failures


def test_post_fault_probe_must_confirm_the_actual_target():
    start = dict(kind="replace", target="writer3")
    end = dict(t=52, states=dict(writer7=_healthy(0)))
    events = dict(replaced=[dict(who="writer3", by="writer7", t=51)])
    hard = []
    drills._check_recovered(start, end, {}, events, hard)
    assert hard
    end["recovered"] = dict(writer7=dict(up=True, ready=True))
    hard.clear()
    drills._check_recovered(start, end, {}, events, hard)
    assert not hard


@pytest.mark.parametrize("defect", ["one idle client", "both idle", "skew"])
def test_a_paired_fault_requires_two_live_clients_and_close_signals(defect):
    plan, events, records = _paired_evidence(True)
    if defect == "skew":
        events["paired_signals"][0]["signals"]["reader1"]["at"] += 600
    else:
        records = [r for r in records if r["at"] != 121 or
                   (r["client"] == "client2" and defect == "one idle client")]
    errors = []
    drills._check_pairs(plan, events, records, 100, errors)
    assert errors


def test_stall_hook_must_actually_hold_a_scan(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path)
    os.makedirs(fleet.control)
    monkeypatch.setattr(fleet, "docker", lambda *a, **kw: "no scan reached")
    with pytest.raises(drills.DrillError, match="no reader entered"):
        fleet._stall(fleet.readers[-1:], hold=0)


def test_search_phase_aborts_if_waiting_for_readers_fails(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, quiet_seconds=0)
    for name in ("mark", "start_client", "drill", "wait_readers"):
        monkeypatch.setattr(fleet, name, lambda *a, **kw: False)
    with pytest.raises(drills.DrillError, match="did not recover"):
        fleet.search_phase([("pause", "reader2", {})])


def test_measured_checkout_and_image_are_bound_to_runtime(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, image="tag", revision="a" * 40, library=None)
    image_id = "sha256:" + "d" * 64
    monkeypatch.setattr(fleet, "docker", lambda *args: json.dumps({"Id": image_id}))
    monkeypatch.setattr(evidence, "checkout", lambda path: "a" * 40 if path == fleet.tree else None)
    assert drills._runtime(fleet)["image_id"] == fleet.args.image == image_id
    fleet.args.revision = "f" * 40
    with pytest.raises(drills.DrillError, match="revision does not match"):
        drills._runtime(fleet)

@pytest.mark.parametrize("kind", ["pause", "starve", "disconnect", "restart", "rolling", "replace"])
def test_unapplied_standard_fault_is_refused_even_after_a_successful_docker_command(
        tmp_path, monkeypatch, kind):
    fleet = fleet_of(tmp_path)
    fleet.limits["writer1"] = (2, "4g")
    monkeypatch.setattr(fleet, "keep_log", lambda name: None)
    monkeypatch.setattr(fleet, "docker", lambda *args, **kwargs: {
        "{{.State.Paused}}": "false", "{{.HostConfig.NanoCpus}}": "2000000000",
        "{{json .NetworkSettings.Networks}}": json.dumps({fleet.network: {}}),
        "{{.State.StartedAt}}": "unchanged", "kill": "writer1"}.get(
            args[2] if args[0] == "inspect" else args[0], "true 0 0 false"))
    fleet.writers.append("writer1")
    fleet.made.append("writer1")
    with pytest.raises(drills.DrillError):
        getattr(fleet, "_" + kind)(["writer1"])


@pytest.mark.parametrize("phase,missing", [("ingest", "client1"), ("search", "client3"),
                                            ("search", "client2")])
def test_each_planner_must_answer_around_standard_faults(phase, missing):
    begin = dict(phase=phase, target="client2" if phase == "search" else "writer3", t=100)
    end = dict(t=130)
    data = {name: [dict(at=132 if name == begin["target"] else 106, seconds=.1, verdict="ok")]
            for name in ("client1", "client2", "client3")}
    failures = []
    drills._client_coverage(begin, end, data, failures)
    assert not failures
    del data[missing]
    drills._client_coverage(begin, end, data, failures)
    assert failures and missing in failures[0]


# ---------------------------------------------------------- answered while a fault lasted
#
# The review of 30 Dec: a store that was frozen for 12 seconds, in which neither client
# was answered, read in the report as a drill with answers, because an answer that
# touches the time of a drill counted as one during it.


def an_answer(at, seconds, verdict="ok"):
    return dict(at=at, seconds=seconds, verdict=verdict)


def test_an_answer_while_a_fault_lasted_is_asked_for_and_got_inside_it():
    records = [an_answer(95, 7),            # on its way before, answered inside: neither
               an_answer(101, 2),           # asked and answered inside
               an_answer(104, 5, "error"),  # inside, and no answer
               an_answer(109, 12),          # asked inside, answered after: it waited
               an_answer(99, 30),           # from before to after: it waited
               an_answer(110, 0),           # at the very end
               an_answer(111, 1)]           # after
    assert drills._inside(records, 100, 110) == {
        "asked_inside": 4, "answered_inside": 2, "waited_out": 2, "longest_wait_seconds": 30}
    # `_window` takes all that touch the time, which is what it is for.
    assert drills._window(records, 100, 110)["answers"] == 6
    assert drills._inside([], 100, 110) == {
        "asked_inside": 0, "answered_inside": 0, "waited_out": 0, "longest_wait_seconds": None}


@pytest.mark.parametrize("held, span", [
    ([102.5, 138.0], (102.5, 138.0)),
    ([100, 140], (100.0, 140.0)),
    (None, (100, 140)),
    ([99.9, 138.0], (100, 140)),            # before the drill began
    ([102.5, 140.1], (100, 140)),           # after it ended
    ([138.0, 102.5], (100, 140)),
    ([102.5], (100, 140)), ("102.5 138", (100, 140)), ([102.5, None], (100, 140)),
    ([True, 138.0], (100, 140)),
])
def test_how_long_a_drill_had_its_targets_away_is_what_it_wrote_down_or_all_of_it(held, span):
    end = dict(t=140) if held is None else dict(t=140, held=held)
    assert drills._span(dict(t=100), end) == span


@pytest.mark.parametrize("start, end, answers, lived", [
    # Asked for and got while a reader was frozen for 40 seconds.
    (dict(kind="pause", target="reader2"), dict(t=140), [an_answer(110, 2)], True),
    # On its way before the fault and answered when it was over: not during it.
    (dict(kind="pause", target="reader2"), dict(t=140), [an_answer(99, 42)], False),
    (dict(kind="pause", target="reader2"), dict(t=140),
     [an_answer(95, 10), an_answer(139, 3)], False),
    (dict(kind="pause", target="reader2"), dict(t=140), [an_answer(110, 2, "error")], False),
    (dict(kind="pause", target="reader2"), dict(t=140), [], False),
    # What the drill wrote down is what counts: an answer in the moments of a drill
    # before its target was frozen, or after it was let go, is none during the fault.
    (dict(kind="pause", target="reader2"), dict(t=140, held=[105, 135]),
     [an_answer(101, 2), an_answer(136, 2)], False),
    (dict(kind="pause", target="reader2"), dict(t=140, held=[105, 135]),
     [an_answer(106, 2)], True),
    # A short fault can be over before one answer is: nothing is asked of it.
    (dict(kind="restart", target="reader3"), dict(t=119.9), [], True),
    (dict(kind="pause", target="reader2"), dict(t=140, held=[105, 124.9]), [], True),
    (dict(kind="kill", target="reader1"), dict(t=120), [], False),
    # A search waits for a store that is away, slow or full.
    (dict(kind="pause", target="store"), dict(t=140), [], True),
    (dict(kind="throttle", target="store", targets=["store"]), dict(t=140), [], True),
    (dict(kind="kill", target="reader1,store"), dict(t=140), [], True),
])
def test_a_long_fault_on_a_node_is_lived_through_and_one_on_the_store_waited_out(
        start, end, answers, lived):
    assert drills._lived(dict(start, t=100), end, answers) is lived


def test_a_client_that_only_waited_a_long_fault_out_fails_the_run():
    begin = dict(phase="search", kind="pause", target="reader2", t=100)
    end = dict(t=140)
    waited = "client3 was not answered while the fault pause on reader2 lasted"
    answered = {name: [an_answer(106, 1)] for name in ("client1", "client2", "client3")}
    failures = []
    drills._client_coverage(begin, end, answered, failures)
    assert failures == []
    # Its one search was on its way when the reader froze and answered when it thawed.
    data = dict(answered, client3=[an_answer(99, 42)])
    drills._client_coverage(begin, end, data, failures)
    assert failures == [waited]
    # The same on the store is what a search does, and on a client is that client's.
    for target in ("store", "client3"):
        failures = []
        drills._client_coverage(dict(begin, target=target), end, dict(
            data, client3=[an_answer(99, 42), an_answer(141, 1)]), failures)
        assert failures == []


def a_long_fault(spanned):
    """A run of the standard plan whose one drill takes away the memory of a reader for
    21 seconds: client1 is answered meanwhile, or (`spanned`) only waits it out."""
    events, answers = a_run_with("oom", "reader2", {"hold": 20}, 291.0)
    if spanned:
        answers = [line for line in answers if not 270 <= line["at"] <= 291]
        answers.append(dict(answers[0], at=269.5, query="count", n=100, seconds=22.0))
        answers.sort(key=lambda line: line["at"])
    return events, answers


def test_a_run_in_which_a_client_only_waited_a_long_fault_out_does_not_pass(tmp_path):
    waited = "client1 was not answered while the fault oom on reader2 lasted"
    report = judged(tmp_path / "a", *a_long_fault(False), plan="standard", only="oom")
    assert waited not in report["hard_failures"]
    assert (report["drills"][0]["asked_inside"], report["drills"][0]["answered_inside"],
            report["drills"][0]["waited_out"]) == (3, 3, 0)
    report = judged(tmp_path / "b", *a_long_fault(True), plan="standard", only="oom")
    assert waited in report["hard_failures"] and report["passed"] is False
    drill = report["drills"][0]
    # It touches the time of the drill, so the drill has an answer around it, and none
    # that was asked for and got inside it.
    assert drill["ok"] >= 1 and drill["answered_inside"] == 0
    assert (drill["asked_inside"], drill["waited_out"], drill["longest_wait_seconds"]) == (
        0, 1, 22.0)


def a_store_pause(seconds, held=None):
    """A run of the store-away plan whose one drill freezes the store from 270 to 285:
    the one search of that time takes `seconds`."""
    events, answers = a_run_with("pause", "store", {"hold": 15}, 285.0)
    if held is not None:
        events = change(events, "drill_end", held=held)
    answers = [line for line in answers if not 270 <= line["at"] <= 290]
    answers.append(dict(answers[0], at=271.0, query="count", n=100, seconds=seconds))
    answers.sort(key=lambda line: line["at"])
    return events, answers


def test_a_store_that_was_away_is_waited_out_and_the_report_says_nothing_was_answered(tmp_path):
    report = judged(tmp_path, *a_store_pause(16.0), plan="store-away", only="pause")
    assert report["passed"] is True and report["hard_failures"] == []
    assert report["notes"] == ["no search was answered in the 15 seconds the store was away "
                               "(pause, search): 1 waited for it, the longest for 16.0 seconds"]
    away = {"phase": "search", "kind": "pause", "store_away_seconds": 15.0, "asked_inside": 1,
            "answered_inside": 0, "waited_out": 1, "longest_wait_seconds": 16.0}
    assert report["summary"]["store_away"] == [away]
    drill = report["drills"][0]
    assert drill["ok"] == 1 and all(drill[key] == value for key, value in away.items())


def test_a_search_that_was_answered_while_the_store_was_away_is_counted_and_not_noted(tmp_path):
    report = judged(tmp_path, *a_store_pause(2.0), plan="store-away", only="pause")
    assert report["passed"] is True and report["notes"] == []
    assert report["summary"]["store_away"] == [{
        "phase": "search", "kind": "pause", "store_away_seconds": 15.0, "asked_inside": 1,
        "answered_inside": 1, "waited_out": 0, "longest_wait_seconds": None}]


def test_an_answer_after_the_store_was_let_go_is_none_while_it_was_away(tmp_path):
    # The drill went on for a moment after the store was let go (284.2): the search
    # that was answered in that moment (271 + 13.5) is not one of while it was frozen.
    report = judged(tmp_path, *a_store_pause(13.5, held=[270.3, 284.2]), plan="store-away",
                    only="pause")
    assert report["passed"] is True
    assert report["summary"]["store_away"][0] == {
        "phase": "search", "kind": "pause", "store_away_seconds": 13.9, "asked_inside": 1,
        "answered_inside": 0, "waited_out": 1, "longest_wait_seconds": 13.5}
    assert report["notes"] == ["no search was answered in the 14 seconds the store was away "
                               "(pause, search): 1 waited for it, the longest for 13.5 seconds"]


def test_a_run_without_a_drill_on_the_store_says_nothing_of_a_store_away(tmp_path):
    report = judged(tmp_path, *a_run())
    assert "store_away" not in report["summary"] and report["notes"] == []
    assert all("store_away_seconds" not in drill for drill in report["drills"])
    assert all(drill["asked_inside"] >= drill["answered_inside"] >= 0 for drill in report["drills"])


class Held(object):
    """`docker` for a drill that freezes or kills: it says a node is frozen when it was
    asked to freeze it, and names what it killed."""

    def __init__(self, deaf=False):
        self.deaf = deaf
        self.calls = []

    def __call__(self, *words, **more):
        self.calls.append(words[0])
        if words[0] == "inspect":
            return "false" if self.deaf else "true" if "Paused" in words[2] else "true 0 0 false"
        if words[0] == "kill":
            return "" if self.deaf else "\n".join(words[1:])
        return ""


@pytest.mark.parametrize("kind, options", [("pause", {"hold": 7}), ("kill", {"back_after": 7})])
def test_a_drill_writes_down_from_when_to_when_its_target_was_away(tmp_path, monkeypatch, kind,
                                                                  options):
    fleet = fleet_of(tmp_path, tag="x")
    marks, slept = [], []
    monkeypatch.setattr(fleet, "mark", lambda action, **said: marks.append(
        (action, said, drills.time.time())))
    monkeypatch.setattr(drills.time, "sleep", slept.append)
    monkeypatch.setattr(fleet, "docker", Held())
    fleet.drill("search", kind, "store", options)
    (_, _, began), (action, said, ended) = marks
    assert action == "drill_end" and said["error"] is None and slept == [7]
    down, back = said["held"]
    assert began <= down <= back <= ended
    # Away before the wait and until it was over: the target is let go afterwards.
    assert fleet.docker.calls.index(kind) < fleet.docker.calls.index(
        "unpause" if kind == "pause" else "start")
    # A drill that could not be done as planned says nothing of when.
    marks.clear()
    monkeypatch.setattr(fleet, "docker", Held(deaf=True))
    fleet.drill("search", kind, "store", options)
    assert marks[-1][1]["error"] == "DrillError" and "held" not in marks[-1][1]


def test_a_drill_with_no_time_away_of_its_own_writes_none_down(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, tag="x")
    marks = []
    monkeypatch.setattr(fleet, "mark", lambda action, **said: marks.append((action, said)))
    monkeypatch.setattr(drills.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(fleet, "docker", Held())
    fleet.drill("search", "pause", "store", {"hold": 7})
    assert "held" in marks[-1][1]
    stamps = iter(["before", "after"])
    monkeypatch.setattr(fleet, "_inspect", lambda name, field: next(stamps))
    fleet.drill("search", "restart", "store", {})
    assert marks[-1][1]["error"] is None and "held" not in marks[-1][1]


# --------------------------------------------------------------------------- what ended in a run


@pytest.mark.parametrize("line, said", [
    ("1767100000123456789 die tgd-x-reader1 139\n",
     {"who": "reader1", "what": "die", "status": 139, "at": 1767100000.1234567}),
    ("1767100000123456789 oom tgd-x-writer2 \n",
     {"who": "writer2", "what": "oom", "at": 1767100000.1234567}),
    ("1767100000123456789 die tgd-x-audit-after_merge 0\n",
     {"who": "audit-after_merge", "what": "die", "status": 0, "at": 1767100000.1234567}),
    # About this fleet, and not what was asked for: it is written down as that.
    ("1767100000123456789 die tgd-x-reader1 \n",
     {"who": "reader1", "what": "unread", "at": 1767100000.1234567}),
    ("1767100000123456789 die tgd-x-reader1 killed\n",
     {"who": "reader1", "what": "unread", "at": 1767100000.1234567}),
    ("1767100000123456789 oom tgd-x-reader1 137\n",
     {"who": "reader1", "what": "unread", "at": 1767100000.1234567}),
    ("1767100000123456789 start tgd-x-reader1 \n",
     {"who": "reader1", "what": "unread", "at": 1767100000.1234567}),
    ("soon die tgd-x-reader1 1\n", {"who": "reader1", "what": "unread"}),
    # Of another fleet on the same Docker, of no fleet, or no line at all.
    ("1767100000123456789 die tgd-xy-reader1 139\n", None),
    ("1767100000123456789 die tgd-y-reader1 139\n", None),
    ("1767100000123456789 die other 139\n", None),
    ("1767100000123456789 die tgd-x- 139\n", None),
    ("1767100000123456789 die\n", None),
    ("\n", None),
])
def test_what_docker_says_ended_is_read_for_the_containers_of_this_fleet(line, said):
    assert drills._exit_of(line, "tgd-x-") == said


class Said(object):
    """`docker events` that goes on until it is killed: what it says is what is put
    into it (`say`), a line at a time."""

    def __init__(self):
        import queue

        self.lines = queue.Queue()
        self.stdout = iter(self.lines.get, None)
        self.killed = False

    def say(self, line):
        self.lines.put(line)

    def kill(self):
        self.killed = True
        self.lines.put(None)


class Leaving(object):
    """`docker` for a fleet whose ends are watched: a container that is run to be
    seen leaving is said to have left by `docker events`, unless Docker is `deaf`."""

    def __init__(self, stream, deaf=False):
        self.stream, self.deaf, self.ran = stream, deaf, []

    def __call__(self, *words, **more):
        if words[0] == "run":
            name = words[words.index("--name") + 1]
            self.ran.append(name)
            assert words[words.index("--network") + 1] == "none" and "--rm" in words
            assert words[-1] == "import sys; sys.exit(%d)" % (drills.SEEN_STATUS,)
            if not self.deaf:
                self.stream.say("17671000001%08d0 die %s %d\n"
                                % (len(self.ran), name, drills.SEEN_STATUS))
        return ""


def a_watched_fleet(tmp_path, monkeypatch, deaf=False):
    """A fleet with `docker events` and `docker` of the two classes above: the fleet,
    what it marked, the stream, and the words `docker events` was started with."""
    fleet = fleet_of(tmp_path, tag="x")
    marks, started = [], []
    stream = Said()

    def popen(words, **more):
        started.append(words)
        return stream

    monkeypatch.setattr(drills.subprocess, "Popen", popen)
    monkeypatch.setattr(fleet, "mark", lambda action, **said: marks.append((action, said)))
    monkeypatch.setattr(fleet, "docker", Leaving(stream, deaf))
    monkeypatch.setattr(drills, "SEEN_SECONDS", 0.5)
    return fleet, marks, stream, started


def until(found, seconds=10.0):
    """Wait for what another thread does."""
    end = time.monotonic() + seconds
    while not found():
        assert time.monotonic() < end
        time.sleep(0.01)


def test_every_end_of_a_container_of_a_fleet_is_written_down_until_the_run_is_over(
        tmp_path, monkeypatch):
    fleet, marks, stream, started = a_watched_fleet(tmp_path, monkeypatch)
    fleet.watch_exits()
    # Docker is asked for what ends and for a kill for memory, of every container: it
    # is the name that says whose it is.
    (words,) = started
    assert words[:2] == ["docker", "events"]
    assert pairs(words, "--filter") == ["type=container", "event=die", "event=oom"]
    assert pairs(words, "--format") == [drills._EXITS_FORMAT]
    assert "--since" not in words and "--until" not in words
    # A container of the fleet was seen leaving before the record counts as one.
    (first,) = fleet.docker.ran
    assert first.startswith("tgd-x-seen-")
    assert [action for action, _ in marks] == ["left", "exits_watched"]
    assert marks[0][1]["who"] == first[len("tgd-x-"):]
    assert marks[0][1]["status"] == drills.SEEN_STATUS
    stream.say("1767100000200000000 oom tgd-x-writer2 \n")
    stream.say("1767100000300000000 die tgd-x-writer2 137\n")
    stream.say("1767100000400000000 die tgd-y-reader1 139\n")        # another fleet
    stream.say("1767100000500000000 die tgd-x-reader1 139\n")
    until(lambda: len(marks) == 5)
    assert marks[2:] == [
        ("left", {"who": "writer2", "what": "oom", "at": 1767100000.2}),
        ("left", {"who": "writer2", "what": "die", "status": 137, "at": 1767100000.3}),
        ("left", {"who": "reader1", "what": "die", "status": 139, "at": 1767100000.5})]
    fleet.keep_exits()
    # Another one was seen leaving at the end: nothing before it is missing.
    assert len(fleet.docker.ran) == 2 and fleet.docker.ran[1] != first
    assert [action for action, _ in marks[5:]] == ["left", "exits_recorded"]
    assert stream.killed is True and not fleet._exit_reader.is_alive()
    # What Docker was asked for is over: the end of the run is not written down.
    assert all(action != "exits_lost" for action, _ in marks)
    fleet.keep_exits()
    assert len(fleet.docker.ran) == 2 and len(marks) == 7


def test_a_fleet_is_not_started_when_docker_does_not_say_what_ends(tmp_path, monkeypatch):
    fleet, marks, stream, _ = a_watched_fleet(tmp_path, monkeypatch, deaf=True)
    with pytest.raises(drills.DrillError) as error:
        fleet.watch_exits()
    assert str(error.value) == "Docker did not say that a container of the fleet ended"
    assert marks == []
    # The run ends as every run does: Docker is asked no more, and nothing says that
    # what ended was written down.
    fleet.keep_exits()
    assert stream.killed is True and all(action != "exits_recorded" for action, _ in marks)


def test_a_record_of_what_ended_that_docker_broke_off_says_so(tmp_path, monkeypatch):
    fleet, marks, stream, _ = a_watched_fleet(tmp_path, monkeypatch)
    fleet.watch_exits()
    stream.lines.put(None)                      # `docker events` ended by itself
    until(lambda: not fleet._exit_reader.is_alive())
    assert marks[-1] == ("exits_lost", {})
    fleet.keep_exits()
    assert [action for action, _ in marks] == ["left", "exits_watched", "exits_lost"]


def test_a_last_container_that_docker_does_not_say_left_leaves_the_record_open(tmp_path,
                                                                             monkeypatch):
    fleet, marks, stream, _ = a_watched_fleet(tmp_path, monkeypatch)
    fleet.watch_exits()
    fleet.docker.deaf = True
    fleet.keep_exits()
    assert [action for action, _ in marks] == ["left", "exits_watched"]
    assert stream.killed is True


def test_what_ends_is_watched_before_a_fleet_starts_and_until_it_is_taken_apart(
        tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, tag="x", keep_bucket=True)
    did = []
    monkeypatch.setattr(fleet, "docker", lambda *words, **more: did.append(words[0]) or "")
    monkeypatch.setattr(fleet, "mark", lambda action, **said: None)
    for name in ("watch_exits", "watch_memory", "keep_exits"):
        monkeypatch.setattr(fleet, name, lambda name=name: did.append(name))
    monkeypatch.setattr(fleet, "start", lambda name, command, **more: did.append("start " + name))
    monkeypatch.setattr(fleet, "start_reader", lambda name, number: did.append("start " + name))
    monkeypatch.setattr(fleet, "wait_readers", lambda seconds: True)
    monkeypatch.setattr(fleet, "keep_log", lambda name: None)
    fleet.setup()
    assert did[:3] == ["network", "watch_exits", "watch_memory"]
    assert did.index("watch_exits") < min(at for at, what in enumerate(did)
                                          if what.startswith("start "))
    fleet.clients, fleet.made = ["client1"], ["store", "client1"]
    del did[:]
    fleet.teardown()
    # Before a client is stopped and a container is removed: those are the end.
    assert did[0] == "keep_exits" and did[1:3] == ["stop", "inspect"]


def test_a_run_says_in_its_plan_that_what_ended_is_written_down(tmp_path, monkeypatch):
    out, came_to = a_run_to_its_end(tmp_path, monkeypatch, [RUNTIME, RUNTIME])
    assert json.loads((out / "plan.json").read_text())["exits"] is True
    # Nothing was written down here, and the report holds the run to it.
    assert came_to == 1
    assert ("what ended during the run was not written down from its start to its end"
            in json.loads((out / "report.json").read_text())["hard_failures"])


WATCHED = [{"t": 95, "action": "exits_watched"}, {"t": 315, "action": "exits_recorded"}]
NOT_KEPT = "what ended during the run was not written down from its start to its end"


def an_end(t, who, status=137, at=None):
    return {"t": t, "action": "left", "who": who, "what": "die", "status": status,
            "at": t - 0.05 if at is None else at}


def a_kill_for_memory(t, who):
    return {"t": t, "action": "left", "who": who, "what": "oom", "at": t - 0.05}


def ended_in(tmp_path, events, left, marks=WATCHED, **more):
    """The report of a run that wrote down what ended in it."""
    _, answers = a_run()
    return judged(tmp_path, events + list(marks) + list(left), answers, exits=True, **more)


def test_a_node_that_a_drill_ended_is_the_doing_of_the_drill(tmp_path):
    events, _ = a_run()                         # reader1 is killed from 270 to 280
    report = ended_in(tmp_path, events, [an_end(270.4, "reader1")])
    assert report["passed"] is True and report["hard_failures"] == []
    assert report["summary"]["exits"] == {"ended": 1, "by": {"kill (search)": 1},
                                          "not_explained": []}


def test_a_run_from_before_says_nothing_of_what_ended(tmp_path):
    events, answers = a_run()
    # Even with what would not be explained: the record is not known to be whole.
    report = judged(tmp_path, events + [an_end(262, "reader1", 139)], answers)
    assert report["passed"] is True and "exits" not in report["summary"]


@pytest.mark.parametrize("who, t, status, said", [
    ("reader1", 262.0, 139, "reader1 ended with status 139 and no drill did it"),
    ("reader1", 262.0, 0, "reader1 ended with status 0 and no drill did it"),
    ("reader1", 262.0, 137, "reader1 ended with status 137 and no drill did it"),
    # While a drill went on that was on another node.
    ("reader2", 272.0, 1, "reader2 ended with status 1 and no drill did it"),
    ("store", 272.0, 1, "store ended with status 1 and no drill did it"),
    ("client3", 272.0, 1, "client3 ended with status 1 and no drill did it"),
    ("tools", 272.0, 137, "tools ended with status 137 and no drill did it"),
    ("writer1", 150.0, 3, "writer1 ended with status 3 and no drill did it"),
    # A little before the drill and a little after it is still the drill: no more.
    ("reader1", 267.9, 137, "reader1 ended with status 137 and no drill did it"),
    ("reader1", 282.1, 137, "reader1 ended with status 137 and no drill did it"),
])
def test_a_node_that_ended_and_no_drill_did_it_fails_the_run(tmp_path, who, t, status, said):
    events, _ = a_run()
    report = ended_in(tmp_path, events, [an_end(t, who, status)])
    assert report["passed"] is False and report["hard_failures"] == [said]
    assert report["summary"]["exits"] == {
        "ended": 1, "by": {},
        "not_explained": [{"who": who, "status": status, "for_memory": False}]}


@pytest.mark.parametrize("t", [268.1, 270.0, 279.9, 281.9])
def test_what_ended_from_a_little_before_a_drill_to_a_little_after_is_the_drill(tmp_path, t):
    events, _ = a_run()
    report = ended_in(tmp_path, events, [an_end(t, "reader1")])
    assert report["hard_failures"] == []
    assert report["summary"]["exits"]["by"] == {"kill (search)": 1}


@pytest.mark.parametrize("kind, options", [
    ("pause", {"hold": 8}), ("starve", {"hold": 8, "cpus": 0.1}), ("burn", {"hold": 8}),
    ("disconnect", {"hold": 8}), ("stall", {"hold": 8}), ("stop_process", {"hold": 8}),
    ("kill_process", {}), ("fill_disk", {"hold": 8})])
def test_a_drill_that_ends_no_container_is_not_behind_a_node_that_ended(tmp_path, kind,
                                                                      options):
    events, answers = a_run_with(kind, "reader1", options, ended=280)
    report = judged(tmp_path, events + WATCHED + [an_end(275, "reader1", 1)], answers,
                    exits=True, only=kind, plan="standard" if kind != "fill_disk" else "shortage")
    assert "reader1 ended with status 1 and no drill did it" in report["hard_failures"]
    assert report["summary"]["exits"]["by"] == {}


@pytest.mark.parametrize("kind", ["kill", "kill_all", "restart", "rolling", "replace",
                                  "auto_crash"])
def test_every_drill_that_ends_a_container_is_behind_the_ones_it_names(tmp_path, kind):
    events, answers = a_run()
    for line in events:
        if line["action"] in ("drill_start", "drill_end"):
            line.update(kind=kind, target="readers")
        if line["action"] == "drill_start":
            # Who a drill on `readers` was on is what it wrote down when it began.
            line["targets"] = ["reader1", "reader2"]
    left = [an_end(271, "reader1", 0), an_end(272, "reader2", 143), an_end(273, "reader3", 0)]
    report = judged(tmp_path, events + WATCHED + left, answers, exits=True)
    said = [line for line in report["hard_failures"] if "no drill did it" in line]
    assert said == ["reader3 ended with status 0 and no drill did it"]
    assert report["summary"]["exits"]["by"] == {"%s (search)" % (kind,): 2}
    assert report["summary"]["exits"]["ended"] == 3


@pytest.mark.parametrize("kind", ["oom", "squeeze"])
def test_a_drill_that_makes_memory_scarce_is_behind_a_kill_for_memory_only(tmp_path, kind):
    def said_of(left, at):
        events, answers = a_run_with(kind, "reader1", {"hold": 8}, ended=280)
        report = judged(tmp_path / str(at), events + WATCHED + left, answers, exits=True,
                        only=kind, plan="standard" if kind == "oom" else "shortage")
        return ([line for line in report["hard_failures"] if "no drill did it" in line],
                report["summary"]["exits"])

    # Killed for its memory twice, the second time after the kernel killed a worker
    # of it first: both are the drill.
    left = [a_kill_for_memory(272, "reader1"), an_end(272.1, "reader1"),
            a_kill_for_memory(274, "reader1"), a_kill_for_memory(275, "reader1"),
            an_end(275.1, "reader1")]
    assert said_of(left, 1) == ([], {"ended": 2, "by": {"%s (search)" % (kind,): 2},
                                     "not_explained": []})
    # It ended with the status of a kill and the kernel did not say it killed.
    assert said_of([an_end(272, "reader1")], 2)[0] == [
        "reader1 ended with status 137 and no drill did it"]
    # The kernel killed in it, and it left by itself with another status.
    assert said_of([a_kill_for_memory(272, "reader1"), an_end(272.1, "reader1", 1)], 3)[0] == [
        "reader1 ended with status 1 and no drill did it"]
    # One kill for memory is behind one end: the next has to have its own.
    left = [a_kill_for_memory(272, "reader1"), an_end(272.1, "reader1"),
            an_end(274, "reader1")]
    failed, exits = said_of(left, 4)
    assert failed == ["reader1 ended with status 137 and no drill did it"]
    assert exits["by"] == {"%s (search)" % (kind,): 1}
    # In Docker's order and not in the order the lines came: the kill is first.
    left = [an_end(272.2, "reader1", at=272.1), dict(a_kill_for_memory(272.3, "reader1"),
                                                     at=272.0)]
    assert said_of(left, 5)[0] == []
    # The kernel killed in another node: that is not behind this one.
    left = [a_kill_for_memory(272, "reader2"), an_end(272.1, "reader1")]
    assert said_of(left, 6)[0] == ["reader1 ended with status 137 and no drill did it"]


def test_a_node_killed_for_its_memory_outside_a_drill_on_its_memory_is_said_so(tmp_path):
    events, _ = a_run()
    left = [a_kill_for_memory(262, "reader1"), an_end(262.1, "reader1")]
    report = ended_in(tmp_path, events, left)
    assert report["hard_failures"] == ["reader1 was killed for its memory and no drill did it"]
    assert report["summary"]["exits"]["not_explained"] == [
        {"who": "reader1", "status": 137, "for_memory": True}]


def test_a_writer_that_ends_when_the_writers_are_told_to_stop_is_the_stop(tmp_path):
    events, _ = a_run()                          # the writers were stopped at 210
    events.append({"t": 205, "action": "writers_stopping"})
    report = ended_in(tmp_path, events, [an_end(207, "writer1", 0)])
    assert report["hard_failures"] == []
    assert report["summary"]["exits"] == {"ended": 1, "by": {"the stop of the writers": 1},
                                          "not_explained": []}
    # A reader that ended then was not told to stop, and a writer that is not one of
    # those that were is not either.
    left = [an_end(207, "reader1", 0), an_end(207, "writer2", 0), an_end(213, "writer1", 0)]
    report = ended_in(tmp_path / "others", events, left)
    assert report["hard_failures"] == [
        "reader1 ended with status 0 and no drill did it",
        "writer2 ended with status 0 and no drill did it",
        "writer1 ended with status 0 and no drill did it"]


def test_a_container_that_runs_to_its_end_is_not_held_to_a_drill(tmp_path):
    events, _ = a_run()
    left = [an_end(96, "seen-a1b2c3", 7), an_end(215, "again1", 0), an_end(231, "audit-after_ingest", 0),
            an_end(236, "merge1", 137), an_end(240, "merge", 0), an_end(300, "sweep", 0),
            an_end(314, "seen-d4e5f6", 7)]
    report = ended_in(tmp_path, events, left)
    assert report["passed"] is True
    assert report["summary"]["exits"] == {"ended": 0, "by": {}, "not_explained": []}


@pytest.mark.parametrize("marks", [
    [],
    WATCHED[:1],
    WATCHED[1:],
    WATCHED + [{"t": 200, "action": "exits_lost"}],
    WATCHED + [{"t": 96, "action": "exits_watched"}],
    [{"t": 315, "action": "exits_watched"}, {"t": 95, "action": "exits_recorded"}],
])
def test_a_record_of_what_ended_that_is_not_whole_fails_the_run(tmp_path, marks):
    events, _ = a_run()
    report = ended_in(tmp_path, events, [an_end(270.4, "reader1")], marks=marks)
    assert report["passed"] is False and report["hard_failures"] == [NOT_KEPT]
    # What there is of it is still held to the drills.
    assert report["summary"]["exits"]["by"] == {"kill (search)": 1}


def test_what_docker_said_of_a_node_and_cannot_be_read_fails_the_run(tmp_path):
    events, _ = a_run()
    left = [{"t": 272, "action": "left", "who": "reader1", "what": "unread"},
            {"t": 273, "action": "left", "who": "reader1", "what": "die", "status": "137",
             "at": 272.9}]
    report = ended_in(tmp_path, events, left)
    assert report["hard_failures"] == ["Docker said of reader1 what cannot be read"] * 2
    assert report["summary"]["exits"]["ended"] == 0


# --------------------------------------------------------------------------- what a run is held to


SHORT = "drill shorter than requested "


def a_run_with(kind, target, options, ended, begun=270):
    """`a_run` whose drill when the files are in is this one, from `begun` to `ended`."""
    events, answers = a_run()
    for line in events:
        if line["action"] == "drill_start":
            line.update(kind=kind, target=target, options=options, t=begun)
        elif line["action"] == "drill_end":
            line.update(kind=kind, target=target, t=ended)
    return events, answers


@pytest.mark.parametrize("plan, kind, target, options, ended, short", [
    ("smoke", "kill", "reader1", {"back_after": 6}, 276.0, False),
    ("smoke", "kill", "reader1", {"back_after": 6}, 275.96, False),    # as near as a clock is
    ("smoke", "kill", "reader1", {"back_after": 6}, 275.9, True),
    ("smoke", "kill", "reader1", {"back_after": 6}, 270.5, True),
    ("smoke", "pause", "reader2", {"hold": 8}, 278.0, False),
    ("smoke", "pause", "reader2", {"hold": 8}, 277.9, True),
    ("smoke", "stall", "reader3", {"hold": 8}, 290.0, False),
    ("smoke", "stall", "reader3", {"hold": 8}, 274.0, True),
    ("standard", "rolling", "readers", {"between": 12}, 282.0, False),
    ("standard", "rolling", "readers", {"between": 12}, 281.9, True),
    ("standard", "restart", "reader3", {}, 270.02, False),             # no time was asked for
    ("standard", "restart", "reader3", {}, 270.005, True),             # and none was taken
])
def test_a_drill_that_was_over_before_its_time_fails_the_run(tmp_path, plan, kind, target,
                                                            options, ended, short):
    events, answers = a_run_with(kind, target, options, ended)
    report = judged(tmp_path, events, answers, plan=plan, only=kind)
    assert ((SHORT + target) in report["hard_failures"]) is short
    assert report["drills"][0]["seconds"] == round(ended - 270, 1)
    if plan == "smoke":
        # Nothing else is wrong with the run: it passes when the drill took its time.
        assert report["hard_failures"] == ([SHORT + target] if short else [])
        assert report["passed"] is not short


@pytest.mark.parametrize("kind", ["throttle", "store_full", "squeeze"])
def test_a_shortage_that_was_over_before_its_time_fails_the_run(tmp_path, kind):
    events, answers, limits = short_run(kind)
    (start,) = [line for line in events if line["action"] == "drill_start"]
    for line in events:
        if line["action"] == "drill_end":
            assert line["t"] - start["t"] >= start["options"]["hold"]
            line["t"] = start["t"] + start["options"]["hold"] - 0.1
        elif line["action"] == "shortage":
            line["t"] = start["t"] + 0.01
    events.sort(key=lambda line: line["t"])
    report = short_judged(tmp_path, kind, events, answers, limits)
    assert report["passed"] is False
    assert report["hard_failures"] == [SHORT + start["target"]]


TIMING = "ingest timing does not match the recorded events"


@pytest.mark.parametrize("seconds, agrees", [
    (100.0, True), (100.2, True), (99.8, True), (100.3, False), (99.7, False), (60.0, False),
    (140.0, False), (0.0, False), (-100.0, False)])
def test_what_an_ingest_says_it_took_is_what_lies_between_its_events(tmp_path, seconds, agrees):
    # The files went in from 100 to 200 by the events of the run.
    events, answers = a_run()
    report = judged(tmp_path, change(events, "ingest_complete", seconds=seconds), answers)
    assert report["hard_failures"] == ([] if agrees else [TIMING])
    assert report["passed"] is agrees
    if agrees:
        assert report["summary"]["ingest_seconds"] == seconds


@pytest.mark.parametrize("seconds", [float("inf"), float("nan"), None, "100.0"])
def test_a_time_that_is_no_time_is_no_evidence(tmp_path, seconds):
    events, answers = a_run()
    report = judged(tmp_path, change(events, "ingest_complete", seconds=seconds), answers)
    assert report["passed"] is False and report["hard_failures"]


OUTSIDE_INGEST, OUTSIDE_SEARCH = "fault outside ingestion", "fault outside search"
WITH_INGEST_DRILLS = ("ingest-drills", "search", "merge", "sweep")


def a_run_with_ingest_drills(first=104.0, second=112.0):
    """`a_run` of the short plan with its two kills while the files go in (from 100 to
    200), each over after six seconds, and an answer while each of them held."""
    events, answers = a_run()
    for begun, target in ((first, "writer1"), (second, "reader2")):
        events += [
            {"t": begun, "action": "drill_start", "phase": "ingest", "kind": "kill",
             "target": target, "options": {"back_after": 5}},
            {"t": begun + 6, "action": "drill_end", "phase": "ingest", "kind": "kill",
             "target": target, "error": None, "states": {}}]
    events.sort(key=lambda line: line["t"])
    more = [dict(at=at, client="client1", query="count", n=n, seconds=0.2, partial=False,
                 exact=True) for at, n in ((98.0, 0), (106.0, 40), (120.0, 50))]
    return events, sorted(answers + more, key=lambda record: record["at"])


@pytest.mark.parametrize("first, second, outside", [
    (104.0, 112.0, 0), (100.0, 112.0, 0), (104.0, 193.9, 0),
    (99.9, 112.0, 1),               # before the first writer was started
    (96.0, 112.0, 1),
    (104.0, 200.0, 1),              # when the last file was in
    (104.0, 201.5, 1),
    (97.0, 203.0, 2),
])
def test_a_drill_of_the_ingest_has_to_begin_while_the_files_go_in(tmp_path, first, second,
                                                                 outside):
    events, answers = a_run_with_ingest_drills(first, second)
    report = judged(tmp_path, events, answers, phases=WITH_INGEST_DRILLS)
    assert report["hard_failures"] == [OUTSIDE_INGEST] * outside
    assert report["passed"] is (not outside)
    assert [drill["phase"] for drill in report["drills"]].count("ingest") == 2


@pytest.mark.parametrize("begun, ended, outside", [
    (270.0, 280.0, False), (260.0, 270.0, False), (298.9, 305.0, False),
    (259.9, 270.0, True),           # while the search was left alone
    (251.0, 262.0, True),
    (299.0, 306.0, True),           # when the search was over
])
def test_a_drill_of_the_search_has_to_begin_while_the_search_is_drilled(tmp_path, begun, ended,
                                                                       outside):
    # The search began at 250, was left alone until 260, and was over at 299.
    events, answers = a_run_with("kill", "reader1", {"back_after": 6}, ended, begun)
    events.sort(key=lambda line: line["t"])
    report = judged(tmp_path, events, answers)
    assert report["hard_failures"] == ([OUTSIDE_SEARCH] if outside else [])


def by_action(events):
    import collections
    grouped = collections.defaultdict(list)
    for line in events:
        grouped[line["action"]].append(line)
    return grouped


def a_plan(name="standard", **changes):
    plan = dict(plan=name, seed=1, only="", writers=1, readers=1, monitor=True,
                phases=["ingest-drills", "merge", "search", "sweep"],
                merge_kills=[3.0, 9.0], commit="a" * 40)
    plan.update(changes)
    ingest, search = drills.only_kinds(*drills.plan_of(name, 1), kinds="")
    return dict(json.loads(json.dumps(dict(ingest=ingest, search=search))), **plan)


ALL_OF_IT = "standard requires all monitored phases, drills and both merge kills"


@pytest.mark.parametrize("changes", [
    dict(only="kill"), dict(only="kill,pause,oom"),
    dict(monitor=False), dict(monitor=None), dict(monitor=1), dict(monitor="true"),
    dict(phases=["ingest-drills", "merge", "sweep"]), dict(phases=["merge", "search", "sweep"]),
    dict(phases=["ingest-drills", "search", "sweep"]),
    dict(phases=["ingest-drills", "merge", "search"]), dict(phases=[]),
    dict(merge_kills=[]), dict(merge_kills=[3.0]), dict(merge_kills=[9.0]),
    dict(merge_kills=[9.0, 3.0]), dict(merge_kills=[3.0, 9.0, 12.0]), dict(merge_kills=None),
])
def test_a_standard_run_is_the_whole_standard_plan_and_is_watched(changes):
    def said(plan):
        failures = []
        drills._check_plan(plan, by_action(a_run()[0]), [], MANIFEST, failures)
        return failures

    assert ALL_OF_IT not in said(a_plan())
    # The phases of a run are a set: the order they are named in is not what is asked.
    assert ALL_OF_IT not in said(a_plan(phases=["sweep", "search", "merge", "ingest-drills"]))
    assert ALL_OF_IT in said(a_plan(**changes))
    # Any other plan may be played in part: that is what a short round is.
    for name in ("smoke", "shortage", "store-away"):
        assert ALL_OF_IT not in said(a_plan(name, **changes))


def test_a_standard_run_that_is_not_all_of_it_fails_whatever_else_it_shows(tmp_path):
    # Through the judge: a run that names the standard plan and was not watched.
    report = judged(tmp_path, *a_run(), plan="standard", only="")
    assert report["passed"] is False and ALL_OF_IT in report["hard_failures"]
    assert report["plan"] == "standard" and report["monitor"] is False


def a_watched_run():
    """`a_run` of a plan that watches its nodes: what each was when the drill on it was
    over, when the writers were stopped and at the end, and that it answered between."""
    events, answers = a_run()
    seen = {name: dict(up=True, ready=True) for name in ("writer1", "reader1")}
    writer = dict(running=False, exit=0, restarts=2, oom_killed=False)
    for line in events:
        if line["action"] == "writers_stopped":
            line["states"] = {"writer1": dict(writer)}
        elif line["action"] == "stopped":
            line["states"] = {"writer1": dict(writer), "reader1": _healthy(0),
                              "store": _healthy(0)}
        elif line["action"] == "drill_end":
            line.update(states={"reader1": _healthy(1)},
                        recovered={"reader1": dict(up=True, ready=True)})
    events += [dict(t=t, action="node_sample", rc=0, nodes=json.loads(json.dumps(seen)))
               for t in (105, 205, 285, 305)]
    events.sort(key=lambda line: line["t"])
    return events, answers


NOT_RUNNING = "drill target not running after "


def test_a_run_that_watches_its_nodes_passes_when_each_came_back(tmp_path):
    report = judged(tmp_path, *a_watched_run(), monitor=True)
    assert report["passed"] is True and report["hard_failures"] == []
    (drill,) = report["drills"]
    assert drill["ready"] == ["reader1"] and drill["states"] == {"reader1": _healthy(1)}
    assert report["monitor"] is True and report["summary"]["node_samples"] == 4


@pytest.mark.parametrize("state", [
    dict(running=False), dict(running=None), dict(running="true"), dict(oom_killed=True),
    dict(oom_killed=None), dict(exit=137), dict(exit=1), dict(exit=None), dict(restarts=None),
    dict(restarts=-1), dict(restarts="0"), dict(restarts=1.0), dict(restarts=True)])
def test_a_node_has_to_run_when_the_drill_on_it_is_over(tmp_path, state):
    events, answers = a_watched_run()
    for line in events:
        if line["action"] == "drill_end":
            line["states"]["reader1"].update(state)
    report = judged(tmp_path, events, answers, monitor=True)
    assert report["passed"] is False
    assert report["hard_failures"] == [NOT_RUNNING + "reader1"]


@pytest.mark.parametrize("states", [
    {}, {"reader2": _healthy(0)}, {"reader1": _healthy(0), "reader2": _healthy(0)},
    {"writer1": _healthy(0)}, {"reader1": {}}])
def test_what_runs_after_a_drill_has_to_be_what_the_drill_was_on(tmp_path, states):
    events, answers = a_watched_run()
    for line in events:
        if line["action"] == "drill_end":
            line["states"] = states
    report = judged(tmp_path, events, answers, monitor=True)
    assert report["passed"] is False and NOT_RUNNING + "reader1" in report["hard_failures"]


@pytest.mark.parametrize("target, plan, states, running", [
    ("writer2", {}, {"writer2": _healthy(0)}, True),
    ("writer2", {}, {"writer2": _healthy(9)}, True),         # how often is another rule's
    ("writer2", {}, {"writer2": dict(_healthy(0), running=False)}, False),
    ("writer2", {}, {"writer2": dict(_healthy(0), oom_killed=True)}, False),
    ("writer2", {}, {"writer1": _healthy(0)}, False),
    ("writer2", {}, {}, False),
    ("reader1,reader2", {}, {"reader1": _healthy(0), "reader2": _healthy(0)}, True),
    ("reader1,reader2", {}, {"reader1": _healthy(0)}, False),
    ("reader1,reader2", {}, {"reader1": _healthy(0), "reader2": dict(_healthy(0), exit=137)},
     False),
    ("writers", dict(writers=2), {"writer1": _healthy(0), "writer2": _healthy(0)}, True),
    ("writers", dict(writers=3), {"writer1": _healthy(0), "writer2": _healthy(0)}, False),
    ("readers", dict(readers=1), {"reader1": _healthy(0)}, True),
    ("readers", dict(readers=1), {"reader1": _healthy(0), "reader2": _healthy(0)}, False),
    ("store", {}, {"store": _healthy(0)}, True),
    ("store", {}, {"store": dict(_healthy(0), running=False)}, False),
    ("client2", {}, {"client2": _healthy(0)}, True),
])
def test_every_target_of_a_drill_is_looked_at_when_it_is_over(target, plan, states, running):
    start = dict(kind="kill", target=target)
    ready = {name: dict(up=True, ready=True) for name in states}
    hard = []
    drills._check_recovered(start, dict(t=52, states=states, recovered=ready), plan,
                            by_action([]), hard)
    assert (NOT_RUNNING + target in hard) is not running
    if running:
        assert hard == []


def a_run_to_its_end(tmp_path, monkeypatch, runtimes):
    """`run` from its first word to its last with a fleet that does nothing: the out
    folder, and what `run` came to (its status, or what it raised)."""
    oracle = tmp_path / "oracle"
    oracle.mkdir(parents=True, exist_ok=True)
    (oracle / "manifest.json").write_text(json.dumps(MANIFEST))
    out = tmp_path / "out"
    args = drills._parser().parse_args(
        ["run", "--raw", str(tmp_path / "raw"), "--oracle", str(oracle), "--out", str(out),
         "--tree", "/checkout", "--tag", "x", "--plan", "smoke", "--quiet-seconds", "0"])
    asked = iter(runtimes)
    monkeypatch.setattr(drills, "_runtime", lambda fleet: dict(next(asked)))
    monkeypatch.setattr(drills.Fleet, "setup", lambda fleet: os.makedirs(fleet.logs))
    monkeypatch.setattr(drills.Fleet, "ingest_phase", lambda fleet, plan: True)
    for name in ("stop_writers", "idle_writers", "compaction_phase", "teardown"):
        monkeypatch.setattr(drills.Fleet, name, lambda fleet: None)
    for name in ("audit", "search_phase", "sweep_phase"):
        monkeypatch.setattr(drills.Fleet, name, lambda fleet, _: None)
    try:
        return out, drills.run(args)
    except drills.DrillError as error:
        return out, error


RUNTIME = dict(commit="a" * 40, image_id="sha256:" + "d" * 64, library_sha256="e" * 64)


@pytest.mark.parametrize("after", [
    dict(commit="b" * 40),                      # another commit was checked out
    dict(image_id="sha256:" + "f" * 64),        # the tag was given to another image
    dict(library_sha256="0" * 64),              # the native library was built again
    dict(library_sha256=None),
])
def test_what_a_run_ran_on_has_to_be_there_unchanged_at_its_end(tmp_path, monkeypatch, capsys,
                                                               after):
    out, came_to = a_run_to_its_end(tmp_path / "same", monkeypatch, [RUNTIME, RUNTIME])
    # Nothing of a fleet was there, so the run fails: and it is judged and written down.
    assert came_to == 1
    assert {"plan.json", "capture.json", "report.json"} <= set(os.listdir(out))
    assert json.loads((out / "plan.json").read_text())["commit"] == "a" * 40
    capsys.readouterr()
    out, came_to = a_run_to_its_end(tmp_path / "changed", monkeypatch,
                                    [RUNTIME, dict(RUNTIME, **after)])
    assert isinstance(came_to, drills.DrillError)
    assert str(came_to) == "runtime changed during benchmark"
    # What was measured is not known: nothing says that it was this commit.
    assert not (out / "capture.json").exists() and not (out / "report.json").exists()
    assert '"passed"' not in capsys.readouterr().out


@pytest.mark.parametrize("image_id", [
    "trailgrep:local", "trailgrep-lab:" + "a" * 40, "d" * 64, "sha256:" + "d" * 63,
    "sha256:" + "d" * 65, "sha256:" + "D" * 64, "sha256:" + "g" * 64, "md5:" + "d" * 64,
    "sha256:" + "d" * 64 + "\n", " sha256:" + "d" * 64, "", None, 7])
def test_an_image_is_named_by_what_it_holds_and_by_nothing_else(tmp_path, monkeypatch, image_id):
    fleet = fleet_of(tmp_path, image="trailgrep:local", revision="a" * 40, library=None)
    monkeypatch.setattr(fleet, "docker", lambda *args: json.dumps({"Id": image_id}))
    monkeypatch.setattr(evidence, "checkout", lambda path: "a" * 40)
    with pytest.raises(drills.DrillError):
        drills._runtime(fleet)
    # No container is started from a name that can be given to another image.
    assert fleet.args.image == "trailgrep:local"


def test_the_native_library_of_a_run_is_named_by_what_it_holds(tmp_path, monkeypatch):
    import hashlib

    library = tmp_path / "libtrailgrep_core.so"
    library.write_bytes(b"\x7fELF as it was built")
    image_id = "sha256:" + "d" * 64
    labels = {"Config": {"Labels": {"org.opencontainers.image.revision": "c" * 40}}}
    fleet = fleet_of(tmp_path, revision=None, library=str(library))
    monkeypatch.setattr(fleet, "docker", lambda *args: json.dumps(dict(labels, Id=image_id)))
    monkeypatch.setattr(evidence, "checkout", lambda path: "a" * 40)
    first = drills._runtime(fleet)
    assert first == dict(commit="a" * 40, image_id=image_id,
                         library_sha256=hashlib.sha256(b"\x7fELF as it was built").hexdigest())
    assert drills._runtime(fleet) == first
    # Built again, it is another library, and the run that began with the first one sees it.
    library.write_bytes(b"\x7fELF built once more")
    second = drills._runtime(fleet)
    assert second["library_sha256"] == hashlib.sha256(b"\x7fELF built once more").hexdigest()
    assert second != first
    # One that is not there is not a library that is unknown: the run does not start.
    library.unlink()
    with pytest.raises(drills.DrillError, match="cannot resolve"):
        drills._runtime(fleet)
    # With the code of the image the library of the image runs, and none is mounted.
    fleet.args.code = "image"
    assert drills._runtime(fleet) == dict(commit="c" * 40, image_id=image_id,
                                          library_sha256=None)
    fleet.args.code, fleet.args.library = "tree", None
    assert drills._runtime(fleet)["library_sha256"] is None


# --------------------------------------------------------------------------- shortages


LIMITS = dict(writer_memory="1g", reader_memory="2g", writer_cpus=1.5, reader_cpus=3.0,
              store_latency_ms=40.0, store_mb_per_second=8.0, writer_tmp_size="512m",
              reader_cache_size="512m")
USUAL = dict(writer_memory="4g", reader_memory="6g", writer_cpus=2.0, reader_cpus=4.0,
             store_latency_ms=0.0, store_mb_per_second=0.0, writer_tmp_size=None,
             reader_cache_size=None)
STORE_COMMAND = ("from bench.harness.s3_standin import serve; "
                 "serve('/bucket', 9444, host='0.0.0.0'%s).serve_forever()")


@pytest.mark.parametrize("text, size", [
    ("512m", 512 << 20), ("1g", 1 << 30), ("1G", 1 << 30), ("64MB", 64 << 20),
    ("1.5GiB", 3 << 29), ("4096", 4096), ("2k", 2048), ("1 g", 1 << 30),
    ("0", None), ("", None), ("lots", None), ("-1g", None), ("1gg", None), (None, None),
])
def test_an_amount_of_memory_is_read_as_docker_reads_it(text, size):
    assert drills.limit_bytes(text) == size


def test_the_limits_of_a_run_are_what_it_always_had_unless_the_command_line_says():
    assert drills.limits_of(None) == USUAL == drills.limits_of(argparse.Namespace())
    args = drills._parser().parse_args(["run", "--raw", "r", "--oracle", "o", "--out", "x"])
    assert drills.limits_of(args) == USUAL
    assert (args.writer_memory, args.reader_memory, args.writer_cpus, args.reader_cpus) \
        == ("4g", "6g", 2.0, 4.0)
    assert (args.store_latency_ms, args.store_mb_per_second) == (0.0, 0.0)
    assert args.writer_tmp_size is None and args.reader_cache_size is None
    args = drills._parser().parse_args([
        "run", "--raw", "r", "--oracle", "o", "--out", "x", "--plan", "shortage",
        "--writer-memory", "1g", "--reader-memory", "2g", "--writer-cpus", "1.5",
        "--reader-cpus", "3", "--store-latency-ms", "40", "--store-mb-per-second", "8",
        "--writer-tmp-size", "512m", "--reader-cache-size", "512m"])
    assert args.plan == "shortage" and drills.limits_of(args) == LIMITS
    for flag, value, said in (
            ("writer_memory", "lots", "--writer-memory takes an amount as 512m or 2g"),
            ("reader_memory", "0", "--reader-memory takes an amount"),
            ("writer_tmp_size", "big", "--writer-tmp-size takes an amount"),
            ("reader_cache_size", "-1", "--reader-cache-size takes an amount"),
            ("writer_cpus", 0, "--writer-cpus takes a number above 0"),
            ("reader_cpus", float("nan"), "--reader-cpus takes a number above 0"),
            ("store_latency_ms", -1, "--store-latency-ms takes a number that is not below 0"),
            ("store_mb_per_second", float("inf"), "--store-mb-per-second takes a number"),
            ("store_mb_per_second", "8", "--store-mb-per-second takes a number")):
        with pytest.raises(drills.DrillError, match=said):
            drills.limits_of(argparse.Namespace(**{flag: value}))
    # What a drill asks the store is a command of its own, in a container.
    asked = drills._parser().parse_args(["store", "--endpoint", "http://store:9444", "--do",
                                         "put", "--key", "drill/probe-1", "--bytes", "64"])
    assert (asked.do, asked.key, asked.bytes) == ("put", "drill/probe-1", 64)
    with pytest.raises(SystemExit):
        drills._parser().parse_args(["store", "--endpoint", "e", "--do", "format"])


def started(fleet, monkeypatch):
    """The words of every `docker` call of a fleet none of whose containers start."""
    calls = []
    monkeypatch.setattr(fleet, "docker", lambda *words, **more: calls.append(list(words)) or "")
    monkeypatch.setattr(fleet, "mark", lambda action, **more: None)
    return calls


def test_the_limits_of_a_run_reach_its_containers(tmp_path, monkeypatch):
    fleet = fleet_of(tmp_path, tag="x", writers=2, **LIMITS)
    assert fleet.allowed == LIMITS
    calls = started(fleet, monkeypatch)
    assert fleet.start_writer() == "writer1"
    fleet.start_reader("reader1", 1)
    wrote, read = calls
    assert wrote[0] == "run" and pairs(wrote, "--name") == ["tgd-x-writer1"]
    assert pairs(wrote, "--memory") == ["1g"] and pairs(wrote, "--memory-swap") == ["1g"]
    assert pairs(wrote, "--cpus") == ["1.5"]
    assert pairs(wrote, "--tmpfs") == [
        "/tmp:rw,exec,mode=1777,size=536870912,uid=10001,gid=10001"]
    assert pairs(read, "--name") == ["tgd-x-reader1"]
    assert pairs(read, "--memory") == ["2g"] and pairs(read, "--memory-swap") == ["2g"]
    assert pairs(read, "--cpus") == ["3"]
    assert pairs(read, "--tmpfs") == [
        "/var/lib/trailgrep/cache:rw,mode=0700,size=536870912,uid=10001,gid=10001"]
    # The cache of a reader is where the disk with a size is.
    env = dict(pair.split("=", 1) for pair in pairs(read, "-e"))
    assert env["TRAILGREP_CHUNK_CACHE_DIR"] == drills.READER_CACHE == "/var/lib/trailgrep/cache"
    assert drills.WRITER_TMP == "/tmp" and drills.NODE_USER == 10001
    # What a drill that takes a share away gives back is what the run gave.
    assert fleet.limits == {"writer1": (1.5, "1g"), "reader1": (3.0, "2g")}
    # The store is as slow as the run says, and has a control file only for a plan
    # that changes how it is.
    command, mounts = fleet.store_words()
    assert command == ["-c", STORE_COMMAND % (", latency_ms=40.0, mb_per_second=8.0",)]
    assert mounts == [fleet.bucket + ":/bucket", fleet.raw + ":/bucket/fleet/raw:ro"]
    fleet.store_control = True
    command, mounts = fleet.store_words()
    assert command == ["-c", STORE_COMMAND % (
        ", latency_ms=40.0, mb_per_second=8.0, control='/control/store.json'",)]
    assert mounts == [fleet.bucket + ":/bucket", fleet.raw + ":/bucket/fleet/raw:ro",
                      fleet.control + ":/control:ro"]
    # The writers that are started once more when nothing is left are writers.
    again = []
    monkeypatch.setattr(fleet, "once", lambda name, command, **options:
                        again.append((name, options)) or (0, "{}"))
    monkeypatch.setattr(fleet, "status", lambda: None)
    fleet.idle_writers()
    assert sorted(name for name, _ in again) == ["again1", "again2"]
    assert all(options == {"cpus": 1.5, "memory": "1g", "tmpfs": fleet.disk("writer")}
               for _, options in again)
    # Clients and the container for looking at the fleet are not nodes: no disk for them.
    assert "--tmpfs" not in fleet.words("client1", ["-m", "x"], cpus=2.0, memory="3g")


def test_a_run_without_limits_starts_its_containers_as_it_always_did(tmp_path, monkeypatch):
    args = drills._parser().parse_args(["run", "--raw", "r", "--oracle", "o", "--out", "x"])
    flags = dict((name, getattr(args, name)) for name in USUAL)
    plain = fleet_of(tmp_path, tag="x")              # as a run was before it had limits
    given = fleet_of(tmp_path, tag="x", **flags)     # as the command line makes one now
    given.key = plain.key
    assert plain.allowed == given.allowed == USUAL
    assert plain.store_control is False and plain.disk("writer") == plain.disk("reader") == []
    words = []
    for fleet in (plain, given):
        calls = started(fleet, monkeypatch)
        fleet.start_writer()
        fleet.start_writer(2)
        fleet.start_reader("reader1", 1)
        fleet.start_reader("reader3", 3)
        command, mounts = fleet.store_words()
        words.append(calls + [fleet.words("store", command, alias="store", tree=True,
                                          mounts=mounts)[1:]])
    assert words[0] == words[1]
    writer, second, reader, last, store = words[0]
    shared = ["-v", "/checkout:/work:ro", "-v",
              "/built/libtrailgrep_core.so:/native/libtrailgrep_core.so:ro"]
    job = ["-m", "trailgrep", "node", "ingest", "s3://fleet/raw", "--source",
           "aws:cloudtrail", "--index", "flaws", "--all-files", "--partitions", "64", "--json"]
    assert writer[:writer.index("-e")] == [
        "run", "--pull=never", "--no-healthcheck", "--name", "tgd-x-writer1", "-d",
        "--restart", "on-failure", "--network", "tgd-x-net", "--cpus", "2", "--memory",
        "4g", "--memory-swap", "4g"] + shared
    assert writer[writer.index("--entrypoint"):] == [
        "--entrypoint", "python", "trailgrep:local"] + job + [
        "--workers", "1", "--batch-events", "16000", "--lease-seconds", "30", "--watch",
        "--interval", "10"]
    assert second[second.index("--workers") + 1] == "2"
    assert reader[:reader.index("-e")] == [
        "run", "--pull=never", "--no-healthcheck", "--name", "tgd-x-reader1", "-d",
        "--restart", "on-failure", "--network", "tgd-x-net", "--network-alias", "reader1",
        "--cpus", "4", "--memory", "6g", "--memory-swap", "6g"] + shared
    assert reader[reader.index("--entrypoint"):] == [
        "--entrypoint", "python", "trailgrep:local", "-m", "trailgrep", "node", "search",
        "--listen", "0.0.0.0:8321", "--workers", "8"]
    assert last[:last.index("-e")] == [
        "run", "--pull=never", "--no-healthcheck", "--name", "tgd-x-reader3", "-d",
        "--restart", "on-failure", "--network", "tgd-x-net", "--network-alias", "reader3",
        "--cpus", "4", "--memory", "6g", "--memory-swap", "6g"] + shared + [
        "-v", plain.control + ":/control:ro"]
    assert store[:store.index("-e")] == [
        "run", "--pull=never", "--no-healthcheck", "--name", "tgd-x-store", "-d",
        "--network", "tgd-x-net", "--network-alias", "store"] + shared + [
        "-v", plain.bucket + ":/bucket", "-v", plain.raw + ":/bucket/fleet/raw:ro"]
    assert store[store.index("--entrypoint"):] == [
        "--entrypoint", "python", "trailgrep:local", "-c", STORE_COMMAND % ("",)]
    assert not any("--tmpfs" in one for one in words[0])
    # The same environment, name for name: a limit is no setting of a node.
    for one in words[0]:
        assert sorted(pair.split("=", 1)[0] for pair in pairs(one, "-e")) == sorted(
            set(plain.environment()) | ({"TRAILGREP_CHUNK_CACHE_DIR",
                                         "TRAILGREP_CHUNK_CACHE_BYTES"}
                                        if "search" in one else set()))


class Stopped(Exception):
    """Where a run would start its first container."""


def run_to_the_first_container(tmp_path, monkeypatch, *words):
    """`run` with these words on its command line, up to its first container: the out
    folder, the fleets whose image was looked at, and the fleets that were set up."""
    oracle = tmp_path / "oracle"
    oracle.mkdir(parents=True, exist_ok=True)
    (oracle / "manifest.json").write_text(json.dumps(MANIFEST))
    out = tmp_path / "out"
    args = drills._parser().parse_args(
        ["run", "--raw", str(tmp_path / "raw"), "--oracle", str(oracle), "--out", str(out),
         "--tree", "/checkout", "--tag", "x"] + list(words))
    looked, made = [], []

    def runtime(fleet):
        looked.append(fleet)
        return dict(commit="a" * 40, image_id="sha256:" + "d" * 64, library_sha256=None)

    def setup(fleet):
        made.append(fleet)
        raise Stopped()

    monkeypatch.setattr(drills, "_runtime", runtime)
    monkeypatch.setattr(drills.Fleet, "setup", setup)
    monkeypatch.setattr(drills.Fleet, "teardown", lambda fleet: None)
    monkeypatch.setattr(drills.Fleet, "mark", lambda fleet, action, **more: None)
    try:
        drills.run(args)
    except Stopped:
        pass
    return out, looked, made


def test_a_run_writes_its_limits_down_only_when_they_are_not_the_usual_ones(tmp_path,
                                                                           monkeypatch):
    out, looked, made = run_to_the_first_container(tmp_path / "plain", monkeypatch)
    text = (out / "plan.json").read_text()
    ingest, search = drills.plan_of("standard", 1)
    # Byte for byte what a run wrote before it could be given limits, and that what
    # ended in it is written down.
    assert text == json.dumps({
        "plan": "standard", "commit": "a" * 40, "image_id": "sha256:" + "d" * 64,
        "library_sha256": None, "merge_kills": [3.0, 9.0], "monitor": False, "seed": 1,
        "only": "", "set": {}, "ingest": ingest, "search": search,
        "phases": ["ingest-drills", "merge", "search", "sweep"], "code": "tree",
        "image": "trailgrep:local", "writers": 6, "readers": 3, "exits": True}, indent=1)
    assert "limits" not in json.loads(text) and made[0].store_control is False
    usual = evidence.checksum(out / "plan.json")
    # One limit that is another, and all of them are written down.
    out, _, made = run_to_the_first_container(tmp_path / "tight", monkeypatch,
                                              "--writer-memory", "1g")
    plan = json.loads((out / "plan.json").read_text())
    assert list(plan)[-1] == "limits" and plan["limits"] == dict(USUAL, writer_memory="1g")
    assert made[0].allowed == plan["limits"]
    assert evidence.checksum(out / "plan.json") != usual
    plan.pop("limits")
    assert plan == json.loads(text)
    out, _, made = run_to_the_first_container(
        tmp_path / "short", monkeypatch, "--plan", "shortage", "--monitor",
        "--writer-memory", "1g", "--reader-memory", "2g", "--writer-cpus", "1.5",
        "--reader-cpus", "3", "--store-latency-ms", "40", "--store-mb-per-second", "8",
        "--writer-tmp-size", "512m", "--reader-cache-size", "512m")
    plan = json.loads((out / "plan.json").read_text())
    assert plan["plan"] == "shortage" and plan["limits"] == LIMITS
    assert [plan["ingest"], plan["search"]] == json.loads(json.dumps(
        drills.plan_of("shortage", 1)))
    # A plan that makes the store slow or full starts it with a control file.
    assert made[0].store_control is True
    assert made[0].store_words()[1][-1] == made[0].control + ":/control:ro"


@pytest.mark.parametrize("words, said", [
    (["--plan", "shortage"],
     "fills the disk of writer2, which has a size only with --writer-tmp-size"),
    (["--plan", "shortage", "--writer-tmp-size", "1g"],
     "fills the disk of reader2, which has a size only with --reader-cache-size"),
    (["--plan", "shortage-smoke", "--reader-cache-size", "512m"], "--writer-tmp-size"),
    (["--plan", "shortage", "--only", "fill_disk", "--phases", "search,merge",
      "--writer-tmp-size", "1g"], "--reader-cache-size"),
    (["--plan", "shortage", "--writer-tmp-size", "1g", "--reader-cache-size", "512m",
      "--writer-memory", "768m"],
     "squeezes writer1 to 768m, which is not less than the 768m it has"),
    (["--plan", "shortage-smoke", "--writer-tmp-size", "1g", "--reader-cache-size", "256m",
      "--reader-memory", "512m"], "squeezes reader1 to 1g"),
    (["--plan", "shortage", "--writer-tmp-size", "1g", "--reader-cache-size", "512m",
      "--writer-memory", "1g"],
     "which is memory of the node: --writer-tmp-size 1g is not less than the 1g it has"),
    (["--writer-memory", "lots"], "--writer-memory takes an amount"),
    (["--store-mb-per-second", "-1"], "--store-mb-per-second takes a number"),
    (["--writer-cpus", "0"], "--writer-cpus takes a number above 0"),
])
def test_a_plan_the_limits_cannot_play_is_refused_before_anything_starts(tmp_path, monkeypatch,
                                                                       words, said):
    with pytest.raises(drills.DrillError, match=said):
        run_to_the_first_container(tmp_path, monkeypatch, *words)
    # Neither the image nor the checkout was looked at, and no folder was made.
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("words, control", [
    (["--plan", "shortage", "--only", "throttle,squeeze,kill"], True),
    (["--plan", "shortage", "--only", "squeeze,kill,pause,disconnect"], False),
    (["--plan", "shortage", "--only", "store_full"], True),
    (["--plan", "shortage", "--phases", "merge,sweep"], False),
    (["--plan", "shortage", "--only", "fill_disk", "--phases", "search",
      "--reader-cache-size", "512m"], False),
    (["--plan", "standard"], False),
    (["--plan", "store-away", "--set", "TRAILGREP_BUCKET_ATTEMPTS=8"], False),
])
def test_only_the_drills_that_are_played_need_their_limits(tmp_path, monkeypatch, words,
                                                         control):
    out, looked, made = run_to_the_first_container(tmp_path, monkeypatch, *words)
    assert len(looked) == len(made) == 1 and (out / "plan.json").is_file()
    assert made[0].store_control is control
    assert ("control='/control/store.json'" in made[0].store_words()[0][1]) is control


def test_drills_fit_the_limits_of_a_run_or_do_not():
    fits = drills._fits
    fits([("kill", "writer1", {}), ("pause", "store", {"hold": 3})], USUAL)
    fits([("throttle", "store", {"hold": 3, "latency_ms": 100}), ("store_full", "store", {}),
          ("squeeze", "writer1,reader2", {"memory": "768m"})], USUAL)
    sized = dict(USUAL, writer_tmp_size="1g", reader_cache_size="512m")
    fits([("fill_disk", "writers", {}), ("fill_disk", "reader1,reader2", {}),
          ("fill_disk", "readers", {})], sized)
    for drill, limits, said in (
            (("fill_disk", "writers", {}), USUAL, "--writer-tmp-size"),
            (("fill_disk", "reader1,writer1", {}), dict(USUAL, reader_cache_size="1g"),
             "the disk of writer1"),
            (("fill_disk", "store", {}), sized, "for writers and readers, not for store"),
            (("fill_disk", "writer1", {}), dict(sized, writer_memory="1g"),
             "--writer-tmp-size 1g is not less than the 1g it has"),
            (("fill_disk", "reader1", {}), dict(sized, reader_cache_size="8g"),
             "--reader-cache-size 8g is not less than the 6g it has"),
            (("squeeze", "client1", {"memory": "1g"}), USUAL, "not for client1"),
            (("squeeze", "reader1", {"memory": "6g"}), USUAL, "not less than the 6g it has"),
            (("squeeze", "reader1", {"memory": "8g"}), USUAL, "squeezes reader1 to 8g"),
            (("squeeze", "writer1", {"memory": "some"}), USUAL, "squeezes writer1 to some"),
            (("squeeze", "writer1", {}), USUAL, "squeezes writer1 to None"),
            (("throttle", "reader1", {"latency_ms": 100}), USUAL, "only the store"),
            (("store_full", "writers", {}), USUAL, "only the store")):
        with pytest.raises(drills.DrillError, match=said):
            fits([drill], limits)
    assert drills._played([(1, "kill", "w", {})], [("pause", "r", {})],
                          ["search", "ingest-drills"]) == [("kill", "w", {}),
                                                           ("pause", "r", {})]
    assert drills._played([(1, "kill", "w", {})], [("pause", "r", {})], ["merge"]) == []


def test_the_shortage_plans_make_each_thing_scarce_while_nodes_fail():
    for name, most, nodes in (
            ("shortage", 340, {"store"} | {"writer%d" % n for n in range(1, 7)}
             | {"reader%d" % n for n in range(1, 4)}),
            ("shortage-smoke", 30, {"store", "writer1", "writer2", "reader1", "reader2",
                                    "reader3"})):
        ingest, search = drills.plan_of(name, 7)
        assert (ingest, search) == drills.plan_of(name, 1)        # no seed changes them
        ingest.pop()
        assert len(drills.plan_of(name, 1)[0]) == len(ingest) + 1  # and they are copies
        ingest, search = drills.plan_of(name, 1)
        for plan in ([line[1:] for line in ingest], search):
            kinds = [kind for kind, _, _ in plan]
            assert set(drills.SHORTAGE_KINDS) <= set(kinds), name
            assert set(kinds) <= set(drills.SHORTAGE_KINDS) | {"kill", "pause", "disconnect"}
            assert set(kinds) & {"kill", "pause", "disconnect"}, name
            for kind, target, options in plan:
                assert callable(getattr(drills.Fleet, "_" + kind)), kind
                assert set(target.split(",")) <= nodes, (name, target)
                assert (target == "store") == (kind in ("throttle", "store_full"))
                if kind == "throttle":
                    assert options["mb_per_second"] > 0 and options["latency_ms"] >= 100
                if kind == "squeeze":
                    assert 256 << 20 <= drills.limit_bytes(options["memory"]) < 2 << 30
                assert options.get("hold", options.get("back_after")) > 0
        # They come one after another while the files go in, the last one before the
        # fastest round on 24 GB had them in (434 seconds), and no node is in two of
        # them at once. A drill on the store takes a few seconds more than it holds.
        times = [line[0] for line in ingest]
        assert times == sorted(set(times)) and times[-1] <= most
        busy = {}
        for at, kind, target, options in ingest:
            for node in target.split(","):
                assert at >= busy.get(node, 0.0), (name, at, kind, node)
                busy[node] = at + float(options.get("hold", options.get("back_after"))) \
                    + (10 if node == "store" else 0)
        # What a run needs to play them: a disk with a size for the writers and for the
        # readers, and more memory than a squeeze leaves.
        sized = dict(USUAL, writer_tmp_size="1g", reader_cache_size="512m")
        played = drills._played(ingest, search, ["ingest-drills", "search"])
        drills._fits(played, sized)
        drills._fits(played, dict(sized, writer_memory="2g", reader_memory="2g"))
        # The disk is memory of the node: one as large as that could not be filled.
        with pytest.raises(drills.DrillError, match="which is memory of the node"):
            drills._fits(played, dict(sized, writer_memory="1g"))
        for missing in ("writer_tmp_size", "reader_cache_size"):
            with pytest.raises(drills.DrillError, match="has a size only with"):
                drills._fits(played, dict(sized, **{missing: None}))
    kinds = [line[1] for line in drills.SHORTAGE_INGEST_PLAN]
    assert {"kill", "pause", "disconnect"} <= set(kinds) \
        and {"kill", "pause", "disconnect"} <= {line[0] for line in drills.SHORTAGE_SEARCH_PLAN}
    # The plans that were there are what they were.
    assert len(drills.INGEST_PLAN) == 17 and len(drills.SEARCH_PLAN) == 16
    assert not set(drills.SHORTAGE_KINDS) & {
        line[1] for line in drills.INGEST_PLAN + drills.AWAY_INGEST_PLAN
        + drills.SMOKE_INGEST_PLAN}
    assert not set(drills.SHORTAGE_KINDS) & {
        line[0] for line in drills.SEARCH_PLAN + drills.AWAY_SEARCH_PLAN
        + drills.SMOKE_SEARCH_PLAN}


def test_a_round_can_be_only_the_shortages_of_some_kinds():
    ingest, search = drills.plan_of("shortage", 1)
    some, asked = drills.only_kinds(ingest, search, "throttle, store_full")
    assert [line[1:3] for line in some] == [("throttle", "store"), ("store_full", "store"),
                                            ("throttle", "store")]
    assert [line[0] for line in some] == [20, 140, 260]
    assert [line[:2] for line in asked] == [("throttle", "store"), ("store_full", "store"),
                                            ("throttle", "store")]
    memory, _ = drills.only_kinds(ingest, search, "squeeze,kill,pause,disconnect")
    assert [line[1] for line in memory] == ["squeeze", "kill", "squeeze", "pause",
                                            "disconnect", "squeeze"]
    disk, _ = drills.only_kinds(ingest, search, "fill_disk")
    assert [line[2] for line in disk] == ["writer2", "reader2", "writer6"]
    # A kind of the standard plan is known here and a shortage there: none is played.
    assert drills.only_kinds(ingest, search, "burn") == ([], [])
    assert drills.only_kinds(*drills.plan_of("standard", 1), kinds="squeeze") == ([], [])
    with pytest.raises(drills.DrillError, match="no drill is called melt"):
        drills.only_kinds(ingest, search, "squeeze,melt")


class FakeStore(object):
    """What the container for looking at the fleet says of the store: a stand-in that
    reads the control file of the fleet, without a network."""

    def __init__(self, fleet):
        self.fleet = fleet
        self.started = (fleet.allowed["store_latency_ms"] / 1000.0,
                        fleet.allowed["store_mb_per_second"] * float(1 << 20))
        self.asked = []
        self.seen = {"changes": 0, "damaged": 0, "slowed": 0, "slowed_seconds": 0.0,
                     "full_refused": 0}
        self.said = None            # what the control file said when it was last read
        self.objects = set()
        # Ways of not doing what a drill says: the file is not read, what it said is
        # kept when it is gone, a write is answered at once, a write is taken when full.
        self.deaf = self.sticky = self.fast = self.lenient = False

    def now(self):
        path = os.path.join(self.fleet.control, drills.STORE_CONTROL)
        found = self.said if self.sticky else None
        if not self.deaf and os.path.exists(path):
            with open(path, "rb") as stream:
                found = s3_standin.control_of(stream.read(), *self.started)
        if found != self.said:
            self.seen["changes"] += 1
            self.said = found
        return found

    def __call__(self, *words, **more):
        assert words[:6] == ("python", "-m", "bench.harness.fleet_drills", "store",
                             "--endpoint", "http://store:9444")
        options = dict(zip(words[6::2], words[7::2]))
        self.asked.append(options)
        found = self.now()
        latency, rate, full = found or self.started + (False,)
        do, key = options["--do"], options.get("--key")
        if do == "weather":
            out = dict(self.seen, control="applied" if found else "absent",
                       latency_ms=round(latency * 1000.0, 3),
                       mb_per_second=rate / float(1 << 20), full=full)
        elif do == "put" and full and not self.lenient:
            self.seen["full_refused"] += 1
            out = {"status": 507, "seconds": 0.002, "bytes": int(options["--bytes"]),
                   "code": "XMinioStorageFull"}
        elif do == "put":
            size = int(options["--bytes"])
            seconds = 0.002 + (0.0 if self.fast else latency + (size / rate if rate else 0.0))
            if found:
                self.seen["slowed"] += 1
                self.seen["slowed_seconds"] += seconds
            self.objects.add(key)
            out = {"status": 200, "seconds": round(seconds, 3), "bytes": size}
        elif do == "get":
            out = {"status": 200 if key in self.objects else 404, "seconds": 0.002, "bytes": 16}
        else:
            self.objects.discard(key)
            out = {"status": 204, "seconds": 0.002, "bytes": 0}
        return 0, json.dumps(out) + "\n"


def store_fleet(tmp_path, monkeypatch, **more):
    """A fleet whose store has a control file, that store, the events the fleet wrote
    down, and what was slept."""
    fleet = fleet_of(tmp_path, tag="x", **more)
    os.makedirs(fleet.control)
    fleet.store_control = True
    fleet.store_seconds = 0
    store = FakeStore(fleet)
    events, slept = [], []
    monkeypatch.setattr(fleet, "tool", store)
    monkeypatch.setattr(fleet, "mark", lambda action, **said: events.append((action, said)))
    monkeypatch.setattr(drills.time, "sleep", slept.append)
    return fleet, store, events, slept


def test_a_throttle_slows_the_store_and_is_seen_in_a_write_that_is_timed(tmp_path, monkeypatch):
    fleet, store, events, _ = store_fleet(tmp_path, monkeypatch)
    control = os.path.join(fleet.control, "store.json")
    held = []

    def hold(seconds):
        with open(control) as stream:
            held.append((seconds, json.load(stream)))
        store.seen["slowed"] += 5               # requests of the fleet that waited
        store.seen["slowed_seconds"] += 2.5

    monkeypatch.setattr(drills.time, "sleep", hold)
    fleet._throttle(["store"], hold=7, mb_per_second=2.0, latency_ms=100)
    # While it held, the control file said the pace. Afterwards nothing is left of it.
    assert held == [(7, {"latency_ms": 100.0, "mb_per_second": 2.0})]
    assert os.listdir(fleet.control) == [] and not fleet._store_busy.locked()
    assert [said["--do"] for said in store.asked] == [
        "weather", "put", "weather", "put", "weather", "weather", "delete"]
    keys = {said["--key"] for said in store.asked if "--key" in said}
    assert len(keys) == 1 and keys.pop().startswith("drill/probe-") and store.objects == set()
    ((action, said),) = events
    assert (action, said["kind"], said["targets"]) == ("shortage", "throttle", ["store"])
    proof = said["proof"]
    # Two megabytes at two megabytes a second, a tenth of a second late.
    assert proof["applied"] == {"latency_ms": 100.0, "mb_per_second": 2.0}
    assert proof["probe_bytes"] == 2 << 20 and proof["expected_seconds"] == 1.1
    assert proof["seconds"] == 1.102 and proof["seconds_before"] == 0.002
    assert proof["requests_slowed"] == 5 and proof["seconds_waited"] == 2.5
    assert proof["restored"] is True
    assert drills._proved("throttle", proof, {"hold": 7, "mb_per_second": 2.0,
                                               "latency_ms": 100}, ["store"])


@pytest.mark.parametrize("started, asked, applied, size", [
    ((0.0, 0.0), dict(latency_ms=250), (250.0, 0.0), 1),
    ((0.0, 0.0), dict(mb_per_second=0.5), (0.0, 0.5), 1 << 19),
    ((0.0, 0.0), dict(mb_per_second=64.0), (0.0, 64.0), 4 << 20),
    # Never faster than the run has the store throughout: the slower of the two.
    ((40.0, 8.0), dict(mb_per_second=2.0, latency_ms=10), (40.0, 2.0), 2 << 20),
    ((40.0, 8.0), dict(mb_per_second=16.0, latency_ms=100), (100.0, 8.0), 4 << 20),
    ((40.0, 0.0), dict(mb_per_second=1.0), (40.0, 1.0), 1 << 20),
])
def test_a_throttle_is_the_slower_of_the_plan_and_the_run(tmp_path, monkeypatch, started,
                                                         asked, applied, size):
    fleet, store, events, slept = store_fleet(
        tmp_path, monkeypatch, store_latency_ms=started[0], store_mb_per_second=started[1])
    fleet._throttle(["store"], hold=3, **asked)
    proof = events[0][1]["proof"]
    assert (proof["applied"]["latency_ms"], proof["applied"]["mb_per_second"]) == applied
    assert proof["probe_bytes"] == size and proof["seconds"] > proof["seconds_before"]
    assert slept == [3] and os.listdir(fleet.control) == []
    assert drills._proved("throttle", proof, dict(asked, hold=3), ["store"])


@pytest.mark.parametrize("defect, said", [
    ("deaf", "did not become what the drill told it"),
    ("fast", "was not seen to be slower"),
    ("sticky", "kept the pace of the drill"),
    ("fickle", "pace of the store did not last"),
    ("other", "only the store can be made slow or full"),
    ("plain", "started without a control file"),
    ("busy", "in another drill of its own"),
    ("faint", "cannot be told from none"),
    ("none", "that slow without the drill"),
    ("same", "that slow without the drill"),
    ("occupied", "not as it was started"),
    ("silent", "did not answer the drill"),
])
def test_a_throttle_that_was_not_seen_is_no_throttle(tmp_path, monkeypatch, defect, said):
    more = dict(store_latency_ms=100.0, store_mb_per_second=2.0) if defect == "same" else {}
    fleet, store, events, _ = store_fleet(tmp_path, monkeypatch, **more)
    control = os.path.join(fleet.control, "store.json")
    names, options = ["store"], dict(hold=7, mb_per_second=2.0, latency_ms=100)
    if defect in ("deaf", "fast", "sticky"):
        setattr(store, defect, True)
    elif defect == "fickle":        # something takes the control file away meanwhile
        monkeypatch.setattr(drills.time, "sleep",
                            lambda seconds: os.unlink(control) if seconds == 7 else None)
    elif defect == "other":
        names = ["reader1"]
    elif defect == "plain":
        fleet.store_control = False
    elif defect == "busy":
        fleet._store_busy.acquire()
    elif defect == "faint":
        options = dict(hold=7, latency_ms=10)
    elif defect == "none":
        options = dict(hold=7)
    elif defect == "occupied":
        with open(control, "w") as out:
            out.write('{"full": true}')
    elif defect == "silent":
        monkeypatch.setattr(fleet, "tool", lambda *words, **more: (1, ""))
    with pytest.raises(drills.DrillError, match=said):
        fleet._throttle(names, **options)
    # Whatever came of it: nothing is written down, the store is as it was started,
    # and the next drill can have it.
    assert events == [] and store.objects == set()
    assert os.path.exists(control) == (defect == "occupied")
    assert fleet._store_busy.locked() == (defect == "busy")


def test_a_full_store_is_seen_in_a_write_that_is_refused(tmp_path, monkeypatch):
    fleet, store, events, _ = store_fleet(tmp_path, monkeypatch)
    control = os.path.join(fleet.control, "store.json")
    held = []

    def hold(seconds):
        with open(control) as stream:
            held.append((seconds, json.load(stream)))
        store.seen["full_refused"] += 3         # writes of the fleet that were refused

    monkeypatch.setattr(drills.time, "sleep", hold)
    fleet._store_full(["store"], hold=7)
    assert held == [(7, {"full": True})]
    assert os.listdir(fleet.control) == [] and not fleet._store_busy.locked()
    assert [said["--do"] for said in store.asked] == [
        "weather", "put", "weather", "put", "get", "weather", "weather", "put", "delete"]
    assert store.objects == set()
    ((action, said),) = events
    assert (action, said["kind"], said["targets"]) == ("shortage", "store_full", ["store"])
    assert said["proof"] == {"refused_status": 507, "refused_code": "XMinioStorageFull",
                             "read_status": 200, "restored_status": 200, "writes_refused": 3}
    assert drills._proved("store_full", said["proof"], {"hold": 7}, ["store"])


@pytest.mark.parametrize("defect, said", [
    ("deaf", "did not become what the drill told it"),
    ("lenient", "was not seen to be full"),
    ("sticky", "took no write after the drill"),
    ("fickle", "did not stay full"),
    ("other", "only the store can be made slow or full"),
    ("plain", "started without a control file"),
    ("busy", "in another drill of its own"),
    ("occupied", "not as it was started"),
    ("silent", "did not answer the drill"),
])
def test_a_store_that_was_not_seen_to_be_full_was_not_full(tmp_path, monkeypatch, defect, said):
    fleet, store, events, _ = store_fleet(tmp_path, monkeypatch)
    control = os.path.join(fleet.control, "store.json")
    names = ["store"]
    if defect in ("deaf", "lenient", "sticky"):
        setattr(store, defect, True)
    elif defect == "fickle":
        monkeypatch.setattr(drills.time, "sleep",
                            lambda seconds: os.unlink(control) if seconds == 7 else None)
    elif defect == "other":
        names = ["writer1"]
    elif defect == "plain":
        fleet.store_control = False
    elif defect == "busy":
        fleet._store_busy.acquire()
    elif defect == "occupied":
        with open(control, "w") as out:
            out.write('{"latency_ms": 500}')
    elif defect == "silent":
        monkeypatch.setattr(fleet, "tool", lambda *words, **more: (0, "not json"))
    with pytest.raises(drills.DrillError, match=said):
        fleet._store_full(names, hold=7)
    assert events == []
    assert os.path.exists(control) == (defect == "occupied")
    assert fleet._store_busy.locked() == (defect == "busy")
    # The object of the drill is deleted wherever the store let it be.
    assert store.objects == set() or defect == "lenient"


class FakeNodes(object):
    """`docker` for the drills on a node: what was called, and an answer by the call."""

    def __init__(self, fleet, **memory):
        self.fleet = fleet
        self.calls = []
        self.memory = dict((name, drills.limit_bytes(size)) for name, size in memory.items())
        self.had = dict(self.memory)
        self.cpus = {}
        self.pads = {}
        self.fill = {"enospc": True, "bytes": 1 << 30, "free": 0, "size": 1 << 30,
                     "before": 1 << 30}
        self.state = "true 0 0 false"
        self.squeezed_state = None      # what a node is while it has less than it had
        self.kernel = None              # the limit the kernel says, when it is another
        self.events = ""
        # Ways of not doing it: an update changes nothing, a limit is not given back,
        # a file that filled a disk is not deleted.
        self.deaf = self.kept = self.stuck = False

    def __call__(self, *words, **more):
        self.calls.append(words)
        if words[0] == "update":
            name = words[-1][len(self.fleet.prefix):]
            if "--cpus" in words:
                self.cpus[name] = float(words[words.index("--cpus") + 1])
            elif not self.deaf:
                size = drills.limit_bytes(words[words.index("--memory") + 1])
                if not (self.kept and size == self.had.get(name)):
                    self.memory[name] = size
        elif words[0] == "inspect":
            name = words[-1][len(self.fleet.prefix):]
            if "HostConfig.Memory" in words[2]:
                return str(self.memory.get(name, 0))
            if "HostConfig.NanoCpus" in words[2]:
                return str(round(self.cpus.get(name, 0) * 1e9))
            if self.squeezed_state and self.memory.get(name) != self.had.get(name):
                return self.squeezed_state
            return self.state
        elif words[0] == "exec":
            name, script = words[1][len(self.fleet.prefix):], words[4]
            if script == drills._FILL:
                if self.fill is None:
                    return "OCI runtime exec failed"
                self.pads[name] = self.fill["bytes"]
                return "a warning of the interpreter\n" + json.dumps(self.fill)
            if script == drills._EMPTY:
                held = None if self.stuck else self.pads.pop(name, None)
                return json.dumps({"held": held, "gone": not self.stuck, "free": 1 << 30})
            if script == drills._CGROUP:
                return json.dumps({"limit": self.kernel or self.memory.get(name),
                                   "used": 300 << 20, "events": {"max": 2, "oom_kill": 0}})
        elif words[0] == "events":
            return self.events
        return ""


def node_fleet(tmp_path, monkeypatch, memory=None, **more):
    fleet = fleet_of(tmp_path, tag="x", **more)
    fleet.writers.append("writer1")
    for name, size in (memory or {}).items():
        fleet.limits[name] = (2.0, size)
    nodes = FakeNodes(fleet, **(memory or {}))
    events, slept = [], []
    monkeypatch.setattr(fleet, "docker", nodes)
    monkeypatch.setattr(fleet, "mark", lambda action, **said: events.append((action, said)))
    monkeypatch.setattr(drills.time, "sleep", slept.append)
    return fleet, nodes, events, slept


def test_a_disk_is_filled_to_its_last_block_and_given_back(tmp_path, monkeypatch):
    fleet, nodes, events, slept = node_fleet(tmp_path, monkeypatch, writer_tmp_size="1g",
                                             reader_cache_size="512m")
    fleet._fill_disk(["writer1", "reader2"], hold=7)
    script = ("python", "-c")
    assert nodes.calls == [
        ("exec", "tgd-x-writer1") + script + (drills._FILL, "/tmp", ".drill-pad"),
        ("exec", "tgd-x-reader2") + script + (drills._FILL, "/var/lib/trailgrep/cache",
                                               ".drill-pad"),
        ("exec", "tgd-x-writer1") + script + (drills._EMPTY, "/tmp", ".drill-pad"),
        ("exec", "tgd-x-reader2") + script + (drills._EMPTY, "/var/lib/trailgrep/cache",
                                               ".drill-pad")]
    assert slept == [7] and nodes.pads == {}
    ((action, said),) = events
    assert (action, said["kind"], said["targets"]) == ("shortage", "fill_disk",
                                                       ["writer1", "reader2"])
    assert said["proof"]["nodes"]["writer1"] == {
        "folder": "/tmp", "enospc": True, "bytes": 1 << 30, "size": 1 << 30,
        "free_before": 1 << 30, "free_when_full": 0, "held": 1 << 30, "gone": True,
        "free_after": 1 << 30}
    assert said["proof"]["nodes"]["reader2"]["folder"] == "/var/lib/trailgrep/cache"
    assert drills._proved("fill_disk", said["proof"], {"hold": 7}, ["writer1", "reader2"])
    assert not drills._proved("fill_disk", said["proof"], {"hold": 7}, ["writer1"])


@pytest.mark.parametrize("defect, said", [
    ("no size", "writer1 has no disk with a size to fill"),
    ("one size", "reader2 has no disk with a size to fill"),
    ("stranger", "client1 has no disk with a size to fill"),
    ("room", "the disk of writer1 was not seen to be full"),
    ("less", "the disk of writer1 was not seen to be full"),
    ("silent", "the disk of writer1 was not seen to be full"),
    ("restarted", "the disk of writer1 did not stay full"),
    ("stuck", "the disk of writer1 was not given back"),
])
def test_a_disk_that_was_not_seen_to_be_full_was_not_full(tmp_path, monkeypatch, defect, said):
    sizes = {"no size": {}, "one size": {"writer_tmp_size": "1g"}}.get(
        defect, {"writer_tmp_size": "1g", "reader_cache_size": "512m"})
    fleet, nodes, events, _ = node_fleet(tmp_path, monkeypatch, **sizes)
    names = ["writer1", "client1"] if defect == "stranger" else ["writer1", "reader2"]
    if defect == "room":
        nodes.fill = dict(nodes.fill, enospc=False)
    elif defect == "less":
        nodes.fill = dict(nodes.fill, bytes=-1)
    elif defect == "silent":
        nodes.fill = None
    elif defect == "restarted":     # a node that starts again has a new and empty disk
        monkeypatch.setattr(drills.time, "sleep", lambda seconds: nodes.pads.clear())
    elif defect == "stuck":
        nodes.stuck = True
    with pytest.raises(drills.DrillError, match=said):
        fleet._fill_disk(names, hold=7)
    assert events == []
    filled = [call for call in nodes.calls if call[4] == drills._FILL]
    emptied = [call for call in nodes.calls if call[4] == drills._EMPTY]
    if defect in ("no size", "one size", "stranger"):
        assert nodes.calls == []        # nothing is done to a node when one cannot be filled
    else:
        # Whatever was written is deleted, on every node of the drill.
        assert [call[1] for call in emptied] == ["tgd-x-writer1", "tgd-x-reader2"]
        assert len(filled) == (2 if defect in ("restarted", "stuck") else 1)
        assert nodes.pads == {} or defect == "stuck"


def test_a_disk_its_node_had_filled_already_is_full_with_nothing_more(tmp_path, monkeypatch):
    fleet, nodes, events, slept = node_fleet(tmp_path, monkeypatch, reader_cache_size="512m")
    nodes.fill = {"enospc": True, "bytes": 0, "free": 0, "size": 512 << 20, "before": 0}
    fleet._fill_disk(["reader2"], hold=7)
    proof = events[0][1]["proof"]
    assert proof["nodes"]["reader2"] == {
        "folder": "/var/lib/trailgrep/cache", "enospc": True, "bytes": 0, "size": 512 << 20,
        "free_before": 0, "free_when_full": 0, "held": 0, "gone": True, "free_after": 1 << 30}
    assert slept == [7] and drills._proved("fill_disk", proof, {"hold": 7}, ["reader2"])


def test_the_scripts_that_fill_a_disk_and_give_it_back_and_read_the_kernel(tmp_path):
    for script in (drills._FILL, drills._EMPTY, drills._CGROUP):
        compile(script, "<node>", "exec")

    def said(script, *words):
        done = subprocess.run([sys.executable, "-c", script] + list(words),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return done.returncode, (json.loads(done.stdout) if done.stdout.strip() else None)

    # A disk with room for two megabytes, three blocks and a little: after that a
    # write finds no room, as the kernel says it (a short write, then the error).
    room = (2 << 20) + 3 * 4096 + 100
    short = ("import errno,os\n"
             "real,left=os.write,[%d]\n"
             "def write(fd,data):\n"
             "    if not left[0]: raise OSError(%s,'no room')\n"
             "    took=real(fd,data[:left[0]])\n"
             "    left[0]-=took\n"
             "    return took\n"
             "os.write=write\n")
    code, found = said(short % (room, "errno.ENOSPC") + drills._FILL, str(tmp_path), drills.PAD)
    assert code == 0 and found["enospc"] is True and found["bytes"] == room
    assert found["before"] > 0 and set(found) == {"enospc", "bytes", "free", "size", "before"}
    assert os.path.getsize(tmp_path / drills.PAD) == room and found["size"] > 0
    assert oct(os.stat(tmp_path / drills.PAD).st_mode & 0o777) == "0o600"
    # Deleted, it says how large it still was; deleted again, that it was not there.
    code, found = said(drills._EMPTY, str(tmp_path), drills.PAD)
    assert code == 0 and (found["held"], found["gone"]) == (room, True) and found["free"] > 0
    assert not (tmp_path / drills.PAD).exists()
    assert said(drills._EMPTY, str(tmp_path), drills.PAD)[1]["held"] is None
    # Another failure of the disk is not a full disk: the script ends with it.
    code, found = said(short % (4096, "errno.EIO") + drills._FILL, str(tmp_path), drills.PAD)
    assert code != 0 and found is None
    said(drills._EMPTY, str(tmp_path), drills.PAD)
    # Where there is no such kernel there is no limit to read, and that is said.
    code, found = said(drills._CGROUP)
    assert code == 0 and set(found) == {"limit", "used", "events"}
    assert isinstance(found["events"], dict)


def test_a_squeeze_leaves_a_node_little_memory_and_gives_back_what_the_run_gave(tmp_path,
                                                                              monkeypatch):
    fleet, nodes, events, slept = node_fleet(tmp_path, monkeypatch,
                                             memory={"writer1": "3g", "reader2": "5g"})
    fleet._squeeze(["writer1", "reader2"], hold=0, memory="512m")
    updates = [call for call in nodes.calls if call[0] == "update"]
    assert updates == [
        ("update", "--memory", "512m", "--memory-swap", "512m", "tgd-x-writer1"),
        ("update", "--memory", "512m", "--memory-swap", "512m", "tgd-x-reader2"),
        ("update", "--memory-swap", "3g", "--memory", "3g", "tgd-x-writer1"),
        ("update", "--memory-swap", "5g", "--memory", "5g", "tgd-x-reader2")]
    assert nodes.memory == {"writer1": 3 << 30, "reader2": 5 << 30}
    ((action, said),) = events
    assert (action, said["kind"], said["targets"]) == ("shortage", "squeeze",
                                                       ["writer1", "reader2"])
    assert said["proof"]["nodes"]["writer1"] == {
        "limit_bytes": 512 << 20, "kernel_limit": 512 << 20, "restored_bytes": 3 << 30,
        "used_before": 300 << 20, "used_at_start": 300 << 20, "used_at_end": 300 << 20,
        "times_at_the_limit": 0, "oom_killed": False, "restarts": 0, "left": []}
    assert said["proof"]["nodes"]["reader2"]["restored_bytes"] == 5 << 30
    assert drills._proved("squeeze", said["proof"], {"hold": 0, "memory": "512m"},
                          ["writer1", "reader2"])
    assert not drills._proved("squeeze", said["proof"], {"hold": 0, "memory": "1g"},
                              ["writer1", "reader2"])


@pytest.mark.parametrize("seen", ["events", "state"])
def test_a_node_that_was_killed_while_it_was_squeezed_is_written_down(tmp_path, monkeypatch,
                                                                     seen):
    fleet, nodes, events, _ = node_fleet(tmp_path, monkeypatch, memory={"writer1": "4g"})
    if seen == "events":            # it came back before anyone looked
        nodes.events = "1798619904669624715 oom \n1798619904764733090 die 137"
    else:
        nodes.squeezed_state = "true 137 1 true"
    fleet._squeeze(["writer1"], hold=0 if seen == "events" else 0.05, memory="512m")
    proof = events[0][1]["proof"]["nodes"]["writer1"]
    # Killed for its memory is what a squeeze may come to: it is no failure of the
    # drill, and how often the node ran into its limit is then not known.
    assert proof["oom_killed"] is True and proof["times_at_the_limit"] is None
    assert proof["left"] == ([["oom"], ["die", 137]] if seen == "events" else [])
    assert nodes.memory == {"writer1": 4 << 30}
    looked = [call for call in nodes.calls if call[0] == "events"]
    assert looked and "event=oom" in looked[0] and "container=tgd-x-writer1" in looked[0]
    assert "event=die" in looked[0] and drills._LEFT_FORMAT in looked[0]


@pytest.mark.parametrize("said, left", [
    ("", []),
    ("5 die 1", [["die", 1]]),
    # In the order Docker gives its own times, whatever the order of the lines.
    ("30 die 137\n10 oom \n20 oom \n40 die 0", [["oom"], ["oom"], ["die", 137], ["die", 0]]),
    ("oom", None),                      # no time: not what was asked for
    ("5 die", None),                    # an end without its status
    ("5 die <no value>", None),
    ("5 start 0", None),
    ("Cannot connect to the Docker daemon", None),
])
def test_how_a_node_ended_while_it_was_squeezed_is_read_or_not_known(tmp_path, monkeypatch,
                                                                    said, left):
    fleet, nodes, _, _ = node_fleet(tmp_path, monkeypatch, memory={"writer1": "4g"})
    nodes.events = said
    assert fleet._left("writer1", "1.5") == left


@pytest.mark.parametrize("error", [drills.DrillError("docker events: no"),
                                   subprocess.TimeoutExpired("docker", 10)])
def test_a_docker_that_does_not_say_how_a_node_ended_leaves_it_unknown(tmp_path, monkeypatch,
                                                                      error):
    fleet, _, _, _ = node_fleet(tmp_path, monkeypatch, memory={"writer1": "4g"})

    def refuse(*words, **more):
        raise error
    monkeypatch.setattr(fleet, "docker", refuse)
    assert fleet._left("writer1", "1.5") is None


@pytest.mark.parametrize("defect, said", [
    ("deaf", "memory limit did not change"),
    ("kernel", "the kernel did not take the memory limit"),
    ("down", "memory target was not running"),
    ("more", "writer1 cannot be squeezed to 4g"),
    ("word", "writer1 cannot be squeezed to some"),
    ("stranger", "client1 cannot be squeezed to 512m"),
    ("kept", "memory limit was not given back"),
])
def test_a_squeeze_that_was_not_in_force_is_no_squeeze(tmp_path, monkeypatch, defect, said):
    fleet, nodes, events, _ = node_fleet(tmp_path, monkeypatch, memory={"writer1": "4g"})
    names, memory = ["writer1"], "512m"
    if defect in ("deaf", "kept"):
        setattr(nodes, defect, True)
    elif defect == "kernel":
        nodes.kernel = 4 << 30
    elif defect == "down":
        nodes.state = "false 137 0 false"
    elif defect == "more":
        memory = "4g"
    elif defect == "word":
        memory = "some"
    elif defect == "stranger":
        names = ["client1"]
    with pytest.raises(drills.DrillError, match=said):
        fleet._squeeze(names, hold=0, memory=memory)
    assert events == []
    updates = [call[1:] for call in nodes.calls if call[0] == "update"]
    if defect in ("down", "more", "word", "stranger"):
        assert updates == []            # nothing was taken, so nothing is given back
    else:
        # What the run gave is asked for again, whatever came of the squeeze.
        assert updates[-1] == ("--memory-swap", "4g", "--memory", "4g", "tgd-x-writer1")
        assert nodes.memory["writer1"] == (512 << 20 if defect == "kept" else 4 << 30)


def test_a_share_that_a_drill_took_away_is_given_back_as_the_run_gave_it(tmp_path, monkeypatch):
    fleet, nodes, events, _ = node_fleet(tmp_path, monkeypatch, writer_memory="1g",
                                         writer_cpus=1.5, reader_memory="2g", reader_cpus=3.0)
    del fleet.writers[:]
    writer = fleet.start_writer()
    fleet.start_reader("reader1", 1)
    assert fleet.limits == {"writer1": (1.5, "1g"), "reader1": (3.0, "2g")}
    fleet._starve([writer], hold=0, cpus=0.05)
    fleet._starve(["reader1"], hold=0, cpus=0.1)
    nodes.events = "oom"
    fleet._oom([writer], hold=0)
    fleet._oom(["reader1"], hold=0)
    fleet._squeeze(["reader1"], hold=0, memory="1g")
    assert [call[1:] for call in nodes.calls if call[0] == "update"] == [
        ("--cpus", "0.05", "tgd-x-writer1"), ("--cpus", "1.5", "tgd-x-writer1"),
        ("--cpus", "0.1", "tgd-x-reader1"), ("--cpus", "3", "tgd-x-reader1"),
        ("--memory", "64m", "--memory-swap", "64m", "tgd-x-writer1"),
        ("--memory-swap", "1g", "--memory", "1g", "tgd-x-writer1"),
        ("--memory", "64m", "--memory-swap", "64m", "tgd-x-reader1"),
        ("--memory-swap", "2g", "--memory", "2g", "tgd-x-reader1"),
        ("--memory", "1g", "--memory-swap", "1g", "tgd-x-reader1"),
        ("--memory-swap", "2g", "--memory", "2g", "tgd-x-reader1")]


def test_what_a_drill_asks_the_store_is_sent_once_and_said_in_one_line(tmp_path, capsys):
    control = tmp_path / "store.json"
    try:
        server = s3_standin.serve(str(tmp_path / "bucket"), 0, control=str(control))
    except PermissionError as err:
        pytest.skip("a port on 127.0.0.1 cannot be bound here (%s)" % (err,))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    endpoint = "http://127.0.0.1:%d" % server.server_address[1]

    def asked(*words):
        assert drills.main(["store", "--endpoint", endpoint] + list(words)) == 0
        (line,) = capsys.readouterr().out.splitlines()
        return json.loads(line)

    def weather(wanted):
        end = time.monotonic() + 10
        while True:
            said = asked("--do", "weather")
            if wanted(said):
                return said
            assert time.monotonic() < end, said
            time.sleep(0.05)

    try:
        assert weather(lambda said: True)["control"] == "absent"
        said = asked("--do", "put", "--key", "drill/probe-1", "--bytes", "1000")
        assert (said["status"], said["bytes"]) == (200, 1000) and "code" not in said
        assert said["seconds"] >= 0
        # The object is in the bucket of the fleet, beside the index and the files.
        assert os.path.getsize(tmp_path / "bucket" / "fleet" / "drill" / "probe-1") == 1000
        said = asked("--do", "get", "--key", "drill/probe-1")
        assert (said["status"], said["bytes"]) == (200, 1000)
        control.write_text('{"full": true}')
        assert weather(lambda said: said["full"] is True)["control"] == "applied"
        said = asked("--do", "put", "--key", "drill/probe-1", "--bytes", "16")
        assert (said["status"], said["code"]) == (507, "XMinioStorageFull")
        assert server.counts["refused"] == 1 == server.seen["full_refused"]   # sent once
        assert asked("--do", "get", "--key", "drill/probe-1")["status"] == 200
        assert asked("--do", "delete", "--key", "drill/probe-1")["status"] == 204
        said = asked("--do", "get", "--key", "drill/probe-1")
        assert (said["status"], said["code"]) == (404, "NoSuchKey")
        control.unlink()
        weather(lambda said: said["control"] == "absent")
        assert asked("--do", "put", "--key", "drill/probe-1", "--bytes", "16")["status"] == 200
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- a run with shortages


PROOFS = {
    "throttle": {"applied": {"latency_ms": 150.0, "mb_per_second": 1.0},
                 "probe_bytes": 1 << 20, "seconds_before": 0.004, "seconds": 1.16,
                 "expected_seconds": 1.15, "requests_slowed": 31, "seconds_waited": 12.5,
                 "restored": True},
    "store_full": {"refused_status": 507, "refused_code": "XMinioStorageFull",
                   "read_status": 200, "restored_status": 200, "writes_refused": 4},
    "fill_disk": {"nodes": {"reader2": {
        "folder": "/var/lib/trailgrep/cache", "enospc": True, "bytes": 500 << 20,
        "size": 512 << 20, "free_before": 500 << 20, "free_when_full": 0,
        "held": 500 << 20, "gone": True, "free_after": 500 << 20}}},
    "squeeze": {"nodes": {"reader1": {
        "limit_bytes": 1 << 30, "kernel_limit": 1 << 30, "restored_bytes": 6 << 30,
        "used_before": 650 << 20, "used_at_start": 700 << 20, "used_at_end": 900 << 20,
        "times_at_the_limit": 4, "oom_killed": False, "restarts": 0, "left": []}}},
}
SIZED = dict(USUAL, reader_cache_size="512m")


def short_run(kind):
    """`a_run` whose drills are those of one kind of the short shortage plan when the
    files are in, each with what it wrote down: the events, the answers, the limits."""
    events, answers = a_run()
    events = [line for line in events if not line["action"].startswith("drill_")]
    _, search = drills.only_kinds(*drills.plan_of("shortage-smoke", 1), kinds=kind)
    for number, (_, target, options) in enumerate(search):
        names = target.split(",")
        proof = json.loads(json.dumps(PROOFS[kind]))
        if "nodes" in proof:
            proof["nodes"] = dict((name, dict(list(proof["nodes"].values())[0]))
                                  for name in names)
        begin = 270 + 12 * number
        events += [
            {"t": begin, "action": "drill_start", "phase": "search", "kind": kind,
             "target": target, "options": options, "targets": names},
            {"t": begin + 9, "action": "shortage", "kind": kind, "targets": names,
             "proof": proof},
            {"t": begin + 10, "action": "drill_end", "phase": "search", "kind": kind,
             "target": target, "error": None, "states": {}}]
    events.sort(key=lambda line: line["t"])
    return events, answers, SIZED if kind == "fill_disk" else None


def short_judged(tmp_path, kind, events, answers, limits, logs=None):
    return judged(tmp_path, events, answers, logs=logs, plan="shortage-smoke", only=kind,
                  limits=limits)


@pytest.mark.parametrize("kind", drills.SHORTAGE_KINDS)
def test_a_run_with_a_shortage_that_was_seen_passes_and_says_what_it_came_to(tmp_path, kind):
    events, answers, limits = short_run(kind)
    report = short_judged(tmp_path, kind, events, answers, limits)
    assert report["passed"] is True and report["hard_failures"] == [] and not report["notes"]
    assert report["plan"] == "shortage-smoke" and report["only"] == kind
    assert [drill["kind"] for drill in report["drills"]] == [kind] * (
        2 if kind == "fill_disk" else 1)
    for drill in report["drills"]:
        assert drill["error"] is None and drill["ok"] > 0
        assert set(drill["shortage"]) == set(PROOFS[kind])
    summary = report["summary"]
    assert ("limits" in summary) == (kind == "fill_disk")
    assert summary.get("limits") == limits
    assert summary["shortage"] == {
        "requests_the_store_slowed": 31 if kind == "throttle" else 0,
        "seconds_they_waited": 12.5 if kind == "throttle" else 0.0,
        "writes_a_full_store_refused": 4 if kind == "store_full" else 0,
        "bytes_that_filled_a_disk": {"reader1": 500 << 20, "reader2": 1000 << 20,
                                     "reader3": 500 << 20} if kind == "fill_disk" else {},
        "squeezed": [{"node": "reader1", "phase": "search", "limit_bytes": 1 << 30,
                      "used_before": 650 << 20,
                      "used_at_start": 700 << 20, "used_at_end": 900 << 20,
                      "times_at_the_limit": 4, "oom_killed": False, "restarts": 0,
                      "left": []}]
        if kind == "squeeze" else [],
        "killed_for_memory_while_squeezed": []}


def test_a_run_without_shortages_says_nothing_of_them(tmp_path):
    report = judged(tmp_path, *a_run())
    assert report["passed"] is True
    assert "limits" not in report["summary"] and "shortage" not in report["summary"]
    assert all("shortage" not in drill for drill in report["drills"])
    assert sorted(report["summary"]) == sorted([
        "writer_error_reports", "merge_kills", "node_samples", "paired_recovery",
        "ingest_seconds", "drills_skipped", "seconds_until_every_client_saw_every_event",
        "answers", "while_ingesting", "search_quiet", "audits", "writers_at_the_stop",
        "restarts", "tracebacks_in_logs", "most_memory_bytes"])


def test_a_node_killed_for_its_memory_while_squeezed_is_a_note_and_no_failure(tmp_path):
    events, answers, limits = short_run("squeeze")
    for line in events:
        if line["action"] == "shortage":
            line["proof"]["nodes"]["reader1"].update(oom_killed=True, restarts=1,
                                                     times_at_the_limit=None)
    report = short_judged(tmp_path, "squeeze", events, answers, limits)
    assert report["passed"] is True
    assert report["notes"] == ["reader1 was killed for its memory while it was squeezed to 1g"]
    assert report["summary"]["shortage"]["killed_for_memory_while_squeezed"] == ["reader1"]
    assert report["summary"]["shortage"]["squeezed"][0]["restarts"] == 1


KILL_FOR_MEMORY = [["oom"], ["die", 137]]


def a_watched_squeeze(killed, restarts, at_the_end, left="kills"):
    """A run that watches its nodes and squeezes reader1 once: whether the squeeze wrote
    down that the node was killed for its memory, how often it says Docker restarted
    the node meanwhile, how many restarts Docker counts for it when the run is over,
    and what Docker saw the node end with meanwhile (`left`): as it comes, a kill for
    memory for every restart of a node that was killed; "none": the squeeze did not
    write it down, as one of before 30 Dec."""
    events, answers, limits = short_run("squeeze")
    if left == "kills":
        left = KILL_FOR_MEMORY * restarts if killed and type(restarts) is int else []
    seen = {name: dict(up=True, ready=True) for name in ("writer1", "reader1")}
    writer = dict(running=False, exit=0, restarts=0, oom_killed=False)
    for line in events:
        if line["action"] == "writers_stopped":
            line["states"] = {"writer1": dict(writer)}
        elif line["action"] == "stopped":
            line["states"] = {"writer1": dict(writer), "reader1": _healthy(at_the_end),
                              "store": _healthy(0)}
        elif line["action"] == "drill_end":
            line.update(states={"reader1": _healthy(restarts)},
                        recovered={"reader1": dict(up=True, ready=True)})
        elif line["action"] == "shortage":
            line["proof"]["nodes"]["reader1"].update(oom_killed=killed, restarts=restarts,
                                                     times_at_the_limit=None, left=left)
            if left == "none":
                del line["proof"]["nodes"]["reader1"]["left"]
    events += [dict(t=t, action="node_sample", rc=0, nodes=json.loads(json.dumps(seen)))
               for t in (105, 205, 285, 305)]
    events.sort(key=lambda line: line["t"])
    return events, answers, limits


def watched_squeeze_judged(tmp_path, killed, restarts, at_the_end, left="kills"):
    events, answers, limits = a_watched_squeeze(killed, restarts, at_the_end, left)
    return judged(tmp_path, events, answers, plan="shortage-smoke", only="squeeze",
                  limits=limits, monitor=True)


RESTARTED = "unexpected restart count for reader1"


def test_the_restarts_of_a_node_killed_while_squeezed_do_not_count_against_it(tmp_path):
    # A reader whose cache is in memory, squeezed to less than the cache holds, is
    # killed over and over until the drill gives the memory back: four times in a
    # round of 24 GB. The drill wrote each restart down, and the run is not failed
    # for what the drill did.
    report = watched_squeeze_judged(tmp_path, True, 4, 4)
    assert report["hard_failures"] == [] and report["passed"] is True
    assert report["notes"] == ["reader1 was killed for its memory while it was squeezed to 1g"]
    assert report["summary"]["shortage"]["squeezed"][0]["restarts"] == 4


def test_a_node_may_restart_three_times_of_its_own_beside_those_of_a_squeeze(tmp_path):
    assert watched_squeeze_judged(tmp_path / "a", True, 4, 7)["passed"] is True
    report = watched_squeeze_judged(tmp_path / "b", True, 4, 8)
    assert report["passed"] is False and report["hard_failures"] == [RESTARTED]


@pytest.mark.parametrize("killed, restarts, at_the_end", [
    (False, 0, 4),      # no squeeze explains them
    (False, 4, 4),      # restarted while it was squeezed, and not for its memory
    (True, 5, 4),       # the drill wrote down more restarts than Docker counted
    (True, True, 4),    # not a count
    (True, None, 4)])
def test_restarts_that_no_kill_for_memory_explains_fail_the_run(tmp_path, killed, restarts,
                                                                at_the_end):
    report = watched_squeeze_judged(tmp_path, killed, restarts, at_the_end)
    assert report["passed"] is False and RESTARTED in report["hard_failures"]


def left_alone(status):
    return "reader1 left with status %d while it was squeezed, and not for its memory" % status


@pytest.mark.parametrize("left, said", [
    # Three kills for memory and a crash of the node's own between them: until the
    # review of 30 Dec the one kill that was seen let all four restarts off.
    (KILL_FOR_MEMORY * 2 + [["die", 139]] + KILL_FOR_MEMORY, [left_alone(139)]),
    # It left by itself after one of its processes was killed for memory.
    (KILL_FOR_MEMORY * 3 + [["oom"], ["die", 1]], [left_alone(1)]),
    # A kill that the kernel did not say was for memory is someone else's.
    (KILL_FOR_MEMORY * 3 + [["die", 137]], [left_alone(137)]),
    # One word of the kernel explains one end, and not the next.
    ([["oom"], ["die", 137], ["die", 137]] + KILL_FOR_MEMORY * 2, [left_alone(137)]),
])
def test_a_node_that_left_for_another_reason_while_squeezed_fails_the_run(tmp_path, left,
                                                                          said):
    report = watched_squeeze_judged(tmp_path, True, 4, 4, left)
    # Three of the four restarts are the kills for memory; the fourth is the node's.
    assert report["passed"] is False and report["hard_failures"] == said
    assert report["summary"]["shortage"]["squeezed"][0]["left"] == left


def test_only_the_kills_for_memory_are_let_off_and_no_restart_more(tmp_path):
    # Seven restarts while it was squeezed, three of them kills for memory: with the
    # three of its own that a node may have, one is left over.
    left = KILL_FOR_MEMORY * 3 + [["die", 1]] * 4
    report = watched_squeeze_judged(tmp_path, True, 7, 7, left)
    assert report["hard_failures"] == [left_alone(1)] * 4 + [RESTARTED]


@pytest.mark.parametrize("left", ["none", None, "oom", [["oom"], ["die"]], [["die", "137"]],
                                  [["oom"], ["die", True]], {"oom": 1}])
def test_a_squeeze_that_does_not_say_how_its_node_ended_lets_no_restart_off(tmp_path, left):
    # As the squeezes of every run before 30 Dec: what they wrote down cannot show
    # that each restart was a kill for memory.
    report = watched_squeeze_judged(tmp_path, True, 4, 4, left)
    assert report["passed"] is False and report["hard_failures"] == [RESTARTED]
    assert watched_squeeze_judged(tmp_path / "few", True, 3, 3, left)["passed"] is True


@pytest.mark.parametrize("left, killed, alone", [
    ([], 0, []),
    (KILL_FOR_MEMORY, 1, []),
    ([["oom"], ["oom"], ["die", 137]], 1, []),          # two processes, then the first one
    ([["oom"]], 0, []),                                 # a process of the node, and it lived
    ([["die", 0]], 0, [0]),
    ([["oom"], ["die", 137], ["oom"], ["die", 143]], 1, [143]),
    (None, 0, []), ("oom", 0, []), ([["start"]], 0, []), ([["oom"], ["die", 137.0]], 0, []),
])
def test_which_ends_of_a_squeezed_node_a_kill_for_memory_explains(left, killed, alone):
    assert drills._memory_exits(left) == (killed, alone)


def proof_of(events, number=0):
    return [line for line in events if line["action"] == "shortage"][number]


def lacking(events):
    del events[events.index(proof_of(events))]


SPOILED = [
    ("squeeze", lacking, "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events).update(t=281),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events).update(t=269),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events).update(targets=["reader2"]),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events).update(kind="throttle"),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events).update(proof="it was tight"),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: events.append(dict(proof_of(events))),
     "no proof of the shortage squeeze on reader1"),
    ("squeeze", lambda events: proof_of(events)["proof"]["nodes"]["reader1"].update(
        limit_bytes=2 << 30), "the shortage squeeze on reader1 was not what the plan asked"),
    ("squeeze", lambda events: proof_of(events)["proof"]["nodes"]["reader1"].update(
        kernel_limit=6 << 30), "the shortage squeeze on reader1 was not what the plan asked"),
    ("squeeze", lambda events: proof_of(events)["proof"]["nodes"]["reader1"].update(
        restored_bytes=1 << 30), "the shortage squeeze on reader1 was not what the plan asked"),
    ("squeeze", lambda events: proof_of(events)["proof"]["nodes"]["reader1"].pop("oom_killed"),
     "the shortage squeeze on reader1 was not what the plan asked"),
    ("squeeze", lambda events: proof_of(events)["proof"].update(nodes={}),
     "the shortage squeeze on reader1 was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"].update(seconds=0.5),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"].update(seconds_before=2.0),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"]["applied"].update(mb_per_second=4.0),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"]["applied"].update(mb_per_second=0.0),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"]["applied"].update(latency_ms=50.0),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"].update(restored=False),
     "the shortage throttle on store was not what the plan asked"),
    ("throttle", lambda events: proof_of(events)["proof"].update(probe_bytes="many"),
     "the shortage throttle on store was not what the plan asked"),
    ("store_full", lambda events: proof_of(events)["proof"].update(refused_status=200),
     "the shortage store_full on store was not what the plan asked"),
    ("store_full", lambda events: proof_of(events)["proof"].update(read_status=404),
     "the shortage store_full on store was not what the plan asked"),
    ("store_full", lambda events: proof_of(events)["proof"].update(restored_status=507),
     "the shortage store_full on store was not what the plan asked"),
    ("store_full", lambda events: proof_of(events)["proof"].update(writes_refused=-1),
     "the shortage store_full on store was not what the plan asked"),
    ("fill_disk", lambda events: proof_of(events)["proof"]["nodes"]["reader2"].update(
        enospc=False), "the shortage fill_disk on reader2 was not what the plan asked"),
    ("fill_disk", lambda events: proof_of(events)["proof"]["nodes"]["reader2"].update(
        held=None), "the shortage fill_disk on reader2 was not what the plan asked"),
    ("fill_disk", lambda events: proof_of(events)["proof"]["nodes"]["reader2"].update(
        gone=False), "the shortage fill_disk on reader2 was not what the plan asked"),
    ("fill_disk", lambda events: proof_of(events, 1)["proof"]["nodes"].pop("reader3"),
     "the shortage fill_disk on reader1,reader2,reader3 was not what the plan asked"),
    ("fill_disk", lambda events: change_in(events, "drill_end", error="DrillError"),
     "the drill fill_disk on reader2 could not be done as planned: DrillError"),
]


def change_in(events, action, **fields):
    for line in events:
        if line["action"] == action:
            line.update(fields)


@pytest.mark.parametrize("kind, spoil, said", SPOILED)
def test_a_shortage_that_is_not_written_down_as_planned_fails_the_run(tmp_path, kind, spoil,
                                                                    said):
    events, answers, limits = short_run(kind)
    spoil(events)
    report = short_judged(tmp_path, kind, events, answers, limits)
    assert report["passed"] is False
    assert any(failure.startswith(said) for failure in report["hard_failures"]), \
        report["hard_failures"]
    # What was not seen is not counted as a shortage of the run.
    if "no proof" in said or "squeeze" in said:
        assert report["summary"]["shortage"]["squeezed"] == []


@pytest.mark.parametrize("kind, limits", [
    ("fill_disk", None),                                    # a disk without a size
    ("fill_disk", dict(USUAL, writer_tmp_size="1g")),       # the size of another disk
    ("squeeze", dict(USUAL, reader_memory="1g")),           # no more than the squeeze left
    ("squeeze", {"reader_memory": "6g"}),                   # not all of the limits
    ("squeeze", dict(USUAL, reader_memory="lots")),
    ("squeeze", dict(USUAL, reader_cpus="4")),
    ("squeeze", dict(USUAL, another=1)),
    ("squeeze", ["6g"]),
])
def test_a_plan_that_does_not_fit_the_limits_of_its_run_fails_it(tmp_path, kind, limits):
    events, answers, _ = short_run(kind)
    report = short_judged(tmp_path, kind, events, answers, limits)
    assert report["passed"] is False
    assert "the plan does not fit the limits of the run" in report["hard_failures"]


def test_the_limits_of_a_run_cannot_be_changed_after_it(tmp_path):
    events, answers, limits = short_run("fill_disk")
    assert short_judged(tmp_path, "fill_disk", events, answers, limits)["passed"] is True
    path = tmp_path / "run" / "plan.json"
    plan = json.loads(path.read_text())
    plan["limits"]["reader_cache_size"] = "64g"
    path.write_text(json.dumps(plan))
    report = drills.judge(str(tmp_path / "run"), MANIFEST)
    assert report["passed"] is False
    assert "capture or revision has changed" in report["hard_failures"]


@pytest.mark.parametrize("kind", drills.SHORTAGE_KINDS)
def test_what_fails_any_run_fails_a_run_with_shortages(tmp_path, kind):
    """Nothing is asked less of a run because something was scarce in it."""
    events, answers, limits = short_run(kind)
    # A search that failed while the shortage held.
    failed = [dict(record, error="EngineError: 507 XMinioStorageFull") if record["at"] == 272
              else record for record in answers]
    report = short_judged(tmp_path / "search", kind, events, failed, limits)
    assert not report["passed"]
    assert any(said.startswith("1 searches failed") for said in report["hard_failures"])
    # A count above the truth.
    wrong = [dict(record, n=101) if record["at"] == 276 else record for record in answers]
    report = short_judged(tmp_path / "count", kind, events, wrong, limits)
    assert any(said.startswith("1 answers were wrong") for said in report["hard_failures"])
    # An event that is missing, or there twice, in the index.
    lost = [dict(line, missing=1, rc=1) if line.get("label") == "after_sweep" else line
            for line in events]
    report = short_judged(tmp_path / "audit", kind, lost, answers, limits)
    assert not report["passed"] and any("audit" in said for said in report["hard_failures"])
    twice = [dict(line, extra=1, rc=1) if line.get("label") == "after_merge" else line
             for line in events]
    assert not short_judged(tmp_path / "twice", kind, twice, answers, limits)["passed"]
    # A writer that said it failed, and a node that left a traceback.
    report = short_judged(tmp_path / "writer", kind, events, answers, limits,
                          logs={"writer1.log": '{"ok": true, "errors": ["ValueError: 507"]}'})
    assert "writer reported one or more errors" in report["hard_failures"]
    report = short_judged(tmp_path / "trace", kind, events, answers, limits,
                          logs={"reader1.log": "Traceback (most recent call last):\n"})
    assert "tracebacks in container logs" in report["hard_failures"]
    # A drill of the plan that was not played, and one that was played twice.
    fewer = [line for line in events if not (line["action"].startswith("drill_")
                                             or line["action"] == "shortage")]
    report = short_judged(tmp_path / "fewer", kind, fewer, answers, limits)
    assert "missing or unexpected planned drills" in report["hard_failures"]
    # No answer while the shortage held.
    silent = [record for record in answers if not 270 <= record["at"] <= 300]
    report = short_judged(tmp_path / "silent", kind, events, silent, limits)
    assert any("could not be done as planned" in said for said in report["hard_failures"])


def test_a_shortage_that_could_not_be_made_says_why_and_no_other_drill_does(tmp_path,
                                                                           monkeypatch):
    fleet, nodes, events, _ = node_fleet(tmp_path, monkeypatch, memory={"writer1": "4g"})
    fleet.drill("ingest", "fill_disk", "writer1", {"hold": 1})
    end = events[-1][1]
    assert (events[-1][0], end["error"]) == ("drill_end", "DrillError")
    assert end["reason"] == "writer1 has no disk with a size to fill"
    # What Docker said can name folders of this machine: it is not written down.
    real = nodes.__call__

    def refusing(*words, **more):
        if words[0] == "update":
            raise drills.DrillError("docker update --memory 512m: no such folder /srv/mine")
        return real(*words, **more)

    monkeypatch.setattr(fleet, "docker", refusing)
    fleet.drill("ingest", "squeeze", "writer1", {"hold": 0, "memory": "512m"})
    end = events[-1][1]
    assert end["error"] == "DrillError" and "reason" not in end
    # A drill that was there before says what it always said, and no more.
    monkeypatch.setattr(fleet, "docker", nodes)
    nodes.state = "false 0 0 false"
    fleet.drill("ingest", "oom", "writer1", {"hold": 0})
    end = events[-1][1]
    assert sorted(end) == ["error", "kind", "phase", "recovered", "states", "target"]
    assert end["error"] == "DrillError"


def test_why_a_shortage_could_not_be_made_is_in_the_report(tmp_path):
    events, answers, limits = short_run("fill_disk")
    change_in(events, "drill_end", error="DrillError",
              reason="the disk of reader2 was not seen to be full")
    report = short_judged(tmp_path / "said", "fill_disk", events, answers, limits)
    assert report["passed"] is False
    assert ("the drill fill_disk on reader2 could not be done as planned: DrillError "
            "(the disk of reader2 was not seen to be full)") in report["hard_failures"]
    assert report["drills"][0]["reason"] == "the disk of reader2 was not seen to be full"
    # Only what a shortage drill said of itself is taken for a reason.
    events, answers = a_run()
    for line in events:
        if line["action"] == "drill_end":
            line.update(error="DrillError", reason="something a drill never says")
            break
    report = judged(tmp_path / "plain", events, answers)
    assert not report["passed"] and all("reason" not in drill for drill in report["drills"])
    assert not any("something a drill never says" in said for said in report["hard_failures"])
