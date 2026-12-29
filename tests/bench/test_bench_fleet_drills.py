"""The parts of the failure-drill harness that need no container: what an index of a
set of files has to hold, the plans, what an answer of a client is taken for, what a run
is judged to be, and the words a container of the fleet is started with."""

import argparse
import gzip
import json
import os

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


def judged(tmp_path, events, answers, logs=None):
    out = tmp_path / "run"
    (out / "logs").mkdir(parents=True)
    (out / "events.jsonl").write_text("".join(json.dumps(line) + "\n" for line in events))
    ingest, search = drills.only_kinds(*drills.plan_of("smoke", 1), kinds="kill")
    plan = dict(plan="smoke", seed=1, only="kill", writers=1, readers=1, monitor=False,
                phases=["search", "merge", "sweep"], ingest=ingest, search=search,
                merge_kills=[], commit="a" * 40)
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
