"""A backfill on several workers: every file is indexed exactly once, bad records are
counted, the estimate is shown first, the backfill is `done` only after the engine has
committed, and the record says that this history raised no alerts and what to do."""

import json
import os

import pytest

from connections_conftest import NOW, trail_records, write_trail
from trailgrep.connections import backfill as backfills
from trailgrep.connections import parallel
from trailgrep.engine.fake import FakeEngine
from trailgrep.ingest import DONE


def _load(bucket, files=9, per_file=4):
    """Write `files` CloudTrail files, `per_file` records each. Returns the event ids."""
    ids = []
    for number in range(files):
        records = trail_records(per_file, start_minute=number)
        write_trail(bucket, "20261220T11%02dZ_%02d" % (number, number), records)
        ids.extend(record["eventID"] for record in records)
    return ids


def _connect(api, trail_draft, **more):
    made = api("POST", "/v1/connections", dict(trail_draft, name="Trail", **more))
    assert made.status == 201, made.json_body()
    return made.json_body()


def _ids(engine, index="aws-cloudtrail"):
    return _event_ids(engine.events(index))


def _event_ids(events):
    return sorted(event["eventID"] for event in events)


class CommitRecorder(FakeEngine):
    """A FakeEngine that keeps the `commit` of every request and, like a real engine,
    does not make events searchable at once."""

    commits_immediately = False

    def __init__(self):
        FakeEngine.__init__(self)
        self.commits = []

    def ingest(self, name, events, commit="auto", **more):
        self.commits.append(commit)
        return FakeEngine.ingest(self, name, events, commit=commit, **more)


def test_threads_index_every_file_exactly_once(app, api, svc, bucket, trail_draft, clock):
    ids = _load(bucket, files=12)
    app.config["backfill_workers"] = 3
    made = _connect(api, trail_draft, backfill=True)
    shown = made["backfill"]
    # The estimate is part of the answer that starts the backfill.
    assert shown["estimate"]["objects"] == 12 and shown["estimate"]["estimated_events"] == 48
    assert shown["estimate"]["workers"] == 3 and shown["estimate"]["mode"] == "threads"
    assert shown["estimate"]["cost"]["basis"] == "list price"

    assert svc.tick(clock.advance(10))["backfills"] == 1
    done = api("GET", "/v1/backfills/%s" % shown["id"]).json_body()
    assert done["status"] == "done" and done["searchable"] is True
    progress = done["progress"]
    assert (progress["objects_done"], progress["objects_failed"]) == (12, 0)
    assert progress["events"] == 48 and progress["percent"] == 100
    assert (progress["workers"], progress["mode"]) == (3, "threads")
    assert _ids(app.engine) == sorted(ids)                    # each event once
    rule_id = made["index_rule_id"]
    records = [svc.file_state.get(rule_id, info.key, info.etag)
               for info in svc.clients.object_store(
                   {"type": "local", "path": str(bucket)}).list("AWSLogs/")]
    assert len(records) == 12 and all(item.status == DONE for item in records)
    assert sum(item.events for item in records) == 48

    # A second backfill, and live ingest, find nothing left to read.
    again = api("POST", "/v1/backfills", {"connection_id": made["id"]}).json_body()
    assert again["estimate"]["objects"] == 0
    svc.tick(clock.advance(10))
    svc.tick(clock.advance(60))
    assert len(app.engine.events("aws-cloudtrail")) == 48
    # Usage is billed once per event.
    assert sum(row["amount"] for row in app.usage_log
               if row["metric"] == "events_ingested") == 48


def test_bad_records_are_counted_across_workers(app, api, svc, bucket, clock):
    folder = bucket / "app"
    folder.mkdir()
    for number in range(6):
        lines = [json.dumps({"time": "2026-12-20T11:%02d:00Z" % number, "n": number,
                             "message": "ok"}), "{not json"]
        (folder / ("part-%d.ndjson" % number)).write_text("\n".join(lines) + "\n")
    app.config["backfill_workers"] = 4
    made = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "s3", "name": "App",
        "storage_account": {"type": "local", "path": str(bucket)}, "prefix": "app/",
        "backfill": True}).json_body()
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert done["status"] == "done"
    assert done["progress"]["events"] == 6 and done["progress"]["bad_records"] == 6
    assert "6 record(s) could not be read" in done["progress"]["warning"]
    assert len(app.engine.events(made["index"])) == 6


def test_done_only_after_the_engine_has_committed(app, api, svc, bucket, trail_draft, clock):
    engine = app._engine = CommitRecorder()
    waited = []
    svc.clients.sleep = waited.append
    _load(bucket, files=5)
    app.config["backfill_workers"] = 2
    made = _connect(api, trail_draft, backfill=True)
    assert made["backfill"]["estimate"]["estimated_seconds"] >= 10   # the commit is planned
    statuses = []
    patch = svc.store.patch

    def watching(kind, ident, changes, **more):
        if kind == "backfills" and "status" in changes:
            statuses.append((changes["status"], list(engine.commits), list(waited)))
        return patch(kind, ident, changes, **more)
    svc.store.patch = watching
    svc.tick(clock.advance(10))
    final, commits, waits = statuses[-1]
    assert final == "done"
    # The last request was sent with commit=wait_for, and the commit timeout was waited
    # out, before the backfill was marked done.
    assert commits[-1] == "wait_for" and commits.count("wait_for") == 1
    assert len(waits) == 1 and 10.0 < waits[0] <= 11.0
    assert backfills.commit_timeout(svc) == 10.0
    app.config["commit_timeout_secs"] = 3
    assert backfills.commit_timeout(svc) == 3.0
    assert len(engine.events("aws-cloudtrail")) == 20


def test_an_engine_failure_stops_the_workers_and_a_restart_finishes(app, api, svc, bucket,
                                                                    trail_draft, clock):
    ids = _load(bucket, files=10)
    app.config["backfill_workers"] = 3
    app.engine.down = True
    made = _connect(api, trail_draft, backfill=True, skip_checks=True)
    svc.tick(clock.advance(10))
    failed = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert failed["status"] == "failed" and failed["searchable"] is False
    assert "search engine did not accept" in failed["progress"]["error"]
    assert "start the backfill again" in failed["progress"]["fix"]
    assert app.engine.events("aws-cloudtrail") == []

    app.engine.down = False
    again = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert again.status == 201, again.json_body()
    svc.tick(clock.advance(10))
    assert api("GET", "/v1/backfills/%s" % again.json_body()["id"]).json_body()[
        "status"] == "done"
    assert _ids(app.engine) == sorted(ids)


def test_the_record_says_alerts_were_not_evaluated_and_what_to_do(app, api, svc, bucket,
                                                                  trail_draft, clock):
    _load(bucket, files=2)
    made = _connect(api, trail_draft, backfill={"since": "2026-12-01T00:00:00Z"})
    before = made["backfill"]
    assert before["alerts"] == "not evaluated"
    assert before["alerts_reason"].count(".") == 1 and "no alerts" in before["alerts_reason"]
    assert before["follow_up"]["action"] == "backtest"
    assert before["follow_up"]["body"]["start"] == "2026-12-01T00:00:00Z"
    svc.tick(clock.advance(10))
    after = api("GET", "/v1/backfills/%s" % before["id"]).json_body()
    follow = after["follow_up"]
    assert (follow["method"], follow["path"]) == ("POST", "/v1/rules/{id}/backtest")
    # After the run the range is the event times that were read.
    assert follow["body"] == {"start": "2026-12-20T11:00:00Z", "end": "2026-12-20T11:01:04Z"}
    listed = api("GET", "/v1/backfills").json_body()
    assert listed["total"] == 1 and listed["items"][0]["alerts"] == "not evaluated"


def test_worker_count_comes_from_configuration_and_is_bounded(app, svc, monkeypatch):
    monkeypatch.delenv("TRAILGREP_BACKFILL_WORKERS", raising=False)
    assert parallel.worker_count(svc) == 1                   # a service that was not started
    svc.threaded = True
    assert 1 <= parallel.worker_count(svc) <= parallel.DEFAULT_WORKERS
    svc.threaded = False
    monkeypatch.setenv("TRAILGREP_BACKFILL_WORKERS", "6")
    assert parallel.worker_count(svc) == 6
    app.config["backfill_workers"] = 500
    assert parallel.worker_count(svc) == parallel.MAX_WORKERS
    app.config["backfill_workers"] = 0
    assert parallel.worker_count(svc) == 1
    app.config["backfill_workers"] = "many"
    assert parallel.worker_count(svc) == 1
    # A FakeEngine lives in this process only, so its workers are threads.
    assert parallel.mode_for(svc, {"type": "local", "path": "/x"}, 4) == "threads"
    assert parallel.mode_for(svc, {"type": "local", "path": "/x"}, 1) == "inline"


def test_chunks_keep_small_objects_together_and_large_ones_apart():
    class Info(object):
        def __init__(self, size):
            self.size = size
    tasks = [(Info(size), None) for size in (10, 10, 10, 500, 10, 10)]
    sizes = [[task[0].size for task in chunk]
             for chunk in parallel.chunks(tasks, max_objects=2, max_bytes=100)]
    assert sizes == [[10, 10], [10], [500], [10, 10]]


def test_the_largest_files_are_handed_out_first():
    class Info(object):
        def __init__(self, key, size):
            self.key, self.size = key, size
    tasks = [(Info("a", 10), None), (Info("b", 900), None), (Info("c", 10), None),
             (Info("d", 5000), None), (Info("e", 900), None), (Info("f", 0), None)]
    assert [task[0].key for task in parallel.largest_first(tasks)] == \
        ["d", "b", "e", "a", "c", "f"]              # equal sizes keep their listed order
    # A long listing is ordered a window at a time, so it is never held as a whole.
    assert [task[0].key for task in parallel.largest_first(iter(tasks), window=3)] == \
        ["b", "a", "c", "d", "e", "f"]
    assert list(parallel.largest_first([])) == []
    # With the large files first, each has a worker to itself and the small ones share.
    sizes = [[task[0].size for task in chunk]
             for chunk in parallel.chunks(parallel.largest_first(tasks), 3, 1000)]
    assert sizes == [[5000], [900], [900, 10, 10], [0]]


def test_a_backfill_with_several_workers_starts_with_the_largest_file(
        app, api, svc, bucket, trail_draft, clock, monkeypatch):
    """Compressed files are read whole by one worker each: the large ones go out first,
    so the small ones fill in at the end. One worker reads in the listed order."""
    app.config["backfill_workers"] = 3
    for number, count in enumerate((2, 2, 40, 2, 12, 2)):
        write_trail(bucket, "20261220T11%02dZ_%02d" % (number, number),
                    trail_records(count, start_minute=number))
    made = _connect(api, trail_draft, backfill=True)
    handed = []
    submit = parallel.Crew.submit

    def spy(self, tasks):
        handed.append([task[0].size for task in tasks])
        return submit(self, tasks)

    monkeypatch.setattr(parallel.Crew, "submit", spy)
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert done["status"] == "done" and done["progress"]["events"] == 60
    sizes = [size for chunk in handed for size in chunk]
    # The smallest file may be held back to be sent last and waited for; the others
    # come largest first.
    assert sizes[0] == max(sizes) and sizes[:-1] == sorted(sizes[:-1], reverse=True)


class SpoolEngine(FakeEngine):
    """An engine another process can use: each request is written to a folder. It
    stands in for the HTTP engine, which is also just an address."""

    process_safe = True

    def __init__(self, folder):
        FakeEngine.__init__(self)
        self.folder = str(folder)

    def __reduce__(self):
        return (SpoolEngine, (self.folder,))

    def ingest(self, name, events, commit="auto", **more):
        held = list(events)
        path = os.path.join(self.folder, "%d-%s.json" % (os.getpid(), os.urandom(6).hex()))
        with open(path + ".tmp", "w") as handle:
            json.dump({"index": name, "commit": commit, "pid": os.getpid(),
                       "events": held}, handle)
        os.rename(path + ".tmp", path)
        return {"ingested": len(held), "rejected": 0}

    def requests(self):
        found = []
        for name in sorted(os.listdir(self.folder)):
            with open(os.path.join(self.folder, name)) as handle:
                found.append(json.load(handle))
        return found


def test_worker_processes_index_every_file_exactly_once(app, api, svc, bucket, trail_draft,
                                                        clock, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    engine = app._engine = SpoolEngine(spool)
    detect = app.services["detect"] = __import__("connections_conftest").Detect()
    ids = _load(bucket, files=10, per_file=5)
    app.config["backfill_workers"] = 3
    made = _connect(api, trail_draft, backfill=True)
    assert made["backfill"]["estimate"]["mode"] == "processes"
    try:
        svc.tick(clock.advance(10))
    except PermissionError as err:      # a sandbox that forbids child processes
        pytest.skip("worker processes cannot start here: %s" % (err,))
    done = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    if done["progress"]["mode"] != "processes":
        pytest.skip("worker processes are not available here")
    assert done["status"] == "done", done["progress"]
    assert (done["progress"]["objects_done"], done["progress"]["events"]) == (10, 50)
    requests = engine.requests()
    sent = _event_ids(event for request in requests for event in request["events"])
    assert sent == sorted(ids)                                # each event once
    assert len(set(request["pid"] for request in requests)) >= 2   # more than one process
    # The object that was held back went last, from this process, and was waited for.
    waited = [request for request in requests if request["commit"] == "wait_for"]
    assert len(waited) == 1 and waited[0]["pid"] == os.getpid()
    # Only this process wrote the record of finished files.
    rule_id = made["index_rule_id"]
    store = svc.clients.object_store({"type": "local", "path": str(bucket)})
    assert all(svc.file_state.get(rule_id, info.key, info.etag).status == DONE
               for info in store.list("AWSLogs/"))
    # Events young enough for the stream matcher still reach the detection hook, once.
    assert _event_ids(detect.seen) == sorted(ids) and NOW == 1797768000.0
    assert sum(row["amount"] for row in app.usage_log
               if row["metric"] == "events_ingested") == 50
