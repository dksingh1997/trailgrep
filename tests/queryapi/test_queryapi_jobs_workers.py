"""Query jobs when the store or a worker fails under them.

A job is run by a worker thread, and what the job is (queued, running, done) is a record
in the store. A read of that record that failed once used to end the worker thread: the
exception left its loop. Nothing replaced the thread, so with one worker every later
job stayed `queued` for as long as the process lived, and so did the job whose record
could not be read. A write that failed at the end of a job left it `running` for ever
in the same way.

What holds now:

- Nothing a job does ends its worker. A read or a write of a job's record that fails is
  tried again for a short while (`STORE_PATIENCE_SECONDS`).
- A job whose record cannot be read ends as `failed`. A job that ended while the store
  took no write is written as it ended at the next beat that reaches the store.
- A worker thread that ends all the same is replaced: by itself as its last act, when
  the next job is made, and at the latest at the next beat.

Worker threads and the store are real. The store is made to fail at chosen calls.
"""

import re
import threading
import time

import pytest
from queryapi_testlib import data
from test_queryapi_jobs import TWO_HOURS, gate, read, start  # noqa: F401 - fixtures

from trailgrep.queryapi import jobs as jobs_module
from trailgrep.queryapi.service import QueryApi

#: The name of a job worker's thread, and of nothing else.
WORKER = re.compile(r"^trailgrep-query-job-\d+$")
FINAL = ("done", "failed", "cancelled")


class Faults(object):
    """Stands in front of one method of the store and makes chosen calls of it fail.

    The calls that count are those made from a thread whose name matches `threads`
    (the job workers; None: any thread) and for which `when(*args)` is true (every
    call). Of those, the first `skip` go through, the next `times` fail (None: all the
    rest) and the others go through."""

    def __init__(self, monkeypatch, store, name, times=1, skip=0, error=None, when=None,
                 threads=WORKER):
        self.real = getattr(store, name)
        self.times, self.skip = times, skip
        self.error = error if error is not None else OSError("disk I/O error")
        self.when, self.threads = when, threads
        self.seen = 0      # calls that counted
        self.failed = 0    # calls that were made to fail
        self.off = False
        self._lock = threading.Lock()
        monkeypatch.setattr(store, name, self)

    def __call__(self, *args, **kwargs):
        named = threading.current_thread().name
        counts = not self.off and (self.threads is None or bool(self.threads.match(named))) \
            and (self.when is None or self.when(*args, **kwargs))
        if counts:
            with self._lock:
                self.seen += 1
                fail = self.seen > self.skip and (
                    self.times is None or self.failed < self.times)
                if fail:
                    self.failed += 1
            if fail:
                raise self.error
        return self.real(*args, **kwargs)


def is_job(kind, *rest, **named):
    return kind == jobs_module.KIND


@pytest.fixture
def faults(monkeypatch, app):
    """`faults("find", times=1)`: make calls of `app.store.find` fail (see `Faults`)."""
    def make(name, **options):
        options.setdefault("when", is_job)
        return Faults(monkeypatch, app.store, name, **options)
    return make


@pytest.fixture
def one(app):
    """The query service with one job worker: "the only worker"."""
    made = QueryApi(app, workers=1)
    app.services["queryapi"] = made
    return made.jobs


@pytest.fixture
def quick(monkeypatch):
    """No waiting between two tries of the store, so a test of the tries is not slow."""
    monkeypatch.setattr(jobs_module, "STORE_PATIENCE_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(jobs_module, "STORE_FIRST_PAUSE_SECONDS", 0.01, raising=False)


def stored(app, job_id):
    return app.store.find(jobs_module.KIND, job_id).body


def settled(app, manager, job_ids, seconds=5.0):
    """Wait, with a deadline, until the store says each job has ended. Returns the
    status of each as the store has it then."""
    deadline = time.monotonic() + seconds
    while True:
        found = [stored(app, job_id)["status"] for job_id in job_ids]
        if all(status in FINAL for status in found) or time.monotonic() >= deadline:
            return found
        time.sleep(0.01)


def workers_alive(manager):
    return [thread for thread in manager._threads if thread.is_alive()]


# --------------------------------------------------------------------------- the report


def test_one_failed_read_of_a_job_record_does_not_end_the_only_worker(api, app, one, faults, quick):
    """The reported shape: one worker, one read of a job's record that fails, then two
    more jobs. All three run."""
    broken = faults("find", times=1)
    first, _ = start(api)
    assert one.wait(first["job_id"], 5)
    assert broken.failed == 1
    second, _ = start(api, {"query": "_index=prod alice", "start": "-2h", "end": "now"})
    third, _ = start(api, {"query": "_index=prod | stats count() as n"})
    ids = [first["job_id"], second["job_id"], third["job_id"]]
    assert settled(app, one, ids) == ["done", "done", "done"]
    assert read(api, first["job_id"])["result"]["events"]
    assert read(api, third["job_id"])["result"]["rows"] == [[120]]
    assert one.stats() == {"active": 0, "holding": 3, "bytes": one.stats()["bytes"]}
    assert len(workers_alive(one)) == 1


def test_a_read_that_fails_several_times_and_then_answers_costs_no_job(api, app, one, faults,
                                                                      quick):
    broken = faults("find", times=3)
    ids = [start(api)[0]["job_id"] for _ in range(3)]
    assert settled(app, one, ids) == ["done", "done", "done"]
    assert broken.failed == 3
    found = one.health()
    assert found["store_errors"] == 3 and found["worker_errors"] == 0
    assert found["workers"] == 1 and found["workers_replaced"] == 0
    assert found["unsettled"] == 0


def test_a_job_whose_record_cannot_be_read_fails_and_the_next_ones_run(api, app, one, faults,
                                                                       quick):
    """The read fails for as long as the worker tries. That is the end of that one job,
    and it says so; the worker is the same thread before and after."""
    broken = faults("find", times=None)
    first, _ = start(api)
    worker = list(one._threads)
    assert one.wait(first["job_id"], 5)
    broken.off = True
    second, _ = start(api)
    third, _ = start(api, {"query": "_index=prod | stats count() as n"})
    ids = [first["job_id"], second["job_id"], third["job_id"]]
    assert settled(app, one, ids) == ["failed", "done", "done"]
    shown = read(api, first["job_id"])
    assert shown["status"] == "failed" and shown["result"] is None
    assert shown["error"]["code"] == "internal_error"
    assert "could not read the record of this job" in shown["error"]["message"]
    assert shown["finished_at"] is not None and shown["expires_at"] is not None
    assert one._threads == worker and worker[0].is_alive()
    found = one.health()
    assert found["store_errors"] >= 2 and found["workers_replaced"] == 0
    assert any("its record could not be read" in line for line in app.logs)
    assert all("disk I/O error" not in line for line in app.logs), "no text of an error"
    assert one.stats() == {"active": 0, "holding": 2, "bytes": one.stats()["bytes"]}


# ------------------------------------------------- every call a worker makes of the store


def writes(name, job_id=None):
    """`when` for `faults("mutate", ...)`: the writes of one kind to a job's record,
    by the name of the change: `begin` (the job runs), `advance` (its progress),
    `change` (how it ended) and `alive` (the beat)."""
    def chosen(kind, found, change, *rest, **named):
        return kind == jobs_module.KIND and change.__name__ == name \
            and job_id in (None, found)
    return chosen


def test_a_store_that_takes_nothing_from_the_worker_leaves_no_job_queued(api, app, one, faults,
                                                                        quick):
    """Neither a read nor a write of the worker goes through. The job is shown as
    failed at once, and the record says so at the next beat that reaches the store."""
    faults("find", times=None)
    faults("mutate", times=None)
    job, _ = start(api)
    job_id = job["job_id"]
    assert one.wait(job_id, 5)
    assert stored(app, job_id)["status"] == "queued", "no write went through"
    shown = read(api, job_id)
    assert shown["status"] == "failed" and shown["error"]["code"] == "internal_error"
    assert one.health()["unsettled"] == 1
    assert one.stats() == {"active": 0, "holding": 0, "bytes": 0}

    one.beat()                                     # this thread's writes go through
    body = stored(app, job_id)
    assert body["status"] == "failed" and body["error"] == jobs_module.RECORD_UNREAD
    assert body["finished_at"] is not None and body["expires_at"] is not None
    assert one.health()["unsettled"] == 0
    assert len(workers_alive(one)) == 1


@pytest.mark.parametrize("query", [TWO_HOURS, {"query": "_index=prod | stats count() as n"}])
def test_a_job_that_ended_while_the_store_took_no_write_is_written_at_the_next_beat(
        api, app, one, faults, quick, query):
    """The write that says the job is done fails for as long as the worker tries. The
    job used to stay `running` for ever. Its rows are kept and can be read, and the
    next beat writes that it is done."""
    faults("mutate", times=None, when=writes("change"))
    job, _ = start(api, query)
    job_id = job["job_id"]
    assert one.wait(job_id, 5)
    assert stored(app, job_id)["status"] == "running"
    shown = read(api, job_id)
    assert shown["status"] == "running"
    assert shown["result"]["events"] or shown["result"]["rows"] == [[120]]
    assert one.stats()["active"] == 0, "it no longer counts against the caller's limit"

    one.beat()
    body = stored(app, job_id)
    assert body["status"] == "done" and body["error"] is None and body["progress"] == 1.0
    assert body["started_at"] is not None and body["finished_at"] is not None
    assert body["expires_at"] is not None
    done = read(api, job_id)
    assert done["status"] == "done"
    assert done["result"]["events"] or done["result"]["rows"] == [[120]]
    assert one.health()["unsettled"] == 0
    assert any("that it ended as done could not be written yet" in line for line in app.logs)


def test_a_last_write_that_fails_twice_and_then_goes_through_needs_no_beat(api, app, one,
                                                                          faults, quick):
    broken = faults("mutate", times=2, when=writes("change"))
    job, _ = start(api)
    assert settled(app, one, [job["job_id"]]) == ["done"]
    assert broken.failed == 2
    assert one.health()["unsettled"] == 0 and one.health()["store_errors"] == 2
    assert read(api, job["job_id"])["total_rows"] == 120


@pytest.mark.parametrize("query", [TWO_HOURS, {"query": "_index=prod | stats count() as n"}])
def test_a_job_runs_when_the_write_that_says_it_runs_fails(api, app, one, faults, quick, query):
    """It used to end the worker. The job runs, and its record says when it began."""
    broken = faults("mutate", times=None, when=writes("begin"))
    job, _ = start(api, query)
    assert settled(app, one, [job["job_id"]]) == ["done"]
    assert broken.failed >= 1
    body = stored(app, job["job_id"])
    assert body["started_at"] is not None and body["finished_at"] is not None
    assert len(workers_alive(one)) == 1


def test_progress_that_cannot_be_written_does_not_fail_the_job(api, app, one, faults, quick):
    broken = faults("mutate", times=None, when=writes("advance"))
    job, _ = start(api)
    assert settled(app, one, [job["job_id"]]) == ["done"]
    assert broken.failed >= 2
    done = read(api, job["job_id"], "?limit=1000")
    assert done["total_rows"] == 120 and len(done["result"]["events"]) == 120
    assert one.health()["store_errors"] == broken.failed


@pytest.mark.parametrize("raised", [SystemExit, KeyboardInterrupt, GeneratorExit, MemoryError])
def test_what_a_search_raises_ends_the_job_and_not_the_worker(api, app, one, monkeypatch,
                                                              raised):
    """Also what is not an `Exception`. A `SystemExit` raised under a job ended the
    worker thread without a word: the job stayed `running`, the next ones `queued`."""
    real, calls = app.query, []

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        calls.append(1)
        if len(calls) == 1:
            raise raised("the search stopped")
        return real(request, text, start, end, limit=limit, max_scan=max_scan, source=source)
    monkeypatch.setattr(app, "query", query)
    first, _ = start(api)
    worker = list(one._threads)
    second, _ = start(api)
    assert settled(app, one, [first["job_id"], second["job_id"]]) == ["failed", "done"]
    shown = read(api, first["job_id"])
    assert shown["error"]["code"] == "internal_error" and shown["result"] is None
    assert workers_alive(one) == worker, "the same thread, and it is alive"
    assert one.stats()["active"] == 0


# ------------------------------------------------------------- a worker thread that ends


def end_workers(manager):
    """End every worker thread from outside, as nothing in the server does."""
    threads = list(manager._threads)
    for _ in threads:
        manager._queue.put(None)
    for thread in threads:
        thread.join(5)
    assert not any(thread.is_alive() for thread in threads)
    return threads


def until(check, seconds=5.0):
    """Wait, with a deadline, for `check()` to be true. Returns what it last said."""
    deadline = time.monotonic() + seconds
    while True:
        found = check()
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(0.01)


def test_a_worker_whose_loop_raises_fills_its_own_place(api, app, one, monkeypatch):
    """The thread ends by an error of the loop itself, before it took a job. It says
    so, is counted, and a new thread runs the job."""
    real, calls = jobs_module.JobManager._work, []

    def work(self):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("the loop of a worker")
        return real(self)
    monkeypatch.setattr(jobs_module.JobManager, "_work", work)
    job, _ = start(api)
    assert settled(app, one, [job["job_id"]]) == ["done"]
    found = one.health()
    assert found["worker_errors"] == 1 and found["workers_replaced"] == 1
    assert found["workers"] == 1 and found["workers_missing"] == 0
    assert any("a query job worker ended" in line for line in app.logs)


def test_a_worker_that_ended_is_replaced_when_the_next_job_is_made(api, app, one):
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    gone = end_workers(one)
    second, _ = start(api)
    third, _ = start(api)
    assert settled(app, one, [second["job_id"], third["job_id"]]) == ["done", "done"]
    assert len(workers_alive(one)) == 1 and workers_alive(one)[0] not in gone
    assert one.health()["workers_replaced"] == 1


def test_a_worker_that_ended_is_replaced_at_the_next_beat(api, app, one):
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    end_workers(one)
    assert workers_alive(one) == []
    one.beat()
    assert len(workers_alive(one)) == 1
    assert any("1 worker thread had ended" in line for line in app.logs)


def test_the_thread_that_beats_replaces_a_worker_without_being_asked(api, app, one, monkeypatch):
    monkeypatch.setattr(jobs_module, "BEAT_SECONDS", 0.02)
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    end_workers(one)
    assert until(lambda: workers_alive(one), 3.0), "no beat replaced the worker"
    second, _ = start(api)
    assert settled(app, one, [second["job_id"]]) == ["done"]


def test_the_scheduler_tick_replaces_a_worker_too(api, app, one):
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    end_workers(one)
    one.tick(app.now())
    assert len(workers_alive(one)) == 1


def test_a_job_in_the_hand_of_a_thread_that_is_gone_ends_as_failed_at_the_next_beat(
        api, app, one, monkeypatch):
    """A worker says on the job that it took it. Here a thread takes a job and ends
    without a word, which no error raised inside a job can do to a worker. The job
    used to have no end; the next beat ends it."""
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    put = one._queue.put
    monkeypatch.setattr(one._queue, "put", lambda item: None)   # its turn never comes
    job, _ = start(api)
    job_id = job["job_id"]
    monkeypatch.setattr(one._queue, "put", put)

    def take():
        with one._lock:
            one._runs[job_id].taker = threading.current_thread()
    thread = threading.Thread(target=take)
    thread.start()
    thread.join(5)
    assert stored(app, job_id)["status"] == "queued" and one.stats()["active"] == 1

    one.beat()
    body = stored(app, job_id)
    assert body["status"] == "failed" and body["error"] == jobs_module.WORKER_ERROR
    assert one.wait(job_id, 0) and one.stats()["active"] == 0
    assert one.health()["worker_errors"] == 1
    assert any("the worker thread that had it ended" in line for line in app.logs)
    again, _ = start(api)
    assert settled(app, one, [again["job_id"]]) == ["done"]


def test_a_job_whose_turn_in_the_queue_was_lost_gets_a_new_one(api, app, one, gate):  # noqa: F811
    """The turn of a job goes missing with a worker that took it and ended before it
    said so. Two beats in a row see the job with no worker and an empty queue; the
    second queues it again."""
    held = gate(free=0)
    first, _ = start(api)
    assert held.blocked.wait(5)
    second, _ = start(api)
    assert one._queue.get_nowait() == second["job_id"]          # the turn is lost
    held.release.set()
    assert settled(app, one, [first["job_id"]]) == ["done"]
    one.beat()
    assert stored(app, second["job_id"])["status"] == "queued"
    assert one._queue.empty(), "seen once: a worker may just have taken its turn"
    one.beat()
    assert settled(app, one, [second["job_id"]]) == ["done"]
    assert one.health()["turns_requeued"] == 1


def test_a_turn_that_comes_twice_runs_the_job_once(api, app, one):
    job, _ = start(api, {"query": "_index=prod | stats count() as n"})
    one._queue.put(job["job_id"])
    one._queue.put(job["job_id"])
    after, _ = start(api)
    assert settled(app, one, [job["job_id"], after["job_id"]]) == ["done", "done"]
    assert read(api, job["job_id"])["result"]["rows"] == [[120]]
    assert one.stats() == {"active": 0, "holding": 2, "bytes": one.stats()["bytes"]}
    assert len(workers_alive(one)) == 1


class Refusing(threading.Thread):
    """`threading.Thread` on a system that starts no more threads for the job workers."""
    refuse = True

    def start(self):
        if Refusing.refuse and WORKER.match(self.name):
            raise RuntimeError("can't start new thread")
        return super().start()


def test_a_worker_thread_that_cannot_be_started_is_asked_for_again(api, app, one, monkeypatch):
    """The job is taken and queued all the same, and runs once the system starts
    threads again: at the next beat or the next job."""
    monkeypatch.setattr(Refusing, "refuse", True)
    monkeypatch.setattr(jobs_module.threading, "Thread", Refusing)
    job, _ = start(api)
    assert stored(app, job["job_id"])["status"] == "queued"
    found = one.health()
    assert found["workers"] == 0 and found["workers_missing"] == 1
    assert found["workers_not_started"] == 1
    assert any("a worker thread could not be started" in line for line in app.logs)

    monkeypatch.setattr(Refusing, "refuse", False)
    one.beat()
    assert settled(app, one, [job["job_id"]]) == ["done"]
    assert one.health()["workers_missing"] == 0 and one.health()["workers"] == 1


# -------------------------------------------------------------------- the thread that beats


def test_a_beat_that_raises_does_not_end_the_thread_that_beats(api, app, one, monkeypatch):
    monkeypatch.setattr(jobs_module, "BEAT_SECONDS", 0.02)
    real, calls = one.beat, []

    def beat():
        calls.append(1)
        if len(calls) == 1:
            raise SystemExit("a beat")
        return real()
    monkeypatch.setattr(one, "beat", beat)
    job, _ = start(api)
    assert settled(app, one, [job["job_id"]]) == ["done"]
    assert until(lambda: len(calls) >= 3, 3.0), "the thread that beats ended"
    assert one._beater.is_alive()
    assert any("query jobs did not say they are alive" in line for line in app.logs)


def test_a_thread_that_beats_and_ended_is_started_again(api, app, one):
    first, _ = start(api)
    assert settled(app, one, [first["job_id"]]) == ["done"]
    old = one._beater
    one._beats.set()
    old.join(5)
    one._beats.clear()
    assert not old.is_alive()
    second, _ = start(api)
    assert settled(app, one, [second["job_id"]]) == ["done"]
    assert one._beater is not old and one._beater.is_alive()


def test_one_job_the_store_does_not_answer_for_does_not_keep_the_others_from_the_beat(
        api, app, one, faults, clock):
    first, _ = start(api)
    second, _ = start(api)
    ids = [first["job_id"], second["job_id"]]
    assert settled(app, one, ids) == ["done", "done"]
    faults("mutate", times=None, threads=None, when=writes("alive", first["job_id"]))
    clock.advance(30)
    one.beat()                                          # does not raise
    assert stored(app, second["job_id"])["holder_at"] == app.now()
    assert stored(app, first["job_id"])["holder_at"] == app.now() - 30
    assert one.health()["store_errors"] == 1
    assert any("1 of 2 jobs did not say they are alive" in line for line in app.logs)


def test_a_cancel_whose_write_failed_is_written_at_the_next_beat(
        api, app, one, faults, gate):  # noqa: F811
    """The search stops at the signal, and the job used to stay `running` for ever:
    nothing wrote that it was cancelled."""
    held = gate(free=1)
    job, _ = start(api)
    job_id = job["job_id"]
    assert held.blocked.wait(5)
    faults("mutate", times=1, threads=None, when=writes("change"))
    assert api("DELETE", "/v1/query/jobs/%s" % job_id).status >= 500
    held.release.set()
    assert one.wait(job_id, 5)
    assert stored(app, job_id)["status"] == "running"

    one.beat()
    body = stored(app, job_id)
    assert body["status"] == "cancelled" and body["rows"] == 0
    assert one.stats() == {"active": 0, "holding": 0, "bytes": 0}
    assert one.health()["unsettled"] == 0


def test_rows_dropped_for_room_whose_write_fails_do_not_fail_the_job_that_reads(
        api, app, one, faults, quick):
    """A job that needs room has the oldest finished result dropped, and writes that
    job as failed. When that write failed, the reading job failed with it."""
    from test_queryapi_jobs_limits import finish, one_result
    size = one_result(api, one)
    app.config["query_jobs_max_result_bytes"] = int(2.5 * size)
    oldest, kept = finish(api, one), finish(api, one)
    broken = faults("mutate", times=None, when=writes("change", oldest))
    reading, _ = start(api)
    assert settled(app, one, [reading["job_id"]]) == ["done"]
    assert broken.failed == 1
    assert read(api, reading["job_id"])["total_rows"] == 120
    assert stored(app, oldest)["status"] == "done", "the write did not go through"
    shown = read(api, oldest)
    assert shown["status"] == "failed" and shown["error"]["code"] == "result_dropped"
    assert read(api, kept)["status"] == "done"

    one.beat()
    body = stored(app, oldest)
    assert body["status"] == "failed" and body["error"]["code"] == "result_dropped"


# ------------------------------------------------------------------------ several workers


class Every(Faults):
    """Fails every `nth` call that counts, for as long as it is on."""

    def __init__(self, monkeypatch, store, name, nth):
        Faults.__init__(self, monkeypatch, store, name, times=None, when=is_job)
        self.nth = nth

    def __call__(self, *args, **kwargs):
        named = threading.current_thread().name
        if not self.off and WORKER.match(named) and is_job(*args, **kwargs):
            with self._lock:
                self.seen += 1
                fail = self.seen % self.nth == 0
                self.failed += int(fail)
            if fail:
                raise self.error
        return self.real(*args, **kwargs)


def test_three_workers_and_a_store_that_fails_every_third_call(api, app, monkeypatch, quick):
    """No job is left queued or running, no worker ends, and what the limits count
    comes back to nothing."""
    app.config["query_jobs_max_per_owner"] = 100
    service = QueryApi(app, workers=3)
    app.services["queryapi"] = service
    many = service.jobs
    reads = Every(monkeypatch, app.store, "find", 3)
    wrote = Every(monkeypatch, app.store, "mutate", 3)
    queries = [TWO_HOURS, {"query": "_index=prod | stats count() as n"},
               {"query": "_index=prod alice", "start": "-2h", "end": "now"}]
    ids = [start(api, queries[number % 3])[0]["job_id"] for number in range(18)]
    assert until(lambda: all(many.wait(job_id, 0) for job_id in ids), 20.0)
    reads.off = wrote.off = True
    assert reads.failed and wrote.failed
    many.beat()                                   # what the store did not take is written
    found = [stored(app, job_id)["status"] for job_id in ids]
    assert set(found) <= {"done", "failed"}, found
    assert found.count("done") >= 9, found
    health = many.health()
    assert health["unsettled"] == 0 and health["workers"] == 3
    assert health["workers_replaced"] == 0 and health["worker_errors"] == 0
    assert many.stats()["active"] == 0
    for job_id, status in zip(ids, found):
        assert read(api, job_id)["status"] == status
    service.stop()


# ---------------------------------------------------------------------- two processes


def test_a_job_of_a_process_that_went_silent_ends_within_the_stated_time(
        api, app, one, gate, clock, monkeypatch):  # noqa: F811
    """A second process holds a running job and goes silent. The first ends the job as
    lost once `HOLDER_SILENT_SECONDS` have gone, and not before. The setting is read
    when it is used."""
    monkeypatch.setattr(jobs_module, "HOLDER_SILENT_SECONDS", 20.0)
    held = gate(free=1)
    other = QueryApi(app, workers=1)
    app.services["queryapi"] = other
    job, _ = start(api)
    job_id = job["job_id"]
    assert held.blocked.wait(5)
    # Its process is "another" one: a process of this machine that is alive is known
    # by its id, and both managers of this test live in one.
    app.store.mutate(jobs_module.KIND, job_id, lambda body: body.update(holder_place="far|0|0|0"))

    clock.advance(19)
    one.tick(app.now())
    assert stored(app, job_id)["status"] == "running"
    clock.advance(1)
    one.tick(app.now())
    body = stored(app, job_id)
    assert body["status"] == "failed" and body["error"]["code"] == "job_lost"
    held.release.set()
    assert other.jobs.wait(job_id, 5)
    assert stored(app, job_id)["status"] == "failed", "what its worker then wrote changed nothing"
    other.stop()


def test_a_sweep_that_cannot_remove_one_job_still_removes_the_others(api, app, one, faults,
                                                                    clock):
    first, _ = start(api)
    second, _ = start(api)
    ids = [first["job_id"], second["job_id"]]
    assert settled(app, one, ids) == ["done", "done"]
    clock.advance(3600 + 1)
    broken = faults("delete", times=1, threads=None)
    with pytest.raises(OSError):
        one.tick(app.now())
    assert broken.failed == 1
    left = [job_id for job_id in ids if app.store.find(jobs_module.KIND, job_id) is not None]
    assert len(left) == 1, "the job after the one that failed was removed all the same"
    one.tick(app.now())
    assert app.store.find(jobs_module.KIND, left[0]) is None


# ------------------------------------------------------------------------- the settings


SETTINGS = """
import importlib, json, os, sys
from trailgrep.queryapi import jobs
found = []
for case in json.loads(sys.argv[1]):
    for name in (jobs.BEAT_VARIABLE, jobs.HOLDER_SILENT_VARIABLE, jobs.STORE_PATIENCE_VARIABLE):
        os.environ.pop(name, None)
    os.environ.update(case)
    importlib.reload(jobs)
    found.append([jobs.BEAT_SECONDS, jobs.HOLDER_SILENT_SECONDS, jobs.STORE_PATIENCE_SECONDS])
print(json.dumps(found))
"""


def test_the_three_times_are_settings_read_when_the_server_starts():
    import json
    import os
    import subprocess
    import sys
    beat, silent, patience = (jobs_module.BEAT_VARIABLE, jobs_module.HOLDER_SILENT_VARIABLE,
                              jobs_module.STORE_PATIENCE_VARIABLE)
    assert (beat, silent, patience) == ("TRAILGREP_QUERY_JOB_BEAT_SECONDS",
                                        "TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS",
                                        "TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS")
    cases = [
        ({}, [15.0, 90.0, 2.0]),
        ({beat: "5", silent: "20", patience: "0.5"}, [5.0, 20.0, 0.5]),
        # Never fewer than three beats of silence: one late beat is not a dead process.
        ({beat: "60"}, [60.0, 180.0, 2.0]),
        ({beat: "5", silent: "1"}, [5.0, 15.0, 2.0]),
        # Out of range is brought into range; what is not a number is the default.
        ({beat: "0.001", silent: "1e12", patience: "-3"}, [1.0, 7 * 86400.0, 0.0]),
        ({beat: "1e9", patience: "1e9"}, [3600.0, 3 * 3600.0, 60.0]),
        ({beat: "soon", silent: "nan", patience: ""}, [15.0, 90.0, 2.0]),
    ]
    env = {name: value for name, value in os.environ.items() if not name.startswith("TRAILGREP_")}
    src = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(jobs_module.__file__))))
    env["PYTHONPATH"] = src
    out = subprocess.run([sys.executable, "-c", SETTINGS, json.dumps([case for case, _ in cases])],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
    assert json.loads(out.stdout.decode("utf-8")) == [expected for _, expected in cases]
