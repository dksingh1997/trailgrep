"""A scheduled report goes out once for a due time, whatever happens after it is sent.

The run used to be recorded after the send, and the due time with it. When that record
could not be written (the disk with `reports.db` was full), or the process ended
between the two steps, the due time was still due and the same report went out again
at every tick, once a minute.

A scheduled run now takes its due time in the run log in one transaction. A run that
is to be sent takes it before the send, with a record that says that what happened is
not recorded yet, and what happened is written over that record. So the due time is
taken before the send: for this process, for the next one after a restart, and for a
second process that reads the same file. A run that failed is made once for its due
time; its record names the next due time as the time the report is made again.
"""

import sqlite3
import threading

from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import UNKNOWN_OUTCOME, ReportService
from test_reports_service import DAY, caller, mail_sink, make, report

MAIL = {"type": "email", "sink": "mail"}
NEXT_DUE = "2026-12-23T08:00:00Z"         # the due time after Tuesday 08:00


class Killed(BaseException):
    """The process ends here: no `except Exception` may clean up after it."""


def fill_the_disk(log):
    """`reports.db` cannot grow any more: SQLite answers "database or disk is full"."""
    pages = log._conn.execute("PRAGMA page_count").fetchone()[0]
    log._conn.execute("PRAGMA max_page_count = %d" % pages)


def free_the_disk(log):
    log._conn.execute("PRAGMA max_page_count = 1073741823")


def mails(wire):
    return [request for request in wire.requests if request.kind == "smtp"]


def audited(app):
    return [entry for entry in app.audit_log if entry["action"] == "report.run"]


def site(tmp_path, log=RunLog, **changes):
    path = str(tmp_path / "reports.db")
    app, service, clock, wire = make(runs=log(path))
    mail_sink(app)
    record = service.create(report(delivery=dict(MAIL), **changes))
    clock.now += DAY                      # Tuesday 12:00: the 08:00 run is due, once
    return path, app, service, clock, wire, record


def stop_every_query_early(app):
    """Every query of the app says that it did not read every matching event."""
    plain = app.query

    def partial(request, text, **options):
        result = plain(request, text, **options)
        result.meta = dict(getattr(result, "meta", None) or {}, partial=True,
                           notes=["Read part of the events (the scan limit)."])
        return result

    app.query = partial
    return plain


def before_it_takes_the_due_time(service, other):
    """`service` has found the due time due and has made its report. Before it takes
    the due time, the other process does all of that. Returns what the other recorded."""
    claim, theirs = service.log.claim, []

    def late(run, files=()):
        theirs.extend(other.tick())
        return claim(run, files)

    service.log.claim = late
    return theirs


# -- the record cannot be written -------------------------------------------------------------

def test_a_report_whose_run_cannot_be_recorded_is_not_sent_every_minute(tmp_path):
    _, app, service, clock, wire, record = site(tmp_path)
    fill_the_disk(service.log)
    recorded = []
    for _minute in range(5):              # the scheduler calls tick once a minute
        recorded.extend(service.tick())
        clock.now += 60
    # Nothing is sent without a record, so nothing went out and nothing is listed.
    assert recorded == [] and service.log.count(record.id) == 0
    assert mails(wire) == [] and audited(app) == []
    # The log gives the reason, not a failure of the clean-up after it.
    said = [line for line in app.logs if "reports:" in line]
    assert said and all("database or disk is full" in line for line in said)
    assert not any("cannot rollback" in line for line in said)


def test_the_disk_has_room_again_and_the_due_time_is_sent_once(tmp_path):
    _, app, service, clock, wire, record = site(tmp_path)
    fill_the_disk(service.log)
    for _minute in range(4):
        assert service.tick() == []
        clock.now += 60
    free_the_disk(service.log)
    last = service.tick()
    runs, total = service.runs(record.id)
    assert total == 1 and last[0]["status"] == "delivered" and runs[0]["status"] == "delivered"
    assert len(mails(wire)) == 1
    clock.now += 60
    assert service.tick() == [] and len(mails(wire)) == 1


def test_a_due_time_that_cannot_be_taken_for_a_moment_is_sent_at_the_next_tick(tmp_path):
    """Another process holds the file for longer than this one waits. No failed run is
    made of that, which would use up the due time of a report with nothing wrong."""
    _, app, service, clock, wire, record = site(tmp_path)
    claim, left = service.log.claim, [1]

    def busy(run, files=()):
        if left:
            left.pop()
            raise sqlite3.OperationalError("database is locked")
        return claim(run, files)

    service.log.claim = busy
    assert service.tick() == [] and mails(wire) == []
    assert service.log.count(record.id) == 0 and audited(app) == []
    assert any("database is locked" in line for line in app.logs)
    clock.now += 60
    (run,) = service.tick()
    assert run["status"] == "delivered" and len(mails(wire)) == 1
    assert service.runs(record.id)[1] == 1


# -- the process ends, or the outcome cannot be written, after the send ------------------------

def test_a_kill_between_the_send_and_the_record_does_not_send_the_report_twice(tmp_path):
    class DiesBeforeRecording(RunLog):
        def add(self, run, files=()):
            raise Killed()

    path, app, service, clock, wire, record = site(tmp_path, DiesBeforeRecording)
    try:
        service.tick()
    except Killed:
        pass
    assert len(mails(wire)) == 1          # the mail server took the report, then the kill
    # The server starts again over the same store and the same reports.db.
    again = ReportService(app, transport=wire, runs=RunLog(path))
    for _minute in range(5):
        clock.now += 60
        assert again.tick() == []
    assert len(mails(wire)) == 1
    # The run list holds the run, and says that what happened is not known.
    runs, total = again.runs(record.id)
    assert total == 1 and runs[0]["status"] == "failed" and runs[0]["error"] == UNKNOWN_OUTCOME
    assert "not known whether the report was delivered" in runs[0]["error"]
    assert runs[0]["complete"] is True and runs[0]["delivery"] is None
    assert runs[0]["next_try"] == NEXT_DUE
    assert again.view(record)["last_status"] == "failed"
    assert len(again.log.files(runs[0]["id"])) == 1         # the output is kept
    # The next due time runs as usual.
    clock.now += DAY
    (run,) = again.tick()
    assert run["status"] == "delivered" and len(mails(wire)) == 2


def test_an_outcome_that_cannot_be_written_is_written_later_and_not_sent_again(tmp_path):
    class FailsTwice(RunLog):
        left = 2

        def add(self, run, files=()):
            if self.left:
                self.left -= 1
                raise OSError("the disk did not answer")
            RunLog.add(self, run, files)

    path, app, service, clock, wire, record = site(tmp_path, FailsTwice)
    assert service.tick() == [] and len(mails(wire)) == 1
    # The log says that the report went out, not that it was skipped.
    said = [line for line in app.logs if "reports:" in line]
    assert len(said) == 1 and "was sent, and what happened could not be recorded yet" in said[0]
    # This process knows what happened and says so. The file does not hold it yet.
    (seen,), total = service.runs(record.id)
    assert total == 1 and seen["status"] == "delivered" and seen["error"] is None
    assert "slot" not in seen and service.run(record.id, seen["id"]) == seen
    assert service.view(record)["last_status"] == "delivered"
    on_file = RunLog(path)
    assert on_file.last(record.id)["error"] == UNKNOWN_OUTCOME and audited(app) == []
    clock.now += 60
    assert service.tick() == [] and len(mails(wire)) == 1
    clock.now += 60
    (run,) = service.tick()
    assert run["status"] == "delivered" and len(mails(wire)) == 1
    # When the report went out, not when that could be written at last.
    assert run["finished_at"] == seen["finished_at"]
    kept = on_file.last(record.id)
    assert kept["status"] == "delivered" and kept["error"] is None
    assert len(on_file.files(kept["id"])) == 1
    assert [entry["outcome"] for entry in audited(app)] == ["success"]
    clock.now += 60
    assert service.tick() == [] and service.runs(record.id)[1] == 1


def test_a_report_deleted_before_its_outcome_is_written_leaves_no_run_behind(tmp_path):
    class FailsOnce(RunLog):
        left = 1

        def add(self, run, files=()):
            if self.left:
                self.left -= 1
                raise OSError("the disk did not answer")
            RunLog.add(self, run, files)

    _, app, service, clock, wire, record = site(tmp_path, FailsOnce)
    assert service.tick() == [] and len(mails(wire)) == 1
    service.delete(record.id)
    clock.now += 60
    assert service.tick() == []
    assert service.log.count(record.id) == 0 and service.log.last_slot(record.id) is None
    # The report did go out, and the audit log says so.
    assert [entry["detail"]["status"] for entry in audited(app)] == ["delivered"]
    clock.now += 60
    assert service.tick() == [] and len(audited(app)) == 1 and len(mails(wire)) == 1


def test_an_audit_event_that_cannot_be_written_is_written_later(tmp_path):
    """The report went out and its record says so. The audit event of a report that
    went out is not lost with the first try to write it."""
    _, app, service, clock, wire, record = site(tmp_path)
    audit, left = app.audit, [1]

    def fails_once(*args, **options):
        if left:
            left.pop()
            raise OSError("the audit log did not answer")
        return audit(*args, **options)

    app.audit = fails_once
    assert service.tick() == [] and len(mails(wire)) == 1 and audited(app) == []
    assert service.log.last(record.id)["status"] == "delivered"
    assert any("the audit log did not answer" in line for line in app.logs)
    clock.now += 60
    (run,) = service.tick()
    assert run["status"] == "delivered" and len(mails(wire)) == 1
    assert [entry["outcome"] for entry in audited(app)] == ["success"]
    clock.now += 60
    assert service.tick() == [] and len(audited(app)) == 1 and len(mails(wire)) == 1


def test_a_send_that_fails_is_recorded_as_that_and_not_tried_every_minute(tmp_path):
    _, app, service, clock, wire, record = site(tmp_path)

    def refused(request):
        raise OSError("connection refused")

    service.transport = refused
    (run,) = service.tick()
    assert run["status"] == "failed" and run["error"] != UNKNOWN_OUTCOME
    assert run["next_try"] == NEXT_DUE
    (kept,), total = service.runs(record.id)
    assert total == 1 and (kept["status"], kept["error"]) == ("failed", run["error"])
    service.transport = wire
    for _minute in range(3):
        clock.now += 60
        assert service.tick() == []
    assert mails(wire) == []
    clock.now += DAY
    (again,) = service.tick()
    assert again["status"] == "delivered" and len(mails(wire)) == 1


# -- a second process on the same file ----------------------------------------------------------

def test_only_one_of_two_processes_takes_a_due_time(tmp_path):
    path = str(tmp_path / "reports.db")
    one, two = RunLog(path), RunLog(path)
    run = {"id": "rrun_a", "report_id": "rep_1", "slot": 100.0, "status": "failed"}
    assert one.claim(run) is True
    assert two.claim(dict(run, id="rrun_b")) is False
    assert two.count("rep_1") == 1 and two.get("rrun_b") is None
    assert two.claim(dict(run, id="rrun_c", slot=40.0)) is False       # an earlier due time
    assert two.claim(dict(run, id="rrun_d", slot=160.0)) is True       # the next one
    assert [found["id"] for found in one.list("rep_1")] == ["rrun_d", "rrun_a"]
    assert one.last_slot("rep_1") == 160.0


def test_of_several_processes_that_take_a_due_time_at_once_one_gets_it(tmp_path):
    """Whatever order they come in. One that waited too long for the file did not get
    the due time either: it sends nothing, and looks again at the next tick."""
    path = str(tmp_path / "reports.db")
    logs = [RunLog(path) for _ in range(6)]
    start, got = threading.Barrier(len(logs)), []

    def take(number):
        start.wait()
        try:
            got.append(logs[number].claim({"id": "rrun_%d" % number, "report_id": "rep_1",
                                           "slot": 100.0, "status": "failed"}))
        except sqlite3.OperationalError:
            got.append(None)

    threads = [threading.Thread(target=take, args=(number,)) for number in range(len(logs))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(got) == len(logs) and got.count(True) == 1
    assert logs[0].count("rep_1") == 1 and logs[0].last_slot("rep_1") == 100.0


def test_a_second_process_on_the_same_file_does_not_send_the_due_time(tmp_path):
    path, app, service, clock, wire, record = site(tmp_path)
    other = ReportService(app, transport=wire, runs=RunLog(path))
    seen = {}
    send = service.transport

    def while_sending(request):
        # The first process is in the middle of its send: the second looks now.
        seen["ticked"] = other.tick()
        seen["theirs"] = other.runs(record.id)
        seen["mine"] = service.runs(record.id)
        seen["state"] = service.view(record)["last_status"]
        return send(request)

    service.transport = while_sending
    (run,) = service.tick()
    assert run["status"] == "delivered" and seen["ticked"] == []
    # The second process reads that the report is being sent, or that the server stopped.
    (theirs,), total = seen["theirs"]
    assert total == 1 and (theirs["status"], theirs["error"]) == ("failed", UNKNOWN_OUTCOME)
    assert "Either the report is being sent now" in theirs["error"]
    # The process that sends it lists the run once it knows what happened, not before.
    assert seen["mine"] == ([], 0) and seen["state"] is None
    assert service.runs(record.id)[0][0]["status"] == "delivered"
    assert other.runs(record.id)[0][0]["status"] == "delivered"
    assert other.tick() == [] and len(mails(wire)) == 1
    assert service.log.count(record.id) == 1 and len(audited(app)) == 1


def test_two_processes_that_both_find_the_due_time_due_send_one_report(tmp_path):
    path, app, service, clock, wire, record = site(tmp_path)
    other = ReportService(app, transport=wire, runs=RunLog(path))
    theirs = before_it_takes_the_due_time(service, other)
    assert service.tick() == []
    assert [run["status"] for run in theirs] == ["delivered"] and len(mails(wire)) == 1
    assert service.log.count(record.id) == 1 and len(audited(app)) == 1


def test_two_processes_whose_run_fails_record_one_run_for_the_due_time(tmp_path):
    path, app, service, clock, wire, record = site(tmp_path)
    other = ReportService(app, transport=wire, runs=RunLog(path))
    stop_every_query_early(app)
    theirs = before_it_takes_the_due_time(service, other)
    assert service.tick() == []           # the due time has its run: the other's
    assert [run["status"] for run in theirs] == ["failed"] and mails(wire) == []
    assert service.log.count(record.id) == 1 and len(audited(app)) == 1


# -- a run that failed ----------------------------------------------------------------------------

def test_a_run_that_failed_is_made_once_and_names_when_it_is_tried_again(tmp_path):
    _, app, service, clock, wire, record = site(tmp_path)
    plain = stop_every_query_early(app)
    (run,) = service.tick()
    assert run["status"] == "failed" and run["incomplete"] and mails(wire) == []
    assert run["next_try"] == NEXT_DUE
    for _minute in range(5):              # not again every minute
        clock.now += 60
        assert service.tick() == []
    assert service.runs(record.id)[1] == 1 and mails(wire) == []
    # At the next due time it is tried again, and the result is whole by then.
    app.query = plain
    clock.now += DAY
    (again,) = service.tick()
    assert again["status"] == "delivered" and again["next_try"] is None
    assert len(mails(wire)) == 1


def test_a_run_started_by_hand_takes_no_due_time(tmp_path):
    _, app, service, clock, wire, record = site(tmp_path)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["scheduled_for"] is None
    assert run["next_try"] is None and len(mails(wire)) == 1
    # The due time is still to run, once.
    (due,) = service.tick()
    assert due["trigger"] == "schedule" and len(mails(wire)) == 2
    assert service.tick() == []


def test_a_service_that_stops_writes_the_outcome_it_still_holds(tmp_path):
    class FailsOnce(RunLog):
        left = 1

        def add(self, run, files=()):
            if self.left:
                self.left -= 1
                raise OSError("the disk did not answer")
            RunLog.add(self, run, files)

    path, app, service, clock, wire, record = site(tmp_path, FailsOnce)
    assert service.tick() == [] and len(mails(wire)) == 1
    service.stop()
    kept = RunLog(path).last(record.id)
    assert kept["status"] == "delivered" and kept["error"] is None
    assert [entry["outcome"] for entry in audited(app)] == ["success"]
