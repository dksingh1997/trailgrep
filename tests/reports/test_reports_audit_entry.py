"""The audit event of a run says how the run ended, and never in the run's own words.

A run's `error` is put together while the data is read and rendered: the title of the
part that failed with the engine's message, the note of a query with its counts, the
words of an exception, the answer of a sink. So it can quote what the run read. The
audit log is read with `audit:read`, also by people whose data scope hides those
events, and an event is the same for every reader. So the event names the run, says
what failed as one fixed word (`code`), and leaves the text on the run, where it is
given to who may read the run's output.

How much of the report a run holds stays in the event as numbers of parts: they copy
nothing that was read.
"""

import json

import pytest

from trailgrep.reports import service as module
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import (NOT_DELIVERED, OUTPUT_TOO_LARGE, OWNER_CANNOT_RUN,
                                       RUN_FAILED)
from trailgrep.sinks.errors import TransportError
from trailgrep.store import StoreError
from test_reports_incomplete import make, report
from test_reports_sent_once import audited
from test_reports_sent_once import site as due_site
from test_reports_service import DAY, NOW, Wire, caller, mail_sink, person

TITLE = "Payroll sign-ins"
WHOLE = {"title": "All", "query": "* | count", "kind": "stat"}
MAIL = {"type": "email", "sink": "mail"}
FULL_MAILBOX = "550 the mailbox payroll-audit is full"
#: What the event of a run holds, whatever happened in the run.
DETAIL = {"run_id", "trigger", "status", "ran_as", "scheduled_for", "code", "complete",
          "errors", "incomplete", "cut", "skipped"}


def entry_of(app):
    """(the audit event of the one run that was made, all of it as text)."""
    (entry,) = audited(app)
    assert set(entry["detail"]) == DETAIL
    return entry, json.dumps(entry, default=str)


def test_a_part_that_did_not_read_every_event_is_a_code_and_no_count_of_events():
    app, service, _, _ = make(scan=2)
    record = service.create(report([{"title": TITLE, "query": "*"}]))
    run = service.run_now(caller(app), record.id)
    # The run says it in full to who may read the run: the title, and 2 of 8 events.
    assert run["status"] == "failed" and run["error"].startswith(TITLE + ": ")
    assert "2 of 8 matching events" in run["error"]
    entry, said = entry_of(app)
    assert entry["outcome"] == "failure" and entry["detail"]["code"] == "partial_result"
    assert TITLE not in said and "matching events" not in said and "lower bound" not in said
    # How much of the report the run holds stays, as numbers of parts.
    assert entry["detail"]["complete"] is False
    assert (entry["detail"]["errors"], entry["detail"]["incomplete"]) == (1, 1)


def test_a_part_whose_query_fails_is_a_code_and_not_the_words_of_the_failure():
    app, service, _, _ = make()
    record = service.create(report([{"title": TITLE,
                                     "query": "* | lookup no_such_table user.name"}]))
    run = service.run_now(caller(app), record.id)
    assert run["error"] == TITLE + ": unknown lookup table 'no_such_table'"
    entry, said = entry_of(app)
    assert entry["outcome"] == "failure" and entry["detail"]["code"] == "invalid_query"
    assert TITLE not in said and "no_such_table" not in said


def test_a_send_that_fails_is_a_code_and_not_the_answer_of_the_sink():
    app, service, _, _ = make()
    mail_sink(app)
    record = service.create(report([WHOLE], delivery=dict(MAIL)))
    service.transport = Wire(error=TransportError(FULL_MAILBOX))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and "payroll-audit" in run["error"]
    entry, said = entry_of(app)
    # The report was made, whole, and was not sent.
    assert entry["detail"]["code"] == NOT_DELIVERED and entry["detail"]["complete"] is True
    assert "payroll-audit" not in said and "mailbox" not in said


def test_output_that_is_too_large_is_a_code_and_not_its_size(monkeypatch):
    app, service, _, _ = make()
    record = service.create(report([{"title": TITLE, "query": "*"}]))
    monkeypatch.setattr(module, "MAX_OUTPUT_BYTES", 10)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and run["error"].startswith("The output is ")
    entry, said = entry_of(app)
    assert entry["detail"]["code"] == OUTPUT_TOO_LARGE and "The output is" not in said


class Refused(StoreError):
    code = "forbidden"


class Odd(Exception):
    code = "badge-4471 has no row"         # not a word of the program


@pytest.mark.parametrize("raised, code", [
    (ValueError("could not convert string to float: 'badge-4471'"), RUN_FAILED),
    (Odd("the row of badge-4471"), RUN_FAILED),
    (Refused("The store refused it for badge-4471."), "forbidden"),
])
def test_an_exception_gives_its_code_when_that_is_a_word_and_never_its_words(
        monkeypatch, raised, code):
    """What an exception says can quote a row: a value that could not be converted."""
    app, service, _, _ = make()
    record = service.create(report([WHOLE]))

    def broken(document, fmt):
        raise raised

    monkeypatch.setattr(module.render, "render", broken)
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "failed" and "badge-4471" in run["error"]
    entry, said = entry_of(app)
    assert entry["outcome"] == "failure" and entry["detail"]["code"] == code
    assert "badge" not in said


def test_an_owner_who_cannot_run_the_report_is_a_code():
    app, service, clock, _ = make()
    ana = person(app, "ana")
    service.create(report([WHOLE]), actor=ana)
    app.auth.disable_user(ana.user_id)
    clock.now = NOW + DAY
    (run,) = service.tick()
    assert run["status"] == "failed" and "the account is disabled" in run["error"]
    entry, said = entry_of(app)
    assert entry["detail"]["code"] == OWNER_CANNOT_RUN and entry["detail"]["ran_as"] == "ana"
    assert "disabled" not in said and "Take ownership" not in said


def test_a_run_that_did_not_fail_has_no_code():
    app, service, _, _ = make()
    mail_sink(app)
    record = service.create(report([WHOLE], delivery=dict(MAIL)))
    run = service.run_now(caller(app), record.id)
    assert run["status"] == "delivered" and run["error"] is None
    entry, _ = entry_of(app)
    assert entry["outcome"] == "success" and entry["detail"]["code"] is None


def test_the_code_stays_with_an_outcome_that_is_written_later(tmp_path):
    """A scheduled run whose send failed, and whose outcome could not be written at
    once: the event is written a minute later, with the same word."""
    class FailsOnce(RunLog):
        left = 1

        def add(self, run, files=()):
            if self.left:
                self.left -= 1
                raise OSError("the disk did not answer")
            RunLog.add(self, run, files)

    _, app, service, clock, _, record = due_site(tmp_path, FailsOnce)
    service.transport = Wire(error=TransportError(FULL_MAILBOX))
    assert service.tick() == [] and audited(app) == []
    clock.now += 60
    (run,) = service.tick()
    assert run["status"] == "failed" and "payroll-audit" in run["error"]
    entry, said = entry_of(app)
    assert entry["detail"]["code"] == NOT_DELIVERED and "payroll-audit" not in said
    assert service.runs(record.id)[0][0]["error"] == run["error"]
