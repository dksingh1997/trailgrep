"""The reports service: stored reports, the schedule, runs and their output.

    reports = app.services["reports"]
    record = reports.create(body, actor=request.principal)
    reports.tick(now)                    # the scheduler calls this once a minute
    run = reports.run_now(request, record.id)
    name, content_type, data = reports.download(record.id, run["id"])

Who a report runs as
    A scheduled run goes through `app.query` as the report's owner, with the owner's
    current roles and data scope (or, when the report was saved with an API key, as that
    key). When the owner is gone, disabled or no longer allowed to schedule reports, the
    run fails and says so. Only the owner may change a report; anyone else with
    `dashboards:write` first takes ownership, after which it runs as them. "Run now" and
    preview run as the caller.

When a report is due
    `tick(now)` looks at the latest scheduled time at or before `now`. It runs when no
    run was recorded for that time yet and the time is later than `scheduled_from` (set
    when the report is created, re-enabled or rescheduled). After the server was down
    for several scheduled times, only the latest one runs. Every due time gets exactly
    one run record, also when the run fails, so a failure is not repeated every minute.

A run is `succeeded` (output kept for download), `delivered` (also sent), or `failed`
with a reason. A part of the report that fails makes the run `failed`; its output is
kept so the failed part can be read, but it is not sent.

What a run does not hold
    A part whose query did not read every matching event (the scan limit, a read of
    the engine that stopped early, segments whose publication could not be verified)
    is a failure of the run, like a part that could not be run: `incomplete` lists such
    parts with the reason, the run is `failed`, and its output is kept, marked, and not
    sent. A part that keeps its `limit` of rows where its query returned more is what
    the limit asks for, so the run goes on and is sent; `cut` lists such parts with the
    numbers ("2 of 8 rows"), and every format says the same. `complete` is true only
    for a run with neither, with no part that failed and no section that was left out:
    a run is the whole answer to what the report asks only when it says so.

Dashboards in a report
    A dashboard has an owner and is shared with some people (`trailgrep.dashboards.sharing`).
    A report may name one only when the account that saves the report, its owner, may
    see it. A run renders it only when the account the run is made as may see it then;
    otherwise the section is left out with a note and the run goes on. And a kept run
    that holds a dashboard is read only by callers who may see that dashboard: see
    `not_readable`. A section holds query text of its own and never names a saved
    query, so there is nothing of a saved query for a report to pass on.

Sent once for a due time
    A scheduled run takes its due time in the run log in one transaction
    (`RunLog.claim`), and a due time that is taken is never run again. A run that is
    to be sent takes it before the send, with a record that says that what happened
    is not recorded yet (`UNKNOWN_OUTCOME`); what happened is then written over that
    record. So a report that went out is not sent again for the same due time: not
    when the record cannot be completed (the outcome is kept and written at a later
    tick), not when the process ends after the send (the record keeps saying that the
    outcome is not known), and not by a second process on the same file, which finds
    the due time taken and sends nothing. When the due time cannot be taken at all (a
    full disk), nothing is sent and nothing is recorded, and the next tick tries
    again. A run that failed is made once for its due time and names the next due
    time as the time the report is made again (`next_try`).

What the audit log is told of a run
    That it was made, what started it, for which due time, as which account, how it
    ended, and how much of the report it holds as numbers. For a failed run it is told
    one fixed word for what failed (`code`), and never the run's `error`: see
    `_audited`.
"""

import hashlib
import os
import re
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.api.http import Request
from trailgrep.auth import Principal
from trailgrep.dashboards import sharing
from trailgrep.server.visibility import Visibility
from trailgrep.store import NotFoundError, StoreError, ValidationError, new_id, parse_timestamp

from . import deliver as delivery
from . import model, render
from . import schedule as schedules
from .runner import Runner, cuts, first_failure, unfinished
from .runner import skipped as left_out
from .runs import DEFAULT_KEEP, RunLog

__all__ = ["NAME", "TICK_SECONDS", "ReportService", "NotOwner", "create",
           "MAX_OUTPUT_BYTES", "SCHEDULE_PERMISSION", "QUERY_PERMISSION", "UNKNOWN_OUTCOME",
           "OWNER_CANNOT_RUN", "OUTPUT_TOO_LARGE", "NOT_DELIVERED", "RUN_FAILED"]

NAME = "reports"
TICK_SECONDS = 60
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
#: What the record of a scheduled run says from the moment before it is sent until what
#: happened is written over it. Another process reads it while the report is being
#: sent, and everyone reads it when the server stopped in between: it is true of both.
UNKNOWN_OUTCOME = ("This run was recorded before the report was sent, and what happened "
                   "after that is not recorded yet. Either the report is being sent now, "
                   "or the server stopped or could not write the outcome: then it is not "
                   "known whether the report was delivered. It is not sent again for "
                   "this due time: when it did not arrive, run the report by hand.")
#: What the audit event of a failed run says failed, in place of the run's error text.
#: A part that failed gives its own code (`invalid_query`, `partial_result`,
#: `lower_bound`, `evidence_failed`, ...). These are the words for the rest: the account
#: the report runs as could not run it; the output is more than is kept for one run;
#: the report was made and could not be sent; and anything else.
OWNER_CANNOT_RUN, OUTPUT_TOO_LARGE = "owner_cannot_run", "output_too_large"
NOT_DELIVERED, RUN_FAILED = "not_delivered", "run_failed"
#: A code is a word of the program. Anything else is not passed on as one.
_CODE = re.compile(r"^[a-z][a-z0-9_]*$")
#: What an owner must still hold for the schedule to run in their name.
SCHEDULE_PERMISSION = "dashboards:write"
#: A report runs queries, so the account it runs as must be allowed to run them.
QUERY_PERMISSION = "query:run"
_GONE = {"user does not exist": "the account no longer exists",
         "user is disabled": "the account is disabled",
         "API key was revoked": "the API key the report was saved with was revoked",
         "API key has expired": "the API key the report was saved with has expired"}


class NotOwner(StoreError):
    """Someone other than the owner tried to change a report."""

    code = "forbidden"
    status = 403


def who(actor: Any) -> str:
    return getattr(actor, "username", None) or getattr(actor, "id", None) or "system"


def owner_of(actor: Any) -> Dict[str, Any]:
    """The fields that say who a report runs as."""
    kind = getattr(actor, "kind", "system")
    if actor is None or kind == "system":
        return {"owner": "system", "owner_id": None, "owner_key_id": None}
    return {"owner": who(actor), "owner_id": getattr(actor, "user_id", None),
            "owner_key_id": getattr(actor, "key_id", None) if kind == "api_key" else None}


def same_owner(body: Mapping[str, Any], actor: Any) -> bool:
    """True when `actor` is the account the report runs as."""
    mine = owner_of(actor)
    return mine["owner_id"] == body.get("owner_id") and \
        (mine["owner_id"] is not None or body.get("owner") in (None, "system"))


class ReportService(object):
    """Reports for one app."""

    def __init__(self, app: Any, transport: Any = None, runs: Optional[RunLog] = None,
                 keep: int = DEFAULT_KEEP):
        self.app = app
        self.store = app.store
        self.runner = Runner(app)
        self.transport = transport
        if runs is None:
            folder = app.config.get("data_dir") if hasattr(app.config, "get") else None
            if folder:
                os.makedirs(folder, exist_ok=True)
            runs = RunLog(os.path.join(folder, "reports.db") if folder else None, keep)
        self.log = runs
        self._ticking = threading.Lock()
        #: Scheduled runs this process is sending now: run id -> report id. A reader
        #: here is told of such a run when its outcome is known, and not for the moment
        #: the send takes, in which its record says that nothing is recorded yet.
        self._sending = {}  # type: Dict[str, str]
        #: Scheduled runs that were sent and whose outcome could not be written over
        #: their record yet: run id -> (actor, run, what failed). A later tick writes
        #: it; until then a reader here gets the outcome from this.
        self._unwritten = {}  # type: Dict[str, Tuple[Any, Dict[str, Any], Optional[str]]]

    def stop(self) -> None:
        # One more try for an outcome that is known here and not on the file yet: without
        # it the record keeps saying that the outcome is not recorded. Not while a tick
        # is running, which writes its own outcomes; stopping does not wait for it.
        if self._ticking.acquire(False):
            try:
                for run_id in list(self._unwritten):
                    try:
                        self._settle(run_id)
                    except Exception as err:  # noqa: BLE001 - stopping goes on
                        self.app.log("reports: the outcome of run %s was not recorded "
                                     "before the service stopped: %s: %s"
                                     % (run_id, type(err).__name__, err))
            finally:
                self._ticking.release()
        self.log.close()

    def _transport(self) -> Any:
        if self.transport is None:
            from trailgrep.sinks import DefaultTransport
            self.transport = DefaultTransport()
        return self.transport

    # -- stored reports -------------------------------------------------------------------

    def get(self, report_id: str) -> Any:
        return self.store.get("reports", report_id)

    def list(self, q: str = "", enabled: Optional[bool] = None, limit: int = 50,
             offset: int = 0) -> Tuple[List[Any], int]:
        """(one page of records ordered by name, how many match)."""
        needle = (q or "").strip().lower()
        found = []
        for record in self.store.list_all("reports"):
            body = record.body
            if needle and needle not in str(body.get("name") or "").lower() \
                    and needle not in str(body.get("description") or "").lower():
                continue
            if enabled is not None and (body.get("enabled", True) is not False) != enabled:
                continue
            found.append(record)
        found.sort(key=lambda record: (str(record.body.get("name") or "").lower(), record.id))
        return found[offset:offset + limit], len(found)

    def _packs(self) -> Tuple[List[str], Dict[str, str]]:
        """(the ids of the compliance packs that can be used, the reason for each pack
        file that is wrong), read from the folder the compliance service reads."""
        try:
            from trailgrep.compliance import packs as files
        except ImportError:
            return [], {}
        folder = getattr(self.app.services.get("compliance"), "folder", None)
        return files.pack_ids(folder), {entry["id"]: entry["reason"]
                                        for entry in files.invalid_packs(folder)}

    def _viewer(self, caller: Any) -> sharing.Viewer:
        """Who is asking, as far as the sharing of dashboards cares. No caller at all is
        the server itself."""
        return sharing.viewer_of(Principal.system() if caller is None else caller, self.app)

    def _sees_dashboard(self, dashboard_id: Any, viewer: sharing.Viewer,
                        kept: Optional[Mapping[str, Any]] = None) -> bool:
        """True when `viewer` may see this dashboard as it is shared now, or, when it
        has been deleted, as it was shared when `kept` was written."""
        record = self.store.find("dashboards", dashboard_id) \
            if isinstance(dashboard_id, str) else None
        body = record.body if record is not None else kept
        return body is not None and sharing.can_view(body, viewer, self.store)

    def _check_references(self, cleaned: Mapping[str, Any], caller: Any = None) -> None:
        """Refuse a report that names something that is not there, or a dashboard that
        `caller`, the account the report will run as, may not see."""
        viewer = self._viewer(caller)
        for number, section in enumerate(cleaned["sections"]):
            field = "sections.%d" % number
            if section.get("dashboard_id") and \
                    not self._sees_dashboard(section["dashboard_id"], viewer):
                # One answer for "not there" and "not yours to see": saving a report is
                # not a way to find out which dashboards exist.
                raise ValidationError(
                    "%s names a dashboard that does not exist, or that is not shared with "
                    "you: %s. A report runs with its owner's access, so it can hold only "
                    "dashboards its owner may see." % (field, section["dashboard_id"]),
                    field=field + ".dashboard_id")
            if section.get("pack"):
                known, broken = self._packs()
                if section["pack"] in broken and section["pack"] not in known:
                    raise ValidationError(
                        "%s names the compliance pack %s, which cannot be used until its "
                        "file is fixed: %s" % (field, section["pack"],
                                               broken[section["pack"]]),
                        field=field + ".pack")
                if section["pack"] not in known:
                    raise ValidationError(
                        "%s names a compliance pack that is not shipped: %s. The packs "
                        "are: %s." % (field, section["pack"], ", ".join(known) or "none"),
                        field=field + ".pack")
        chosen = model.delivery_of(cleaned)
        try:
            delivery.check_sink(self.store, chosen)
        except delivery.DeliveryProblem as err:
            raise ValidationError(str(err), field="delivery.sink_id" if (chosen or {}).get(
                "type") == "sink" else "delivery.sink")

    def _storable(self, body: Dict[str, Any], record_id: Optional[str] = None,
                  old: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """`body` in the form this store takes.

        A delivery of type `sink` belongs under `delivery`, like the other types. A
        store whose check of a report knows only `email` and `objstore` refuses it
        there, so the check is tried first (`model.store_takes`, which writes nothing).
        When it is refused the delivery goes beside `delivery` as `sink_delivery`, which
        every store takes. Either form reads back the same; see `model.delivery_of`."""
        if (body.get("delivery") or {}).get("type") != "sink" \
                or model.store_takes(self.store, body, record_id, old):
            return body
        return model.beside(body)

    @staticmethod
    def _set_by_server(body: Any, expected: Mapping[str, Any], how: str) -> None:
        """Refuse a body that tries to set what the server sets. A read returns these
        keys, so the same value sent back is fine; a different one is not ignored."""
        if not isinstance(body, Mapping):
            return
        for key, mine in (("id", "id"), ("owner", "owner"), ("created_by", "owner"),
                          ("owner_id", "owner_id"), ("owner_key_id", "owner_key_id")):
            if key in body and body[key] is not None and body[key] != expected.get(mine):
                raise ValidationError("%s is set by the server and cannot be changed by "
                                      "saving a report. %s" % (key, how), field=key)

    def create(self, body: Any, actor: Any = None) -> Any:
        expected = owner_of(actor)
        self._set_by_server(body, expected, "A new report gets its id from the server and "
                            "runs as the account that creates it (%s)." % expected["owner"])
        cleaned = model.clean(body)
        self._check_references(cleaned, actor)
        cleaned.update(owner_of(actor))
        cleaned["scheduled_from"] = model.iso(self.app.now())
        return self.store.create("reports", self._storable(cleaned), actor=actor)

    def update(self, report_id: str, body: Any, actor: Any = None,
               version: Optional[int] = None, partial: bool = False) -> Any:
        """Replace a report, or with `partial` change only the keys that were sent.
        Only the owner may; the report then runs as the credentials used for the edit."""
        record = self.get(report_id)
        old = record.body
        if not same_owner(old, actor):
            raise NotOwner("Only its owner, %s, can change this report, because it runs "
                           "with the owner's access. Take ownership first (POST /v1/reports/"
                           "%s/take-ownership); it then runs as you." % (old.get("owner"),
                                                                        report_id))
        expected = dict(old, id=record.id)
        self._set_by_server(body, expected, "To run it as another account, that account "
                            "takes ownership (POST /v1/reports/%s/take-ownership)."
                            % report_id)
        cleaned = model.clean(body, partial_from=old if partial else None)
        self._check_references(cleaned, actor)
        cleaned.update(owner_of(actor))
        moved = cleaned["schedule"] != old.get("schedule") \
            or cleaned["timezone"] != old.get("timezone") \
            or (cleaned["enabled"] and old.get("enabled") is False)
        cleaned["scheduled_from"] = model.iso(self.app.now()) if moved \
            else old.get("scheduled_from") or model.iso(self.app.now())
        return self.store.update("reports", report_id,
                                 self._storable(cleaned, report_id, old),
                                 version=record.version if version is None else version,
                                 actor=actor)

    def take_ownership(self, report_id: str, actor: Any) -> Any:
        """Make `actor` the account the report runs as."""
        def change(body: Dict[str, Any]) -> None:
            body.update(owner_of(actor))
        return self.store.mutate("reports", report_id, change, actor=actor,
                                 detail={"reason": "ownership taken"})

    def delete(self, report_id: str, actor: Any = None) -> None:
        self.store.delete("reports", report_id, actor=actor)
        self.log.forget(report_id)

    def state(self, record: Any, now: Optional[float] = None,
              request: Any = None) -> Dict[str, Any]:
        """What the list shows beside the definition: the last run and the next time.

        `last_status` alone does not say whether the last run holds all of what the
        report asks for: a run with rows or a part left out is `succeeded` or
        `delivered`. So the state carries `last_complete` and how many parts were cut,
        are incomplete or were left out. All four are None when there is no run, or
        when the run was recorded before runs said this.

        The four are made from the data the run read, like `complete`, `cut`,
        `incomplete` and `skipped` on the run itself. `request` is the caller the state
        is for: one who may not read the last run's output (`not_readable`) is told
        when the run was and how it ended, and the four are not in the state at all.
        No caller is the server itself."""
        moment = float(self.app.now() if now is None else now)
        last = self._last(record.id) or {}
        upcoming = None
        if record.body.get("enabled", True) is not False:
            try:
                upcoming = schedules.next_slot(
                    schedules.parse(record.body.get("schedule")),
                    schedules.time_zone(record.body.get("timezone")), moment)
            except schedules.ScheduleError:
                upcoming = None
        out = {"last_run_at": last.get("finished_at"), "last_status": last.get("status"),
               "last_run_id": last.get("id"), "next_run_at": model.iso(upcoming)}
        if request is None or not last or self.not_readable(request, last) is None:
            said = isinstance(last.get("complete"), bool)
            out.update({"last_complete": last["complete"] if said else None,
                        "last_cut": len(last.get("cut") or []) if said else None,
                        "last_incomplete": len(last.get("incomplete") or []) if said else None,
                        "last_skipped": len(last.get("skipped") or []) if said else None})
        return out

    def view(self, record: Any, request: Any = None) -> Dict[str, Any]:
        """A report in full, as `request`'s caller may see it: see `state`."""
        return model.view(record, self.state(record, request=request))

    def brief(self, record: Any, request: Any = None) -> Dict[str, Any]:
        """A report as a row of the list, as `request`'s caller may see it."""
        return model.brief(record, self.state(record, request=request))

    # -- who a run is for -----------------------------------------------------------------

    def _request(self, principal: Any, access: Any = None) -> Request:
        """An in-process request, so `app.query` applies this account's data scope."""
        if access is None:
            access = self.app.access.context(principal)
        request = Request.build("POST", "/v1/reports/run", principal=principal, access=access)
        request.source = "report"
        return request

    def owner_request(self, body: Mapping[str, Any]) -> Tuple[Optional[Request], Optional[str]]:
        """(a request for the account a scheduled run is for, None), or (None, the
        reason that account can no longer run it)."""
        name = body.get("owner") or "system"
        if body.get("owner_id") is None:
            if name != "system":
                return None, "The report's owner, %s, cannot be identified, so it did " \
                             "not run. Take ownership of the report to run it as you." % name
            principal = Principal.system()
        elif body.get("owner_key_id"):
            principal = Principal("api_key", user_id=body["owner_id"], username=name,
                                  key_id=body["owner_key_id"], via="report")
        else:
            principal = Principal("user", user_id=body["owner_id"], username=name,
                                  via="report")
        access = self.app.access.context(principal)
        if not access.live:
            why = _GONE.get(access.reason, access.reason or "the account is not active")
            return None, "The report runs as %s, and %s. Take ownership of the report to " \
                         "run it as you." % (name, why)
        for needed in (SCHEDULE_PERMISSION, QUERY_PERMISSION):
            if not access.allowed(needed):
                return None, "The report runs as %s, who no longer holds %s. Take ownership " \
                             "of the report to run it as you." % (name, needed)
        return self._request(principal, access), None

    # -- running --------------------------------------------------------------------------

    def _blank(self, record: Any, trigger: str, slot: Optional[float], started: float,
               ran_as: str) -> Dict[str, Any]:
        return {"id": new_id("rrun", started), "report_id": record.id,
                "report_name": record.body.get("name"), "trigger": trigger,
                "scheduled_for": model.iso(slot), "slot": slot,
                "started_at": model.iso(started), "finished_at": model.iso(started),
                "status": "failed", "error": None, "ran_as": ran_as, "period": None,
                "range": None,
                "format": record.body.get("format") or "html", "errors": 0, "files": [],
                "bytes": 0, "delivery": None, "scope": None, "skipped": [],
                "dashboards": [], "incomplete": [], "cut": [], "complete": False,
                "next_try": None}

    @staticmethod
    def _next_try(body: Mapping[str, Any], slot: Optional[float]) -> Optional[str]:
        """When a scheduled run that failed is tried again: the report's next due
        time. A failed run is made once for its due time and not again every minute."""
        if slot is None:
            return None
        try:
            found = schedules.next_slot(schedules.parse(body.get("schedule")),
                                        schedules.time_zone(body.get("timezone")), slot)
        except Exception:  # noqa: BLE001 - a schedule that no longer parses has no next time
            found = None
        return model.iso(found) if found is not None else None

    def _finish(self, actor: Any, run: Dict[str, Any], files: List[Dict[str, Any]],
                claimed: bool = False, why: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Record a run that has ended and write its audit event. `claimed`: the run
        took its due time before it was sent. `why`: for a failed run, the word for
        what failed. None for a scheduled run whose due time another process recorded
        first: that due time has its run, and this is not it."""
        run["finished_at"] = model.iso(self.app.now())
        if claimed:
            # The report went out. What happened is kept here until it is written over
            # the record: when that fails now, a later tick writes it, and the due time
            # stays taken either way.
            self._unwritten[run["id"]] = (actor, run, why)
            try:
                return self._settle(run["id"], files)
            except Exception as err:  # noqa: BLE001 - written at a later tick
                self.app.log("reports: run %s of %s was sent, and what happened could "
                             "not be recorded yet: %s: %s"
                             % (run["id"], run["report_id"], type(err).__name__, err))
                return None
        if run.get("slot") is None:
            self.log.add(run, files)
        elif not self.log.claim(run, files):
            return None
        return self._audited(actor, run, why)

    def _settle(self, run_id: str,
                files: Sequence[Mapping[str, Any]] = ()) -> Optional[Dict[str, Any]]:
        """Write the outcome of a run that was sent over its record, then its audit
        event. Raises when either cannot be written: the outcome then stays in
        `_unwritten` for the next tick, so a report that went out is not left without
        its audit event. None when there is nothing to write over, because the report
        was deleted in the meantime; the audit event is written all the same, since the
        report did go out."""
        held = self._unwritten.get(run_id)
        if held is None:
            return None             # written already
        actor, run, why = held
        kept = self.store.find("reports", run["report_id"]) is not None
        if kept:
            self.log.add(run, files)
        self._audited(actor, run, why)
        self._unwritten.pop(run_id, None)
        return run if kept else None

    def _audited(self, actor: Any, run: Dict[str, Any],
                 why: Optional[str] = None) -> Dict[str, Any]:
        """Write the audit event of a run that has ended. `why`: for a failed run, the
        word for what failed.

        The event does not carry the run's `error`. That text is put together while the
        data is read and rendered: the engine's message for a part, the note of a query
        with its counts, the words of an exception, the answer of a sink. So it can
        quote what the run read. The audit log is read with `audit:read`, also by
        people whose data scope hides those events, and an event is the same for every
        reader: what a caller who may not read the run is not told on the run, they
        are not told here. The text stays on the run, for who may read its output, and
        the event names the run. In its place the event says what failed as one fixed
        word (`code`).

        The numbers stay. They count parts and copy nothing a run read. A query that
        a run makes for an account is in the audit log itself, with how many events it
        matched and whether it read all of them (`query.run`), so the numbers tell an
        audit reader little that the log does not hold already. And the status does not
        say it: a run that was sent can hold less than the report asks for."""
        run.pop("slot", None)
        failed = run["status"] == "failed"
        if failed and not (isinstance(why, str) and _CODE.match(why)):
            why = RUN_FAILED
        self.app.audit(actor, "report.run", run["report_id"],
                       {"run_id": run["id"], "trigger": run["trigger"], "status": run["status"],
                        "ran_as": run["ran_as"], "scheduled_for": run["scheduled_for"],
                        "code": why if failed else None,
                        "complete": run["complete"], "errors": run["errors"],
                        "incomplete": len(run["incomplete"]), "cut": len(run["cut"]),
                        "skipped": len(run["skipped"])},
                       "failure" if failed else "success")
        return run

    def _held(self, body: Mapping[str, Any],
              document: Mapping[str, Any]) -> List[Dict[str, Any]]:
        """The dashboards a document holds something of, each with how it was shared at
        that moment. A reader of the run must be able to see every one of them."""
        named = {section.get("id"): section.get("dashboard_id")
                 for section in body.get("sections") or [] if section.get("dashboard_id")}
        out = []  # type: List[Dict[str, Any]]
        for section in document.get("sections") or []:
            ident = named.get(section.get("id"))
            if ident is None or section.get("status") == "skipped":
                continue
            record = self.store.find("dashboards", ident)
            if record is None or any(entry["id"] == ident for entry in out):
                continue        # a dashboard that is gone left nothing in the document
            kept = {"id": ident, "owner": record.body.get("owner"),
                    "owner_id": record.body.get("owner_id")}  # type: Dict[str, Any]
            kept.update(sharing.shown(record.body))
            out.append(kept)
        return out

    def _execute(self, record: Any, request: Request, as_of: float, trigger: str,
                 slot: Optional[float], send: bool = True,
                 period: Optional[Mapping[str, Any]] = None,
                 as_owner: bool = False) -> Optional[Dict[str, Any]]:
        """Make one run and record it. `slot` is the due time of a scheduled run. None
        when another process has that due time: nothing was sent and nothing recorded
        here. Raises when the due time could not be taken (the run log cannot be
        written): nothing was sent then either, and the due time stays due."""
        body = record.body
        started = float(self.app.now())
        run = self._blank(record, trigger, slot, started, who(request.principal))
        if period is not None:
            # A one-off period for this run only; the stored report keeps its own.
            body = dict(body, range=dict(period))
            run["range"] = dict(period)
        # The output holds what this account's data scope let through, so it is kept
        # with a name for that scope and for the built-in indexes (`_audit`, `_usage`,
        # `_detections`) the account's permissions open: see `not_readable`.
        run["scope"] = Visibility.of(request).fingerprint()
        files = []  # type: List[Dict[str, Any]]
        document = None
        to_send = False
        why = None  # type: Optional[str]     # what failed, for the audit event
        try:
            document = self.runner.document(request, body, as_of, report_id=record.id,
                                            ran_as=run["ran_as"], as_owner=as_owner)
            run["period"] = document["period"]
            run["errors"] = document["errors"]
            # Said before anything is rendered or sent, so no later step can drop it.
            run["incomplete"] = unfinished(document["sections"])
            run["cut"] = cuts(document["sections"])
            run["skipped"] = left_out(document["sections"])
            run["complete"] = not (document["errors"] or run["incomplete"] or run["cut"]
                                   or run["skipped"])
            run["dashboards"] = self._held(body, document)
            files = render.render(document, run["format"])
            total = sum(len(item["data"]) for item in files)
            if total > MAX_OUTPUT_BYTES:
                files = []
                why = OUTPUT_TOO_LARGE
                raise ValueError("The output is %d MB, more than the %d MB kept for one "
                                 "run. Narrow the queries or lower the row limits."
                                 % (total // (1024 * 1024), MAX_OUTPUT_BYTES // (1024 * 1024)))
            run["bytes"] = total
            run["files"] = [{"name": item["name"], "content_type": item["content_type"],
                             "bytes": len(item["data"]),
                             "sha256": hashlib.sha256(item["data"]).hexdigest()}
                            for item in files]
            failed = first_failure(document)
            if failed is not None:
                why = failed.get("code")
                run["error"] = "%s: %s" % (failed["where"], failed["message"]) \
                    if failed.get("where") else str(failed["message"])
                if document["errors"] > 1:
                    run["error"] += " (and %d more)" % (document["errors"] - 1)
            elif model.delivery_of(body) and send:
                to_send = True
            else:
                run["status"] = "succeeded"
        except Exception as err:  # noqa: BLE001 - the run records why it failed
            why = why or getattr(err, "code", None)
            self._failed(record, run, err)
        claimed = False
        try:
            if to_send:
                if slot is not None:
                    # The due time is taken before the send, with a record that says
                    # that what happened is not recorded yet: whatever comes after the
                    # send, this due time is not sent again. This is outside the
                    # `try` above on purpose. A run log that cannot be written raises
                    # here, so that nothing is sent and no failed run is made of it:
                    # the due time stays due, and the next tick tries again.
                    self._sending[run["id"]] = run["report_id"]
                    if not self.log.claim(dict(run, error=UNKNOWN_OUTCOME,
                                               finished_at=model.iso(self.app.now()),
                                               next_try=self._next_try(body, slot)),
                                          files):
                        return None         # another process has this due time
                    claimed = True
                try:
                    outcome = delivery.deliver(self.app, body, run, files, self._transport(),
                                               float(self.app.now()), document)
                    run["delivery"] = outcome
                    if outcome["status"] == "delivered":
                        run["status"] = "delivered"
                    else:
                        why = NOT_DELIVERED
                        run["error"] = outcome["detail"]
                except Exception as err:  # noqa: BLE001 - the run records why it failed
                    why = NOT_DELIVERED
                    self._failed(record, run, err)
            if run["status"] == "failed":
                run["next_try"] = self._next_try(body, slot)
            return self._finish(request, run, files, claimed, why)
        finally:
            # Its outcome is written, or kept in `_unwritten`: a reader may see the run.
            self._sending.pop(run["id"], None)

    def _failed(self, record: Any, run: Dict[str, Any], err: BaseException) -> None:
        """Put the reason a run failed on it, and into the server log when the reason
        is not one the caller caused."""
        run["status"] = "failed"
        run["error"] = getattr(err, "message", None) or str(err) or type(err).__name__
        if not isinstance(err, (ValueError, StoreError)) and \
                getattr(err, "status", None) is None:
            self.app.log("reports: run of %s failed: %s: %s"
                         % (record.id, type(err).__name__, err))

    def run_now(self, request: Any, report_id: str, send: bool = True,
                period: Any = None) -> Dict[str, Any]:
        """Run a report now as the caller, keep the output and, unless `send` is False,
        deliver it. The period is the report's own, counted back from now, or `period`
        for this run only: `{"start": "-30d", "end": "now"}` or two RFC 3339 times."""
        record = self.get(report_id)
        moment = float(self.app.now())
        chosen = None if period is None else model.one_off_range(period, moment)
        mine = self._request(request.principal, getattr(request, "access", None))
        return self._execute(record, mine, moment, "manual", None, send, chosen,
                             as_owner=same_owner(record.body, request.principal))

    def preview(self, request: Any, body: Any, report_id: Optional[str] = None) -> Dict[str, Any]:
        """Run a definition as the caller without keeping or sending anything."""
        cleaned = model.clean(body)
        self._check_references(cleaned, request)
        mine = self._request(request.principal, getattr(request, "access", None))
        document = self.runner.document(mine, cleaned, float(self.app.now()),
                                        report_id=report_id, ran_as=who(request.principal))
        files = render.render(document, cleaned["format"])
        failed = first_failure(document)
        incomplete, cut = unfinished(document["sections"]), cuts(document["sections"])
        return {"format": cleaned["format"], "period": document["period"],
                "ran_as": document["ran_as"], "errors": document["errors"],
                "incomplete": incomplete, "cut": cut,
                "skipped": left_out(document["sections"]),
                "complete": not (document["errors"] or incomplete or cut
                                 or document["skipped"]),
                "error": None if failed is None else "%s: %s" % (failed["where"],
                                                                 failed["message"]),
                "files": [{"name": item["name"], "content_type": item["content_type"],
                           "bytes": len(item["data"]),
                           "text": item["data"].decode("utf-8", "replace")}
                          for item in files]}

    # -- the schedule ---------------------------------------------------------------------

    def due(self, record: Any, now: float) -> Optional[float]:
        """The scheduled time (epoch seconds) that should run now, or None."""
        body = record.body
        if body.get("enabled", True) is False:
            return None
        slot = schedules.previous_slot(schedules.parse(body.get("schedule")),
                                       schedules.time_zone(body.get("timezone")), now)
        if slot is None:
            return None
        anchor = body.get("scheduled_from")
        if anchor and slot <= parse_timestamp(anchor):
            return None
        last = self.log.last_slot(record.id)
        if last is not None and slot <= last:
            return None
        return slot

    def tick(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Run every report that is due. Returns the runs that were recorded."""
        moment = float(self.app.now() if now is None else now)
        if not self._ticking.acquire(False):
            return []
        ran = []
        try:
            for run_id in list(self._unwritten):
                try:
                    done = self._settle(run_id)
                    if done is not None:
                        ran.append(done)
                except Exception as err:  # noqa: BLE001 - tried again at the next tick
                    self.app.log("reports: the outcome of run %s could not be recorded: "
                                 "%s: %s" % (run_id, type(err).__name__, err))
            for record in self.store.list_all("reports"):
                try:
                    slot = self.due(record, moment)
                    if slot is None:
                        continue
                    request, reason = self.owner_request(record.body)
                    if request is None:
                        run = self._blank(record, "schedule", slot, moment,
                                          record.body.get("owner") or "system")
                        run["error"] = reason
                        run["next_try"] = self._next_try(record.body, slot)
                        done = self._finish(Principal.system(), run, [],
                                            why=OWNER_CANNOT_RUN)
                    else:
                        done = self._execute(record, request, slot, "schedule", slot,
                                             as_owner=True)
                    if done is not None:
                        ran.append(done)
                except Exception as err:  # noqa: BLE001 - one report never stops the rest
                    self.app.log("reports: %s was skipped: %s: %s"
                                 % (record.id, type(err).__name__, err))
        finally:
            self._ticking.release()
        return ran

    # -- runs and their output ------------------------------------------------------------

    def _known(self, run: Dict[str, Any]) -> Dict[str, Any]:
        """A kept run as this process knows it: the outcome, when the run was sent
        here and what happened could not be written over its record yet."""
        held = self._unwritten.get(str(run.get("id")))
        if held is None:
            return run
        return {key: value for key, value in held[1].items() if key != "slot"}

    def _last(self, report_id: str) -> Optional[Dict[str, Any]]:
        """The newest run of a report that a reader here is told of: see `_sending`."""
        for run in self.log.list(report_id, len(self._sending) + 1):
            if run.get("id") not in self._sending:
                return self._known(run)
        return None

    def runs(self, report_id: str, limit: int = 50,
             offset: int = 0) -> Tuple[List[Dict[str, Any]], int]:
        self.get(report_id)
        # A run that is being sent here is among the newest, and is passed over.
        mine = [run_id for run_id, owner in list(self._sending.items())
                if owner == report_id and self.log.get(run_id) is not None]
        found = [self._known(run) for run in self.log.list(
            report_id, limit + len(mine), offset + len(mine) if offset else 0)
            if run.get("id") not in mine]
        return found[:limit], self.log.count(report_id) - len(mine)

    def run(self, report_id: str, run_id: str) -> Dict[str, Any]:
        found = None if run_id in self._sending else self.log.get(run_id)
        if found is None or found.get("report_id") != report_id:
            raise NotFoundError("There is no run %s of report %s. Only the last %d runs of "
                                "a report are kept." % (run_id, report_id, self.log.keep))
        return self._known(found)

    def _run_dashboards(self, run: Mapping[str, Any]) -> List[Mapping[str, Any]]:
        """The dashboards a kept run holds something of. A run made before runs kept
        this list is taken to hold every dashboard its report names now."""
        held = run.get("dashboards")
        if isinstance(held, list):
            return [entry for entry in held if isinstance(entry, Mapping)]
        record = self.store.find("reports", str(run.get("report_id")))
        sections = record.body.get("sections") or [] if record is not None else []
        return [{"id": section["dashboard_id"]} for section in sections
                if section.get("dashboard_id")]

    def not_readable(self, request: Any, run: Mapping[str, Any]) -> Optional[str]:
        """None when the caller may read this run's output, otherwise which rule stops
        them: `scope` or `dashboard`.

        The output was made with one account's data scope. A caller whose own scope is
        limited reads it only when their scope is that same one. A caller who is not
        limited reads it only when they also read every built-in index (`_audit`,
        `_usage`, `_detections`) that the account it was made as could read: no index
        pattern reaches those, so `*` alone does not give what an account with
        `audit:read` put into a run. A run that does not say which built-in indexes its
        account could read (every run kept before runs said it), or what scope it was
        made with, is read only by a caller who is not limited and reads all three
        (`Visibility.may_read_output`). And the
        output holds the panels of the report's dashboards, so the caller must be able
        to see each of those dashboards: as it is shared now, or, when it has been
        deleted since, as it was shared when the run was made."""
        if not Visibility.of(request).may_read_output(run.get("scope")):
            return "scope"
        viewer = self._viewer(request)
        for entry in self._run_dashboards(run):
            kept = entry if "visibility" in entry else None
            if self.store.find("dashboards", str(entry.get("id"))) is None and kept is None:
                continue        # nothing left to ask about
            if not self._sees_dashboard(entry.get("id"), viewer, kept):
                return "dashboard"
        return None

    def readable(self, request: Any, run: Mapping[str, Any]) -> bool:
        """True when the caller may read this run's output: see `not_readable`."""
        return self.not_readable(request, run) is None

    def download(self, report_id: str, run_id: str,
                 name: Optional[str] = None) -> Tuple[str, str, bytes]:
        """(file name, content type, bytes) of a run's output: one named file, the only
        file, or a zip of all of them."""
        run = self.run(report_id, run_id)
        files = self.log.files(run_id)
        if not files:
            raise NotFoundError("Run %s kept no output%s." % (
                run_id, ": " + run["error"] if run.get("error") else ""))
        if name:
            for item in files:
                if item["name"] == name:
                    return item["name"], item["content_type"], item["data"]
            raise NotFoundError("Run %s has no file named %s. It has: %s."
                                % (run_id, name, ", ".join(item["name"] for item in files)))
        base = render.slug(run.get("report_name")) + "-" + \
            "".join(ch for ch in str(run.get("started_at") or "") if ch.isdigit())[:12]
        return render.bundle(files, base)


def create(app: Any) -> ReportService:
    return ReportService(app)
