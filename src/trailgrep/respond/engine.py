"""Running a playbook: the preview, the steps in order, the pause for approval.

    engine = Engine(app, transport, sleep)
    engine.preview(playbook, scope, nonce)     # what each step would send, masked
    engine.advance(run_id, principal)          # run steps until done, failed or paused

Rules the engine keeps:

- Steps run in order. A failing step stops the run; the steps after it are skipped.
  The step's failure and the end of the run are one write, so a server that stops at
  any moment leaves no run in progress behind a failed step. A run that is found so
  (written by an earlier release) ends at that step when it is picked up.
- A step that requires approval is not started until the run carries every approval
  it needs: the number it recorded when it was requested, and never fewer than its
  version of the playbook asks for (`approvals_needed`). Until then the run has the
  status `pending_approval`.
- Before every step the engine checks that response actions are still switched on,
  that the playbook is still the version the run was requested for, and that this
  version is not disabled. If not, the run is cancelled with the reason.
- A failed request is tried again only when the action is idempotent and the failure
  is one that can pass (a timeout, 408, 429, 5xx). At most three attempts.
- A step found `running` with nobody running it (the server stopped in the middle) is
  repeated only when its action is idempotent and the run may still go on (see the
  checks before every step). Otherwise the step fails, with its run, and says that its
  outcome is unknown. It is never recorded as skipped: its request may have arrived.
- A repeat is the same request. The moment a step was first started is kept on the run
  (`first_started_at` of the step) and given to every attempt as `Env.started`: the
  retries of one start and the repeat after a restart. An action whose request holds a
  time takes it from there, not from the clock.
- A step is executed by whoever took it. The write that makes a step `running` gives
  it to one caller, with a token of that hold (`holder` of the step); a second caller,
  in this process or in another one that shares the data directory, starts neither
  that step nor the one after it.
- The holder of a step that is on its way says that it is alive: every
  `HEARTBEAT_SECONDS` it writes `touched_at` of the run again (`Engine.beat`, from the
  thread of a `Pulse`), for as long as the step takes.
- Only `recover` hands a step on, and only when nobody has touched the run for
  `STALE_SECONDS`. The timer asks that when it looks, and `recover` asks it again
  inside the write that hands the step on: a holder that started the step, ended it or
  said that it is alive in between keeps it.
- The outcome of a step is written by its holder and by nobody else. A caller whose
  step was handed on while it was away (a process that was held up for longer than
  `STALE_SECONDS`) and that ends the step after all changes nothing in the run: the
  record is the outcome of whoever holds the step now. The audit trail keeps what the
  late attempt did. Such a caller ends the attempt it is in and starts nothing more:
  no further attempt of that step (`holds`) and no step after it.
- Every change of state is written to the run record and to the audit trail.

The run record never holds a secret: requests are stored as `Mask.request` shows them.
"""

import copy
import hashlib
import os
import secrets as random_source
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.auth import Principal
from trailgrep.store import StoreError, kind_spec, parse_timestamp
from trailgrep.store.kinds import ValidationContext, is_secret_key
from trailgrep.store.records import timestamp

from .actions import (DEFAULT_TIMEOUT, ActionError, Env, ParamError, get_action, given,
                      promised)
from .model import step_view

__all__ = ["Engine", "Pulse", "OPEN_STATUSES", "FINAL_STATUSES", "step_key", "secrets_of",
           "store_takes", "DEFAULT_EXPIRY_HOURS", "MIN_EXPIRY_HOURS", "MAX_EXPIRY_HOURS",
           "STALE_SECONDS", "HEARTBEAT_SECONDS"]

OPEN_STATUSES = ("pending_approval", "approved", "running")
#: `expired` is stored as such only when the store takes it; see `Engine.expire`.
FINAL_STATUSES = ("succeeded", "failed", "rejected", "cancelled", "expired")
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (1.0, 3.0)
SWITCH = "respond"
#: How long a run may wait for approval: 7 days unless the setting says otherwise.
DEFAULT_EXPIRY_HOURS, MIN_EXPIRY_HOURS, MAX_EXPIRY_HOURS = 168, 1, 720
INTERRUPTED = ("The server stopped while this step was running, so its outcome is unknown. "
               "It is not repeated because the action is not idempotent. Check the target, "
               "then request a new run if it is still needed.")
#: The same for a step whose action is idempotent, in a run that may not go on
#: (`Engine.stopper`): the step is not sent again, and what it did is as unknown.
NOT_REPEATED = ("The server stopped while this step was running, so its outcome is unknown. "
                "It is not repeated because %s. Check the target, then request a new run if "
                "it is still needed.")
WHY_NOT_REPEATED = {
    "respond_disabled": "response actions are switched off",
    "playbook_changed": "the playbook was changed or deleted after this run was requested",
    "playbook_disabled": "the playbook is disabled"}

#: A run in progress that nobody has touched for this long was left behind by a server
#: that stopped, and the timer hands it on (`Engine.recover`). `touched_at` of a run is
#: written when a step starts and when it ends, and in between by the holder of the
#: step, every `HEARTBEAT_SECONDS`.
STALE_VARIABLE = "TRAILGREP_RESPOND_STALE_SECONDS"
DEFAULT_STALE_SECONDS, MIN_STALE_SECONDS, MAX_STALE_SECONDS = 180.0, 30.0, 86400.0
#: How often the holder of a step that is on its way says that it is alive.
HEARTBEAT_VARIABLE = "TRAILGREP_RESPOND_HEARTBEAT_SECONDS"
DEFAULT_HEARTBEAT_SECONDS, MIN_HEARTBEAT_SECONDS = 30.0, 1.0
#: A holder is heard at least this many times before its step counts as left behind,
#: so that one heartbeat that a busy store held up does not cost it the step.
BEATS_IN_STALE = 3


def _seconds(variable: str, default: float) -> float:
    """The number in the environment variable `variable`; `default` when it is not set
    or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    return default if found != found else found


def _stale_seconds() -> float:
    """`TRAILGREP_RESPOND_STALE_SECONDS`, read once when the program starts: from 30
    seconds to a day; 180 when it is not set or is no number."""
    found = _seconds(STALE_VARIABLE, DEFAULT_STALE_SECONDS)
    return max(MIN_STALE_SECONDS, min(found, MAX_STALE_SECONDS))


def _heartbeat_seconds(stale: float) -> float:
    """`TRAILGREP_RESPOND_HEARTBEAT_SECONDS`, read once when the program starts: from 1
    second to a third of the stale time; 30 when it is not set or is no number."""
    found = _seconds(HEARTBEAT_VARIABLE, DEFAULT_HEARTBEAT_SECONDS)
    return max(MIN_HEARTBEAT_SECONDS, min(found, stale / BEATS_IN_STALE))


STALE_SECONDS: float = _stale_seconds()
HEARTBEAT_SECONDS: float = _heartbeat_seconds(STALE_SECONDS)


class _Stop(Exception):
    """The run is no longer in a state in which a step may start."""


class Pulse(object):
    """The heartbeat of the holder of a step: calls `beat()` every `period` seconds from
    a thread of its own, from `__enter__` to `__exit__`.

    It ends for good when `beat()` answers False: the step is no longer this holder's.
    A beat that raises, as when the store is busy, is made up for by the next one a
    period later; `log` is told the first time. The thread only waits and beats. The
    step runs on the thread that entered, which never waits for this one.

    A process that has no thread left to give does not lose its step for that: the
    step goes on without a heartbeat, as steps did before there was one, and `log` is
    told. A step that has been marked as started must not end there, with nothing
    sent and nobody carrying it out."""

    def __init__(self, beat: Callable[[], bool], period: float,
                 log: Optional[Callable[[str], Any]] = None):
        self._beat, self._period, self._log = beat, float(period), log
        self._over = threading.Event()
        self._thread = threading.Thread(target=self._run, name="respond-heartbeat")
        self._thread.daemon = True
        self._started = False

    def __enter__(self) -> "Pulse":
        try:
            self._thread.start()
            self._started = True
        except RuntimeError as err:     # "can't start new thread"
            if self._log is not None:
                self._log("respond: a step is carried out without its heartbeat, which "
                          "could not start: %s" % err)
        return self

    def __exit__(self, *exc: Any) -> None:
        self._over.set()

    def join(self, timeout: Optional[float] = None) -> bool:
        """Wait for the thread to end; True when it has, or when it never started."""
        if not self._started:
            return True
        self._thread.join(timeout)
        return not self._thread.is_alive()

    def _run(self) -> None:
        told = False
        while not self._over.wait(self._period):
            try:
                if not self._beat():
                    return
            except Exception as err:  # noqa: BLE001 - the next beat makes up for this one
                if not told and self._log is not None:
                    told = True
                    self._log("respond: a step could not say that it is still on its "
                              "way: %s: %s" % (type(err).__name__, err))


def _close(body: Dict[str, Any], status: str, error: Optional[str], moment: str) -> None:
    """End the run in `body`: its final status, and what did not start is skipped."""
    body["status"] = status
    body["finished_at"] = body["touched_at"] = moment
    if error:
        body["error"] = error
    for step in body.get("results") or []:
        if step.get("status") in ("pending", "awaiting_approval"):
            step["status"] = "skipped"


def _count(value: Any) -> int:
    """A number of approvals as it is stored: a whole number from 1, or 1."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return 1
    return value


def _failed_at(step: Dict[str, Any]) -> str:
    """What a run says of the step that failed it."""
    return "Step %s (%s) failed: %s" % (step.get("step"), step.get("action"),
                                         step.get("error"))


def store_takes(store: Any, body: Dict[str, Any], run_id: Optional[str] = None,
                old: Optional[Dict[str, Any]] = None) -> bool:
    """True when the store's own check of a run accepts `body` as it is.

    This runs the hooks the store would run on a write, on a copy, and writes nothing.
    It is how `Engine.expire` finds out whether this store knows the state `expired`:
    by trying, not by reading the store's list of states."""
    context = ValidationContext(store, "playbook_runs", run_id, old,
                                "create" if old is None else "update")
    trial = copy.deepcopy(body)
    try:
        for hook in list(kind_spec("playbook_runs").validators):
            hook(trial, context)
    except StoreError:
        return False
    return True


def _span(hours: int) -> str:
    if hours % 24 == 0:
        return "%d day%s" % (hours // 24, "" if hours == 24 else "s")
    return "%d hour%s" % (hours, "" if hours == 1 else "s")


def step_key(nonce: str, step_id: str) -> str:
    """The idempotency key of one step of one run: the same for every attempt."""
    return hashlib.sha256(("%s/%s" % (nonce, step_id)).encode("utf-8")).hexdigest()[:32]


def secrets_of(value: Any, secret: bool = False) -> List[str]:
    """Every secret text inside a step's settings, found by name as the store finds it."""
    if isinstance(value, dict):
        found = []  # type: List[str]
        for key, item in value.items():
            found.extend(secrets_of(item, secret or is_secret_key(str(key))))
        return found
    if isinstance(value, list):
        return [text for item in value for text in secrets_of(item, secret)]
    return [value] if secret and isinstance(value, str) and value else []


def actor_of(requester: Optional[Dict[str, Any]]) -> Principal:
    """The principal a run's own changes (notes, cases, lookup rows) are recorded under."""
    who = requester or {}
    if who.get("kind") not in ("user", "api_key"):
        return Principal.system()
    return Principal(who["kind"], user_id=who.get("user_id"), username=who.get("name"),
                     key_id=who.get("key_id"), via="playbook")


class Engine(object):
    def __init__(self, app: Any, transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None):
        self.app = app
        self._transport = transport
        self.sleep = sleep or time.sleep
        #: What keeps a step that is on its way alive: called with the beat, the
        #: period and a log, and entered for as long as the step takes.
        self.pulse = Pulse  # type: Callable[..., Any]
        self._lock = threading.Lock()
        self._active = set()  # type: set

    # -- small helpers -----------------------------------------------------------

    def transport(self) -> Any:
        if self._transport is None:
            from trailgrep.sinks import DefaultTransport
            self._transport = DefaultTransport()
        return self._transport

    def switched_on(self) -> bool:
        value = self.app.store.get_setting(SWITCH, None)
        return not (isinstance(value, dict) and value.get("enabled") is False)

    def stamp(self) -> str:
        return timestamp(self.app.now())

    def expiry_hours(self) -> int:
        """How long a run may wait for approval, from the `respond` setting."""
        value = self.app.store.get_setting(SWITCH, None)
        hours = value.get("approval_expiry_hours") if isinstance(value, dict) else None
        if isinstance(hours, bool) or not isinstance(hours, int) \
                or not MIN_EXPIRY_HOURS <= hours <= MAX_EXPIRY_HOURS:
            return DEFAULT_EXPIRY_HOURS
        return hours

    def expires_at(self, run: Dict[str, Any]) -> Optional[float]:
        """When a waiting run stops waiting, in epoch seconds; None when it is not
        waiting."""
        if run.get("status") != "pending_approval":
            return None
        try:
            since = parse_timestamp(str(run.get("waiting_since") or run.get("touched_at")
                                        or run.get("requested_at")))
        except (ValueError, TypeError):
            return None
        return since + self.expiry_hours() * 3600.0

    def expire(self, run_id: str, principal: Any) -> Any:
        """Close a run that waited too long.

        It is stored with the status `expired` when the store's check of a run takes
        that state (`store_takes`). A store whose list of run states has no `expired`
        refuses it, and the run is then stored as `cancelled`. Either way it gets
        `expired_at`, which is what marks an expired run, and it is shown and filtered
        as `expired`; see `runs.shown_status` and `runs.run_filters`."""
        hours = self.expiry_hours()
        moment = self.stamp()
        reason = ("Nobody approved this run within %s, so it expired and its remaining steps "
                  "were skipped. Request a new run if it is still needed." % _span(hours))

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") != "pending_approval":
                raise _Stop()
            old = copy.deepcopy(body)
            body.update({"status": "expired", "expired_at": moment, "finished_at": moment,
                         "touched_at": moment, "error": reason})
            for step in body.get("results") or []:
                if step.get("status") in ("pending", "awaiting_approval"):
                    step["status"] = "skipped"
            if not store_takes(self.app.store, body, run_id, old):
                body["status"] = "cancelled"

        try:
            record = self.app.store.mutate("playbook_runs", run_id, change, actor=principal)
        except _Stop:
            return self.app.store.get("playbook_runs", run_id)
        self.audit(principal, "playbook_run.expire", run_id, record.body,
                   {"status": "expired", "waiting_since": record.body.get("waiting_since"),
                    "approval_expiry_hours": hours,
                    "approvals": len(record.body.get("approvals") or [])})
        return record

    def audit(self, principal: Any, action: str, run_id: str, run: Dict[str, Any],
              detail: Optional[Dict[str, Any]] = None, outcome: str = "success") -> None:
        shown = {"playbook_id": run.get("playbook_id"), "status": run.get("status")}
        shown.update(detail or {})
        self.app.audit(principal, action, {"kind": "playbook_run", "id": run_id,
                                           "name": run.get("playbook_name")}, shown, outcome)

    def is_active(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._active

    # -- one step ----------------------------------------------------------------

    def attempt(self, step: Dict[str, Any], scope: Dict[str, Any], key: str, dry: bool,
                actor: Any, started: Optional[float] = None
                ) -> Tuple[Dict[str, Any], Optional[ActionError]]:
        """Run or preview one step once. Returns what is kept (masked) and the error.
        `started` is the moment the step was first started in its run (`Env.started`);
        without it, as in a preview, it is the clock now."""
        params = step.get("params") or {}
        env = Env(self.app, params, scope, None if dry else self.transport(), dry,
                  step.get("timeout_seconds") or DEFAULT_TIMEOUT, key, actor, self.app.now(),
                  secrets_of(params), self.sleep, started)
        error = None  # type: Optional[ActionError]
        detail = {}  # type: Any
        try:
            detail = get_action(step.get("action")).run(env) or {}
        except ActionError as err:
            error = err
        except ParamError as err:
            error = ActionError(err.message)
        except Exception as err:  # noqa: BLE001 - a fault in one action must not escape
            error = ActionError("The step failed inside Trailgrep (%s)." % type(err).__name__)
            self.app.log("respond: %s raised %s: %s" % (step.get("action"), type(err).__name__,
                                                        env.mask.text(str(err))))
        kept = {"summary": env.mask.known(env.summary), "requests": env.requests,
                "detail": env.mask.value(detail) if isinstance(detail, dict) else {},
                "error": env.mask.text(error.message) if error is not None else None}
        return kept, error

    def preview(self, playbook: Any, scope: Dict[str, Any], nonce: str) -> List[Dict[str, Any]]:
        """Every step as it would run, built by the code that would run it. `playbook` is
        the revealed record. Nothing is sent and nothing is changed.

        A step that reads what an earlier step gives back (`steps.<id>.<name>`) is built
        with what the dry run of that step knows and a stand-in for the rest."""
        out = []
        scope = dict(scope, steps={})
        for step in playbook.body.get("steps") or []:
            shown = step_view(step)
            key = step_key(nonce, step.get("id") or "")
            kept, _error = self.attempt(step, scope, key, True, None)
            try:
                scope["steps"][step.get("id") or ""] = promised(
                    get_action(step.get("action")), step.get("id") or "", kept["detail"])
            except ParamError:
                pass  # an action that no longer exists gives nothing back
            out.append({"step": shown.get("id"), "name": shown.get("name"),
                        "action": shown.get("action"), "risk": shown.get("risk"),
                        "requires_approval": shown.get("requires_approval"),
                        "idempotent": shown.get("idempotent"),
                        "idempotency_key": key, "status": "pending", "attempts": 0,
                        "started_at": None, "finished_at": None, "summary": kept["summary"],
                        "requests": kept["requests"], "detail": kept["detail"],
                        "error": kept["error"]})
        return out

    # -- a run -------------------------------------------------------------------

    def stopper(self, run: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """Why the next step of this run may not start, as an error code and a sentence,
        or None.

        A run is of one version of its playbook, and that version is not disabled:
        `run` refuses a disabled playbook, and disabling one is a save, which gives it
        a new version. A run that names a version which is disabled was recorded
        during that save by an earlier release, which read the playbook twice. It is
        stopped here as a run of a disabled playbook."""
        if not self.switched_on():
            return ("respond_disabled",
                    "Response actions are switched off, so no further step was started.")
        record = self.app.store.find("playbooks", run.get("playbook_id") or "")
        if record is None:
            return "playbook_changed", "The playbook was deleted after this run was requested."
        if record.version != run.get("playbook_version"):
            return "playbook_changed", ("The playbook was changed after this run was "
                                        "requested. Request a new run to use the current "
                                        "version.")
        if record.body.get("enabled") is False:
            return "playbook_disabled", ("The playbook is disabled, so no further step of "
                                         "this run was started. Enable it and request a "
                                         "new run.")
        return None

    def blocked(self, run: Dict[str, Any]) -> Optional[str]:
        """Why the next step of this run may not start, or None."""
        found = self.stopper(run)
        return None if found is None else found[1]

    def approvals_needed(self, run: Dict[str, Any]) -> int:
        """How many different people must approve `run`: what the run recorded when it
        was requested, and never fewer than its version of the playbook asks for.

        The two are the same for every run this release creates: a run is made from one
        read of its playbook. An earlier release read the playbook twice, and a run that
        was requested during a save could record the version and the steps of the saved
        playbook with the number of approvals of the one before. The playbook as it is
        stored is looked at only while it is still the version the run names, which is
        the version whose steps the run would send; any other is not this run's
        business (and stops it: `stopper`)."""
        recorded = _count(run.get("approvals_required"))
        record = self.app.store.find("playbooks", run.get("playbook_id") or "")
        if record is None or record.version != run.get("playbook_version"):
            return recorded
        return max(recorded, _count(record.body.get("approvals_required")))

    def approved(self, run: Dict[str, Any]) -> bool:
        """True when the run carries every approval it needs (`approvals_needed`). A run
        that was approved by an earlier release names who approved it and may keep no
        list of the approvals: it counts as one."""
        if not run.get("approved_by"):
            return False
        given = run.get("approvals")
        count = len(given) if isinstance(given, list) and given else 1
        return count >= self.approvals_needed(run)

    def finish(self, run_id: str, status: str, error: Optional[str], principal: Any,
               action: str = "playbook_run.finish") -> Any:
        """Close a run: set its final status, skip what did not start, audit."""
        moment = self.stamp()

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") in FINAL_STATUSES:
                raise _Stop()
            _close(body, status, error, moment)

        try:
            record = self.app.store.mutate("playbook_runs", run_id, change, actor=principal)
        except _Stop:
            return self.app.store.get("playbook_runs", run_id)
        self.audit(principal, action, run_id, record.body, {"error": error},
                   "failure" if status == "failed" else "success")
        return record

    def _failed(self, run_id: str, principal: Any) -> Any:
        """The record of a run that a failed step has ended, with the audit event of
        its end. The end itself was written with the step (`_step`, `recover`). A run
        that was closed another way in the meantime has had its own event."""
        record = self.app.store.get("playbook_runs", run_id)
        if record.body.get("status") == "failed":
            self.audit(principal, "playbook_run.finish", run_id, record.body,
                       {"error": record.body.get("error")}, "failure")
        return record

    def _pause(self, run_id: str, index: int, principal: Any) -> Any:
        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in ("running", "approved"):
                raise _Stop()
            body["status"] = "pending_approval"
            body["touched_at"] = body["waiting_since"] = self.stamp()
            body["results"][index]["status"] = "awaiting_approval"
            # A run that comes here already approved was approved by fewer people than
            # it needs (`approved`). It waits again, for the number it needs; the
            # approvals it has still count.
            needed = self.approvals_needed(body)
            if needed > _count(body.get("approvals_required")):
                body["approvals_required"] = needed
            for key in ("approved_by", "approved_at", "approver", "approval_comment"):
                body.pop(key, None)

        record = self.app.store.mutate("playbook_runs", run_id, change, actor=principal)
        step = record.body["results"][index]
        self.audit(principal, "playbook_run.pending_approval", run_id, record.body,
                   {"step": step.get("step"), "action": step.get("action")})
        return record

    def _step(self, run_id: str, index: int, principal: Any) -> bool:
        """Run the step at `index`. True when it succeeded. A step that failed has
        ended its run in the same write: there is no moment at which the store holds a
        run in progress whose step has failed."""
        store = self.app.store
        moment = self.stamp()
        token = random_source.token_hex(8)   # this hold of the step, and no other

        def start(body: Dict[str, Any]) -> None:
            if body.get("status") not in ("running", "approved"):
                raise _Stop()
            result = body["results"][index]
            if result.get("status") != "pending":
                # This write is what gives the step to one caller. Whoever comes second
                # (another process that read the run when the step was still pending)
                # finds it taken, or done, and starts nothing.
                raise _Stop()
            body["status"] = "running"
            body["touched_at"] = moment
            if not body.get("started_at"):
                body["started_at"] = moment
            if not result.get("first_started_at"):
                # Written once and never again. A step that an earlier release left
                # interrupted has only `started_at`, the start of that attempt.
                result["first_started_at"] = result.get("started_at") or moment
            result.update({"status": "running", "started_at": moment,
                           "finished_at": None, "error": None, "holder": token})

        run = store.mutate("playbook_runs", run_id, start, actor=principal).body
        planned = run["results"][index]
        try:
            first = parse_timestamp(str(planned.get("first_started_at")))
        except (StoreError, ValueError, TypeError):  # not a time: a record changed by hand
            first = parse_timestamp(moment)
        self.audit(principal, "playbook_run.step", run_id, run, {
            "step": planned.get("step"), "action": planned.get("action"),
            "step_status": "running", "idempotency_key": planned.get("idempotency_key")})
        attempts, kept = 0, {}  # type: Tuple[int, Dict[str, Any]]
        error = None  # type: Optional[ActionError]
        # From here to the end of the last attempt the step is on its way, and says so.
        with self.pulse(lambda: self.beat(run_id, index, token, principal),
                        HEARTBEAT_SECONDS, self.app.log):
            try:
                playbook = store.reveal("playbooks", run["playbook_id"])
                if playbook.version != run.get("playbook_version"):
                    raise ActionError("The playbook was changed while this run was in "
                                      "progress.")
                step = playbook.body["steps"][index]
                scope = {"alert": run.get("alert") or {}, "input": run.get("input") or {},
                         "run": {"id": run_id, "requested_by": run.get("requested_by"),
                                 "requested_at": run.get("requested_at"),
                                 "trigger": run.get("trigger")},
                         "playbook": {"id": playbook.id, "name": playbook.body.get("name")},
                         # what the steps before this one gave back, as kept on the run
                         "steps": {str(done.get("step")): given(done.get("detail"))
                                   for done in run["results"][:index]
                                   if done.get("status") == "succeeded"}}
                idempotent = get_action(step["action"]).is_idempotent(
                    step.get("params") or {})
                actor = actor_of(run.get("requester"))
                while True:
                    attempts += 1
                    kept, error = self.attempt(step, scope, planned["idempotency_key"],
                                               False, actor, first)
                    if error is None or not (error.retryable and idempotent
                                             and attempts < MAX_ATTEMPTS):
                        break
                    self.sleep(BACKOFF_SECONDS[attempts - 1])
                    if not self.holds(run_id, index, token):
                        # Handed on while this caller was away. Whoever holds the step
                        # now sends it again; this caller sends nothing more for it.
                        break
                if error is not None and error.retryable and not idempotent:
                    kept["error"] = "%s It was not tried again because this action is not " \
                                    "idempotent; check the target before running it again." \
                                    % kept["error"]
            except (StoreError, ActionError, ParamError, LookupError) as err:
                error = err if isinstance(err, ActionError) else ActionError(
                    "The step could not be prepared: %s"
                    % (getattr(err, "message", None) or err))
                kept = {"error": error.message, "requests": []}
        done = self.stamp()

        def finish(body: Dict[str, Any]) -> None:
            result = body["results"][index]
            if result.get("status") != "running" or result.get("holder") != token:
                # Handed on while this caller was away, and perhaps done again or
                # written off since. The record is the new holder's.
                raise _Stop()
            body["touched_at"] = done
            result.update({key: value for key, value in kept.items()
                           if key != "summary" or value})
            result.update({"status": "failed" if error is not None else "succeeded",
                           "attempts": attempts, "finished_at": done})
            result.pop("holder", None)
            if error is not None and body.get("status") not in FINAL_STATUSES:
                _close(body, "failed", _failed_at(result), done)

        try:
            run = store.mutate("playbook_runs", run_id, finish, actor=principal).body
        except _Stop:
            self._late(run_id, planned, attempts, kept, error, principal)
            raise
        self.audit(principal, "playbook_run.step", run_id, run, {
            "step": planned.get("step"), "action": planned.get("action"),
            "step_status": run["results"][index]["status"], "attempts": attempts,
            "error": run["results"][index].get("error")},
            "failure" if error is not None else "success")
        return error is None

    def _late(self, run_id: str, planned: Dict[str, Any], attempts: int,
              kept: Dict[str, Any], error: Optional[ActionError], principal: Any) -> None:
        """A step ended in this caller after it had been handed on. Nothing of the run is
        changed. The audit trail keeps what this attempt did, which the run cannot say:
        `step_status` is `late`, and `late_outcome` is how the attempt ended."""
        record = self.app.store.find("playbook_runs", run_id)
        if record is None:
            return
        self.audit(principal, "playbook_run.step", run_id, record.body, {
            "step": planned.get("step"), "action": planned.get("action"),
            "step_status": "late",
            "late_outcome": "failed" if error is not None else "succeeded",
            "attempts": attempts, "error": kept.get("error")},
            "failure" if error is not None else "success")

    def holds(self, run_id: str, index: int, token: str) -> bool:
        """True while the step at `index` is with the holder that has `token`. A look,
        not a write: it is asked before another attempt of the step. A store that
        cannot be read counts as yes; the write of the outcome asks again, and that
        one decides."""
        try:
            record = self.app.store.find("playbook_runs", run_id)
        except StoreError:
            return True
        steps = (record.body.get("results") or []) if record is not None else []
        return index < len(steps) and steps[index].get("status") == "running" \
            and steps[index].get("holder") == token

    def beat(self, run_id: str, index: int, token: str, principal: Any = None) -> bool:
        """The holder of a step that is on its way says that it is alive: `touched_at` of
        the run becomes now, so that the timer does not take the run for one that was
        left behind. False, with nothing written, when the step is no longer this
        holder's: it was handed on, or the run has ended or is gone."""
        moment = self.stamp()

        def change(body: Dict[str, Any]) -> None:
            steps = body.get("results") or []
            if body.get("status") != "running" or not index < len(steps) \
                    or steps[index].get("status") != "running" \
                    or steps[index].get("holder") != token:
                raise _Stop()
            body["touched_at"] = moment

        try:
            # The store records every write of a run. This one says what it is.
            self.app.store.mutate("playbook_runs", run_id, change,
                                  actor=Principal.system() if principal is None
                                  else principal, detail={"reason": "heartbeat"})
        except _Stop:
            return False
        except StoreError as err:
            if getattr(err, "status", None) == 404:
                return False
            raise
        return True

    def advance(self, run_id: str, principal: Any) -> Any:
        """Run the steps of a run until it finishes, fails, or reaches a step that waits
        for approval. Returns the run record. Safe to call again: a run that is being
        advanced by another call, or that is not in progress, is returned as it is."""
        store = self.app.store
        with self._lock:
            if run_id in self._active:
                return store.get("playbook_runs", run_id)
            self._active.add(run_id)
        try:
            while True:
                record = store.get("playbook_runs", run_id)
                run = record.body
                if run.get("status") not in ("running", "approved"):
                    return record
                reason = self.blocked(run)
                if reason:
                    return self.finish(run_id, "cancelled", reason, principal,
                                       "playbook_run.cancel")
                steps = run.get("results") or []
                broken = next((step for step in steps if step.get("status") == "failed"),
                              None)
                if broken is not None:
                    # In progress behind a failed step: an earlier release wrote the
                    # step and the end of the run apart, and stopped in between. The
                    # run ends there. To go on to the next step would run what the
                    # failure was to stop, and call the run succeeded.
                    return self.finish(run_id, "failed", _failed_at(broken), principal)
                if any(step.get("status") == "running" for step in steps):
                    # A step is with whoever started it: another process on the same
                    # data directory. That one carries on with the run. This call does
                    # not start the step after it, and does not end the run under it.
                    # If the holder has stopped, `recover` hands the step on.
                    return record
                index = next((i for i, step in enumerate(steps)
                              if step.get("status") == "pending"), None)
                if index is None:
                    return self.finish(run_id, "succeeded", None, principal)
                if steps[index].get("requires_approval") and not self.approved(run):
                    return self._pause(run_id, index, principal)
                if not self._step(run_id, index, principal):
                    return self._failed(run_id, principal)
        except _Stop:
            return store.get("playbook_runs", run_id)
        finally:
            with self._lock:
                self._active.discard(run_id)

    def untouched(self, run: Dict[str, Any], now: float) -> bool:
        """True when nobody has touched `run` for `STALE_SECONDS` before `now`: no step
        of it started or ended, and the holder of a step did not say that it is alive.
        A run whose time cannot be read counts as untouched."""
        try:
            touched = parse_timestamp(str(run.get("touched_at") or run.get("requested_at")))
        except (StoreError, ValueError, TypeError):
            return True
        return now - touched >= STALE_SECONDS

    def recover(self, run_id: str, principal: Any, now: Optional[float] = None) -> Any:
        """Pick up a run that was left in progress by a server that stopped. Returns the
        run record, picked up or not. See `hand_on`."""
        record = self.hand_on(run_id, principal, now)
        return self.app.store.get("playbook_runs", run_id) if record is None else record

    def hand_on(self, run_id: str, principal: Any, now: Optional[float] = None) -> Any:
        """Take a run that is in progress over from whoever had it, and carry it on.
        Returns the run record, or None when the run was not taken over.

        A step found `running` loses its holder. It is started again when its action is
        idempotent and the run may go on (`stopper`), and written off with the run
        otherwise: a step that was on its way is never left as one that was not
        started, because its request may have arrived. With `now`, as the timer
        calls it, the run is taken over only if nobody touched it for `STALE_SECONDS`
        before `now`, and that is asked inside this write, of the run as it is stored
        at that moment. What the timer read a moment before does not count: a holder
        that has started, ended or kept alive a step since keeps its step."""
        if self.is_active(run_id):
            return None
        interrupted = []  # type: List[int]

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in ("running", "approved"):
                raise _Stop()
            if now is not None and not self.untouched(body, now):
                raise _Stop()
            del interrupted[:]          # the store may call this more than once
            moment = self.stamp()
            body["touched_at"] = moment
            steps = body.get("results") or []
            stop = self.stopper(body)
            for index, step in enumerate(steps):
                if step.get("status") != "running":
                    continue
                step.pop("holder", None)    # whoever had the step has lost it
                if step.get("idempotent") is True and stop is None:
                    step["status"] = "pending"
                    continue
                # To hand this step to `advance` as pending would end the run there as
                # cancelled and show the step as skipped, as if nothing had been sent.
                why = INTERRUPTED if step.get("idempotent") is not True \
                    else NOT_REPEATED % WHY_NOT_REPEATED.get(stop[0], stop[1])
                step.update({"status": "failed", "error": why, "finished_at": moment})
                interrupted.append(index)
            if interrupted:
                # The step is written off and the run ends, in this one write.
                _close(body, "failed", _failed_at(steps[interrupted[0]]), moment)

        try:
            record = self.app.store.mutate("playbook_runs", run_id, change, actor=principal)
        except _Stop:
            return None
        self.audit(principal, "playbook_run.recover", run_id, record.body,
                   {"interrupted_steps": len(interrupted)})
        if interrupted:
            return self._failed(run_id, principal)
        return self.advance(run_id, principal)
