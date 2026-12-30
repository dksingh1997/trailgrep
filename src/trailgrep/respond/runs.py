"""Runs of a playbook: asking for one, the dry run, approval, rejection, cancelling.

These are the methods of the respond service that deal with runs; `service.py` adds the
playbooks themselves, the off switch and the timer.

Who may do what is decided in two places. The route checks the permission (`alerts:write`
to ask for a run, `settings:write` to approve or reject). `approve` checks again here,
and adds the rule a permission cannot express: the approver is a person or an API key,
never the system, and is not the one who asked for the run. An API key counts as its
owner and as whoever created it, so a person cannot approve their own request through
a key, their own or one they created in another user's name.

A playbook may ask for more than one approval (`approvals_required`). Each approval must
come from a different person, by the same test, and the run carries on only when the
last one is given. The number is the one the run recorded when it was requested, and
never fewer than its version of the playbook asks for (`Engine.approvals_needed`): a run
that an earlier release recorded during a save of its playbook can say fewer. A run
that waits longer than the approval expiry (7 days unless the playbook settings say
otherwise) expires: the timer closes it, and so does the first attempt to approve it
after that time.

Who has approved a run is asked twice: before anything is done, so that a refusal costs
nothing, and again inside the write that counts the approval (`approve`), of the run as
it is stored at that moment. Two requests of one person that arrive together, in this
process or in two that share the data directory, both pass the first look; only the
write is one at a time, so only there is the second one seen to be a second one.
"""

import secrets as random_source
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.api.http import ApiError
from trailgrep.auth import Principal
from trailgrep.auth.permissions import ACTION_PERMISSIONS
from trailgrep.store import StoreError
from trailgrep.store.records import timestamp

from . import model
from .builtin import find_alert
from .engine import FINAL_STATUSES, OPEN_STATUSES

__all__ = ["RunsMixin", "APPROVE_PERMISSION", "RUN_PERMISSION", "RUN_STATES", "people_behind",
           "principal_of", "run_filters", "same_person", "shown_status", "who"]

#: The states a run is shown in. A store that does not know `expired` keeps such a run
#: as cancelled with `expired_at`; see `Engine.expire`.
RUN_STATES = ("running", "pending_approval", "approved", "succeeded", "failed", "rejected",
              "cancelled", "expired")

RUN_PERMISSION = ACTION_PERMISSIONS["playbooks.run"]
APPROVE_PERMISSION = ACTION_PERMISSIONS["playbook_runs.approve"]
RATE_WINDOW_SECONDS = 3600
MAX_INPUT_KEYS = 20
OFF_MESSAGE = ("Response actions are switched off. Someone with the settings:write "
               "permission can switch them on again in the playbook settings.")


class _NotCounted(Exception):
    """Raised inside the write of an approval: the run as it is stored says that this
    person may not give it. `problem` is the reason and the sentence for the caller."""

    def __init__(self, problem: Tuple[str, str]):
        Exception.__init__(self, problem[1])
        self.problem = problem


class _Refused(Exception):
    """Raised inside the transaction that creates a run: no run is created, and the
    refusal is recorded as a denied request once the transaction has ended (what is
    written inside a transaction that is undone is undone with it)."""

    def __init__(self, error: ApiError, target: Dict[str, Any], detail: Dict[str, Any]):
        Exception.__init__(self, str(error))
        self.error, self.target, self.detail = error, target, detail


def principal_of(request: Any) -> Any:
    found = getattr(request, "principal", request)
    return Principal.system() if found is None else found


def who(principal: Any) -> Dict[str, Any]:
    """The identity kept on a run: enough to show a name and to tell two people apart."""
    return {"kind": principal.kind, "id": principal.id, "user_id": principal.user_id,
            "key_id": principal.key_id, "name": principal.username or principal.id}


def people_behind(store: Any, kind: Any, key_id: Any, user_id: Any) -> List[str]:
    """Every user who may be acting through a credential: its owner and, for an API key,
    whoever created the key, and whoever created that creator's key, and so on. Someone
    who may manage keys can create one in another user's name, so the owner alone does
    not say who holds the key."""
    found = []  # type: List[str]
    if user_id:
        found.append(str(user_id))
    current = key_id if kind == "api_key" else None
    for _ in range(8):  # a chain of keys that created keys ends quickly; never loop
        if not current or store is None:
            break
        try:
            record = store.get("api_keys", str(current))
        except (StoreError, KeyError, LookupError):
            break
        owner = record.body.get("user_id")
        if owner and str(owner) not in found:
            found.append(str(owner))
        # The person behind the credential that made this key, kept on the key itself, so
        # the chain still ends at a person after the key that made it is revoked.
        maker = record.body.get("created_by_user_id")
        if maker and str(maker) not in found:
            found.append(str(maker))
        creator = getattr(record, "created_by", None)
        if not creator or creator == "system":
            break
        if str(creator).startswith("key_"):
            current = creator
            continue
        if str(creator) not in found:
            found.append(str(creator))
        break
    return found


def same_person(requester: Dict[str, Any], principal: Any, store: Any = None) -> bool:
    """Did the person behind `principal` also ask for the run?

    With a store the answer also covers keys made in someone else's name: the approver
    counts as the requester when either credential was created by the other's person.
    Without one, only the owner of the credential is compared."""
    if requester.get("kind") not in ("user", "api_key"):
        return False
    if requester.get("user_id") and requester["user_id"] == principal.user_id:
        return True
    if bool(requester.get("id")) and requester["id"] == principal.id:
        return True
    if store is None:
        return False
    asked = set(requester.get("behind") or ())
    asked.update(people_behind(store, requester.get("kind"), requester.get("key_id"),
                               requester.get("user_id")))
    approving = people_behind(store, principal.kind, principal.key_id, principal.user_id)
    return any(person in asked for person in approving)


def shown_status(body: Dict[str, Any]) -> Any:
    """The state a run is shown in. A run with `expired_at` is expired, whether the
    store kept it as `expired` or, where it does not know that state, as `cancelled`."""
    return "expired" if body.get("expired_at") else body.get("status")


def run_filters(playbook_id: Optional[str] = None, status: Any = None,
                alert_id: Optional[str] = None) -> Dict[str, Any]:
    """Store filters for a list of runs. `status` is a state as it is shown."""
    filters = {}  # type: Dict[str, Any]
    if playbook_id:
        filters["playbook_id"] = playbook_id
    if status == "expired":
        # both stored forms: see Engine.expire
        filters.update({"status": ["expired", "cancelled"], "expired_at": {"exists": True}})
    elif status == "cancelled":
        filters.update({"status": "cancelled", "expired_at": {"exists": False}})
    elif status:
        filters["status"] = status
    if alert_id:
        filters["alert_id"] = alert_id
    return filters


class RunsMixin(object):
    app = None     # type: Any
    engine = None  # type: Any

    # -- helpers -----------------------------------------------------------------

    def _refuse_off(self, request: Any, action: str, target: Dict[str, Any]) -> None:
        self.app.audit(request, action, target, {"reason": "respond_disabled"}, "denied")
        raise ApiError.conflict(OFF_MESSAGE, code="respond_disabled")

    @staticmethod
    def _inputs(value: Any) -> Dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict) or len(value) > MAX_INPUT_KEYS:
            raise ApiError.bad_request("input must be an object with at most %d values"
                                       % MAX_INPUT_KEYS, field="input")
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 64 or isinstance(item, bool) \
                    or not isinstance(item, (str, int, float)) or len(str(item)) > 1000:
                raise ApiError.bad_request("input.%s must be a short text or a number" % key,
                                           field="input.%s" % key)
        return dict(value)

    def _alert(self, alert_id: Any) -> Optional[Dict[str, Any]]:
        if alert_id is None or alert_id == "":
            return None
        alert = find_alert(self.app, alert_id)
        if alert is None:
            raise ApiError.not_found("alert")
        config = getattr(self.app, "config", None)
        base_url = config.get("public_url") if hasattr(config, "get") else None
        return model.alert_snapshot(alert, base_url)

    def _revealed(self, playbook_id: str) -> Any:
        try:
            return self.app.store.reveal("playbooks", playbook_id)
        except StoreError as err:
            if getattr(err, "status", 500) == 404:
                raise
            raise ApiError.conflict("A secret of this playbook cannot be read: %s" % err,
                                    code="secret_unreadable")

    def _used(self, playbook_id: str, now: float) -> int:
        return self.app.store.count("playbook_runs", {
            "playbook_id": playbook_id,
            "time": {"gte": timestamp(now - RATE_WINDOW_SECONDS)}})

    @staticmethod
    def _scope(playbook: Any, alert: Optional[Dict[str, Any]], inputs: Dict[str, Any],
               run_id: str, requester: str, moment: str, trigger: str) -> Dict[str, Any]:
        return {"alert": alert or {}, "input": inputs,
                "run": {"id": run_id, "requested_by": requester, "requested_at": moment,
                        "trigger": trigger},
                "playbook": {"id": playbook.id, "name": playbook.body.get("name")}}

    @staticmethod
    def _first_error(steps: List[Dict[str, Any]]) -> Optional[Tuple[int, Dict[str, Any]]]:
        for index, step in enumerate(steps):
            if step.get("error"):
                return index, step
        return None

    # -- dry run and run ---------------------------------------------------------

    def dry_run(self, request: Any, playbook_id: str, alert_id: Any = None,
                inputs: Any = None) -> Dict[str, Any]:
        """What a run would do, step by step, with every request as it would be sent and
        secrets masked. Nothing is sent, nothing is changed, no run is recorded."""
        principal = principal_of(request)
        playbook = self._revealed(playbook_id)
        inputs = self._inputs(inputs)
        alert = self._alert(alert_id)
        scope = self._scope(playbook, alert, inputs, "", who(principal)["name"],
                            self.engine.stamp(), "manual")
        steps = self.engine.preview(playbook, scope, "dry-run")
        for step in steps:
            step["status"] = "error" if step.get("error") else "ready"
            step["idempotency_key"] = None  # a real run gets its own key for every step
        self.app.audit(request, "playbook.dry_run",
                       {"kind": "playbook", "id": playbook.id,
                        "name": playbook.body.get("name")},
                       {"alert_id": alert["id"] if alert else None,
                        "ok": self._first_error(steps) is None})
        return {"dry_run": True, "playbook_id": playbook.id,
                "playbook_name": playbook.body.get("name"),
                "playbook_version": playbook.version,
                "alert_id": alert["id"] if alert else None, "input": inputs,
                "ok": self._first_error(steps) is None,
                "requires_approval": any(step["requires_approval"] for step in steps),
                "respond_enabled": self.engine.switched_on(),
                "playbook_enabled": playbook.body.get("enabled") is not False,
                "steps": steps}

    def run(self, request: Any, playbook_id: str, alert_id: Any = None, inputs: Any = None,
            trigger: str = "manual", version: Optional[int] = None) -> Dict[str, Any]:
        """Ask for a run. Low-risk steps start at once, in order; the run stops at the
        first step that needs approval. Returns the run as it stands when this returns.

        The playbook is read once, inside the transaction that creates the run, and the
        run is made from that one record: its steps, its version, how many people must
        approve it, whether it may run at all and how often. So a save that arrives
        while a run is being asked for is either before the run, which is then a run of
        the saved playbook in every respect, or after it, and then the save cancels the
        run. Every later decision (an approval, a rejection, the start of a step) is
        taken on what the run recorded here.

        `version` is for a caller that has decided something on a copy of the playbook
        it read earlier, as the timer does with the match: the run is created only if
        that version is still the stored one, and refused with `playbook_changed`
        otherwise, so the decision and the run are about one record.

        A run with `trigger="alert"` is created once for a playbook and an alert: when
        one exists already, of any version and however it was asked for, this one is
        refused with `already_started`."""
        principal = principal_of(request)
        store = self.app.store
        inputs = self._inputs(inputs)
        alert = self._alert(alert_id)
        requester = who(principal)
        # Kept on the run: the key that asked may be gone when someone approves.
        requester["behind"] = people_behind(store, principal.kind, principal.key_id,
                                             principal.user_id)
        try:
            with store.transaction():
                record, body, bad = self._create_run(principal, playbook_id, alert, inputs,
                                                     trigger, requester, version)
        except _Refused as refused:
            self.app.audit(request, "playbook_run.request", refused.target, refused.detail,
                           "denied")
            raise refused.error
        self.engine.audit(request, "playbook_run.request", record.id, record.body,
                          {"trigger": trigger, "alert_id": body["alert_id"],
                           "requested_by": requester["name"], "error": body.get("error")},
                          "failure" if bad is not None else "success")
        if bad is None:
            record = self.engine.advance(record.id, principal)
        return self.run_view(record)

    def _create_run(self, principal: Any, playbook_id: str, alert: Optional[Dict[str, Any]],
                    inputs: Dict[str, Any], trigger: str, requester: Dict[str, Any],
                    version: Optional[int] = None) -> Tuple[Any, Dict[str, Any], Any]:
        """The part of `run` that is one transaction: read the playbook, decide, create.
        Returns the run record, the body it was created with and the step that could not
        be built, if any. `playbook` below is the only read of the playbook."""
        store = self.app.store
        playbook = self._revealed(playbook_id)
        target = {"kind": "playbook", "id": playbook.id, "name": playbook.body.get("name")}
        if version is not None and playbook.version != version:
            raise ApiError.conflict(
                "The playbook was changed since it was read: version %s was read and "
                "version %s is stored. No run was started." % (version, playbook.version),
                code="playbook_changed")
        if trigger == "alert" and alert is not None and store.count("playbook_runs", {
                "playbook_id": playbook.id, "alert_id": alert["id"]}):
            # Asked here, inside the write that creates the run: of two timers that
            # both found no run for this alert (two workers at a hand-over of the
            # lease), the second one finds the run of the first.
            raise ApiError.conflict("This playbook already has a run for this alert.",
                                    code="already_started")
        if not self.engine.switched_on():
            raise _Refused(ApiError.conflict(OFF_MESSAGE, code="respond_disabled"), target,
                           {"reason": "respond_disabled"})
        if playbook.body.get("enabled") is False:
            raise ApiError.conflict("This playbook is disabled. Enable it before running it.",
                                    code="playbook_disabled")
        now = self.app.now()
        moment = timestamp(now)
        nonce = random_source.token_hex(16)
        scope = self._scope(playbook, alert, inputs, "", requester["name"], moment, trigger)
        steps = self.engine.preview(playbook, scope, nonce)
        bad = self._first_error(steps)
        if bad is not None and trigger != "alert":
            raise ApiError.bad_request(
                "Step %d (%s) cannot be built for this run: %s"
                % (bad[0] + 1, bad[1].get("action"), bad[1]["error"]),
                code="step_not_ready", step=bad[1].get("step"))
        body = {
            "playbook_id": playbook.id, "playbook_name": playbook.body.get("name"),
            "playbook_version": playbook.version, "status": "running", "trigger": trigger,
            "requested_by": requester["name"], "requester": requester,
            "requested_at": moment, "time": moment, "touched_at": moment,
            "alert_id": alert["id"] if alert else None, "alert": alert, "input": inputs,
            "nonce": nonce, "results": steps,
            "requires_approval": any(step["requires_approval"] for step in steps),
            "approvals_required": playbook.body.get("approvals_required") or 1,
            "approvals": [],
        }  # type: Dict[str, Any]
        if bad is not None:
            # Started by an alert, with nobody to tell: the failure is kept as a run.
            body.update({"status": "failed", "finished_at": moment,
                         "error": "Step %d (%s) cannot be built for this alert: %s"
                                  % (bad[0] + 1, bad[1].get("action"), bad[1]["error"])})
            for index, step in enumerate(steps):
                step["status"] = "failed" if index == bad[0] else "skipped"
        limit = playbook.body.get("max_runs_per_hour") or model.DEFAULT_RATE
        used = self._used(playbook.id, now)
        if used >= limit:
            raise _Refused(ApiError(
                429, "rate_limited",
                "This playbook has run %d times in the last hour, which is its "
                "limit. Try again later, or raise max_runs_per_hour." % used,
                limit=limit, window_seconds=RATE_WINDOW_SECONDS), target,
                {"reason": "rate_limited", "runs_last_hour": used})
        record = store.create("playbook_runs", body, actor=principal)
        if bad is None:
            # Build the steps once more now that the run has an id, so that a template
            # using {{ run.id }} is shown to the approver exactly as it will be sent.
            # In the same transaction: the run is never stored without them.
            scope["run"]["id"] = record.id
            again = self.engine.preview(playbook, scope, nonce)
            record = store.mutate("playbook_runs", record.id,
                                  lambda found: found.update({"results": again}),
                                  actor=principal)
        return record, body, bad

    # -- approval ----------------------------------------------------------------

    def _approver_problem(self, request: Any, principal: Any,
                          run: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        if principal.kind not in ("user", "api_key"):
            return "not_a_person", ("A run is approved by a signed-in person or an API key, "
                                    "not by the system.")
        access = getattr(request, "access", None)
        if access is None:
            access = self.app.access.context(principal)
        if not access.allowed(APPROVE_PERMISSION):
            return "no_permission", "Approving a run needs the %s permission." \
                % APPROVE_PERMISSION
        return self._person_problem(principal, run)

    def _person_problem(self, principal: Any,
                        run: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """Why the person behind `principal` may not approve `run`, from what the run
        itself says: who asked for it and who has approved it. `approve` asks this of
        the stored run again inside the write that counts the approval."""
        requester = run.get("requester") or {}
        if same_person(requester, principal):
            return "requester", "You asked for this run, so someone else must approve it."
        if same_person(requester, principal, self.app.store):
            return "requester_key", (
                "The key that asked for this run and the credential approving it lead back "
                "to one person: one of them was created by the other's owner. Someone else "
                "must approve it.")
        for earlier in run.get("approvals") or []:
            if same_person(earlier.get("approver") or {}, principal, self.app.store):
                return "already_approved", (
                    "You have already approved this run. It needs %d approvals from "
                    "different people." % (run.get("approvals_required") or 1))
        return None

    def _pending(self, run_id: str) -> Tuple[Any, Dict[str, Any]]:
        record = self.app.store.get("playbook_runs", run_id)
        if record.body.get("status") != "pending_approval":
            raise ApiError.conflict("This run is not waiting for approval; its status is %s."
                                    % shown_status(record.body), code="not_pending_approval")
        return record, {"kind": "playbook_run", "id": record.id,
                        "name": record.body.get("playbook_name")}

    def approve(self, request: Any, run_id: str, comment: Any = None) -> Dict[str, Any]:
        """Approve a waiting run and carry on with its steps."""
        principal = principal_of(request)
        record, target = self._pending(run_id)
        if not self.engine.switched_on():
            self._refuse_off(request, "playbook_run.approve", target)
        problem = self._approver_problem(request, principal, record.body)
        if problem is not None:
            self.app.audit(request, "playbook_run.approve", target,
                           {"reason": problem[0],
                            "requested_by": record.body.get("requested_by")}, "denied")
            raise ApiError.forbidden(problem[1], reason=problem[0])
        stop = self.engine.stopper(record.body)
        if stop is not None:
            self.engine.finish(record.id, "cancelled", stop[1], principal,
                               "playbook_run.cancel")
            raise ApiError.conflict(stop[1], code=stop[0])
        limit = self.engine.expires_at(record.body)
        if limit is not None and self.app.now() >= limit:
            # The timer may not have come round yet; the run is expired all the same.
            expired = self.engine.expire(record.id, Principal.system())
            raise ApiError.conflict(expired.body.get("error") or "This run has expired.",
                                    code="run_expired")
        moment = self.engine.stamp()
        approver = who(principal)
        approver["behind"] = people_behind(self.app.store, principal.kind, principal.key_id,
                                            principal.user_id)
        text = comment.strip()[:1000] if isinstance(comment, str) and comment.strip() else None

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") != "pending_approval":
                raise ApiError.conflict("This run is no longer waiting for approval.",
                                        code="not_pending_approval")
            # The look at who has approved, repeated on the run as it is stored now and
            # inside the write: an approval of the same person that was counted since
            # the look above (the same click sent twice, a session and a key at once,
            # another server process) is in `body`, and this one is then not a second
            # person's.
            again = self._person_problem(principal, body)
            if again is not None:
                raise _NotCounted(again)
            given = list(body.get("approvals") or [])
            given.append({"by": approver["name"], "at": moment, "comment": text,
                          "approver": approver})
            body["approvals"] = given
            body["touched_at"] = moment
            # The number the run recorded, and never fewer than its version of the
            # playbook asks for: a run that an earlier release recorded during a save
            # may say fewer. Read here, inside the write, and put right in the record.
            needed = self.engine.approvals_needed(body)
            if needed > (body.get("approvals_required") or 1):
                body["approvals_required"] = needed
            if len(given) < needed:
                return  # still waiting for someone else
            body.update({"status": "approved",
                         "approved_by": ", ".join(entry["by"] for entry in given),
                         "approver": approver, "approved_at": moment})
            if text:
                body["approval_comment"] = text
            for step in body.get("results") or []:
                if step.get("status") == "awaiting_approval":
                    step["status"] = "pending"

        try:
            record = self.app.store.mutate("playbook_runs", record.id, change,
                                           actor=principal)
        except _NotCounted as refused:
            # Nothing was written. Refused and recorded as the look above would have.
            self.app.audit(request, "playbook_run.approve", target,
                           {"reason": refused.problem[0],
                            "requested_by": record.body.get("requested_by")}, "denied")
            raise ApiError.forbidden(refused.problem[1], reason=refused.problem[0])
        given = len(record.body.get("approvals") or [])
        self.engine.audit(request, "playbook_run.approve", record.id, record.body,
                          {"requested_by": record.body.get("requested_by"),
                           "approved_by": approver["name"], "approvals": given,
                           "approvals_required": record.body.get("approvals_required") or 1})
        if record.body.get("status") != "approved":
            return self.run_view(record)
        return self.run_view(self.engine.advance(record.id, principal))

    def _close(self, request: Any, run_id: str, status: str, action: str, by: str,
               reason: Any, allowed: Tuple[str, ...]) -> Dict[str, Any]:
        principal = principal_of(request)
        name = who(principal)["name"]
        moment = self.engine.stamp()
        text = reason.strip()[:1000] if isinstance(reason, str) and reason.strip() else None

        def change(body: Dict[str, Any]) -> None:
            if body.get("status") not in allowed:
                raise ApiError.conflict(
                    "This run cannot be %s; its status is %s." % (status, shown_status(body)),
                    code="not_pending_approval" if status == "rejected" else "run_finished")
            body.update({"status": status, "finished_at": moment, by: name,
                         by.replace("_by", "_at"): moment})
            if text:
                body["reason"] = text
            for step in body.get("results") or []:
                if step.get("status") in ("pending", "awaiting_approval"):
                    step["status"] = "skipped"

        record = self.app.store.mutate("playbook_runs", run_id, change, actor=principal)
        self.engine.audit(request, action, record.id, record.body, {by: name, "reason": text})
        return self.run_view(record)

    def reject(self, request: Any, run_id: str, reason: Any = None) -> Dict[str, Any]:
        """Refuse a waiting run. Its remaining steps are skipped."""
        return self._close(request, run_id, "rejected", "playbook_run.reject", "rejected_by",
                           reason, ("pending_approval",))

    def cancel(self, request: Any, run_id: str, reason: Any = None) -> Dict[str, Any]:
        """Stop a run that has not finished. A step that is being sent is not interrupted;
        no further step starts."""
        return self._close(request, run_id, "cancelled", "playbook_run.cancel", "cancelled_by",
                           reason, OPEN_STATUSES)

    # -- reading -----------------------------------------------------------------

    def run_view(self, record: Any) -> Dict[str, Any]:
        out = dict(record.body)
        out.pop("nonce", None)
        # Without `holder`: the token of who is carrying a step out is the engine's own.
        out["steps"] = [{key: value for key, value in step.items() if key != "holder"}
                        if isinstance(step, dict) else step
                        for step in out.pop("results", None) or []]
        required = out.get("approvals_required") or 1
        if out.get("status") == "pending_approval":
            # What it will be held to; see `Engine.approvals_needed`.
            required = self.engine.approvals_needed(record.body)
        given = [{"by": entry.get("by"), "at": entry.get("at"), "comment": entry.get("comment")}
                 for entry in out.get("approvals") or []]
        out.update({"id": record.id, "run_id": record.id, "version": record.version,
                    "updated_at": record.updated_at,
                    "finished": out.get("status") in FINAL_STATUSES,
                    "approvals_required": required, "approvals": given,
                    "approvals_remaining": max(0, required - len(given))
                    if out.get("status") == "pending_approval" else 0})
        limit = self.engine.expires_at(record.body)
        out["expires_at"] = timestamp(limit) if limit is not None else None
        out["status"] = shown_status(out)  # an expired run may be kept as cancelled
        return out

    def run_brief(self, record: Any) -> Dict[str, Any]:
        """A run for a list: every step's state, without the requests."""
        out = self.run_view(record)
        out.pop("alert", None)
        out["steps"] = [{key: step.get(key) for key in (
            "step", "name", "action", "risk", "requires_approval", "status", "summary",
            "error")} for step in out["steps"]]
        return out

    def run_record(self, run_id: str) -> Any:
        return self.app.store.get("playbook_runs", run_id)

    def runs(self, playbook_id: Optional[str] = None, status: Any = None,
             alert_id: Optional[str] = None, limit: int = 50,
             cursor: Optional[str] = None) -> Dict[str, Any]:
        """One page of runs, newest first."""
        filters = run_filters(playbook_id, status, alert_id)
        page = self.app.store.list("playbook_runs", filters, limit=limit, cursor=cursor,
                                   order="desc")
        return {"items": [self.run_brief(record) for record in page.items],
                "total": self.app.store.count("playbook_runs", filters),
                "next": page.next_cursor}
