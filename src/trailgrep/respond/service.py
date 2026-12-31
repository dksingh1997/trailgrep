"""The `respond` service: playbooks, their runs, the off switch and the timer.

    service = app.service("respond")
    service.create(body, actor)                       # a playbook
    service.dry_run(request, playbook_id, alert_id)   # what a run would send, masked
    service.run(request, playbook_id, alert_id)       # ask for a run
    service.approve(request, run_id)                  # someone else lets it continue
    service.set_enabled(request, False, "incident")   # the off switch
    service.tick(now)                                 # alert triggers, interrupted runs

`request` is the API request, or a principal for callers inside the server.

The off switch is the setting `respond` (`{"enabled": false}`). While it is off no run
can be asked for or approved, no alert starts a playbook, and a run that is in progress
is cancelled before its next step. Dry runs still work.

On every tick the service:

1. expires runs that have waited for approval longer than the approval expiry,
2. picks up runs that a stopped server left in progress: runs that nobody has touched
   for `STALE_SECONDS` (see `Engine.hand_on`; a step that is on its way keeps its run
   touched), and
3. starts each enabled playbook with `trigger: alert` once for every open alert that
   matches it, was raised after the playbook was last saved, and is at most an hour
   old. Such a run is requested by the system, so its high-risk steps wait for a person.
   The match, the moment of the save and the steps of the run are those of one version
   of the playbook: a playbook that is saved during the pass starts nothing more in
   that pass, and the next pass decides on the saved one.

See docs/spec/server.md, section 4, and docs/site/respond/.
"""

from typing import Any, Callable, Dict, List, Optional

from trailgrep.api.http import ApiError
from trailgrep.auth import Principal
from trailgrep.store import StoreError, ValidationError, parse_timestamp
from trailgrep.store.records import timestamp

from . import model
from . import templates as shipped
from .actions import list_actions
from .engine import (DEFAULT_EXPIRY_HOURS, MAX_EXPIRY_HOURS, MIN_EXPIRY_HOURS, OPEN_STATUSES,
                     STALE_SECONDS, SWITCH, Engine)
from .runs import RunsMixin, principal_of, who

NAME = "respond"
TICK_SECONDS = 30
LOOKBACK_SECONDS = 3600
RUNS_WINDOW_DAYS = 30


class RespondService(RunsMixin):
    def __init__(self, app: Any, transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None):
        self.app = app
        self.engine = Engine(app, transport, sleep)
        self._held = set()  # type: set  # (playbook id, alert id) already reported as held

    # -- playbooks ---------------------------------------------------------------

    def get(self, playbook_id: str) -> Any:
        return self.app.store.get("playbooks", playbook_id)

    def view(self, record: Any) -> Dict[str, Any]:
        """A playbook as the API shows it. Secrets are markers, as the store returns them."""
        out = dict(record.body)
        out["steps"] = [model.step_view(step) for step in out.get("steps") or []]
        out["requires_approval"] = any(step["requires_approval"] for step in out["steps"])
        since = timestamp(self.app.now() - RUNS_WINDOW_DAYS * 86400)
        out.update({"id": record.id, "version": record.version,
                    "created_at": record.created_at, "updated_at": record.updated_at,
                    "runs_30d": self.app.store.count("playbook_runs", {
                        "playbook_id": record.id, "time": {"gte": since}})})
        return out

    def list(self, q: Optional[str] = None, trigger: Optional[str] = None,
             enabled: Optional[bool] = None, limit: int = 50,
             offset: int = 0) -> Dict[str, Any]:
        found = []
        needle = (q or "").strip().lower()
        for record in self.app.store.list_all("playbooks"):
            body = record.body
            if trigger and body.get("trigger") != trigger:
                continue
            if enabled is not None and (body.get("enabled") is not False) != enabled:
                continue
            if needle and needle not in ("%s %s" % (body.get("name") or "",
                                                    body.get("description") or "")).lower():
                continue
            found.append(record)
        found.sort(key=lambda record: (str(record.body.get("name") or "").lower(), record.id))
        page = found[offset:offset + limit]
        more = offset + limit < len(found)
        return {"items": [self.view(record) for record in page], "total": len(found),
                "next": str(offset + limit) if more else None}

    @staticmethod
    def _same_id(body: Any, ident: Optional[str]) -> None:
        """Refuse a body that names another playbook. A read returns `id`, so the id that
        was read is fine; a different one is not ignored. (Who saved it and when are
        written again on every save, so an older value of those is let through.)"""
        if isinstance(body, dict) and body.get("id") is not None and body["id"] != ident:
            raise ValidationError(
                "id is set by the server and cannot be changed by saving a playbook%s"
                % ("" if ident else "; leave it out of a new one"), field="id")

    def create(self, body: Any, actor: Any = None) -> Any:
        self._same_id(body, None)
        cleaned = model.clean(body)
        model.guard_kept_secrets(cleaned, None)
        cleaned.update({"updated_by": who(principal_of(actor))["name"],
                        "saved_at": self.engine.stamp()})
        return self.app.store.create("playbooks", cleaned, actor=actor)

    def update(self, playbook_id: str, body: Any, actor: Any = None,
               version: Optional[int] = None, partial: bool = False) -> Any:
        """Replace a playbook, or change some of its fields with `partial`. Runs of the
        earlier version that have not finished are cancelled: an approval is given for
        the steps as they were shown."""
        record = self.get(playbook_id)
        self._same_id(body, record.id)
        cleaned = model.clean(body, record.body if partial else None)
        model.guard_kept_secrets(cleaned, record.body)
        cleaned.update({"updated_by": who(principal_of(actor))["name"],
                        "saved_at": self.engine.stamp()})
        saved = self.app.store.update("playbooks", playbook_id, cleaned, version=version,
                                      actor=actor)
        self._cancel_open(playbook_id, actor, "The playbook was changed after this run was "
                                              "requested. Request a new run.")
        return saved

    def delete(self, playbook_id: str, actor: Any = None) -> Any:
        record = self.get(playbook_id)
        for run in self.app.store.list_all("playbook_runs", {"playbook_id": playbook_id,
                                                             "status": "running"}):
            if self.engine.is_active(run.id):
                raise ApiError.conflict("A run of this playbook is in progress. Try again "
                                        "when it has finished.", code="run_in_progress")
        self._cancel_open(playbook_id, actor, "The playbook was deleted.")
        return self.app.store.delete("playbooks", record.id, actor=actor)

    def _cancel_open(self, playbook_id: str, actor: Any, reason: str) -> int:
        count = 0
        principal = principal_of(actor)
        for run in self.app.store.list_all("playbook_runs", {
                "playbook_id": playbook_id, "status": list(OPEN_STATUSES)}):
            if self.engine.is_active(run.id):
                continue  # the engine sees the change before its next step
            self.engine.finish(run.id, "cancelled", reason, principal, "playbook_run.cancel")
            count += 1
        return count

    @staticmethod
    def actions() -> List[Dict[str, Any]]:
        """Every action a step can name, with its risk and its settings."""
        return [action.describe() for action in list_actions()]

    @staticmethod
    def templates() -> List[Dict[str, Any]]:
        """The playbooks that ship as starting points. Each `playbook` can be sent to
        `create` once the settings in `fill_in` are the caller's own; each step carries
        what its action declares, as a stored playbook does on a read."""
        found = shipped.templates()
        for item in found:
            item["playbook"]["steps"] = [model.step_view(step)
                                         for step in item["playbook"]["steps"]]
            item["requires_approval"] = any(step["requires_approval"]
                                            for step in item["playbook"]["steps"])
        return found

    # -- the off switch ----------------------------------------------------------

    def enabled(self) -> bool:
        return self.engine.switched_on()

    def settings(self) -> Dict[str, Any]:
        version = self.app.store.setting_version(SWITCH)        # before the value is read
        value = self.app.store.get_setting(SWITCH, None)
        value = value if isinstance(value, dict) else {}
        return {"enabled": value.get("enabled") is not False, "reason": value.get("reason"),
                "changed_by": value.get("changed_by"), "changed_at": value.get("changed_at"),
                "version": version,
                "approval_expiry_hours": self.engine.expiry_hours(),
                "waiting_for_approval": self.app.store.count(
                    "playbook_runs", {"status": "pending_approval"})}

    def configure(self, request: Any, changes: Any) -> Dict[str, Any]:
        """Change the playbook settings: the off switch (`enabled`, with an optional
        `reason`) and how long a run may wait for approval (`approval_expiry_hours`, 1 to
        720). Off takes effect before the next step of any run; a request that is
        already on its way is not recalled. A key that is not sent keeps its value.

        What is kept is read in the store transaction that writes, so it is what is
        stored at that moment: a change of the expiry that was on its way when the
        switch was turned off leaves it off. With `version` (the one `settings` gave)
        nothing is written unless the settings are still at that version."""
        known = ("enabled", "reason", "approval_expiry_hours")
        if isinstance(changes, dict) and "version" in changes:
            changes = dict(changes)
            version = changes.pop("version")
        else:
            version = None
        if not isinstance(changes, dict) or not changes:
            raise ApiError.bad_request("Send at least one of: %s." % ", ".join(known))
        for key in changes:
            if key not in known:
                raise ApiError.bad_request(
                    "%s is not a playbook setting; the settings are: %s."
                    % (key, ", ".join(known)), field=str(key))
        if "enabled" not in changes and "approval_expiry_hours" not in changes:
            raise ApiError.bad_request("reason goes with enabled; send enabled as well.",
                                       field="reason")
        with self.app.store.transaction():
            return self._configure(request, changes, version)

    def _configure(self, request: Any, changes: Dict[str, Any], version: Any) -> Dict[str, Any]:
        """`configure`, inside its transaction."""
        current = self.app.store.get_setting(SWITCH, None)
        value = dict(current) if isinstance(current, dict) else {}
        principal = principal_of(request)
        detail = {}  # type: Dict[str, Any]
        if "enabled" in changes:
            enabled, reason = changes["enabled"], changes.get("reason")
            if not isinstance(enabled, bool):
                raise ApiError.bad_request("enabled must be true or false", field="enabled")
            text = reason.strip()[:500] if isinstance(reason, str) and reason.strip() else None
            value.update({"enabled": enabled, "reason": text})
            detail.update({"enabled": enabled, "reason": text})
        if "approval_expiry_hours" in changes:
            hours = changes["approval_expiry_hours"]
            if isinstance(hours, bool) or not isinstance(hours, int) \
                    or not MIN_EXPIRY_HOURS <= hours <= MAX_EXPIRY_HOURS:
                raise ApiError.bad_request(
                    "approval_expiry_hours must be a whole number from %d to %d (30 days); "
                    "the default is %d (7 days)." % (MIN_EXPIRY_HOURS, MAX_EXPIRY_HOURS,
                                                     DEFAULT_EXPIRY_HOURS),
                    field="approval_expiry_hours")
            value["approval_expiry_hours"] = hours
            detail["approval_expiry_hours"] = hours
        value.update({"changed_by": who(principal)["name"], "changed_at": self.engine.stamp()})
        self.app.store.set_setting(SWITCH, value, actor=principal, version=version)
        self.app.audit(request, "respond.switch", {"kind": "setting", "id": SWITCH}, detail)
        return self.settings()

    def set_enabled(self, request: Any, enabled: Any, reason: Any = None) -> Dict[str, Any]:
        """Switch every response action off or on."""
        return self.configure(request, {"enabled": enabled, "reason": reason})

    # -- the timer ---------------------------------------------------------------

    def _open_alerts(self, since: float) -> List[Dict[str, Any]]:
        detections = getattr(self.app.services.get("detect"), "detections", None)
        if detections is not None:
            return list(detections.all_alerts(status="open", start=since))
        found = self.app.store.list_all("alerts", {"status": "open"})
        return [dict(record.body, id=record.id) for record in found]

    @staticmethod
    def _alert_time(alert: Dict[str, Any]) -> Optional[float]:
        try:
            return parse_timestamp(str(alert.get("time") or alert.get("created_at") or ""))
        except (ValueError, TypeError):
            return None

    def tick(self, now: Optional[float] = None) -> Dict[str, int]:
        now = self.app.now() if now is None else now
        system = Principal.system()
        out = {"recovered": 0, "started": 0, "held": 0, "expired": 0}
        store = self.app.store
        for record in store.list_all("playbook_runs", {"status": "pending_approval"}):
            limit = self.engine.expires_at(record.body)
            if limit is None or now < limit:
                continue
            try:
                done = self.engine.expire(record.id, system)
                out["expired"] += 1 if done.body.get("expired_at") else 0
            except Exception as err:  # noqa: BLE001 - one bad run must not stop the timer
                self.app.log("respond: run %s could not be expired: %s: %s"
                             % (record.id, type(err).__name__, err))
        for record in store.list_all("playbook_runs", {"status": ["running", "approved"]}):
            if not self.engine.untouched(record.body, now) \
                    or self.engine.is_active(record.id):
                continue
            try:
                # Asked again inside the write: what was read above may be old by now.
                if self.engine.hand_on(record.id, system, now) is not None:
                    out["recovered"] += 1
            except Exception as err:  # noqa: BLE001 - one bad run must not stop the timer
                self.app.log("respond: run %s could not be picked up: %s: %s"
                             % (record.id, type(err).__name__, err))
        if not self.engine.switched_on():
            return out
        playbooks = [record for record in store.list_all("playbooks")
                     if record.body.get("trigger") == "alert"
                     and record.body.get("enabled") is not False]
        if not playbooks:
            return out
        alerts = self._open_alerts(now - LOOKBACK_SECONDS)
        for playbook in playbooks:
            try:
                since = max(now - LOOKBACK_SECONDS,
                            parse_timestamp(str(playbook.body.get("saved_at"))))
            except (ValueError, TypeError):
                since = now - LOOKBACK_SECONDS
            for alert in alerts:
                raised = self._alert_time(alert)
                if raised is None or raised < since or raised > now \
                        or not model.matches(playbook.body, alert):
                    continue
                pair = (playbook.id, alert.get("id"))
                if store.count("playbook_runs", {"playbook_id": playbook.id,
                                                 "alert_id": alert.get("id")}):
                    continue
                try:
                    # Of the version this pass read: the match and the moment of the
                    # save above were taken from it, and the run takes its steps from
                    # the same record or is not created.
                    self.run(system, playbook.id, alert.get("id"), None, trigger="alert",
                             version=playbook.version)
                    out["started"] += 1
                    self._held.discard(pair)
                except (ApiError, StoreError) as err:
                    if getattr(err, "code", None) == "playbook_changed":
                        # Saved during this pass. Nothing more is started for what was
                        # read before the save; the next pass reads the saved playbook
                        # and decides again, for the alerts raised after the save.
                        break
                    if getattr(err, "code", None) == "already_started":
                        # Another worker's pass, or a person, started it between the
                        # look above and the write. Once per alert: nothing to do.
                        self._held.discard(pair)
                        continue
                    # Held back, for example by the rate limit. It is tried again on the
                    # next tick while the alert is still recent; the log says so once.
                    out["held"] += 1
                    if pair not in self._held:
                        self._held.add(pair)
                        self.app.log("respond: playbook %s was not started for alert %s: %s"
                                     % (playbook.id, alert.get("id"),
                                        getattr(err, "message", None) or err))
                except Exception as err:  # noqa: BLE001 - one playbook must not stop the rest
                    out["held"] += 1
                    self.app.log("respond: playbook %s failed to start: %s: %s"
                                 % (playbook.id, type(err).__name__, err))
        return out


def create(app: Any) -> RespondService:
    return RespondService(app)
