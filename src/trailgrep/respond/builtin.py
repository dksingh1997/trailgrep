"""The actions that need no outside account: webhook, notify, add_to_lookup,
create_case, add_alert_note and close_alert.

`webhook` is the only one that is high risk: it can call anything, so it waits for
approval like the identity and cloud actions do. The others change Trailgrep's own data or
send a message through a sink an administrator already set up.

A step that looks at the alert before it acts (`create_case` at the case the alert is
in, `close_alert` at whether it is closed) looks and writes in one store transaction.
What it saw is then still so when it writes, whoever else changes the alert at that
moment: an analyst, another run, another server process on the same data directory.
"""

import contextlib
import json
from typing import Any, Dict, Iterator, List, Optional

from trailgrep.sinks import DeliveryState, deliver, get_sink_type
from trailgrep.sinks.base import check_headers
from trailgrep.sinks.errors import SinkError
from trailgrep.sinks.model import SEVERITIES, Request, Response, compact_json
from trailgrep.sinks.types_webhook import SIGNATURE_HEADER, TIMESTAMP_HEADER, sign_body
from trailgrep.store.errors import BusyError
from trailgrep.store.kinds import is_secret_key
from trailgrep.store.records import timestamp

from .actions import (HIGH, LOW, USER_AGENT, Action, ActionError, Env, Param, ParamError,
                      check_url_template, register)

RESOLUTIONS = ("true_positive", "false_positive", "benign", "duplicate")
MAX_BODY_CHARS = 64 * 1024


def _rendered(env: Env, value: Any, what: str) -> Any:
    """A JSON value with every text rendered. A value named like a secret is sent as it is."""
    if isinstance(value, dict):
        return {key: (item if is_secret_key(key) else _rendered(env, item, what))
                for key, item in value.items()}
    if isinstance(value, list):
        return [_rendered(env, item, what) for item in value]
    if isinstance(value, str):
        return env.render(value, what)
    return value


def _failure(err: Exception) -> str:
    return str(getattr(err, "message", None) or err) or type(err).__name__


class Webhook(Action):
    name = "webhook"
    label = "Send a webhook"
    risk = HIGH
    about = ("Sends one HTTP request to an address you choose. The host is fixed text; "
             "values from the alert can fill in the path, the query and the body.")
    params = (
        Param("url", "template", True, "an https address; placeholders only after the host"),
        Param("method", "choice", choices=("POST", "PUT", "PATCH", "DELETE", "GET"),
              default="POST"),
        Param("headers", "map", help="extra headers; a name such as Authorization is "
                                     "stored encrypted"),
        Param("json", "json", help="the body as JSON; every text in it is a template"),
        Param("body", "template", help="the body as text, when it is not JSON"),
        Param("content_type", "text", help="for `body`; text/plain when left out"),
        Param("bearer_token", "secret", help="sent as Authorization: Bearer"),
        Param("hmac_secret", "secret", help="signs the body, as the webhook sink does"),
        Param("idempotent", "bool", help="true when the receiver honors the "
                                         "Idempotency-Key header, which allows a retry"),
        Param("allow_private", "bool", help="permit a private or loopback address"),
        Param("allow_http", "bool", help="permit plain http"),
    )
    binding = ("url", "method", "allow_private", "allow_http")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        check_url_template(params["url"], "%s.url" % field,
                           params.get("allow_private") is True,
                           params.get("allow_http") is True)
        if "json" in params and "body" in params:
            raise ParamError("send either json or body, not both", "%s.body" % field)
        if "content_type" in params and "body" not in params:
            raise ParamError("content_type goes with body", "%s.content_type" % field)
        try:
            check_headers({name: "x" for name in params.get("headers") or {}},
                          "%s.headers" % field)
        except SinkError as err:
            raise ParamError(str(err), "%s.headers" % field)

    def is_idempotent(self, params: Dict[str, Any]) -> bool:
        return params.get("idempotent") is True

    def run(self, env: Env) -> Dict[str, Any]:
        params = env.params
        url = env.url("url")
        method = params.get("method") or "POST"
        headers = {"User-Agent": USER_AGENT, "Idempotency-Key": env.key}
        body = b""
        if "json" in params:
            body = compact_json(_rendered(env, params["json"], "json"))
            headers["Content-Type"] = "application/json"
        elif "body" in params:
            body = env.text("body", limit=MAX_BODY_CHARS).encode("utf-8")
            headers["Content-Type"] = params.get("content_type") or "text/plain; charset=utf-8"
        for name, value in (params.get("headers") or {}).items():
            shown = value if is_secret_key(name) else env.render(value, "header %s" % name)
            if any(char in shown for char in "\r\n\x00"):
                raise ActionError("The value of header %s contains a line break." % name)
            headers[name] = shown
        if params.get("bearer_token"):
            headers["Authorization"] = "Bearer %s" % params["bearer_token"]
        if params.get("hmac_secret"):
            moment = int(env.now)
            headers[TIMESTAMP_HEADER] = str(moment)
            headers[SIGNATURE_HEADER] = sign_body(params["hmac_secret"], moment, body)
        env.summary = "%s %s" % (method, env.mask.text(url))
        response = env.send(method, url, headers, body, what="The webhook receiver",
                            allow_private=params.get("allow_private") is True,
                            allow_http=params.get("allow_http") is True)
        return {} if response is None else {"http_status": response.status}


class Notify(Action):
    name = "notify"
    label = "Send a message through a sink"
    about = "Sends a title and a message to one of your sinks, such as Slack or email."
    params = (
        Param("sink", "text", True, "the id or the name of a sink"),
        Param("message", "template", True, "the text to send"),
        Param("title", "template", help="the headline; the playbook name when left out"),
        Param("severity", "choice", choices=SEVERITIES, help="the alert's when left out"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        store = env.app.store
        reference = env.params["sink"]
        found = store.find("sinks", reference) or store.get_by_unique("sinks", reference)
        if found is None:
            raise ActionError("There is no sink named %s." % reference)
        if found.body.get("enabled") is False:
            raise ActionError("The sink %s is disabled." % found.body.get("name"))
        sink = dict(store.reveal("sinks", found.id).body)
        try:
            sink_type = get_sink_type(sink.get("type"))
            env.mask.add(*sink_type.secrets(sink.get("config") or {}))
        except SinkError as err:
            raise ActionError("The sink %s cannot be used: %s." % (sink.get("name"), err))
        # One attempt: a message that may have arrived is not sent a second time.
        sink.update({"id": found.id, "max_retries": 0, "timeout_seconds": env.timeout})
        alert = env.alert or {}
        playbook = env.scope.get("playbook") or {}
        run = env.scope.get("run") or {}
        title = env.text("title") or "Playbook %s" % (playbook.get("name") or "")
        fields = [{"label": "Playbook", "value": playbook.get("name") or ""},
                  {"label": "Run", "value": run.get("id") or "dry run"},
                  {"label": "Requested by", "value": run.get("requested_by") or ""}]
        if alert:
            fields.append({"label": "Alert", "value": alert.get("id")})
        moment = timestamp(env.now)
        detection = {
            "_time": moment, "detection_id": "pb_%s" % env.key, "rule_id": "trailgrep.playbook",
            "rule_name": playbook.get("name") or "Playbook",
            "severity": env.params.get("severity") or alert.get("severity") or "info",
            "tags": ["trailgrep.playbook"], "group": {}, "window_start": moment,
            "window_end": moment, "count": 1, "title": title, "fields": fields, "samples": [],
            # The message is carried as data, so a sink escapes it for its own markup.
            "playbook_message": env.text("message", limit=MAX_BODY_CHARS),
        }
        # The link a sink shows beside the message: the alert's page, else the run's.
        # Without one the sink would build a link from the made-up id above.
        config = getattr(env.app, "config", None)
        base = config.get("public_url") if hasattr(config, "get") else None
        link = alert.get("url")
        if not link and isinstance(base, str) and base.strip() and run.get("id"):
            link = "%s/alerts/playbooks/runs/%s" % (base.strip().rstrip("/"), run["id"])
        if link:
            detection["url"] = link
        rule = {"id": "trailgrep.playbook", "name": detection["rule_name"],
                "alert": {"body": "{{ detection.playbook_message }}"}}
        env.summary = "Send a message to the sink %s" % sink.get("name")
        seen = []  # type: List[Request]

        def recording(request: Request) -> Response:
            seen.append(request)
            if env.dry:
                return Response(200, {}, b"ok")
            if env.transport is None:
                raise SinkError("no transport is configured")
            return env.transport(request)

        result = deliver(detection, sink, recording, env.sleep or (lambda seconds: None),
                         env.now, rule=rule, state=DeliveryState(), force=True)
        env.requests.extend(env.mask.request(request) for request in seen)
        if env.dry:
            return {"sink": sink.get("name"), "sink_type": sink.get("type")}
        if not result.ok:
            raise ActionError("The sink %s did not accept the message: %s." % (
                sink.get("name"), env.mask.text(result.error or result.reason or result.status)))
        return {"sink": sink.get("name"), "sink_type": sink.get("type"), "status": result.status}


class AddToLookup(Action):
    name = "add_to_lookup"
    label = "Add a row to a lookup table"
    about = "Appends one row to a CSV or JSON lines lookup table, for example a block list."
    params = (
        Param("lookup", "text", True, "the name of the lookup table"),
        Param("row", "map", True, "column name to value; each value is a template"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        lookups = env.app.services.get("lookups")
        if lookups is None:
            raise ActionError("The lookups service is not running.")
        name = env.params["lookup"]
        row = {column: (value if is_secret_key(column) else env.render(value, column))
               for column, value in env.params["row"].items()}
        if not any(row.values()):
            raise ActionError("Every value of the row is empty for this run, so there is "
                              "nothing to add.")
        env.summary = "Add a row to the lookup table %s" % name
        try:
            if env.dry:
                lookups.info(name)
                return {"lookup": name, "row": env.mask.value(row)}
            saved = lookups.append(name, json.dumps(row, sort_keys=True).encode("utf-8") + b"\n",
                                   format="jsonl", actor=env.actor)
        except ActionError:
            raise
        except Exception as err:  # noqa: BLE001 - the lookups service has its own errors
            raise ActionError("The row was not added to %s: %s" % (name, _failure(err)))
        return {"lookup": name, "row": env.mask.value(row), "appended": saved.get("appended")}


class CreateCase(Action):
    name = "create_case"
    label = "Open a case"
    about = ("Opens a case and, when the run has an alert, links the alert to it. An alert "
             "that is already in a case is not moved: a note is added to that case instead.")
    params = (
        Param("title", "template", True, "the title of the case"),
        Param("description", "template"),
        Param("severity", "choice", choices=SEVERITIES, help="the alert's when left out"),
        Param("tags", "strings"),
        Param("link_alert", "bool", help="link the run's alert; true when left out"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        cases = env.app.services.get("cases")
        if cases is None:
            raise ActionError("The cases service is not running.")
        alert = env.alert or {}
        body = {"title": env.text("title", limit=300),
                "severity": env.params.get("severity") or alert.get("severity") or "medium"}
        if not body["title"]:
            raise ActionError("The case title is empty for this run.")
        if env.params.get("description"):
            body["description"] = env.text("description", limit=10000)
        if env.params.get("tags"):
            body["tags"] = list(env.params["tags"])
        linking = bool(alert) and env.params.get("link_alert") is not False
        if linking:
            body["alerts"] = [alert["id"]]
        # From the look at the alert's case to the case that is opened or noted, one
        # transaction. An alert that somebody links to a case at this moment is found
        # in that case, or is linked after this step opened its own; without it the
        # cases service refuses the alert the step saw free, and the step fails.
        with _looking(env, "The case was not opened", linking):
            if linking:
                existing = self._case_of(env, cases, alert["id"])
                if existing is not None:
                    return self._note_existing(env, cases, existing, body)
            env.summary = "Open a case titled %s" % body["title"]
            if env.dry:
                return {"case": env.mask.value(body)}
            try:
                record = cases.create(body, actor=env.actor)
            except Exception as err:  # noqa: BLE001 - the cases service has its own errors
                raise ActionError("The case was not opened: %s" % _failure(err))
        return {"case_id": getattr(record, "id", None), "title": body["title"]}

    @staticmethod
    def _case_of(env: Env, cases: Any, alert_id: str) -> Any:
        """The case the alert is in right now, or None. Read from the alert as it is, not
        from the copy the run took when it was requested."""
        current = find_alert(env.app, alert_id) or {}
        case_id = current.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            return None
        try:
            return cases.get(case_id)
        except Exception:  # noqa: BLE001 - a case that is gone no longer holds the alert
            return None

    @staticmethod
    def _note_existing(env: Env, cases: Any, case: Any, body: Dict[str, Any]) -> Dict[str, Any]:
        """The alert already has a case. Opening a second one would split the work, and
        the cases service refuses to move the alert, so the step records itself there."""
        title = str((getattr(case, "body", None) or {}).get("title") or case.id)
        playbook = (env.scope.get("playbook") or {}).get("name") or "a playbook"
        run_id = (env.scope.get("run") or {}).get("id") or "dry run"
        note = "Playbook %s (run %s) would have opened a case titled \"%s\" for alert %s. " \
               "The alert is already in this case, so no second case was opened." % (
                   playbook, run_id, body["title"], body["alerts"][0])
        if body.get("description"):
            note += "\n\n%s" % body["description"]
        env.summary = ("Alert %s is already in case %s (%s): add a note there and open no "
                       "new case" % (body["alerts"][0], case.id, title))
        if env.dry:
            return {"case_id": case.id, "existing_case": True, "note": env.mask.text(note)}
        try:
            cases.add_note(case.id, note, actor=env.actor)
        except Exception as err:  # noqa: BLE001 - the cases service has its own errors
            raise ActionError("The note was not added to case %s: %s" % (case.id, _failure(err)))
        return {"case_id": case.id, "existing_case": True, "title": title}


@contextlib.contextmanager
def _looking(env: Env, failed: str, needed: bool = True) -> Iterator[None]:
    """One store transaction for a step that looks at a record and acts on what it saw:
    the write lock is held from the look to the write, as `Store.mutate` holds it for
    one record. A dry run writes nothing, and takes no lock. `failed` begins the error
    of a step that waited for the lock in vain: nothing was written then."""
    if env.dry or not needed:
        yield
        return
    try:
        with env.app.store.transaction():
            yield
    except BusyError as err:
        raise ActionError("%s: %s" % (failed, _failure(err)))


def find_alert(app: Any, alert_id: Any) -> Optional[Dict[str, Any]]:
    """The alert with this id, as the detect service holds it; None when there is none."""
    if not isinstance(alert_id, str) or not alert_id:
        return None
    detections = getattr(app.services.get("detect"), "detections", None)
    if detections is not None:
        return detections.get_alert(alert_id)
    record = app.store.find("alerts", alert_id)
    return None if record is None else dict(record.body, id=record.id)


def _change_alert(env: Env, changes: Dict[str, Any]) -> None:
    alert = env.alert
    if alert is None:
        raise ActionError("This step works on an alert, and the run has none. Run the "
                          "playbook from an alert, or send alert_id.")
    try:
        detect = env.app.services.get("detect")
        if detect is not None:
            done = detect.update_alert(alert["id"], changes, env.actor)
        else:
            from trailgrep.detect.store import apply_alert_changes
            done = env.app.store.mutate(
                "alerts", alert["id"],
                lambda body: apply_alert_changes(body, changes, env.actor, env.now),
                actor=env.actor)
    except Exception as err:  # noqa: BLE001 - alert changes have their own errors
        raise ActionError("The alert was not changed: %s" % _failure(err))
    if done is None:
        raise ActionError("The alert %s no longer exists." % alert["id"])


class AddAlertNote(Action):
    name = "add_alert_note"
    label = "Add a note to the alert"
    about = "Adds a note to the thread of the alert the run is for."
    needs_alert = True
    params = (Param("note", "template", True, "the text of the note"),)

    def run(self, env: Env) -> Dict[str, Any]:
        note = env.text("note", limit=10000)
        if not note:
            raise ActionError("The note is empty for this run.")
        env.summary = "Add a note to the alert"
        if not env.dry:
            _change_alert(env, {"note": note})
        elif env.alert is None:
            raise ActionError("This step works on an alert, and the run has none.")
        return {"note": env.mask.text(note)}


class CloseAlert(Action):
    name = "close_alert"
    label = "Close the alert"
    idempotent = True
    about = "Closes the alert the run is for. An alert that is already closed is left alone."
    needs_alert = True
    params = (
        Param("resolution", "choice", choices=RESOLUTIONS),
        Param("note", "template", help="a note added when the alert is closed"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        if env.alert is None:
            raise ActionError("This step works on an alert, and the run has none.")
        changes = {"status": "closed"}  # type: Dict[str, Any]
        if env.params.get("resolution"):
            changes["resolution"] = env.params["resolution"]
        note = env.text("note", limit=10000)
        if note:
            changes["note"] = note
        env.summary = "Close the alert"
        if env.dry:
            return {"changes": env.mask.value(changes)}
        # The look and the close are one transaction. An alert that somebody closes at
        # this moment is found closed and left alone; without it this step would write
        # its verdict and its note over theirs, and say that it closed the alert.
        with _looking(env, "The alert was not changed"):
            current = find_alert(env.app, env.alert["id"])
            if current is not None and current.get("status") == "closed":
                return {"already_closed": True}
            _change_alert(env, changes)
        return {"closed": True}


for _action in (Webhook(), Notify(), AddToLookup(), CreateCase(), AddAlertNote(), CloseAlert()):
    register(_action)
