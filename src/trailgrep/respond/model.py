"""What a playbook may contain, which alerts it is for, and how it is shown.

    {
      "name": "Contain a taken-over Okta account",
      "description": "...",
      "trigger": "alert",                      # or "manual"
      "match": {"severity": ["high", "critical"], "rule_id": ["okta.*"],
                "tags": ["account-takeover"], "source_type": ["okta:*"]},
      "steps": [
        {"id": "note", "action": "add_alert_note", "params": {"note": "..."}},
        {"id": "suspend", "action": "okta.user.suspend", "timeout_seconds": 20,
         "params": {"domain": "example.okta.com", "api_token": "...",
                    "user": "{{ alert.group.user }}"}}
      ],
      "enabled": true,
      "max_runs_per_hour": 20,
      "approvals_required": 1
    }

`match` lists are any-of inside one key and all-of across keys; `rule_id`, `tags` and
`source_type` take `*` and `?` wildcards. `source_type` is compared with the source type
(`_type`) of the sample events the alert keeps. A step's risk comes from its action. A
step may ask for approval even when its action is low risk; a high-risk step always
waits.
"""

import re
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from trailgrep.sinks.model import SEVERITIES
from trailgrep.store import ValidationError
from trailgrep.store.kinds import is_secret_key
from trailgrep.store.secrets import is_marker

from . import strict
from .actions import (DEFAULT_TIMEOUT, HIGH, MAX_TIMEOUT, MIN_TIMEOUT, ParamError, get_action)

__all__ = ["clean", "matches", "guard_kept_secrets", "step_view", "alert_snapshot",
           "source_types", "MAX_STEPS", "DEFAULT_RATE", "TRIGGERS", "MAX_APPROVALS"]

MAX_STEPS = 20
DEFAULT_RATE, MAX_RATE = 20, 1000
TRIGGERS = ("manual", "alert")
MAX_APPROVALS = 5
_FIELDS = ("name", "description", "trigger", "match", "steps", "enabled", "max_runs_per_hour",
           "approvals_required")
# Returned by the API and accepted back, so that what was read can be sent again. A
# value that says something else than the server would is refused, never ignored: see
# `_step`, the end of `clean`, and `RespondService._same_id`. The times and who saved it
# are written again on every save, so an older value of those is let through.
_READ_ONLY = ("id", "version", "created_at", "updated_at", "created_by", "updated_by",
              "saved_at", "runs_30d", "requires_approval")
_STEP_FIELDS = ("id", "name", "action", "params", "timeout_seconds", "requires_approval")
_STEP_READ_ONLY = ("risk", "idempotent", "label")
_MATCH_FIELDS = ("severity", "rule_id", "tags", "source_type")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}\Z")
_ALERT_KEYS = ("id", "rule_id", "rule_name", "severity", "status", "title", "group", "tags",
               "time", "created_at", "detection_id", "case_id", "assignee", "count", "fields",
               "window_start", "window_end")


def _fail(message: str, field: str) -> None:
    raise ValidationError(message, field=field)


def _text(body: Dict[str, Any], key: str, limit: int, required: bool = False) -> Optional[str]:
    value = body.get(key)
    if value is None or value == "":
        if required:
            _fail("%s is required" % key, key)
        return None
    if not isinstance(value, str) or len(value.strip()) > limit or not value.strip():
        _fail("%s must be text of at most %d characters" % (key, limit), key)
    return value.strip()


def _match(value: Any) -> Dict[str, List[str]]:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        _fail("match must be an object with any of: %s" % ", ".join(_MATCH_FIELDS), "match")
    out = {}  # type: Dict[str, List[str]]
    for key, items in value.items():
        field = "match.%s" % key
        if key not in _MATCH_FIELDS:
            _fail("%s is not a match field; use any of: %s" % (key, ", ".join(_MATCH_FIELDS)),
                  field)
        if isinstance(items, str):
            items = [items]
        if not isinstance(items, list) or len(items) > 50 or not all(
                isinstance(item, str) and item.strip() and len(item) <= 200 for item in items):
            _fail("%s must be a list of texts" % field, field)
        items = [item.strip() for item in items]
        if key == "severity":
            for item in items:
                if item not in SEVERITIES:
                    _fail("%s has %r; a severity is one of: %s"
                          % (field, item, ", ".join(SEVERITIES)), field)
        if items:
            out[key] = items
    if not out:
        _fail("a playbook triggered by alerts needs a match on at least one of: %s"
              % ", ".join(_MATCH_FIELDS), "match")
    return out


def _step(raw: Any, index: int, seen: set) -> Dict[str, Any]:
    field = "steps.%d" % index
    if not isinstance(raw, dict):
        _fail("each step must be an object with an action", field)
    for key in raw:
        if key not in _STEP_FIELDS and key not in _STEP_READ_ONLY:
            _fail("%s is not a step field; a step has: %s" % (key, ", ".join(_STEP_FIELDS)),
                  "%s.%s" % (field, key))
    try:
        action = get_action(raw.get("action"))
        params = action.check(raw.get("params"), "%s.params" % field)
    except ParamError as err:
        where = err.field or "action"
        raise ValidationError(err.message,
                              field=where if where.startswith("steps.") else
                              "%s.%s" % (field, where))
    step_id = raw.get("id")
    if step_id is None or step_id == "":
        step_id = "step-%d" % (index + 1)
    if not isinstance(step_id, str) or not _SLUG.match(step_id):
        _fail("a step id is 1 to 40 lower-case letters, digits, - or _", "%s.id" % field)
    if step_id in seen:
        _fail("two steps have the id %s" % step_id, "%s.id" % field)
    seen.add(step_id)
    # What the action declares comes back on a read. Sent back unchanged it is fine;
    # another value would be someone trying to set it, and is not dropped silently.
    declared = {"risk": action.risk, "label": action.label,
                "idempotent": action.is_idempotent(params)}
    for key in _STEP_READ_ONLY:
        if raw.get(key) is not None and raw[key] != declared[key]:
            _fail("%s is decided by the action and cannot be set on a step: for %s it is "
                  "%s%s" % (key, action.name, str(declared[key]).lower()
                            if isinstance(declared[key], bool) else declared[key],
                            "; to make a step wait for approval set requires_approval to "
                            "true" if key == "risk" else ""), "%s.%s" % (field, key))
    step = {"id": step_id, "action": action.name, "params": params}  # type: Dict[str, Any]
    name = raw.get("name")
    if name not in (None, ""):
        if not isinstance(name, str) or len(name) > 120:
            _fail("a step name is text of at most 120 characters", "%s.name" % field)
        step["name"] = name.strip()
    timeout = raw.get("timeout_seconds", DEFAULT_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, int) \
            or not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
        _fail("timeout_seconds must be a whole number from %d to %d"
              % (MIN_TIMEOUT, MAX_TIMEOUT), "%s.timeout_seconds" % field)
    step["timeout_seconds"] = timeout
    wanted = raw.get("requires_approval")
    if wanted is not None and not isinstance(wanted, bool):
        _fail("requires_approval must be true or false", "%s.requires_approval" % field)
    if wanted is False and action.risk == HIGH:
        _fail("%s is a high-risk action, so it always waits for approval; leave "
              "requires_approval out or set it to true" % action.name,
              "%s.requires_approval" % field)
    step["requires_approval"] = action.risk == HIGH or wanted is True
    return step


def _texts(value: Any, path: str) -> List[tuple]:
    """Every text below `value` that is not a secret, with the path it is at."""
    if isinstance(value, dict):
        return [found for key, item in value.items() if not is_secret_key(str(key))
                for found in _texts(item, "%s.%s" % (path, key))]
    if isinstance(value, list):
        return [found for index, item in enumerate(value)
                for found in _texts(item, "%s.%d" % (path, index))]
    return [(path, value)] if isinstance(value, str) and not is_marker(value) else []


def _check_step_outputs(steps: List[Dict[str, Any]]) -> None:
    """A template may read what an earlier step gives back: `steps.<id>.<name>`. Refuse a
    name that no earlier step will ever give, when the playbook is saved and not when a
    run reaches the step."""
    gives = {}  # type: Dict[str, tuple]
    for index, step in enumerate(steps):
        for path, text in _texts(step.get("params"), "steps.%d.params" % index):
            for step_id, name in strict.step_references(text):
                if step_id not in gives:
                    _fail("%s reads steps.%s, and no step before this one has the id %s; "
                          "earlier steps: %s" % (path, step_id, step_id,
                                                 ", ".join(sorted(gives)) or "none"), path)
                if name not in gives[step_id]:
                    _fail("%s reads steps.%s.%s, which that step does not give back; it "
                          "gives: %s" % (path, step_id, name or "",
                                         ", ".join(gives[step_id]) or "nothing"), path)
        gives[step["id"]] = tuple(get_action(step["action"]).outputs)


def clean(body: Any, partial_from: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The playbook as it is stored. Raises ValidationError naming the field."""
    if not isinstance(body, dict):
        raise ValidationError("the body must be a JSON object")
    for key in body:
        if key not in _FIELDS and key not in _READ_ONLY:
            _fail("%s is not a playbook field; a playbook has: %s" % (key, ", ".join(_FIELDS)),
                  key)
    stated = body.get("requires_approval")
    if partial_from is not None:
        merged = dict(partial_from)
        merged.update(body)
        body = merged
    out = {"name": _text(body, "name", 120, True)}  # type: Dict[str, Any]
    description = _text(body, "description", 2000)
    if description:
        out["description"] = description
    trigger = body.get("trigger", "manual")
    if trigger not in TRIGGERS:
        _fail("trigger must be one of: %s" % ", ".join(TRIGGERS), "trigger")
    out["trigger"] = trigger
    if trigger == "alert":
        out["match"] = _match(body.get("match"))
    elif body.get("match"):
        _fail("match goes with trigger: alert; a manual playbook has none", "match")
    steps = body.get("steps")
    if not isinstance(steps, list) or not steps:
        _fail("a playbook needs at least one step", "steps")
    if len(steps) > MAX_STEPS:
        _fail("a playbook has at most %d steps" % MAX_STEPS, "steps")
    seen = set()  # type: set
    out["steps"] = [_step(raw, index, seen) for index, raw in enumerate(steps)]
    _check_step_outputs(out["steps"])
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        _fail("enabled must be true or false", "enabled")
    out["enabled"] = enabled
    rate = body.get("max_runs_per_hour", DEFAULT_RATE)
    if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= MAX_RATE:
        _fail("max_runs_per_hour must be a whole number from 1 to %d" % MAX_RATE,
              "max_runs_per_hour")
    out["max_runs_per_hour"] = rate
    approvals = body.get("approvals_required", 1)
    if isinstance(approvals, bool) or not isinstance(approvals, int) \
            or not 1 <= approvals <= MAX_APPROVALS:
        _fail("approvals_required must be a whole number from 1 to %d" % MAX_APPROVALS,
              "approvals_required")
    out["approvals_required"] = approvals
    out["requires_approval"] = any(step["requires_approval"] for step in out["steps"])
    if stated is not None and stated != out["requires_approval"]:
        _fail("requires_approval is worked out from the steps (%s for these) and cannot be "
              "set on the playbook; set it on a step"
              % str(out["requires_approval"]).lower(), "requires_approval")
    return out


def _kept(value: Any, path: str = "") -> List[str]:
    """The dotted paths below `value` that hold a kept-as-stored marker."""
    if is_marker(value):
        return [path]
    found = []  # type: List[str]
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(_kept(item, "%s.%s" % (path, key) if path else str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_kept(item, "%s.%d" % (path, index) if path else str(index)))
    return found


def _at(value: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def guard_kept_secrets(new: Dict[str, Any], old: Optional[Dict[str, Any]]) -> None:
    """Refuse an edit that keeps a stored secret while changing where it is sent.

    A read shows a marker in place of each secret, and sending the marker back keeps the
    stored value. Without this check, someone who may edit playbooks but was never shown
    a token could keep it, point the step at a host of their own, and run it. So a step
    that keeps a secret must be the same action at the same position with the same
    destination settings (the action's `binding`); otherwise the secret is sent again.
    """
    old_steps = (old or {}).get("steps") or []
    for index, step in enumerate(new.get("steps") or []):
        kept = _kept(step.get("params"))
        if not kept:
            continue
        field = "steps.%d.params.%s" % (index, kept[0])
        before = old_steps[index] if index < len(old_steps) else None
        if before is None or before.get("action") != step["action"]:
            _fail("Step %d keeps a stored secret (%s), but the stored step at that position "
                  "is not the same action. Send the secret again." % (index + 1, kept[0]),
                  field)
        for path in kept:
            if not is_marker(_at(before.get("params"), path)):
                _fail("Step %d has no stored secret at %s to keep. Send its value."
                      % (index + 1, path), "steps.%d.params.%s" % (index, path))
        for name in get_action(step["action"]).binding:
            if (before.get("params") or {}).get(name) != (step.get("params") or {}).get(name):
                _fail("Step %d keeps a stored secret (%s) while %s changes, which would send "
                      "the secret somewhere new. Send the secret again to confirm the change."
                      % (index + 1, kept[0], name), field)


def matches(body: Dict[str, Any], alert: Dict[str, Any]) -> bool:
    """True when an alert is one the playbook's `match` asks for."""
    match = body.get("match") or {}
    if not match:
        return False
    if match.get("severity") and alert.get("severity") not in match["severity"]:
        return False
    rule_id = str(alert.get("rule_id") or "")
    if match.get("rule_id") and not any(fnmatchcase(rule_id, glob)
                                        for glob in match["rule_id"]):
        return False
    tags = [str(tag) for tag in alert.get("tags") or []]
    if match.get("tags") and not any(fnmatchcase(tag, glob) for tag in tags
                                     for glob in match["tags"]):
        return False
    if match.get("source_type") and not any(fnmatchcase(kind, glob)
                                            for kind in source_types(alert)
                                            for glob in match["source_type"]):
        return False
    return True


def source_types(alert: Dict[str, Any]) -> List[str]:
    """The source types (`_type`) of the events that raised an alert, as far as the alert
    says: its sample events, or the list a snapshot kept."""
    found = []  # type: List[str]
    kept = alert.get("source_types")
    for kind in kept if isinstance(kept, list) else []:
        if isinstance(kind, str) and kind and kind not in found:
            found.append(kind)
    for sample in alert.get("samples") or []:
        kind = sample.get("_type") if isinstance(sample, dict) else None
        if isinstance(kind, str) and kind and kind not in found:
            found.append(kind)
    return sorted(found)


def step_view(step: Dict[str, Any]) -> Dict[str, Any]:
    """A stored step plus what its action declares."""
    out = dict(step)
    try:
        action = get_action(step.get("action"))
    except ParamError:
        out.update({"risk": HIGH, "requires_approval": True, "idempotent": False})
        return out
    params = step.get("params") or {}
    out.update({"label": action.label, "risk": action.risk,
                "requires_approval": action.risk == HIGH
                or step.get("requires_approval") is True,
                "idempotent": action.is_idempotent(params)})
    return out


def _small(value: Any, depth: int = 0) -> Any:
    """A copy that is safe to keep on a run: short texts, shallow, few items."""
    if isinstance(value, str):
        return value[:1000]
    if isinstance(value, dict):
        return {str(key)[:200]: _small(item, depth + 1)
                for key, item in list(value.items())[:50]} if depth < 4 else {}
    if isinstance(value, (list, tuple)):
        return [_small(item, depth + 1) for item in list(value)[:50]] if depth < 4 else []
    return value if value is None or isinstance(value, (bool, int, float)) else str(value)[:1000]


def alert_snapshot(alert: Optional[Dict[str, Any]],
                   base_url: Any = None) -> Optional[Dict[str, Any]]:
    """The part of an alert a run keeps and templates can read. Sample events are left
    out: a run record is not a place for copies of log data.

    Beside the alert's own fields it has the ones people reach for: `group_field` and
    `group_value` (the rule's group_by field and this alert's value; several are joined
    with ", "), `source_type` (of the sample events) and, when the server knows its
    public address (`base_url`), `url`, the alert's page."""
    if not alert:
        return None
    out = {key: _small(alert[key]) for key in _ALERT_KEYS if alert.get(key) is not None}
    group = alert.get("group")
    if isinstance(group, dict) and group:
        out["group_field"] = ", ".join(str(key) for key in group)[:1000]
        out["group_value"] = ", ".join("" if value is None else str(value)
                                       for value in group.values())[:1000]
    kinds = source_types(alert)
    if kinds:
        out["source_type"] = ", ".join(kinds)[:1000]
        out["source_types"] = kinds[:50]
    if isinstance(base_url, str) and base_url.strip() and out.get("id"):
        out["url"] = "%s/alerts/%s" % (base_url.strip().rstrip("/"),
                                       quote(str(out["id"]), safe=""))
    return out
