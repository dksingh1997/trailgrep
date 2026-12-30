"""Tuning a rule without editing it: overrides and maintenance windows.

Both are kept in `trailgrep.detect.state.DetectState`, beside the rule and not in it, so a
pack upgrade or a rule sync that replaces the rule leaves them alone.

**Overrides.** `severity` and `dedup` of one rule, replacing the rule's own. The rule the
evaluator runs is `effective_rule(rule, override)`; the stored rule is unchanged.

**Maintenance windows.** A rule, or every rule of a pack, is muted from `start` to `end`.
A muted rule is still evaluated and its detections are still recorded, marked
`muted: true` and `suppressed: true` with the id of the window. They open no alert, are
delivered nowhere and do not count for dedup, so the first match after the window ends
alerts as usual. Whether a detection is muted is decided by the time of the newest event
it was made from (by its evaluation time when it has no sample events), never by when
the evaluation ran. So a match from the last minutes of a window is not raised by the
first evaluation after it, a match from just before a window is not lost, and a catch-up
after downtime mutes what a live evaluation would have.
"""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .alerting import epoch, iso
from .rules import MAX_WINDOW_SECONDS, SEVERITIES, Rule, format_span, parse_span

__all__ = ["MuteSet", "TuningError", "effective_rule", "check_override", "check_window",
           "window_view", "override_view", "pack_of", "mutes", "OVERRIDE_KEYS",
           "MAX_WINDOW_DAYS"]

OVERRIDE_KEYS = ("severity", "dedup")
MAX_WINDOW_DAYS = 90
MAX_REASON_CHARS = 500


class TuningError(ValueError):
    """An override or a maintenance window that cannot be used. `field` says what."""

    def __init__(self, message: str, field: Optional[str] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field


def pack_of(rule: Rule) -> Optional[str]:
    """The id of the pack a rule was installed from, when it came from one."""
    value = (rule.doc or {}).get("pack")
    return value if isinstance(value, str) and value else None


# --------------------------------------------------------------------------- overrides


def check_override(raw: Any) -> Dict[str, Any]:
    """The overrides in a request body: `{"severity"?, "dedup"?}`. A key that is null or
    left out is not overridden. Raises `TuningError` naming the field."""
    if not isinstance(raw, dict):
        raise TuningError("Send an object with `severity` and `dedup`; null removes one.")
    unknown = sorted(set(raw) - set(OVERRIDE_KEYS))
    if unknown:
        raise TuningError("`%s` cannot be overridden. Use: %s."
                          % (unknown[0], ", ".join(OVERRIDE_KEYS)), unknown[0])
    out: Dict[str, Any] = {}
    severity = raw.get("severity")
    if severity is not None:
        if severity not in SEVERITIES:
            raise TuningError("`severity` must be one of: %s." % ", ".join(SEVERITIES),
                              "severity")
        out["severity"] = severity
    dedup = raw.get("dedup")
    if dedup is not None:
        seconds = parse_span(dedup)
        if seconds is None or seconds > MAX_WINDOW_SECONDS:
            raise TuningError("`dedup` must be a duration such as 30m, 6h or 7d, at most 30d.",
                              "dedup")
        out["dedup"] = format_span(seconds)
    return out


def effective_rule(rule: Rule, override: Optional[Dict[str, Any]]) -> Rule:
    """The rule as it is evaluated: its own document with the overrides on top. An
    override that no longer makes sense is ignored, never raised."""
    if not override:
        return rule
    changes: Dict[str, Any] = {}
    if override.get("severity") in SEVERITIES and override["severity"] != rule.severity:
        changes["severity"] = override["severity"]
    seconds = parse_span(override.get("dedup"))
    if seconds is not None and seconds != rule.dedup:
        changes["dedup"] = seconds
    return dataclasses.replace(rule, **changes) if changes else rule


def override_view(rule: Rule, override: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The overrides of a rule as the rule page shows them, or None without any."""
    if not override:
        return None
    out = {key: override[key] for key in OVERRIDE_KEYS if override.get(key) is not None}
    if not out:
        return None
    out["rule_severity"] = rule.severity
    out["rule_dedup"] = format_span(rule.dedup)
    out["at"] = override.get("at")
    out["by"] = override.get("by")
    return out


# --------------------------------------------------------------------------- windows


def check_window(raw: Any, now: float) -> Tuple[float, float, str]:
    """`(start, end, reason)` of a maintenance window in a request body. `start` defaults
    to now; `end` is a time, or `duration` (such as `2h`) after the start."""
    if not isinstance(raw, dict):
        raise TuningError("Send an object with `end` (or `duration`), `reason` and "
                          "optionally `start`.")
    unknown = sorted(set(raw) - {"start", "end", "duration", "reason"})
    if unknown:
        raise TuningError("Unknown field `%s`. Send start, end or duration, and reason."
                          % unknown[0], unknown[0])
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise TuningError("`reason` is required: say why alerts are not wanted then.", "reason")
    if len(reason) > MAX_REASON_CHARS:
        raise TuningError("`reason` may hold at most %d characters." % MAX_REASON_CHARS,
                          "reason")
    start = float(now)
    if raw.get("start") not in (None, ""):
        found = epoch(raw["start"])
        if found is None:
            raise TuningError("`start` must be a time such as 2026-12-24T22:00:00Z.", "start")
        start = found
    if raw.get("end") not in (None, "") and raw.get("duration") not in (None, ""):
        raise TuningError("Send `end` or `duration`, not both.", "duration")
    if raw.get("duration") not in (None, ""):
        seconds = parse_span(raw["duration"])
        if seconds is None:
            raise TuningError("`duration` must be a duration such as 30m, 2h or 1d.",
                              "duration")
        end = start + seconds
    else:
        found = epoch(raw.get("end")) if raw.get("end") not in (None, "") else None
        if found is None:
            raise TuningError("`end` is required: a time such as 2026-12-25T06:00:00Z, or "
                              "send `duration`.", "end")
        end = found
    if not end > start:
        raise TuningError("`end` must be after `start`.", "end")
    if end <= float(now):
        raise TuningError("The window is already over; `end` is in the past.", "end")
    if end - start > MAX_WINDOW_DAYS * 86400:
        raise TuningError("A maintenance window lasts at most %d days. Pause the rule "
                          "instead." % MAX_WINDOW_DAYS, "end")
    return start, end, reason.strip()


def window_view(window: Dict[str, Any], now: Optional[float] = None) -> Dict[str, Any]:
    """A maintenance window as the API returns it."""
    out = {"id": window.get("id"), "scope": window.get("scope"),
           "target": window.get("target"), "start": iso(window["start"]),
           "end": iso(window["end"]), "reason": window.get("reason"),
           "author": window.get("by"), "created_at": window.get("at"),
           "mutes_active": window.get("agreed", True) is not False}
    if now is not None:
        out["state"] = "ended" if window["end"] <= now else (
            "active" if window["start"] <= now else "scheduled")
    return out


def mutes(window: Dict[str, Any], rule: Rule) -> bool:
    """Whether a window that covers `rule` mutes it. A window that was made without
    `rules:promote` (on a rule in staging or paused, or on a pack without an active
    rule) never mutes an active rule: not one that is promoted later, and not one that
    comes into the pack later. Someone who may promote makes the window for that."""
    return rule.status != "active" or window.get("agreed", True) is not False


class MuteSet(object):
    """The maintenance windows, by what they mute."""

    def __init__(self, windows: Iterable[Dict[str, Any]] = ()) -> None:
        self._by: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        for window in windows:
            key = (str(window.get("scope")), str(window.get("target")))
            self._by.setdefault(key, []).append(window)

    def __len__(self) -> int:
        return sum(len(found) for found in self._by.values())

    def for_rule(self, rule: Rule) -> List[Dict[str, Any]]:
        """Every window that mutes this rule: its own and those of its pack, without
        the ones that do not mute it as it is now (`mutes`)."""
        found = list(self._by.get(("rule", rule.id), ()))
        pack = pack_of(rule)
        if pack is not None:
            found.extend(self._by.get(("pack", pack), ()))
        return sorted((window for window in found if mutes(window, rule)),
                      key=lambda window: (window["start"], str(window.get("id"))))

    def active(self, rule: Rule, moment: float) -> Optional[Dict[str, Any]]:
        """The window that mutes `rule` at `moment`, or None. With several, the one that
        ends last."""
        best = None
        for window in self.for_rule(rule):
            if window["start"] <= moment < window["end"] \
                    and (best is None or window["end"] > best["end"]):
                best = window
        return best


# --------------------------------------------------------------------------- the store side


class Tuning(object):
    """Overrides and maintenance windows as the routes use them.

    state: a `DetectState`. store: the metadata store (to see that the rule or the pack
    exists and whether it is active). now: clock. on_change: called after every write.

    Who may do what follows the rule that pausing an active rule needs `rules:promote`
    (docs/spec/product.md, section 6): muting an active rule, or changing the severity
    or dedup it alerts with, silences or re-routes alerts just as pausing or editing it
    would. So `can_promote` is needed whenever the rule, or one rule of the pack, is
    active; rules in staging or paused raise no alerts and `rules:write` is enough.

    Whether the rule is active is read inside one transaction of the metadata store,
    and the override or the window is written before that transaction ends. Nothing
    changes a rule in between, in this process or in another one on the same data
    directory: a promotion that is answered first is seen and the change is refused, and
    one that comes second finds the override or the window there. A pack upgrade that
    is about to delete the rule waits in the same way (`trailgrep.rulepacks.packs`).
    """

    def __init__(self, state: Any, store: Any, now: Any, on_change: Any = None) -> None:
        self.state = state
        self.store = store
        self.now = now
        self.on_change = on_change

    def _changed(self) -> None:
        if self.on_change is not None:
            self.on_change()

    @staticmethod
    def _error(err: TuningError, code: str) -> Exception:
        from trailgrep.api.http import ApiError
        return ApiError.bad_request(err.message, code, field=err.field)

    def _rule_body(self, rule_id: str) -> Dict[str, Any]:
        from trailgrep.api.http import ApiError
        record = self.store.find("rules", rule_id)
        if record is None:
            raise ApiError.not_found("rule")
        return record.body

    def pack_rules(self, pack_id: str) -> List[Any]:
        """The stored rules that were installed from a pack."""
        return [record for record in self.store.list_all("rules")
                if record.body.get("pack") == pack_id]

    def _pack(self, pack_id: str) -> List[Any]:
        """The installed rules of a pack. A pack nothing was installed from has none; a
        window on it then mutes its rules from the moment they are installed. Whether
        the pack exists at all is for the caller to check."""
        return self.pack_rules(pack_id)

    def _active(self, scope: str, target: str) -> bool:
        """Whether the rule, or one rule of the pack, is active as it is stored now.
        404 for a rule that is not there."""
        if scope == "rule":
            return (self._rule_body(target).get("status") or "active") == "active"
        return any((record.body.get("status") or "active") == "active"
                   for record in self._pack(target))

    @staticmethod
    def _need_promote(active: bool, can_promote: bool, what: str) -> None:
        if active and not can_promote:
            from trailgrep.api.http import ApiError
            raise ApiError.forbidden("%s needs the permission rules:promote." % what,
                                     needs=["rules:promote"])

    # -- overrides ---------------------------------------------------------------

    def get_override(self, rule_id: str) -> Optional[Dict[str, Any]]:
        return self.state.override(rule_id)

    def set_override(self, rule_id: str, raw: Any, actor: Any = None,
                     can_promote: bool = False) -> Optional[Dict[str, Any]]:
        """Replace the overrides of a rule with the ones in `raw`; `{}` removes them."""
        from .store import _actor_name
        self._rule_body(rule_id)                # 404 before the body is looked at
        try:
            values = check_override(raw)
        except TuningError as err:
            raise self._error(err, "invalid_override")
        with self.store.transaction():
            # The rule as it is stored now, and the write before anyone changes it.
            self._need_promote(self._active("rule", rule_id), can_promote,
                               "Overriding the severity or dedup of an active rule")
            found = self.state.set_override(rule_id, values, iso(self.now()),
                                            _actor_name(actor))
        self._changed()
        return found

    # -- maintenance windows ------------------------------------------------------

    def windows_of_rule(self, rule_id: str, pack_id: Optional[str] = None,
                        ended: bool = False) -> List[Dict[str, Any]]:
        """The windows that cover a rule (its own and its pack's), soonest first."""
        after = None if ended else self.now()
        found = self.state.windows("rule", rule_id, after)
        if pack_id:
            found += self.state.windows("pack", pack_id, after)
        return sorted(found, key=lambda window: (window["start"], window["id"]))

    def windows_of_pack(self, pack_id: str, ended: bool = False) -> List[Dict[str, Any]]:
        return self.state.windows("pack", pack_id, None if ended else self.now())

    def add_window(self, scope: str, target: str, raw: Any, actor: Any = None,
                   can_promote: bool = False) -> Dict[str, Any]:
        from .store import _actor_name
        if scope == "rule":
            self._rule_body(target)             # 404 before the body is looked at
        try:
            start, end, reason = check_window(raw, self.now())
        except TuningError as err:
            raise self._error(err, "invalid_maintenance_window")
        with self.store.transaction():
            # The rule, or the rules of the pack, as they are stored now.
            self._need_promote(self._active(scope, target), can_promote,
                               "Muting an active rule" if scope == "rule"
                               else "Muting a pack with active rules")
            window = self.state.add_window(scope, target, start, end, reason,
                                           _actor_name(actor), iso(self.now()),
                                           agreed=bool(can_promote))
        self._changed()
        return window

    def delete_window(self, scope: str, target: str, window_id: str,
                      can_promote: bool = False) -> Dict[str, Any]:
        """End a window that is running, now, or remove one that has not started or is
        over. A window that ran keeps what it muted: it is kept with `end` set to now
        (the returned window has `ended: True`), so the matches it covered are not
        raised by the next evaluation."""
        from trailgrep.api.http import ApiError
        with self.store.transaction():
            # The rule and the window as they are stored now. Two requests for one
            # window take turns, and the second finds what the first left of it.
            active = self._active(scope, target)
            window = self.state.window(window_id)
            if window is None or window["scope"] != scope or window["target"] != target:
                raise ApiError.not_found("maintenance window")
            self._need_promote(active, can_promote, "Ending the maintenance window of an "
                                                    "active rule")
            now = float(self.now())
            if window["start"] <= now < window["end"]:
                self.state.end_window(window_id, now)
                window = dict(window, end=now, ended=True)
            else:
                self.state.delete_window(window_id)
                window = dict(window, ended=False)
        self._changed()
        return window
