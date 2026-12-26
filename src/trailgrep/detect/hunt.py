"""Check past data against many rules in one go.

A rule is evaluated on events as they arrive. Events that are loaded later with old
times (a backfill, a new source with months of history) are never seen by it. This
module runs the backtest of every selected rule over one range and puts the results
side by side, so "what would my rules have raised on this data" is one request.

    options = check_request(body)                  # HuntError names the field
    rules, left_out = select(loaded, options)      # loaded: [(Rule, record), ...]
    rows = run(rules, backtest_one, workers=4)     # one row per rule, errors included
    report(rows, took_ms)                          # {"summary": ..., "rules": [...]}

`backtest_one(rule)` returns the report of `trailgrep.detect.backtesting.backtest` and is
given by the caller, who decides how events are read (as which user, from which index).
A rule that cannot be evaluated gets an `error` in its row; it never stops the others.

`HuntJobs` runs a check on a thread of its own and keeps the last results in the detect
state file, so a long one can be started, watched and fetched later, also after a
restart. `Findings` holds what the rules of one check raised, in memory, for the
correlation rules of the same check.
"""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .alerting import epoch, group_text, iso
from .rules import SEVERITIES, Rule
from .tuning import pack_of

__all__ = ["HuntError", "HuntJobs", "Findings", "check_request", "select", "run", "row_of",
           "report", "pin_index", "DEFAULT_WORKERS", "MAX_WORKERS", "MAX_WAIT_SECONDS",
           "TOP_GROUPS", "KEEP_JOBS", "KEEP_SECONDS", "INTERRUPTED", "MAX_FINDINGS",
           "SELECTIONS", "threat_tables", "threat_tables_of"]

DEFAULT_WORKERS = 4
MAX_WORKERS = 16
DEFAULT_WAIT_SECONDS = 20.0
MAX_WAIT_SECONDS = 60.0
TOP_GROUPS = 5
MAX_LIST = 2000                      # ids, packs or types in one request
KEEP_JOBS = 50
KEEP_SECONDS = 7 * 86400.0
MAX_RUNNING = 2
PROGRESS_SECONDS = 2.0               # how often a running job writes how far it is
INTERRUPTED = "backtest_interrupted"
MAX_FINDINGS = 5000                  # detections of one rule kept for correlation rules

_LISTS = ("rule_ids", "pack_ids", "source_types", "severity")
_KEYS = _LISTS + ("start", "end", "range", "index", "max_rules", "open_alerts", "notify",
                  "step", "async", "wait_seconds", "status", "selection")
#: Named selections. `threat_intel`: the rules that match events against a lookup table
#: of threat-intelligence indicators ("check the past against today's indicators").
SELECTIONS = ("threat_intel",)
_RANK = {name: number for number, name in enumerate(
    ("critical", "high", "medium", "low", "info", "informational"))}
STATUSES = ("active", "staging", "paused")
_ALERT_COUNTS = ("alerts_opened", "alerts_existing", "alerts_muted", "alerts_not_opened")


class HuntError(ValueError):
    """A request that cannot be run as asked. `field` names what to change."""

    def __init__(self, message: str, field: Optional[str] = None, code: str = "invalid_backtest"):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field
        self.code = code


# --------------------------------------------------------------------------- the request


def _names(body: Dict[str, Any], key: str) -> Optional[List[str]]:
    value = body.get(key)
    if value is None:
        return None
    if isinstance(value, str):
        value = [part.strip() for part in value.split(",")]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise HuntError("`%s` must be a list of names." % key, key)
    found = [item.strip() for item in value if item.strip()]
    if len(found) > MAX_LIST:
        raise HuntError("`%s` may name at most %d." % (key, MAX_LIST), key)
    return found


def _flag(body: Dict[str, Any], key: str) -> bool:
    value = body.get(key, False)
    if not isinstance(value, bool):
        raise HuntError("`%s` must be true or false." % key, key)
    return value


def check_request(body: Any) -> Dict[str, Any]:
    """The options of a request body, checked. Times are left to the caller (they are
    read with the app's clock). Raises `HuntError` naming the field."""
    if not isinstance(body, dict):
        raise HuntError("Send an object with `start` and `end`.")
    unknown = sorted(set(body) - set(_KEYS))
    if unknown:
        raise HuntError("Unknown field `%s`. Use: %s." % (unknown[0], ", ".join(_KEYS)),
                        unknown[0])
    out: Dict[str, Any] = {key: _names(body, key) for key in _LISTS}
    for name in out["severity"] or ():
        if name not in SEVERITIES:
            raise HuntError("`severity` must be among: %s." % ", ".join(SEVERITIES), "severity")
    statuses = _names(body, "status")
    for name in statuses or ():
        if name not in STATUSES:
            raise HuntError("`status` must be among: %s." % ", ".join(STATUSES), "status")
    out["status"] = statuses
    index = body.get("index")
    if index is not None:
        if not isinstance(index, str) or not index.strip() or any(
                char.isspace() or char in "|,()\"'`" for char in index.strip()):
            raise HuntError("`index` must be one index name or a pattern such as logs-*.",
                            "index")
        index = index.strip()
    out["index"] = index
    most = body.get("max_rules")
    if most is not None and (isinstance(most, bool) or not isinstance(most, int) or most < 1):
        raise HuntError("`max_rules` must be a whole number, 1 or more.", "max_rules")
    out["max_rules"] = most
    out["open_alerts"] = _flag(body, "open_alerts")
    out["notify"] = _flag(body, "notify")
    if out["notify"] and not out["open_alerts"]:
        raise HuntError("`notify` sends the alerts that `open_alerts` opens; set that too.",
                        "notify")
    out["async"] = _flag(body, "async")
    wait = body.get("wait_seconds", DEFAULT_WAIT_SECONDS)
    if isinstance(wait, bool) or not isinstance(wait, (int, float)) \
            or not 0 <= wait <= MAX_WAIT_SECONDS:
        raise HuntError("`wait_seconds` must be a number from 0 to %d." % MAX_WAIT_SECONDS,
                        "wait_seconds")
    out["wait_seconds"] = 0.0 if out["async"] else float(wait)
    out["step"] = body.get("step")
    selection = body.get("selection")
    if selection is not None and selection not in SELECTIONS:
        raise HuntError("`selection` must be among: %s." % ", ".join(SELECTIONS), "selection")
    out["selection"] = selection
    return out


def select(loaded: Sequence[Tuple[Rule, Any]], options: Dict[str, Any]
           ) -> Tuple[List[Rule], Dict[str, Any]]:
    """The rules a request asks for, and what was left out: `(rules, left_out)`.

    Without `rule_ids`, `pack_ids`, `source_types` or `severity` every stored rule is
    selected. Each of them narrows the selection; a rule must pass all that are given.
    `status` keeps the rules with one of those statuses (default: all, paused ones
    too: what a rule would have raised does not depend on whether it is switched on).
    `left_out` has `unknown_rule_ids` and, when `max_rules` cut the list, `over_limit`.
    Correlation rules come last: they read what the others raise.
    """
    by_id = {rule.id: rule for rule, _ in loaded}
    wanted_ids = options.get("rule_ids")
    left_out: Dict[str, Any] = {"unknown_rule_ids": [], "over_limit": 0}
    if wanted_ids is not None:
        left_out["unknown_rule_ids"] = [name for name in wanted_ids if name not in by_id]
    feed_tables = set(options.get("threat_tables") or ())
    packs = set(options.get("pack_ids") or ())
    kinds = set(options.get("source_types") or ())
    severities = set(options.get("severity") or ())
    statuses = set(options.get("status") or ())
    chosen = []
    for rule, _ in loaded:
        if wanted_ids is not None and rule.id not in wanted_ids:
            continue
        if options.get("pack_ids") is not None and pack_of(rule) not in packs:
            continue
        if options.get("source_types") is not None and not kinds & set(rule.source_types):
            continue
        if options.get("severity") is not None and rule.severity not in severities:
            continue
        if options.get("status") is not None and rule.status not in statuses:
            continue
        if options.get("selection") == "threat_intel" \
                and not threat_tables_of(rule, feed_tables):
            continue
        chosen.append(rule)
    chosen.sort(key=lambda rule: (rule.is_correlation, _RANK.get(rule.severity, 9), rule.id))
    most = options.get("max_rules")
    if most is not None and len(chosen) > most:
        left_out["over_limit"] = len(chosen) - most
        chosen = chosen[:most]
    return chosen, left_out


def threat_tables_of(rule: Rule, feed_tables: Any) -> List[str]:
    """The threat-intelligence tables a rule matches events against: the lookup tables
    it reads as a set (`lookuptable("...")`) that are among `feed_tables`."""
    if rule.is_correlation or rule.parsed is None:
        return []
    from .packtables import table_refs
    return [name for name, use in table_refs(rule.parsed) if use == "set" and name in feed_tables]


def threat_tables(rules_dir: Optional[str] = None, feeds: Sequence[Any] = ()) -> List[str]:
    """The names of the lookup tables that hold threat-intelligence indicators: the
    tables of the built-in feeds, of `feeds` (the configured ones: objects with `table`
    or `name`), and every table a pack under `rules_dir` declares with
    `provided_by: threat_feed`."""
    import os
    names: set = set()
    try:
        from trailgrep.enrich.threatintel import FEEDS
        known: List[Any] = list(FEEDS.values())
    except Exception:  # noqa: BLE001 - then the packs and the configuration say it
        known = []
    for feed in known + list(feeds or ()):
        name = getattr(feed, "table", None) or getattr(feed, "name", None)
        if isinstance(name, str) and name:
            names.add(name)
    if rules_dir and os.path.isdir(rules_dir):
        from .packtables import PackTablesError, declared
        for entry in sorted(os.listdir(rules_dir)):
            folder = os.path.join(rules_dir, entry)
            if not os.path.isfile(os.path.join(folder, "pack.yaml")):
                continue
            try:
                tables = declared(folder)
            except PackTablesError:
                continue
            names.update(table["name"] for table in tables
                         if table.get("provided_by") == "threat_feed" and table.get("name"))
    return sorted(names)


def _pinned(node: Any, index: str) -> Any:
    """`node` with every query in it (subqueries and `let`s too) reading `index`."""
    import dataclasses

    from trailgrep.query import ast
    if isinstance(node, tuple):
        changed = tuple(_pinned(item, index) for item in node)
        return changed if any(new is not old for new, old in zip(changed, node)) else node
    if dataclasses.is_dataclass(node) and not isinstance(node, type):
        updates = {}
        for spec in dataclasses.fields(node):
            old = getattr(node, spec.name)
            new = _pinned(old, index)
            if new is not old:
                updates[spec.name] = new
        if isinstance(node, ast.Query):
            updates["indexes"] = (index,)
        if updates:
            node = dataclasses.replace(node, **updates)
    return node


def pin_index(rule: Rule, index: Optional[str]) -> Rule:
    """The rule reading one index (or pattern) only, whatever its query names. A
    correlation rule reads stored detections and is returned as it is."""
    if not index or rule.is_correlation or rule.parsed is None:
        return rule
    import dataclasses
    return dataclasses.replace(rule, parsed=_pinned(rule.parsed, index))


# --------------------------------------------------------------------------- running


def row_of(rule: Rule, found: Optional[Dict[str, Any]] = None, error: Optional[str] = None,
           took_ms: Optional[int] = None) -> Dict[str, Any]:
    """One rule's line of the result, from its backtest report or its error."""
    row: Dict[str, Any] = {
        "rule_id": rule.id, "name": rule.name, "severity": rule.severity,
        "status": rule.status, "pack": pack_of(rule), "source_types": list(rule.source_types),
        "would_raise": 0, "suppressed": 0, "groups": [], "group_count": 0,
        "first_at": None, "last_at": None, "partial": False, "lower_bound": False,
        "approximate": False, "mode": None, "events_read": None, "events_matched": None,
        "evaluations": None, "queries": None, "engine_queries": None, "screen": None,
        "suppressed_is_lower_bound": False, "notes": [], "waiting": None, "error": error,
        "took_ms": took_ms,
    }
    if found is None:
        return row
    groups = []
    for entry in (found.get("groups") or [])[:TOP_GROUPS]:
        group = dict(entry.get("group") or {})
        groups.append({"group": group, "alerts": entry.get("alerts", 0),
                       "suppressed": entry.get("suppressed", 0),
                       "group_value": group_text([str(value) for value in group.values()])
                       if group else None})
    row.update({
        "would_raise": int(found.get("alerts") or 0),
        "suppressed": int(found.get("suppressed") or 0),
        "groups": groups, "group_count": int(found.get("group_count") or 0),
        "first_at": found.get("first_at"), "last_at": found.get("last_at"),
        "partial": bool(found.get("partial")), "lower_bound": bool(found.get("lower_bound")),
        "approximate": bool(found.get("approximate")), "mode": found.get("mode"),
        "events_read": found.get("events_read"), "events_matched": found.get("events_matched"),
        "evaluations": found.get("evaluations"), "queries": found.get("queries"),
        # Requests made to the search engine for this rule, and, for a rule that was
        # screened, what the screen found (see `trailgrep.detect.backtesting`).
        "engine_queries": found.get("engine_queries"), "screen": found.get("screen"),
        "suppressed_is_lower_bound": bool(
            (found.get("screen") or {}).get("suppressed_is_lower_bound")),
        "notes": list(found.get("warnings") or []),
        # Not evaluated: a lookup table it reads is missing or empty. Not a failure.
        "waiting": found.get("waiting"),
    })
    for key in _ALERT_COUNTS + ("member_rules",):
        if key in found:
            row[key] = found[key]
    return row


def _words(err: BaseException) -> str:
    message = getattr(err, "message", None)
    text = message if isinstance(message, str) and message else str(err)
    return "%s: %s" % (type(err).__name__, text) if not isinstance(message, str) else text


def run(rules: Sequence[Rule], one: Callable[[Rule], Dict[str, Any]],
        workers: int = DEFAULT_WORKERS, progress: Optional[Callable[[Dict[str, Any]], None]] = None,
        stopped: Optional[Callable[[], bool]] = None) -> List[Dict[str, Any]]:
    """Backtest every rule with `one`, a few at a time, and return one row per rule in
    the order given. A rule that raises gets its error in the row. Correlation rules run
    after the others, one at a time: they read what the others raised. `progress(row)`
    is called as each rule finishes; `stopped()` true ends the run early (the rules not
    reached are left out)."""
    rows: Dict[str, Dict[str, Any]] = {}

    def do(rule: Rule) -> None:
        if stopped is not None and stopped():
            return
        begin = time.perf_counter()
        try:
            found, error = one(rule), None
        except Exception as err:  # noqa: BLE001 - one rule never stops the others
            found, error = None, _words(err)
        row = row_of(rule, found, error, int((time.perf_counter() - begin) * 1000))
        rows[rule.id] = row
        if progress is not None:
            try:
                progress(row)
            except Exception:  # noqa: BLE001 - progress is extra
                pass

    first = [rule for rule in rules if not rule.is_correlation]
    later = _members_first([rule for rule in rules if rule.is_correlation])
    count = max(1, min(int(workers), MAX_WORKERS, len(first) or 1))
    if count == 1:
        for rule in first:
            do(rule)
    else:
        with ThreadPoolExecutor(max_workers=count, thread_name_prefix="trailgrep-hunt") as pool:
            list(pool.map(do, first))
    for rule in later:
        do(rule)
    return [rows[rule.id] for rule in rules if rule.id in rows]


def _members_first(rules: Sequence[Rule]) -> List[Rule]:
    """Correlation rules in an order in which each comes after the correlation rules it
    reads. Rules that read each other in a circle keep the order they were given in."""
    left = list(rules)
    ids = set(rule.id for rule in left)
    out: List[Rule] = []
    placed = set()
    while left:
        ready = [rule for rule in left
                 if not any(name in ids and name not in placed and name != rule.id
                            for name in rule.members)]
        if not ready:
            out.extend(left)
            break
        for rule in ready:
            out.append(rule)
            placed.add(rule.id)
        left = [rule for rule in left if rule.id not in placed]
    return out


def _order(row: Dict[str, Any]) -> Tuple[Any, ...]:
    kind = 0 if row.get("would_raise") else (
        1 if row.get("error") else 2 if row.get("waiting") else 3)
    return (kind, _RANK.get(str(row.get("severity")), 9), -int(row.get("would_raise") or 0),
            str(row.get("name") or "").lower(), str(row.get("rule_id")))


def report(rows: Sequence[Dict[str, Any]], took_ms: Optional[int] = None,
           selected: Optional[int] = None, left_out: Optional[Dict[str, Any]] = None,
           **more: Any) -> Dict[str, Any]:
    """`{"summary": ..., "rules": [...]}`. Rules that would have raised something come
    first, by severity and then by how much; then the ones that failed; then the ones that
    wait for a lookup table; then the quiet."""
    ordered = sorted(rows, key=_order)
    fired = [row for row in ordered if row.get("would_raise")]
    moments = [epoch(row.get(key)) for row in fired for key in ("first_at", "last_at")]
    moments = [moment for moment in moments if moment is not None]
    by_severity: Dict[str, int] = {}
    for row in fired:
        name = str(row.get("severity"))
        by_severity[name] = by_severity.get(name, 0) + int(row["would_raise"])
    summary: Dict[str, Any] = {
        "rules_selected": len(rows) if selected is None else selected,
        "rules_run": len(rows),
        "rules_fired": len(fired),
        "rules_failed": sum(1 for row in ordered if row.get("error")),
        "rules_waiting": sum(1 for row in ordered if row.get("waiting")),
        "rules_partial": sum(1 for row in ordered if row.get("partial")),
        "would_raise": sum(int(row.get("would_raise") or 0) for row in ordered),
        "by_severity": by_severity,
        "events_read": sum(int(row.get("events_read") or 0) for row in ordered),
        "engine_queries": sum(int(row.get("engine_queries") or 0) for row in ordered),
        "rules_screened": sum(1 for row in ordered if row.get("mode") == "screened"),
        "rules_without_events": sum(1 for row in ordered if row.get("mode") == "empty"),
        "first_at": iso(min(moments)) if moments else None,
        "last_at": iso(max(moments)) if moments else None,
        "partial": any(row.get("partial") for row in ordered),
        "took_ms": took_ms,
    }
    for key in _ALERT_COUNTS:
        if any(key in row for row in ordered):
            summary[key] = sum(int(row.get(key) or 0) for row in ordered)
    if left_out:
        summary["unknown_rule_ids"] = list(left_out.get("unknown_rule_ids") or [])
        summary["rules_over_limit"] = int(left_out.get("over_limit") or 0)
    summary.update(more)
    return {"summary": summary, "rules": ordered}


# --------------------------------------------------------------------------- correlation


class Findings(object):
    """What the rules of one check raised, for the correlation rules of the same check.

    A correlation rule reads the detections of its member rules. Live, those are in the
    detections store. In a check of past data the member rules were just evaluated over
    the very range that is asked about, and nothing of that is stored (unless alerts are
    opened). So a correlation rule of the check reads, for every member rule that is
    part of the check, what the check itself found for it; for a member that is not
    part of the check it reads the stored detections, as its own backtest does.

        findings = Findings(rules)
        findings.add(rule.id, raised)             # backtest(..., on_raised=...)
        findings.settle(rule.id, report, error)   # how the member's own check went
        reader = findings.reader(rule, stored)    # stands in for the detections store
        found.update(findings.account(rule))      # notes, partial, member_rules

    Everything is in memory and goes with the check. Only the detections of rules that
    some selected correlation rule names are kept, at most `most` (the newest) per rule.
    """

    def __init__(self, rules: Sequence[Rule], most: int = MAX_FINDINGS) -> None:
        self.rule_ids = frozenset(rule.id for rule in rules)
        self.wanted = frozenset(name for rule in rules if rule.is_correlation
                                for name in rule.members)
        self.most = int(most)
        self._found: Dict[str, List[Dict[str, Any]]] = {}
        self._cut: Dict[str, int] = {}
        self._state: Dict[str, str] = {}      # rule id -> "partial", "waiting" or "failed"
        self._lock = threading.Lock()

    def keeps(self, rule_id: str) -> bool:
        return rule_id in self.wanted

    def add(self, rule_id: str, raised: Sequence[Dict[str, Any]]) -> None:
        """Remember every detection a rule raised, suppressed ones too: for a correlation
        rule they say the behaviour happened again."""
        if rule_id not in self.wanted:
            return
        kept = [dict(detection) for detection in raised]
        with self._lock:
            if len(kept) > self.most:
                kept.sort(key=lambda item: epoch(item.get("event_time")) or 0.0)
                self._cut[rule_id] = len(kept) - self.most
                kept = kept[-self.most:]
            self._found[rule_id] = kept

    def settle(self, rule_id: str, found: Optional[Dict[str, Any]] = None,
               error: bool = False) -> None:
        """Say how the check of a member rule went, when it was not a full result."""
        if rule_id not in self.wanted:
            return
        state = "failed" if error else None
        if found is not None and found.get("waiting"):
            state = "waiting"
        elif found is not None and found.get("partial"):
            state = "partial"
        if state is not None:
            with self._lock:
                self._state[rule_id] = state

    def reader(self, rule: Rule, stored: Any = None) -> "_FoundAndStored":
        return _FoundAndStored(self, stored)

    def _listed(self, wanted: Sequence[str]) -> List[Dict[str, Any]]:
        with self._lock:
            return [detection for name in wanted for detection in self._found.get(name, ())]

    def account(self, rule: Rule) -> Dict[str, Any]:
        """What the row of a correlation rule says about where it read from:
        `member_rules` (how many of its members were read from this check and how many
        from stored detections), `warnings`, and `partial` when a member's result in
        this check was not complete, so that the count is a lower bound."""
        members = list(dict.fromkeys(rule.members))
        here = [name for name in members if name in self.rule_ids]
        there = [name for name in members if name not in self.rule_ids]
        notes: List[str] = []
        partial = False
        with self._lock:
            states = dict((name, self._state.get(name)) for name in here)
            missing = [name for name in here if name not in self._found
                       and states.get(name) is None]
            cut = dict((name, self._cut[name]) for name in here if name in self._cut)
        if here:
            notes.append("Read what this check found for %d of its %d member rules; "
                         "nothing of that is stored." % (len(here), len(members))
                         if there else
                         "Read what this check found for its %d member rules; nothing of "
                         "that is stored." % len(members))
        if there:
            notes.append("%d member rule(s) are not part of this check, so their stored "
                         "detections were read: %s." % (len(there), _some(there)))
        for state, words in (("failed", "could not be evaluated in this check"),
                             ("waiting", "wait for a lookup table and were not evaluated"),
                             ("partial", "were not read in full in this check")):
            names = [name for name in here if states.get(name) == state]
            if names:
                partial = True
                notes.append("%d member rule(s) %s, so alerts may be missing here: %s."
                             % (len(names), words, _some(names)))
        if missing:
            partial = True
            notes.append("%d member rule(s) were not reached before the check stopped, so "
                         "alerts may be missing here: %s." % (len(missing), _some(missing)))
        if cut:
            partial = True
            notes.append("Only the newest %d detections of a member rule are kept for "
                         "this; older ones were left out for: %s."
                         % (self.most, _some(sorted(cut))))
        return {"member_rules": {"total": len(members), "from_this_check": len(here),
                                 "from_stored": len(there)},
                "warnings": notes, "partial": partial}


def _some(names: Sequence[str], most: int = 3) -> str:
    shown = ", ".join("`%s`" % name for name in names[:most])
    return shown + (" and %d more" % (len(names) - most) if len(names) > most else "")


class _FoundAndStored(object):
    """Stands in for the detections store while a correlation rule of a check is
    evaluated: member rules of the check are read from `Findings`, the others from
    `stored` (which the caller has already narrowed to what they may see)."""

    def __init__(self, findings: Findings, stored: Any = None) -> None:
        self._findings = findings
        self._stored = stored

    def list_detections(self, rule_id: Optional[str] = None,
                        rule_ids: Optional[Sequence[str]] = None,
                        start: Optional[float] = None, end: Optional[float] = None,
                        time_field: str = "event_time", suppressed: Optional[bool] = None,
                        limit: Optional[int] = None) -> List[Dict[str, Any]]:
        wanted = [rule_id] if rule_id is not None else list(rule_ids or [])
        here = [name for name in wanted if name in self._findings.rule_ids]
        there = [name for name in wanted if name not in self._findings.rule_ids]
        out: List[Dict[str, Any]] = []
        if there and self._stored is not None:
            out.extend(self._stored.list_detections(
                rule_ids=there, start=start, end=end, time_field=time_field,
                suppressed=suppressed))
        for detection in self._findings._listed(here):
            if suppressed is not None and bool(detection.get("suppressed")) != suppressed:
                continue
            if start is not None or end is not None:
                moment = epoch(detection.get(time_field))
                if moment is None or (start is not None and moment < start) \
                        or (end is not None and moment >= end):
                    continue
            out.append(dict(detection))
        return out[-limit:] if limit else out


# --------------------------------------------------------------------------- jobs


class _Job(object):
    """One check, running or finished."""

    def __init__(self, total: int, by: Optional[str], made_under: Any,
                 request: Dict[str, Any], now: float, job_id: Optional[str] = None) -> None:
        self.id = job_id or "bt_" + os.urandom(8).hex()
        self.state = "running"
        self.total = int(total)
        self.done = 0
        self.fired = 0
        self.would_raise = 0
        self.by = by
        self.made_under = made_under
        self.request = dict(request)
        self.created = float(now)
        self.finished: Optional[float] = None
        self.result: Optional[Dict[str, Any]] = None
        self.error: Optional[Dict[str, Any]] = None
        self.saved = False                    # the finished record is in the state file
        self.on_note: Optional[Callable[[], None]] = None
        self._stop = threading.Event()
        self._over = threading.Event()
        self._lock = threading.Lock()

    @classmethod
    def stored(cls, record: Dict[str, Any]) -> "_Job":
        """The job a record of the state file describes."""
        head = record.get("head") or {}
        job = cls(head.get("total") or 0, head.get("by"), record.get("made_under"),
                  head.get("request") or {}, record.get("created") or 0.0, record["id"])
        job.state = str(record.get("state") or "failed")
        job.done = int(head.get("done") or 0)
        job.fired = int(head.get("fired") or 0)
        job.would_raise = int(head.get("would_raise") or 0)
        job.finished = record.get("finished")
        job.error = head.get("error")
        if head.get("summary") is not None or record.get("rows") is not None:
            job.result = {"summary": head.get("summary"), "rules": record.get("rows")}
        job.saved = True
        if job.state != "running":
            job._over.set()
        return job

    def head(self) -> Dict[str, Any]:
        """What is kept about the job beside its result rows."""
        with self._lock:
            return {"total": self.total, "done": self.done, "fired": self.fired,
                    "would_raise": self.would_raise, "by": self.by,
                    "request": dict(self.request), "error": self.error,
                    "summary": (self.result or {}).get("summary")}

    def note(self, row: Dict[str, Any]) -> None:
        with self._lock:
            self.done += 1
            if row.get("would_raise"):
                self.fired += 1
                self.would_raise += int(row["would_raise"])
        if self.on_note is not None:
            try:
                self.on_note()
            except Exception:  # noqa: BLE001 - keeping the progress is extra
                pass

    def stopped(self) -> bool:
        return self._stop.is_set()

    def wait(self, seconds: float) -> bool:
        """True when the job is over within `seconds`."""
        return self._over.wait(max(0.0, float(seconds)))

    @property
    def over(self) -> bool:
        return self._over.is_set()

    def view(self, result: bool = True, rows: bool = True) -> Dict[str, Any]:
        """The job as the API shows it: progress and, once there is one, the result
        (`summary` and, with `rows`, the line of every rule)."""
        with self._lock:
            out: Dict[str, Any] = {
                "id": self.id, "state": self.state, "rules_total": self.total,
                "rules_done": self.done, "rules_fired": self.fired,
                "would_raise": self.would_raise, "started_at": iso(self.created),
                "finished_at": iso(self.finished) if self.finished is not None else None,
                "started_by": self.by, "request": dict(self.request), "error": self.error,
            }
        if result and self.result is not None:
            out["summary"] = self.result.get("summary")
            if rows:
                out["rules"] = self.result.get("rules")
        return out


class HuntJobs(object):
    """The checks of past data that are running or were run lately.

    A job runs on a thread of this process. Its record is written to the detect state
    file (`state`, a `DetectState`) when it starts, now and then while it runs, and with
    its result rows when it is over: the newest `keep` of at most `keep_seconds` ago are
    kept, so a result can be fetched after a restart. A job that was running when the
    server stopped cannot be picked up again; it is shown as `failed` with the code
    `backtest_interrupted`. Without `state` the records live in memory."""

    def __init__(self, now: Callable[[], float] = time.time, keep: int = KEEP_JOBS,
                 keep_seconds: float = KEEP_SECONDS, max_running: int = MAX_RUNNING,
                 state: Any = None) -> None:
        if state is None:
            from .state import DetectState
            state = DetectState()
        self.now = now
        self.keep = int(keep)
        self.keep_seconds = float(keep_seconds)
        self.max_running = int(max_running)
        self.state = state
        # Who writes a record: this process, and this service inside it.
        self.owner = "%d:%s" % (os.getpid(), os.urandom(6).hex())
        self._jobs: Dict[str, _Job] = {}      # running here, or over and not saved
        self._lock = threading.Lock()

    def _save(self, job: _Job, rows: bool = False) -> bool:
        found = (job.result or {}).get("rules") if rows else None
        try:
            return self.state.save_job(job.id, job.state, job.created, job.finished,
                                       job.made_under, self.owner, job.head(), found)
        except Exception:  # noqa: BLE001 - the job is then kept in memory
            return False

    def _gone(self, owner: Any) -> bool:
        """True when whoever was running a check is not there any more."""
        if owner == self.owner:
            return False
        pid = str(owner or "").split(":")[0]
        if not pid.isdigit() or int(pid) == os.getpid():
            return True                       # an earlier service of this process
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return True
        except Exception:  # noqa: BLE001 - it is there, or nobody can tell: leave it
            return False
        return False

    def _interrupted(self, record: Dict[str, Any]) -> None:
        head = dict(record.get("head") or {})
        text = ("The server stopped while this check was running (%d of %d rules were "
                "done). What it had found was not kept. Run the check again."
                % (int(head.get("done") or 0), int(head.get("total") or 0)))
        if (head.get("request") or {}).get("open_alerts"):
            text += (" Alerts it had opened before that are kept; they carry this id in "
                     "`backtest_id`.")
        head["error"] = {"message": text, "status": None, "code": INTERRUPTED}
        self.state.save_job(record["id"], "failed", record["created"], None,
                            record.get("made_under"), self.owner, head, None, takeover=True)

    def _tidy(self) -> None:
        now = self.now()
        try:
            for record in self.state.jobs(state="running"):
                if record["id"] not in self._jobs and self._gone(record.get("owner")):
                    self._interrupted(record)
            self.state.prune_jobs(self.keep, now - self.keep_seconds)
        except Exception:  # noqa: BLE001 - the state file is in trouble; memory still works
            pass
        over = sorted((job for job in self._jobs.values() if job.over),
                      key=lambda job: job.finished or 0.0)
        for job in over:
            if job.saved or now - (job.finished or now) > self.keep_seconds:
                self._jobs.pop(job.id, None)
        over = [job for job in over if job.id in self._jobs]
        for job in over[:max(0, len(over) - self.keep)]:
            self._jobs.pop(job.id, None)

    def start(self, work: Callable[[_Job], Dict[str, Any]], total: int, by: Optional[str] = None,
              made_under: Any = None, request: Optional[Dict[str, Any]] = None) -> _Job:
        """Run `work(job)` on a thread of its own and return the job at once. `work`
        returns the result (`report(...)`), calls `job.note(row)` as rules finish and
        looks at `job.stopped()`. Raises `HuntError` (code `too_many_backtests`) when
        `max_running` are running already."""
        with self._lock:
            self._tidy()
            running = sum(1 for job in self._jobs.values() if not job.over)
            if running >= self.max_running:
                raise HuntError("%d checks of past data are running already. Wait for one "
                                "to finish, or cancel it." % running,
                                code="too_many_backtests")
            job = _Job(total, by, made_under, request or {}, self.now())
            self._jobs[job.id] = job
        self._save(job)
        told = [time.monotonic()]

        def progress() -> None:
            if time.monotonic() - told[0] >= PROGRESS_SECONDS:
                told[0] = time.monotonic()
                self._save(job)

        job.on_note = progress

        def body() -> None:
            try:
                found = work(job)
                with job._lock:
                    job.result = found
                    job.state = "cancelled" if job.stopped() else "done"
            except Exception as err:  # noqa: BLE001 - the job says what went wrong
                with job._lock:
                    job.state = "failed"
                    job.error = {"message": _words(err),
                                 "status": getattr(err, "status", None),
                                 "code": getattr(err, "code", None)}
            finally:
                job.on_note = None
                job.finished = self.now()
                job.saved = self._save(job, rows=True)
                job._over.set()

        thread = threading.Thread(target=body, name="trailgrep-hunt-%s" % job.id, daemon=True)
        thread.start()
        return job

    def get(self, job_id: str) -> Optional[_Job]:
        """The job: the running one itself, or one read from its record."""
        with self._lock:
            self._tidy()
            job = self._jobs.get(job_id)
            if job is not None:
                return job
            try:
                record = self.state.job(str(job_id))
            except Exception:  # noqa: BLE001
                record = None
            return _Job.stored(record) if record is not None else None

    def cancel(self, job_id: str) -> Optional[_Job]:
        """Ask a running job to stop after the rules it is on. None for an unknown id."""
        job = self.get(job_id)
        if job is not None:
            job._stop.set()
        return job

    def all(self, limit: Optional[int] = None) -> List[_Job]:
        """Every job that is kept, newest first, without result rows for the ones that
        are read from their record."""
        with self._lock:
            self._tidy()
            found = dict(self._jobs)
            try:
                for record in self.state.jobs():
                    if record["id"] not in found:
                        found[record["id"]] = _Job.stored(record)
            except Exception:  # noqa: BLE001
                pass
        jobs = sorted(found.values(), key=lambda job: -job.created)
        return jobs[:limit] if limit else jobs
