"""`type: new_value`: raise an alert the first time a value is seen.

    type: new_value
    query: _type=okta:system eventType=user.session.start outcome.result=SUCCESS
    fields: [ecs.source.geo.country_iso_code]     # what must be new
    scope: [ecs.user.name]                        # new for this key; leave out for new at all
    baseline: 30d                                 # how long a value counts as known
    learning: 7d                                  # history there must be before any alert

Three shapes: a value that is new at all (`fields: [ecs.user.name]`), a value that is new
for a key (`scope`), and a combination that is new (`fields` with several names).

**How it is evaluated.** The rule is the query

    <query> | stats count() as events, min(_time) as first_seen, max(_time) as last_seen
              by <scope fields>, <fields>

evaluated like any other rule (stream or scheduled; `trailgrep.detect.rules` builds it):
one row per combination seen in the window. `SeenSet.judge` then keeps the rows whose
combination is not in the rule's seen-set, and adds every row to it. So exceptions,
tuning, staging, versions and the rule checker work as for a query rule.

**The seen-set** of a rule holds one entry per combination: a hash of the values, the
hash of the scope values, when it was first and last seen, and the values themselves
(to say what was known before). An entry that was not seen for `baseline` is dropped,
and its value is new again. The set is kept in the detect state file and is bounded:
above `MAX_SEEN` entries the ones not seen for the longest are dropped, and the rule's
health says so (a value that was dropped looks new when it returns).

**Learning.** A new combination raises an alert only when there is `learning` of history
to compare it with: with `scope`, history of that scope key (a user's first country is
not an alert; a new one a week later is); without, history of the rule. History starts
with the first matching event, not with the day the rule was written: the first time a
rule is evaluated its seen-set is filled from the events of the last `baseline` with one
aggregation (`history`), so a rule added today alerts today when the data is there. The
same aggregation fills any stretch the rule did not evaluate (the server was down, the
rule was paused). When the history holds more combinations than can be listed, the rule
says so and raises nothing for `learning` after its first evaluation.

The seen-set starts again when the rule's query, `fields`, `scope` or `baseline` change.

**The alert** carries the combination as its group, and in its row, for the title and
the summary fields: `new_value` (the values of `fields`), `known_before` (the values
seen before for the scope key, newest first, at most `MAX_KNOWN`), `known_count` and
`history_since`. They are made from the rule's `fields`, and the detection's provenance
says so, so a reader whose role hides one of those fields is not shown them.

**Backtest.** One aggregation over the baseline and the range gives when every
combination was first seen; the ones first seen inside the range, with enough history
before them, are what the rule would have raised (`backtest`). No event is read except
the samples of the alerts that are shown. A value that returns after more than
`baseline` of silence inside the range is not counted a second time.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .alerting import MAX_SAMPLES, build_detection, epoch, group_key, iso
from .rules import Rule

__all__ = ["SeenSet", "MAX_SEEN", "MAX_KNOWN", "history", "narrowed", "backtest", "fire",
           "definition_of"]

MAX_SEEN = 50000            # combinations kept per rule
MAX_KNOWN = 20              # values listed in `known_before`
PRUNE_SECONDS = 3600.0      # how often entries past the baseline are dropped
SEED_ROWS = 100000
HISTORY_QUERIES = 32        # the most aggregations one reading of a rule's history may cost
HISTORY_PIECE = 3600        # a stretch shorter than this is not split further


def _hash(values: Sequence[str]) -> str:
    return hashlib.sha256("\x1f".join(values).encode("utf-8", "replace")).hexdigest()[:24]


def definition_of(rule: Rule) -> str:
    """What a rule's seen-set is made from. When it changes, the set starts again."""
    return "%s|%s|%d|%s" % (",".join(rule.scope), ",".join(rule.new_fields),
                            int(rule.baseline), _hash([str(rule.query or "")]))


class _Entry(object):
    __slots__ = ("scope", "first", "last", "shown")

    def __init__(self, scope: str, first: float, last: float, shown: Sequence[str]) -> None:
        self.scope, self.first, self.last, self.shown = scope, float(first), float(last), \
            tuple(shown)


class _RuleSeen(object):
    """The seen-set of one rule."""

    def __init__(self, definition: str) -> None:
        self.definition = definition
        self.entries: Dict[str, _Entry] = {}
        self.by_scope: Dict[str, set] = {}
        self.since: Optional[float] = None      # the first matching event known of
        self.seeded = False                     # filled from history once
        self.seed_complete = True
        self.covered_to: Optional[float] = None  # every event before this was judged
        self.quiet_until: Optional[float] = None  # no alert before: the history was cut
        self.evicted = 0                        # dropped because the set was full
        self.quiet = 0                          # new, but with too little history to say so
        self.changed: set = set()
        self.removed: set = set()
        self.pruned_at = 0.0
        self.dirty = False
        #: What the last `judge` remembered and returned as new, with the entry that
        #: stood there before (None for none): taken back when the detection of the
        #: combination could not be recorded (`SeenSet.take_back`).
        self.pending: Dict[str, Optional[_Entry]] = {}

    def put(self, key: str, entry: _Entry) -> None:
        self.entries[key] = entry
        self.by_scope.setdefault(entry.scope, set()).add(key)
        self.changed.add(key)
        self.removed.discard(key)
        self.dirty = True

    def drop(self, key: str) -> None:
        entry = self.entries.pop(key, None)
        if entry is None:
            return
        peers = self.by_scope.get(entry.scope)
        if peers is not None:
            peers.discard(key)
            if not peers:
                del self.by_scope[entry.scope]
        self.changed.discard(key)
        self.removed.add(key)
        self.dirty = True

    def head(self) -> Dict[str, Any]:
        return {"definition": self.definition, "since": self.since, "seeded": self.seeded,
                "seed_complete": self.seed_complete, "evicted": self.evicted,
                "covered_to": self.covered_to, "quiet_until": self.quiet_until}


class SeenSet(object):
    """What every `new_value` rule has seen. With a `DetectState` it is read from the
    state file when a rule is first used and written back by `flush`."""

    def __init__(self, state: Any = None, cap: int = MAX_SEEN) -> None:
        self._state = state
        self.cap = max(10, int(cap))
        self._rules: Dict[str, _RuleSeen] = {}

    def of(self, rule: Rule) -> _RuleSeen:
        found = self._rules.get(rule.id)
        wanted = definition_of(rule)
        if found is not None and found.definition == wanted:
            return found
        found = _RuleSeen(wanted)
        head, rows = self._state.seen(rule.id) if self._state is not None else (None, [])
        if head is not None and head.get("definition") == wanted:
            found.since = head.get("since")
            found.seeded = bool(head.get("seeded"))
            found.seed_complete = head.get("seed_complete") is not False
            found.covered_to = head.get("covered_to")
            found.quiet_until = head.get("quiet_until")
            found.evicted = int(head.get("evicted") or 0)
            for key, scope, first, last, shown in rows:
                found.entries[key] = _Entry(scope, first, last, shown)
                found.by_scope.setdefault(scope, set()).add(key)
        elif head is not None:
            found.dirty = True                  # keyed by other fields: start again
            self._state.drop_seen(rule.id)
        self._rules[rule.id] = found
        return found

    def settle(self, rule: Rule) -> None:
        """A new window of the rule is evaluated: what the one before it judged new
        stays remembered. Reads nothing: a rule that was not judged has nothing here."""
        seen = self._rules.get(rule.id)
        if seen is not None:
            seen.pending = {}

    def take_back(self, rule: Rule, values: Optional[Sequence[str]] = None) -> None:
        """Forget again what the last `judge` of the rule remembered and returned as
        new: the combination with these `values` (its group key), or every one.

        A combination counts as seen only once its detection is recorded. When the
        record failed, or the evaluation failed before anything was recorded, the
        window is evaluated again, and it must find the combination new again: the
        alert would otherwise never be opened. What `judge` found new and raised
        nothing for (too little history) stays remembered: that was decided for good.
        Reads nothing from the state file, so it cannot fail where an evaluation did.
        """
        seen = self._rules.get(rule.id)
        if seen is None:
            return
        keys = list(seen.pending) if values is None else [_hash(tuple(values))]
        for key in keys:
            if key not in seen.pending:
                continue
            before = seen.pending.pop(key)
            if before is None:
                seen.drop(key)
            else:
                seen.put(key, before)

    def forget(self, rule_id: str) -> None:
        self._rules.pop(rule_id, None)
        if self._state is not None:
            self._state.drop_seen(rule_id)

    def flush(self) -> None:
        if self._state is None:
            return
        for rule_id, seen in self._rules.items():
            if not seen.dirty:
                continue
            changed = [(key, seen.entries[key].scope, seen.entries[key].first,
                        seen.entries[key].last, seen.entries[key].shown)
                       for key in seen.changed if key in seen.entries]
            self._state.save_seen(rule_id, seen.head(), changed, list(seen.removed))
            seen.changed, seen.removed, seen.dirty = set(), set(), False

    def status(self, rule: Rule) -> Dict[str, Any]:
        """For rule health: how much the rule knows, and whether that is all of it."""
        seen = self.of(rule)
        notes = []
        if seen.evicted:
            notes.append("This rule has seen more than %d combinations. The %d not seen "
                         "for the longest were dropped, and one of them will look new when "
                         "it returns. Narrow the rule's filter, or use fewer or coarser "
                         "fields." % (self.cap, seen.evicted))
        if seen.seeded and not seen.seed_complete:
            notes.append("The history of this rule holds more combinations than could be "
                         "listed, so the rule does not know all of them. It raises nothing "
                         "until %s, and after that a combination it missed can look new "
                         "once. Narrow the rule's filter, or use fewer or coarser fields."
                         % (iso(seen.quiet_until) if seen.quiet_until is not None
                            else "it has learned"))
        return {"entries": len(seen.entries), "cap": self.cap,
                "since": iso(seen.since) if seen.since is not None else None,
                "seeded": seen.seeded, "complete": seen.seed_complete,
                "quiet_until": iso(seen.quiet_until) if seen.quiet_until is not None else None,
                "covered_to": iso(seen.covered_to) if seen.covered_to is not None else None,
                "full": bool(seen.evicted), "evicted": seen.evicted, "notes": notes}

    # -- filling ---------------------------------------------------------------------

    def gap(self, rule: Rule, slot: float) -> Optional[Tuple[float, float]]:
        """The stretch before the window that ends at `slot` that the rule has not
        judged, as `(start, end)`: the whole baseline at its first evaluation, what it
        missed after a pause. None when there is none."""
        seen = self.of(rule)
        low = float(slot) - rule.baseline
        if seen.covered_to is not None:
            low = max(low, float(seen.covered_to))
        high = float(slot) - rule.window
        return (low, high) if high > low else None

    def covered(self, rule: Rule, slot: float) -> None:
        """The rule has judged, or been told of, every event before `slot`."""
        seen = self.of(rule)
        if seen.covered_to is None or slot > seen.covered_to:
            seen.covered_to, seen.dirty = float(slot), True
        if not seen.seeded:
            seen.seeded, seen.dirty = True, True

    def seed(self, rule: Rule, rows: Sequence[Dict[str, Any]], complete: bool = True,
             now: Optional[float] = None) -> None:
        """Fill the rule's seen-set from history: `rows` of the rule's query, one per
        combination, with `first_seen` and `last_seen`. `complete` False says that the
        rows are not every combination; the rule then raises nothing for `learning`
        after `now`."""
        seen = self.of(rule)
        names = len(rule.scope)
        for row in rows:
            values = _values(rule, row)
            first, last = epoch(row.get("first_seen")), epoch(row.get("last_seen"))
            if values is None or first is None:
                continue
            key = _hash(values)
            old = seen.entries.get(key)
            entry = _Entry(_hash(values[:names]) if names else "",
                           min(first, old.first) if old else first,
                           max(last if last is not None else first, old.last if old else 0.0),
                           values)
            seen.put(key, entry)
            if seen.since is None or first < seen.since:
                seen.since = first
        seen.seeded, seen.dirty = True, True
        if not complete:
            seen.seed_complete = False
            if now is not None:
                seen.quiet_until = max(seen.quiet_until or 0.0, float(now) + rule.learning)
        self._bound(seen)

    def _bound(self, seen: _RuleSeen) -> None:
        if len(seen.entries) <= self.cap:
            return
        extra = len(seen.entries) - self.cap + max(1, self.cap // 20)
        oldest = sorted(seen.entries, key=lambda key: seen.entries[key].last)[:extra]
        for key in oldest:
            seen.drop(key)
        seen.evicted += len(oldest)

    # -- judging ---------------------------------------------------------------------

    def judge(self, rule: Rule, rows: Sequence[Dict[str, Any]], slot: float
              ) -> List[Dict[str, Any]]:
        """The rows whose combination is new, each with `new_value`, `known_before`,
        `known_count` and `history_since` added. Every row is remembered. The caller
        takes a returned row back (`take_back`) when its detection is not recorded.

        rows: one per combination seen in the window that ends at `slot`, with the
        rule's `group_by` columns and, when the query gave them, `first_seen` and
        `last_seen`."""
        seen = self.of(rule)
        baseline, learning, names = float(rule.baseline), float(rule.learning), len(rule.scope)
        if slot - seen.pruned_at >= PRUNE_SECONDS:
            seen.pruned_at = float(slot)
            for key in [key for key, entry in seen.entries.items()
                        if entry.last < slot - baseline]:
                seen.drop(key)
        out = []
        ordered = sorted(rows, key=lambda row: epoch(row.get("first_seen")) or float(slot))
        for row in ordered:
            values = _values(rule, row)
            if values is None:
                continue
            when = epoch(row.get("first_seen"))
            when = float(slot) if when is None else when
            last = epoch(row.get("last_seen"))
            last = when if last is None else max(last, when)
            key, scope = _hash(values), (_hash(values[:names]) if names else "")
            entry = seen.entries.get(key)
            if entry is not None and entry.last >= when - baseline:
                if last > entry.last:
                    entry.last = last
                    seen.changed.add(key)
                    seen.dirty = True
                continue
            peers = [seen.entries[other] for other in seen.by_scope.get(scope, ())
                     if other != key and seen.entries[other].last >= when - baseline]
            if names:
                began = min(peer.first for peer in peers) if peers else None
            else:
                began = seen.since
            learned = learning <= 0 or (began is not None and when - began >= learning)
            if seen.quiet_until is not None and when < seen.quiet_until:
                learned = False
            seen.put(key, _Entry(scope, when, last, values))
            if seen.since is None or when < seen.since:
                seen.since = when
            if not learned:
                seen.quiet += 1
                continue
            seen.pending[key] = entry           # what stood there before, if anything
            peers.sort(key=lambda peer: -peer.last)
            known = [_shown(peer.shown[names:]) for peer in peers[:MAX_KNOWN]]
            out.append(dict(row, new_value=_shown(values[names:]), known_before=known,
                            known_count=len(peers),
                            history_since=iso(began) if began is not None else None))
        self._bound(seen)
        return out


def _values(rule: Rule, row: Dict[str, Any]) -> Optional[Tuple[str, ...]]:
    """The values of a row's combination as text, scope first; None when one is absent."""
    if any(row.get(name) is None for name in rule.group_by):
        return None
    return tuple(group_key(row, rule.group_by))


def _shown(values: Sequence[str]) -> str:
    return " / ".join(str(value) for value in values)


# --------------------------------------------------------------------------- history


def _complete(result: Any) -> bool:
    """Whether an aggregation holds every combination: it was not cut short, and no
    list of groups reached its limit."""
    meta = getattr(result, "meta", None)
    meta = meta if isinstance(meta, dict) else {}
    return not meta.get("partial") and not meta.get("more") and not meta.get("approximate")


def history(run: Callable[..., Any], rule: Rule, start: float, end: float,
            query: Any = None, budget: int = HISTORY_QUERIES
            ) -> Tuple[List[Dict[str, Any]], bool, Tuple[str, ...]]:
    """When every combination of a rule was first and last seen in `[start, end)`:
    `(rows, complete, indexes)`.

    One aggregation (`query`, the rule's own unless given: `stats count(), min(_time),
    max(_time) by` the fields). When the engine says that it cut a list of groups, the
    stretch is halved and each half asked again, up to `budget` aggregations in all;
    `complete` is False when a list was still cut then.
    """
    query = rule.parsed if query is None else query
    names = list(rule.group_by)
    pieces = [(int(start), int(end))]
    merged: Dict[Tuple[str, ...], Dict[str, Any]] = {}
    indexes: List[str] = []
    complete, used = True, 0
    while pieces:
        low, high = pieces.pop()
        if high <= low:
            continue
        result = run(query, low, high, SEED_ROWS)
        used += 1
        meta = getattr(result, "meta", None)
        for name in (meta.get("indexes") or ()) if isinstance(meta, dict) else ():
            if str(name) not in indexes:
                indexes.append(str(name))
        if not _complete(result):
            half = (high - low) // 2
            if half >= HISTORY_PIECE and used + len(pieces) + 2 <= budget:
                pieces.extend([(low, low + half), (low + half, high)])
                continue
            complete = False
        for row in result.records():
            if any(row.get(name) is None for name in names):
                continue
            key = tuple(group_key(row, names))
            first, last = epoch(row.get("first_seen")), epoch(row.get("last_seen"))
            if first is None:
                continue
            last = first if last is None else last
            old = merged.get(key)
            if old is None:
                merged[key] = dict(row, first_seen=first, last_seen=last)
                continue
            old["first_seen"] = min(old["first_seen"], first)
            old["last_seen"] = max(old["last_seen"], last)
            if isinstance(old.get("events"), int) and isinstance(row.get("events"), int):
                old["events"] += row["events"]
    return list(merged.values()), complete, tuple(indexes)


# --------------------------------------------------------------------------- backtest


def narrowed(query: Any, rule: Rule, row: Dict[str, Any]) -> Any:
    """The rule's filter for one combination, with no stages: its events."""
    from trailgrep.query import ast
    terms = tuple(ast.Term(name, "=", ast.Value(str(value), True))
                  for name, value in zip(rule.group_by, group_key(row, rule.group_by)))
    if isinstance(query.filter, ast.MatchAll):
        wanted = terms
    elif isinstance(query.filter, ast.And):
        wanted = tuple(query.filter.children) + terms
    else:
        wanted = (query.filter,) + terms
    return dataclasses.replace(query, stages=(),
                               filter=wanted[0] if len(wanted) == 1 else ast.And(wanted))


def backtest(rule: Rule, run: Callable[..., Any], start: float, end: float, step: int,
             exceptions: Any = None, max_samples: int = 100
             ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """What a `new_value` rule would have raised in `(start, end]`:
    `(detections, facts)`. `facts` has `partial`, `combinations` (seen in the baseline
    and the range), `candidates` (first seen inside the range), `still_learning`
    (candidates that had too little history to be an alert) and `history_from`.

    One aggregation over `[start - baseline, end)` (see `history`). A combination first
    seen inside the range is raised at the first evaluation time after it, when there
    was `learning` of history before it. The first `max_samples` alerts get their
    newest events as samples, one small read each.
    """
    query = rule.parsed
    low = float(start) - rule.baseline
    if exceptions is not None:
        node = exceptions.filter_for(rule.id, query.filter, low)
        if node is not query.filter:
            query = dataclasses.replace(query, filter=node)
    rows, complete, indexes = history(run, rule, low, end, query)
    seen = SeenSet(cap=max(MAX_SEEN, len(rows) + 1))
    before = [row for row in rows if row["first_seen"] < start]
    inside = sorted((row for row in rows if row["first_seen"] >= start),
                    key=lambda row: row["first_seen"])
    seen.seed(rule, before, True)
    detections: List[Dict[str, Any]] = []
    quiet = 0
    for row in inside:
        slot = (int(row["first_seen"]) // int(step) + 1) * int(step)
        shown = dict(row, first_seen=iso(row["first_seen"]), last_seen=iso(row["last_seen"]))
        new = seen.judge(rule, [dict(shown)], slot)
        if not new:
            quiet += 1
            continue
        if slot > end:
            continue
        if exceptions is not None and exceptions.row_excluded(rule.id, new[0], slot) is not None:
            continue
        samples: List[Dict[str, Any]] = []
        if len(detections) < max_samples:
            try:
                samples = run(narrowed(query, rule, row), int(slot - rule.window), int(slot),
                              MAX_SAMPLES).records()
            except Exception:  # noqa: BLE001 - the alert stands without its samples
                samples = []
        detections.append(build_detection(
            rule, group_key(row, rule.group_by), new, samples, slot, slot, "new_value", True,
            indexes=indexes))
    return detections, {"partial": not complete, "combinations": len(rows),
                        "candidates": len(inside), "still_learning": quiet,
                        "history_from": iso(low), "indexes": list(indexes)}


# --------------------------------------------------------------------------- rule tests


def fire(rule: Rule, events: Sequence[Dict[str, Any]], now: float,
         lookups: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """The rows a `new_value` rule raises for test events when it is evaluated once at
    `now`: the events of the last `window` are judged against the events of the
    `baseline` before it. Computed in memory, as a rule test is."""
    from trailgrep.query import run_stages
    from trailgrep.query.predicate import compile_predicate
    predicate = compile_predicate(rule.parsed.filter)
    before, window = [], []
    for event in events:
        moment = epoch(event.get("_time"))
        if moment is None:
            raise ValueError("a test event has no `_time`")
        if not predicate(event):
            continue
        if now - rule.window <= moment < now:
            window.append(event)
        elif now - rule.baseline <= moment < now - rule.window:
            before.append(event)
    seen = SeenSet()
    seen.seed(rule, run_stages(before, rule.parsed.stages, lookups, now).records(), True)
    return seen.judge(rule, run_stages(window, rule.parsed.stages, lookups, now).records(), now)
