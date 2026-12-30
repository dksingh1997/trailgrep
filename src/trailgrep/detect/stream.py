"""The stream matcher: test every event against the stream rules before it is indexed.

    matcher = StreamMatcher(rules)
    matcher.observe(event)                 # never raises; returns how many rules matched
    state = matcher.window(rule_id, start, end)   # merged buckets, for the evaluator

A match updates the bucket `(rule id, group key, minute of _time)`. A bucket holds the
number of matches, mergeable partial aggregates (for rules with `stats`) and the five
newest matching events as samples. See docs/spec/detections.md, section 2.

**Windows.** The minute buckets of a rule are the leaves of its roll-up tree
(`trailgrep.detect.rollup`): nodes of 1, 5, 15, 60, 360 and 1,440 minutes, each merged
from the nodes one size below. `window` reads the fewest nodes that cover the window (at
most 34 plus one per whole day; at most 18 for a window of 24 hours, 1 when it starts at
midnight UTC) and returns what merging every minute bucket returns (`window_flat`, kept
as the reference). The one difference is a `sum` over floats, which can differ in its
last digits because it is added in another grouping.

**Index.** Rules are not tested one by one. Each rule is filed under the `_type` values
its filter requires and under one more key its filter requires: an exact field value
(`eventName=CreateAccessKey`) or a token (`userAgent:curl`, or a bare word). For an event
the matcher reads its `_type`, looks at the few fields that rules of that type are keyed
on, and runs only the predicates of the rules found. A rule with no usable key is tested
on every event of its type.

**Late events.** A bucket may change for up to an hour after its minute. The clock is
the evaluator's: `advance(now)` is called on every tick. An event whose minute ended more
than an hour before the last tick is not counted (`dropped_late`), nor is one stamped
more than an hour ahead (`dropped_future`). Minutes that changed are remembered until the
evaluator asks with `take_changed`, so that it can evaluate the affected windows again.

**Replays.** The ingest runner may pass an event twice after a failed request. An event
with an `_id` already seen for the same rule and minute is not counted again.

**What it was not fed.** The matcher sees the events that the ingest of its own process
passes to `observe`. Events that something else writes into an index (a standalone
ingest node, another server) never reach it, and its buckets say nothing about them. So
it counts what it is fed, per index and minute of `_time` (`fed`), for the minutes that
can still take an event. The evaluator compares those numbers with what the engine holds
and tells the matcher which minutes hold more (`mark_unfed`); a window with such a
minute (`unfed`) is evaluated by search, not from the buckets. The numbers and the
minutes found are written and read back with the buckets, so the comparison goes on
across a restart: events that were written while the server was down, or counted and
not flushed before a crash, are found the same way.

**Restarts.** `flush(state)` writes the minute buckets that changed since the last flush
to the detect state file (`trailgrep.detect.state`), with the ids of the events counted
in the minutes that can still change, and `restore(state, now)` reads them back. The
evaluator flushes at the end of every tick and restores before its first evaluation; the
service restores when it starts and before it counts its first event, and flushes once
more when it stops.

- A stop loses nothing: the service flushes when it stops, and again shortly after an
  event that is counted later while the server shuts down (the server stops its
  collectors after the detect service; see `trailgrep.detect.service`). A crash loses
  the matches counted after the last flush: at most one tick period (15 seconds with
  the server's scheduler) plus the time that tick took. Those events are still
  indexed, and are counted again if ingest passes them again; but a rule that goes on
  from its buckets does not read the index, so a match that is lost this way is
  missing from the windows that hold its minute.
- A flush is one transaction, so a crash in the middle of it leaves the state of the
  flush before. It ends with a checkpoint that syncs the file, so that a power failure
  does not take back more than a crash of the process does. This relies on SQLite and
  on a disk that honours a sync.
- A rule gets its buckets back when its query and grouping are what they were and the
  state was written no longer ago than half the late-event allowance (`max_stop`, 30
  minutes). An event is counted when it arrives within the allowance of its minute,
  and a stop uses that time up for the events of the gap: after a stop of 30 minutes
  they have at least 30 minutes left to arrive, after a stop of an hour the first of
  them would have none. After a longer stop the buckets could not be made complete,
  and the rule starts empty, as it did before buckets were stored. The same goes for
  state that cannot be read.
- The clock is restored too. An event of a minute whose ids were not kept is older than
  the late-event allowance and is refused, so a replay after a restart is not counted
  twice. As before, that holds for events with an `_id`, up to `MAX_SEEN_IDS` per rule,
  and it needs the restore to come before the replay: `restore` adds the stored buckets
  to what was counted before it and cannot tell a replay among those events.
- What is not restored: the larger nodes of the tree (the first read merges them again)
  and the minutes that changed after the last evaluation (`take_changed`), so a late
  event counted just before a stop does not make the windows before it run again.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from trailgrep.core.flatten import leaf_to_str, searchable_leaves
from trailgrep.core.tokenize import tokenize
from trailgrep.query import compile_predicate
from trailgrep.query.expr import compile_expr, truthy
from trailgrep.query.predicate import path_leaves, rfc3339_micros

from .aggregate import StatsPlan
from .alerting import group_key
from .exceptions import ExceptionSet
from .plan import RulePlan, plan_rule
from .rollup import (FORMAT, Bucket, RuleTree, WindowGroup, decode_ids, decode_minute,
                     encode_ids, encode_minute, finish)
from .rules import Rule

__all__ = ["StreamMatcher", "WindowGroup", "LATE_SECONDS", "FUTURE_SECONDS",
           "MAX_STOP_SECONDS"]

LATE_SECONDS = 3600
FUTURE_SECONDS = 3600
#: Stored buckets are used after a stop of at most this long: half the late-event
#: allowance (`StreamMatcher.max_stop` for a matcher with another allowance).
MAX_STOP_SECONDS = LATE_SECONDS // 2
MAX_SEEN_IDS = 50000          # per rule; beyond this, replays are no longer recognised
_MINUTE = 60 * 1000000
_TYPE_LEAVES = path_leaves("_type")


class _Entry(object):
    """One stream rule inside the matcher, with its buckets (`tree`)."""

    __slots__ = ("rule", "plan", "signature", "predicate", "tests", "stats", "group_by",
                 "tree", "changed", "since", "matched", "saved_head")

    def __init__(self, rule: Rule, plan: RulePlan, since: Optional[float]) -> None:
        self.rule = rule
        self.plan = plan
        self.signature = (rule.query, tuple(rule.group_by))
        self.predicate = compile_predicate(plan.filter)
        self.tests = [compile_expr(stage.expr) for stage in plan.pre]
        self.stats = StatsPlan(plan.stats) if plan.stats is not None else None
        self.group_by = tuple(rule.group_by)
        self.tree = RuleTree(self.stats)
        self.changed: Set[int] = set()
        self.since = since
        self.matched = 0
        self.saved_head: Optional[Dict[str, Any]] = None    # what the state file says

    def adopt(self, old: "_Entry") -> None:
        """Take over the buckets of the same rule from before a reload."""
        self.tree = old.tree
        self.changed = old.changed
        self.since = old.since
        self.matched = old.matched
        self.saved_head = old.saved_head

    def head(self) -> Dict[str, Any]:
        """What is stored about the rule beside its buckets: what tells whether stored
        buckets are still this rule's, and since when they hold every match."""
        return {"signature": [self.signature[0], list(self.signature[1])],
                "since": self.since}


class _Group(object):
    """The rules filed under one `_type` (or under no type), by their second key."""

    def __init__(self) -> None:
        self.always: List[_Entry] = []
        self._eq: Dict[str, Dict[str, List[_Entry]]] = {}
        self._tok: Dict[Optional[str], Dict[str, List[_Entry]]] = {}
        self.eq: List[Tuple[Callable[[Dict[str, Any]], List[Any]], Dict[str, List[_Entry]]]] = []
        self.tok: List[Tuple[Callable[[Dict[str, Any]], List[Any]], Dict[str, List[_Entry]]]] = []
        self.bare: Optional[Dict[str, List[_Entry]]] = None

    def add(self, entry: _Entry) -> None:
        if not entry.plan.keys:
            self.always.append(entry)
            return
        for kind, field, value in entry.plan.keys:
            table = (self._eq if kind == "eq" else self._tok).setdefault(field, {})
            found = table.setdefault(value, [])
            if entry not in found:
                found.append(entry)

    def freeze(self) -> "_Group":
        self.eq = [(path_leaves(field), table) for field, table in self._eq.items()]
        self.tok = [(path_leaves(field), table) for field, table in self._tok.items()
                    if field is not None]
        self.bare = self._tok.get(None)
        return self


class _Index(object):
    def __init__(self, entries: Sequence[_Entry]) -> None:
        self.entries = {entry.rule.id: entry for entry in entries}
        everything = _Group()
        by_type: Dict[str, _Group] = {}
        for entry in entries:
            if entry.plan.types:
                for kind in entry.plan.types:
                    by_type.setdefault(kind, _Group()).add(entry)
            else:
                everything.add(entry)
        self.by_type = {kind: group.freeze() for kind, group in by_type.items()}
        everything.freeze()
        used = everything.always or everything.eq or everything.tok or everything.bare
        self.everything: Optional[_Group] = everything if used else None


class StreamMatcher(object):
    """Holds the stream rules and their buckets. `observe` is safe to call from several
    ingest threads; the evaluator reads with `window`.

    rules: any rules; those that are paused or not of the stream shape are ignored.
    exceptions: an `ExceptionSet` (or exception records) applied to events as they come.
    since: epoch seconds from which the matcher has seen every event, or None when it has
        seen all there is (tests, replays). The evaluator uses the engine for a window
        that starts before it.
    """

    def __init__(self, rules: Iterable[Rule] = (), exceptions: Any = None,
                 since: Optional[float] = None, late_seconds: float = LATE_SECONDS) -> None:
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()         # one flush or restore at a time
        self._writer = os.urandom(8).hex()          # who wrote the state file last
        self._seq = 0                               # flushes made
        self._loaded: Optional[Tuple[Any, Any]] = None      # the flush that was restored
        self._stored: Optional[Set[str]] = None     # rule ids the state file has rows of
        self._index = _Index(())
        self._exceptions = ExceptionSet()
        self.late_seconds = float(late_seconds)
        self.watermark: Optional[float] = None
        #: index -> minute of `_time` -> events fed ("" for events whose index was not
        #: said), for the minutes from `_fed_floor` on.
        self._fed: Dict[str, Dict[int, int]] = {}
        self._fed_floor: Optional[int] = None
        #: Epoch seconds from which `_fed` counts every event this matcher, and those
        #: whose state it took up, were given; None for all there is.
        self.fed_since: Optional[float] = since
        #: index -> minute -> how many more events the engine held than were fed.
        self._unfed: Dict[str, Dict[int, int]] = {}
        self.problems: Dict[str, str] = {}      # rule id -> why it could not be compiled
        self.last_error: Optional[str] = None
        self.counters = {"observed": 0, "matched": 0, "predicate_calls": 0, "dropped_late": 0,
                         "dropped_future": 0, "dropped_no_time": 0, "duplicates": 0,
                         "excepted": 0, "errors": 0, "windows": 0, "nodes_read": 0}
        self.set_rules(rules, since=since)
        if exceptions is not None:
            self.set_exceptions(exceptions)

    # -- configuration -----------------------------------------------------------

    def set_rules(self, rules: Iterable[Rule], since: Optional[float] = None) -> None:
        """Replace the rule set. A rule whose query and grouping did not change keeps its
        buckets; a new or changed rule starts empty and has seen events from `since`."""
        old = self._index.entries
        entries: List[_Entry] = []
        problems: Dict[str, str] = {}
        for rule in rules:
            if rule.is_correlation or not rule.enabled:
                continue
            plan = plan_rule(rule)
            if not plan.is_stream:
                continue
            try:
                entry = _Entry(rule, plan, since)
            except Exception as err:  # noqa: BLE001 - one bad rule must not stop the rest
                problems[rule.id] = "%s: %s" % (type(err).__name__, err)
                continue
            before = old.get(rule.id)
            if before is not None and before.signature == entry.signature:
                entry.adopt(before)
            entries.append(entry)
        index = _Index(entries)
        with self._lock:
            self._index = index
            self.problems = problems

    def set_exceptions(self, exceptions: Any) -> None:
        self._exceptions = exceptions if isinstance(exceptions, ExceptionSet) \
            else ExceptionSet(exceptions or ())

    @property
    def rule_ids(self) -> List[str]:
        return list(self._index.entries)

    def has_rule(self, rule_id: str) -> bool:
        return rule_id in self._index.entries

    @property
    def max_stop(self) -> float:
        """Seconds: stored buckets that were written longer ago than this are not taken
        up by `restore`. Half the late-event allowance, so that the events of the gap
        still have the other half to arrive in."""
        return self.late_seconds / 2.0

    def covers(self, rule_id: str, start: float) -> bool:
        """True when the buckets of `rule_id` hold every match since `start`."""
        entry = self._index.entries.get(rule_id)
        return entry is not None and (entry.since is None or float(start) >= entry.since)

    # -- observing ---------------------------------------------------------------

    def observe(self, event: Dict[str, Any], index: Optional[str] = None) -> int:
        """Test one event against the stream rules and update their buckets. Returns how
        many rules it matched. Never raises: this runs inside the ingest path.

        `index` is the index the event is being written to. It is kept on the events that
        become samples of a detection (`_index`) and, for every event that is counted, in
        its bucket (`Bucket.indexes`): an alert names every index its events came from,
        which is how a reader's data scope is applied to it later. An event that is
        handed over without one leaves its bucket not knowing, and an alert made from
        that bucket names every index of its rule."""
        try:
            return self._observe(event, index)
        except Exception as err:  # noqa: BLE001
            self.counters["errors"] += 1
            self.last_error = "%s: %s" % (type(err).__name__, err)
            return 0

    def observe_many(self, events: Iterable[Dict[str, Any]],
                     index: Optional[str] = None) -> int:
        return sum(self.observe(event, index) for event in events)

    def _candidates(self, group: _Group, event: Dict[str, Any], out: List[_Entry],
                    tokens: List[Any]) -> None:
        if group.always:
            out.extend(group.always)
        for leaves_of, table in group.eq:
            for leaf in leaves_of(event):
                found = table.get(leaf if leaf.__class__ is str else leaf_to_str(leaf))
                if found:
                    out.extend(found)
        for leaves_of, table in group.tok:
            for leaf in leaves_of(event):
                for token in tokenize(leaf if leaf.__class__ is str else leaf_to_str(leaf)):
                    found = table.get(token)
                    if found:
                        out.extend(found)
        bare = group.bare
        if bare:
            if not tokens:
                seen: Set[str] = set()
                for text in searchable_leaves(event):
                    seen.update(tokenize(text))
                tokens.append(seen)
            have = tokens[0]
            if len(have) < len(bare):
                for token in have:
                    found = bare.get(token)
                    if found:
                        out.extend(found)
            else:
                for token, found in bare.items():
                    if token in have:
                        out.extend(found)

    def _observe(self, event: Dict[str, Any], target: Optional[str] = None) -> int:
        index = self._index
        counters = self.counters
        counters["observed"] += 1
        micros = rfc3339_micros(event.get("_time"))
        if micros is not None:
            self._count_fed(target or "", micros // _MINUTE)
        candidates: List[_Entry] = []
        tokens: List[Any] = []
        if index.everything is not None:
            self._candidates(index.everything, event, candidates, tokens)
        if index.by_type:
            kind = event.get("_type")
            if kind.__class__ is str:
                group = index.by_type.get(kind)
                if group is not None:
                    self._candidates(group, event, candidates, tokens)
            elif kind is not None:
                for leaf in dict.fromkeys(_TYPE_LEAVES(event)):
                    group = index.by_type.get(leaf if leaf.__class__ is str
                                              else leaf_to_str(leaf))
                    if group is not None:
                        self._candidates(group, event, candidates, tokens)
        if not candidates:
            return 0
        if len(candidates) > 1:
            candidates = list(dict.fromkeys(candidates))
        counters["predicate_calls"] += len(candidates)
        matched = 0
        for entry in candidates:
            if not entry.predicate(event):
                continue
            if entry.tests and not all(truthy(test(event, None)) for test in entry.tests):
                continue
            if micros is None:
                counters["dropped_no_time"] += 1
                break
            if self._exceptions.event_excluded(entry.rule.id, event, micros / 1000000.0):
                counters["excepted"] += 1
                continue
            if self._record(entry, event, micros, target):
                matched += 1
        counters["matched"] += matched
        return matched

    def _count_fed(self, index: str, minute: int) -> None:
        """Count one event that was fed for `index` in `minute`. Not a minute that is
        too old to take an event, and not one further ahead than an event may be
        stamped: those are refused by `_record` too, and are not compared."""
        floor = self._fed_floor
        if floor is not None and minute < floor:
            return
        watermark = self.watermark
        if watermark is not None and minute * 60 > watermark + FUTURE_SECONDS:
            return
        with self._lock:
            fed = self._fed.get(index)
            if fed is None:
                fed = self._fed[index] = {}
            fed[minute] = fed.get(minute, 0) + 1

    def _record(self, entry: _Entry, event: Dict[str, Any], micros: int,
                target: Optional[str] = None) -> bool:
        minute = micros // _MINUTE
        counters = self.counters
        watermark = self.watermark
        if watermark is not None:
            if (minute + 1) * 60 + self.late_seconds < watermark:
                counters["dropped_late"] += 1
                return False
            if minute * 60 > watermark + FUTURE_SECONDS:
                counters["dropped_future"] += 1
                return False
        stats = entry.stats
        if stats is None:
            keys: Any = ((group_key(event, entry.group_by), ()),)
            inputs = None
        else:
            keys = stats.keys(event)
            if not keys:
                return False
            inputs = stats.inputs(event)
        identity = event.get("_id")
        with self._lock:
            tree = entry.tree
            if identity.__class__ is str and tree.seen_count < MAX_SEEN_IDS:
                seen = tree.seen.get(minute)
                if seen is None:
                    seen = tree.seen[minute] = set()
                if identity in seen:
                    counters["duplicates"] += 1
                    return False
                seen.add(identity)
                tree.seen_count += 1
            buckets = tree.minutes.get(minute)
            if buckets is None:
                buckets = tree.open_minute(minute)
            for key, shown in keys:
                bucket = buckets.get(key)
                if bucket is None:
                    bucket = buckets[key] = Bucket(stats.new() if stats is not None else None)
                bucket.n += 1
                if stats is not None:
                    stats.feed(bucket.partials, inputs)
                    if micros >= bucket.shown_micros:
                        bucket.shown = shown
                        bucket.shown_micros = micros
                bucket.add_sample(micros, event, target)
                # The index of every event that is counted, not of the samples alone:
                # an alert names every index its events came from.
                held = bucket.indexes
                if not target:
                    bucket.indexes = None           # not known for this one
                elif held is not None and target not in held:
                    bucket.indexes = held + (target,)
            # `RuleTree.touch`, written out: this runs for every match.
            tree.dirty.add(minute)
            if minute < tree.built:
                tree.invalidate(minute)     # a late event: larger nodes hold this minute
            entry.changed.add(minute)
            entry.matched += 1
        return True

    # -- reading -----------------------------------------------------------------

    def _keep_from(self, entry: _Entry, clock: float) -> int:
        """The first minute a window of the rule can still reach when the clock says
        `clock`: its window (at least the late-event allowance) and the allowance once
        more back, and two minutes to spare."""
        return int((clock - max(entry.rule.window, self.late_seconds)
                    - self.late_seconds) // 60) - 2

    def _ids_from(self, clock: Optional[float]) -> Optional[int]:
        """The first minute that can still take an event when the clock says `clock`:
        an event of an earlier minute is refused as late. None before the first tick."""
        if clock is None:
            return None
        return int((clock - self.late_seconds) // 60) - 1

    def advance(self, now: float) -> None:
        """Move the matcher's clock to the evaluator's `now` and drop the buckets, and
        the larger nodes merged from them, that no window can reach any more."""
        now = float(now)
        with self._lock:
            if self.watermark is None or now > self.watermark:
                self.watermark = now
            reach: Optional[int] = None
            for entry in self._index.entries.values():
                keep_from = self._keep_from(entry, self.watermark)
                reach = keep_from if reach is None else min(reach, keep_from)
                if keep_from <= entry.tree.floor:
                    continue            # nothing left before it since the last time
                stale = entry.tree.drop_before(keep_from)
                if stale:
                    entry.changed.difference_update(stale)
            # What was fed is kept for the minutes that can still take an event; the
            # minutes found unfed for as long as a window of a rule can reach them.
            floor = self._ids_from(self.watermark)
            if floor is not None and (self._fed_floor is None or floor > self._fed_floor):
                self._fed_floor = floor
                for name in list(self._fed):
                    kept = {minute: n for minute, n in self._fed[name].items()
                            if minute >= floor}
                    if kept:
                        self._fed[name] = kept
                    else:
                        del self._fed[name]
            reach = floor if reach is None else reach
            for name in list(self._unfed):
                if reach is not None and min(self._unfed[name]) < reach:
                    kept = {minute: n for minute, n in self._unfed[name].items()
                            if minute >= reach}
                    if kept:
                        self._unfed[name] = kept
                    else:
                        del self._unfed[name]

    # -- what was fed, and what was not ---------------------------------------------

    def fed_span(self, now: float) -> Optional[Tuple[int, int]]:
        """The minutes `[first, last)` (epoch minutes of `_time`) for which `fed` can
        be compared with an index at `now`: from the first minute that began inside
        the late-event allowance, and no earlier than the count began, up to the
        minute of `now`. None when there is no such minute yet.

        The minute or two before that can still take an event but are left out: a
        backfill with worker processes passes on the events that are younger than the
        allowance was when it began, so an older minute may be in the index without
        having been fed, by design."""
        last = int(float(now) // 60) + 1
        first = int((float(now) - self.late_seconds) // 60) + 1
        if self._fed_floor is not None:
            first = max(first, self._fed_floor)
        if self.fed_since is not None:
            first = max(first, int(-(-float(self.fed_since) // 60)))
        return (first, last) if first < last else None

    def fed(self, index: str, first: int, last: int) -> Dict[int, int]:
        """Minute -> the events fed for `index` with a `_time` in that minute, for the
        minutes `[first, last)`. Events that were fed without the name of their index
        count for every index: they may be in any."""
        out: Dict[int, int] = {}
        with self._lock:
            for name in (index, ""):
                for minute, count in (self._fed.get(name) or {}).items():
                    if first <= minute < last:
                        out[minute] = out.get(minute, 0) + count
        return out

    def mark_unfed(self, index: str, first: int, last: int,
                   more: Dict[int, int]) -> List[int]:
        """Take the result of comparing `fed(index, first, last)` with the engine:
        `more` is minute -> how many more events the engine holds than were fed. A
        minute of `[first, last)` that is not in `more` is level (again) and is no
        longer held against the buckets; a minute before `first` stays as it was found
        last. Returns the minutes that are new, or hold more than they did, in order."""
        with self._lock:
            known = self._unfed.get(index) or {}
            grown = sorted(minute for minute, count in more.items()
                           if count > known.get(minute, 0))
            kept = {minute: count for minute, count in known.items()
                    if minute < first or minute >= last}
            kept.update(more)
            if kept:
                self._unfed[index] = kept
            else:
                self._unfed.pop(index, None)
        return grown

    def unfed(self, indexes: Iterable[str], first: int, last: int) -> bool:
        """True when one of `indexes` is known to hold events of the minutes
        `[first, last)` that this matcher was never fed: its buckets do not stand for
        a window over those minutes."""
        with self._lock:
            for name in indexes:
                known = self._unfed.get(name)
                if known and any(first <= minute < last for minute in known):
                    return True
        return False

    def _fed_state(self) -> Dict[str, Any]:
        """What is stored of the counts, with the buckets."""
        with self._lock:
            return {"since": self.fed_since,
                    "counts": {name: sorted(found.items())
                               for name, found in self._fed.items() if found},
                    "unfed": {name: sorted(found.items())
                              for name, found in self._unfed.items() if found}}

    def _take_fed(self, stored: Any) -> None:
        """Add the stored counts to what was counted in this process, as `restore`
        does with the buckets. The counts are then whole from where the stored ones
        began. Stored state without counts (an older file), or counts that cannot be
        read, leave the matcher with its own."""
        if not isinstance(stored, dict):
            return
        try:
            since = stored.get("since")
            if since is not None and (isinstance(since, bool)
                                      or not isinstance(since, (int, float))):
                raise ValueError("the stored start of the counts is not a time")
            counts = dict((str(name), dict((int(minute), int(count)) for minute, count in rows))
                          for name, rows in (stored.get("counts") or {}).items())
            unfed = dict((str(name), dict((int(minute), int(count)) for minute, count in rows))
                         for name, rows in (stored.get("unfed") or {}).items())
        except Exception as err:  # noqa: BLE001 - go on with the counts of this process
            self.last_error = "stored counts: %s: %s" % (type(err).__name__, err)
            return
        with self._lock:
            for name, found in counts.items():
                mine = self._fed.setdefault(name, {})
                for minute, count in found.items():
                    mine[minute] = mine.get(minute, 0) + count
            for name, found in unfed.items():
                mine = self._unfed.setdefault(name, {})
                for minute, count in found.items():
                    mine[minute] = max(mine.get(minute, 0), count)
            if self.fed_since is not None:
                self.fed_since = None if since is None else min(self.fed_since, float(since))

    def take_changed(self, rule_id: str) -> Set[int]:
        """Minutes (epoch minutes) of `rule_id` that changed since the last call."""
        entry = self._index.entries.get(rule_id)
        if entry is None:
            return set()
        with self._lock:
            changed, entry.changed = entry.changed, set()
        return changed

    def window(self, rule_id: str, start: float, end: float) -> Optional[Dict[Any, WindowGroup]]:
        """The buckets of `rule_id` with a minute inside `[start, end)`, merged per group
        key. None when the matcher does not hold the rule. Samples are newest first.

        Read from the rule's roll-up tree: the fewest nodes that cover those minutes,
        whether or not `start` and `end` fall on a node boundary. `counters["nodes_read"]`
        counts the nodes that held a match."""
        entry = self._index.entries.get(rule_id)
        if entry is None:
            return None
        first, last = int(start // 60), int(-(-end // 60))
        with self._lock:
            merged, pool, read = entry.tree.window(first, last)
            self.counters["windows"] += 1
            self.counters["nodes_read"] += read
        return finish(merged, pool)

    def window_flat(self, rule_id: str, start: float, end: float
                    ) -> Optional[Dict[Any, WindowGroup]]:
        """What `window` returns, merged from every minute bucket one by one, as the
        matcher did before it had a tree. For tests and measurements."""
        entry = self._index.entries.get(rule_id)
        if entry is None:
            return None
        first, last = int(start // 60), int(-(-end // 60))
        with self._lock:
            merged, pool, _ = entry.tree.flat(first, last)
        return finish(merged, pool, shortcut=False)

    def stats(self) -> Dict[str, Any]:
        """Counters and sizes, for the health page. `buckets` are the minute buckets;
        `nodes` are the larger nodes of the roll-up trees that are merged right now."""
        entries = self._index.entries
        with self._lock:
            sizes = [entry.tree.sizes() for entry in entries.values()]
        out: Dict[str, Any] = dict(self.counters)
        out.update({"rules": len(entries), "buckets": sum(size["buckets"] for size in sizes),
                    "nodes": sum(size["nodes"] for size in sizes),
                    "watermark": self.watermark,
                    "unfed_minutes": sum(len(found) for found in self._unfed.values()),
                    "last_error": self.last_error, "problems": dict(self.problems)})
        return out

    # -- across a restart ----------------------------------------------------------

    def flush(self, state: Any, now: Optional[float] = None, sync: bool = True,
              mine: bool = False) -> Optional[Dict[str, Any]]:
        """Write to `state` (a `DetectState`) what changed since the last flush: the
        minute buckets that changed, the ids of the events counted in them (for the
        minutes that can still take an event), and what retention dropped. One
        transaction. Use one matcher with one state.

        The matcher's lock is held only while the buckets of one rule are copied; the
        encoding and the write happen outside it, so `observe` does not wait for the
        disk. When the write fails nothing is forgotten: the next flush writes it.
        `sync` is passed on (`DetectState.save_rollup`); a flush without bucket rows
        does not sync. With `mine`, nothing is written (and None is returned) unless
        the state is as this matcher's own last flush left it: for a matcher that has
        stopped being the one that writes and must not overwrite its successor.
        Returns what was written: `{"rules", "minutes", "ids", "bytes", "dropped",
        "saved_at"}`. Raises what the state raises."""
        moment = time.time() if now is None else float(now)
        with self._flush_lock:
            if mine:
                meta = state.rollup_meta() or {}
                if (meta.get("writer"), meta.get("seq")) != (self._writer, self._seq):
                    return None
            entries = self._index.entries
            if self._stored is None:
                self._stored = set(state.rollup_heads())
            ids_from = self._ids_from(self.watermark)
            heads: Dict[str, Dict[str, Any]] = {}
            minutes: List[Tuple[str, int, bytes]] = []
            ids: List[Tuple[str, int, bytes]] = []
            floors: Dict[str, int] = {}
            wipe: List[str] = []
            taken: List[Tuple[_Entry, RuleTree, Set[int], Dict[str, Any], int]] = []
            try:
                for rule_id, entry in entries.items():
                    with self._lock:
                        tree = entry.tree
                        dirty, tree.dirty = tree.dirty, set()
                        whole = not tree.stored
                        # A rule that starts again is written whole, not as changes.
                        wanted = sorted(tree.minutes) if whole else sorted(dirty)
                        copies = [(minute, tree.snapshot(minute),
                                   list(tree.seen.get(minute) or ()))
                                  for minute in wanted]
                        if whole:
                            copies.extend((minute, None, list(found))
                                          for minute, found in tree.seen.items()
                                          if minute not in tree.minutes)
                        floor = tree.floor
                        head = entry.head()
                    taken.append((entry, tree, dirty, head, floor))
                    if whole:
                        wipe.append(rule_id)
                    if whole or entry.saved_head != head:
                        heads[rule_id] = head
                    if floor > tree.stored_floor:
                        floors[rule_id] = floor
                    for minute, rows, seen in copies:
                        if rows is not None:
                            minutes.append((rule_id, minute, encode_minute(rows)))
                        if seen and (ids_from is None or minute >= ids_from):
                            ids.append((rule_id, minute, encode_ids(seen)))
                gone = sorted(self._stored.difference(entries))
                meta = {"format": FORMAT, "saved_at": moment, "watermark": self.watermark,
                        "late_seconds": self.late_seconds, "writer": self._writer,
                        "seq": self._seq + 1, "fed": self._fed_state()}
                state.save_rollup(meta, heads, minutes, ids, floors, ids_from, wipe, gone,
                                  sync=sync and bool(minutes))
            except Exception:
                with self._lock:
                    for _, tree, dirty, _, _ in taken:
                        tree.dirty.update(dirty)
                raise
            self._seq += 1
            for entry, tree, _, head, floor in taken:
                tree.stored = True
                tree.stored_floor = max(tree.stored_floor, floor)
                entry.saved_head = head
            self._stored = set(entries)
            return {"rules": len(entries), "minutes": len(minutes), "ids": len(ids),
                    "bytes": sum(len(row[2]) for row in minutes)
                    + sum(len(row[2]) for row in ids),
                    "dropped": len(gone) + len(wipe), "saved_at": moment}

    def restore(self, state: Any, now: Optional[float] = None) -> Dict[str, Any]:
        """Read back what `flush` wrote to `state`, for the rules the matcher holds
        (call `set_rules` first). Call it before events are observed; what was observed
        before is kept and the stored buckets are added to it.

        A rule gets its stored buckets when its query and grouping are the stored ones.
        It then also gets back the time since which its buckets hold every match
        (`covers`). Nothing is restored when the state was written longer ago than
        `max_stop` before `now`, has another format, or was written by this
        matcher's own last flush (then the matcher is already up to date). Rows that
        retention no longer needs are not read; rows that cannot be read cost that rule
        its stored buckets and nothing else. Whatever is not restored is dropped from
        the file by the next flush. A matcher that restored or flushed before, and now
        finds state that another one wrote, drops its own buckets first: they are older.

        Returns `{"restored", "minutes", "ids", "discarded", "failed", "saved_at",
        "reason"}`: rules restored, minutes and id sets read, stored rules not used,
        rules whose rows could not be read, when the state was written, and why nothing
        was restored (None when something could be). Raises what the state raises."""
        report: Dict[str, Any] = {"restored": 0, "minutes": 0, "ids": 0, "discarded": 0,
                                  "failed": 0, "saved_at": None, "reason": None}
        with self._flush_lock:
            meta = state.rollup_meta()
            heads = state.rollup_heads()
            self._stored = set(heads)
            report["discarded"] = len(heads)
            if meta is None:
                report["reason"] = "nothing is stored"
                return report
            stamp = (meta.get("writer"), meta.get("seq"))
            if stamp in ((self._writer, self._seq), self._loaded):
                report.update(discarded=0, reason="already up to date")
                return report
            saved_at = meta.get("saved_at")
            if meta.get("format") != FORMAT or isinstance(saved_at, bool) \
                    or not isinstance(saved_at, (int, float)):
                report["reason"] = "the stored buckets have another format"
                return report
            moment = float(saved_at) if now is None else float(now)
            report["saved_at"] = float(saved_at)
            if moment - saved_at > self.max_stop:
                report["reason"] = ("the stored buckets were written more than half the "
                                    "late-event allowance ago")
                return report
            entries = self._index.entries
            clock = meta.get("watermark")
            if isinstance(clock, bool) or not isinstance(clock, (int, float)):
                clock = None
            with self._lock:
                if self._seq or self._loaded is not None:
                    for entry in entries.values():      # another matcher wrote since
                        entry.tree.clear()
                        entry.changed = set()
                        entry.since = moment
                    self._fed, self._unfed = {}, {}
                    if self.fed_since is not None:
                        self.fed_since = moment
                # The clock after the restore: never behind the one that was stored, so
                # that an event too old for the stored ids is refused as late.
                horizon = max(float(found) for found in (self.watermark, clock, moment)
                              if found is not None)
            ids_from = self._ids_from(horizon)
            self._take_fed(meta.get("fed"))
            for rule_id, entry in entries.items():
                head = heads.get(rule_id) or {}
                if head.get("signature") != entry.head()["signature"]:
                    continue
                since = head.get("since")
                try:
                    if since is not None and (isinstance(since, bool)
                                              or not isinstance(since, (int, float))):
                        raise ValueError("the stored start of the rule is not a time")
                    floor = self._keep_from(entry, horizon)
                    loaded = [(minute, decode_minute(entry.stats, body))
                              for minute, body in state.rollup_minutes(rule_id, floor)]
                    seen = [(minute, decode_ids(body))
                            for minute, body in state.rollup_ids(rule_id, ids_from)]
                except Exception as err:  # noqa: BLE001 - this rule starts empty
                    report["failed"] += 1
                    self.last_error = "stored buckets of %s: %s: %s" % (
                        rule_id, type(err).__name__, err)
                    continue
                with self._lock:
                    tree = entry.tree
                    for minute, buckets in loaded:
                        tree.absorb(minute, buckets)
                    for minute, found in seen:
                        tree.remember(minute, found)
                    entry.since = since
                    entry.saved_head = head
                    # What was counted before this call is in `dirty` and is written by
                    # the next flush; the rest of the tree is what the file holds. (The
                    # file also holds the rows before `floor` that were not read: the
                    # first flush after `advance` drops them.)
                    tree.stored = True
                report["restored"] += 1
                report["minutes"] += len(loaded)
                report["ids"] += len(seen)
            self._loaded = stamp
            report["discarded"] = len(heads) - report["restored"]
            if report["restored"]:
                with self._lock:
                    if self.watermark is None or horizon > self.watermark:
                        self.watermark = horizon
            else:
                report["reason"] = "no stored rule is a stream rule with the same query now"
            return report
