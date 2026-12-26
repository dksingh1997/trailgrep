"""Shared parts of the recall and noise checks: rules, events and the replay itself.

    rules, problems = load_pack_rules("rules/aws")       # every rule, made active
    events = read_events(path)                           # normalised exactly as ingest does
    outcome = replay(rules, events)                      # detections, on event time

Nothing here decides whether an event matches a rule. Events go through
`trailgrep.ingest.pipeline.process_object` (the `aws:cloudtrail` source adds `ecs.*`; the
pipeline adds `_time`, `_type`, `_id`, `_all`). Detections come from
`trailgrep.detect.Evaluator`, which holds the stream matcher for rules of the stream shape
and runs the others through `trailgrep.query.execute` on the in-memory engine, as the server
does.

**Clock.** The replay has no wall clock. Events are fed in the order of their `_time`.
The evaluator is ticked at every multiple of the shortest `every` of the rule set, and
before a tick at `t` it has been given every event with `_time < t`. Ticking goes on after
the last event until no window can hold an event any more. The same files and rules
therefore always give the same detections.
"""

from __future__ import annotations

import dataclasses
import os
from datetime import datetime, timezone
from functools import reduce
from math import gcd
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import bench  # noqa: F401 - puts src/ on the import path

from trailgrep.detect.alerting import epoch
from trailgrep.detect.evaluator import Evaluator
from trailgrep.detect.plan import plan_rule
from trailgrep.detect.rules import Rule, collect_rules
from trailgrep.detect.store import DetectionStore
from trailgrep.engine.fake import FakeEngine
from trailgrep.ingest.pipeline import IndexRule, ObjectStats, compile_rule, process_object
from trailgrep.objstore import LocalStore, ObjectInfo

__all__ = ["ROOT", "SOURCE_TYPE", "load_pack_rules", "read_events", "replay", "Outcome",
           "clean", "markdown_table"]

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SOURCE_TYPE = "aws:cloudtrail"
INDEX = "recall"
#: `_ingest_time` of every replayed event. A constant, so that a run never depends on when
#: it was started. Nothing that is reported reads it.
INGEST_TIME = datetime(2000, 1, 1, tzinfo=timezone.utc)
_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.,:;/@=+-()[]{}*<>!?'\"#%&")


def clean(value: Any, limit: int = 120) -> str:
    """Text taken from a log file, made safe to print: the files are untrusted, so control
    characters, backticks and table bars are dropped and long values are cut."""
    text = "".join(char for char in str(value) if char in _SAFE)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def markdown_table(head: Sequence[str], rows: Iterable[Sequence[Any]]) -> List[str]:
    lines = ["| %s |" % " | ".join(head), "| %s |" % " | ".join("---" for _ in head)]
    lines.extend("| %s |" % " | ".join(str(cell) for cell in row) for row in rows)
    return lines


def load_pack_rules(path: str) -> Tuple[List[Rule], List[str]]:
    """The rules under `path`, every one of them active, and one line per file that does
    not load. A pack ships its rules without a status and the server installs them in
    staging; here they are evaluated as if all had been promoted."""
    rules, errors = collect_rules(path)
    active = [rule if rule.status == "active" else dataclasses.replace(rule, status="active")
              for rule in rules]
    return active, [str(error) for error in errors]


def read_events(path: str, source_type: str = SOURCE_TYPE,
                stats: Optional[ObjectStats] = None) -> Iterator[Dict[str, Any]]:
    """The finished events of one log file, as ingest would index them.

    The file is parsed as JSON by the ingest reader (a top-level array, a `Records`
    wrapper or one object per line, plain or gzip) and nothing in it is executed.
    """
    folder, name = os.path.split(os.path.abspath(path))
    info = os.stat(path)
    rule = IndexRule(id="recall", name="recall", index=INDEX, source_type=source_type,
                     format="auto", compression="auto")
    item = ObjectInfo(key=name, size=info.st_size, etag="%x" % info.st_size,
                      last_modified=datetime.fromtimestamp(info.st_mtime, timezone.utc))
    return process_object(LocalStore(folder), item, compile_rule(rule), now=INGEST_TIME,
                          stats=stats)


class Outcome(object):
    """What one replay raised.

    detections: every recorded detection, suppressed ones included, in the order raised.
    errors: rule id -> message, for rules whose evaluation failed.
    modes: rule id -> `stream` or `scheduled`, how each rule that fired was evaluated.
    counters: the stream matcher's counters (`observed`, `matched`, `dropped_late`, ...).
    ticks: how many times the evaluator was ticked.
    """

    def __init__(self) -> None:
        self.detections: List[Dict[str, Any]] = []
        self.errors: Dict[str, str] = {}
        self.modes: Dict[str, str] = {}
        self.counters: Dict[str, int] = {}
        self.ticks = 0
        self.events = 0
        self.without_time = 0

    def fired(self) -> Dict[str, Dict[str, int]]:
        """rule id -> `{"detections": n, "suppressed": m}`; `detections` are the ones
        that open an alert."""
        out: Dict[str, Dict[str, int]] = {}
        for detection in self.detections:
            entry = out.setdefault(str(detection.get("rule_id")),
                                   {"detections": 0, "suppressed": 0})
            entry["suppressed" if detection.get("suppressed") else "detections"] += 1
        return out


def _step(rules: Sequence[Rule]) -> int:
    return reduce(gcd, [rule.every for rule in rules] or [60])


def replay(rules: Sequence[Rule], events: Iterable[Dict[str, Any]],
           lookups: Any = None) -> Outcome:
    """Feed `events` (finished events, any order) through the evaluator on event time and
    return what it raised. See the module text for the clock."""
    rules = [rule for rule in rules if rule.enabled]
    outcome = Outcome()
    timed: List[Tuple[float, int, Dict[str, Any]]] = []
    for number, event in enumerate(events):
        moment = epoch(event.get("_time"))
        if moment is None:
            outcome.without_time += 1
            continue
        timed.append((moment, number, event))
    timed.sort(key=lambda item: item[:2])
    outcome.events = len(timed)
    if not rules or not timed:
        return outcome

    engine = FakeEngine()
    engine.create_index(INDEX)
    store = DetectionStore()
    # No matcher is passed, so the evaluator makes its own and files the stream rules in
    # it; `catch_up=0` because no tick is ever missed here.
    evaluator = Evaluator(rules, store, engine, lookups=lookups, catch_up=0)
    step = _step(rules)
    horizon = max((rule.within or rule.window) if rule.is_correlation else rule.window
                  for rule in rules) + step
    position = 0
    tick = 0
    while position < len(timed):
        first = timed[position][0]
        boundary = int(first // step) * step
        if boundary > tick:
            # A quiet stretch longer than every window was skipped. Move the clock to
            # just before the next event, as the ticks in between would have.
            evaluator.tick(float(boundary))
            outcome.ticks += 1
        tick = max(tick, boundary + step)
        quiet_after = first + horizon
        while tick <= quiet_after:
            while position < len(timed) and timed[position][0] < tick:
                moment, _, event = timed[position]
                evaluator.observe(event)            # ingest: the stream matcher first,
                engine.add(INDEX, [event])          # then the index
                quiet_after = max(quiet_after, moment + horizon)
                position += 1
            evaluator.tick(float(tick))
            outcome.ticks += 1
            tick += step

    outcome.detections = store.list_detections()
    outcome.errors = {rule_id: str(info.get("error"))
                      for rule_id, info in sorted(evaluator.errors.items())}
    for rule_id in set(str(found.get("rule_id")) for found in outcome.detections):
        modes = set(str(found.get("mode")) for found in outcome.detections
                    if found.get("rule_id") == rule_id)
        outcome.modes[rule_id] = "/".join(sorted(modes))
    if evaluator.matcher is not None:
        outcome.counters = dict(evaluator.matcher.counters)
        for rule_id, problem in sorted(evaluator.matcher.problems.items()):
            outcome.errors.setdefault(rule_id, problem)
    for rule in rules:
        if rule.parsed is None and not rule.is_correlation:
            outcome.errors.setdefault(rule.id, "the query did not parse")
    return outcome


def plan_modes(rules: Sequence[Rule]) -> Dict[str, int]:
    """How many rules of each evaluation mode the rule set has."""
    out: Dict[str, int] = {}
    for rule in rules:
        mode = plan_rule(rule).mode
        out[mode] = out.get(mode, 0) + 1
    return out
