"""Run the detection rules over the seeded period.

The live detection service evaluates the present: its matcher starts at "now" and drops
events more than an hour old. The demo's events are up to a week old, so this module
replays them through the same building blocks instead:

* Stream rules: a matcher that accepts old events is fed by ingest, and one evaluator
  then evaluates exactly the windows that hold a match, oldest first.
* Scheduled rules that work on events alone: the events matching each rule's filter are
  kept while they are ingested and the rule is run over them with the backtest replay,
  four evaluations per window (the live evaluator makes one every `every`).
* Correlation rules: evaluated at the first evaluation time after each member detection.

Rules whose query needs the engine at evaluation time (`let`, subqueries, sets) are not
replayed; `Replay.skipped` names them. Rules that fire when nothing matches are not
evaluated for sources the demo does not have. Nothing is delivered to alert destinations.

A window of a rule that could not be evaluated, or whose detection could not be
recorded, is not tried again: the replay goes through the period once. `Replay.errors`
then names the rule with how many of its evaluations failed, the windows and the error,
wherever in the period they are. What the other windows of the rule raised is kept, and
the rule is not in `runs`.

Every detection and alert is written as of the end of its window: its own times, and,
through `clock`, the creation time of its record in the store. The events it was made
from carry the index they were written to, as the live service's do, because that is
what decides whether a reader with a limited data scope may see the alert.
"""

from __future__ import annotations

import bisect
import contextlib
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from trailgrep.detect.alerting import INDEXES_READ
from trailgrep.detect.backtesting import backtest
from trailgrep.detect.evaluator import Evaluator
from trailgrep.detect.plan import index_keys, plan_rule
from trailgrep.detect.stream import StreamMatcher
from trailgrep.detect.testing import needs_engine
from trailgrep.query import ast, compile_predicate

DAY = 86400
MAX_HELD = 60000        # events kept for one scheduled rule
NAMED_FAILURES = 3      # windows that the error of a rule names; the rest is counted


def _epoch(text: Any) -> Optional[float]:
    from trailgrep.detect.alerting import epoch
    return epoch(text)


def _failures(failed: Dict[int, str], evaluated: int) -> str:
    """What `Replay.errors` says of a rule when some of its evaluations failed.
    `failed` is the error of each by the end of its window, `evaluated` how many
    evaluations of the rule were made."""
    from trailgrep.detect.alerting import iso
    ends = sorted(failed)
    named = ends[:NAMED_FAILURES]
    more = len(ends) - len(named)
    return ("%d of %d evaluations failed, so detections of this rule may be missing: the "
            "window%s ending at %s%s (%s)."
            % (len(ends), max(evaluated, len(ends)), "" if len(ends) == 1 else "s",
               ", ".join(iso(end) for end in named), " and %d more" % more if more > 0 else "",
               "; ".join(dict.fromkeys(failed[end] for end in named))))


class _Kept(Evaluator):
    """The evaluator, keeping every evaluation that failed.

    The live evaluator keeps the error of the last evaluation of a rule only (`errors`):
    the next window that works takes it away, and the window that failed is tried again
    at the next evaluation time. The replay goes through the period once. So what
    failed is kept here by rule and by window, and is taken away only when that same
    window is evaluated again and works.
    """

    def __init__(self, *args: Any, **options: Any) -> None:
        #: rule id -> {end of the window: error} of the evaluations that failed
        self.failed: Dict[str, Dict[int, str]] = {}
        #: rule id -> the ends of the windows that were evaluated
        self.windows: Dict[str, Set[int]] = {}
        Evaluator.__init__(self, *args, **options)

    def _evaluate(self, rule: Any, slot: int, now: float, stream: bool,
                  caught: bool = False) -> List[Dict[str, Any]]:
        found = Evaluator._evaluate(self, rule, slot, now, stream, caught)
        self.windows.setdefault(rule.id, set()).add(int(slot))
        problem = self.errors.get(rule.id)
        if problem is None:
            self.failed.get(rule.id, {}).pop(int(slot), None)
        else:
            self.failed.setdefault(rule.id, {})[int(slot)] = str(problem.get("error"))
        return found


class _Recorder(object):
    """The detection store the replay writes through.

    A detection is stamped with the end of its window instead of the moment the replay
    ran, so the alerts are spread over the week. While `recording` is off nothing is
    written; the first tick of the stream evaluator uses that to find its place.
    """

    def __init__(self, inner: Any, end: float, clock: Any = None) -> None:
        self.inner = inner
        self.end = float(end)
        self.clock = clock
        self.recording = False
        self.detections: List[str] = []
        self.alerts: List[Dict[str, Any]] = []
        self.fired: Dict[str, int] = {}
        self.origins: Dict[str, List[str]] = {}     # detection id -> the indexes it is from

    def _at(self, moment: Any) -> Any:
        """The store writes inside this block are made as of `moment`."""
        if self.clock is None or moment is None:
            return contextlib.nullcontext()
        return self.clock.at(moment)

    def _stamp(self, detection: Dict[str, Any]) -> Optional[float]:
        """Date the detection by its window; returns the moment it is raised at."""
        detection["_time"] = detection.get("window_end") or detection["_time"]
        raised, happened = _epoch(detection["_time"]), _epoch(detection.get("event_time"))
        # How long after the event the rule would have seen it: the rest of its window.
        detection["latency_ms"] = None if raised is None or happened is None \
            else int(max(0.0, raised - happened) * 1000)
        origin = detection.get("provenance")
        if isinstance(origin, dict):
            if not origin.get("indexes"):
                # A correlation detection is made from other detections: it comes from
                # the indexes they came from.
                found: Set[str] = set()
                for sample in detection.get("samples") or ():
                    if isinstance(sample, dict):
                        found.update(self.origins.get(str(sample.get("detection_id")), ()))
                origin["indexes"] = sorted(found)
            self.origins[str(detection.get("detection_id"))] = list(origin["indexes"])
        return raised

    def _fired(self, detection: Dict[str, Any]) -> None:
        self.detections.append(detection["detection_id"])
        rule_id = str(detection.get("rule_id"))
        self.fired[rule_id] = self.fired.get(rule_id, 0) + 1

    def add_detection(self, detection: Dict[str, Any]) -> bool:
        if not self.recording:
            return False
        with self._at(self._stamp(detection)):
            added = self.inner.add_detection(detection)
        if added:
            self._fired(detection)
        return added

    def open_alert(self, detection: Dict[str, Any]) -> Dict[str, Any]:
        raised = _epoch(detection.get("_time"))
        with self._at(raised):
            alert = self.inner.open_alert(detection)
        self._opened(alert, detection, raised)
        return alert

    def add_alerted(self, detection: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """A detection and its alert, both or neither, as the store behind keeps them."""
        if not self.recording:
            return None
        raised = self._stamp(detection)
        with self._at(raised):
            alert = self.inner.add_alerted(detection)
        if alert is not None:
            self._fired(detection)
            self._opened(alert, detection, raised)
        return alert

    def recount_detection(self, detection: Dict[str, Any]) -> bool:
        """The count of a detection that is recorded already, written as the store
        behind writes it and dated as the detection is. Nothing while this does not
        record."""
        recount = getattr(self.inner, "recount_detection", None)
        if not self.recording or not callable(recount):
            return False
        with self._at(self._stamp(detection)):
            return bool(recount(detection))

    def _opened(self, alert: Dict[str, Any], detection: Dict[str, Any],
                raised: Optional[float]) -> None:
        self.alerts.append({"id": alert.get("id"), "rule_id": detection.get("rule_id"),
                            "severity": detection.get("severity"),
                            "time": detection.get("_time"), "group": detection.get("group"),
                            "event_time": detection.get("event_time"), "created": raised,
                            "indexes": list((detection.get("provenance") or {})
                                            .get("indexes") or [])})

    def fired_times(self, *args: Any, **options: Any) -> Any:
        return self.inner.fired_times(*args, **options) if self.recording else []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class _Members(object):
    """Member detections held in memory, read the way a correlation rule reads them."""

    def __init__(self, recorder: _Recorder, members: List[Dict[str, Any]]) -> None:
        self.recorder = recorder
        self.members = sorted(members, key=lambda item: _epoch(item.get("event_time")) or 0.0)
        self.times = [_epoch(item.get("event_time")) or 0.0 for item in self.members]

    def list_detections(self, rule_ids: Any = None, start: Optional[float] = None,
                        end: Optional[float] = None, time_field: str = "_time", **_: Any) -> Any:
        low = 0 if start is None else bisect.bisect_left(self.times, float(start))
        high = len(self.times) if end is None else bisect.bisect_left(self.times, float(end))
        wanted = set(rule_ids) if rule_ids else None
        return [dict(item) for item in self.members[low:high]
                if wanted is None or item.get("rule_id") in wanted]

    def __getattr__(self, name: str) -> Any:
        return getattr(self.recorder, name)


def _fields(node: Any) -> Optional[Set[str]]:
    """The fields a filter node reads, or None when it may read any part of the event."""
    if isinstance(node, ast.Term):
        if node.field is None or "*" in node.field or "`" in node.field:
            return None
        return {node.field}
    if isinstance(node, (ast.And, ast.Or)):
        found: Set[str] = set()
        for child in node.children:
            fields = _fields(child)
            if fields is None:
                return None
            found |= fields
        return found
    if isinstance(node, ast.Not):
        return _fields(node.child)
    return None


class _Gate(object):
    """A cheap first test for a rule's filter.

    The parts of the filter that read only `_type` and `ecs.event.*` (the action and
    outcome lists of the cross-source rules) give the same answer for every event with
    the same `_type` and `ecs.event` object, so the answer is remembered. An event that
    fails them cannot match the whole filter.
    """

    def __init__(self, node: Any) -> None:
        children = node.children if isinstance(node, ast.And) else (node,)
        self.tests = []
        for child in children:
            fields = _fields(child)
            if fields and all(name == "_type" or name.startswith("ecs.event.")
                              for name in fields):
                self.tests.append(compile_predicate(child))
        self.seen: Dict[Any, bool] = {}

    def passes(self, event: Dict[str, Any], signature: Any) -> bool:
        if signature is None:
            return True
        known = self.seen.get(signature)
        if known is None:
            if len(self.seen) > 50000:
                self.seen.clear()
            known = self.seen[signature] = all(test(event) for test in self.tests)
        return known


def _signature(event: Dict[str, Any]) -> Any:
    """What a `_Gate` answer depends on, or None when it cannot be used as a key."""
    ecs = event.get("ecs")
    inner = ecs.get("event") if isinstance(ecs, dict) else None
    try:
        signature = (event.get("_type"),
                     tuple(sorted(inner.items())) if isinstance(inner, dict) else inner)
        hash(signature)
    except TypeError:
        return None
    return signature


class _Held(object):
    """What a query over the kept events returns to the backtest."""

    def __init__(self, events: List[Dict[str, Any]]) -> None:
        self.events = events

    def records(self) -> List[Dict[str, Any]]:
        return self.events


class Replay(object):
    """Evaluates `rules` over `[start, end]`. Feed every ingested event to `observe`,
    then call `finish`.

    detections: the service's detection store. on_detection: called with each recorded
    detection (the caller writes it to the detections index). clock: an object whose
    `at(moment)` is a context manager under which the store writes as of that moment.
    """

    def __init__(self, rules: List[Any], detections: Any, start: float, end: float,
                 on_detection: Optional[Callable[[Dict[str, Any]], Any]] = None,
                 clock: Any = None) -> None:
        self.start, self.end = float(start), float(end)
        self.recorder = _Recorder(detections, end, clock)
        self.on_detection = on_detection
        self.stream: List[Any] = []
        self.scheduled: List[Any] = []
        self.correlation: List[Any] = []
        self.skipped: List[str] = []
        self.errors: Dict[str, str] = {}
        for rule in rules:
            if not rule.enabled:
                continue
            if rule.is_correlation:
                self.correlation.append(rule)
            elif plan_rule(rule).is_stream:
                self.stream.append(rule)
            elif needs_engine(rule.parsed):
                self.skipped.append(rule.id)
            else:
                self.scheduled.append(rule)
        late = (self.end - self.start) + 2 * DAY
        self.matcher = StreamMatcher(self.stream, since=None, late_seconds=late)
        self.evaluator = _Kept(self.stream, self.recorder, None, matcher=self.matcher,
                               lag=0.0, on_detection=self._recorded)
        self.evaluator.tick(self.end)       # every rule now stands at the last window
        self.recorder.recording = True
        self._by_type: Dict[str, List[Tuple[str, Any, Any]]] = {}
        self._any: List[Tuple[str, Any, Any]] = []
        self.held: Dict[str, List[Dict[str, Any]]] = {}
        #: What `prepare` found for each scheduled rule, until `finish` writes it.
        self._prepared: Dict[str, Tuple[Dict[str, Any], List[str]]] = {}
        for rule in self.scheduled:
            try:
                predicate = compile_predicate(rule.parsed.filter)
                types = index_keys(rule.parsed.filter)[0]
            except Exception as err:  # noqa: BLE001 - one rule must not stop the demo
                self.errors[rule.id] = "%s: %s" % (type(err).__name__, err)
                continue
            self.held[rule.id] = []
            gate = _Gate(rule.parsed.filter)
            watcher = (rule.id, predicate, gate if gate.tests else None)
            if types:
                for kind in types:
                    self._by_type.setdefault(kind, []).append(watcher)
            else:
                self._any.append(watcher)

    def _recorded(self, detection: Dict[str, Any]) -> None:
        if self.on_detection is not None:
            self.on_detection(detection)

    def observe(self, event: Dict[str, Any], index: Optional[str] = None) -> None:
        """Called by ingest with every event before it is indexed. `index` is the index
        it is written to; the samples of a detection carry it as `_index`."""
        self.matcher.observe(event, index)
        signature = _signature(event)
        kept = None
        for watchers in (self._by_type.get(event.get("_type")), self._any):  # type: ignore
            if not watchers:
                continue
            for rule_id, predicate, gate in watchers:
                if gate is not None and not gate.passes(event, signature):
                    continue
                if predicate(event):
                    held = self.held[rule_id]
                    if len(held) < MAX_HELD:
                        if kept is None:
                            kept = dict(event, _index=index) if index else event
                        held.append(kept)

    def observer(self, index: Optional[str]) -> Callable[[Dict[str, Any]], None]:
        """`observe` for the events of one index, as the one-argument hook of ingest."""
        return lambda event: self.observe(event, index)

    def prepare(self, progress: Optional[Callable[[str], Any]] = None) -> None:
        """Work out what every scheduled rule raises, and write nothing.

        This is most of the time `finish` takes, and none of it touches the store. A
        caller that runs `finish` inside a store transaction calls this first, outside
        it, so that other writers wait a few seconds instead of the whole evaluation.
        `finish` does it itself for whatever was not prepared.
        """
        say = progress or (lambda stage: None)
        say("scheduled rules")
        for rule in self.scheduled:
            events = self.held.pop(rule.id, None)
            if events:
                found = self._evaluate(rule, events)
                if found is not None:
                    self._prepared[rule.id] = found

    def finish(self, progress: Optional[Callable[[str], Any]] = None) -> Dict[str, Any]:
        """Evaluate everything. Returns `{"detections", "alerts", "skipped", "errors",
        "fired", "runs"}`: `fired` counts detections per rule, `runs` names every rule
        that was evaluated with its mode."""
        say = progress or (lambda stage: None)
        say("stream rules")
        self.evaluator.tick(self.end)
        self._keep(self.evaluator)
        self.prepare(progress)
        for rule in self.scheduled:
            found = self._prepared.pop(rule.id, None)
            if found is not None:
                self._record(rule, *found)
        say("correlation rules")
        for rule in self.correlation:
            self._correlate(rule)
        fired = dict(self.recorder.fired)
        runs = {}
        for mode, rules in (("stream", self.stream), ("scheduled", self.scheduled),
                            ("correlation", self.correlation)):
            for rule in rules:
                if rule.id not in self.errors:
                    runs[rule.id] = {"mode": mode, "time": self.end,
                                     "detections": fired.get(rule.id, 0)}
        return {"detections": list(self.recorder.detections),
                "alerts": list(self.recorder.alerts), "skipped": list(self.skipped),
                "errors": dict(self.errors), "fired": fired, "runs": runs}

    def _keep(self, evaluator: _Kept) -> None:
        """Copy into `errors` what `evaluator` could not do: for a rule, every window
        whose evaluation failed (the evaluator's own `errors` holds a rule only while
        its last evaluation failed), and what is not of one rule (`_on_detection`: a
        detection that was not written to the detections index) as it stands."""
        for name, problem in evaluator.errors.items():
            if name.startswith("_"):
                self.errors.setdefault(name, str(problem.get("error")))
            else:
                self.errors[name] = str(problem.get("error"))
        for rule_id, failed in evaluator.failed.items():
            if failed:
                self.errors[rule_id] = _failures(failed, len(evaluator.windows[rule_id]))

    def _evaluate(self, rule: Any, events: List[Dict[str, Any]]
                  ) -> Optional[Tuple[Dict[str, Any], List[str]]]:
        """The backtest report of one scheduled rule over its held events, with the
        indexes those were read from. None when the rule could not be evaluated at all.
        When some of its evaluations failed, `errors` names them and the report holds
        what the others raised."""
        held = _Held(events)
        # Evaluate four times per window instead of at every `every`: each evaluation is
        # one the live evaluator would also make, and a week of them stays affordable.
        step = rule.every * max(1, (rule.window // 4) // rule.every)
        try:
            report = backtest(rule, None, self.start, self.end,
                              run=lambda query, low, high, limit: held,
                              max_events=MAX_HELD + 1, max_returned=1000000, step=step)
        except Exception as err:  # noqa: BLE001
            self.errors[rule.id] = "%s: %s" % (type(err).__name__, err)
            return None
        if report.get("evaluations_failed"):
            # The backtest goes on after an evaluation that failed and lists it.
            failed = {int(_epoch(window["window_end"]) or 0): str(window["error"])
                      for window in report.get("failed_windows") or ()}
            self.errors[rule.id] = _failures(failed, int(report.get("evaluations") or 0))
        # The indexes the rule's events were read from, when every one of them says its
        # own: for a detection whose window does not say it (it held none of them).
        named = [event.get("_index") for event in events]
        read = sorted(set(named)) \
            if all(isinstance(name, str) and name for name in named) else []
        return report, read

    def _record(self, rule: Any, report: Dict[str, Any], read: List[str]) -> None:
        """Write what `_evaluate` found: the detections, and alerts for an active rule."""
        for detection in report["detections"]:
            origin = detection.get("provenance")
            if read and isinstance(origin, dict) and origin.get("indexes_from") != INDEXES_READ:
                # Its window did not say where its events came from: every index the
                # rule's events were read from does, with the ones its samples name.
                kept = {sample["_index"] for sample in detection.get("samples") or ()
                        if isinstance(sample, dict) and isinstance(sample.get("_index"), str)}
                origin["indexes"] = sorted(kept.union(read))
                origin["indexes_from"] = INDEXES_READ
            if not self.recorder.add_detection(detection):
                continue
            if rule.status == "active":
                detection["alert_id"] = self.recorder.open_alert(detection).get("id")
            self._recorded(detection)

    def _correlate(self, rule: Any) -> None:
        within = rule.within or rule.window
        members = self.recorder.list_detections(
            rule_ids=list(dict.fromkeys(rule.members)), start=self.start - within,
            end=self.end, time_field="event_time")
        if not members:
            return
        every = rule.every
        last = int(self.end // every) * every
        slots: Set[int] = set()
        for member in members:
            moment = _epoch(member.get("event_time"))
            if moment is not None:
                slots.add(min(last, (int(moment) // every + 1) * every))
        evaluator = _Kept([rule], _Members(self.recorder, members), None, catch_up=0,
                          on_detection=self._recorded)
        for slot in sorted(slots):
            evaluator.tick(float(slot))
        self._keep(evaluator)
