"""Run the inline tests of rules. No server and no search engine node are needed.

    report = run_rule_tests(rules)
    report.ok, report.passed, report.failed
    for result in report.results: result.rule_id, result.name, result.passed, result.message

A test feeds `events` to the rule as if they had been ingested and evaluates the rule
once at `now` over `[now - window, now)` (docs/spec/detections.md, section 1).

- A plain query rule is evaluated in memory: filter, then stages over the events newest
  first by their instant. This is the same computation as `trailgrep.rulepacks.check`,
  so the two always agree.
- A rule whose query has `let`, a subquery or a set runs through `trailgrep.query.execute`
  against a `FakeEngine` that holds the test's events. A test may add `lookups:
  {table: [rows]}` and an event may say which index it is in with `_index`.
- A correlation rule's test lists `detections` (`{_time, rule_id, entity}`; the entity
  value may also be given under the rule's entity field or in `group`). Raw events in
  `events` are first run through the member rules found in the same rule set, minute by
  minute, and what those raise is correlated. That takes one evaluation of the members
  for every minute from the oldest event to `now`; a test that would need more of them
  than `MAX_TEST_TICKS` is not run in part: it fails and says how many it needs.
"""

from __future__ import annotations

import copy
import dataclasses
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from trailgrep.core.timeutil import epoch_seconds, parse_rfc3339
from trailgrep.query import ast, compile_predicate, run_stages
from trailgrep.query.stages import newest_first_key

from .alerting import epoch, group_records, group_text
from .correlation import correlate
from .rules import Rule

__all__ = ["run_rule_tests", "run_rule_test", "fire", "needs_engine", "TestReport",
           "TestResult", "MAX_TEST_EVENTS", "MAX_TEST_TICKS"]

#: The most events a rule's query may match in one test that runs through the engine (a
#: query with a subquery, a `let` or a lookup table): `TRAILGREP_DETECT_TEST_EVENTS`,
#: from 1 to 1,000,000. A test that matches more is not judged on the newest of them.
TEST_EVENTS_VARIABLE = "TRAILGREP_DETECT_TEST_EVENTS"
DEFAULT_TEST_EVENTS = 10000
#: The most evaluation times at which the member rules of a correlation rule are run
#: over the raw events of one test: `TRAILGREP_DETECT_TEST_TICKS`, from 1 to 1,000,000.
#: With members that run every minute the default is 83 hours and 20 minutes between
#: the oldest event and `now`.
TEST_TICKS_VARIABLE = "TRAILGREP_DETECT_TEST_TICKS"
DEFAULT_TEST_TICKS = 5000


def _test_ticks() -> int:
    """`TRAILGREP_DETECT_TEST_TICKS`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 1 to 1,000,000."""
    text = os.environ.get(TEST_TICKS_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_TEST_TICKS
    except ValueError:
        found = DEFAULT_TEST_TICKS
    return max(1, min(found, 1000000))


MAX_TEST_TICKS = _test_ticks()


def _test_events() -> int:
    """`TRAILGREP_DETECT_TEST_EVENTS`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 1 to 1,000,000."""
    text = os.environ.get(TEST_EVENTS_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_TEST_EVENTS
    except ValueError:
        found = DEFAULT_TEST_EVENTS
    return max(1, min(found, 1000000))


MAX_TEST_EVENTS = _test_events()
_ENGINE_NODES = (ast.Subquery, ast.InSet, ast.ToScalar, ast.TableVar, ast.Var, ast.LookupTable)


@dataclass
class TestResult(object):
    rule_id: str
    name: str
    index: int
    passed: bool
    message: str = ""
    alerts: Optional[int] = None
    groups: List[str] = field(default_factory=list)
    expected: Dict[str, Any] = field(default_factory=dict)
    path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def __str__(self) -> str:
        text = "%s  %s  %r" % ("PASS" if self.passed else "FAIL", self.rule_id, self.name)
        return text if self.passed else "%s: %s" % (text, self.message)


TestResult.__test__ = False  # type: ignore[attr-defined]  # not a pytest class


@dataclass
class TestReport(object):
    results: List[TestResult] = field(default_factory=list)

    @property
    def passed(self) -> int:
        return sum(1 for result in self.results if result.passed)

    @property
    def failed(self) -> int:
        return sum(1 for result in self.results if not result.passed)

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def failures(self) -> List[TestResult]:
        return [result for result in self.results if not result.passed]

    def for_rule(self, rule_id: str) -> List[TestResult]:
        return [result for result in self.results if result.rule_id == rule_id]

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "passed": self.passed, "failed": self.failed,
                "results": [result.to_dict() for result in self.results]}


TestReport.__test__ = False  # type: ignore[attr-defined]


def walk(node: Any) -> Iterator[Any]:
    """Every AST node under `node`, itself included."""
    if isinstance(node, tuple):
        for item in node:
            for found in walk(item):
                yield found
    elif dataclasses.is_dataclass(node) and not isinstance(node, type):
        yield node
        for spec in dataclasses.fields(node):
            for found in walk(getattr(node, spec.name)):
                yield found


def needs_engine(query: Any) -> bool:
    """True when the query has `let`, a subquery, a set or a table variable: things the
    executor resolves before the filter and the stages can run."""
    if query is None:
        return False
    if query.lets:
        return True
    return any(isinstance(node, _ENGINE_NODES) for node in walk(query))


def _whole_seconds(value: Any) -> float:
    return float(epoch_seconds(parse_rfc3339(str(value))))


def _index_names(query: Any) -> List[str]:
    names: List[str] = []
    for node in walk(query):
        if isinstance(node, ast.Query):
            for name in node.indexes:
                if "*" not in name and name not in names:
                    names.append(name)
    return names


def _through_engine(rule: Rule, events: Sequence[Dict[str, Any]], now: float,
                    lookups: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], bool]:
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.query import execute

    engine = FakeEngine()
    named = _index_names(rule.parsed)
    main = next((name for name in rule.parsed.indexes if "*" not in name), "test")
    for name in [main] + named:
        engine.create_index(name)
    for event in events:
        event = dict(event)
        index = event.pop("_index", None)
        engine.add(index if isinstance(index, str) and index else main, [event])
    result = execute(rule.parsed, engine, int(now - rule.window), int(now),
                     limit=MAX_TEST_EVENTS, lookups=lookups, now=now)
    if result.meta.get("more") or result.meta.get("partial"):
        # The answer holds the newest part of what matched. A verdict made of it would
        # say "passed" of alerts that were never counted, or "failed" for the cut alone.
        raise ValueError(
            "the rule's query matched more events than one test evaluates (%s, %s), or a "
            "read of them stopped early. The test has no verdict, because it would be made "
            "of a part of its events. Give the test fewer events, or raise the limit."
            % (format(MAX_TEST_EVENTS, ","), TEST_EVENTS_VARIABLE))
    return result.records(), result.is_table


def _in_memory(rule: Rule, events: Sequence[Dict[str, Any]], now: float,
               lookups: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], bool]:
    predicate = compile_predicate(rule.parsed.filter)
    kept = []
    for event in events:
        when = event.get("_time")
        if when is None:
            raise ValueError("a test event has no `_time`")
        stamp = parse_rfc3339(str(when)).timestamp()
        if now - rule.window <= stamp < now and predicate(event):
            kept.append(event)
    # Newest first, as a search hands the events to the stages: by the instant, not by
    # the text of `_time` (`newest_first_key`). `trailgrep.rulepacks.check` does the same.
    kept.sort(key=newest_first_key, reverse=True)
    result = run_stages(kept, rule.parsed.stages, lookups, now)
    return result.records(), result.is_table


def fire(rule: Rule, events: Sequence[Dict[str, Any]], now: float,
         lookups: Optional[Dict[str, Any]] = None
         ) -> List[Tuple[Tuple[str, ...], List[Dict[str, Any]]]]:
    """What a query rule raises for these events when evaluated once at `now` (epoch
    seconds): a list of `(group value, records)`, one entry per alert."""
    if rule.is_correlation or rule.parsed is None:
        raise ValueError("fire() evaluates query rules")
    if rule.is_new_value:
        # The events of the window, judged against the events of the baseline before it.
        from .newvalue import fire as first_seen
        return group_records(first_seen(rule, events, now, lookups), rule.group_by)
    if needs_engine(rule.parsed):
        records, _ = _through_engine(rule, events, now, lookups)
    else:
        records, _ = _in_memory(rule, events, now, lookups)
    return group_records(records, rule.group_by)


def _simulate_members(members: Sequence[Rule], events: Sequence[Dict[str, Any]], now: float,
                      lookups: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detections the member rules raise for raw events, evaluated on their own schedule
    from the first event up to `now`: every evaluation time, or none. A test that needs
    more of them than `MAX_TEST_TICKS` raises `ValueError` before anything is evaluated,
    so that no verdict is made from the oldest part of its events."""
    from trailgrep.engine.fake import FakeEngine
    from .evaluator import Evaluator
    from .store import DetectionStore

    times = [epoch(event.get("_time")) for event in events]
    if any(moment is None for moment in times):
        raise ValueError("a test event has no `_time`")
    engine = FakeEngine()
    engine.create_index("test")
    for event in events:
        event = dict(event)
        index = event.pop("_index", None)
        engine.add(index if isinstance(index, str) and index else "test", [event])
    store = DetectionStore()
    evaluator = Evaluator(list(members), store, engine, mode="scheduled", lookups=lookups)
    step = min([rule.every for rule in members] or [60])
    moment = (int(min(times)) // step) * step + step
    needed = (int(now) - moment) // step + 1 if moment <= now else 0
    if needed > MAX_TEST_TICKS:
        raise ValueError(
            "the events span %s evaluation times of the member rules (every %d seconds "
            "from the oldest event to `now`), and one test runs at most %s of them (%s). "
            "The members were not evaluated, so the test has no verdict. Move the oldest "
            "event closer to `now`, give what the members raise as `detections`, or raise "
            "the limit." % (format(needed, ","), step, format(MAX_TEST_TICKS, ","),
                            TEST_TICKS_VARIABLE))
    while moment <= now:
        evaluator.tick(float(moment))
        moment += step
    problems = ["%s: %s" % (rule_id, info.get("error")) for rule_id, info in
                sorted(evaluator.errors.items())]
    if problems:
        raise ValueError("a member rule failed: %s" % "; ".join(problems))
    return store.list_detections()


def _correlation_alerts(rule: Rule, test: Dict[str, Any], now: float,
                        rules_by_id: Dict[str, Rule],
                        lookups: Optional[Dict[str, Any]]) -> List[str]:
    given: List[Dict[str, Any]] = []
    raw: List[Dict[str, Any]] = []
    for item in list(test.get("detections") or []):
        if not isinstance(item, dict) or "rule_id" not in item:
            raise ValueError("a test detection needs `rule_id`, `_time` and the entity value")
        given.append(item)
    for item in list(test.get("events") or []):
        if isinstance(item, dict) and "rule_id" in item \
                and item.get("_type") in (None, "trailgrep:detection"):
            given.append(item)
        else:
            raw.append(item)
    if raw:
        missing = [member for member in rule.members if member not in rules_by_id]
        if missing:
            raise ValueError("raw events need the member rules in the same rule set; "
                             "missing: %s" % ", ".join(missing))
        members = [rules_by_id[member] for member in dict.fromkeys(rule.members)]
        nested = [member.id for member in members if member.is_correlation]
        if nested:
            raise ValueError("member rules that are correlation rules cannot be fed raw "
                             "events: %s" % ", ".join(nested))
        given.extend(_simulate_members(members, raw, now, lookups))
    return [match.entity for match in correlate(rule, given, now)]


def run_rule_test(rule: Rule, test: Dict[str, Any], index: int = 0,
                  rules_by_id: Optional[Dict[str, Rule]] = None,
                  lookups: Optional[Dict[str, Any]] = None) -> TestResult:
    """Run one inline test of one rule."""
    name = str(test.get("name", index + 1)) if isinstance(test, dict) else str(index + 1)
    result = TestResult(rule.id, name, index, False, path=rule.path)
    if not isinstance(test, dict) or "now" not in test or not isinstance(test.get("expect"), dict):
        result.message = "needs `now`, `events` and `expect`"
        return result
    expect = test["expect"]
    result.expected = dict(expect)
    if "alerts" not in expect and "groups" not in expect:
        result.message = "`expect` needs `alerts: <n>`, and may add `groups: [...]`"
        return result
    tables = dict(lookups or {})
    if isinstance(test.get("lookups"), dict):
        tables.update(test["lookups"])
    try:
        now = _whole_seconds(test["now"])
        if rule.is_correlation:
            groups = _correlation_alerts(rule, test, now, rules_by_id or {rule.id: rule},
                                         tables or None)
            count = len(groups)
        else:
            events = copy.deepcopy(list(test.get("events") or []))
            if not all(isinstance(event, dict) for event in events):
                raise ValueError("every test event is a mapping")
            fired = fire(rule, events, now, tables or None)
            count = len(fired)
            groups = [group_text(key) for key, _ in fired] if rule.group_by else []
    except Exception as err:  # noqa: BLE001 - report it; one bad test must not stop the run
        result.message = "failed to run: %s: %s" % (type(err).__name__, err)
        return result
    result.alerts = count
    result.groups = list(groups)
    problems = []
    if "alerts" in expect and expect["alerts"] != count:
        problems.append("expected %s alert(s), got %d" % (expect["alerts"], count))
    if "groups" in expect:
        wanted = expect["groups"] if isinstance(expect["groups"], list) else [expect["groups"]]
        if sorted(str(item) for item in wanted) != sorted(groups):
            problems.append("expected groups %s, got %s" % (wanted, groups))
    result.passed = not problems
    result.message = "; ".join(problems)
    return result


def run_rule_tests(rules: Sequence[Rule],
                   lookups: Optional[Dict[str, Any]] = None) -> TestReport:
    """Run every inline test of every rule. Rules without tests add nothing."""
    report = TestReport()
    rules = list(rules)
    by_id = {rule.id: rule for rule in rules}
    for rule in rules:
        for index, test in enumerate(rule.tests or []):
            report.results.append(run_rule_test(rule, test, index, by_id, lookups))
    return report
