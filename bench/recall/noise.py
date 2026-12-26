"""How often do the shipped AWS rules alert on ordinary CloudTrail?

    cd <repo> && PYTHONPATH=src /usr/bin/python3 -m bench.recall.noise
        [--rules DIR] [--max-events N] [--flaws-files N] [--json OUT]

The recall check (`bench.recall.stratus`) says which attacks the pack sees. It says nothing
about how often the pack alerts when nothing of the kind is going on. This check runs the
same rules, all active, over public CloudTrail logs and counts the alerts of every rule.
It judges nothing: a rule with many alerts is information for whoever tunes the pack, not
a failure.

**Which logs.** By default the Invictus IR dataset (MIT), and the result is written to
`bench/results/noise-aws.json`. `--flaws-files N` adds the first N files of the flaws.cloud
logs. Their publisher states no licence and `bench/datasets/fetch.py` records that nothing
derived from them may be committed, so a run that reads them prints its numbers and writes
no file unless `--json` names one; keep that file out of the repository.

**How it is evaluated.** Each rule is run by the product's own backtest
(`trailgrep.detect.backtesting.backtest`): the live evaluator on a private store, with the
rule's window, schedule, grouping and dedup, on event time. Backtest asks for the events
that match the rule's filter; here they are found in one pass over the files, with the
rule's own compiled filter (`trailgrep.query.compile_predicate`), and kept in memory. Events
no rule matches are dropped at once, so memory grows with the matches and not with the
data. The recall check ticks the live evaluator minute by minute instead; over 14 months
of logs that would be several hundred thousand ticks of every rule, which is why this
check takes the backtest path. `fired_by_backtest` exists so that a test can show that
both paths name the same rules on the same events.

**First-seen rules** (`type: new_value`) are not backtested here. A backtest reads what
was seen from one aggregation and so counts a value once however long the range is; over
logs that span years the live rule would raise it again every time it returns after the
baseline. `run_first_seen` does what the live rule does: the matched events are judged
window by window in the order they happened, against a seen-set that starts empty, so
every identity first goes through its learning period. Its row adds `still_learning`:
how often a combination was new and raised nothing because its key had too little
history.

**Limits.** A rule with `let`, a set or a subquery needs a search engine and is listed as
not evaluated. A rule no event matches is not run at all, so a rule that alerts on silence
would not be measured (the AWS pack has none at the time of writing). A range longer than
the backtest limit is evaluated in pieces, and dedup does not carry from one piece to the
next. Group values are counted, never written to the result: the logs are other people's.
"""

from __future__ import annotations

import argparse
import bisect
import glob
import json
import os
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import bench  # noqa: F401 - puts src/ on the import path

from trailgrep.detect import backtesting
from trailgrep.detect.alerting import epoch, group_key
from trailgrep.detect.newvalue import SeenSet
from trailgrep.detect.rules import Rule
from trailgrep.detect.testing import needs_engine
from trailgrep.query import compile_predicate, run_stages

from .replay import ROOT, clean, load_pack_rules, read_events

__all__ = ["DATASETS", "match_events", "run_rule", "run_first_seen", "fired_by_backtest",
           "measure", "main"]

DEFAULT_RULES = os.path.join(ROOT, "rules", "aws")
DEFAULT_JSON = os.path.join(ROOT, "bench", "results", "noise-aws.json")
DEFAULT_MAX_EVENTS = 200000

#: The logs this check knows. `files` limits how many files are read. Numbers from a
#: dataset with `store` false are printed and not written to the repository, and
#: `measure` leaves such a dataset out unless it is passed in.
DATASETS: List[Dict[str, Any]] = [
    {
        "name": "invictus",
        "title": "Invictus IR AWS attack simulation, CloudTrail",
        "folder": os.path.join(ROOT, "bench", "data", "invictus", "raw", "aws_dataset-main",
                               "CloudTrail"),
        "pattern": "*.json",
        "files": None,
        "store": True,
        "licence": "MIT",
        "source": "the aws_dataset repository of Invictus Incident Response",
        "note": "One hour of one account in which an attack was simulated, so some alerts "
                "here are true detections and not noise.",
    },
    {
        "name": "flaws",
        "title": "flaws.cloud CloudTrail logs",
        "folder": os.path.join(ROOT, "bench", "data", "flaws", "raw", "flaws_cloudtrail_logs"),
        "pattern": "*.json.gz",
        "files": 2,
        "store": False,
        "licence": "none stated by the publisher, Summit Route",
        "source": "the public flaws.cloud CloudTrail dataset of Summit Route",
        "note": "A public training account that strangers attack all day with leaked keys, "
                "so denied calls and enumeration are far more common than in a company "
                "account.",
    },
]


class _Found(object):
    """What a search returns, as far as backtest reads it."""

    def __init__(self, rows: List[Dict[str, Any]]) -> None:
        self._rows = rows

    def records(self) -> List[Dict[str, Any]]:
        return self._rows


class _Held(object):
    """The events one rule's filter matched, served to backtest as its search."""

    def __init__(self, events: Sequence[Dict[str, Any]]) -> None:
        timed = [(epoch(event.get("_time")), event) for event in events]
        timed = [(moment, event) for moment, event in timed if moment is not None]
        timed.sort(key=lambda item: item[0])
        self.times = [moment for moment, _ in timed]
        self.events = [event for _, event in timed]

    def __call__(self, query: Any, low: float, high: float, limit: int) -> _Found:
        first = bisect.bisect_left(self.times, float(low))
        last = bisect.bisect_right(self.times, float(high))
        rows = self.events[first:last]
        rows.reverse()                                   # newest first, as a search returns
        return _Found(rows[:int(limit)])


def match_events(rules: Sequence[Rule], events: Iterable[Dict[str, Any]],
                 limit: Optional[int] = None,
                 into: Optional[Dict[str, List[Dict[str, Any]]]] = None
                 ) -> Tuple[Dict[str, List[Dict[str, Any]]], int]:
    """One pass over `events`: for every rule, the events its own filter matches.

    Returns the matches by rule id and how many events were read. `limit` stops the pass
    after that many events. Rules that need an engine or are correlations are left out.
    """
    held: Dict[str, List[Dict[str, Any]]] = {} if into is None else into
    tests: List[Tuple[str, Callable[[Dict[str, Any]], Any]]] = []
    for rule in rules:
        if rule.is_correlation or rule.parsed is None or needs_engine(rule.parsed):
            continue
        tests.append((rule.id, compile_predicate(rule.parsed.filter)))
        held.setdefault(rule.id, [])
    read = 0
    for event in events:
        if limit is not None and read >= limit:
            break
        read += 1
        for rule_id, test in tests:
            if test(event):
                held[rule_id].append(event)
    return held, read


def run_first_seen(rule: Rule, events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """A first-seen rule over the events its filter matched, as the live rule judges
    them: every window that holds an event, in order, against a seen-set that starts
    empty. Returns counts only."""
    out: Dict[str, Any] = {"severity": rule.severity, "events_matched": len(events), "alerts": 0,
                           "suppressed": 0, "groups": 0, "top_group_alerts": 0, "warnings": [],
                           "first_seen": True, "still_learning": 0}
    held = _Held(events)
    if not held.times:
        return out
    seen = SeenSet()
    every = int(rule.every)
    by_scope: Dict[Tuple[str, ...], int] = {}
    for slot in sorted(set((int(moment) // every + 1) * every for moment in held.times)):
        # The events since the evaluation before: each is judged once, at the first
        # evaluation after it, as it is when the windows of a live rule overlap.
        newest = held(None, slot - every, slot - 0.001, len(held.times)).records()
        rows = run_stages(newest, rule.parsed.stages, None, slot).records()
        new = seen.judge(rule, rows, slot)
        out["alerts"] += len(new)
        for row in new:
            key = tuple(group_key(row, rule.scope or rule.group_by))
            by_scope[key] = by_scope.get(key, 0) + 1
    status = seen.status(rule)
    out["still_learning"] = seen.of(rule).quiet
    out["groups"] = len(by_scope)
    out["top_group_alerts"] = max(by_scope.values()) if by_scope else 0
    out["warnings"] = [clean(text, 200) for text in status["notes"]]
    return out


def run_rule(rule: Rule, events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Backtest one rule over the events its filter matched. Returns counts only."""
    if getattr(rule, "is_new_value", False):
        return run_first_seen(rule, events)
    out: Dict[str, Any] = {"severity": rule.severity, "events_matched": len(events), "alerts": 0,
                           "suppressed": 0, "groups": 0, "top_group_alerts": 0, "warnings": []}
    held = _Held(events)
    if not held.times:
        return out
    start = held.times[0] - 1.0
    end = held.times[-1] + rule.window + rule.every
    piece = float(backtesting.MAX_RANGE_SECONDS) - 1.0
    groups: Dict[str, int] = {}
    low = start
    while low < end:
        high = min(end, low + piece)
        try:
            report = backtesting.backtest(rule, None, low, high, run=held,
                                          max_events=len(held.times) + 1)
        except Exception as err:  # noqa: BLE001 - one rule must not stop the run
            out["error"] = clean(err, 200)
            return out
        out["alerts"] += report["alerts"]
        out["suppressed"] += report["suppressed"]
        out["warnings"].extend(clean(text, 200) for text in report.get("warnings") or [])
        for entry in report.get("groups") or []:
            key = json.dumps(entry.get("group") or {}, sort_keys=True, default=str)
            groups[key] = groups.get(key, 0) + int(entry.get("alerts") or 0)
        low = high
    alerting = [count for count in groups.values() if count]
    out["groups"] = len(alerting)
    out["top_group_alerts"] = max(alerting) if alerting else 0
    return out


def fired_by_backtest(rules: Sequence[Rule], events: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Rule id -> alerts, for the rules that alert on `events` when backtested."""
    held, _ = match_events(rules, events)
    by_id = dict((rule.id, rule) for rule in rules)
    fired: Dict[str, int] = {}
    for rule_id, matched in held.items():
        if matched:
            alerts = run_rule(by_id[rule_id], matched)["alerts"]
            if alerts:
                fired[rule_id] = alerts
    return fired


def _stream(paths: Sequence[str], seen: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for path in paths:
        seen["files"] += 1
        for event in read_events(path):
            stamp = event.get("_time")
            if stamp is not None:
                text = str(stamp)
                if seen["first"] is None or text < seen["first"]:
                    seen["first"] = text
                if seen["last"] is None or text > seen["last"]:
                    seen["last"] = text
            yield event


def measure_dataset(rules: Sequence[Rule], dataset: Dict[str, Any], budget: int) -> Dict[str, Any]:
    """Run every rule over one dataset, reading at most `budget` events."""
    paths = sorted(glob.glob(os.path.join(dataset["folder"], dataset["pattern"])))
    if dataset.get("files"):
        paths = paths[:int(dataset["files"])]
    seen: Dict[str, Any] = {"files": 0, "first": None, "last": None}
    began = time.time()
    held, read = match_events(rules, _stream(paths, seen), limit=budget)
    by_id = dict((rule.id, rule) for rule in rules)
    by_rule: Dict[str, Dict[str, Any]] = {}
    for rule_id in sorted(held):
        if held[rule_id]:
            by_rule[rule_id] = run_rule(by_id[rule_id], held[rule_id])
    first, last = epoch(seen["first"]), epoch(seen["last"])
    days = round((last - first) / 86400.0, 2) if first is not None and last is not None else 0.0
    return {
        "name": dataset["name"],
        "title": dataset["title"],
        "licence": dataset["licence"],
        "source": dataset["source"],
        "note": dataset["note"],
        "store": bool(dataset.get("store", True)),
        "files": seen["files"],
        "events": read,
        "cut_short": read >= budget,
        "first_event": seen["first"],
        "last_event": seen["last"],
        "days": days,
        "seconds": round(time.time() - began, 1),
        "alerts": sum(entry["alerts"] for entry in by_rule.values()),
        "rules_with_alerts": sum(1 for entry in by_rule.values() if entry["alerts"]),
        "rules_with_matching_events": len(by_rule),
        "by_rule": by_rule,
    }


def measure(rules_path: str = DEFAULT_RULES, max_events: int = DEFAULT_MAX_EVENTS,
            datasets: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Run the active pack over `datasets` (by default those of `DATASETS` whose numbers
    may be stored) as far as they are present. Returns the report."""
    rules, problems = load_pack_rules(rules_path)
    skipped = [{"rule": rule.id, "why": "correlation rule" if rule.is_correlation else
                "needs a search engine (let, set or subquery)"}
               for rule in rules
               if rule.is_correlation or rule.parsed is None or needs_engine(rule.parsed)]
    report: Dict[str, Any] = {
        "rules": os.path.relpath(rules_path, ROOT), "rule_count": len(rules),
        "rule_problems": [clean(text, 200) for text in problems], "max_events": int(max_events),
        "events": 0, "datasets": [], "missing": [], "not_evaluated": skipped, "by_rule": {},
    }
    budget = int(max_events)
    if datasets is None:
        datasets = [dataset for dataset in DATASETS if dataset.get("store", True)]
    for dataset in datasets:
        if not os.path.isdir(dataset["folder"]):
            report["missing"].append(dataset["name"])
            continue
        if budget <= 0:
            report["missing"].append(dataset["name"] + " (event limit reached before it)")
            continue
        found = measure_dataset(rules, dataset, budget)
        budget -= found["events"]
        report["events"] += found["events"]
        report["datasets"].append(found)
        for rule_id, entry in found["by_rule"].items():
            total = report["by_rule"].setdefault(rule_id, {
                "severity": entry["severity"], "events_matched": 0, "alerts": 0, "suppressed": 0})
            for key in ("events_matched", "alerts", "suppressed"):
                total[key] += entry[key]
            total[found["name"]] = entry["alerts"]
    return report


def render(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    for found in report["datasets"]:
        lines.append("%s: %d events from %d file(s), %s to %s (%.2f days)%s" % (
            found["title"], found["events"], found["files"], found["first_event"],
            found["last_event"], found["days"],
            ", cut at the event limit" if found["cut_short"] else ""))
        lines.append("  %d alert(s) from %d of %d rules; %d rules matched at least one event"
                     % (found["alerts"], found["rules_with_alerts"], report["rule_count"],
                        found["rules_with_matching_events"]))
        rows = sorted(((rule_id, entry) for rule_id, entry in found["by_rule"].items()
                       if entry["alerts"] or entry.get("error")),
                      key=lambda item: (-item[1]["alerts"], item[0]))
        if rows:
            width = max(len(rule_id) for rule_id, _ in rows)
            lines.append("  %-*s  %-8s  %7s  %6s  %10s  %6s  %s" % (
                width, "rule", "severity", "matched", "alerts", "suppressed", "groups",
                "top group"))
            for rule_id, entry in rows:
                lines.append("  %-*s  %-8s  %7d  %6d  %10d  %6d  %d%s" % (
                    width, rule_id, entry["severity"], entry["events_matched"], entry["alerts"],
                    entry["suppressed"], entry["groups"], entry["top_group_alerts"],
                    "  ERROR " + entry["error"] if entry.get("error") else ""))
        lines.append("")
    for name in report["missing"]:
        lines.append("not read: %s" % name)
    for entry in report["not_evaluated"]:
        lines.append("not evaluated: %s (%s)" % (entry["rule"], entry["why"]))
    return "\n".join(lines).rstrip("\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bench.recall.noise",
        description="Count the alerts of the active AWS rule pack on ordinary CloudTrail logs.")
    parser.add_argument("--rules", default=DEFAULT_RULES, help="rule folder (default rules/aws)")
    parser.add_argument("--max-events", type=int, default=DEFAULT_MAX_EVENTS,
                        help="read at most this many events over all datasets (default 200000)")
    parser.add_argument("--flaws-files", type=int, default=0,
                        help="also read this many flaws.cloud files (default 0, see the module "
                             "text for why)")
    parser.add_argument("--json", default=None,
                        help="where to write the result (default bench/results/noise-aws.json, "
                             "and no file when flaws.cloud logs were read)")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.rules):
        print("no rule folder at %s" % args.rules, file=sys.stderr)
        return 2
    datasets = []
    for dataset in DATASETS:
        if dataset["name"] == "flaws":
            if args.flaws_files <= 0:
                continue
            dataset = dict(dataset, files=args.flaws_files)
        datasets.append(dataset)
    report = measure(args.rules, args.max_events, datasets)
    if not report["datasets"]:
        print("none of the datasets is present under bench/data", file=sys.stderr)
        return 2
    print(render(report))
    target = args.json
    if target is None:
        held_back = [found["title"] for found in report["datasets"] if not found["store"]]
        if held_back:
            print("no file written: numbers derived from %s are not kept in the repository; "
                  "pass --json with a path outside it to keep them" % ", ".join(held_back))
            return 0
        target = DEFAULT_JSON
    folder = os.path.dirname(os.path.abspath(target))
    if not os.path.isdir(folder):
        os.makedirs(folder)
    with open(target, "w") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    shown = os.path.relpath(target, ROOT)
    print("wrote %s" % (os.path.abspath(target) if shown.startswith("..") else shown))
    return 0


if __name__ == "__main__":
    sys.exit(main())
