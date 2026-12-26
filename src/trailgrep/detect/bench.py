"""How fast is the stream matcher? `python3 -m trailgrep.detect.bench [--rules 500] [--events 50000]`

Builds a synthetic rule set of the shapes real rule packs have (most rules name a source
type and an event name; some look for a token; a few must see every event of their type),
feeds synthetic events through `StreamMatcher.observe` and prints events per second, the
average number of predicates run per event and the same figures with the index switched
off (every rule tested on every event), for comparison.

Two more measurements, of the roll-up tree (`trailgrep.detect.rollup`):

- `--windows [--groups 10] [--days 30]` (`measure_windows`): one rule with `stats`, one
  match per group in every minute of the period. It times a 24-hour and a 30-day window
  read from the minute buckets one by one (the flat merge) and from the tree, and counts
  the nodes each reads.
- `--state [--rules 500] [--events 200000] [--minutes 60]` (`measure_state`): the rule
  set above over events spread evenly over the period, with a flush to a state file
  every 15 seconds of event time, as the server's tick does. It reports the bytes the
  state file holds at the end, also as a share of the events as JSON lines, and what the
  flushes and a restore cost.

All data is made up: account 111122223333, addresses in 198.51.100.0/24.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from trailgrep.query import compile_predicate

from .plan import plan_rule
from .rollup import cover_bound
from .rules import Rule, validate_rule
from .state import DetectState
from .stream import StreamMatcher

__all__ = ["build_rules", "build_events", "measure", "measure_windows", "measure_state",
           "main"]

_TYPES = ["aws:cloudtrail", "okta:system", "github:audit", "gcp:audit", "azure:activity",
          "k8s:audit", "linux:auth", "dns:query", "proxy:access", "edr:process"]
_ACTIONS = ["Create", "Delete", "Update", "Put", "Get", "List", "Attach", "Detach", "Assume",
            "Revoke", "Grant", "Disable", "Enable", "Start", "Stop", "Login", "Logout", "Reset",
            "Invite", "Export"]
_OBJECTS = ["AccessKey", "User", "Role", "Policy", "Bucket", "Trail", "Instance", "Secret",
            "Token", "Group", "Key", "Snapshot", "Cluster", "Session", "Rule"]
_WORDS = ["mimikatz", "rclone", "ngrok", "psexec", "nmap", "sqlmap", "certutil", "bitsadmin",
          "curl", "wget", "base64", "powershell", "whoami", "netcat", "chisel", "rubeus"]
_START = 1797760800     # 2026-12-20T10:00:00Z


def _names() -> List[str]:
    return [action + thing for action in _ACTIONS for thing in _OBJECTS]


def build_rules(count: int = 500, seed: int = 7) -> List[Rule]:
    """`count` stream rules over ten source types."""
    rng = random.Random(seed)
    names = _names()
    rules: List[Rule] = []
    for number in range(count):
        kind = _TYPES[number % len(_TYPES)]
        shape = number % 20
        name = names[rng.randrange(len(names))]
        doc: Dict[str, Any] = {"id": "bench.rule-%04d" % number, "name": "Bench %d" % number,
                               "severity": "low", "window": "5m", "every": "1m"}
        if shape < 10:
            doc["query"] = "_type=%s eventName=%s not errorCode:*" % (kind, name)
            doc["group_by"] = ["actor.id"]
        elif shape < 14:
            other = names[rng.randrange(len(names))]
            doc["query"] = ("_type=%s (eventName=%s or eventName=%s) "
                            "| stats count() as n, dc(src.ip) as ips by actor.id | where n >= 5"
                            % (kind, name, other))
            doc["group_by"] = ["actor.id"]
        elif shape < 17:
            doc["query"] = "_type=%s commandLine:%s" % (kind, _WORDS[rng.randrange(len(_WORDS))])
        elif shape < 19:
            doc["query"] = ("_type=%s eventName=%s | where `actor.id` != `target.id`"
                            % (kind, name))
        else:
            # No usable key: tested on every event of its type.
            doc["query"] = "_type=%s bytes>%d | stats sum(bytes) as total by actor.id " \
                           "| where total > 1000000" % (kind, 1000 + number)
            doc["group_by"] = ["actor.id"]
        rules.append(validate_rule(doc))
    return rules


def build_events(count: int = 50000, seed: int = 11, start: int = _START,
                 spread: int = 300) -> List[Dict[str, Any]]:
    """`count` events over `spread` seconds, of the ten source types."""
    rng = random.Random(seed)
    names = _names()
    events = []
    for number in range(count):
        moment = start + (number * spread) // max(1, count)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(moment)) + ".%03dZ" % (number % 1000)
        event: Dict[str, Any] = {
            "_id": "b%08d" % number,
            "_time": stamp,
            "_type": _TYPES[rng.randrange(len(_TYPES))],
            "eventName": names[rng.randrange(len(names))],
            "actor": {"id": "user-%03d" % rng.randrange(200), "type": "user"},
            "target": {"id": "user-%03d" % rng.randrange(200)},
            "src": {"ip": "198.51.100.%d" % rng.randrange(1, 255)},
            "bytes": rng.randrange(0, 5000),
            "account": "111122223333",
            "region": "us-east-1",
            "userAgent": "aws-cli/2.15 Python/3.11",
            "commandLine": "/usr/bin/%s --config /etc/app.conf --verbose" % (
                _WORDS[rng.randrange(len(_WORDS))] if rng.random() < 0.05 else "appd"),
        }
        if rng.random() < 0.1:
            event["errorCode"] = "AccessDenied"
        events.append(event)
    return events


def _unindexed(rules: Sequence[Rule], events: Sequence[Dict[str, Any]]) -> float:
    """Seconds to run every rule's filter on every event (no index, no buckets)."""
    predicates = [compile_predicate(rule.parsed.filter) for rule in rules]
    begin = time.perf_counter()
    for event in events:
        for predicate in predicates:
            predicate(event)
    return time.perf_counter() - begin


def measure(rules: int = 500, events: int = 50000, compare: int = 500,
            seed: int = 7) -> Dict[str, Any]:
    """Run the benchmark and return the figures.

    compare: how many events to push through the unindexed loop for comparison (it is
    slow, so it gets fewer); 0 skips it.
    """
    rule_set = build_rules(rules, seed)
    stream = build_events(events, seed + 4)
    matcher = StreamMatcher(rule_set)
    begin = time.perf_counter()
    for event in stream:
        matcher.observe(event)
    seconds = time.perf_counter() - begin
    counters = matcher.counters
    out: Dict[str, Any] = {
        "rules": len(matcher.rule_ids),
        "events": len(stream),
        "seconds": round(seconds, 4),
        "events_per_second": int(len(stream) / seconds) if seconds > 0 else None,
        "predicate_calls_per_event": round(counters["predicate_calls"] / max(1, len(stream)), 2),
        "matches": counters["matched"],
        "errors": counters["errors"],
    }
    if compare:
        sample = stream[:compare]
        slow = _unindexed(rule_set, sample)
        out["unindexed_events_per_second"] = int(len(sample) / slow) if slow > 0 else None
        out["unindexed_predicate_calls_per_event"] = len(rule_set)
    return out


# --------------------------------------------------------------------------- the tree

_WINDOW_RULE = "bench.rollup-window"
#: 2026-12-20T10:07:00Z: a window that ends here starts and ends inside a day, an hour,
#: a quarter of an hour and five minutes, as most windows do.
_UNALIGNED_END = _START + 7 * 60
_DAY = 86400


def _best(call: Callable[[], Any], repeat: int) -> float:
    """Milliseconds of the fastest of `repeat` calls."""
    best = None
    for _ in range(max(1, repeat)):
        begin = time.perf_counter()
        call()
        spent = time.perf_counter() - begin
        best = spent if best is None or spent < best else best
    return round(best * 1000.0, 3)


def _minute_events(minute: int, groups: int, rng: random.Random) -> List[Dict[str, Any]]:
    """One matching event per group in the epoch minute `minute`."""
    prefix = time.strftime("%Y-%m-%dT%H:%M:", time.gmtime(minute * 60))
    return [{"_id": "w%d-%d" % (minute, group),
             "_time": prefix + "%02d.000Z" % ((group * 7) % 60),
             "_type": "bench:rollup", "eventName": "GetObject",
             "actor": {"id": "user-%03d" % group},
             "src": {"ip": "198.51.100.%d" % rng.randrange(1, 255)},
             "bytes": rng.randrange(0, 5000)} for group in range(groups)]


def measure_windows(groups: int = 10, days: int = 30, repeat: int = 3, steps: int = 20,
                    seed: int = 7) -> Dict[str, Any]:
    """Time windows of one rule read from the minute buckets and from the roll-up tree.

    The rule counts, sums, takes a maximum and counts distinct addresses per `actor.id`.
    Every one of `groups` actors matches once in every minute from midnight UTC `days`
    days before 2026-12-20 up to 10:07 on that day, so each minute bucket of each group
    is there: the most a window can hold. For 24 hours and for `days` days (when that
    is more than one), ending at 10:07 and ending at that day's midnight, the result
    has a row in `windows` with:

    - `minutes`, `flat_ms`: the minute buckets the flat merge reads and the time of the
      fastest of `repeat` such reads;
    - `nodes`, `bound`: the nodes the tree reads, and the most a window of that length
      can read;
    - `tree_first_ms`: one read from the tree when it has no node larger than a minute,
      so the read merges every node the window needs (what the first evaluation after a
      start pays);
    - `tree_again_ms`: the fastest of `repeat` reads of the same window after that;
    - `tree_next_ms` (windows ending at the unaligned time only): the median over
      `steps` evaluations, each one minute later than the one before and after the
      events of that minute were counted. This is what an `every: 1m` rule pays.

    `same` says that both reads gave the same counts and distinct counts per group;
    `minute_buckets` and `larger_nodes` are what the matcher held at the end.
    """
    rule = validate_rule({
        "id": _WINDOW_RULE, "name": "Bench window", "severity": "low",
        "query": "_type=bench:rollup eventName=GetObject | stats count() as n, "
                 "dc(src.ip) as ips, sum(bytes) as total, max(bytes) as high by actor.id",
        "window": "1d", "every": "1m", "group_by": ["actor.id"]})
    # The rule's own window is a day, the longest a stream rule may have
    # (`trailgrep.detect.plan`); the matcher is asked for longer windows directly.
    rng = random.Random(seed)
    matcher = StreamMatcher([rule], late_seconds=(days + 2) * _DAY)
    tree = matcher._index.entries[_WINDOW_RULE].tree
    last = _UNALIGNED_END // 60
    midnight = (_UNALIGNED_END // _DAY) * _DAY
    first = midnight // 60 - days * 1440
    begin = time.perf_counter()
    for minute in range(first, last):
        for event in _minute_events(minute, groups, rng):
            matcher.observe(event)
    fill = time.perf_counter() - begin
    out: Dict[str, Any] = {
        "groups": groups, "days": days, "events": matcher.counters["matched"],
        "fill_seconds": round(fill, 2), "windows": []}
    spans = [("24h", _DAY)] + ([("%dd" % days, days * _DAY)] if days > 1 else [])
    same = True
    for name, span in spans:
        for label, end in (("unaligned", _UNALIGNED_END), ("midnight", midnight)):
            start = end - span
            row: Dict[str, Any] = {"window": name, "ends": label}
            row["flat_ms"] = _best(lambda: matcher.window_flat(_WINDOW_RULE, start, end),
                                   repeat)
            row["minutes"] = span // 60
            tree.drop_nodes()               # as after a start: nothing is merged yet
            before = matcher.counters["nodes_read"]
            clock = time.perf_counter()
            merged = matcher.window(_WINDOW_RULE, start, end)
            row["tree_first_ms"] = round((time.perf_counter() - clock) * 1000.0, 3)
            row["nodes"] = matcher.counters["nodes_read"] - before
            row["bound"] = cover_bound(start // 60, end // 60)
            row["tree_again_ms"] = _best(lambda: matcher.window(_WINDOW_RULE, start, end),
                                         repeat)
            flat = matcher.window_flat(_WINDOW_RULE, start, end)
            same = same and sorted(merged) == sorted(flat) and all(
                merged[key].n == flat[key].n
                and merged[key].partials[1].result() == flat[key].partials[1].result()
                for key in merged)
            out["windows"].append(row)
    # An `every: 1m` rule: one more minute of events, then the window one minute on.
    for row in [row for row in out["windows"] if row["ends"] == "unaligned"]:
        span = row["minutes"] * 60
        matcher.window(_WINDOW_RULE, last * 60 - span, last * 60)
        spent = []
        for _ in range(steps):
            for event in _minute_events(last, groups, rng):
                matcher.observe(event)
            last += 1
            clock = time.perf_counter()
            matcher.window(_WINDOW_RULE, last * 60 - span, last * 60)
            spent.append(time.perf_counter() - clock)
        row["tree_next_ms"] = round(sorted(spent)[len(spent) // 2] * 1000.0, 3)
    out["same"] = same
    held = matcher.stats()
    out["minute_buckets"], out["larger_nodes"] = held["buckets"], held["nodes"]
    return out


def measure_state(rules: int = 500, events: int = 200000, minutes: int = 60,
                  tick: int = 15, seed: int = 7, folder: Optional[str] = None
                  ) -> Dict[str, Any]:
    """How much the stored stream buckets take, and what writing and reading them costs.

    `rules` rules (`build_rules`) see `events` events (`build_events`) spread evenly
    over `minutes` minutes. Every `tick` seconds of event time the clock is moved and
    the buckets that changed are flushed to a state file, as the server's tick does.
    The result has the size of the state file at the end (`file_bytes`, and
    `state_bytes`, which is that size less an empty state file's), the stored rows and
    the bytes of their bodies, the events as JSON lines (`raw_bytes`), the share
    `state_bytes / raw_bytes`, how many rules matched, how many (rule, group) pairs and
    minute buckets there are, the flush times, and the time a new matcher takes to read
    the state back. `broad_rules` are the rules that must see every event of their
    source type (no event name or token to find them by); `broad_minute_bytes` is their
    part of `stored_minute_bytes`. The file is written in `folder` (a temporary one by
    default, removed afterwards).
    """
    rule_set = build_rules(rules, seed)
    span = minutes * 60
    stream = build_events(events, seed + 4, spread=span)
    made = folder is None
    folder = tempfile.mkdtemp(prefix="trailgrep-bench-") if made else folder
    try:
        empty = DetectState(os.path.join(folder, "empty.db"))
        empty.close()
        path = os.path.join(folder, "detect.db")
        state = DetectState(path)
        matcher = StreamMatcher(rule_set, since=float(_START))
        flushes: List[float] = []
        written = 0
        raw = 0
        due = _START + tick
        observing = 0.0
        for number, event in enumerate(stream):
            moment = _START + (number * span) // max(1, len(stream))
            while moment >= due:
                matcher.advance(due)
                clock = time.perf_counter()
                written += matcher.flush(state, due)["bytes"]
                flushes.append(time.perf_counter() - clock)
                due += tick
            raw += len(json.dumps(event, separators=(",", ":"))) + 1
            clock = time.perf_counter()
            matcher.observe(event)
            observing += time.perf_counter() - clock
        end = _START + span
        matcher.advance(end)
        clock = time.perf_counter()
        written += matcher.flush(state, end)["bytes"]
        flushes.append(time.perf_counter() - clock)
        stored = state.rollup_size()
        broad = [rule.id for rule in rule_set if not plan_rule(rule).keys]
        broad_bytes = sum(len(body) for rule_id in broad
                          for _, body in state.rollup_minutes(rule_id))
        state.close()
        size = os.path.getsize(path)
        held = dict((rule_id, matcher.window(rule_id, _START, end + 60) or {})
                    for rule_id in matcher.rule_ids)
        again = DetectState(path)
        fresh = StreamMatcher(rule_set, since=float(end))
        clock = time.perf_counter()
        report = fresh.restore(again, end)
        restore = time.perf_counter() - clock
        same = all(
            sorted((key, group.n) for key, group in
                   (fresh.window(rule_id, _START, end + 60) or {}).items())
            == sorted((key, group.n) for key, group in groups.items())
            for rule_id, groups in held.items())
        again.close()
        base = os.path.getsize(os.path.join(folder, "empty.db"))
        ordered = sorted(flushes)
        return {
            "rules": len(held), "events": len(stream), "minutes": minutes,
            "matches": matcher.counters["matched"],
            "rules_matched": sum(1 for groups in held.values() if groups),
            "groups": sum(len(groups) for groups in held.values()),
            "buckets": matcher.stats()["buckets"],
            "broad_rules": len(broad), "broad_minute_bytes": broad_bytes,
            "raw_bytes": raw, "file_bytes": size, "state_bytes": size - base,
            "share_of_raw": round((size - base) / float(raw), 4) if raw else None,
            "stored_minutes": stored["minutes"], "stored_minute_bytes": stored["minutes_bytes"],
            "stored_id_sets": stored["ids"], "stored_id_bytes": stored["ids_bytes"],
            "written_bytes": written, "flushes": len(flushes),
            "flush_ms_median": round(ordered[len(ordered) // 2] * 1000.0, 2),
            "flush_ms_max": round(ordered[-1] * 1000.0, 2),
            "flush_seconds": round(sum(flushes), 2),
            "observe_seconds": round(observing, 2),
            "restore_seconds": round(restore, 2), "restored_rules": report["restored"],
            "restored_minutes": report["minutes"], "same": same,
        }
    finally:
        if made:
            shutil.rmtree(folder, ignore_errors=True)


def _print_windows(result: Dict[str, Any]) -> None:
    sys.stdout.write("%d groups, one match per group and minute for %d days and 10 hours "
                     "(%d events, counted in %.1fs)\n" % (
                         result["groups"], result["days"], result["events"],
                         result["fill_seconds"]))
    for row in result["windows"]:
        sys.stdout.write(
            "%-4s ending %-9s  flat: %5d minute buckets per group, %9.3f ms   "
            "tree: %2d nodes (bound %d), first read %8.3f ms, again %7.3f ms%s\n" % (
                row["window"], row["ends"], row["minutes"], row["flat_ms"], row["nodes"],
                row["bound"], row["tree_first_ms"], row["tree_again_ms"],
                ", one minute later %.3f ms" % row["tree_next_ms"]
                if "tree_next_ms" in row else ""))
    sys.stdout.write("same result from both: %s\n" % ("yes" if result["same"] else "NO"))


def _print_state(result: Dict[str, Any]) -> None:
    sys.stdout.write(
        "%(rules)d rules, %(events)d events over %(minutes)d minutes: %(matches)d matches "
        "of %(rules_matched)d rules, %(groups)d (rule, group) pairs, %(buckets)d minute "
        "buckets\n" % result)
    sys.stdout.write(
        "state file: %(file_bytes)d bytes, %(state_bytes)d more than an empty one "
        "(%(stored_minutes)d minute rows of %(stored_minute_bytes)d bytes, "
        "%(stored_id_sets)d id rows of %(stored_id_bytes)d bytes)\n" % result)
    sys.stdout.write(
        "events as JSON lines: %d bytes; the state is %.1f%% of that\n"
        % (result["raw_bytes"], 100.0 * result["share_of_raw"]))
    sys.stdout.write(
        "the %(broad_rules)d rules that see every event of their source type hold "
        "%(broad_minute_bytes)d of the %(stored_minute_bytes)d bytes in minute rows\n"
        % result)
    sys.stdout.write(
        "%(flushes)d flushes: median %(flush_ms_median).2f ms, longest %(flush_ms_max).2f ms, "
        "%(flush_seconds).2fs in all (%(written_bytes)d bytes written; counting the events "
        "took %(observe_seconds).2fs)\n" % result)
    sys.stdout.write(
        "restore: %(restored_rules)d rules, %(restored_minutes)d minute rows in "
        "%(restore_seconds).2fs; same counts as before: %(same)s\n" % result)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m trailgrep.detect.bench",
                                     description="Measure the stream matcher.")
    parser.add_argument("--rules", type=int, default=500)
    parser.add_argument("--events", type=int, default=None,
                        help="default 50000, and 200000 with --state")
    parser.add_argument("--windows", action="store_true",
                        help="time windows read from the minute buckets and from the tree")
    parser.add_argument("--groups", type=int, default=10)
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--state", action="store_true",
                        help="measure the stored stream buckets")
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.windows or args.state:
        result = measure_windows(args.groups, args.days) if args.windows \
            else measure_state(args.rules, args.events or 200000, args.minutes)
        if args.json:
            sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        elif args.windows:
            _print_windows(result)
        else:
            _print_state(result)
        return 0
    result = measure(args.rules, args.events or 50000)
    if args.json:
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        return 0
    sys.stdout.write("%d rules, %d events in %.2fs: %s events/s, %.2f predicate calls per event, "
                     "%d matches\n" % (result["rules"], result["events"], result["seconds"],
                                       result["events_per_second"],
                                       result["predicate_calls_per_event"], result["matches"]))
    if "unindexed_events_per_second" in result:
        sys.stdout.write("without the index: %s events/s, %d predicate calls per event\n"
                         % (result["unindexed_events_per_second"],
                            result["unindexed_predicate_calls_per_event"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
