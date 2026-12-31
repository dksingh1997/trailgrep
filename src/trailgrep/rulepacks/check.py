"""Check rule files without a server: fields, query syntax and inline tests.

    /usr/bin/python3 -m trailgrep.rulepacks.check rules/aws [more paths] [--quiet]

Exit status 0 when every rule is valid and every inline test passes. This checker follows
docs/spec/detections.md, section 1. It evaluates a rule's query in memory (filter, then
stages) over the test's events inside `[now - window, now)`, newest first by their
instant, so it needs no engine. Rules
whose query uses `let` or a subquery, and correlation rules, are validated but their tests
are reported as skipped here; the detection engine's own test runner covers them.
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import yaml

from trailgrep.core import yamlnumber
from trailgrep.core.flatten import iter_leaves
from trailgrep.core.timeutil import (UTC, epoch_seconds, parse_duration, parse_rfc3339,
                                     to_rfc3339)
from trailgrep.query import compile_predicate, parse, run_stages
from trailgrep.query.errors import QueryError
from trailgrep.query.stages import newest_first_key

__all__ = ["check_rule", "check_paths", "rule_files", "Problem", "SEVERITIES", "STATUSES"]

SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = ("active", "staging", "paused")
RULE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,120}$")
DURATION = re.compile(r"^[0-9]+[smhd]$")
ATTACK_TAG = re.compile(r"^attack\.(t[0-9]{4}(\.[0-9]{3})?|[a-z][a-z-]+)$")
MAX_WINDOW_SECONDS = 30 * 86400
KNOWN_KEYS = frozenset((
    "id", "name", "description", "severity", "status", "query", "window", "every",
    "group_by", "dedup", "tags", "sinks", "alert", "references", "author", "license",
    "tests", "type", "entity", "within", "sequence", "all_of", "any_of", "origin",
    "false_positives", "data_sources", "pack", "version", "investigation", "response",
    # First-seen rules (`type: new_value`, or a rule with `fields`).
    "fields", "scope", "baseline", "learning",
))


class Problem(object):
    def __init__(self, path: str, message: str, skipped: bool = False):
        self.path = path
        self.message = message
        self.skipped = skipped

    def __str__(self) -> str:
        return "%s: %s%s" % (self.path, "(skipped) " if self.skipped else "", self.message)


def rule_files(paths: List[str]) -> List[str]:
    found: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith((".", "_")))
                for name in sorted(files):
                    if name.endswith((".yaml", ".yml")) and not name.startswith(("_", "pack.")):
                        found.append(os.path.join(root, name))
        else:
            found.append(path)
    return found


def _seconds(rule: Dict[str, Any], key: str, default: float, problems: List[str]) -> float:
    value = rule.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or not DURATION.match(value):
        problems.append("`%s` must be a duration such as 5m, 1h or 1d, not %r" % (key, value))
        return default
    return parse_duration(value)


def _plain(value: Any) -> Any:
    """YAML reads a timestamp written without quotes as a datetime; rules and events
    carry text. The same text the detection engine makes of it when it loads a rule
    (`trailgrep.detect.rules.parse_rule_text`, which this package may not import)."""
    if isinstance(value, datetime):
        return to_rfc3339(value if value.tzinfo else value.replace(tzinfo=UTC))
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _fires(rule: Dict[str, Any], query: Any, test: Dict[str, Any], window: float) -> Tuple[int, List[str]]:
    """How many alerts the rule raises for one inline test, and for which groups."""
    now = float(epoch_seconds(parse_rfc3339(str(test["now"]))))
    predicate = compile_predicate(query.filter)
    kept = []
    for event in test.get("events") or []:
        when = event.get("_time")
        if when is None:
            raise ValueError("a test event has no `_time`")
        stamp = parse_rfc3339(str(when)).timestamp()
        if now - window <= stamp < now and predicate(event):
            kept.append(event)
    # Newest first by the instant, not by the text of `_time`: the order the detection
    # engine's own test runner gives the stages (`trailgrep.detect.testing`).
    kept.sort(key=newest_first_key, reverse=True)
    records = run_stages(kept, query.stages, None, now).records()
    if not records:
        return 0, []
    group_by = rule.get("group_by") or []
    if not group_by:
        return 1, []
    groups = []
    for record in records:
        parts = []
        for name in group_by:
            value = record.get(name)
            if value is None and name not in record:
                leaves = [leaf for path, leaf in iter_leaves(record) if path == name]
                value = leaves[0] if leaves else None
            parts.append("" if value is None else str(value))
        key = "|".join(parts)
        if key not in groups:
            groups.append(key)
    return len(groups), groups


def check_rule(path: str, seen_ids: Optional[Dict[str, str]] = None) -> List[Problem]:
    """Problems found in one rule file. An empty list means the rule is good."""
    def bad(message: str) -> Problem:
        return Problem(path, message)

    try:
        with open(path, encoding="utf-8") as handle:
            rule = yamlnumber.safe_load(handle)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as err:
        return [bad("cannot read: %s" % (err,))]
    if not isinstance(rule, dict):
        return [bad("a rule file holds one YAML mapping")]
    out: List[Problem] = []
    messages: List[str] = []
    correlation = rule.get("type") == "correlation"
    for key in ("id", "name", "severity") + (() if correlation else ("query",)):
        if not rule.get(key):
            messages.append("`%s` is required" % key)
    for key in rule:
        if key not in KNOWN_KEYS:
            messages.append("unknown key `%s`" % key)
    rule_id = rule.get("id")
    if rule_id is not None:
        if not isinstance(rule_id, str) or not RULE_ID.match(rule_id):
            messages.append("`id` may use only lowercase letters, digits, dot, dash, underscore")
        elif seen_ids is not None:
            if rule_id in seen_ids:
                messages.append("id %s is also used by %s" % (rule_id, seen_ids[rule_id]))
            else:
                seen_ids[rule_id] = path
    if rule.get("severity") is not None and rule.get("severity") not in SEVERITIES:
        messages.append("`severity` must be one of %s" % ", ".join(SEVERITIES))
    if rule.get("status", "active") not in STATUSES:
        messages.append("`status` must be one of %s" % ", ".join(STATUSES))
    window = _seconds(rule, "window", 300.0, messages)
    every = _seconds(rule, "every", 60.0, messages)
    _seconds(rule, "dedup", window, messages)
    if correlation:
        _seconds(rule, "within", 1800.0, messages)
    if window > MAX_WINDOW_SECONDS:
        messages.append("`window` may be at most 30d")
    if every > window:
        messages.append("`every` must not exceed `window`")
    for key in ("tags", "sinks", "group_by", "references"):
        value = rule.get(key)
        if value is not None and not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
            messages.append("`%s` must be a list of text values" % key)
    for tag in rule.get("tags") or []:
        if isinstance(tag, str) and tag.startswith("attack.") and not ATTACK_TAG.match(tag):
            messages.append("tag %s is not a valid ATT&CK tag (attack.t1098.001 or attack.persistence)" % tag)
    query = None
    if not correlation and isinstance(rule.get("query"), str):
        try:
            query = parse(rule["query"])
        except QueryError as err:
            messages.append("query does not parse: %s (position %s)" % (err, getattr(err, "position", None)))
    out.extend(bad(m) for m in messages)
    tests = rule.get("tests")
    if tests is None:
        tests = []
    if not isinstance(tests, list):
        return out + [bad("`tests` must be a list")]
    # A test's events are the same events here and in the detection engine's runner,
    # whatever field holds a time and however it is written.
    tests = _plain(tests)
    first_seen = not correlation and (rule.get("type") == "new_value" or rule.get("fields") is not None)
    if not correlation and query is not None:
        expectations = [t.get("expect", {}).get("alerts") for t in tests if isinstance(t, dict)]
        if not any(isinstance(n, int) and n > 0 for n in expectations):
            out.append(bad("needs at least one test that expects an alert"))
        if not any(n == 0 for n in expectations):
            out.append(bad("needs at least one test that expects no alert"))
    for index, test in enumerate(tests):
        label = "test %d" % (index + 1)
        if not isinstance(test, dict) or "now" not in test or "expect" not in test:
            out.append(bad("%s needs `now`, `events` and `expect`" % label))
            continue
        label = "test %r" % test.get("name", index + 1)
        if first_seen:
            out.append(Problem(path, "%s: first-seen tests run in the detection engine" % label, True))
            continue
        if correlation or query is None:
            if correlation:
                out.append(Problem(path, "%s: correlation tests run in the detection engine" % label, True))
            continue
        if query.lets or _has_subquery(rule["query"]):
            out.append(Problem(path, "%s: uses let or a subquery; run in the detection engine" % label, True))
            continue
        try:
            count, groups = _fires(rule, query, test, window)
        except Exception as err:  # noqa: BLE001 - report, do not crash the whole run
            out.append(bad("%s failed to run: %s: %s" % (label, type(err).__name__, err)))
            continue
        expect = test.get("expect") or {}
        if "alerts" in expect and expect["alerts"] != count:
            out.append(bad("%s expected %s alert(s), got %d" % (label, expect["alerts"], count)))
        if "groups" in expect and sorted(str(g) for g in expect["groups"]) != sorted(groups):
            out.append(bad("%s expected groups %s, got %s" % (label, expect["groups"], groups)))
    return out


def _has_subquery(text: str) -> bool:
    return "{{" in text


def check_paths(paths: List[str]) -> Tuple[int, List[Problem]]:
    """(number of rule files, problems) for files and directories."""
    files = rule_files(paths)
    seen: Dict[str, str] = {}
    problems: List[Problem] = []
    for path in files:
        problems.extend(check_rule(path, seen))
    return len(files), problems


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    quiet = "--quiet" in args
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        print("usage: python3 -m trailgrep.rulepacks.check <rule file or directory> ... [--quiet]")
        return 2
    count, problems = check_paths(paths)
    failures = [p for p in problems if not p.skipped]
    for problem in problems:
        if not (quiet and problem.skipped):
            print(problem)
    print("%d rule file(s), %d problem(s), %d skipped test(s)" % (
        count, len(failures), len(problems) - len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
