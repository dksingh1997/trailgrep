"""Validate rule files and run their inline tests from the command line.

    /usr/bin/python3 -m trailgrep.detect.check rules/aws [more paths] [--quiet] [--json] [--strict]

Prints one line per invalid file and one line per test, then a summary. The exit status
is 0 when every rule is valid and every test passes, 1 otherwise, 2 for a usage error.

`--quiet` hides passing tests. `--json` prints one JSON document instead of lines.
`--strict` adds the checks a shipped rule pack must pass: every query rule has a test
that expects an alert and one that expects none, and every rule a correlation rule
names is among the files given.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .rules import Rule, RuleError, collect_rules
from .testing import TestReport, run_rule_tests

__all__ = ["check", "main", "pack_problems"]


def pack_problems(rules: Sequence[Rule]) -> List[RuleError]:
    """The `--strict` checks."""
    found: List[RuleError] = []
    ids = set(rule.id for rule in rules)
    for rule in rules:
        if rule.is_correlation:
            missing = [member for member in rule.members if member not in ids]
            if missing:
                found.append(RuleError("names rules that are not in these files: %s"
                                       % ", ".join(missing), file=rule.path,
                                       field=rule.correlation_kind))
            continue
        wanted = [test.get("expect", {}).get("alerts") for test in rule.tests
                  if isinstance(test, dict) and isinstance(test.get("expect"), dict)]
        if not any(isinstance(count, int) and count > 0 for count in wanted):
            found.append(RuleError("needs at least one test that expects an alert",
                                   file=rule.path, field="tests"))
        if not any(count == 0 for count in wanted):
            found.append(RuleError("needs at least one test that expects no alert",
                                   file=rule.path, field="tests"))
    return found


def check(paths: Sequence[str], strict: bool = False
          ) -> Tuple[List[Rule], List[RuleError], TestReport]:
    """Load the rules under `paths` and run their tests. Returns the rules that loaded,
    the errors (one per bad file, id clash or strict check) and the test report."""
    rules, errors = collect_rules(list(paths))
    if strict:
        errors = errors + pack_problems(rules)
    return rules, errors, run_rule_tests(rules)


def _error_lines(error: RuleError) -> List[str]:
    lines = []
    for name, message in error.problems:
        parts = [part for part in (error.file, "`%s`" % name if name else None, message) if part]
        lines.append("ERROR " + ": ".join(parts))
    return lines


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    flags = set(arg for arg in args if arg.startswith("--"))
    paths = [arg for arg in args if not arg.startswith("--")]
    unknown = flags - {"--quiet", "--json", "--strict"}
    if not paths or unknown:
        print("usage: python3 -m trailgrep.detect.check <rule file or directory> ... "
              "[--quiet] [--json] [--strict]")
        return 2
    rules, errors, report = check(paths, strict="--strict" in flags)
    failed = bool(errors) or not report.ok
    if "--json" in flags:
        out: Dict[str, Any] = report.to_dict()
        out.update({"ok": not failed, "rules": len(rules),
                    "errors": [error.to_dict() for error in errors]})
        print(json.dumps(out, indent=2, sort_keys=True, default=str))
        return 1 if failed else 0
    for error in errors:
        for line in _error_lines(error):
            print(line)
    for result in report.results:
        if not result.passed or "--quiet" not in flags:
            print(result)
    print("%d rule(s), %d test(s): %d passed, %d failed, %d error(s)" % (
        len(rules), len(report.results), report.passed, report.failed, len(errors)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
