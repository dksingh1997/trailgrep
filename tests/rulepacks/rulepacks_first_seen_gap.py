"""The pack checker and first-seen rules.

`trailgrep.rulepacks.check` is the checker that needs no detection engine. It knows the keys
of a first-seen rule (`fields`, `scope`, `baseline`, `learning`) and checks the rest of
the file as for any rule, but it does not run the rule's inline tests: "does the filter
match in the window" is not what a first-seen rule asks. It reports each of those tests
as skipped ("first-seen tests run in the detection engine").

The tests of the packs take those skipped reports out with `known_gaps`, and nothing
else: a first-seen rule with any other problem still fails them. What the checker does
not run is run by `tests/rulepacks/test_rulepacks_first_seen.py`, which loads every
first-seen rule in the detection engine and runs its inline tests there.
"""

import re

import yaml

_SKIPPED = re.compile(r"^test .+: first-seen tests run in the detection engine$")
_cache = {}


def is_first_seen(path):
    """Whether the rule file at `path` is a first-seen rule: it has `fields`."""
    if path not in _cache:
        try:
            with open(path, encoding="utf-8") as handle:
                doc = yaml.safe_load(handle)
        except (OSError, yaml.YAMLError):
            doc = None
        _cache[path] = isinstance(doc, dict) and doc.get("fields") is not None
    return _cache[path]


def is_known_gap(problem):
    """A report that only says that the checker left a first-seen rule's inline test to
    the detection engine."""
    if not is_first_seen(problem.path):
        return False
    return bool(problem.skipped and _SKIPPED.match(problem.message))


def known_gaps(problems):
    """`problems` without the skipped inline tests of first-seen rules."""
    return [problem for problem in problems if not is_known_gap(problem)]
