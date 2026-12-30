"""Rule files: load, validate and normalise. See docs/spec/detections.md, section 1.

    rules = load_rules("rules/aws")          # list of Rule; raises RuleError (file and field)
    rule = validate_rule(doc)                # one mapping, already parsed from YAML or JSON

A `Rule` holds the durations in seconds, the parsed query, and the document as it was
given. `rule.to_dict()` is the normalised document that the server stores: defaults are
written out, lists hold no repeats, and durations are back in their `5m` form.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import yaml

from trailgrep.core import yamlnumber
from trailgrep.core.timeutil import to_rfc3339
from trailgrep.query import QueryError, ast, parse

__all__ = [
    "Rule", "RuleError", "load_rules", "load_rule_file", "collect_rules", "validate_rule",
    "rule_problems", "rule_files", "parse_rule_text", "parse_span", "format_span",
    "SEVERITIES", "STATUSES", "TACTICS", "MAX_WINDOW_SECONDS", "SERVER_KEYS", "storage_doc",
    "alternatives",
]

SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = ("active", "staging", "paused")
RULE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,120}$")
SPAN = re.compile(r"^([0-9]+)([smhd])$")
ATTACK_TAG = re.compile(r"^attack\.(t[0-9]{4}(\.[0-9]{3})?|[a-z][a-z-]+)$")
TECHNIQUE_TAG = re.compile(r"^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$")
MAX_WINDOW_SECONDS = 30 * 86400
DEFAULT_WINDOW = 300
DEFAULT_EVERY = 60
DEFAULT_WITHIN = 1800
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}

#: ATT&CK enterprise tactics, in matrix order, as they appear in `attack.<tactic>` tags.
TACTICS = (
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
)

KNOWN_KEYS = frozenset((
    "id", "name", "description", "severity", "status", "query", "window", "every",
    "group_by", "dedup", "tags", "sinks", "alert", "references", "author", "license",
    "tests", "type", "entity", "within", "sequence", "all_of", "any_of", "origin",
    "false_positives", "data_sources", "pack", "version", "investigation", "response",
    "fields", "scope", "baseline", "learning",
))
#: Keys the server adds to a stored rule. They are dropped before validation.
SERVER_KEYS = frozenset((
    "created_at", "updated_at", "created_by", "updated_by", "managed_by", "sync_path",
    "promoted_at", "promoted_by", "demoted_at", "demoted_by", "mode", "plan", "stats",
    "error", "kind",
))
_LISTS = ("group_by", "tags", "sinks", "references")
_CORRELATION_ONLY = ("entity", "within", "sequence", "all_of", "any_of")
_NEW_VALUE_ONLY = ("fields", "scope", "baseline", "learning")
DEFAULT_BASELINE = 30 * 86400
DEFAULT_LEARNING = 7 * 86400
MAX_BASELINE = 90 * 86400
MAX_NEW_VALUE_FIELDS = 4            # `scope` and `fields` together
_BARE_NAME = re.compile(r"^[A-Za-z_@][A-Za-z0-9_@]*(\.[A-Za-z0-9_@]+)*$")
#: Columns a `new_value` rule adds to the row of a new combination (see `newvalue`).
NEW_VALUE_COLUMNS = ("new_value", "known_before", "known_count", "history_since")


class RuleError(ValueError):
    """A rule that cannot be used. `file` and `field` say where; `problems` lists every
    `(field, message)` found in the same rule, the first of which is this error."""

    def __init__(self, message: str, file: Optional[str] = None, field: Optional[str] = None,
                 problems: Optional[List[Tuple[Optional[str], str]]] = None,
                 position: Optional[int] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.file = file
        self.field = field
        self.position = position
        self.problems = list(problems) if problems else [(field, message)]
        #: Set by `load_rules`: one RuleError per bad file.
        self.errors: List["RuleError"] = [self]

    def __str__(self) -> str:
        parts = []
        if self.file:
            parts.append(str(self.file))
        if self.field:
            parts.append("`%s`" % self.field)
        parts.append(self.message)
        return ": ".join(parts)

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "field": self.field, "message": self.message,
                "problems": [{"field": name, "message": text} for name, text in self.problems]}


def parse_span(value: Any) -> Optional[int]:
    """`5m` -> 300. None when `value` is not `<n><s|m|h|d>` with n above zero."""
    if isinstance(value, bool) or not isinstance(value, str):
        return None
    match = SPAN.match(value.strip())
    if not match or int(match.group(1)) == 0:
        return None
    return int(match.group(1)) * _UNIT[match.group(2)]


def format_span(seconds: Union[int, float]) -> str:
    """300 -> `5m`: the largest unit that divides the number of seconds."""
    seconds = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds and seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def _unique(values: Iterable[str]) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(values))


@dataclass
class Rule(object):
    """One validated detection rule. Durations are whole seconds."""

    id: str
    name: str
    severity: str
    type: str = "query"                 # query | correlation | new_value
    description: str = ""
    status: str = "active"
    query: str = ""
    window: int = DEFAULT_WINDOW
    every: int = DEFAULT_EVERY
    dedup: int = DEFAULT_WINDOW
    group_by: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    sinks: Tuple[str, ...] = ()
    alert: Dict[str, Any] = field(default_factory=dict)
    references: Tuple[str, ...] = ()
    author: Optional[str] = None
    license: Optional[str] = None
    origin: Optional[str] = None
    tests: List[Dict[str, Any]] = field(default_factory=list)
    entity: Optional[str] = None
    within: Optional[int] = None
    sequence: Tuple[str, ...] = ()
    all_of: Tuple[str, ...] = ()
    any_of: Tuple[str, ...] = ()
    any_of_count: int = 1
    # `type: new_value`: the combination that must be new, the key it must be new for,
    # how long a value counts as known and how much history there must be first.
    new_fields: Tuple[str, ...] = ()
    scope: Tuple[str, ...] = ()
    baseline: int = 0
    learning: int = 0
    path: Optional[str] = None
    doc: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    parsed: Any = field(default=None, repr=False, compare=False)

    # -- derived -----------------------------------------------------------------

    @property
    def is_correlation(self) -> bool:
        return self.type == "correlation"

    @property
    def is_new_value(self) -> bool:
        return self.type == "new_value"

    @property
    def enabled(self) -> bool:
        """True for rules that are evaluated: active and staging, not paused."""
        return self.status != "paused"

    @property
    def members(self) -> Tuple[str, ...]:
        """The rule ids a correlation rule reads: every alternative of every step."""
        return tuple(name for step in self.steps for name in alternatives(step))

    @property
    def steps(self) -> Tuple[str, ...]:
        """The entries of `sequence`, `all_of` or `any_of` as written. An entry is one
        rule id, or several joined by `|`: any one of them satisfies the entry."""
        return self.sequence or self.all_of or self.any_of

    @property
    def correlation_kind(self) -> Optional[str]:
        if not self.is_correlation:
            return None
        return "sequence" if self.sequence else ("all_of" if self.all_of else "any_of")

    @property
    def techniques(self) -> Tuple[str, ...]:
        """ATT&CK technique ids from the tags, upper case: `T1098.001`."""
        found = []
        for tag in self.tags:
            match = TECHNIQUE_TAG.match(tag)
            if match:
                found.append(match.group(1).upper())
        return _unique(found)

    @property
    def tactics(self) -> Tuple[str, ...]:
        """ATT&CK tactics from the tags, as written: `persistence`."""
        found = []
        for tag in self.tags:
            if tag.startswith("attack.") and not TECHNIQUE_TAG.match(tag) and ATTACK_TAG.match(tag):
                found.append(tag[len("attack."):])
        return _unique(found)

    @property
    def window_text(self) -> str:
        return format_span(self.window)

    @property
    def source_types(self) -> Tuple[str, ...]:
        """`_type` values the query names with `=`, anywhere in its filter, plus the
        rule's `data_sources`. Used by the coverage report."""
        found: List[str] = []
        sources = self.doc.get("data_sources")
        if isinstance(sources, list):
            found.extend(str(item) for item in sources if isinstance(item, str))
        if self.parsed is not None:
            _collect_types(self.parsed.filter, found)
        return _unique(found)

    def to_dict(self) -> Dict[str, Any]:
        """The normalised document: what was given, with defaults written out."""
        out = {key: value for key, value in self.doc.items() if key not in SERVER_KEYS}
        out.update({"id": self.id, "name": self.name, "severity": self.severity,
                    "status": self.status, "every": format_span(self.every),
                    "dedup": format_span(self.dedup)})
        for key in _LISTS:
            values = getattr(self, key)
            if values or key in out:
                out[key] = list(values)
        if self.is_correlation:
            out["type"] = "correlation"
            out["entity"] = self.entity
            out["within"] = format_span(self.within or DEFAULT_WITHIN)
            out.pop("window", None)
            out.pop("query", None)
        else:
            out["query"] = self.query
            out["window"] = format_span(self.window)
            for key in _CORRELATION_ONLY:
                out.pop(key, None)
        if self.is_new_value:
            out["type"] = "new_value"
            out.pop("group_by", None)           # always `scope` and `fields`
            out["fields"] = list(self.new_fields)
            out["baseline"] = format_span(self.baseline)
            out["learning"] = format_span(self.learning) if self.learning else "0s"
            if self.scope:
                out["scope"] = list(self.scope)
            else:
                out.pop("scope", None)
        return out


def _collect_types(node: Any, found: List[str]) -> None:
    if isinstance(node, ast.Term):
        if node.field == "_type" and node.op == "=" and "*" not in node.value.text:
            found.append(node.value.text)
    elif isinstance(node, (ast.And, ast.Or)):
        for child in node.children:
            _collect_types(child, found)
    # A `not _type=x` names a type the rule does not read, so Not is left alone.


# --------------------------------------------------------------------------- validation


class _Problems(object):
    def __init__(self) -> None:
        self.items: List[Tuple[Optional[str], str]] = []
        self.position: Optional[int] = None

    def add(self, name: Optional[str], message: str) -> None:
        self.items.append((name, message))


def _span(doc: Dict[str, Any], key: str, default: int, problems: _Problems) -> int:
    value = doc.get(key)
    if value is None:
        return default
    seconds = parse_span(value)
    if seconds is None:
        problems.add(key, "must be a duration such as 30s, 5m, 1h or 7d, not %r" % (value,))
        return default
    return seconds


def _strings(doc: Dict[str, Any], key: str, problems: _Problems) -> Tuple[str, ...]:
    value = doc.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        problems.add(key, "must be a list of text values")
        return ()
    return _unique(value)


def _text(doc: Dict[str, Any], key: str, problems: _Problems, required: bool = False) -> str:
    value = doc.get(key)
    if value is None or value == "":
        if required:
            problems.add(key, "is required")
        return ""
    if not isinstance(value, str):
        problems.add(key, "must be text, not %s" % type(value).__name__)
        return ""
    return value


def alternatives(step: str) -> Tuple[str, ...]:
    """The rule ids of one entry of a correlation rule: `a` or `a | b | c`."""
    return tuple(part.strip() for part in str(step).split("|") if part.strip())


def _members(value: Any, key: str, problems: _Problems, least: int) -> Tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        problems.add(key, "must be a list of rule ids")
        return ()
    steps = []
    for item in value:
        names = alternatives(item)
        if not names or len(names) != len(item.split("|")) \
                or any(char.isspace() for name in names for char in name):
            problems.add(key, "`%s` is not a rule id, nor rule ids joined by `|`" % item)
            return ()
        if len(set(names)) != len(names):
            problems.add(key, "names a rule twice")
        steps.append(" | ".join(names))
    named = [name for step in steps for name in alternatives(step)]
    if len(set(named)) != len(named) and key != "sequence":
        problems.add(key, "names a rule twice")
    if len(steps) < least:
        problems.add(key, "needs at least %d rule ids" % least)
    return tuple(steps)


def _check_alert(alert: Any, problems: _Problems) -> Dict[str, Any]:
    if alert is None:
        return {}
    if not isinstance(alert, dict):
        problems.add("alert", "must be a mapping with title, fields and runbook")
        return {}
    if alert.get("title") is not None and not isinstance(alert["title"], str):
        problems.add("alert.title", "must be text")
    fields = alert.get("fields")
    if fields is not None:
        if not isinstance(fields, list):
            problems.add("alert.fields", "must be a list of {label, value}")
        else:
            for number, item in enumerate(fields):
                if not isinstance(item, dict) or "label" not in item or "value" not in item:
                    problems.add("alert.fields[%d]" % number, "needs `label` and `value`")
    if alert.get("runbook") is not None and not isinstance(alert["runbook"], str):
        problems.add("alert.runbook", "must be a URL as text")
    try:
        from trailgrep.sinks import check_alert_templates
    except Exception:  # noqa: BLE001 - the sinks package is optional for validation
        return alert
    try:
        for found in check_alert_templates(alert):
            where = str(found.get("path") or "alert")
            problems.add(where, _template_problem(alert, where, found.get("message")))
    except Exception as err:  # noqa: BLE001
        problems.add("alert", "templates could not be checked: %s" % (err,))
    return alert


_PATH_PART = re.compile(r"([^.\[\]]+)|\[([0-9]+)\]")


def _value_at(alert: Any, where: str) -> Any:
    """The value in a rule's `alert` block at a path such as `alert.fields[0].value`."""
    node = alert
    for name, number in _PATH_PART.findall(where[len("alert"):] if where.startswith("alert")
                                           else where):
        try:
            node = node[int(number)] if number else node[name]
        except (KeyError, IndexError, TypeError, ValueError):
            return None
    return node


def _template_problem(alert: Any, where: str, message: Any) -> str:
    """The words for a problem `check_alert_templates` found. It reports two kinds: a
    template that cannot be read, and a link whose template is fine but lets event data
    choose the host. Only the first is a template that does not parse."""
    value = _value_at(alert, where)
    if isinstance(value, str):
        try:
            from trailgrep.sinks.template import validate_template
            validate_template(value)
        except ImportError:
            pass
        except Exception:  # noqa: BLE001 - the template itself is what is wrong
            return "template does not parse: %s" % (message,)
        else:
            return "is not a link that can be used: %s" % (message,)
    return "template does not parse: %s" % (message,)


def _check_tests(tests: Any, problems: _Problems, correlation: bool) -> List[Dict[str, Any]]:
    if tests is None:
        return []
    if not isinstance(tests, list):
        problems.add("tests", "must be a list")
        return []
    for number, test in enumerate(tests):
        where = "tests[%d]" % number
        if not isinstance(test, dict):
            problems.add(where, "must be a mapping with `now`, `events` and `expect`")
            continue
        if "now" not in test or "expect" not in test:
            problems.add(where, "needs `now`, `events` and `expect`")
            continue
        if not isinstance(test.get("expect"), dict):
            problems.add(where + ".expect", "must be a mapping such as {alerts: 1}")
        feed = "detections" if correlation and "detections" in test else "events"
        if test.get(feed) is not None and not isinstance(test.get(feed), list):
            problems.add("%s.%s" % (where, feed), "must be a list")
    return tests


def rule_problems(doc: Any) -> Tuple[Optional["Rule"], List[Tuple[Optional[str], str]],
                                      Optional[int]]:
    """Check one rule document. Returns `(rule, problems, query error position)`; `rule`
    is None when there is a problem."""
    problems = _Problems()
    if not isinstance(doc, dict):
        return None, [(None, "a rule is one mapping (YAML or JSON object)")], None
    doc = {key: value for key, value in doc.items() if key not in SERVER_KEYS}
    for key in doc:
        if key not in KNOWN_KEYS:
            problems.add(str(key), "is not a rule key")
    kind = doc.get("type")
    if kind not in (None, "query", "correlation", "new_value"):
        problems.add("type", "must be `correlation`, `new_value` or left out")
    correlation = kind == "correlation"
    # `type: new_value` may be left out: a rule with `fields` is one. Rules are stored
    # and shipped with it; rules stored before the metadata store accepted the type
    # were kept without it and are still read.
    new_value = kind == "new_value" or (kind in (None, "query")
                                        and doc.get("fields") is not None)

    rule_id = _text(doc, "id", problems, required=True)
    if rule_id and not RULE_ID.match(rule_id):
        problems.add("id", "may use only lowercase letters, digits, dot, dash and underscore, "
                           "3 to 121 characters, starting with a letter or digit")
    name = _text(doc, "name", problems, required=True)
    if name and (name != name.strip() or len(name) > 128 or "\n" in name):
        problems.add("name", "is one line of at most 128 characters with no space at the ends")
    severity = doc.get("severity")
    if severity is None or severity == "":
        problems.add("severity", "is required; use one of %s" % ", ".join(SEVERITIES))
    elif severity not in SEVERITIES:
        problems.add("severity", "must be one of %s" % ", ".join(SEVERITIES))
    status = doc.get("status", "active")
    if status not in STATUSES:
        problems.add("status", "must be one of %s" % ", ".join(STATUSES))
    description = _text(doc, "description", problems)

    parsed = None
    query = ""
    entity = None
    within = None
    sequence: Tuple[str, ...] = ()
    all_of: Tuple[str, ...] = ()
    any_of: Tuple[str, ...] = ()
    any_count = 1
    if correlation:
        if doc.get("query"):
            problems.add("query", "a correlation rule reads detections and has no query")
        entity = _text(doc, "entity", problems, required=True) or None
        within = _span(doc, "within", DEFAULT_WITHIN, problems)
        if within > MAX_WINDOW_SECONDS:
            problems.add("within", "may be at most 30d")
        given = [key for key in ("sequence", "all_of", "any_of") if doc.get(key) is not None]
        if len(given) != 1:
            problems.add("sequence", "a correlation rule needs exactly one of `sequence`, "
                                     "`all_of` or `any_of`")
        elif given[0] == "sequence":
            sequence = _members(doc["sequence"], "sequence", problems, 2)
        elif given[0] == "all_of":
            all_of = _members(doc["all_of"], "all_of", problems, 2)
        else:
            value = doc["any_of"]
            if isinstance(value, list):
                value = {"count": 1, "rules": value}
            if not isinstance(value, dict) or "rules" not in value:
                problems.add("any_of", "must be {count: <n>, rules: [...]}")
            else:
                any_of = _members(value["rules"], "any_of.rules", problems, 1)
                any_count = value.get("count", 1)
                if isinstance(any_count, bool) or not isinstance(any_count, int) \
                        or any_count < 1 or (any_of and any_count > len(any_of)):
                    problems.add("any_of.count", "must be a whole number from 1 to the "
                                                 "number of rules")
                    any_count = 1
        if rule_id and any(rule_id in alternatives(step)
                           for step in (sequence or all_of or any_of)):
            problems.add("sequence" if sequence else ("all_of" if all_of else "any_of"),
                         "a correlation rule cannot name itself")
    else:
        for key in _CORRELATION_ONLY:
            if doc.get(key) is not None:
                problems.add(key, "belongs to a correlation rule; set `type: correlation`")
        query = _text(doc, "query", problems, required=True)
        if query:
            if not query.strip():
                problems.add("query", "is required")
            else:
                try:
                    parsed = parse(query)
                except QueryError as err:
                    problems.position = getattr(err, "position", None)
                    problems.add("query", "does not parse: %s" % (err,))
    new_fields: Tuple[str, ...] = ()
    scope: Tuple[str, ...] = ()
    baseline = learning = 0
    if new_value:
        new_fields = _strings(doc, "fields", problems)
        scope = _strings(doc, "scope", problems)
        if not new_fields:
            problems.add("fields", "is required: the event fields whose combination must "
                                   "be new, such as [ecs.user.name, ecs.source.ip]")
        if len(new_fields) + len(scope) > MAX_NEW_VALUE_FIELDS:
            problems.add("fields", "`fields` and `scope` may name at most %d fields together"
                         % MAX_NEW_VALUE_FIELDS)
        for field in scope:
            if field in new_fields:
                problems.add("scope", "%s is in `fields` too; a field is either part of the "
                                      "key (`scope`) or of what must be new (`fields`)" % field)
        for key, given in (("fields", new_fields), ("scope", scope)):
            for field in given:
                if field.startswith("_") or "*" in field or "`" in field or not field.strip():
                    problems.add(key, "%s cannot be used; name fields of the events" % field)
        baseline = _span(doc, "baseline", DEFAULT_BASELINE, problems)
        if baseline > MAX_BASELINE:
            problems.add("baseline", "may be at most %s" % format_span(MAX_BASELINE))
        if doc.get("learning") in (0, "0", "0s", "0m", "0h", "0d"):
            learning = 0
        else:
            learning = _span(doc, "learning", min(DEFAULT_LEARNING, baseline), problems)
        if learning > baseline:
            problems.add("learning", "must not exceed `baseline`: history older than the "
                                     "baseline is forgotten")
        if parsed is not None and parsed.stages:
            problems.add("query", "a new_value rule's query is a filter only; the rule "
                                  "groups the events by `scope` and `fields` itself")
        elif parsed is not None and new_fields and not problems.items:
            # The rule is evaluated as this query: one row per combination seen in the
            # window. `trailgrep.detect.newvalue` then keeps the rows that are new.
            grouped = ", ".join(field if _BARE_NAME.match(field) else "`%s`" % field
                                for field in scope + new_fields)
            try:
                parsed = parse("%s\n| stats count() as events, min(_time) as first_seen, "
                               "max(_time) as last_seen by %s" % (query, grouped))
            except QueryError as err:
                problems.add("fields", "cannot be grouped by: %s" % (err,))
    else:
        for key in _NEW_VALUE_ONLY:
            if doc.get(key) is not None:
                problems.add(key, "belongs to a new_value rule; set `type: new_value`")

    window = _span(doc, "window", DEFAULT_WINDOW, problems)
    if correlation:
        window = within or DEFAULT_WITHIN  # a correlation rule looks back `within`
    every = _span(doc, "every", min(DEFAULT_EVERY, window), problems)
    dedup = _span(doc, "dedup", window, problems)
    if window > MAX_WINDOW_SECONDS:
        problems.add("window", "may be at most 30d")
    if every > window:
        problems.add("every", "must not exceed `%s`" % ("within" if correlation else "window"))

    tags = _strings(doc, "tags", problems)
    for tag in tags:
        if tag.startswith("attack.") and not ATTACK_TAG.match(tag):
            problems.add("tags", "%s is not an ATT&CK tag (attack.t1098.001 or "
                                 "attack.persistence)" % tag)
    group_by = _strings(doc, "group_by", problems)
    if correlation and group_by:
        problems.add("group_by", "a correlation rule groups by its `entity`")
    if new_value:
        if group_by and group_by != scope + new_fields:
            problems.add("group_by", "a new_value rule groups by its `scope` and `fields`; "
                                     "leave `group_by` out")
        group_by = scope + new_fields
        if baseline and baseline < window:
            problems.add("baseline", "must be at least the `window`")
    sinks = _strings(doc, "sinks", problems)
    references = _strings(doc, "references", problems)
    alert = _check_alert(doc.get("alert"), problems)
    tests = _check_tests(doc.get("tests"), problems, correlation)
    for key in ("author", "license", "origin"):
        if doc.get(key) is not None and not isinstance(doc[key], str):
            problems.add(key, "must be text")

    if problems.items:
        return None, problems.items, problems.position
    rule = Rule(
        id=rule_id, name=name, severity=severity,
        type="correlation" if correlation else ("new_value" if new_value else "query"),
        new_fields=new_fields, scope=scope, baseline=baseline, learning=learning,
        description=description, status=status, query=query, window=window, every=every,
        dedup=dedup, group_by=group_by, tags=tags, sinks=sinks, alert=dict(alert),
        references=references, author=doc.get("author"), license=doc.get("license"),
        origin=doc.get("origin"), tests=list(tests), entity=entity, within=within,
        sequence=sequence, all_of=all_of, any_of=any_of, any_of_count=any_count,
        doc=doc, parsed=parsed)
    return rule, [], None


def storage_doc(rule: Rule, **server_keys: Any) -> Dict[str, Any]:
    """The rule as it is kept in the metadata store: the normalised document plus the
    keys the server adds (`managed_by`, `promoted_at`, ...). A correlation rule also gets
    `window`, equal to `within`, because the store checks `every` against `window`. A
    first-seen rule is kept with `type: new_value`."""
    body = rule.to_dict()
    if rule.is_correlation:
        body["window"] = body["within"]
    for key, value in server_keys.items():
        if value is not None:
            body[key] = value
    return body


def validate_rule(doc: Any, path: Optional[str] = None) -> Rule:
    """Return the `Rule` for a document, or raise `RuleError` naming the file and field."""
    rule, problems, position = rule_problems(doc)
    if rule is None:
        name, message = problems[0]
        raise RuleError(message, file=path, field=name, problems=problems, position=position)
    rule.path = path
    return rule


# --------------------------------------------------------------------------- files


def rule_files(paths: Union[str, Sequence[str]]) -> List[str]:
    """Rule files under the given files and directories, in a stable order. Inside a
    directory: `*.yaml` and `*.yml`, skipping names that start with `_` or `pack.` and
    folders that start with `.` or `_`."""
    if isinstance(paths, (str, os.PathLike)):
        paths = [os.fspath(paths)]
    found: List[str] = []
    for path in paths:
        path = os.fspath(path)
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith((".", "_")))
                for name in sorted(files):
                    if is_rule_file_name(name):
                        found.append(os.path.join(root, name))
        else:
            found.append(path)
    return found


def is_rule_file_name(name: str) -> bool:
    return name.endswith((".yaml", ".yml")) and not name.startswith(("_", "pack."))


def _plain(value: Any) -> Any:
    """YAML reads an unquoted timestamp as a datetime; rules and events carry text."""
    if isinstance(value, datetime):
        return to_rfc3339(value if value.tzinfo else value.replace(tzinfo=timezone.utc))
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def parse_rule_text(text: str, path: Optional[str] = None) -> Rule:
    """A rule from YAML (or JSON, which is YAML) text."""
    try:
        doc = yamlnumber.safe_load(text)
    except yaml.YAMLError as err:
        raise RuleError("is not valid YAML: %s" % (" ".join(str(err).split()),), file=path)
    if not isinstance(doc, dict):
        raise RuleError("a rule file holds one YAML mapping", file=path)
    tests = doc.get("tests")
    if isinstance(tests, list):
        doc["tests"] = _plain(tests)
    return validate_rule(doc, path)


def load_rule_file(path: str) -> Rule:
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as err:
        raise RuleError("cannot be read: %s" % (err,), file=path)
    return parse_rule_text(text, path)


def check_rule_set(rules: Sequence[Rule]) -> List[RuleError]:
    """Problems that only show when rules are seen together: an id used twice."""
    errors: List[RuleError] = []
    seen: Dict[str, Optional[str]] = {}
    for rule in rules:
        if rule.id in seen:
            errors.append(RuleError("id %s is also used by %s" % (rule.id, seen[rule.id] or
                                                                 "another rule"),
                                    file=rule.path, field="id"))
        else:
            seen[rule.id] = rule.path
    return errors


def collect_rules(paths: Union[str, Sequence[str]]) -> Tuple[List[Rule], List[RuleError]]:
    """Every rule that loads, and one `RuleError` per file (or id clash) that does not."""
    rules: List[Rule] = []
    errors: List[RuleError] = []
    for path in rule_files(paths):
        try:
            rules.append(load_rule_file(path))
        except RuleError as err:
            errors.append(err)
    clashes = check_rule_set(rules)
    if clashes:
        bad = set(id(rule) for rule in rules for clash in clashes
                  if rule.path == clash.file and rule.id in clash.message)
        errors.extend(clashes)
        first: Dict[str, Rule] = {}
        for rule in rules:
            first.setdefault(rule.id, rule)
        rules = [rule for rule in rules if first[rule.id] is rule or id(rule) not in bad]
    return rules, errors


def load_rules(path: Union[str, Sequence[str]]) -> List[Rule]:
    """Load a rule file, a directory of them, or several of either.

    Raises `RuleError` for the first problem; its `errors` attribute holds one error per
    bad file, so a caller can report them all.
    """
    rules, errors = collect_rules(path)
    if errors:
        first = errors[0]
        first.errors = list(errors)
        raise first
    return rules
