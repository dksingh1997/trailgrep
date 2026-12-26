"""Strict placeholders for playbook templates.

    check("Suspend {{ alert.group.user }}", scope)      # raises Unresolved when it has no value

The template language is the one alerts are formatted with (`trailgrep.sinks.template`),
where a name that does not resolve prints nothing. That is right for a message and wrong
for a response step: "suspend the user ''" must never be built. So before a playbook
template is rendered, every `{{ ... }}` that would be printed is checked here, and a
name that has no value for this run is an error that says which name, and what the alert
or the input does have.

The one way to allow a missing value is to say so: `{{ alert.assignee | default("nobody") }}`.
Conditions (`{% if alert.case_id %}`) and loops may name things that are not there; only
the branch that is taken is checked.
"""

import re
from typing import Any, Dict, List, Mapping, Sequence

from trailgrep.sinks.template import MAX_LOOP_ITEMS, compile_template
from trailgrep.sinks.tmpl_expr import MISSING, Scope, is_path, parse_path, truthy

__all__ = ["Unresolved", "check", "step_references", "ALERT_FIELDS", "SCOPE_NAMES"]

SCOPE_NAMES = ("alert", "input", "run", "playbook", "steps")

#: Every field a template can read from the alert, with why it may have no value.
ALERT_FIELDS = {
    "id": "",
    "rule_id": "",
    "rule_name": "",
    "severity": "",
    "status": "",
    "title": "",
    "time": "",
    "created_at": "",
    "group": "the rule that raised it has no group_by",
    "group_field": "the rule that raised it has no group_by",
    "group_value": "the rule that raised it has no group_by",
    "tags": "the rule that raised it has no tags",
    "count": "",
    "fields": "the rule that raised it defines no alert fields",
    "window_start": "",
    "window_end": "",
    "source_type": "the alert keeps no sample events",
    "source_types": "the alert keeps no sample events",
    "detection_id": "",
    "case_id": "the alert is not in a case",
    "assignee": "the alert is not assigned to anyone",
    "url": "this server has no public_url configured",
}
_QUOTED = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")
_NAMED = re.compile(r"(?<![A-Za-z0-9_.@`\]])(?:%s)(?:\.[A-Za-z0-9_@]+(?:-[A-Za-z0-9_@]+)*"
                    r"|\.`[^`]+`|\[-?\d+\])+" % "|".join(SCOPE_NAMES))
MAX_LISTED = 25


class Unresolved(Exception):
    """A placeholder has no value for this run. `name` is the placeholder."""

    def __init__(self, message: str, name: str = ""):
        Exception.__init__(self, message)
        self.message = message
        self.name = name


def _listed(names: Sequence[Any]) -> str:
    shown = sorted(str(name) for name in names)
    more = len(shown) - MAX_LISTED
    return ", ".join(shown[:MAX_LISTED]) + (" and %d more" % more if more > 0 else "")


def _explain(path: str, base: Mapping[str, Any]) -> str:
    """Why `path` has no value, in words that say what to write instead."""
    segments = parse_path(path)
    head = str(segments[0]) if segments else path
    if head not in base:
        return ("%s is not a name a playbook template knows; use one of: %s (for example "
                "alert.rule_name)" % (path, ", ".join(SCOPE_NAMES)))
    if head == "alert" and not base.get("alert"):
        return ("%s has no value because this run is not for an alert; run the playbook "
                "for an alert, or read the value from input" % path)
    if head == "steps":
        earlier = base.get("steps") or {}
        step = str(segments[1]) if len(segments) > 1 else ""
        if step not in earlier:
            return ("%s has no value: no earlier step of this run with the id %s has "
                    "succeeded; earlier steps: %s" % (path, step or "(none given)",
                                                     _listed(earlier) or "none"))
        if len(segments) == 2:
            return ("%s names a step, not a value; write steps.%s.<name> with one of: %s"
                    % (path, step, _listed(earlier[step]) or "nothing, this step gives "
                                                             "nothing back"))
    if head == "input" and len(segments) > 1 and not base.get("input"):
        return ("%s was not sent: this run has no input; send {\"input\": {\"%s\": ...}} "
                "with the run" % (path, segments[1]))
    # Walk down as far as the data goes, then say what is there.
    scope = Scope(dict(base))
    held = 1
    for end in range(len(segments), 0, -1):
        if scope.lookup(segments[:end])[0] is not MISSING:
            held = end
            break
    found = scope.lookup(segments[:held])[0]
    where = ".".join(str(part) for part in segments[:held])
    missing = ".".join(str(part) for part in segments[held:])
    if head == "alert" and held == 1:
        field = str(segments[1])
        if field in ALERT_FIELDS and len(segments) == 2:
            reason = ALERT_FIELDS[field] or "it is not set"
            return ("%s has no value for this alert (%s); write {{ %s | default(\"...\") }} "
                    "to allow that" % (path, reason, path))
        return "%s is not a field of the alert; available: %s" % (path, _listed(found))
    if isinstance(found, Mapping):
        if not found:
            return "%s has no value: %s is empty for this run" % (path, where)
        return "%s is not set: %s has no %s; available: %s" % (path, where, missing,
                                                              _listed(found))
    if isinstance(found, (list, tuple)):
        return ("%s is not set: %s is a list of %d; use an index such as %s[0]"
                % (path, where, len(found), where))
    return "%s is not set: %s is a single value and has no %s" % (path, where, missing)


def _paths(text: str) -> List[str]:
    """The names an operand reads. A plain path is itself; in a longer expression, every
    name that starts at alert, input, run or playbook."""
    text = text.strip()
    if is_path(text):
        return [text]
    return [found.group(0) for found in _NAMED.finditer(_QUOTED.sub('""', text))]


def _strict(expression: Any, scope: Scope, base: Mapping[str, Any]) -> None:
    if any(name == "default" for name, _args in expression.filters):
        return  # the author said what to print when there is no value
    operands = [expression.base_literal]
    for _name, args in expression.filters:
        operands.extend(args)
    if expression.comparison is not None:
        operands.append(expression.comparison[1])
    for kind, text in operands:
        if kind != "expr":
            continue
        for path in _paths(str(text)):
            if scope.lookup(parse_path(path))[0] is MISSING:
                raise Unresolved(_explain(path, base), path)


def _items(value: Any, names: Sequence[str]) -> List[Any]:
    # The same reading of a loop's value as the renderer's.
    if isinstance(value, dict):
        pairs = [(key, value[key]) for key in value]  # type: List[Any]
        if len(names) == 1:
            return [{"key": key, "value": item} for key, item in pairs]
        return pairs
    if isinstance(value, (list, tuple)):
        return list(value)
    if value is None or value is MISSING:
        return []
    return [value]


def _walk(nodes: Sequence[tuple], scope: Scope, base: Mapping[str, Any]) -> None:
    for node in nodes:
        kind = node[0]
        if kind == "text":
            continue
        if kind == "out":
            _strict(node[1], scope, base)
        elif kind == "if":
            for condition, body in node[1]:
                if truthy(condition.evaluate(scope, "auto", None)[0]):
                    _walk(body, scope, base)
                    break
            else:
                _walk(node[2], scope, base)
        else:
            _kind, names, iterable, body, otherwise = node
            items = _items(iterable.evaluate(scope, "auto", None)[0], names)[:MAX_LOOP_ITEMS]
            if not items:
                _walk(otherwise, scope, base)
                continue
            for index, item in enumerate(items):
                frame = {"loop": {"index": index + 1, "index0": index, "first": index == 0,
                                  "last": index == len(items) - 1, "length": len(items)}}
                if len(names) == 2:
                    pair = item if isinstance(item, (list, tuple)) and len(item) == 2 \
                        else (index, item)
                    frame[names[0]], frame[names[1]] = pair[0], pair[1]
                else:
                    frame[names[0]] = item
                scope.push(frame)
                try:
                    _walk(body, scope, base)
                finally:
                    scope.pop()


_STEP_REFERENCE = re.compile(r"(?<![A-Za-z0-9_.@`\]])steps\.([A-Za-z0-9_-]+)"
                             r"(?:\.([A-Za-z0-9_]+))?")


def step_references(source: str) -> List[tuple]:
    """Every `steps.<id>.<name>` a template names, as (id, name) pairs; `name` is None
    when the template stops at the step. Text outside `{{ }}` and `{% %}` is not read."""
    found = []  # type: List[tuple]
    for code in re.findall(r"\{\{(.*?)\}\}|\{%(.*?)%\}", source, re.S):
        text = _QUOTED.sub('""', code[0] or code[1])
        found.extend((match.group(1), match.group(2))
                     for match in _STEP_REFERENCE.finditer(text))
    return found


def check(source: str, scope: Dict[str, Any]) -> None:
    """Raise `Unresolved` when a placeholder that `source` would print has no value in
    `scope`. Raises the template's own `TemplateError` for a template that is wrong."""
    _walk(compile_template(source).nodes, Scope(scope), scope)
