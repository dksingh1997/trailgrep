"""From result records to detection records. See docs/spec/detections.md, sections 1 and 3.

Everything here is a pure function of its arguments, so the stream path, the scheduled
path, the test runner and the backtest all turn "these rows came back at this time" into
the same detections.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from trailgrep.core.timeutil import TimeError, parse_rfc3339
from trailgrep.query import ast
from trailgrep.query.predicate import path_leaves
from trailgrep.query.provenance import column_sources, event_facts, sample_changes, walk

from .rules import NEW_VALUE_COLUMNS, Rule, format_span

__all__ = ["Detection", "group_key", "group_records", "build_detection", "detection_id",
           "dedup_key", "render_template", "iso", "epoch", "sample_order", "MAX_SAMPLES",
           "template_names", "provenance", "named_indexes", "inner_indexes",
           "INDEXES_READ", "INDEXES_RULE", "EVERY_INDEX", "events_made"]

MAX_SAMPLES = 5
#: How the indexes of a detection were found (`provenance.indexes_from`). `read`: what
#: was read says where its events came from, and `provenance.indexes` is that. `rule`:
#: it does not, so they are every index the rule names.
INDEXES_READ = "read"
INDEXES_RULE = "rule"
#: What a query that names no index reads: every index.
EVERY_INDEX = "*"
_PLACEHOLDER = re.compile(r"\{\{\s*(.*?)\s*\}\}")
_GETTERS: Dict[str, Callable[[Dict[str, Any]], List[Any]]] = {}


class Detection(dict):
    """A detection record: a plain dict (it goes to JSON and to the sinks as it is) with
    a few read-only shortcuts."""

    @property
    def id(self) -> str:
        return self.get("detection_id", "")

    @property
    def rule_id(self) -> str:
        return self.get("rule_id", "")

    @property
    def suppressed(self) -> bool:
        return bool(self.get("suppressed"))

    def to_dict(self) -> Dict[str, Any]:
        return dict(self)


def iso(seconds: float) -> str:
    """Epoch seconds as `2026-12-20T10:05:00.000Z`."""
    moment = datetime.fromtimestamp(float(seconds), timezone.utc)
    # Convert the known UTC offset to Z without routing each detection through libc.
    return moment.isoformat(timespec="milliseconds")[:-6] + "Z"


def epoch(value: Any) -> Optional[float]:
    """Epoch seconds from an RFC 3339 text, a number or a datetime; None when it is none
    of these."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()
    try:
        return parse_rfc3339(str(value)).timestamp()
    except (TimeError, ValueError, OverflowError):
        return None


def _leaves(name: str) -> Callable[[Dict[str, Any]], List[Any]]:
    getter = _GETTERS.get(name)
    if getter is None:
        if len(_GETTERS) > 4096:
            _GETTERS.clear()
        getter = _GETTERS[name] = path_leaves(name)
    return getter


def group_key(record: Dict[str, Any], group_by: Sequence[str]) -> Tuple[str, ...]:
    """The group value of one result record: for each `group_by` name, the column of that
    name, else the first leaf at that path, as text. A record without the field groups
    under the empty string. (`trailgrep.rulepacks.check` uses the same rule.)"""
    parts = []
    for name in group_by:
        value = record.get(name)
        if value is None and name not in record:
            leaves = _leaves(name)(record)
            value = leaves[0] if leaves else None
        parts.append("" if value is None else str(value))
    return tuple(parts)


def group_records(records: Iterable[Dict[str, Any]],
                  group_by: Sequence[str]) -> List[Tuple[Tuple[str, ...], List[Dict[str, Any]]]]:
    """Result records by group value, groups in first-seen order. Without `group_by`
    there is one group (the empty tuple) when there is at least one record."""
    groups: Dict[Tuple[str, ...], List[Dict[str, Any]]] = {}
    if not group_by:
        records = list(records)
        return [((), records)] if records else []
    for record in records:
        groups.setdefault(group_key(record, group_by), []).append(record)
    return list(groups.items())


def group_text(key: Sequence[str]) -> str:
    """A group value as one text, the form `expect.groups` uses in rule tests."""
    return "|".join(key)


def dedup_key(rule_id: str, key: Sequence[str]) -> str:
    if not key:
        return rule_id
    digest = hashlib.sha256(json.dumps(list(key), ensure_ascii=False).encode("utf-8"))
    return "%s:%s" % (rule_id, digest.hexdigest()[:16])


def detection_id(rule_id: str, key: Sequence[str], window_end: float) -> str:
    """A stable id: the same rule, group and evaluation time always give the same id, so
    evaluating a window again never records a second copy."""
    text = json.dumps([rule_id, list(key), int(round(float(window_end) * 1000))],
                      ensure_ascii=False)
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return "d_" + base64.b32encode(digest).decode("ascii")[:26].lower()


def sample_order(event: Dict[str, Any]) -> Tuple[float, str]:
    """Sort key that puts the newest event first and breaks ties the same way everywhere."""
    moment = epoch(event.get("_time"))
    tie = event.get("_id")
    if not isinstance(tie, str):
        tie = json.dumps(event, sort_keys=True, default=str, ensure_ascii=False)
    return (-(moment or 0.0), tie)


# --------------------------------------------------------------------------- templates


def _lookup(scope: Dict[str, Any], path: str) -> Any:
    """`a.b.c` in nested dicts; a key that itself holds dots is tried too."""
    path = path.replace("`", "")
    if path in scope:
        return scope[path]
    parts = path.split(".")
    node: Any = scope
    position = 0
    while position < len(parts):
        if isinstance(node, list):
            node = node[0] if node else None
        if not isinstance(node, dict):
            return None
        for end in range(len(parts), position, -1):
            key = ".".join(parts[position:end])
            if key in node:
                node = node[key]
                position = end
                break
        else:
            return None
    return node


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    if isinstance(value, (list, tuple)):
        return ", ".join(_to_text(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return str(value)


def _render_simple(template: str, scope: Dict[str, Any]) -> str:
    return _PLACEHOLDER.sub(lambda match: _to_text(_lookup(scope, match.group(1))), template)


#: Names whose values the rule or Trailgrep supplies. `group` is not one of them: its values
#: are read from events, so in a link they are percent-encoded and may never be the host,
#: like any other event data.
_TRUSTED = ("rule", "count", "window", "severity", "status", "window_start", "window_end")


def render_template(template: Any, scope: Dict[str, Any]) -> str:
    """Render `{{ path }}` placeholders. A missing value is an empty string.

    The alert template language of `trailgrep.sinks` is used when it is installed (it adds
    filters and conditions); a template it refuses, and any failure inside it, falls back
    to plain placeholder substitution, so a bad template never loses a detection.
    """
    if not isinstance(template, str):
        return _to_text(template)
    if "{" not in template:
        return template
    try:
        from trailgrep.sinks.template import render_plain
        from trailgrep.sinks.tmpl_expr import Scope
        return render_plain(template, Scope(dict(scope), trusted=_TRUSTED), None)
    except Exception:  # noqa: BLE001
        return _render_simple(template, scope)


def _render_link(template: Any, scope: Dict[str, Any]) -> Optional[str]:
    """A runbook link. Event data may fill in a path or a query value but never the host:
    with `trailgrep.sinks` it is percent-encoded; without it a link with placeholders is
    left out."""
    if not isinstance(template, str) or not template.strip():
        return None
    if "{" not in template:
        return template.strip()
    try:
        from trailgrep.sinks.template import render_url
        from trailgrep.sinks.tmpl_expr import Scope
        return render_url(template, Scope(dict(scope), trusted=_TRUSTED), None)
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- provenance

_CODE = re.compile(r"\{\{(.*?)\}\}|\{%(.*?)%\}", re.S)
_STRING = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'")
_QUOTED_NAME = re.compile(r"`([^`]+)`")
_NAMES = (re.compile(r"[A-Za-z_@][A-Za-z0-9_@]*(?:\.[A-Za-z0-9_@]+)*"),
          re.compile(r"[A-Za-z_@][A-Za-z0-9_@-]*(?:\.[A-Za-z0-9_@-]+)*"))
_WORDS = frozenset(("if", "else", "elif", "endif", "for", "in", "endfor", "and", "or", "not",
                    "is", "true", "false", "null", "none"))


def template_names(template: Any) -> List[str]:
    """Every name a template may read: each word or dotted path inside its `{{ }}` and
    `{% %}` parts, outside quoted text. It errs towards more names (a filter name counts
    too), never fewer, because it decides what a caller with hidden fields may be shown."""
    if not isinstance(template, str) or "{" not in template:
        return []
    found: List[str] = []
    for match in _CODE.finditer(template):
        code = match.group(1) or match.group(2) or ""
        names = _QUOTED_NAME.findall(code)
        code = _STRING.sub(" ", _QUOTED_NAME.sub(" ", code))
        for pattern in _NAMES:
            names.extend(pattern.findall(code))
        for name in names:
            name = name.strip(".-")
            if name and name.lower() not in _WORDS and name not in found:
                found.append(name)
    return found


def _samples_made(rule: Rule, returned: bool) -> Dict[str, Any]:
    """How the sample events of a detection of this rule relate to the stored events:
    the `samples` entry of `provenance`. `returned`: the samples are the events the
    rule's own query returned, after its stages."""
    if getattr(rule, "is_correlation", False):
        # Summaries of other detections, with the titles and group values those were
        # given: text made from events, at no path of any stored event.
        return {"stored": False}
    if not returned:
        return {"stored": True}
    changes = sample_changes(getattr(rule, "parsed", None))
    if changes is None:
        return {"stored": True}
    return dict(changes, stored=False)


def named_indexes(rule: Any, rules: Any = None, _inside: Tuple[str, ...] = ()) -> List[str]:
    """Every index a rule names, as it names them: the `_index` patterns of its query
    and of every query inside it (a subquery, a `let`), and `*` for a query that names
    none, because that one reads every index. A correlation rule reads no events: it
    names what its member rules name (`rules`: the rules by id).

    This is what a detection is held to when what was read does not say where its events
    came from, so it never errs towards fewer: a rule whose query did not parse, a
    member that is not among `rules` and a correlation rule without `rules` name `*`."""
    found: List[str] = []

    def add(name: Any) -> None:
        if isinstance(name, str) and name and name not in found:
            found.append(name)

    if getattr(rule, "is_correlation", False):
        members = list(dict.fromkeys(getattr(rule, "members", None) or ()))
        if not members or rules is None:
            add(EVERY_INDEX)
        for member in members if rules is not None else ():
            other = rules.get(member) if member not in _inside else None
            if other is None:
                add(EVERY_INDEX)        # not known here, or a rule that is its own member
                continue
            for name in named_indexes(other, rules, _inside + (member,)):
                add(name)
        return found
    parsed = getattr(rule, "parsed", None)
    if parsed is None:
        add(EVERY_INDEX)
    for name in _query_indexes(parsed, own=True):
        add(name)
    return found


def _query_indexes(parsed: Any, own: bool) -> List[str]:
    """The index patterns of every query inside a parsed query, and with `own` of the
    query itself: `*` for each one that names none."""
    found: List[str] = []
    for node in walk(parsed) if parsed is not None else ():
        if not isinstance(node, ast.Query) or (node is parsed and not own):
            continue
        names = [name for name in node.indexes or () if isinstance(name, str) and name]
        for name in names or [EVERY_INDEX]:
            if name not in found:
                found.append(name)
    return found


def inner_indexes(rule: Any) -> List[str]:
    """What the queries inside a rule's query name (a subquery, a `let`), as
    `named_indexes` gives it: the result of a search lists the indexes of the query
    itself (`meta["indexes"]`) and not these. Empty for a query without one."""
    return _query_indexes(getattr(rule, "parsed", None), own=False)


def _remade(rule: Rule, key: Sequence[str], records: Sequence[Dict[str, Any]],
            samples: Sequence[Dict[str, Any]], moment: float) -> bool:
    """True when the rule's stages, run over the sample events alone, give the rows
    `records` of this group again. The rows, and the count and the text made from them,
    then say nothing that the samples do not: ten events never come back from five."""
    from trailgrep.query.stages import run_stages
    try:
        made = run_stages(copy.deepcopy(list(samples)), rule.parsed.stages, None, moment)
        again = [rows for name, rows in group_records(made.records(), rule.group_by)
                 if tuple(name) == tuple(key)]
        return len(again) == 1 and _rows_text(again[0]) == _rows_text(records)
    except Exception:  # noqa: BLE001 - rows that cannot be made again prove nothing
        return False


def _rows_text(rows: Iterable[Dict[str, Any]]) -> str:
    return json.dumps(list(rows), sort_keys=True, default=str)


def events_made(rule: Rule, key: Sequence[str], records: Sequence[Dict[str, Any]],
                samples: Sequence[Dict[str, Any]], total: int, is_table: bool,
                moment: float) -> Dict[str, Any]:
    """What a detection can say about every event it was made from, the ones it kept as
    samples and the ones it only counted: the `events` entry of `provenance`. A reader
    whose role hides rows is shown the detection only when none of those events is a
    hidden row (`trailgrep.server.visibility`).

    all     True when the detection is made from its samples alone. For an event rule:
            every record of the group is one of the samples and the count is their
            number. For a table rule: the rule's stages, run over the samples alone at
            `moment`, give the rows of the group again (`_remade`); a count that the
            samples do not add up to is not taken on trust. Never for a first-seen
            rule: it fires on what no earlier event held, and those events are not
            kept.
    where, same
            what holds for each of those events (`trailgrep.query.provenance.event_facts`):
            the parts of the rule's filter each of them passed, and the group fields
            whose group value is the field's own value in each of them.

    `{"all": False}` alone when nothing can be said: a correlation rule, a rule that
    reads rows through another query, a rule without a parsed query."""
    if getattr(rule, "is_correlation", False):
        return {"all": False}
    facts = event_facts(getattr(rule, "parsed", None), rule.group_by, is_table)
    if not facts:
        return {"all": False}
    whole = False
    if getattr(rule, "is_new_value", False) or not samples or not records:
        pass
    elif not is_table:
        whole = int(total) == len(samples) and all(
            any(record is sample or record == sample for sample in samples)
            for record in records)
    else:
        whole = _remade(rule, key, records, samples, moment)
    return dict(facts, all=bool(whole))


def provenance(rule: Rule, samples: Sequence[Dict[str, Any]] = (),
               indexes: Optional[Sequence[str]] = (), returned: bool = False,
               named: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Where a detection of this rule comes from, kept on the detection so that it can be
    judged later against a reader's data scope (see `trailgrep.server.visibility`):

    indexes   every index its events came from. An alert is shown only to a reader of
              all of them, so the list is never made from the sample events: they are
              the five newest events of the group, and say nothing of the others.
              `indexes` is what the read says (the indexes a search went over, the
              index of every event that was counted). Where the read does not say it
              (nothing is given), the list is `named`: every index the rule names, the
              names the caller resolved or else the patterns as the rule writes them
              (`named_indexes`). The index of each sample is in the list either way.
    indexes_from
              `read` or `rule`: which of the two the list is (`INDEXES_READ`,
              `INDEXES_RULE`). A detection without it was made before this was
              recorded; the detect service gives such records the indexes of their
              rule when it starts.
    title, runbook, fields[n], group[name]
              the event fields that text was made from. A column of the rule's result
              table stands for the fields it was computed from.
    samples   how the sample events relate to the stored events. A reader's masked
              fields are paths in the stored event and a restriction filter reads its
              fields, so both can be applied only to what is still as it was stored.
              `{"stored": True}`: the samples are stored events, as they were read.
              `{"stored": False, "changed": [...], "made": {...}}`: they are the events
              the rule's query returned, and its stages changed them: the names they
              wrote, renamed away or dropped, and what each column that is left was
              made from (`trailgrep.query.provenance.sample_changes`).
              `{"stored": False}`: they are not stored events and it cannot be said
              what they hold (a join, a lookup of every column, a correlation rule).
    events    what holds for every event the detection was made from: `events_made`,
              added by `build_detection`, which knows the rows and the count.

    `returned`: the samples are the events the rule's own query returned (a rule that
    returns events and is run as a search), not events read from the index beside it.
    """
    sources = column_sources(getattr(rule, "parsed", None))
    names = [rule.entity] if rule.is_correlation and rule.entity else list(rule.group_by)
    if getattr(rule, "is_new_value", False):
        # What a first-seen rule adds to a row is made from the values of its fields:
        # a reader who may not see one of them is not shown what was known before.
        made = sources.of_all(rule.group_by)
        for column in NEW_VALUE_COLUMNS:
            sources.columns[column] = made

    def made_from(template: Any) -> List[str]:
        out: set = set()
        for name in template_names(template):
            head, _, rest = name.partition(".")
            if head == "group":
                for item in ([rest] if rest else names):
                    out |= sources.of(item)
            elif head not in _TRUSTED:
                out |= sources.of(name)
                if name.replace("`", "") not in sources.columns:
                    # Not a column of the result: the name is looked up in the newest
                    # sample event too (`template_scope`), and an event that keeps its
                    # fields as dotted keys has it also when a column lies above it.
                    out.add(name.replace("`", ""))
        return sorted(out)

    seen = [str(sample["_index"]) for sample in samples
            if isinstance(sample, dict) and isinstance(sample.get("_index"), str)]
    said = [str(name) for name in indexes or () if isinstance(name, str) and name]
    if said:
        how = INDEXES_READ
        seen.extend(said)
    else:
        # What was read does not say where the events came from. The samples are a few
        # of them, so their indexes are a part of the answer at most: the detection
        # names every index its rule names, and is shown to nobody who reads fewer.
        how = INDEXES_RULE
        seen.extend(str(name) for name in
                    (named if named else named_indexes(rule)) if isinstance(name, str))
    alert = rule.alert or {}
    return {"indexes": sorted(set(seen)),
            "indexes_from": how,
            "title": made_from(alert.get("title")),
            "runbook": made_from(alert.get("runbook")),
            "fields": [sorted(set(made_from(item.get("label")) + made_from(item.get("value"))))
                       for item in alert.get("fields") or [] if isinstance(item, dict)],
            "group": {name: sorted(sources.of(name)) for name in names},
            "samples": _samples_made(rule, returned)}


def template_scope(rule: Rule, first: Dict[str, Any], sample: Optional[Dict[str, Any]],
                   count: int, group: Dict[str, str], window_start: float,
                   window_end: float) -> Dict[str, Any]:
    """Names a title or field template can use: the first matching row or event (a row's
    columns win over the newest sample event's fields), then what the rule supplies."""
    scope: Dict[str, Any] = {}
    if isinstance(sample, dict):
        scope.update(sample)
    if isinstance(first, dict) and first is not sample:
        scope.update(first)
    scope.update({
        "rule": {"id": rule.id, "name": rule.name, "severity": rule.severity,
                 "description": rule.description, "tags": list(rule.tags)},
        "count": count,
        "window": format_span(rule.within or rule.window) if rule.is_correlation
        else rule.window_text,
        "severity": rule.severity,
        "status": rule.status,
        "group": dict(group),
        "window_start": iso(window_start),
        "window_end": iso(window_end),
    })
    return scope


def count_column(rule: Rule) -> str:
    """The column of a rule's result table that counts events: the alias of the first
    plain `count()` in its `stats` stage, else `count`."""
    parsed = getattr(rule, "parsed", None)
    for stage in getattr(parsed, "stages", None) or ():
        for agg in getattr(stage, "aggs", None) or ():
            if str(getattr(agg, "func", "")).lower() == "count" \
                    and getattr(agg, "field", None) is None \
                    and getattr(agg, "expr", None) is None and getattr(agg, "alias", None):
                return str(agg.alias)
    return "count"


def _count_of(rule: Rule, records: Sequence[Dict[str, Any]], is_table: bool) -> int:
    """How many things matched: the events of the group, or for a table the sum of its
    counting column when every row has one, else the number of rows."""
    if is_table and records:
        column = count_column(rule)
        values = [record.get(column) for record in records]
        if all(isinstance(value, int) and not isinstance(value, bool) for value in values):
            return int(sum(values))
    return len(records)


def build_detection(rule: Rule, key: Sequence[str], records: Sequence[Dict[str, Any]],
                    samples: Sequence[Dict[str, Any]], window_end: float, now: float,
                    mode: str, is_table: bool, count: Optional[int] = None,
                    window: Optional[float] = None,
                    indexes: Optional[Sequence[str]] = (),
                    named: Optional[Sequence[str]] = None) -> Detection:
    """One detection for one group of result records.

    `records` are the rows or events of the group, first match first; `samples` the
    newest matching events, newest first (at most five are kept). `window_end` is the
    evaluation time the window belongs to; `now` is when the detection is made.

    `indexes` is every index the events came from, as what was read says it. This is
    the one place where an outcome becomes a detection, and so the one place where its
    indexes are written: whatever made the outcome and gives nothing here gets a
    detection that names every index of its rule (`named`, see `provenance`), never
    one that names the indexes of its samples alone.
    """
    span = float(window if window is not None else rule.window)
    window_start = float(window_end) - span
    names = [rule.entity] if rule.is_correlation and rule.entity else list(rule.group_by)
    group = dict(zip(names, key))
    samples = list(samples)[:MAX_SAMPLES]
    first = records[0] if records else {}
    total = _count_of(rule, records, is_table) if count is None else int(count)
    scope = template_scope(rule, first, samples[0] if samples else None, total, group,
                           window_start, window_end)
    alert = rule.alert or {}
    title = render_template(alert.get("title"), scope).strip() if alert.get("title") else ""
    # The events of a table are read from the index beside it; the events a query
    # returns are its own result, changed by whatever stages it has.
    origin = provenance(rule, samples, indexes, returned=not is_table, named=named)
    origin["events"] = events_made(rule, key, records, samples, total, is_table,
                                   window_end)
    fields = []
    field_sources = []
    made = iter(origin.pop("fields"))
    for item in alert.get("fields") or []:
        if not isinstance(item, dict):
            continue
        uses = next(made, [])
        label = render_template(item.get("label", ""), scope)
        value = render_template(item.get("value", ""), scope)
        if label.strip() or value.strip():
            fields.append({"label": label, "value": value})
            field_sources.append(uses)
    origin["fields"] = field_sources      # one entry per kept field, in the same order
    newest_event = None
    newest_ingest = None
    for sample in samples:
        moment = epoch(sample.get("_time"))
        if moment is not None and (newest_event is None or moment > newest_event):
            newest_event = moment
        ingested = epoch(sample.get("_ingest_time"))
        if ingested is not None and (newest_ingest is None or ingested > newest_ingest):
            newest_ingest = ingested
    record = Detection({
        "_time": iso(now),
        "_type": "trailgrep:detection",
        "detection_id": detection_id(rule.id, key, window_end),
        "rule_id": rule.id,
        "rule_name": rule.name,
        "severity": rule.severity,
        "status": rule.status,
        "tags": list(rule.tags),
        "group": group,
        "window_start": iso(window_start),
        "window_end": iso(window_end),
        "count": total,
        "title": title or rule.name,
        "fields": fields,
        "samples": samples,
        "provenance": origin,
        "mode": mode,
        "latency_ms": None if newest_ingest is None
        else max(0, int(round((float(now) - newest_ingest) * 1000))),
        "suppressed": False,
        "dedup_key": dedup_key(rule.id, key),
        "event_time": iso(newest_event if newest_event is not None else window_end),
    })
    runbook = _render_link(alert.get("runbook"), scope)
    if runbook:
        record["runbook"] = runbook
    if rule.sinks:
        record["sinks"] = list(rule.sinks)
    return record
