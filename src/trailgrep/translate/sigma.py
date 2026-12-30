"""Sigma rules to Trailgrep rule files.

    result = convert_sigma(yaml_text)            # one rule, or a multi-document YAML
    result.rules       # [SigmaRule]: .rule (dict in the rule file format), .notes, .to_yaml()
    result.refusals    # [SigmaRefusal]: .title, .sigma_id, .reasons

A rule is converted only when the query means exactly what the Sigma rule means, apart
from the approximations written in its notes. Otherwise it is refused with the reason.
Written by hand against the Sigma specification 2.1 (rules, modifiers appendix and
correlation rules); pySigma is not used.

What a converted rule looks like: `origin: sigma`, `license` copied from the rule or
`DRL-1.1`, `status: staging`, and `severity`, `tags`, `false_positives`, `references` and
`author` carried over. See docs/site/detections/sigma.md for the table of what is
supported.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import yaml

from ..core import yamlnumber
from ..query import ast
from ..query.parser import parse
from . import build
from .build import Cond
from .pipelines import Pipeline, resolve
from .result import TranslateError, Unsupported
from .sigma_detect import Aggregation, Detection

__all__ = ["convert_sigma", "convert_sigma_files", "convert_sigma_archive", "SigmaRule",
           "SigmaRefusal", "SigmaConversion", "load_documents", "dump_rule", "DEFAULT_LICENSE"]

DEFAULT_LICENSE = "DRL-1.1"
MAX_ARCHIVE_FILES = 20000
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_WINDOW_SECONDS = 30 * 86400

_SEVERITY = {"informational": "info", "info": "info", "low": "low", "medium": "medium",
             "high": "high", "critical": "critical"}
_PAUSED_STATUS = ("deprecated", "unsupported")
_SLUG = re.compile(r"[^a-z0-9]+")
_TECHNIQUE = re.compile(r"t[0-9]{4}(\.[0-9]{3})?\Z")
_TACTIC = re.compile(r"[a-z][a-z_-]+\Z")
_TIMESPAN = re.compile(r"\s*([0-9]+)\s*([smhdwM])\s*\Z")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "M": 30 * 86400}
_COUNT_OPS = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "==", "neq": "!="}
_AGGREGATE_TYPES = {
    "event_count": ("count", "event_count"), "value_count": ("dc", "value_count"),
    "value_sum": ("sum", "value_sum"), "value_avg": ("avg", "value_avg"),
}
_TEMPORAL_TYPES = ("temporal", "temporal_ordered")
MISSING_GROUP_NOTE = ("An event with no value in a group-by field is left out of the count, "
                      "and a group with no matching event produces no row, so a condition "
                      "can never fire on a count of zero.")
ORPHAN_NOTE = ("A correlation rule that reads this rule was refused, so this rule is "
               "imported on its own. In Sigma it may exist only to be counted by that "
               "correlation; review it before you make it active.")
MONTH_NOTE = "A month in the time span is taken as 30 days."


class SigmaRule(object):
    """One converted rule with what was approximated."""

    def __init__(self, rule: Dict[str, Any], notes: Sequence[str], title: str,
                 sigma_id: Optional[str], source: Optional[str] = None):
        self.rule = rule
        self.notes = list(notes)
        self.title = title
        self.sigma_id = sigma_id
        self.source = source

    def to_yaml(self) -> str:
        """The rule file: a comment header with the notes, then the rule."""
        lines = ["# Converted from a Sigma rule by Trailgrep. Review it before promoting it "
                 "from staging."]
        if self.sigma_id:
            lines.append("# Sigma id: %s" % self.sigma_id)
        if self.notes:
            lines.append("# Notes:")
            for note in self.notes:
                lines.append("# - " + " ".join(note.split()))
        return "\n".join(lines) + "\n" + dump_rule(self.rule)

    def to_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "notes": list(self.notes), "title": self.title,
                "sigma_id": self.sigma_id, "file": self.source}


class SigmaRefusal(object):
    """A rule that was not converted, and why."""

    def __init__(self, title: str, sigma_id: Optional[str], reasons: Sequence[str],
                 source: Optional[str] = None):
        self.title = title
        self.sigma_id = sigma_id
        self.reasons = list(reasons)
        self.source = source

    def to_dict(self) -> Dict[str, Any]:
        return {"title": self.title, "id": self.sigma_id, "reasons": list(self.reasons),
                "file": self.source}


class SigmaConversion(object):
    def __init__(self) -> None:
        self.rules: List[SigmaRule] = []
        self.refusals: List[SigmaRefusal] = []

    def to_dict(self) -> Dict[str, Any]:
        return {"rules": [rule.to_dict() for rule in self.rules],
                "refused": [refusal.to_dict() for refusal in self.refusals]}


# --------------------------------------------------------------------------- YAML


class _Dumper(yaml.SafeDumper):
    pass


def _represent_str(dumper: yaml.SafeDumper, value: str) -> Any:
    if "\n" in value:
        return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", value)


_Dumper.add_representer(str, _represent_str)


def dump_rule(rule: Dict[str, Any]) -> str:
    """A rule as YAML, keys in the order given and multi-line text as a block."""
    return yaml.dump(rule, Dumper=_Dumper, sort_keys=False, allow_unicode=True,
                     default_flow_style=False, width=100)


def load_documents(text: str) -> List[Any]:
    """Every YAML document in `text`. Raises TranslateError when it is not YAML."""
    try:
        return [doc for doc in yamlnumber.safe_load_all(text) if doc is not None]
    except yaml.YAMLError as err:
        raise TranslateError("the text is not valid YAML: %s" % " ".join(str(err).split()))
    except RecursionError:
        raise TranslateError("the YAML is nested too deeply")


# --------------------------------------------------------------------------- small conversions


def _slug(text: str) -> str:
    return _SLUG.sub("-", text.lower()).strip("-")[:80].strip("-")


def rule_id(title: str, sigma_id: Optional[str], taken: Optional[Dict[str, int]] = None) -> str:
    """`sigma.<title as a slug>-<first 8 characters of the Sigma id>`; unique in `taken`."""
    base = "sigma." + (_slug(title) or "rule")
    if sigma_id:
        short = _SLUG.sub("", sigma_id.lower())[:8]
        if short:
            base = "%s-%s" % (base, short)
    if taken is None:
        return base
    count = taken.get(base, 0) + 1
    taken[base] = count
    return base if count == 1 else "%s-%d" % (base, count)


def convert_tags(tags: Any, notes: List[str]) -> List[str]:
    out: List[str] = []
    for raw in tags if isinstance(tags, list) else []:
        tag = str(raw).strip().lower().replace(" ", "_")
        if tag.startswith("attack."):
            rest = tag[len("attack."):]
            if _TECHNIQUE.match(rest):
                pass
            elif _TACTIC.match(rest):
                tag = "attack." + rest.replace("_", "-")
            else:
                # Groups, software and data sources are not techniques or tactics.
                tag = "mitre." + rest
                note = ("ATT&CK tags that are not a technique or a tactic are kept under "
                        "`mitre.` (for example `mitre.g0016`).")
                if note not in notes:
                    notes.append(note)
        if tag and tag not in out:
            out.append(tag)
    return out


def duration(value: Any, what: str) -> Tuple[str, int]:
    """A Sigma time span as (`<n><s|m|h|d>`, seconds)."""
    match = _TIMESPAN.match(str(value))
    if not match:
        raise Unsupported("the %s `%s` is not a time span such as 30s, 15m, 1h or 7d"
                          % (what, value))
    number, unit = int(match.group(1)), match.group(2)
    seconds = number * _UNIT_SECONDS[unit]
    if seconds <= 0:
        raise Unsupported("the %s must be longer than zero" % what)
    if seconds > MAX_WINDOW_SECONDS:
        raise Unsupported("the %s `%s` is longer than 30 days, the longest window a Trailgrep "
                          "rule can have" % (what, value))
    if unit in "smhd":
        return "%d%s" % (number, unit), seconds
    return "%dd" % (seconds // 86400), seconds


def _span_notes(value: Any, notes: List[str]) -> None:
    if str(value).strip().endswith("M") and MONTH_NOTE not in notes:
        notes.append(MONTH_NOTE)


def every_for(seconds: int) -> str:
    """How often to evaluate a rule with this window."""
    if seconds < 60:
        return "%ds" % seconds
    if seconds <= 15 * 60:
        return "1m"
    if seconds <= 3600:
        return "5m"
    if seconds <= 6 * 3600:
        return "15m"
    return "1h"


def _strings(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def _type_nodes(pipeline: Pipeline) -> List[Any]:
    terms = [ast.Term("_type", "=", ast.Value(name)) for name in pipeline.source_types]
    return [build.or_nodes(terms)] if terms else []


def _type_cond(pipeline: Pipeline) -> Cond:
    if not pipeline.source_types:
        return build.TRUE
    node = _type_nodes(pipeline)[0]
    column = ast.Col("_type")
    if len(pipeline.source_types) == 1:
        expr: Any = ast.Binary("==", column, ast.Lit(pipeline.source_types[0]))
    else:
        expr = ast.Call("in", (column,) + tuple(ast.Lit(n) for n in pipeline.source_types))
    return build.raw(node, expr)


def _meta(doc: Dict[str, Any], rule: Dict[str, Any], notes: List[str],
          default_severity: Optional[str] = None) -> None:
    """Fill the descriptive keys shared by query rules and correlation rules."""
    description = str(doc.get("description") or "").strip()
    if doc.get("id"):
        description = (description + "\n\n" if description else "") + \
            "Converted from Sigma rule %s." % doc.get("id")
    if description:
        rule["description"] = description
    level = str(doc.get("level") or "").strip().lower()
    if level in _SEVERITY:
        rule["severity"] = _SEVERITY[level]
    else:
        rule["severity"] = default_severity or "medium"
        notes.append("The rule has no `level`%s; severity is set to %s." % (
            "" if not level else " that Trailgrep knows (%s)" % level, rule["severity"]))
    status = str(doc.get("status") or "").strip().lower()
    if status in _PAUSED_STATUS:
        rule["status"] = "paused"
        notes.append("The Sigma status is `%s`, so the rule is imported paused." % status)
    else:
        rule["status"] = "staging"


def _tail(doc: Dict[str, Any], rule: Dict[str, Any], notes: List[str]) -> None:
    tags = convert_tags(doc.get("tags"), notes)
    if tags:
        rule["tags"] = tags
    references = _strings(doc.get("references"))
    if references:
        rule["references"] = references
    author = doc.get("author")
    if author:
        rule["author"] = ", ".join(_strings(author))
    rule["license"] = str(doc.get("license") or DEFAULT_LICENSE)
    rule["origin"] = "sigma"
    false_positives = _strings(doc.get("falsepositives"))
    if false_positives:
        rule["false_positives"] = false_positives


# --------------------------------------------------------------------------- one detection rule


class _Compiled(object):
    """A detection rule read far enough to be used alone or inside a correlation."""

    def __init__(self, doc: Dict[str, Any], pipeline: Pipeline, detection: Detection,
                 cond: Cond, aggregation: Optional[Aggregation]):
        self.doc = doc
        self.pipeline = pipeline
        self.detection = detection
        self.cond = cond
        self.aggregation = aggregation


def _compile(doc: Dict[str, Any], options: Dict[str, Any]) -> _Compiled:
    if "detection" not in doc:
        raise Unsupported("the rule has no `detection` section")
    pipeline = resolve(doc.get("logsource"), options.get("source_type"), options.get("index"))
    detection = Detection(doc["detection"], pipeline, bool(options.get("case_sensitive")))
    cond, aggregation = detection.condition()
    return _Compiled(doc, pipeline, detection, cond, aggregation)


def _aggregation_stages(aggregation: Aggregation) -> Tuple[List[Any], List[str], str]:
    if aggregation.func == "count" and aggregation.field is None:
        agg = ast.Agg("count", None, None, "count")
    elif aggregation.func == "count":
        # Sigma's old `count(field)` counts the distinct values of the field.
        agg = ast.Agg("dc", aggregation.field, None, "distinct_count")
    else:
        agg = ast.Agg(aggregation.func, aggregation.field, None, aggregation.func + "_value")
    by = (aggregation.group,) if aggregation.group else ()
    check = ast.Where(ast.Binary(aggregation.op, ast.Col(agg.alias), ast.Lit(aggregation.number)))
    return [ast.Stats((agg,), by), check], list(by), agg.alias


def _query_rule(compiled: _Compiled, options: Dict[str, Any], rule_id_: str,
                group_by: Sequence[str] = ()) -> Tuple[Dict[str, Any], List[str]]:
    doc = compiled.doc
    notes: List[str] = list(compiled.pipeline.notes)
    if options.get("case_sensitive"):
        notes.append("Converted with case-sensitive matching: values match only in the "
                     "spelling the rule uses. Sigma itself ignores case.")
    stages: List[Any] = []
    groups = list(group_by)
    seconds = 300
    window = "5m"
    if compiled.detection.timeframe is not None:
        window, seconds = duration(compiled.detection.timeframe, "timeframe")
        _span_notes(compiled.detection.timeframe, notes)
    if compiled.aggregation is not None:
        stages, by, _alias = _aggregation_stages(compiled.aggregation)
        groups = by + [name for name in groups if name not in by]
        notes.append("The aggregation in the condition is the deprecated Sigma 1 form; it "
                     "was converted to `stats` and `where`.")
        if by:
            notes.append(MISSING_GROUP_NOTE)
    query = build.finish(compiled.cond, _type_nodes(compiled.pipeline), stages,
                         (compiled.pipeline.index,) if compiled.pipeline.index else (), notes)
    text = build.render(query)
    parse(text)
    rule: Dict[str, Any] = {"id": rule_id_, "name": _rule_name(doc)}
    _meta(doc, rule, notes)
    rule["query"] = text + "\n" if "\n" in text else text
    rule["window"] = window
    rule["every"] = every_for(seconds)
    if groups:
        rule["group_by"] = groups
    _tail(doc, rule, notes)
    fields = []
    if not stages:
        for name in _strings(doc.get("fields")):
            try:
                path = compiled.pipeline.field(name)
            except Unsupported:
                continue
            fields.append({"label": name, "value": "{{ %s }}" % path})
    if fields:
        rule["alert"] = {"fields": fields}
    return rule, notes


# --------------------------------------------------------------------------- a batch of documents


class _Plan(object):
    """A correlation rule read far enough to know what it needs from its members."""

    def __init__(self, kind: str, sigma_type: str, members: List[Tuple[str, Dict[str, Any]]],
                 groups: List[str], within: str, seconds: int, condition: Dict[str, Any],
                 generate: bool):
        self.kind = kind  # "aggregate" or "temporal"
        self.sigma_type = sigma_type
        self.members = members
        self.groups = groups
        self.within = within
        self.seconds = seconds
        self.condition = condition
        self.generate = generate
        self.notes: List[str] = []


def _title(doc: Any) -> str:
    if isinstance(doc, dict):
        return str(doc.get("title") or doc.get("name") or "(no title)").strip()
    return "(not a rule)"


def _rule_name(doc: Any) -> str:
    """The title as a rule name: one line of at most 128 characters."""
    name = " ".join(_title(doc).split())
    return name if len(name) <= 128 else name[:125].rstrip() + "..."


def _sigma_id(doc: Any) -> Optional[str]:
    return str(doc.get("id")) if isinstance(doc, dict) and doc.get("id") else None


class _Batch(object):
    def __init__(self, documents: Sequence[Tuple[Any, Optional[str]]], options: Dict[str, Any]):
        self.documents = list(documents)
        self.options = options
        self.result = SigmaConversion()
        self.taken: Dict[str, int] = {}
        self.ids: Dict[int, str] = {}
        self.detections: List[Tuple[Dict[str, Any], Optional[str]]] = []
        self.correlations: List[Tuple[Dict[str, Any], Optional[str]]] = []
        self.by_ref: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        self._compiled: Dict[int, Any] = {}
        self.emitted: Dict[int, Tuple[str, List[str]]] = {}
        self.converted: Dict[int, SigmaRule] = {}
        self.failed: Dict[int, str] = {}

    # -- helpers -------------------------------------------------------------------

    def _refuse(self, doc: Any, source: Optional[str], reason: str) -> None:
        self.result.refusals.append(SigmaRefusal(_title(doc), _sigma_id(doc), [reason], source))
        if isinstance(doc, dict):
            self.failed[id(doc)] = reason

    def _classify(self) -> None:
        for doc, source in self.documents:
            if not isinstance(doc, dict):
                self._refuse(doc, source, "the document is not a YAML mapping")
                continue
            if "action" in doc and "detection" not in doc and "correlation" not in doc:
                self._refuse(doc, source, "rule collections (`action: %s`) are not supported; "
                             "write each rule as its own document" % doc.get("action"))
                continue
            if "filter" in doc and "detection" not in doc:
                self._refuse(doc, source, "Sigma filters are not supported; add the exclusion "
                             "to the rule's own condition")
                continue
            if "correlation" in doc:
                kind = "correlation"
            elif "detection" in doc:
                kind = "detection"
            else:
                self._refuse(doc, source, "the document has neither a `detection` nor a "
                             "`correlation` section, so it is not a Sigma rule")
                continue
            if not doc.get("title"):
                self._refuse(doc, source, "the rule has no `title`")
                continue
            self.ids[id(doc)] = rule_id(_title(doc), _sigma_id(doc), self.taken)
            (self.correlations if kind == "correlation" else self.detections).append((doc, source))
            for key in ("id", "name"):
                if doc.get(key):
                    self.by_ref.setdefault(str(doc[key]), (kind, doc))

    def _compile(self, doc: Dict[str, Any]) -> _Compiled:
        cached = self._compiled.get(id(doc))
        if cached is None:
            try:
                cached = _compile(doc, self.options)
            except Unsupported as err:
                cached = err
            self._compiled[id(doc)] = cached
        if isinstance(cached, Unsupported):
            raise cached
        return cached

    def _plan(self, doc: Dict[str, Any]) -> _Plan:
        corr = doc.get("correlation")
        if not isinstance(corr, dict):
            raise Unsupported("`correlation` must be a mapping")
        sigma_type = str(corr.get("type") or "").strip().lower()
        if sigma_type in _AGGREGATE_TYPES:
            kind = "aggregate"
        elif sigma_type in _TEMPORAL_TYPES:
            kind = "temporal"
        elif sigma_type == "value_percentile":
            raise Unsupported("the correlation type `value_percentile` is not supported")
        else:
            raise Unsupported("the correlation type `%s` is not known" % sigma_type)
        references = _strings(corr.get("rules"))
        if not references:
            raise Unsupported("the correlation names no `rules`")
        members = []
        for reference in references:
            target = self.by_ref.get(reference)
            if target is None:
                raise Unsupported(
                    "the correlation refers to the rule `%s`, which is not in this import"
                    % reference, "Import the rules it refers to in the same file or archive.")
            if kind == "aggregate" and target[0] != "detection":
                raise Unsupported("the correlation counts the results of another correlation "
                                  "rule (`%s`), which is not supported" % reference)
            members.append(target)
        if corr.get("aliases"):
            raise Unsupported("field name `aliases` are not supported: a Trailgrep rule groups on "
                              "one field name")
        if corr.get("timespan") is None:
            raise Unsupported("the correlation has no `timespan`")
        within, seconds = duration(corr.get("timespan"), "timespan")
        groups = _strings(corr.get("group-by"))
        if kind == "temporal" and len(groups) != 1:
            raise Unsupported(
                "a Trailgrep correlation rule matches on one entity field; this rule groups by "
                "%s" % (", ".join(groups) if groups else "none"))
        condition = corr.get("condition")
        if condition is None:
            condition = {}
        if not isinstance(condition, dict):
            raise Unsupported("the correlation `condition` must be a mapping such as `gte: 10`")
        plan = _Plan(kind, sigma_type, members, groups, within, seconds, condition,
                     bool(doc.get("generate") or corr.get("generate")))
        _span_notes(corr.get("timespan"), plan.notes)
        return plan

    # -- emitting --------------------------------------------------------------------

    def _emit_detection(self, doc: Dict[str, Any], source: Optional[str],
                        entity_names: Sequence[str]) -> None:
        try:
            compiled = self._compile(doc)
            group_by: List[str] = []
            for name in entity_names:
                path = compiled.pipeline.field(name)
                if path not in group_by:
                    group_by.append(path)
            if group_by and compiled.aggregation is not None and \
                    [compiled.aggregation.group] != group_by:
                raise Unsupported("a correlation groups this rule by %s, but its own "
                                  "aggregation does not" % ", ".join(group_by))
            rule, notes = _query_rule(compiled, self.options, self.ids[id(doc)], group_by)
            if group_by:
                notes.append("`group_by` is %s because a correlation rule in the same import "
                             "matches its members on that field." % ", ".join(group_by))
        except Unsupported as err:
            self._refuse(doc, source, str(err))
            return
        converted = SigmaRule(rule, notes, _title(doc), _sigma_id(doc), source)
        self.result.rules.append(converted)
        self.converted[id(doc)] = converted
        self.emitted[id(doc)] = (rule["id"], list(rule.get("group_by") or []))

    def _orphans(self, needs_entity: Dict[int, List[str]]) -> None:
        """Rules read by a refused correlation are imported on their own, with a note."""
        orphaned: List[int] = []
        for doc, _source in self.correlations:
            corr = doc.get("correlation")
            if id(doc) not in self.failed or not isinstance(corr, dict):
                continue
            for reference in _strings(corr.get("rules")):
                target = self.by_ref.get(reference)
                if target is not None and target[0] == "detection":
                    orphaned.append(id(target[1]))
        for doc, source in self.detections:
            if id(doc) not in orphaned:
                continue
            if id(doc) not in self.emitted and id(doc) not in self.failed:
                self._emit_detection(doc, source, needs_entity.get(id(doc), ()))
            converted = self.converted.get(id(doc))
            if converted is not None and ORPHAN_NOTE not in converted.notes:
                converted.notes.append(ORPHAN_NOTE)

    def _aggregate(self, doc: Dict[str, Any], plan: _Plan,
                   entity_names: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
        notes: List[str] = list(plan.notes)
        members = []
        for _kind, member in plan.members:
            try:
                compiled = self._compile(member)
            except Unsupported as err:
                raise Unsupported("the rule it refers to, `%s`, cannot be converted: %s"
                                  % (_title(member), err))
            if compiled.aggregation is not None:
                raise Unsupported("the rule it refers to, `%s`, has an aggregation of its own"
                                  % _title(member))
            members.append(compiled)
            for note in compiled.pipeline.notes:
                if note not in notes:
                    notes.append(note)

        def mapped(name: str) -> str:
            paths = []
            for compiled in members:
                path = compiled.pipeline.field(name)
                if path not in paths:
                    paths.append(path)
            if len(paths) != 1:
                raise Unsupported("the field `%s` is named differently in the rules this "
                                  "correlation refers to (%s)" % (name, ", ".join(paths)))
            return paths[0]

        by = []
        for name in plan.groups:
            path = mapped(name)
            if path not in by:
                by.append(path)
        for name in entity_names:
            if mapped(name) not in by:
                raise Unsupported("another correlation matches this one on `%s`, which is not "
                                  "in its `group-by`" % name)
        func, alias = _AGGREGATE_TYPES[plan.sigma_type]
        field: Optional[str] = None
        extra: Tuple[str, ...] = ()
        if plan.sigma_type != "event_count":
            names = _strings(plan.condition.get("field"))
            if not names:
                raise Unsupported("a `%s` correlation needs `field` in its condition"
                                  % plan.sigma_type)
            if len(names) > 1 and func != "dc":
                raise Unsupported("`%s` takes one field" % plan.sigma_type)
            field, extra = mapped(names[0]), tuple(mapped(name) for name in names[1:])
        checks = []
        for key, value in plan.condition.items():
            if key == "field":
                continue
            if key not in _COUNT_OPS or isinstance(value, bool) or \
                    not isinstance(value, (int, float)):
                raise Unsupported("the correlation condition `%s: %s` cannot be read"
                                  % (key, value))
            checks.append(ast.Binary(_COUNT_OPS[key], ast.Col(alias), ast.Lit(value)))
        if not checks:
            raise Unsupported("the correlation has no condition such as `gte: 10`")
        check = checks[0]
        for more in checks[1:]:
            check = ast.Binary("and", check, more)
        stages = [ast.Stats((ast.Agg(func, field, None, alias, extra),), tuple(by)),
                  ast.Where(check)]
        first = members[0].pipeline
        same_source = all(m.pipeline.source_types == first.source_types
                          and m.pipeline.index == first.index for m in members)
        if same_source:
            lead = _type_nodes(first)
            cond = build.any_of([m.cond for m in members])
        else:
            lead = []
            cond = build.any_of([build.all_of([_type_cond(m.pipeline), m.cond])
                                 for m in members])
        indexes = (first.index,) if same_source and first.index else ()
        if self.options.get("case_sensitive"):
            notes.append("Converted with case-sensitive matching: values match only in the "
                         "spelling the rule uses. Sigma itself ignores case.")
        query = build.finish(cond, lead, stages, indexes, notes)
        text = build.render(query)
        _check_query(text)
        notes.append(MISSING_GROUP_NOTE)
        rule: Dict[str, Any] = {"id": self.ids[id(doc)], "name": _rule_name(doc)}
        _meta(doc, rule, notes)
        rule["query"] = text + "\n"
        rule["window"] = plan.within
        rule["every"] = every_for(plan.seconds)
        if by:
            rule["group_by"] = by
        _tail(doc, rule, notes)
        return rule, notes

    def _temporal(self, doc: Dict[str, Any], plan: _Plan) -> Tuple[Dict[str, Any], List[str]]:
        notes: List[str] = list(plan.notes)
        member_ids = []
        entities = []
        for _kind, member in plan.members:
            done = self.emitted.get(id(member))
            if done is None:
                raise Unsupported("the rule it refers to, `%s`, was not converted: %s" % (
                    _title(member), self.failed.get(id(member), "it is not in this import")))
            member_ids.append(done[0])
            if len(done[1]) != 1:
                raise Unsupported("the rule it refers to, `%s`, groups by %s, not by the one "
                                  "field this correlation matches on"
                                  % (_title(member), ", ".join(done[1]) or "nothing"))
            if done[1][0] not in entities:
                entities.append(done[1][0])
        if len(entities) != 1:
            raise Unsupported("the group-by field `%s` is named differently in the rules "
                              "this correlation refers to (%s)"
                              % (plan.groups[0], ", ".join(entities)))
        needed = len(member_ids)
        for key, value in plan.condition.items():
            if isinstance(value, bool) or not isinstance(value, int):
                raise Unsupported("the correlation condition `%s: %s` cannot be read"
                                  % (key, value))
            if key == "gte":
                needed = value
            elif key == "gt":
                needed = value + 1
            elif key == "eq" and value == len(member_ids):
                needed = value
            else:
                raise Unsupported("the correlation condition `%s: %s` has no equivalent; a "
                                  "Trailgrep correlation fires when at least a number of its "
                                  "member rules fired" % (key, value))
        if needed < 1 or needed > len(member_ids):
            raise Unsupported("the correlation asks for %d of %d rules" % (needed, len(member_ids)))
        rule: Dict[str, Any] = {"id": self.ids[id(doc)], "type": "correlation",
                                "name": _rule_name(doc)}
        _meta(doc, rule, notes)
        rule["entity"] = entities[0]
        rule["within"] = plan.within
        if needed < len(member_ids):
            if plan.sigma_type == "temporal_ordered":
                raise Unsupported("an ordered correlation over a part of its rules is not "
                                  "supported")
            rule["any_of"] = {"count": needed, "rules": member_ids}
        elif plan.sigma_type == "temporal_ordered":
            rule["sequence"] = member_ids
        else:
            rule["all_of"] = member_ids
        _tail(doc, rule, notes)
        notes.append("A Trailgrep correlation rule reads the detections of its member rules, so "
                     "the member rules were imported too and must be running.")
        return rule, notes

    def run(self) -> SigmaConversion:
        self._classify()
        plans: Dict[int, Any] = {}
        for doc, _source in self.correlations:
            try:
                plans[id(doc)] = self._plan(doc)
            except Unsupported as err:
                plans[id(doc)] = err
        needs_entity: Dict[int, List[str]] = {}
        consumed, kept = set(), set()
        for doc, _source in self.correlations:
            plan = plans[id(doc)]
            if isinstance(plan, Unsupported):
                continue
            for _kind, member in plan.members:
                if plan.kind == "temporal":
                    names = needs_entity.setdefault(id(member), [])
                    if plan.groups[0] not in names:
                        names.append(plan.groups[0])
                    kept.add(id(member))
                elif plan.generate:
                    kept.add(id(member))
                else:
                    consumed.add(id(member))
        for doc, source in self.detections:
            if id(doc) in consumed and id(doc) not in kept:
                continue
            self._emit_detection(doc, source, needs_entity.get(id(doc), ()))
        for wanted in ("aggregate", "temporal"):
            for doc, source in self.correlations:
                plan = plans[id(doc)]
                if isinstance(plan, Unsupported):
                    if wanted == "aggregate":
                        self._refuse(doc, source, str(plan))
                    continue
                if plan.kind != wanted:
                    continue
                try:
                    if wanted == "aggregate":
                        rule, notes = self._aggregate(doc, plan, needs_entity.get(id(doc), ()))
                    else:
                        rule, notes = self._temporal(doc, plan)
                except Unsupported as err:
                    self._refuse(doc, source, str(err))
                    continue
                self.result.rules.append(
                    SigmaRule(rule, notes, _title(doc), _sigma_id(doc), source))
                self.emitted[id(doc)] = (rule["id"], list(rule.get("group_by") or []))
        self._orphans(needs_entity)
        return self.result


def _check_query(text: str) -> None:
    """The converted text must parse and compile; anything else is a bug to refuse on."""
    from ..query.errors import QueryError
    from ..query.predicate import compile_predicate
    try:
        compile_predicate(parse(text).filter)
    except QueryError as err:
        raise Unsupported("the converted query is not valid: %s" % err)


def _options(source_type: Optional[str], index: Optional[str],
             case_sensitive: bool) -> Dict[str, Any]:
    return {"source_type": source_type, "index": index, "case_sensitive": case_sensitive}


def convert_sigma(source: Union[str, Dict[str, Any], Sequence[Any]],
                  source_type: Optional[str] = None, index: Optional[str] = None,
                  case_sensitive: bool = False) -> SigmaConversion:
    """Convert one Sigma rule, a multi-document YAML text, or already parsed documents.

    source_type: use this `_type` when the rule's log source has no pipeline (and instead
        of the pipeline's own when it has one).
    index: limit the queries to this index.
    case_sensitive: compare values in the spelling the rule uses. The default keeps
        Sigma's meaning (case is ignored), which often needs a `where` stage.
    """
    if isinstance(source, str):
        documents = load_documents(source)
    elif isinstance(source, dict):
        documents = [source]
    else:
        documents = list(source)
    if not documents:
        raise TranslateError("there is no Sigma rule in the text")
    return _Batch([(doc, None) for doc in documents],
                  _options(source_type, index, case_sensitive)).run()


def convert_sigma_files(files: Sequence[Tuple[str, str]], source_type: Optional[str] = None,
                        index: Optional[str] = None,
                        case_sensitive: bool = False) -> SigmaConversion:
    """Convert `(name, YAML text)` pairs as one import, so that a correlation rule in one
    file can refer to rules in another. A file that is not YAML is refused by name."""
    documents: List[Tuple[Any, Optional[str]]] = []
    unreadable: List[SigmaRefusal] = []
    for name, text in files:
        try:
            documents.extend((doc, name) for doc in load_documents(text))
        except TranslateError as err:
            unreadable.append(SigmaRefusal(name, None, [str(err)], name))
    result = _Batch(documents, _options(source_type, index, case_sensitive)).run()
    result.refusals = unreadable + result.refusals
    return result


def convert_sigma_archive(data: bytes, source_type: Optional[str] = None,
                          index: Optional[str] = None,
                          case_sensitive: bool = False) -> SigmaConversion:
    """Convert every `.yml` and `.yaml` file in a zip archive."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError) as err:
        raise TranslateError("the upload is not a zip archive: %s" % err)
    files: List[Tuple[str, str]] = []
    total = 0
    with archive:
        for info in archive.infolist():
            name = info.filename
            base = name.rsplit("/", 1)[-1]
            if info.is_dir() or base.startswith(".") \
                    or not name.lower().endswith((".yml", ".yaml")):
                continue
            total += info.file_size
            if len(files) >= MAX_ARCHIVE_FILES or total > MAX_ARCHIVE_BYTES:
                raise TranslateError(
                    "the archive is too large: at most %d rule files and %d MB unpacked"
                    % (MAX_ARCHIVE_FILES, MAX_ARCHIVE_BYTES // (1024 * 1024)))
            try:
                text = archive.read(info).decode("utf-8")
            except (UnicodeDecodeError, zipfile.BadZipFile, RuntimeError, OSError) as err:
                files.append((name, "\x00"))  # reported as unreadable YAML below
                continue
            files.append((name, text))
    if not files:
        raise TranslateError("the archive holds no .yml or .yaml file")
    return convert_sigma_files(files, source_type, index, case_sensitive)
