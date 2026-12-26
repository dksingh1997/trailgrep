"""Detection rule files written for Scanner (scanner.dev) to Trailgrep rule files.

    result = convert_scanner_rules(yaml_text)
    result.rules      # [ConvertedRule]: .rule (dict in the rule file format), .notes, .warnings
    result.refusals   # [Refusal]: .title, .reasons

This is for a team that wants to bring its own rules along. No rule of theirs is
bundled with Trailgrep, and none should be: convert the files you wrote.

A rule is refused when its query uses something with no equivalent. Inline tests are
carried over and run against the converted rule; a test whose outcome changed is kept
and reported as a warning, so the difference shows up in `trailgrep rules test` as well.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from ..core.timeutil import parse_rfc3339
from ..query import ast
from ..query.parser import parse
from .result import TranslateError, Unsupported
from .scanner import translate_scanner_query
from .sigma import _slug, dump_rule, load_documents

__all__ = ["convert_scanner_rules", "convert_scanner_rule_files", "ConvertedRule", "Refusal",
           "RuleConversion"]

ORIGIN = "scanner"
MAX_WINDOW_SECONDS = 30 * 86400

_SEVERITY = {"informational": "info", "info": "info", "low": "low", "medium": "medium",
             "high": "high", "critical": "critical", "fatal": "critical"}
_STATUS = {"active": "active", "staging": "staging", "paused": "paused", "true": "active",
           "false": "paused"}
_MITRE = re.compile(r"(?:techniques|tactics)\.(ta?[0-9]{4})(?:[._]([0-9]{3}))?(?:\.(.+))?\Z")
_PLACEHOLDER = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_COLUMNS = {"@q.count": "count", "@scnr.datetime": "_time", "@scnr.source_type": "_type",
            "%ingest.source_type": "_type", "@index": "_index"}


class ConvertedRule(object):
    """One converted rule with what was approximated (`notes`) and what to check
    (`warnings`)."""

    def __init__(self, rule: Dict[str, Any], notes: Sequence[str], warnings: Sequence[str],
                 title: str, source: Optional[str] = None):
        self.rule = rule
        self.notes = list(notes)
        self.warnings = list(warnings)
        self.title = title
        self.source = source

    def to_yaml(self) -> str:
        lines = ["# Converted from a Scanner detection rule: %s" % self.title]
        for label, items in (("Note", self.notes), ("Check", self.warnings)):
            for item in items:
                lines.append("# %s: %s" % (label, " ".join(item.split())))
        return "\n".join(lines) + "\n" + dump_rule(self.rule)

    def to_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "notes": list(self.notes), "warnings": list(self.warnings),
                "title": self.title, "source": self.source}


class Refusal(object):
    def __init__(self, title: str, reasons: Sequence[str], source: Optional[str] = None):
        self.title = title
        self.reasons = list(reasons)
        self.source = source

    def to_dict(self) -> Dict[str, Any]:
        return {"title": self.title, "reasons": list(self.reasons), "source": self.source}


class RuleConversion(object):
    def __init__(self) -> None:
        self.rules: List[ConvertedRule] = []
        self.refusals: List[Refusal] = []

    def to_dict(self) -> Dict[str, Any]:
        return {"rules": [rule.to_dict() for rule in self.rules],
                "refused": [refusal.to_dict() for refusal in self.refusals]}


def _span(seconds: Any, key: str) -> Tuple[str, int]:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1:
        raise Unsupported("`%s: %r`" % (key, seconds), "It must be a whole number of seconds.")
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit), seconds
    return "%ds" % seconds, seconds


def _tag(tag: str, notes: List[str]) -> str:
    """Their MITRE tags carry the id in the middle; Trailgrep follows Sigma's `attack.` form."""
    match = _MITRE.match(tag.lower())
    if match is None:
        return tag
    code, sub, name = match.groups()
    if code.startswith("ta"):
        slug = (name or "").replace("_", "-")
        if not re.match(r"[a-z][a-z-]+\Z", slug):
            return tag
        converted = "attack." + slug
    else:
        converted = "attack." + code + ("." + sub if sub else "")
    notes.append("The tag `%s` became `%s`." % (tag, converted))
    return converted


def _template(text: Any, description: str, warnings: List[str]) -> str:
    """An alert template value with their placeholders rewritten as Trailgrep's."""
    def replace(match: "re.Match[str]") -> str:
        name = match.group(1)
        lowered = name.lower()
        if lowered == "@alert.severity":
            return "{{ rule.severity }}"
        if lowered == "@alert.name":
            return "{{ rule.name }}"
        if lowered == "@alert.description":
            return " ".join(description.split())
        if lowered.startswith("@alert."):
            warnings.append("The alert template uses `%s`, which has no equivalent; it "
                            "renders as empty text." % name)
            return ""
        return "{{ %s }}" % _COLUMNS.get(lowered, name)
    return _PLACEHOLDER.sub(replace, str(text))


def _alert(template: Any, description: str, notes: List[str],
           warnings: List[str]) -> Dict[str, Any]:
    if not isinstance(template, dict):
        return {}
    alert: Dict[str, Any] = {}
    fields: List[Dict[str, str]] = []
    dedup: List[str] = []
    for section in ("info", "actions"):
        for item in template.get(section) or []:
            if isinstance(item, dict):
                label, value = item.get("label"), item.get("value")
                if item.get("use_for_dedup"):
                    dedup.append(str(label))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                label, value = item
            else:
                warnings.append("An item of `alert_template.%s` was not read: %r"
                                % (section, item))
                continue
            value = _template(value, description, warnings)
            if section == "actions" and "runbook" not in alert \
                    and re.match(r"https?://", value):
                alert["runbook"] = value
                continue
            fields.append({"label": str(label), "value": value})
    if fields:
        alert["fields"] = fields
    if dedup:
        notes.append("`use_for_dedup` on %s was dropped: Trailgrep suppresses repeats of the "
                     "same `group_by` value for the `dedup` time." % ", ".join(dedup))
    return alert


def _group_by(query: ast.Query, warnings: List[str]) -> List[str]:
    """`alert_per_row`: the columns that tell one result row from another."""
    stages = list(query.stages)
    tables = [index for index, stage in enumerate(stages) if ast.is_transforming(stage)]
    if not tables:
        return ["_id"]
    last = stages[tables[-1]]
    later = stages[tables[-1] + 1:]
    by = list(last.by) if isinstance(last, ast.Stats) else []
    if by and not any(isinstance(stage, (ast.Fields, ast.Rename)) for stage in later):
        return by
    warnings.append("`alert_per_row` could not be mapped: set `group_by` to the columns that "
                    "tell one result row from another.")
    return []


def _event(record: Any) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("a test event must be a JSON object")
    record = dict(record)
    nested = record.get("@scnr")
    if isinstance(nested, dict):
        del record["@scnr"]
        for key, value in nested.items():
            record.setdefault("@scnr." + key, value)
    time = record.pop("@scnr.datetime", None)
    if time is None:
        time = record.get("timestamp")
    if time is None:
        raise ValueError("a test event has no `@scnr.datetime`")
    event: Dict[str, Any] = {"_time": str(time)}
    source = record.pop("@scnr.source_type", None)
    if source is not None:
        event["_type"] = str(source)
    for key, value in record.items():
        if not key.startswith("@scnr.") and key not in ("@index", "@index_id"):
            event[key] = value
    return event


def _tests(doc: Dict[str, Any], every: int, warnings: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for number, test in enumerate(doc.get("tests") or []):
        name = str(test.get("name") or "test %d" % (number + 1)) if isinstance(test, dict) \
            else "test %d" % (number + 1)
        try:
            if not isinstance(test, dict):
                raise ValueError("a test must be a mapping")
            lines = [line for line in str(test.get("dataset_inline") or "").splitlines()
                     if line.strip()]
            events = [_event(json.loads(line)) for line in lines]
            stamp = test.get("now_timestamp")
            moment = parse_rfc3339(str(stamp)) if stamp is not None else max(
                parse_rfc3339(event["_time"]) for event in events)
            seconds = int(math.ceil(moment.timestamp() / every) * every)
        except (ValueError, TypeError) as err:
            warnings.append("The test `%s` was not converted: %s." % (name, err))
            continue
        out.append({
            "name": name,
            "now": _rfc3339(seconds),
            "events": events,
            "expect": {"alerts": 1 if test.get("expected_detection_result") else 0},
        })
    return out


def _rfc3339(seconds: int) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_tests(rule: Dict[str, Any], warnings: List[str]) -> None:
    """Run the carried-over tests against the converted rule. A test that expects a
    detection gets the number of alerts the rule raises; a changed outcome is a warning."""
    if not rule.get("tests"):
        return
    try:
        from ..detect.rules import validate_rule
        from ..detect.testing import fire
    except Exception:  # the detection package is not needed to convert, only to verify
        warnings.append("The tests were carried over but not run here; run "
                        "`trailgrep rules test` on the file.")
        return
    try:
        loaded = validate_rule(dict(rule))
    except Exception as err:
        raise Unsupported("the converted rule does not validate: %s" % (err,))
    for test in rule["tests"]:
        try:
            raised = len(fire(loaded, test["events"], parse_rfc3339(test["now"]).timestamp()))
        except Exception as err:
            warnings.append("The test `%s` could not be run: %s." % (test["name"], err))
            continue
        wanted = test["expect"]["alerts"]
        if wanted and raised:
            test["expect"]["alerts"] = raised
        elif wanted != raised:
            warnings.append(
                "The test `%s` expects %s and the converted rule raises %d alert%s on its "
                "events. Look at the notes for what changed."
                % (test["name"], "a detection" if wanted else "no detection", raised,
                   "" if raised == 1 else "s"))


def _convert(doc: Any, taken: Dict[str, int], case_sensitive: bool,
             status: Optional[str]) -> Tuple[Dict[str, Any], List[str], List[str]]:
    if not isinstance(doc, dict) or not doc.get("name") or not doc.get("query_text"):
        raise TranslateError("not a detection rule: `name` and `query_text` are required")
    notes: List[str] = []
    warnings: List[str] = []
    name = " ".join(str(doc["name"]).split())
    reads_count = "@q.count" in json.dumps(doc.get("alert_template") or {})
    translation = translate_scanner_query(str(doc["query_text"]), case_sensitive, reads_count)
    if translation.query is None or translation.unsupported:
        raise Unsupported("; ".join(translation.unsupported) or "the query has no equivalent")
    notes.extend(translation.notes)
    warnings.extend(translation.warnings)

    slug = _slug(name)[:100] or "rule"
    taken[slug] = taken.get(slug, 0) + 1
    rule: Dict[str, Any] = {
        "id": "imported.%s%s" % (slug, "-%d" % taken[slug] if taken[slug] > 1 else ""),
        "name": name[:128].rstrip(),
    }
    description = str(doc.get("description") or "").strip()
    if description:
        rule["description"] = description
    severity = str(doc.get("severity") or "").lower()
    rule["severity"] = _SEVERITY.get(severity, "medium")
    if severity not in _SEVERITY:
        notes.append("The severity `%s` has no equivalent; `medium` was used."
                     % (doc.get("severity"),))
    elif severity == "fatal":
        notes.append("The severity `Fatal` became `critical`.")
    enabled = str(doc.get("enabled", "Active")).lower()
    rule["status"] = status or _STATUS.get(enabled, "staging")
    rule["query"] = translation.query + "\n"

    window = every = None
    if doc.get("time_range_s") is not None:
        rule["window"], window = _span(doc["time_range_s"], "time_range_s")
        if window > MAX_WINDOW_SECONDS:
            raise Unsupported("a time range of %s" % rule["window"],
                              "A rule may look back 30 days at most.")
    if doc.get("run_frequency_s") is not None:
        rule["every"], every = _span(doc["run_frequency_s"], "run_frequency_s")
        if every > (window or 300):
            raise Unsupported("`run_frequency_s` longer than `time_range_s`")
    if doc.get("dedup_window_s") is not None:
        rule["dedup"] = _span(doc["dedup_window_s"], "dedup_window_s")[0]
    if doc.get("alert_per_row"):
        group_by = _group_by(parse(translation.query), warnings)
        if group_by:
            rule["group_by"] = group_by
            notes.append("`alert_per_row` became `group_by: [%s]`: one alert for each "
                         "distinct value." % ", ".join(group_by))
    tags = [_tag(str(tag), notes) for tag in doc.get("tags") or []]
    if tags:
        rule["tags"] = tags
    if doc.get("event_sink_keys"):
        rule["sinks"] = [str(key) for key in doc["event_sink_keys"]]
        notes.append("`event_sink_keys` became `sinks`; create sinks with these names.")
    alert = _alert(doc.get("alert_template"), description, notes, warnings)
    if alert:
        rule["alert"] = alert
    rule["origin"] = ORIGIN
    tests = _tests(doc, every or 60, warnings)
    if tests:
        rule["tests"] = tests
        _check_tests(rule, warnings)
    return rule, notes, warnings


def _status(status: Optional[str]) -> None:
    if status is not None and status not in ("active", "staging", "paused"):
        raise TranslateError("status must be active, staging or paused")


def _convert_all(documents: Sequence[Any], result: RuleConversion, taken: Dict[str, int],
                 case_sensitive: bool, status: Optional[str],
                 source: Optional[str] = None) -> None:
    for doc in documents:
        title = str(doc.get("name") or "(no name)") if isinstance(doc, dict) else "(not a rule)"
        try:
            rule, notes, warnings = _convert(doc, taken, case_sensitive, status)
        except Unsupported as err:
            result.refusals.append(Refusal(title, [str(err)], source))
        except TranslateError as err:
            result.refusals.append(Refusal(title, [err.message], source))
        else:
            result.rules.append(ConvertedRule(rule, notes, warnings, title, source))


def convert_scanner_rules(source: Union[str, Dict[str, Any], Sequence[Any]],
                          case_sensitive: bool = False,
                          status: Optional[str] = None) -> RuleConversion:
    """Convert one rule, a multi-document YAML text, or a list of rule mappings.

    status: when given ("staging", say), every converted rule gets it; otherwise
    `enabled` is mapped (Active, Staging, Paused).
    """
    if isinstance(source, str):
        documents = load_documents(source)
    elif isinstance(source, dict):
        documents = [source]
    else:
        documents = list(source)
    _status(status)
    result = RuleConversion()
    _convert_all(documents, result, {}, case_sensitive, status)
    return result


def convert_scanner_rule_files(files: Sequence[Tuple[str, str]], case_sensitive: bool = False,
                               status: Optional[str] = None) -> RuleConversion:
    """Convert `(file name, YAML text)` pairs as one import, so rule ids stay unique across
    the files. Each rule and refusal records its file in `source`. A file that is not
    valid YAML is a refusal, and the other files are still converted."""
    _status(status)
    result = RuleConversion()
    taken: Dict[str, int] = {}
    for name, text in files:
        try:
            documents = load_documents(text)
        except TranslateError as err:
            result.refusals.append(Refusal(name, [err.message], name))
            continue
        _convert_all(documents, result, taken, case_sensitive, status, name)
    return result
