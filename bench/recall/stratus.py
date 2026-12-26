"""Detection recall on the public Stratus Red Team detonation logs.

    cd <project root>
    PYTHONPATH=src /usr/bin/python3 -m bench.recall.stratus [--data DIR] [--rules DIR]
        [--json OUT] [--markdown OUT]

Every file in the data folder holds the CloudTrail events one attack technique produced.
Each file is replayed on its own through the detection code of the product, with every
rule of the pack active (`bench.recall.replay`). A technique counts as detected when at
least one rule raised a detection.

For a technique that nothing detected, the report lists the nearest rules, those whose
query names an `eventName` (or failing that an `eventSource`) of the file, and says why
each did not fire: which part of the filter no event passes, or which stage of the
pipeline leaves nothing. That explanation runs the rule's own compiled filter and stages
part by part; it never decides a match itself.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import json
import os
import re
import sys
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

import bench  # noqa: F401 - puts src/ on the import path

from trailgrep.detect.alerting import epoch, iso
from trailgrep.detect.rules import Rule, format_span
from trailgrep.detect.testing import needs_engine
from trailgrep.ingest.pipeline import ObjectStats
from trailgrep.query import ast, compile_predicate, format_query, run_stages
from trailgrep.query.predicate import path_leaves

from .replay import ROOT, clean, load_pack_rules, markdown_table, read_events, replay

__all__ = ["measure", "explain", "render_table", "render_markdown", "main", "DEFAULT_DATA",
           "DEFAULT_RULES", "DEFAULT_JSON", "DEFAULT_MARKDOWN"]

DEFAULT_DATA = os.path.join(ROOT, "bench", "data", "stratus", "raw", "stratus-red-team-main",
                            "docs", "detonation-logs")
DEFAULT_RULES = os.path.join(ROOT, "rules", "aws")
DEFAULT_JSON = os.path.join(ROOT, "bench", "results", "recall-stratus.json")
DEFAULT_MARKDOWN = os.path.join(ROOT, "bench", "results", "recall-stratus.md")
DATASET = "Stratus Red Team detonation logs"

_NAME_FIELDS = ("eventName", "ecs.event.action")
_SOURCE_FIELDS = ("eventSource", "ecs.event.provider")
#: `UpdateFunctionConfiguration20150331v2`: some services log the API version in the name.
_VERSION_SUFFIX = re.compile(r"[0-9]{8}(v[0-9]+)?$")
MAX_NAME_RULES = 5
MAX_SOURCE_RULES = 4


def _shown(path: str) -> str:
    """A path as written in the report: relative to the repository when inside it."""
    path = os.path.abspath(path)
    return os.path.relpath(path, ROOT) if path.startswith(ROOT + os.sep) else path


# ------------------------------------------------------------------------- nearest rules


def _positive_terms(node: Any) -> Iterator[Tuple[str, str]]:
    """`(field, value)` of every term the filter asks for. Terms under `not` are left
    out: they name what a rule does not read."""
    if isinstance(node, ast.Term):
        if node.field is not None and node.op in ("=", ":") and isinstance(node.value, ast.Value):
            yield node.field, node.value.text
    elif isinstance(node, ast.InValues):
        for value in node.values:
            yield node.field, str(value)
    elif isinstance(node, (ast.And, ast.Or)):
        for child in node.children:
            for found in _positive_terms(child):
                yield found


def _fields(node: Any) -> List[str]:
    """Every field a filter node reads, in order, without repeats."""
    out: List[str] = []
    if isinstance(node, (ast.Term, ast.Exists, ast.InValues, ast.InSet)):
        if getattr(node, "field", None):
            out.append(node.field)
    elif isinstance(node, (ast.And, ast.Or)):
        for child in node.children:
            out.extend(_fields(child))
    elif isinstance(node, ast.Not):
        out.extend(_fields(node.child))
    return list(dict.fromkeys(name for name in out if "*" not in name and "`" not in name))


def _columns(node: Any) -> List[str]:
    """Column names an expression reads."""
    out: List[str] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.Col):
            out.append(item.name)
        elif isinstance(item, tuple):
            stack.extend(item)
        elif hasattr(item, "__dataclass_fields__"):
            stack.extend(getattr(item, name) for name in item.__dataclass_fields__)
    return list(dict.fromkeys(reversed(out)))


def _same_name(pattern: str, name: str) -> Optional[str]:
    """How a value in a rule's filter relates to an event name: `eventName`, `eventName
    without its version suffix`, or None."""
    pattern, lowered = pattern.lower(), name.lower()
    if fnmatch.fnmatchcase(lowered, pattern):
        return "eventName"
    bare = _VERSION_SUFFIX.sub("", lowered)
    if bare != lowered and bare and fnmatch.fnmatchcase(bare, pattern):
        return "eventName without its version suffix"
    return None


def _leaves(event: Dict[str, Any], field: str) -> List[Any]:
    try:
        return list(path_leaves(field)(event))
    except Exception:  # noqa: BLE001 - a field the reader cannot walk has no value to show
        return []


def _values(events: Sequence[Dict[str, Any]], field: str, limit: int = 3) -> str:
    """`field is a, b` for the values the events carry, or `field is absent`."""
    seen: Dict[str, None] = {}
    for event in events:
        for leaf in _leaves(event, field):
            seen.setdefault(clean(leaf, 60), None)
    if not seen:
        return "%s is absent" % field
    shown = list(seen)[:limit]
    more = ", ... (%d values)" % len(seen) if len(seen) > limit else ""
    return "%s is %s%s" % (field, ", ".join(shown), more)


def _text(node: Any, limit: int = 150) -> str:
    text = format_query(ast.Query(filter=node))
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _stage_text(stage: Any) -> str:
    text = format_query(ast.Query(filter=ast.MatchAll(), stages=(stage,)))
    return text.split("| ", 1)[1] if "| " in text else text


def _row_text(rows: Sequence[Dict[str, Any]], names: Sequence[str] = (),
              limit: int = 2) -> str:
    """The first rows a stage was given: the columns in `names`, or the first few."""
    parts = []
    for row in rows[:limit]:
        cells = []
        for name in list(names) or [key for key in row if not key.startswith("_")][:6]:
            value = row[name] if name in row else (_leaves(row, name) or None)
            if isinstance(value, list) and len(value) == 1:
                value = value[0]
            cells.append("%s=%s" % (name, clean(value, 60)))
        parts.append(", ".join(cells))
    text = "; ".join(part for part in parts if part)
    if len(rows) > limit:
        text += "; ... (%d rows)" % len(rows)
    return text


def explain(rule: Rule, events: Sequence[Dict[str, Any]],
            near: Sequence[Dict[str, Any]]) -> str:
    """Why `rule` raised nothing for `events`, as far as running its own parts can tell.

    near: the events of the file that share an event name (or source) with the rule; the
        filter is taken apart on these.
    """
    query = rule.parsed
    if rule.is_correlation or query is None:
        return "a correlation rule; it reads detections, not events"
    if needs_engine(query):
        return "the query uses let, a set or a subquery; not taken apart"
    try:
        whole = compile_predicate(query.filter)
        passing = [event for event in events if whole(event)]
    except Exception as err:  # noqa: BLE001 - say so instead of failing the whole report
        return "the filter could not be run: %s" % clean(err)
    if not passing:
        conjuncts = list(query.filter.children) if isinstance(query.filter, ast.And) \
            else [query.filter]
        reasons = []
        for node in conjuncts:
            try:
                test = compile_predicate(node)
                failed = [event for event in near if not test(event)]
            except Exception:  # noqa: BLE001
                continue
            if not failed:
                continue
            hints = [_values(failed, field) for field in _fields(node)[:2]]
            reasons.append((-len(failed), "`%s` is false for %d of %d (%s)" % (
                _text(node), len(failed), len(near), "; ".join(hints) or "no field to show")))
        if not reasons:
            return "no event passes the whole filter, though each part passes for some event"
        return "no event passes the filter: " + "; ".join(text for _, text in sorted(
            reasons, key=lambda item: item[0]))
    passing.sort(key=lambda event: str(event.get("_time")), reverse=True)
    now = max(epoch(event.get("_time")) or 0.0 for event in passing) + 1.0
    before: Any = passing
    stages = tuple(query.stages or ())
    for number, stage in enumerate(stages):
        try:
            result = run_stages(list(passing), stages[:number + 1], None, now)
        except Exception as err:  # noqa: BLE001
            return "%d event(s) pass the filter; the stage `%s` could not be run here: %s" % (
                len(passing), _stage_text(stage), clean(err))
        rows = result.records()
        if not rows:
            names = _columns(stage.expr)[:4] if isinstance(stage, ast.Where) else []
            held = _row_text(before, names)
            return "%d event(s) pass the filter; `%s` leaves nothing%s" % (
                len(passing), _stage_text(stage), " (%s)" % held if held else "")
        before = rows
    return ("%d event(s) pass the filter and the query returns a result over the whole file, "
            "so they did not fall inside one window of %s" % (len(passing),
                                                             format_span(rule.window)))


def nearest(rules: Sequence[Rule], events: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The rules closest to a file nothing detected, each with why it did not fire.

    Rules that name one of the file's event names are listed, those for a call that few
    rules watch first, then those that cover more of the file's events. When no rule names
    an event name, the rules of the same `eventSource` are listed instead.
    """
    by_name: Dict[str, List[Dict[str, Any]]] = {}
    by_source: Dict[str, List[Dict[str, Any]]] = {}
    for event in events:
        for field, table in ((_NAME_FIELDS[0], by_name), (_SOURCE_FIELDS[0], by_source)):
            value = event.get(field)
            if isinstance(value, str) and value:
                table.setdefault(value, []).append(event)
    named: List[Tuple[Rule, List[Dict[str, Any]], str, List[str]]] = []
    sourced: List[Tuple[int, str, Rule, List[Dict[str, Any]]]] = []
    watchers: Dict[str, int] = {}          # event name -> how many rules name it
    for rule in rules:
        if rule.parsed is None:
            continue
        terms = list(_positive_terms(rule.parsed.filter))
        kinds: Dict[str, None] = {}
        near: List[Dict[str, Any]] = []
        shared: List[str] = []
        for name, found in by_name.items():
            relations = [_same_name(value, name) for field, value in terms
                         if field in _NAME_FIELDS]
            relations = [relation for relation in relations if relation]
            if relations:
                kinds.setdefault(sorted(relations, key=len)[0], None)
                near.extend(found)
                shared.append(name)
                watchers[name] = watchers.get(name, 0) + 1
        if near:
            named.append((rule, near, "eventName" if "eventName" in kinds else list(kinds)[0],
                          shared))
            continue
        for source, found in by_source.items():
            if any(field in _SOURCE_FIELDS and fnmatch.fnmatchcase(source.lower(), value.lower())
                   for field, value in terms):
                near.extend(found)
        if near:
            sourced.append((-len(near), rule.id, rule, near))
    # A call that few rules watch says more about the technique than one many rules watch
    # (`AssumeRole` is in most files), so its rules come first.
    named.sort(key=lambda item: (item[2] != "eventName", min(watchers[name] for name in item[3]),
                                 -len(item[1]), item[0].id))
    out = []
    for rule, near, relation, _ in named[:MAX_NAME_RULES]:
        out.append({"rule": rule.id, "shares": relation, "why": explain(rule, events, near)})
    if not out:
        for _, _, rule, near in sorted(sourced, key=lambda item: item[:2])[:MAX_SOURCE_RULES]:
            out.append({"rule": rule.id, "shares": "eventSource",
                        "why": explain(rule, events, near)})
    return out


# ------------------------------------------------------------------------------ measuring


def technique_files(data: str) -> List[str]:
    return sorted(glob.glob(os.path.join(data, "*.json")))


def measure(data: str = DEFAULT_DATA, rules_path: str = DEFAULT_RULES) -> Dict[str, Any]:
    """Replay every technique file under `data` against the rules under `rules_path` and
    return the report (the JSON document)."""
    rules, problems = load_pack_rules(rules_path)
    severity = {rule.id: rule.severity for rule in rules}
    by_technique: Dict[str, Any] = {}
    fired_anywhere: Dict[str, int] = {}
    for path in technique_files(data):
        name = os.path.basename(path)[:-len(".json")]
        stats = ObjectStats()
        entry: Dict[str, Any] = {"file": os.path.basename(path), "events": 0, "event_names": {},
                                 "first_event": None, "last_event": None, "detected": False,
                                 "rules": [], "nearest": [], "notes": []}
        by_technique[name] = entry
        try:
            events = list(read_events(path, stats=stats))
        except Exception as err:  # noqa: BLE001 - one unreadable file must not stop the rest
            entry["notes"].append("the file could not be read: %s" % clean(err))
            continue
        outcome = replay(rules, events)
        counts: Dict[str, int] = {}
        for event in events:
            label = clean(event.get("eventName") or "(no eventName)", 80)
            counts[label] = counts.get(label, 0) + 1
        times = [moment for moment in (epoch(event.get("_time")) for event in events)
                 if moment is not None]
        entry["events"] = len(events)
        entry["event_names"] = dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
        if times:
            entry["first_event"], entry["last_event"] = iso(min(times)), iso(max(times))
        fired = outcome.fired()
        for rule_id in sorted(fired):
            entry["rules"].append({"id": rule_id, "severity": severity.get(rule_id),
                                   "detections": fired[rule_id]["detections"],
                                   "suppressed": fired[rule_id]["suppressed"],
                                   "mode": outcome.modes.get(rule_id)})
            fired_anywhere[rule_id] = fired_anywhere.get(rule_id, 0) + 1
        entry["detected"] = bool(entry["rules"])
        if not entry["detected"]:
            entry["nearest"] = nearest(rules, events)
        if stats.time_fallbacks:
            entry["notes"].append("%d event(s) had no event time and took the time of the "
                                  "event before" % stats.time_fallbacks)
        if stats.bad_records:
            entry["notes"].append("%d record(s) could not be parsed" % stats.bad_records)
        for label in ("dropped_late", "dropped_future", "dropped_no_time", "errors"):
            if outcome.counters.get(label):
                entry["notes"].append("stream matcher %s: %d" % (label, outcome.counters[label]))
        for rule_id, message in outcome.errors.items():
            entry["notes"].append("rule %s failed: %s" % (rule_id, clean(message, 200)))
    total = len(by_technique)
    detected = sum(1 for entry in by_technique.values() if entry["detected"])
    return {
        "dataset": DATASET,
        "data": _shown(data),
        "rules": _shown(rules_path),
        "rule_count": len(rules),
        "rule_problems": problems,
        "techniques": total,
        "detected": detected,
        "recall": round(detected / float(total), 4) if total else 0.0,
        "missed": sorted(name for name, entry in by_technique.items() if not entry["detected"]),
        "rules_fired": sorted(fired_anywhere),
        "by_technique": by_technique,
    }


# ------------------------------------------------------------------------------ rendering


def _headline(report: Dict[str, Any]) -> str:
    return "%s: %d of %d techniques detected (recall %.2f) with %d rules from %s" % (
        report["dataset"], report["detected"], report["techniques"], report["recall"],
        report["rule_count"], report["rules"])


def _names_text(entry: Dict[str, Any]) -> str:
    return ", ".join("%s x%d" % (name, count) for name, count in entry["event_names"].items())


def render_table(report: Dict[str, Any]) -> str:
    """The report as plain text for a terminal."""
    lines = [_headline(report), ""]
    width = max([len(name) for name in report["by_technique"]] + [9])
    lines.append("%-*s  %6s  %-6s  %s" % (width, "technique", "events", "result",
                                          "rules that raised a detection"))
    for name, entry in report["by_technique"].items():
        lines.append("%-*s  %6d  %-6s  %s" % (
            width, name, entry["events"], "HIT" if entry["detected"] else "MISS",
            ", ".join(rule["id"] for rule in entry["rules"]) or "-"))
    missed = [(name, report["by_technique"][name]) for name in report["missed"]]
    if missed:
        lines += ["", "Not detected, with the nearest rules and why each did not fire:"]
        for name, entry in missed:
            lines.append("  %s  (%s)" % (name, _names_text(entry) or "no events"))
            for near in entry["nearest"]:
                lines.append("    %s [same %s]: %s" % (near["rule"], near["shares"], near["why"]))
            if not entry["nearest"]:
                lines.append("    no rule names an event name or event source of this file")
    notes = [(name, note) for name, entry in report["by_technique"].items()
             for note in entry["notes"]]
    if notes or report["rule_problems"]:
        lines += ["", "Notes:"]
        lines += ["  %s: %s" % item for item in notes]
        lines += ["  rule file does not load: %s" % problem for problem in report["rule_problems"]]
    return "\n".join(lines)


def render_markdown(report: Dict[str, Any]) -> str:
    """The report as Markdown: the table for the documentation and, when something was
    missed, the nearest rules."""
    rows = []
    for name, entry in report["by_technique"].items():
        rows.append(["`%s`" % name, entry["events"], "yes" if entry["detected"] else "no",
                     ", ".join("`%s`" % rule["id"] for rule in entry["rules"])])
    lines = ["%s." % _headline(report).replace(" from %s" % report["rules"], ""), ""]
    lines += markdown_table(["Technique", "Events", "Detected", "Rules that raised a detection"],
                            rows)
    missed = [(name, report["by_technique"][name]) for name in report["missed"]]
    if missed:
        lines += ["", "Not detected:", ""]
        rows = []
        for name, entry in missed:
            for near in entry["nearest"] or [{"rule": "", "shares": "", "why": "no rule names "
                                              "an event name or event source of this file"}]:
                rows.append(["`%s`" % name, "`%s`" % near["rule"] if near["rule"] else "",
                             near["why"].replace("|", "\\|")])
        lines += markdown_table(["Technique", "Nearest rule", "Why it did not fire"], rows)
    return "\n".join(lines) + "\n"


def _write(path: str, text: str) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    if folder and not os.path.isdir(folder):
        os.makedirs(folder)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m bench.recall.stratus",
        description="Detection recall of a rule pack on the Stratus Red Team detonation logs.")
    parser.add_argument("--data", default=DEFAULT_DATA,
                        help="folder with one JSON array of CloudTrail events per technique")
    parser.add_argument("--rules", default=DEFAULT_RULES, help="rule folder (default rules/aws)")
    parser.add_argument("--json", default=DEFAULT_JSON, help="where to write the JSON report")
    parser.add_argument("--markdown", default=DEFAULT_MARKDOWN,
                        help="where to write the Markdown table")
    args = parser.parse_args(argv)
    if not technique_files(args.data):
        print("no technique files (*.json) in %s" % args.data, file=sys.stderr)
        return 2
    if not os.path.isdir(args.rules):
        print("no rule folder at %s" % args.rules, file=sys.stderr)
        return 2
    report = measure(args.data, args.rules)
    print(render_table(report))
    _write(args.json, json.dumps(report, indent=2, sort_keys=False) + "\n")
    _write(args.markdown, render_markdown(report))
    print("\nwrote %s and %s" % (_shown(args.json), _shown(args.markdown)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
