"""Two reports over the rule set: ATT&CK coverage and noisy rules.

    coverage(rules, source_types=None)       # for the matrix view, with gaps
    noise_report(store, rules, start, end)   # alerts per rule and false-positive rate
    noise_report(store, rules, start, end, visible=view.alert)   # as one caller sees them

**Coverage** reads the rules' own tags: `attack.<tactic>` and `attack.tNNNN[.NNN]`
(docs/spec/detections.md, section 1). A technique is placed under each tactic its rule
names; a rule that names a technique and no tactic puts it under `unassigned`. No
ATT&CK data is shipped, so a technique's name and its tactics are whatever the rules say.
A technique counts as covered when at least one **active** rule has it.

**Noise** counts, per rule, the alerts opened in a time range, how they were judged and
what share of the judged ones were false positives. An alert is made from events, so a
count of alerts is a count of something a data scope may hide: for a caller whose scope
is limited the report counts only the alerts and suppressed detections that caller may
see (`visible`), and so never says more than the alert list does.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .alerting import iso
from .rules import TACTICS, Rule

__all__ = ["coverage", "noise_report", "tactic_name", "UNASSIGNED", "TACTIC_IDS",
           "NOISY_ALERTS_PER_DAY", "NOISY_FALSE_POSITIVE_RATE"]

UNASSIGNED = "unassigned"
#: ATT&CK enterprise tactic ids, by the tag form of the tactic's name.
TACTIC_IDS = {
    "reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001",
    "execution": "TA0002", "persistence": "TA0003", "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005", "credential-access": "TA0006", "discovery": "TA0007",
    "lateral-movement": "TA0008", "collection": "TA0009", "command-and-control": "TA0011",
    "exfiltration": "TA0010", "impact": "TA0040",
}
NOISY_ALERTS_PER_DAY = 20.0
NOISY_FALSE_POSITIVE_RATE = 0.5
MIN_JUDGED = 5
_STATUSES = ("active", "staging", "paused")
_SMALL = ("and", "or", "of")


def tactic_name(tactic: str) -> str:
    """`command-and-control` -> `Command and Control`."""
    words = tactic.split("-")
    return " ".join(word if word in _SMALL else word.capitalize() for word in words)


def _brief(rule: Rule) -> Dict[str, Any]:
    return {"id": rule.id, "name": rule.name, "severity": rule.severity, "status": rule.status}


def _cell(technique: str) -> Dict[str, Any]:
    # No ATT&CK data is shipped, so a technique is named by its id.
    cell: Dict[str, Any] = {"id": technique, "name": technique,
                            "parent": technique.split(".")[0], "rules": [], "covered": False,
                            "available_rules": 0, "sources_needed": []}
    for status in _STATUSES:
        cell[status] = 0
    return cell


def _finish(cell: Dict[str, Any], needed: Dict[str, List[str]],
            connected: Optional[set]) -> Dict[str, Any]:
    cell["rules_active"] = cell["active"]
    cell["rules_staging"] = cell["staging"]
    if connected is not None:
        cell["sources_needed"] = sorted(kind for kind in needed.get(cell["id"], ())
                                        if kind not in connected)
    return cell


def coverage(rules: Iterable[Rule], source_types: Optional[Sequence[str]] = None
             ) -> Dict[str, Any]:
    """Techniques and tactics covered by the rules, laid out by tactic, plus the gaps.

    source_types: the `_type` values the deployment is ingesting, when known. Types with
    no active rule are listed under `gaps.source_types`.
    """
    rules = sorted(rules, key=lambda rule: rule.id)
    order = list(TACTICS)
    for rule in rules:                       # tactics outside the enterprise matrix, as tagged
        for tactic in rule.tactics:
            if tactic not in order:
                order.append(tactic)
    columns: Dict[str, Dict[str, Any]] = {}
    for tactic in order + [UNASSIGNED]:
        column: Dict[str, Any] = {"id": TACTIC_IDS.get(tactic, tactic), "slug": tactic,
                                  "name": tactic_name(tactic), "techniques": {},
                                  "rules": [], "covered": False}
        for status in _STATUSES:
            column[status] = 0
        columns[tactic] = column
    techniques: Dict[str, Dict[str, Any]] = {}
    untagged: List[Dict[str, Any]] = []
    by_type: Dict[str, Dict[str, int]] = {}
    needed: Dict[str, List[str]] = {}          # technique -> source types its rules read
    connected = set(source_types) if source_types is not None else None
    counts = dict((status, 0) for status in _STATUSES)

    for rule in rules:
        counts[rule.status] = counts.get(rule.status, 0) + 1
        for kind in rule.source_types:
            entry = by_type.setdefault(kind, dict((status, 0) for status in _STATUSES))
            entry[rule.status] = entry.get(rule.status, 0) + 1
        found, tactics = rule.techniques, rule.tactics
        if not found and not tactics:
            untagged.append(_brief(rule))
            continue
        brief = _brief(rule)
        for tactic in tactics or (UNASSIGNED,):
            column = columns[tactic]
            column["rules"].append(brief)
            column[rule.status] += 1
            if rule.status == "active":
                column["covered"] = True
            for technique in found:
                cell = column["techniques"].setdefault(technique, _cell(technique))
                cell["rules"].append(brief)
                cell[rule.status] += 1
                cell["covered"] = cell["covered"] or rule.status == "active"
        for technique in found:
            kinds = needed.setdefault(technique, [])
            kinds.extend(kind for kind in rule.source_types if kind not in kinds)
            entry = techniques.setdefault(technique, dict(_cell(technique), tactics=[]))
            entry["rules"].append(brief)
            entry[rule.status] += 1
            entry["covered"] = entry["covered"] or rule.status == "active"
            for tactic in tactics or (UNASSIGNED,):
                if tactic not in entry["tactics"]:
                    entry["tactics"].append(tactic)

    unassigned = sorted(columns[UNASSIGNED]["techniques"])
    position = dict((tactic, number) for number, tactic in enumerate(order + [UNASSIGNED]))
    for entry in techniques.values():
        entry["tactics"].sort(key=lambda tactic: position[tactic])
    tactics_out = []
    for tactic in order + [UNASSIGNED]:
        column = columns[tactic]
        if tactic == UNASSIGNED and not column["rules"]:
            continue
        column["techniques"] = [_finish(column["techniques"][name], needed, connected)
                                for name in sorted(column["techniques"])]
        column["rule_count"] = len(column["rules"])
        column["technique_count"] = sum(1 for cell in column["techniques"] if cell["covered"])
        tactics_out.append(column)

    covered = sorted(name for name, entry in techniques.items() if entry["covered"])
    not_active = [{"id": name, "tactics": techniques[name]["tactics"],
                   "rules": techniques[name]["rules"]}
                  for name in sorted(techniques) if not techniques[name]["covered"]]
    parents = sorted(set(name.split(".")[0] for name in covered))
    gaps: Dict[str, Any] = {
        "tactics": [{"id": TACTIC_IDS[tactic], "slug": tactic, "name": tactic_name(tactic)}
                    for tactic in TACTICS if not columns[tactic]["covered"]],
        "techniques_without_active_rule": not_active,
        "untagged_rules": untagged,
        "unassigned_techniques": unassigned,
    }
    if source_types is not None:
        gaps["source_types"] = sorted(kind for kind in set(source_types)
                                      if not by_type.get(kind, {}).get("active"))
    return {
        "summary": {
            "rules": len(rules), "active": counts.get("active", 0),
            "staging": counts.get("staging", 0), "paused": counts.get("paused", 0),
            "tagged_rules": len(rules) - len(untagged),
            "techniques_covered": len(covered), "techniques_listed": len(techniques),
            "parent_techniques_covered": len(parents),
            "tactics_covered": sum(1 for tactic in TACTICS if columns[tactic]["covered"]),
            "tactics_total": len(TACTICS),
        },
        "tactics": tactics_out,
        "techniques": [_finish(dict(techniques[name]), needed, connected)
                       for name in sorted(techniques)],
        "connected_source_types": sorted(connected) if connected is not None else None,
        "source_types": [dict(counts_for, type=kind) for kind, counts_for in sorted(by_type.items())],
        "gaps": gaps,
    }


def noise_report(store: Any, rules: Optional[Iterable[Rule]] = None,
                 start: Optional[float] = None, end: Optional[float] = None,
                 limit: int = 100,
                 visible: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None
                 ) -> Dict[str, Any]:
    """Alerts per rule over `[start, end)`, noisiest first, with how they were judged.

    visible: for a caller with a limited data scope, `Visibility.alert`: it gives an
    alert (or a detection) as that caller may see it, or None. Only what it gives is
    counted, and a group is counted by the values the caller is shown. None counts
    every alert: the system, or a caller who is not limited.

    `false_positive_rate` is false positives over judged alerts (those with a verdict);
    it is None while nothing was judged. `noisy` marks a rule that raises more than
    NOISY_ALERTS_PER_DAY a day, or whose judged alerts (at least MIN_JUDGED) are mostly
    false positives.
    """
    known = dict((rule.id, rule) for rule in (rules or ()))
    alerts = store.all_alerts(start=start, end=end)
    rows: Dict[str, Dict[str, Any]] = {}

    def row(rule_id: str, name: Any = None, severity: Any = None) -> Dict[str, Any]:
        found = rows.get(rule_id)
        if found is None:
            rule = known.get(rule_id)
            found = rows[rule_id] = {
                "rule_id": rule_id,
                "rule_name": rule.name if rule is not None else name,
                "severity": rule.severity if rule is not None else severity,
                "status": rule.status if rule is not None else "deleted",
                "alerts": 0, "open": 0, "acknowledged": 0, "closed": 0,
                "true_positive": 0, "false_positive": 0, "benign": 0, "duplicate": 0,
                "judged": 0, "suppressed": 0, "groups": set(),
            }
        return found

    for alert in alerts:
        if visible is not None:
            alert = visible(alert)
            if alert is None:
                continue            # outside the caller's data scope: not counted
        entry = row(str(alert.get("rule_id")), alert.get("rule_name"), alert.get("severity"))
        entry["alerts"] += 1
        status = alert.get("status")
        if status in ("open", "acknowledged", "closed"):
            entry[status] += 1
        verdict = alert.get("resolution")
        if verdict in ("true_positive", "false_positive", "benign", "duplicate"):
            entry[verdict] += 1
            entry["judged"] += 1
        entry["groups"].add(tuple(sorted((alert.get("group") or {}).items())))
    try:
        quiet = store.list_detections(start=start, end=end, time_field="_time", suppressed=True)
    except Exception:  # noqa: BLE001 - the suppressed count is extra; the report still stands
        quiet = []
    for detection in quiet:
        if visible is not None and visible(detection) is None:
            continue
        if detection.get("status") == "active":
            row(str(detection.get("rule_id")), detection.get("rule_name"),
                detection.get("severity"))["suppressed"] += 1

    days = None
    if start is not None and end is not None and end > start:
        days = max((float(end) - float(start)) / 86400.0, 1.0 / 24)
    out = []
    for entry in rows.values():
        entry["groups"] = len(entry["groups"])
        judged = entry["judged"]
        entry["false_positive_rate"] = round(entry["false_positive"] / judged, 4) if judged \
            else None
        entry["alerts_per_day"] = round(entry["alerts"] / days, 2) if days else None
        rate = entry["false_positive_rate"]
        entry["noisy"] = bool(
            (entry["alerts_per_day"] is not None and entry["alerts_per_day"] > NOISY_ALERTS_PER_DAY)
            or (judged >= MIN_JUDGED and rate is not None and rate >= NOISY_FALSE_POSITIVE_RATE))
        out.append(entry)
    out.sort(key=lambda entry: (-entry["alerts"], -entry["suppressed"], entry["rule_id"]))
    judged_total = sum(entry["judged"] for entry in out)
    false_total = sum(entry["false_positive"] for entry in out)
    return {
        "start": iso(start) if start is not None else None,
        "end": iso(end) if end is not None else None,
        "rules": out[:max(1, int(limit))],
        "totals": {
            "rules": len(out), "alerts": sum(entry["alerts"] for entry in out),
            "suppressed": sum(entry["suppressed"] for entry in out),
            "judged": judged_total, "false_positive": false_total,
            "false_positive_rate": round(false_total / judged_total, 4) if judged_total else None,
            "noisy_rules": sum(1 for entry in out if entry["noisy"]),
        },
    }
