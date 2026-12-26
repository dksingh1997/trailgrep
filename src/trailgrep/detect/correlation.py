"""Correlation rules: match detections of several rules for one entity.

    matches = correlate(rule, detections, now)

A correlation rule reads detections, not raw logs (docs/spec/detections.md, section 1).
It fires for an entity value when the member rules have detections for that value inside
`[now - within, now)`:

- `sequence`: one detection per listed rule, each at or after the one before it;
- `all_of`: at least one detection of every listed rule, in any order;
- `any_of`: detections of at least `count` different listed rules.

An entry of any of these lists may name several rules joined by `|`
(`a.forwards | a.hides`): a detection of any one of them is a detection of that entry,
and the entry counts once.

The time of a detection is its `event_time` (the newest sample event), so two rules that
were evaluated in the same minute still have an order. Suppressed detections count: they
say the behaviour happened again, even though nobody was told twice.
"""

from __future__ import annotations

from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from .alerting import _leaves, epoch
from .rules import Rule, alternatives

__all__ = ["correlate", "entity_value", "detection_time", "Match"]


class Match(NamedTuple):
    entity: str
    detections: List[Dict[str, Any]]   # the member detections that satisfied the rule


def detection_time(detection: Dict[str, Any]) -> Optional[float]:
    for key in ("event_time", "window_end", "_time", "time"):
        moment = epoch(detection.get(key))
        if moment is not None:
            return moment
    return None


def entity_value(detection: Dict[str, Any], field: str) -> Optional[str]:
    """The value of the entity field for one detection: its `group` value for that field,
    else the field in its sample events, else the field on the record itself. A scalar
    under `entity` (rule tests may write it that way) wins over all of these."""
    direct = detection.get("entity")
    if isinstance(direct, (str, int, float)) and not isinstance(direct, bool):
        return str(direct)
    group = detection.get("group")
    if isinstance(group, dict) and group.get(field) not in (None, ""):
        return str(group[field])
    getter = _leaves(field)
    for sample in detection.get("samples") or []:
        if isinstance(sample, dict):
            leaves = getter(sample)
            if leaves:
                return str(leaves[0])
    leaves = getter(detection)
    return str(leaves[0]) if leaves else None


def _sequence(order: Sequence[str], by_rule: Dict[str, List[Tuple[float, int, Dict[str, Any]]]]
              ) -> Optional[List[Dict[str, Any]]]:
    """The earliest chain: for each step, the earliest detection of that rule at or after
    the previous step that is not already part of the chain."""
    chain: List[Dict[str, Any]] = []
    used = set()
    after = None
    for rule_id in order:
        picked = None
        for moment, number, detection in by_rule.get(rule_id, ()):
            if number in used or (after is not None and moment < after):
                continue
            picked = (moment, number, detection)
            break
        if picked is None:
            return None
        used.add(picked[1])
        after = picked[0]
        chain.append(picked[2])
    return chain


def correlate(rule: Rule, detections: Sequence[Dict[str, Any]], now: float) -> List[Match]:
    """Entity values for which `rule` fires at `now`, in order of entity value."""
    if not rule.is_correlation or not rule.entity:
        return []
    within = float(rule.within or rule.window)
    start = float(now) - within
    members = set(rule.members)
    by_entity: Dict[str, Dict[str, List[Tuple[float, int, Dict[str, Any]]]]] = {}
    for number, detection in enumerate(detections):
        rule_id = detection.get("rule_id")
        if rule_id not in members:
            continue
        moment = detection_time(detection)
        if moment is None or not (start <= moment < float(now)):
            continue
        value = entity_value(detection, rule.entity)
        if value is None or value == "":
            continue
        by_entity.setdefault(value, {}).setdefault(rule_id, []).append(
            (moment, number, detection))
    matches: List[Match] = []
    for value in sorted(by_entity):
        by_rule = {}
        # One list per entry as it is written: the detections of all its alternatives.
        for step in rule.steps:
            found = [item for name in alternatives(step)
                     for item in by_entity[value].get(name, ())]
            if found:
                found.sort(key=lambda item: (item[0], str(item[2].get("detection_id") or ""),
                                             item[1]))
                by_rule[step] = found
        if rule.sequence:
            chain = _sequence(rule.sequence, by_rule)
        elif rule.all_of:
            chain = [by_rule[rule_id][0][2] for rule_id in rule.all_of] \
                if all(rule_id in by_rule for rule_id in rule.all_of) else None
        else:
            present = [rule_id for rule_id in rule.any_of if rule_id in by_rule]
            chain = [by_rule[rule_id][0][2] for rule_id in present] \
                if len(present) >= rule.any_of_count else None
        if chain:
            matches.append(Match(value, chain))
    return matches
