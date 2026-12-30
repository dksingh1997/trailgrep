"""The entity risk score: how much the alerts of the last days point at one entity.

The score is a whole number from 0 to 100 and a list of the lines it is the sum of. It
is worked out when it is asked for, from the alerts the caller may see; nothing is
stored, nothing is learned, and the same alerts, watchlist and settings always give the
same score.

    score = min(100, rule lines + tactic line + watchlist line)

    rule line     One for each rule that has alerts on the entity in the window. An
                  alert is worth `severity weight x state factor`. The alert of the rule
                  that is worth most counts in full; the next `repeat.limit` alerts add
                  `repeat.factor` of their worth each; further alerts add nothing. So
                  ten alerts of one rule say less than two alerts of two rules.
    tactic line   `tactics.each` for every ATT&CK tactic after the first among the
                  alerts that are worth something, at most `tactics.max`.
    watchlist     `watchlist`, when the entity is on the watchlist.

Every line is rounded to a whole number (halves up) before the lines are added, and a
score over 100 gets a last line that takes the excess off, so `reasons` always add up to
`score` exactly.

The state of an alert is its verdict when the verdict dismisses it (`false_positive`,
`benign`, `duplicate`), else `true_positive` or `closed` once it is closed, else its
status (`open`, `acknowledged`).

The weights are the setting `entity_risk` (`DEFAULTS` here, `problem` checks an
override). The levels are fixed: `LEVELS`.

One pass over the alert store answers for every entity (`gather`): the alerts created in
the window, newest first, at most `MAX_ALERTS` of them, each as the caller may see it
(their `trailgrep.server.visibility.Visibility`). An alert the caller may not see gives no
points, so two callers can see two scores for one entity. The list, the page and the
watchlist all read the score through `gather` and `score`, which is what makes it the
same number wherever one caller sees the entity.
"""

import math
import os
from fractions import Fraction
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from trailgrep.store.errors import ValidationError
from trailgrep.store.records import timestamp

from .alerts import alert_entities
from .quoting import fold

__all__ = ["SETTING", "DEFAULTS", "LEVELS", "MAX_ALERTS", "SEVERITIES", "STATES", "TACTICS",
           "Config", "Fact", "Alerts", "problem", "load", "gather", "score", "level_of",
           "state_of", "tactics_of", "check_min_risk"]

#: The name of the setting that holds the overrides.
SETTING = "entity_risk"
#: The most alerts one pass reads: `TRAILGREP_ENTITIES_RISK_ALERTS`, from 100 to
#: 1,000,000. A window that holds more is scored from the newest ones, and the score
#: says so (`partial`).
MAX_ALERTS_VARIABLE = "TRAILGREP_ENTITIES_RISK_ALERTS"
DEFAULT_MAX_ALERTS = 2000


def _max_alerts() -> int:
    """`TRAILGREP_ENTITIES_RISK_ALERTS`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 100 to 1,000,000."""
    text = os.environ.get(MAX_ALERTS_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_MAX_ALERTS
    except ValueError:
        found = DEFAULT_MAX_ALERTS
    return max(100, min(found, 1000000))


MAX_ALERTS = _max_alerts()
_PAGE = 1000
WEEK_SECONDS = 7 * 86400

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATES = ("open", "acknowledged", "true_positive", "closed", "false_positive", "benign",
          "duplicate")
_DISMISSED = ("false_positive", "benign", "duplicate")
#: ATT&CK enterprise tactics as rule tags name them (`attack.<tactic>`), in matrix
#: order. The same list as `trailgrep.detect.rules.TACTICS`.
TACTICS = (
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
)
_TACTIC_PREFIXES = ("attack.", "tactic:", "tactic.")

#: A score at or above the number has the level; 0 is `none`. Fixed, not a setting.
LEVELS = (("critical", 75), ("high", 50), ("medium", 25), ("low", 1))

DEFAULTS = {
    "window_days": 7,
    "severity": {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0},
    "state": {"open": 1, "acknowledged": 0.5, "true_positive": 0.25, "closed": 0.25,
              "false_positive": 0, "benign": 0, "duplicate": 0},
    "repeat": {"factor": 0.25, "limit": 4},
    "watchlist": 10,
    "tactics": {"each": 10, "max": 30},
}  # type: Dict[str, Any]

#: name -> (lowest, highest, whole numbers only) for the plain numbers, or the same for
#: each key of an object.
_RULES = {
    "window_days": (1, 90, True),
    "severity": dict((name, (0, 100, False)) for name in SEVERITIES),
    "state": dict((name, (0, 1, False)) for name in STATES),
    "repeat": {"factor": (0, 1, False), "limit": (0, 50, True)},
    "watchlist": (0, 100, False),
    "tactics": {"each": (0, 100, False), "max": (0, 100, False)},
}  # type: Dict[str, Any]


# --------------------------------------------------------------------------- settings


def _number_problem(value: Any, low: float, high: float, whole: bool) -> Optional[str]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "must be a number"
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return "must be a number"
    if whole and not (isinstance(value, int) or float(value).is_integer()):
        return "must be a whole number"
    if value < low or value > high:
        return "must be from %s to %s" % (low, high)
    return None


def problem(value: Any) -> Optional[Tuple[str, str]]:
    """What is wrong with a value for the `entity_risk` setting, as `(path, message)`,
    or None. The path is dotted and empty for the value itself. A value names only what
    it changes; the rest keeps its default."""
    if not isinstance(value, dict):
        return "", ("entity_risk must be an object with any of: %s"
                    % ", ".join(sorted(_RULES)))
    for name, given in value.items():
        rule = _RULES.get(name) if isinstance(name, str) else None
        if rule is None:
            return str(name), ("%s is not a setting of entity_risk; it takes: %s"
                               % (name, ", ".join(sorted(_RULES))))
        if isinstance(rule, tuple):
            found = _number_problem(given, *rule)
            if found:
                return name, "%s %s" % (name, found)
            continue
        if not isinstance(given, dict):
            return name, "%s must be an object with any of: %s" % (name, ", ".join(rule))
        for key, number in given.items():
            if key not in rule:
                return "%s.%s" % (name, key), (
                    "%s is not a key of %s; it takes: %s" % (key, name, ", ".join(rule)))
            found = _number_problem(number, *rule[key])
            if found:
                return "%s.%s" % (name, key), "%s.%s %s" % (name, key, found)
    return None


def _exact(value: Any) -> Fraction:
    """A setting as an exact number: 0.25 is one quarter, not the nearest binary
    fraction, so a line that ends on a half always rounds the same way."""
    if isinstance(value, int):
        return Fraction(value)
    return Fraction(repr(float(value)))


def _plain(value: Fraction) -> Any:
    return int(value) if value.denominator == 1 else float(value)


def _half_up(value: Fraction) -> int:
    return int(math.floor(value + Fraction(1, 2)))


class Config(object):
    """The weights in force: the defaults with the overrides of the setting on top."""

    def __init__(self, overrides: Any = None):
        if overrides is not None:
            found = problem(overrides)
            if found is not None:
                raise ValidationError(found[1], field=found[0] or None)
        merged = {}  # type: Dict[str, Any]
        for name, default in DEFAULTS.items():
            given = (overrides or {}).get(name)
            if isinstance(default, dict):
                merged[name] = dict(default, **(given or {}))
            else:
                merged[name] = default if given is None else given
        self.values = merged
        self.window_days = int(merged["window_days"])
        self.severity = dict((name, _exact(number))
                             for name, number in merged["severity"].items())
        self.state = dict((name, _exact(number)) for name, number in merged["state"].items())
        self.repeat_factor = _exact(merged["repeat"]["factor"])
        self.repeat_limit = int(merged["repeat"]["limit"])
        self.watchlist = _exact(merged["watchlist"])
        self.tactic_each = _exact(merged["tactics"]["each"])
        self.tactic_max = _exact(merged["tactics"]["max"])

    @property
    def window_seconds(self) -> int:
        return self.window_days * 86400


def load(store: Any) -> Config:
    """The weights of this server: its `entity_risk` setting over the defaults. A stored
    value that does not pass `problem` (written before this module checked it) is not
    half applied: the defaults are used."""
    try:
        stored = store.get_setting(SETTING)
    except Exception:  # noqa: BLE001 - a store without settings scores with the defaults
        stored = None
    if stored is None or problem(stored) is not None:
        return Config()
    return Config(stored)


def _settings_hook(body: Dict[str, Any], ctx: Any) -> None:
    """Refuse a value for the `entity_risk` setting that the score could not use."""
    if body.get("name") != SETTING:
        return
    found = problem(body.get("value"))
    if found is not None:
        raise ValidationError(found[1], field="value.%s" % found[0] if found[0] else "value")


def _register_hook() -> None:
    from trailgrep.store import KINDS, add_validator
    hooks = KINDS["settings"].validators if "settings" in KINDS else None
    if hooks is not None and not any(getattr(hook, "__name__", "") == "_settings_hook"
                                     and getattr(hook, "__module__", "") == __name__
                                     for hook in hooks):
        add_validator("settings", _settings_hook)


_register_hook()


def check_min_risk(value: Any) -> int:
    """`min_risk` as a whole number from 0 to 100."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
        raise ValidationError("min_risk must be a whole number from 0 to 100",
                              field="min_risk")
    return value


# --------------------------------------------------------------------------- alerts


class Fact(NamedTuple):
    """What the score needs of one alert."""

    alert_id: str
    rule_id: str
    rule_name: Optional[str]
    severity: str
    state: str
    tactics: Tuple[str, ...]
    created_at: str


def state_of(body: Dict[str, Any]) -> str:
    """The state an alert is weighted by: a verdict that dismisses it wins, a closed
    alert is its verdict (`true_positive`) or `closed` without one, anything else is its
    status."""
    verdict = body.get("resolution")
    if verdict in _DISMISSED:
        return str(verdict)
    status = body.get("status") or "open"
    if status == "closed":
        return "true_positive" if verdict == "true_positive" else "closed"
    return "acknowledged" if status == "acknowledged" else "open"


def tactics_of(body: Dict[str, Any]) -> Tuple[str, ...]:
    """The ATT&CK tactics an alert's tags name, in matrix order. `attack.t1098` is a
    technique, not a tactic, and is not counted."""
    found = set()  # type: Set[str]
    tags = body.get("tags")
    for tag in tags if isinstance(tags, list) else ():
        if not isinstance(tag, str):
            continue
        name = tag.strip().lower()
        for prefix in _TACTIC_PREFIXES:
            if name.startswith(prefix):
                name = name[len(prefix):].replace("_", "-")
                if name in TACTICS:
                    found.add(name)
                break
    return tuple(name for name in TACTICS if name in found)


Key = Tuple[str, str]


class Alerts(object):
    """One pass over the alert store, as one caller may see it.

        facts      entity -> the alerts of the risk window that name it
        week       entity -> how many alerts of the last seven days name it
        spellings  entity -> the value as an alert wrote it
        cut        the risk window holds more alerts than were read
        week_cut   the last seven days hold more alerts than were read
        read       how many alert records were read
    """

    def __init__(self, config: Config, now: float):
        self.config = config
        self.end = float(now)
        self.start = self.end - config.window_seconds
        self.facts = {}  # type: Dict[Key, List[Fact]]
        self.week = {}  # type: Dict[Key, int]
        self.spellings = {}  # type: Dict[Key, str]
        self.cut = False
        self.week_cut = False
        self.read = 0

    def window(self) -> Dict[str, Any]:
        return {"start": timestamp(self.start)[:19] + "Z",
                "end": timestamp(self.end)[:19] + "Z", "days": self.config.window_days}

    def of(self, kind: str, value: str, watched: bool = False) -> Dict[str, Any]:
        """The score of one entity. `watched` is whether it is on the watchlist, for a
        caller who may know that."""
        return score(self.facts.get((kind, fold(kind, value)), ()), watched, self.config,
                     window=self.window(), partial=self.cut)


def _visible(record: Any, view: Any) -> Optional[Dict[str, Any]]:
    body = record.body if isinstance(getattr(record, "body", None), dict) else {}
    if view is None or getattr(view, "unrestricted", False):
        return body
    return view.alert(dict(body, id=record.id))


def gather(store: Any, now: float, view: Any = None, config: Optional[Config] = None,
           limit: int = MAX_ALERTS, only: Optional[Key] = None) -> Alerts:
    """Read the alerts that the scores of this moment are made of: those created in the
    risk window or in the last seven days (the longer of the two), newest first, at most
    `limit`. `view` is the caller's `Visibility`; an alert outside their data scope is
    skipped, and a value their role hides in one is not found in it. `only` keeps the
    facts of one entity (the page), which is still the same pass."""
    config = config if config is not None else load(store)
    out = Alerts(config, now)
    risk_since = timestamp(out.start)
    week_since = timestamp(out.end - WEEK_SECONDS)
    since = min(risk_since, week_since)
    cursor = None
    oldest = None  # type: Optional[str]
    more = False
    while True:
        size = min(_PAGE, limit - out.read)
        if size < 1:
            more = True
            break
        page = store.list("alerts", {"created_at": {"gte": since}}, limit=size,
                          cursor=cursor, order="desc")
        for record in page.items:
            out.read += 1
            created = str(getattr(record, "created_at", "") or "")
            oldest = created
            body = _visible(record, view)
            if body is None:
                continue
            named = {}  # type: Dict[Key, str]
            for kind, value in alert_entities(body):
                named.setdefault((kind, fold(kind, value)), value)
            if only is not None:
                named = dict((key, value) for key, value in named.items() if key == only)
            if not named:
                continue
            fact = None
            if created >= risk_since:
                severity = body.get("severity")
                rule_id = body.get("rule_id")
                name = body.get("rule_name")
                fact = Fact(str(record.id), rule_id if isinstance(rule_id, str) else "",
                            name if isinstance(name, str) and name else None,
                            severity if isinstance(severity, str) else "",
                            state_of(body), tactics_of(body), created)
            for key, value in named.items():
                out.spellings.setdefault(key, value)
                if created >= week_since:
                    out.week[key] = out.week.get(key, 0) + 1
                if fact is not None:
                    out.facts.setdefault(key, []).append(fact)
        cursor = page.next_cursor
        if cursor is None:
            break
    if more and oldest is not None:
        # Alerts older than the oldest one read were left out. They matter to a figure
        # only when its window reaches further back than that.
        out.cut = oldest >= risk_since
        out.week_cut = oldest >= week_since
    return out


# --------------------------------------------------------------------------- the score


def level_of(points: int) -> str:
    for name, least in LEVELS:
        if points >= least:
            return name
    return "none"


def _count(number: int, word: str) -> str:
    return "%s %s%s" % (format(number, ","), word, "" if number == 1 else "s")


def _text(value: Fraction) -> str:
    plain = _plain(value)
    return str(plain) if isinstance(plain, int) else ("%.4f" % plain).rstrip("0").rstrip(".")


def _rule_line(rule_id: str, facts: Sequence[Fact], config: Config) -> Dict[str, Any]:
    worth = []
    for fact in facts:
        weight = config.severity.get(fact.severity, Fraction(0))
        factor = config.state.get(fact.state, Fraction(0))
        worth.append((weight * factor, weight, factor, fact))
    # The alert worth most first; among equals the newest, then by id, so the order
    # (and with it the line) never depends on how the store returned them.
    worth.sort(key=lambda item: item[3].alert_id)
    worth.sort(key=lambda item: item[3].created_at, reverse=True)
    worth.sort(key=lambda item: item[0], reverse=True)
    parts = []
    total = Fraction(0)
    repeats = Fraction(0)
    for number, (value, weight, factor, fact) in enumerate(worth[:1 + config.repeat_limit]):
        share = Fraction(1) if number == 0 else config.repeat_factor
        total += value * share
        if number:
            repeats += value * share
        parts.append({"alert_id": fact.alert_id, "severity": fact.severity or None,
                      "state": fact.state, "weight": _plain(weight),
                      "factor": _plain(factor), "share": _plain(share),
                      "value": _plain(value * share)})
    lead = worth[0]
    name = next((fact.rule_name for fact in facts if fact.rule_name), None) or rule_id \
        or "no rule"
    text = "%s of rule %s. The one worth most counts in full: %s, %s, %s x %s = %s." % (
        _count(len(facts), "alert"), name, lead[3].severity or "no severity",
        lead[3].state.replace("_", " "), _text(lead[1]), _text(lead[2]), _text(lead[0]))
    if len(parts) > 1:
        text += " The next %d count%s at %s of %s worth: +%s." % (
            len(parts) - 1, "s" if len(parts) == 2 else "", _text(config.repeat_factor),
            "its" if len(parts) == 2 else "their", _text(repeats))
    if len(facts) > len(parts):
        text += " %s more add%s nothing." % (
            len(facts) - len(parts), "s" if len(facts) - len(parts) == 1 else "")
    return {"what": "rule", "points": _half_up(total), "rule_id": rule_id or None,
            "rule_name": name if name != "no rule" else None, "alerts": len(facts),
            "counted": len(parts), "parts": parts, "text": text}


def score(facts: Sequence[Fact], watched: bool = False, config: Optional[Config] = None,
          window: Optional[Dict[str, Any]] = None, partial: bool = False) -> Dict[str, Any]:
    """The risk of one entity from the alerts that name it (`gather` found them) and
    whether it is watched:

        {"score": 0-100, "level": "none|low|medium|high|critical",
         "reasons": [{"what": "rule|tactics|watchlist|cap", "points": int, "text": ...}],
         "alerts": how many alerts were looked at, "window": {...}, "partial": bool}

    The `points` of the reasons add up to `score`. `partial` says the window held more
    alerts than were read, so the score may be too low.
    """
    config = config if config is not None else Config()
    by_rule = {}  # type: Dict[str, List[Fact]]
    for fact in facts:
        by_rule.setdefault(fact.rule_id, []).append(fact)
    reasons = [_rule_line(rule_id, found, config) for rule_id, found in by_rule.items()]
    reasons.sort(key=lambda line: (-line["points"], line["rule_id"] or ""))

    tactics = set()  # type: Set[str]
    for fact in facts:
        if config.severity.get(fact.severity, Fraction(0)) \
                * config.state.get(fact.state, Fraction(0)) > 0:
            tactics.update(fact.tactics)
    if len(tactics) >= 2:
        bonus = _half_up(min(config.tactic_max, config.tactic_each * (len(tactics) - 1)))
        if bonus:
            names = [name for name in TACTICS if name in tactics]
            reasons.append({
                "what": "tactics", "points": bonus, "tactics": names,
                "text": "Its alerts are in %d ATT&CK tactics (%s): %s for each tactic "
                        "after the first, at most %s."
                        % (len(names), ", ".join(names), _text(config.tactic_each),
                           _text(config.tactic_max))})
    if watched:
        bonus = _half_up(config.watchlist)
        if bonus:
            reasons.append({"what": "watchlist", "points": bonus,
                            "text": "It is on the watchlist."})
    total = sum(line["points"] for line in reasons)
    if total > 100:
        reasons.append({"what": "cap", "points": 100 - total,
                        "text": "The lines add up to %d; the score stops at 100." % total})
        total = 100
    return {"score": total, "level": level_of(total), "reasons": reasons,
            "alerts": len(facts), "window": window, "partial": bool(partial)}
