"""What a translation returns, and the errors translators raise.

A `Translation` holds either a query (SPL and competitor syntax) or one or more rules
(Sigma and competitor rule files), with three lists that say how far to trust it:

- `notes`: things that were changed or approximated, and why.
- `warnings`: things that may behave differently and deserve a look.
- `unsupported`: constructs that have no equivalent. For a query they were left out of
  the output; for a rule they are the reasons the rule was refused.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

__all__ = ["Translation", "TranslateError", "Unsupported", "Notes"]


class TranslateError(ValueError):
    """The input could not be read at all (bad syntax, wrong kind of document)."""

    def __init__(self, message: str, position: Optional[int] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.position = position


class Unsupported(Exception):
    """A construct with no faithful equivalent. `what` names it; `suggestion` says what
    to do instead."""

    def __init__(self, what: str, suggestion: Optional[str] = None):
        Exception.__init__(self, what)
        self.what = what
        self.suggestion = suggestion

    def __str__(self) -> str:
        if self.suggestion:
            return "%s. %s" % (self.what.rstrip("."), self.suggestion)
        return self.what


class Notes(object):
    """Collects notes and warnings without repeating one."""

    def __init__(self) -> None:
        self.notes: List[str] = []
        self.warnings: List[str] = []
        self.unsupported: List[str] = []

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def warn(self, text: str) -> None:
        if text not in self.warnings:
            self.warnings.append(text)

    def missing(self, text: str) -> None:
        if text not in self.unsupported:
            self.unsupported.append(text)

    def merge(self, other: "Notes") -> None:
        for text in other.notes:
            self.note(text)
        for text in other.warnings:
            self.warn(text)
        for text in other.unsupported:
            self.missing(text)


class Translation(object):
    """The result of `translate`.

    source: the language the input was read as: "spl", "sigma" or "scanner".
    query: the converted query text, or None.
    rule: the first converted rule (a dict in the rule file format), or None.
    rules: every converted rule when the input held several.
    refused: `{"title", "id", "reasons"}` for each rule that was not converted.
    earliest, latest: a time range found inside the query text (SPL `earliest=`), kept
        as written because the time range is passed beside a Trailgrep query, not in it.
    complete: False when something in `unsupported` was left out of `query`.
    """

    def __init__(self, source: str, query: Optional[str] = None,
                 rule: Optional[Dict[str, Any]] = None,
                 rules: Optional[List[Dict[str, Any]]] = None,
                 notes: Optional[List[str]] = None, warnings: Optional[List[str]] = None,
                 unsupported: Optional[List[str]] = None,
                 refused: Optional[List[Dict[str, Any]]] = None,
                 earliest: Optional[str] = None, latest: Optional[str] = None,
                 detected: bool = False):
        self.source = source
        self.query = query
        self.rules: List[Dict[str, Any]] = list(rules or ([rule] if rule else []))
        self.rule = rule if rule is not None else (self.rules[0] if self.rules else None)
        self.notes: List[str] = list(notes or [])
        self.warnings: List[str] = list(warnings or [])
        self.unsupported: List[str] = list(unsupported or [])
        self.refused: List[Dict[str, Any]] = list(refused or [])
        self.earliest = earliest
        self.latest = latest
        self.detected = detected

    @property
    def ok(self) -> bool:
        """True when there is something to use: a query or at least one rule."""
        return self.query is not None or bool(self.rules)

    @property
    def complete(self) -> bool:
        return self.ok and not self.unsupported and not self.refused

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "source": self.source, "detected": self.detected, "query": self.query,
            "rule": self.rule, "notes": list(self.notes), "warnings": list(self.warnings),
            "unsupported": list(self.unsupported), "complete": self.complete,
        }
        if len(self.rules) > 1:
            out["rules"] = list(self.rules)
        if self.refused:
            out["refused"] = list(self.refused)
        if self.earliest is not None or self.latest is not None:
            # Named as the search API names them: pass these as `start` and `end`.
            out["time_range"] = {"start": self.earliest, "end": self.latest}
        return out

    def __repr__(self) -> str:
        what = "query=%r" % self.query if self.query is not None else "rules=%d" % len(self.rules)
        return "Translation(%s, %s, notes=%d, warnings=%d, unsupported=%d)" % (
            self.source, what, len(self.notes), len(self.warnings), len(self.unsupported))
