"""Translators into the Trailgrep query language and rule format.

    from trailgrep.translate import translate

    t = translate("index=aws eventName=ConsoleLogin | stats count by user", source="spl")
    t.query         # the Trailgrep query, or None
    t.rule          # the converted rule (Sigma, or a detection rule file), or None
    t.notes         # what was changed or approximated, and why
    t.warnings      # what may behave differently and deserves a look
    t.unsupported   # what has no equivalent (left out of a query; a refused rule)

`source` is "spl", "sigma", "scanner" or "auto". With "auto" the language is detected:
YAML with a `detection` block is Sigma, YAML with `query_text` is a detection rule file in
the other product's format, and a query is told apart by its spelling (`index=`,
upper-case `AND`, `stats count by` point to SPL; `@index`, `column: value`, `count()` to
the other syntax). A query that could be either is read as SPL.

Nothing here talks to a server or an engine. Every query that is returned has been
through `trailgrep.query.parse`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import yaml

from ..core import yamlnumber
from .result import Notes, TranslateError, Translation, Unsupported
from .scanner import translate_scanner_query
from .scanner_rules import (ConvertedRule, Refusal, RuleConversion, convert_scanner_rule_files,
                            convert_scanner_rules)
from .sigma import (DEFAULT_LICENSE, SigmaConversion, SigmaRefusal, SigmaRule, convert_sigma,
                    convert_sigma_archive, convert_sigma_files)
from .spl import translate_spl

__all__ = [
    "translate", "detect_language", "SOURCES", "Translation", "TranslateError", "Unsupported",
    "translate_spl", "translate_scanner_query", "translate_sigma", "translate_scanner_rule",
    "convert_sigma", "convert_sigma_files", "convert_sigma_archive", "convert_scanner_rules",
    "convert_scanner_rule_files",
    "SigmaRule", "SigmaRefusal", "SigmaConversion", "ConvertedRule", "Refusal",
    "RuleConversion", "DEFAULT_LICENSE", "Notes",
]

SOURCES = ("spl", "sigma", "scanner", "auto")
MAX_TEXT_CHARS = 2000000

# Each sign is (pattern, weight). The language with the larger total wins; SPL wins a tie.
_SPL_SIGNS = [
    (re.compile(r"(?:^|[\s(\[])(?:index|sourcetype|earliest|latest)\s*=", re.M), 3),
    (re.compile(r"(?:^|[\s(])(?:host|source|eventtype|tag)="), 1),
    (re.compile(r"\b(?:AND|OR|NOT)\b"), 2),
    (re.compile(r"\|\s*(?:search|rex|dedup|sort|fields|top|rare|timechart|chart|transaction|"
                r"tstats|spath|iplocation|inputlookup|bin|bucket|fillnull|regex|makeresults|"
                r"eventstats|streamstats|append|join|mvexpand|convert)\b"), 3),
    (re.compile(r"\|\s*(?:stats|timechart|chart)\s+(?:count|c|dc|distinct_count|sum|avg|mean|"
                r"min|max|values|list|latest|earliest|first|last|median|mode|stdev|var|"
                r"perc[0-9]+|p[0-9]+)\b(?!\s*\(\s*\))"), 2),
    (re.compile(r"\bcount\s+(?:as|by)\b|\bcount\s*$", re.I | re.M), 1),
    (re.compile(r"\[\s*(?:\|\s*)?(?:search|inputlookup)\b"), 3),
    (re.compile(r"\bIN\s*\("), 2),
    (re.compile(r"\beval\s+[\w.]+\s*=(?!=)"), 1),
]
_SCANNER_SIGNS = [
    (re.compile(r"@index\b|%ingest\.|@scnr\.|@q\.|@@timerange"), 4),
    (re.compile(r"(?:^|[\s(])`?[A-Za-z_@%*][\w.@%*\[\]-]*`?:\s*(?=[\w\"'(*])", re.M), 2),
    (re.compile(r"\b(?:and|or|not)\b"), 2),
    (re.compile(r"\|\s*(?:groupbycount|countdistinct)\b"), 4),
    (re.compile(r"\|\s*(?:count|head|tail)\s*(?:\||$)", re.M), 1),
    (re.compile(r"\|\s*(?:stats|where|eval|table|rename|head|tail|lookup|count|min|max|avg|"
                r"sum|stdev|var|percentile)\s*\("), 3),
    (re.compile(r"\bcount\(\s*\)|\bpercentile\(\s*[0-9]"), 2),
    (re.compile(r"cidr`|(?<![\w\"])r#{0,4}\"|\{\{|^\s*let\s+\w+\s*=", re.M), 4),
]


def _documents(text: str) -> List[Any]:
    """The YAML mappings in `text`, or nothing when it is not a YAML document of them."""
    if ":" not in text or "\n" not in text.strip():
        return []
    try:
        loaded = [doc for doc in yamlnumber.safe_load_all(text) if doc is not None]
    except (yaml.YAMLError, RecursionError):
        return []
    docs: List[Any] = []
    for doc in loaded:
        docs.extend(doc if isinstance(doc, list) else [doc])
    return [doc for doc in docs if isinstance(doc, dict)]


def _is_sigma(doc: Dict[str, Any]) -> bool:
    return ("detection" in doc and ("logsource" in doc or "title" in doc)) \
        or isinstance(doc.get("correlation"), dict)


def _is_rule_file(doc: Dict[str, Any]) -> bool:
    return "query_text" in doc and "name" in doc


def detect_language(text: str) -> str:
    """"sigma", "scanner" or "spl" for a query or rule text. See the module docstring."""
    if not isinstance(text, str) or not text.strip():
        raise TranslateError("there is nothing to translate")
    documents = _documents(text)
    if any(_is_sigma(doc) for doc in documents):
        return "sigma"
    if any(_is_rule_file(doc) for doc in documents):
        return "scanner"
    spl = sum(weight for pattern, weight in _SPL_SIGNS if pattern.search(text))
    other = sum(weight for pattern, weight in _SCANNER_SIGNS if pattern.search(text))
    return "scanner" if other > spl else "spl"


def translate_sigma(text: Any, source_type: Optional[str] = None, index: Optional[str] = None,
                    case_sensitive: bool = False) -> Translation:
    """Sigma YAML (one rule or several documents) as a Translation. `query` is set when
    exactly one query rule came out; `rules` holds every converted rule."""
    return _rules_translation("sigma", convert_sigma(text, source_type, index, case_sensitive))


def translate_scanner_rule(text: Any, case_sensitive: bool = False,
                           status: Optional[str] = None) -> Translation:
    """A detection rule file in the other product's format as a Translation."""
    return _rules_translation("scanner", convert_scanner_rules(text, case_sensitive, status))


def _rules_translation(source: str, result: Any) -> Translation:
    notes = Notes()
    many = len(result.rules) > 1
    for converted in result.rules:
        lead = "%s: " % converted.title if many else ""
        for note in converted.notes:
            notes.note(lead + note)
        for warning in getattr(converted, "warnings", ()):
            notes.warn(lead + warning)
    refused = []
    for refusal in result.refusals:
        refused.append({"title": refusal.title, "id": getattr(refusal, "sigma_id", None),
                        "reasons": list(refusal.reasons), "source": refusal.source})
        for reason in refusal.reasons:
            notes.missing("%s: %s" % (refusal.title, reason))
    rules = [converted.rule for converted in result.rules]
    query = None
    if len(rules) == 1 and isinstance(rules[0].get("query"), str):
        query = rules[0]["query"].strip()
    return Translation(source, query, rules=rules, notes=notes.notes, warnings=notes.warnings,
                       unsupported=notes.unsupported, refused=refused)


def translate(text: str, source: Optional[str] = "auto", case_sensitive: bool = False,
              source_type: Optional[str] = None, index: Optional[str] = None) -> Translation:
    """Translate a query or a rule into Trailgrep's language.

    source: "spl", "sigma", "scanner" or "auto" (None also means "auto").
    case_sensitive: SPL, Sigma and unquoted values in the other syntax ignore case when
        they compare a whole value; Trailgrep's `=` does not. By default the translation
        keeps the meaning with a `where` stage. With True it writes plain `=` filters.
    source_type, index: for Sigma, the `_type` to use when the log source has no
        pipeline, and an index to limit the rules to.

    Raises TranslateError when the text cannot be read at all. Constructs with no
    equivalent do not raise: they are listed in `unsupported`.
    """
    if not isinstance(text, str) or not text.strip():
        raise TranslateError("there is nothing to translate")
    if len(text) > MAX_TEXT_CHARS:
        raise TranslateError("the text is too long: at most %d characters" % MAX_TEXT_CHARS)
    wanted = "auto" if source is None else str(source).lower()
    if wanted not in SOURCES:
        raise TranslateError("unknown source language %r: use spl, sigma, scanner or auto"
                             % (source,))
    detected = wanted == "auto"
    if detected:
        wanted = detect_language(text)
    if wanted == "spl":
        result = translate_spl(text, case_sensitive)
    elif wanted == "sigma":
        result = translate_sigma(text, source_type, index, case_sensitive)
    elif any(_is_rule_file(doc) for doc in _documents(text)):
        result = translate_scanner_rule(text, case_sensitive)
    else:
        result = translate_scanner_query(text, case_sensitive)
    result.detected = detected
    return result
