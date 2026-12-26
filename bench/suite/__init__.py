"""The benchmark suite: thirty queries and twenty investigation questions.

Both lists are YAML files whose literal values are placeholders such as
`{{ scenario.stolen_key_exfil.entities.attacker_ip }}`. A placeholder is a dotted path
into a context built from a dataset's `answer_key.json`, so the same suite hits real
data in every generated dataset, whatever its seed and size.

    from bench.suite import load_answer_key, build_context, load_queries
    context = build_context(load_answer_key("/data/bench"))
    for query in load_queries(context):
        print(query["id"], query["query"], query["start"], query["end"])

Context layout:

    time_range.start, .end, .start_epoch, .end_epoch, .last_day_start
    sample.<name>                    busy ordinary entities (see bench.gen.run.sample_entities)
    derived.<name>                   fragments cut from the sample, for substring queries
    scenario.<scenario>.<...>        the first answer-key record of each scenario
    world.<...>                      the `world` object of the answer key
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
QUERIES_PATH = os.path.join(HERE, "queries.yaml")
INVESTIGATIONS_PATH = os.path.join(HERE, "investigations.yaml")

CLASSES = (
    "lookup",
    "rare_token",
    "substring",
    "count_by_field",
    "time_histogram",
    "entity_timeline",
)
SHAPES = ("events", "table")
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")
WHOLE = re.compile(r"^\s*\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}\s*$")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?")


class SuiteError(ValueError):
    """A suite file is malformed, or a placeholder has no value in the context."""


# -- time ------------------------------------------------------------------------------


def to_epoch(value: Any) -> int:
    """Epoch seconds from an RFC 3339 string (`2026-12-20T10:00:00Z`) or a number."""
    if isinstance(value, bool):
        raise SuiteError("not a time: %r" % (value,))
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1]
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            parsed = datetime.strptime(text, pattern)
        except ValueError:
            continue
        return int(parsed.replace(tzinfo=timezone.utc).timestamp())
    raise SuiteError("not a time: %r" % (value,))


def to_iso(epoch: int) -> str:
    """`2026-12-20T10:00:00Z` from epoch seconds."""
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- context and placeholders ----------------------------------------------------------


def load_answer_key(path: str) -> Dict[str, Any]:
    """Read `answer_key.json`. `path` is the file or the dataset folder that holds it."""
    if os.path.isdir(path):
        path = os.path.join(path, "answer_key.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def build_context(answer_key: Dict[str, Any]) -> Dict[str, Any]:
    """The values placeholders can refer to, built from an answer key."""
    time_range = dict(answer_key["time_range"])
    start, end = to_epoch(time_range["start"]), to_epoch(time_range["end"])
    time_range.setdefault("start_epoch", start)
    time_range.setdefault("end_epoch", end)
    time_range["last_day_start"] = to_iso(max(start, end - 86400))
    sample = dict(answer_key["world"]["sample"])
    scenarios = {}  # type: Dict[str, Any]
    for record in answer_key.get("scenarios", []):
        scenarios.setdefault(record["scenario"], record)
    local = sample["employee_email"].split("@")[0]
    derived = {
        "employee_surname": local.split(".")[-1],
        "repository_name": sample["repository"].split("/")[-1],
        "bucket_suffix": sample["bucket"].split("-", 2)[-1],
    }
    return {
        "time_range": time_range,
        "sample": sample,
        "derived": derived,
        "scenario": scenarios,
        "world": answer_key["world"],
    }


def resolve(path: str, context: Dict[str, Any]) -> Any:
    """The value at a dotted path. List items are addressed by number: `facts.usual_ips.0`."""
    node = context  # type: Any
    walked = []
    for part in path.split("."):
        walked.append(part)
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, (list, tuple)) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            raise SuiteError(
                "placeholder {{ %s }} has no value (stopped at %r)" % (path, ".".join(walked))
            )
    return node


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list, tuple)):
        raise SuiteError(
            "a placeholder inside text must name a single value, not %s" % type(value).__name__
        )
    return str(value)


def substitute(text: str, context: Dict[str, Any]) -> str:
    """Replace every `{{ dotted.path }}` in `text` with its value from the context."""
    return PLACEHOLDER.sub(lambda match: _text(resolve(match.group(1), context)), text)


def render(value: Any, context: Dict[str, Any]) -> Any:
    """Substitute placeholders throughout strings, lists and mappings.

    A string that is one placeholder and nothing else becomes the value itself, so
    numbers, booleans and lists keep their type.
    """
    if isinstance(value, str):
        whole = WHOLE.match(value)
        if whole:
            return resolve(whole.group(1), context)
        return substitute(value, context)
    if isinstance(value, list):
        return [render(item, context) for item in value]
    if isinstance(value, dict):
        return dict((key, render(item, context)) for key, item in value.items())
    return value


def placeholders(value: Any) -> List[str]:
    """Every placeholder path used in a string, list or mapping, in order of appearance."""
    found = []  # type: List[str]
    if isinstance(value, str):
        found.extend(PLACEHOLDER.findall(value))
    elif isinstance(value, list):
        for item in value:
            found.extend(placeholders(item))
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(placeholders(item))
    return found


def needed_scenarios(entry: Dict[str, Any]) -> List[str]:
    """Names of the scenarios an entry's placeholders refer to."""
    names = []  # type: List[str]
    for path in placeholders(entry):
        parts = path.split(".")
        if parts[0] == "scenario" and len(parts) > 1 and parts[1] not in names:
            names.append(parts[1])
    return names


# -- loading ---------------------------------------------------------------------------


def _load_yaml(path: str, top: str) -> List[Dict[str, Any]]:
    import yaml

    with open(path, "r", encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    entries = document.get(top) if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise SuiteError("%s: expected a top-level `%s` list" % (path, top))
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            raise SuiteError("%s: every entry needs an id" % path)
        if entry["id"] in seen:
            raise SuiteError("%s: duplicate id %s" % (path, entry["id"]))
        seen.add(entry["id"])
    return entries


def _usable(entry: Dict[str, Any], context: Dict[str, Any], strict: bool) -> bool:
    """False when the entry needs a scenario the dataset does not have (and not strict)."""
    missing = [name for name in needed_scenarios(entry) if name not in context["scenario"]]
    if missing and strict:
        raise SuiteError(
            "%s needs scenario %s, which the answer key does not have" % (entry["id"], missing[0])
        )
    return not missing


def load_queries(
    context: Optional[Dict[str, Any]] = None, path: str = QUERIES_PATH, strict: bool = True
) -> List[Dict[str, Any]]:
    """The benchmark queries.

    Without a context the entries come back as written, placeholders and all. With one,
    placeholders are filled in and `start` and `end` become epoch seconds (the whole
    dataset when the entry gives none). `strict=False` leaves out entries whose scenario
    is missing from the dataset instead of raising.
    """
    entries = _load_yaml(path, "queries")
    for entry in entries:
        for name in ("class", "description", "shape", "query"):
            if not entry.get(name):
                raise SuiteError("query %s has no %s" % (entry["id"], name))
        if entry["class"] not in CLASSES:
            raise SuiteError("query %s: unknown class %s" % (entry["id"], entry["class"]))
        if entry["shape"] not in SHAPES:
            raise SuiteError("query %s: shape must be events or table" % entry["id"])
    if context is None:
        return entries
    out = []
    for entry in entries:
        if not _usable(entry, context, strict):
            continue
        done = render(entry, context)
        done["query"] = " ".join(done["query"].split())
        done["start"] = to_epoch(done.get("start") or context["time_range"]["start"])
        done["end"] = to_epoch(done.get("end") or context["time_range"]["end"])
        if done["end"] <= done["start"]:
            raise SuiteError("query %s: end is not after start" % entry["id"])
        done["baseline"] = done.get("baseline") or {}
        out.append(done)
    return out


def load_investigations(
    context: Optional[Dict[str, Any]] = None, path: str = INVESTIGATIONS_PATH, strict: bool = True
) -> List[Dict[str, Any]]:
    """The investigation questions, with ground-truth answers when a context is given."""
    entries = _load_yaml(path, "investigations")
    for entry in entries:
        if (
            not entry.get("question")
            or not isinstance(entry.get("answer"), dict)
            or not entry["answer"]
        ):
            raise SuiteError(
                "investigation %s needs a question and an answer mapping" % entry["id"]
            )
    if context is None:
        return entries
    return [render(entry, context) for entry in entries if _usable(entry, context, strict)]


# -- query text helpers ----------------------------------------------------------------


def split_query(text: str) -> Tuple[str, str]:
    """Split a query into its filter and its stages at the first `|` outside quotes.

    `a:"x|y" | count` gives `('a:"x|y"', 'count')`. The stages come back without the
    leading bar; they are empty for a query that has none.
    """
    quote = ""
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote != "`":
                index += 1
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char == "|":
            return text[:index].strip(), text[index + 1 :].strip()
        index += 1
    return text.strip(), ""


def count_query(text: str) -> str:
    """The query that counts the events `text`'s filter matches."""
    filter_text, _stages = split_query(text)
    return "%s | count" % (filter_text or "*")


def scope_query(text: str, index_glob: str) -> str:
    """Restrict a query to the indexes matching `index_glob` by adding an `_index` term."""
    filter_text, stages = split_query(text)
    scoped = "_index=%s" % index_glob
    if filter_text and filter_text != "*":
        scoped = "%s (%s)" % (scoped, filter_text)
    return "%s | %s" % (scoped, stages) if stages else scoped


# -- grading investigation answers -----------------------------------------------------


def _norm(value: Any) -> str:
    return " ".join(str(value).strip().lower().split())


def _in_text(expected: Any, text: str, tolerance: float) -> bool:
    """True when a free-text reply states `expected`."""
    if isinstance(expected, bool):
        words = set(re.findall(r"[a-z]+", text))
        yes = bool(words & set(("yes", "true")))
        no = bool(words & set(("no", "not", "false", "none", "never")))
        return (yes and not no) if expected else (no and not yes)
    if isinstance(expected, (int, float)):
        for found in re.findall(r"(?<![\w.])-?\d[\d,]*(?:\.\d+)?(?![\w])", text):
            try:
                if abs(float(found.replace(",", "")) - float(expected)) <= tolerance:
                    return True
            except ValueError:
                continue
        return False
    if isinstance(expected, (list, tuple)):
        return all(_in_text(item, text, tolerance) for item in expected)
    if TIMESTAMP.fullmatch(str(expected)) and tolerance:
        want = to_epoch(expected)
        return any(abs(to_epoch(found) - want) <= tolerance for found in TIMESTAMP.findall(text))
    # Whole words only, so that `198.51.100.1` is not found inside `198.51.100.13`.
    return re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(_norm(expected)), text) is not None


def _same(expected: Any, given: Any, tolerance: float) -> bool:
    """True when a structured reply value equals `expected`."""
    if isinstance(expected, bool):
        if isinstance(given, str):
            given = {"yes": True, "true": True, "no": False, "false": False}.get(
                _norm(given), given
            )
        return given is expected
    if isinstance(expected, (int, float)):
        try:
            return abs(float(given) - float(expected)) <= tolerance
        except (TypeError, ValueError):
            return False
    if isinstance(expected, (list, tuple)):
        if not isinstance(given, (list, tuple, set)):
            return False
        return sorted(_norm(item) for item in expected) == sorted(_norm(item) for item in given)
    if TIMESTAMP.fullmatch(str(expected)) and tolerance:
        try:
            return abs(to_epoch(given) - to_epoch(expected)) <= tolerance
        except SuiteError:
            return False
    return _norm(expected) == _norm(given)


def grade(question: Dict[str, Any], reply: Any) -> Dict[str, Any]:
    """Compare an agent's reply with a question's ground truth.

    `question` is an entry from `load_investigations(context)`. `reply` is either a
    mapping with the same keys as `question["answer"]`, compared value by value, or free
    text, in which every expected value must appear. `question["accept"]` may list other
    values that also count for a key, and `question["tolerance"]` a numeric tolerance per
    key (seconds for timestamps).

    Returns `{"correct": bool, "score": matched / expected, "matched": [...], "missed": [...]}`.
    """
    answer = question["answer"]
    accept = question.get("accept") or {}
    tolerances = question.get("tolerance") or {}
    structured = isinstance(reply, dict)
    text = "" if structured else _norm(reply)
    matched, missed = [], []
    for key, expected in answer.items():
        tolerance = float(tolerances.get(key, 0))
        candidates = [expected] + list(accept.get(key) or [])
        if structured:
            hit = key in reply and any(_same(item, reply[key], tolerance) for item in candidates)
        else:
            hit = any(_in_text(item, text, tolerance) for item in candidates)
        (matched if hit else missed).append(key)
    return {
        "correct": not missed,
        "score": len(matched) / float(len(answer)),
        "matched": matched,
        "missed": missed,
    }


__all__ = [
    "CLASSES",
    "INVESTIGATIONS_PATH",
    "QUERIES_PATH",
    "SHAPES",
    "SuiteError",
    "build_context",
    "count_query",
    "grade",
    "load_answer_key",
    "load_investigations",
    "load_queries",
    "needed_scenarios",
    "placeholders",
    "render",
    "resolve",
    "scope_query",
    "split_query",
    "substitute",
    "to_epoch",
    "to_iso",
]
