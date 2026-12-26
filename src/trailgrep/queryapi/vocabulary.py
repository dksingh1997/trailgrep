"""The words of the query language with one line of help each, for autocomplete.

The names come from the parser's own tables (`KNOWN_FUNCTIONS`, `AGG_FUNCTIONS` and its
stage table), so a word the parser does not accept is never offered and a word it gains
is offered at once (with no help line until one is written here; a test keeps the two in
step). The help text and the order (most used first) are kept here.

Each entry is `(name, args, detail, insert)`:

- `args` says what follows a stage name and drives the next suggestion:
  `aggs` (aggregates, then `by` fields), `fields` (field or column names), `expr`
  (an expression), `number`, `none` or `other`.
- `insert` is what choosing the word types into the search box.
"""

from typing import Any, Dict, List, Optional, Tuple

from ..query import parser as _parser

__all__ = ["STAGES", "AGGREGATES", "FUNCTIONS", "OPERATORS", "KEYWORDS", "stage_args",
           "is_aggregate_stage"]

_STAGE_HELP = [
    ("stats", "aggs", "Aggregate events: stats count() as n, dc(user) by source"),
    ("count", "none", "Count the matching events"),
    ("timechart", "aggs", "Aggregate per time bucket: timechart span=1h count() by field"),
    ("top", "fields", "Most frequent values with their count: top 10 field"),
    ("rare", "fields", "Least frequent values with their count: rare 10 field"),
    ("sort", "fields", "Order rows; a leading - sorts descending: sort -count, name"),
    ("head", "number", "Keep the first n rows: head 20"),
    ("limit", "number", "Keep the first n rows (same as head)"),
    ("tail", "number", "Keep the last n rows"),
    ("fields", "fields", "Keep these columns, or drop them with a leading -"),
    ("table", "fields", "Keep these columns in this order"),
    ("where", "expr", "Keep rows where an expression is true: where n > 5"),
    ("eval", "expr", "Add or replace a column: eval mb = bytes / 1048576"),
    ("dedup", "fields", "Keep the first row for each distinct value: dedup user"),
    ("rename", "fields", "Rename a column: rename a as b"),
    ("rex", "fields", 'Add a column per named group: rex field "(?P<name>...)"'),
    ("lookup", "other", "Add columns from a lookup table: lookup table key output a, b"),
    ("join", "other", "Join a table or subquery: join type=left $table on key"),
    ("groupbycount", "fields", "Count by these fields, most frequent first"),
    # One aggregate written without `stats` (query-language.md 7.1).
    ("sum", "fields", "Short for stats sum(field)"),
    ("avg", "fields", "Short for stats avg(field)"),
    ("min", "fields", "Short for stats min(field)"),
    ("max", "fields", "Short for stats max(field)"),
    ("dc", "fields", "Short for stats dc(field): distinct values"),
    ("countdistinct", "fields", "Short for stats dc(field)"),
    ("distinct_count", "fields", "Short for stats dc(field)"),
    ("percentile", "fields", "Short for stats percentile: percentile 95, field"),
    ("median", "fields", "Short for stats median(field)"),
    ("stdev", "fields", "Short for stats stdev(field)"),
    ("var", "fields", "Short for stats var(field)"),
    ("mode", "fields", "Short for stats mode(field): the most frequent value"),
]

# (written name, canonical parser name, help, takes arguments)
_AGG_HELP = [
    ("count", "count", "count() counts events; count(field) counts events that have it", False),
    ("dc", "dc", "Number of distinct values of a field", True),
    ("sum", "sum", "Sum of a numeric field", True),
    ("avg", "avg", "Average of a numeric field", True),
    ("min", "min", "Smallest value", True),
    ("max", "max", "Largest value", True),
    ("p50", "percentile", "Median (50th percentile)", True),
    ("p90", "percentile", "90th percentile", True),
    ("p95", "percentile", "95th percentile", True),
    ("p99", "percentile", "99th percentile", True),
    ("percentile", "percentile", "Any percentile: percentile(field, 99.9)", True),
    ("median", "percentile", "Median of a numeric field", True),
    ("values", "values", "Up to 100 distinct values, as a list", True),
    ("first", "first", "The value in the earliest event", True),
    ("last", "last", "The value in the latest event", True),
    ("earliest", "earliest", "Time of the earliest event", False),
    ("latest", "latest", "Time of the latest event", False),
    ("stdev", "stdev", "Sample standard deviation", True),
    ("var", "var", "Sample variance", True),
    ("mode", "mode", "The most frequent value", True),
    ("countdistinct", "dc", "Same as dc(field)", True),
    ("distinct_count", "dc", "Same as dc(field)", True),
]

_FUNCTION_HELP = [
    ("if", "if(condition, then, else)"),
    ("case", "case(c1, v1, c2, v2, ..., default): the value after the first true condition"),
    ("coalesce", "coalesce(a, b, ...): the first value that is not null"),
    ("isnull", "isnull(x): true when the value is missing"),
    ("in", "in(x, a, b, ...): true when x equals one of the others"),
    ("lower", "lower(s): lower case"),
    ("upper", "upper(s): upper case"),
    ("len", "len(s): number of characters"),
    ("concat", "concat(a, b, ...): join as text"),
    ("contains", "contains(s, sub): true when sub is inside s"),
    ("startswith", "startswith(s, prefix)"),
    ("endswith", "endswith(s, suffix)"),
    ("match", "match(s, /regex/): true when the regex is found"),
    ("extract", "extract(s, /regex/): the first capture group"),
    ("replace", "replace(s, /regex/, text): replace every match"),
    ("replace_first", "replace_first(s, /regex/, text): replace the first match"),
    ("split", "split(s, separator): a list of parts"),
    ("substr", "substr(s, start, length): part of a string, counting from 0"),
    ("trim", "trim(s): without surrounding spaces"),
    ("tonumber", "tonumber(x): parse a number, null when it is not one"),
    ("tostring", "tostring(x): the value as text"),
    ("round", "round(x, places)"),
    ("abs", "abs(x): absolute value"),
    ("floor", "floor(x): round down"),
    ("ceil", "ceil(x): round up"),
    ("cidrmatch", 'cidrmatch("198.51.100.0/24", ip): true when the address is in the network'),
    ("is_private_ip", "is_private_ip(ip): true for private and loopback ranges"),
    ("now", "now(): the current time"),
    ("strftime", 'strftime(time, "%Y-%m-%d"): format a time'),
    ("time_bucket", 'time_bucket(time, "5m"): start of the bucket the time falls in'),
    ("to_epoch", "to_epoch(time): seconds since 1970"),
    ("urlencode", "urlencode(s): percent-encode"),
    ("urldecode", "urldecode(s): undo percent-encoding"),
    ("base64_decode", "base64_decode(s): decoded text"),
    ("sha256", "sha256(s): hex digest"),
    ("md5", "md5(s): hex digest"),
    ("entropy", "entropy(s): Shannon entropy in bits per character"),
    ("json_extract", 'json_extract(s, "a.b"): a value from JSON text'),
    ("mvcount", "mvcount(field): how many values a multi-valued column holds"),
    ("mvjoin", "mvjoin(field, separator): the values joined as text"),
    ("mvindex", "mvindex(field, i): one value of a multi-valued column"),
]

OPERATORS = [
    (":", "contains these words, in any letter case"),
    ("=", "equals exactly; * and ? are wildcards"),
    ("!=", "does not equal (also true when the field is missing)"),
    (">", "greater than"),
    (">=", "greater than or equal"),
    ("<", "less than"),
    ("<=", "less than or equal"),
]

KEYWORDS = [("and", "both terms"), ("or", "either term"), ("not", "exclude the next term")]


def _stage_names() -> List[str]:
    table = getattr(_parser, "_STAGES", None)
    return sorted(table) if isinstance(table, dict) else [item[0] for item in _STAGE_HELP]


def _entry(name: str, kind: str, detail: str, insert: str, **extra: Any) -> Dict[str, Any]:
    entry = {"text": name, "kind": kind, "detail": detail, "insert": insert}
    entry.update(extra)
    return entry


def _build() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    accepted = set(_stage_names())
    helped = dict((name, (args, detail)) for name, args, detail in _STAGE_HELP)
    ordered = [name for name, _, _ in _STAGE_HELP if name in accepted]
    ordered += sorted(accepted - set(helped))
    stages = []
    for name in ordered:
        args, detail = helped.get(name, ("other", ""))
        stages.append(_entry(name, "stage", detail, name if args == "none" else name + " ",
                             args=args))

    canonical = set(_parser.AGG_FUNCTIONS)
    aggregates = [_entry(name, "aggregate", detail, name + ("(" if takes else "()"))
                  for name, target, detail, takes in _AGG_HELP if target in canonical]
    written = set(item["text"] for item in aggregates)
    aggregates += [_entry(name, "aggregate", "", name + "(")
                   for name in sorted(canonical - written)]

    known = set(_parser.KNOWN_FUNCTIONS)
    functions = [_entry(name, "function", detail, name + ("()" if name == "now" else "("))
                 for name, detail in _FUNCTION_HELP if name in known]
    described = set(item["text"] for item in functions)
    functions += [_entry(name, "function", "", name + "(") for name in sorted(known - described)]
    for alias, target in sorted(getattr(_parser, "FUNCTION_ALIASES", {}).items()):
        if target in known:
            functions.append(_entry(alias, "function", "Same as %s" % target, alias + "(",
                                    alias=True))
    return stages, aggregates, functions


STAGES, AGGREGATES, FUNCTIONS = _build()
_STAGE_ARGS = dict((item["text"], item["args"]) for item in STAGES)
_SHORTHAND = frozenset(getattr(_parser, "_SHORTHAND", ())) - frozenset(["count"])


def stage_args(name: Optional[str]) -> Optional[str]:
    """What follows this stage name (see the module docstring), or None for no stage."""
    return _STAGE_ARGS.get((name or "").lower())


def is_aggregate_stage(name: Optional[str]) -> bool:
    """True for a stage that is one aggregate written without `stats` (`| sum bytes by user`)."""
    return (name or "").lower() in _SHORTHAND
