"""SPL, the search language of Splunk, to a Trailgrep query.

    translate_spl('index=aws sourcetype=aws:cloudtrail errorCode=* | stats count by eventName')

The first segment is read with the rules of the SPL `search` command: terms are joined by
an implied `AND`, `OR` binds tighter than `AND`, the operators are upper case, and
`field=value` compares the whole value without regard to case. Each later segment is one
command. A command with no equivalent ends the translation there: the query returned is
everything before it, and the command is listed in `unsupported` with a suggestion.

Differences that are kept exact rather than papered over:

- `field=Value` ignores case in SPL. The filter keeps the words (`field:"Value"`) and a
  `where` stage compares the whole value in lower case. With `case_sensitive=True` the
  output is a plain `field=Value`, which is faster and matches only that spelling.
- `field!=value` is true only when the field exists, so it becomes `field:* not ...`.
- `earliest=` and `latest=` are returned beside the query, not inside it.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..query import ast
from ..query.errors import QueryError
from ..query.parser import parse
from . import build
from .build import MANY, ONE, Cond
from .result import Notes, TranslateError, Translation, Unsupported

__all__ = ["translate_spl", "SOURCETYPES", "UNSUPPORTED_COMMANDS"]

#: Source type names used by common Splunk add-ons, and the Trailgrep source type that reads
#: the same data. A name that is not here is kept as written, with a warning.
SOURCETYPES = {
    "aws:cloudtrail": "aws:cloudtrail",
    "aws:cloudwatchlogs:vpcflow": "aws:vpcflow",
    "aws:s3:accesslogs": "aws:s3access",
    "aws:elb:accesslogs": "aws:alb",
    "aws:cloudfront:accesslogs": "aws:cloudfront",
    "aws:config": "aws:config",
    "oktaim2:log": "okta:system",
    "github:cloud:audit": "github:audit",
    "github:enterprise:audit": "github:audit",
    "o365:management:activity": "m365:audit",
    "azure:monitor:activity": "azure:activity",
    "azure:aad:signin": "entra:signin",
    "azure:aad:audit": "entra:audit",
    "kube:apiserver:audit": "k8s:audit",
    "bro:conn:json": "zeek:conn",
    "bro:dns:json": "zeek:dns",
    "bro:http:json": "zeek:http",
    "bro:ssl:json": "zeek:ssl",
    "bro:notice:json": "zeek:notice",
    "zeek:conn:json": "zeek:conn",
    "zeek:dns:json": "zeek:dns",
    "zeek:http:json": "zeek:http",
    "zeek:ssl:json": "zeek:ssl",
    "zeek:notice:json": "zeek:notice",
    "suricata": "suricata:eve",
    "linux:audit": "linux:auditd",
    "access_combined": "apache:access",
}

#: Commands with no equivalent, and what to do instead.
UNSUPPORTED_COMMANDS = {
    "transaction": "Group with `stats earliest() as first, latest() as last, values(...) by "
                   "<key>`, or write a correlation rule for an ordered sequence.",
    "eventstats": "Compute the aggregate in a subquery and add it with `join`.",
    "streamstats": "There is no running aggregate; `timechart` gives one row per time bucket.",
    "append": "Run the two queries separately, or bring the second one in with `join`.",
    "appendcols": "Run the two queries separately.",
    "appendpipe": "Run the summary as a second query.",
    "union": "Run the queries separately.",
    "multisearch": "Run the queries separately.",
    "tstats": "Query the events themselves: a filter followed by `stats`. Aggregates on an "
              "exact filter are computed by the engine without a scan.",
    "mstats": "Trailgrep stores events, not metrics; aggregate the events with `timechart`.",
    "datamodel": "Filter on `_type` and the source's own field names, or on `ecs.*` fields.",
    "pivot": "Write the aggregation as `stats ... by ...`.",
    "from": "Filter on `_type` and `_index` instead of a dataset name.",
    "inputlookup": "A lookup table is read as `lookuptable(\"name\")` in `field in ...` and "
                   "in `join`.",
    "outputlookup": "Upload lookup tables through the lookups API.",
    "collect": "Write a detection rule; its alerts are stored in the `_alerts` index.",
    "makeresults": "A query always starts from events.",
    "map": "Use a subquery: `field in {{ ... }}` or `join {{ ... }} on field`.",
    "foreach": "Write one `eval` per column.",
    "format": "A subquery is used directly: `field in {{ ... | fields field }}`.",
    "return": "A subquery is used directly: `field in {{ ... | fields field }}`.",
    "mvexpand": "Group by the field instead: `stats ... by field` counts an event once in "
                "each of its values.",
    "makemv": "`split(field, \",\")` in `eval` makes a list.",
    "nomv": "`mvjoin(field, \" \")` in `eval` joins the values.",
    "mvcombine": "`stats values(field) by ...` collects the values.",
    "reverse": "Sort on a column: `sort _time` or `sort -_time`.",
    "addtotals": "Add the columns in `eval`, or run a second `stats` for the total.",
    "addcoltotals": "Run a second `stats` for the total.",
    "xyseries": "Keep the long form: `stats ... by a, b`.",
    "untable": "Keep the long form: `stats ... by a, b`.",
    "convert": "Use `eval` with `tonumber()`, `tostring()` or `strftime()`.",
    "fieldformat": "Use `eval` with `tostring()` or `strftime()`.",
    "strcat": "Use `eval name = concat(a, b)`.",
    "replace": "Use `eval field = replace(field, \"regex\", \"text\")`.",
    "rangemap": "Use `eval range = case(...)`.",
    "accum": "There is no running total.",
    "delta": "There is no row-to-row difference.",
    "autoregress": "There is no row-to-row reference.",
    "predict": "There is no forecasting stage.",
    "anomalydetection": "Compare against a baseline subquery in a detection rule.",
    "cluster": "Group on a normalised field with `stats ... by`.",
    "geostats": "Group on a country field with `stats ... by`.",
    "extract": "JSON events are already split into fields; use `rex` for text.",
    "kv": "JSON events are already split into fields; use `rex` for text.",
    "multikv": "Parse the table at ingest with a custom source type.",
    "xmlkv": "Parse the XML at ingest with a custom source type.",
    "eventcount": "Use `| count`.",
    "metadata": "Use `stats count() by _type` or the indexes API.",
    "rest": "Use the HTTP API.",
    "savedsearch": "Paste the saved search text.",
    "loadjob": "Run the query again, or read the query job through the API.",
    "sendemail": "Send alerts through a rule's `sinks`.",
    "sendalert": "Send alerts through a rule's `sinks`.",
    "uniq": "Use `dedup` on the columns that identify a row.",
    "selfjoin": "Use `stats values(...) by <key>`.",
    "set": "Use `field in {{ ... }}` and `not field in {{ ... }}`.",
    "addinfo": "The time range is passed beside the query.",
    "typer": "Filter on the fields directly.",
    "tags": "Filter on the fields directly.",
}

_STAGE_NAMES = ("stats, timechart, top, rare, sort, head, tail, fields, table, rename, where, "
                "eval, dedup, lookup, join and rex")
_UNITS = {
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
}
_SPAN = re.compile(r"([0-9]+)\s*([A-Za-z]+)\Z")
_RELATIVE = re.compile(r"([+-])([0-9]+)([A-Za-z]+)\Z")
_NUMBER = re.compile(r"-?[0-9]+(?:\.[0-9]+)?\Z")
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_.\-/@]+\Z")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_OPERATORS = ("!=", "<=", ">=", "=", "<", ">")
_TIME_KEYS = ("earliest", "latest", "_index_earliest", "_index_latest")

BARE_NOTE = ("A bare word is matched as whole words in any field, ignoring case. SPL "
             "searches the raw text of the event, which Trailgrep does not keep.")
CASE_NOTE = ("`field=value` ignores case in SPL, so the filter keeps the words of the value "
             "and a `where` stage compares the whole value in lower case. Translate with "
             "`case_sensitive` for plain `=` filters, which run faster and match only the "
             "spelling written.")
CASED_NOTE = ("Translated with case-sensitive matching: `field=value` matches only the "
              "spelling written. SPL itself ignores case.")
COMPARE_NOTE = ("`<` and `>` compare as numbers when the stored value is a number. A number "
                "stored as text is compared as text.")
NOT_EQUAL_NOTE = "`field!=value` is true only when the field exists, so `field:*` was added."
ARRAY_NOTE = "`{}` was dropped from field names: Trailgrep reads through lists without it."
NETWORK_NOTE = ("A value in network form such as `198.51.100.0/24` matches every address in "
                "the network, as it does in the SPL search command.")
KNOWLEDGE_NOTE = ("`%s=` names a tag or an event type defined in Splunk, which Trailgrep does not "
                  "have. The term was kept as a field comparison; replace it with the search "
                  "it stands for.")
DATE_FIELD_NOTE = ("`%s` is a field Splunk adds from the timestamp. Trailgrep events do not have "
                   "it; compute it with `eval`, for example `strftime(_time, \"%%H\")`.")
_DATE_FIELDS = ("date_hour", "date_mday", "date_minute", "date_month", "date_second",
                "date_wday", "date_year", "date_zone")
_MACRO = "macro "
_MACRO_HINT = "Paste the search text of the macro in its place."
_INDEXED = re.compile(r"([A-Za-z_][A-Za-z0-9_.]*)::(\S+)\Z")


def split_pipeline(text: str) -> List[Tuple[str, int]]:
    """The segments between `|` signs that are outside quotes and brackets, each with the
    offset where it starts."""
    out: List[Tuple[str, int]] = []
    depth = 0
    start = 0
    i = 0
    quoted = False
    while i < len(text):
        ch = text[i]
        if quoted:
            if ch == "\\":
                i += 2
                continue
            quoted = ch != '"'
        elif ch == '"':
            quoted = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(depth - 1, 0)
        elif ch == "|" and depth == 0:
            out.append((text[start:i], start))
            start = i + 1
        i += 1
    if quoted:
        raise TranslateError("a double quote is never closed", len(text))
    out.append((text[start:], start))
    return out


def _unquote(text: str) -> str:
    """The characters of a double-quoted SPL string: `\\"` and `\\\\` are escapes."""
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in '"\\':
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _wild_parts(text: str) -> List[Any]:
    """An SPL search value as literals and `*` wildcards."""
    parts: List[Any] = []
    for index, piece in enumerate(text.split("*")):
        if index:
            parts.append(MANY)
        if piece:
            parts.append(piece)
    return parts


_Index = build.IndexCond


class _Search(object):
    """The arguments of the SPL `search` command, read into one condition.

    rows=True is a `search` after other commands: every name is a column, and the result
    is used as a `where` expression.
    """

    def __init__(self, owner: "_Spl", text: str, offset: int, rows: bool = False):
        self.owner = owner
        self.text = text
        self.offset = offset
        self.rows = rows
        self.pos = 0
        self.depth = 0

    # ------------------------------------------------------------------ reading

    def _fail(self, message: str, pos: Optional[int] = None) -> TranslateError:
        return TranslateError(message, self.offset + (self.pos if pos is None else pos))

    def _ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def _string(self) -> str:
        start = self.pos
        i = start + 1
        while i < len(self.text):
            if self.text[i] == "\\":
                i += 2
                continue
            if self.text[i] == '"':
                self.pos = i + 1
                return _unquote(self.text[start + 1:i])
            i += 1
        raise self._fail("a double quote is never closed", start)

    def _word(self, value: bool = False, in_list: bool = False) -> str:
        """An unquoted run. A value runs to white space or a closing bracket; a term also
        ends at a comparison operator."""
        start = self.pos
        text = self.text
        i = start
        while i < len(text):
            ch = text[i]
            if ch.isspace() or ch in ")]" or (in_list and ch == ","):
                break
            if not value and (ch in "([\"=<>" or (ch == "!" and text[i + 1:i + 2] == "=")):
                break
            i += 1
        self.pos = i
        return text[start:i]

    def _keyword(self, word: str) -> bool:
        self._ws()
        end = self.pos + len(word)
        if self.text.startswith(word, self.pos) and (
                end >= len(self.text) or self.text[end].isspace() or self.text[end] in "()"):
            self.pos = end
            return True
        return False

    def _operator(self) -> Optional[str]:
        saved = self.pos
        self._ws()
        for op in _OPERATORS:
            if self.text.startswith(op, self.pos):
                self.pos += len(op)
                return op
        self.pos = saved
        return None

    def _value(self, in_list: bool = False) -> Tuple[str, bool]:
        self._ws()
        if self.text.startswith('"', self.pos):
            return self._string(), True
        match = re.compile(r"(?:CASE|TERM)\(([^()]*)\)").match(self.text, self.pos)
        if match is not None:
            self.pos = match.end()
            return match.group(1).strip().strip('"'), True
        word = self._word(True, in_list)
        if not word:
            raise self._fail("expected a value")
        return word, False

    # ------------------------------------------------------------------ grammar

    def parse(self) -> Cond:
        self._ws()
        if self.pos >= len(self.text):
            return build.TRUE
        cond = self._and()
        self._ws()
        if self.pos < len(self.text):
            raise self._fail("unexpected `%s`" % self.text[self.pos])
        return cond

    def _and(self) -> Cond:
        conds = [self._or()]
        while True:
            self._ws()
            if self.pos >= len(self.text) or self.text[self.pos] == ")":
                return build.all_of(conds)
            self._keyword("AND")
            conds.append(self._or())

    def _or(self) -> Cond:
        conds = [self._not()]
        while self._keyword("OR"):
            conds.append(self._not())
        return build.any_with_indexes(conds, "index=")

    def _not(self) -> Cond:
        if self._keyword("NOT"):
            self.depth += 1
            if self.depth > 50:
                raise self._fail("the search is nested too deeply")
            cond = self._not()
            self.depth -= 1
            return build.negate_checked(cond, "index=...")
        return self._primary()

    def _primary(self) -> Cond:
        self._ws()
        start = self.pos
        ch = self.text[start:start + 1]
        if not ch:
            raise self._fail("expected a search term")
        if ch == "(":
            self.pos += 1
            self.depth += 1
            if self.depth > 50:
                raise self._fail("the search is nested too deeply")
            cond = self._and()
            self.depth -= 1
            self._ws()
            if not self.text.startswith(")", self.pos):
                raise self._fail("a `(` is never closed", start)
            self.pos += 1
            return cond
        if ch == "[":
            return self._subsearch()
        if ch == "`":
            end = self.text.find("`", start + 1)
            name = self.text[start + 1:end if end > 0 else len(self.text)]
            raise Unsupported("the macro `%s`" % name.split("(")[0].strip(), _MACRO_HINT)
        if ch == '"':
            text = self._string()
            op = self._operator()
            if op is not None:
                return self._comparison(text, op)
            return self._bare(text, True)
        if ch in ")]":
            raise self._fail("unexpected `%s`" % ch)
        word = self._word()
        if not word:
            raise self._fail("unexpected `%s`" % ch)
        if word in ("TERM", "CASE") and self.text.startswith("(", self.pos):
            end = self.text.find(")", self.pos)
            if end < 0:
                raise self._fail("a `(` is never closed")
            inner = self.text[self.pos + 1:end].strip().strip('"')
            self.pos = end + 1
            if word == "CASE":
                self.owner.notes.warn(
                    "`CASE(%s)` asks for a case-sensitive word; a bare word in Trailgrep "
                    "ignores case." % inner)
            return self._bare(inner, True)
        op = self._operator()
        if op is not None:
            return self._comparison(word, op)
        saved = self.pos
        if self._keyword("IN"):
            self._ws()
            if self.text.startswith("(", self.pos):
                return self._in_list(word)
        self.pos = saved
        if word in ("and", "or", "not"):
            self.owner.notes.warn(
                "`%s` in lower case is a search word in SPL, not an operator; it was kept "
                "as a word." % word)
        indexed = _INDEXED.match(word)
        if indexed is not None:
            # `field::value` is SPL's spelling for a match on an indexed field.
            return self._field_cond(indexed.group(1), "=", [(indexed.group(2), False)])
        return self._bare(word, False)

    # ------------------------------------------------------------------ terms

    def _bare(self, text: str, quoted: bool) -> Cond:
        if text and not text.strip("*"):
            return build.TRUE  # `*` alone matches every event
        if not re.search(r"[^\W_]", text):
            raise Unsupported("the search word `%s` has no letter or digit" % text,
                              "Compare a field with it instead: `field=\"%s\"`." % text)
        if "*" in text:
            value = ast.Value(" ".join(text.replace("?", " ").split()), False)
        else:
            literal = (quoted or not _PLAIN_WORD.match(text)
                       or text.lower() in ("and", "or", "not", "in", "let")
                       or ("/" in text and build.parse_network(text) is not None))
            value = ast.Value(text, bool(literal))
        self.owner.notes.note(BARE_NOTE)
        return Cond(ast.Term(None, ":", value), True, ast.Match(ast.Term("**", ":", value)))

    def _comparison(self, name: str, op: str) -> Cond:
        value, quoted = self._value()
        if not self.rows:
            if name in _TIME_KEYS:
                if op != "=":
                    raise self._fail("`%s` takes `=`" % name)
                self.owner.time_bound(name, value)
                return build.TRUE
            if name == "index":
                if op == "!=":
                    raise Unsupported("`index!=...`",
                                      "Name the indexes to search instead: `_index=(a b)`.")
                if op != "=":
                    raise self._fail("`index` takes `=`")
                return self._index([value])
        return self._field_cond(name, op, [(value, quoted)])

    def _index(self, values: Sequence[str]) -> Cond:
        if any(value == "*" for value in values):
            self.owner.notes.note("`index=*` was dropped: a query with no `_index=` already "
                                  "searches every index you may read.")
            return _Index(())
        return _Index(values)

    def _in_list(self, name: str) -> Cond:
        opened = self.pos
        self.pos += 1
        values: List[Tuple[str, bool]] = []
        while True:
            self._ws()
            if self.pos >= len(self.text):
                raise self._fail("the `IN (` list is never closed", opened)
            if self.text[self.pos] == ")":
                self.pos += 1
                break
            if self.text[self.pos] == ",":
                self.pos += 1
                continue
            values.append(self._value(True))
        if not values:
            raise self._fail("the `IN` list is empty", opened)
        if name == "index" and not self.rows:
            return self._index([text for text, _quoted in values])
        return self._field_cond(name, "=", values)

    def _field_cond(self, name: str, op: str, values: Sequence[Tuple[str, bool]]) -> Cond:
        owner = self.owner
        field = owner.column(name)
        cased = owner.case_sensitive
        texts = [text for text, _quoted in values]
        if name == "sourcetype" and op in ("=", "!="):
            cond = build.any_of([build.source_type(owner.source_type(text)) for text in texts])
            if op == "=":
                return cond
            owner.notes.note(NOT_EQUAL_NOTE)
            return build.all_of([build.exists(field), build.negate(cond)])
        if name in ("tag", "eventtype"):
            owner.notes.warn(KNOWLEDGE_NOTE % name)
        if op in ("=", "!="):
            numbers = [text for text in texts if build._canonical_number(text)]
            networks = [text for text in texts
                        if "/" in text and "*" not in text
                        and build.parse_network(text) is not None]
            patterns = [_wild_parts(text) for text in texts
                        if text not in numbers and text not in networks]
            conds = [build.equals_number(field, build.parse_number(text)) for text in numbers]
            if networks:
                conds.extend(build.cidr_match(field, text) for text in networks)
                owner.notes.note(NETWORK_NOTE)
            if patterns:
                conds.append(build.match_values(field, patterns, cased))
                if any(not build.caseless(text) for text in texts):
                    owner.notes.note(CASED_NOTE if cased else CASE_NOTE)
            cond = build.any_of(conds)
            if op == "=":
                return cond
            owner.notes.note(NOT_EQUAL_NOTE)
            return build.all_of([build.exists(field), build.negate(cond)])
        text, quoted = texts[0], values[0][1]
        number = None if quoted else build.parse_number(text)
        owner.notes.note(COMPARE_NOTE)
        column = None if "*" in field else ast.Col(field)
        if number is not None:
            expr = None if column is None else ast.Binary(op, column, ast.Lit(number))
            return Cond(ast.Term(field, op, ast.Value(build.leaf_to_str(number))), True, expr)
        expr = None if column is None else ast.Binary(op, column, ast.Lit(text))
        return Cond(ast.Term(field, op, ast.Value(text, True)), True, expr)

    def _subsearch(self) -> Cond:
        start = self.pos
        depth = 0
        i = start
        quoted = False
        while i < len(self.text):
            ch = self.text[i]
            if quoted:
                if ch == "\\":
                    i += 2
                    continue
                quoted = ch != '"'
            elif ch == '"':
                quoted = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if i >= len(self.text):
            raise self._fail("a `[` is never closed", start)
        self.pos = i + 1
        if self.rows:
            raise Unsupported("a subsearch after other commands",
                              "Use `join {{ ... }} on <field>` there.")
        return self.owner.subsearch(self.text[start + 1:i], self.offset + start + 1)


# --------------------------------------------------------------------------- eval expressions

_EVAL_TOKEN = re.compile(r"""
    (?P<num>(?:[0-9]+\.[0-9]+|[0-9]+|\.[0-9]+)(?![A-Za-z_0-9]))
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<fld>'(?:[^'\\]|\\.)*')
  | (?P<op>==|!=|<=|>=|[-+*/%.<>=(),])
  | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
""", re.X)

#: SPL eval function: (Trailgrep function, fewest arguments, most arguments).
_SAME_FUNCTIONS = {
    "if": ("if", 3, 3), "coalesce": ("coalesce", 1, None), "isnull": ("isnull", 1, 1),
    "lower": ("lower", 1, 1), "upper": ("upper", 1, 1), "len": ("len", 1, 1),
    "abs": ("abs", 1, 1), "floor": ("floor", 1, 1), "ceil": ("ceil", 1, 1),
    "ceiling": ("ceil", 1, 1), "round": ("round", 1, 2), "cidrmatch": ("cidrmatch", 2, 2),
    "now": ("now", 0, 0), "time": ("now", 0, 0), "split": ("split", 2, 2),
    "urldecode": ("urldecode", 1, 1), "md5": ("md5", 1, 1), "sha256": ("sha256", 1, 1),
    "mvcount": ("mvcount", 1, 1), "mvjoin": ("mvjoin", 2, 2), "mvindex": ("mvindex", 2, 2),
    "strftime": ("strftime", 2, 2), "replace": ("replace", 3, 3), "match": ("match", 2, 2),
    "in": ("in", 2, None), "case": ("case", 2, None), "trim": ("trim", 1, 1),
    "tonumber": ("tonumber", 1, 1), "tostring": ("tostring", 1, 1),
    "json_extract": ("json_extract", 2, 2), "spath": ("json_extract", 2, 2),
}
_EVAL_HINTS = {
    "strptime": "`to_epoch()` reads RFC 3339 times; other layouts need `rex` first.",
    "searchmatch": "Write the condition as an expression, for example `contains(lower(f), \"x\")`.",
    "mvfilter": "Filter before grouping, or test one value with `mvindex()`.",
    "mvappend": "`concat()` joins text; there is no list building.",
    "mvdedup": "`stats values(f)` gives distinct values.",
    "sqrt": "The arithmetic operators are `+ - * / %`.",
    "pow": "The arithmetic operators are `+ - * / %`.",
    "exp": "The arithmetic operators are `+ - * / %`.",
    "ln": "The arithmetic operators are `+ - * / %`.",
    "log": "The arithmetic operators are `+ - * / %`.",
    "random": "There is no random number function.",
    "sha1": "`sha256()` and `md5()` are available.",
    "sha512": "`sha256()` and `md5()` are available.",
    "printf": "Build the text with `concat()`, `tostring()` and `round()`.",
    "typeof": "`isnull(tonumber(x))` tells a number from other text.",
    "relative_time": "Only an offset from `now()` without `@` is converted; pass the time "
                     "range beside the query for the rest.",
}


class _Eval(object):
    """An SPL eval expression (also the argument of `where`) read into a Trailgrep
    expression."""

    def __init__(self, owner: "_Spl", text: str, offset: int):
        self.owner = owner
        self.end = offset + len(text)
        self.tokens: List[Tuple[str, str, int]] = []
        self.i = 0
        pos = 0
        while True:
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text):
                break
            match = _EVAL_TOKEN.match(text, pos)
            if match is None:
                raise TranslateError("unexpected `%s` in the expression" % text[pos],
                                     offset + pos)
            self.tokens.append((str(match.lastgroup), match.group(0), offset + pos))
            pos = match.end()
        for a, b, c in zip(self.tokens, self.tokens[1:], self.tokens[2:]):
            if (a[0] == "id" and b[1] == "." and c[0] == "id" and a[2] + len(a[1]) == b[2]
                    and b[2] + 1 == c[2]):
                owner.notes.warn(
                    "`%s.%s` without quotes joins two fields in an SPL expression, and was "
                    "translated that way. If you meant one field, write '%s.%s' in single "
                    "quotes." % (a[1], c[1], a[1], c[1]))

    def _peek(self) -> Tuple[str, str, int]:
        return self.tokens[self.i] if self.i < len(self.tokens) else ("end", "", self.end)

    def _word(self, name: str) -> bool:
        kind, text, _pos = self._peek()
        if kind == "id" and text.upper() == name:
            self.i += 1
            return True
        return False

    def _sym(self, symbol: str) -> bool:
        kind, text, _pos = self._peek()
        if kind == "op" and text == symbol:
            self.i += 1
            return True
        return False

    def _expect(self, symbol: str) -> None:
        if not self._sym(symbol):
            kind, text, pos = self._peek()
            raise TranslateError("expected `%s`, found %s"
                                 % (symbol, "`%s`" % text if text else "the end"), pos)

    def parse(self) -> Any:
        expr = self._or()
        kind, text, pos = self._peek()
        if kind != "end":
            raise TranslateError("unexpected `%s` in the expression" % text, pos)
        return expr

    def _or(self) -> Any:
        left = self._and()
        while True:
            if self._word("OR"):
                left = ast.Binary("or", left, self._and())
            elif self._word("XOR"):
                raise Unsupported("`XOR` in an expression",
                                  "Write `(a or b) and not (a and b)`.")
            else:
                return left

    def _and(self) -> Any:
        left = self._not()
        while self._word("AND"):
            left = ast.Binary("and", left, self._not())
        return left

    def _not(self) -> Any:
        if self._word("NOT"):
            return ast.Unary("not", self._not())
        return self._compare()

    def _compare(self) -> Any:
        left = self._add()
        kind, text, pos = self._peek()
        if kind == "op" and text in ("==", "=", "!=", "<", "<=", ">", ">="):
            self.i += 1
            return self._binary("==" if text == "=" else text, left, self._add())
        if self._word("LIKE"):
            return self._like(left, self._add())
        if self._word("IN"):
            return ast.Call("in", (left,) + tuple(self._arguments()))
        return left

    def _add(self) -> Any:
        left = self._multiply()
        while True:
            if self._sym("+"):
                left = self._binary("+", left, self._multiply())
            elif self._sym("-"):
                left = self._binary("-", left, self._multiply())
            elif self._sym("."):
                right = self._multiply()
                first = left.args if isinstance(left, ast.Call) and left.name == "concat" \
                    else (left,)
                left = ast.Call("concat", tuple(first) + (right,))
            else:
                return left

    def _multiply(self) -> Any:
        left = self._unary()
        while True:
            for symbol in ("*", "/", "%"):
                if self._sym(symbol):
                    left = self._binary(symbol, left, self._unary())
                    break
            else:
                return left

    def _unary(self) -> Any:
        if self._sym("-"):
            operand = self._unary()
            if isinstance(operand, ast.Lit) and isinstance(operand.value, (int, float)) \
                    and not isinstance(operand.value, bool):
                return ast.Lit(-operand.value)
            return ast.Unary("-", operand)
        if self._sym("+"):
            return self._unary()
        return self._primary()

    def _arguments(self) -> List[Any]:
        self._expect("(")
        args: List[Any] = []
        if self._sym(")"):
            return args
        while True:
            args.append(self._or())
            if self._sym(")"):
                return args
            self._expect(",")

    def _primary(self) -> Any:
        kind, text, pos = self._peek()
        if kind == "end":
            raise TranslateError("the expression ends too soon", pos)
        self.i += 1
        if kind == "num":
            return ast.Lit(float(text) if "." in text else int(text))
        if kind == "str":
            return ast.Lit(_unquote(text[1:-1]))
        if kind == "fld":
            return ast.Col(self.owner.column(text[1:-1].replace("\\'", "'")))
        if kind == "id":
            following = self._peek()
            if following[0] == "op" and following[1] == "(":
                return self._call(text.lower(), self._arguments(), pos)
            return ast.Col(self.owner.column(text))
        if text == "(":
            inner = self._or()
            self._expect(")")
            return inner
        raise TranslateError("unexpected `%s` in the expression" % text, pos)

    # ------------------------------------------------------------------ pieces

    def _epoch(self, expr: Any) -> Any:
        if expr == ast.Col("_time"):
            self.owner.notes.note("`_time` is a number of seconds in SPL and a timestamp in "
                                  "Trailgrep, so arithmetic on it goes through `to_epoch(_time)`.")
            return ast.Call("to_epoch", (expr,))
        return expr

    def _binary(self, op: str, left: Any, right: Any) -> Any:
        return ast.Binary(op, self._epoch(left), self._epoch(right))

    def _like(self, subject: Any, pattern: Any) -> Any:
        if not isinstance(pattern, ast.Lit) or not isinstance(pattern.value, str):
            raise Unsupported("`like` with a pattern that is not a quoted string",
                              "Use `match(field, regex)`.")
        parts: List[Any] = []
        text = pattern.value
        i = 0
        while i < len(text):
            ch = text[i]
            if ch == "\\" and text[i + 1:i + 2] in ("%", "_"):
                parts.append(text[i + 1])
                i += 2
                continue
            parts.append(MANY if ch == "%" else ONE if ch == "_" else ch)
            i += 1
        return build.pattern_expr(subject, parts)

    def _regex_argument(self, name: str, arg: Any) -> None:
        if isinstance(arg, ast.Lit) and isinstance(arg.value, str):
            try:
                re.compile(arg.value)
            except (re.error, RecursionError, OverflowError) as err:
                raise Unsupported("the regular expression %r in `%s()` does not compile "
                                  "here: %s" % (arg.value, name, err))

    def _call(self, name: str, args: List[Any], pos: int) -> Any:
        count = len(args)

        def need(low: int, high: Optional[int] = None) -> None:
            if count < low or (high is not None and count > high):
                raise Unsupported("`%s()` with %d argument%s"
                                  % (name, count, "" if count == 1 else "s"),
                                  _EVAL_HINTS.get(name))

        if name in ("null", "true", "false"):
            need(0, 0)
            return ast.Lit({"null": None, "true": True, "false": False}[name])
        if name == "isnotnull":
            need(1, 1)
            return ast.Unary("not", ast.Call("isnull", tuple(args)))
        if name == "isnum":
            need(1, 1)
            return ast.Unary("not", ast.Call("isnull", (ast.Call("tonumber", tuple(args)),)))
        if name == "nullif":
            need(2, 2)
            return ast.Call("if", (ast.Binary("==", args[0], args[1]), ast.Lit(None), args[0]))
        if name == "exact":
            need(1, 1)
            return args[0]
        if name == "like":
            need(2, 2)
            return self._like(args[0], args[1])
        if name in ("ltrim", "rtrim"):
            need(1, 1)
            pattern = "^\\s+" if name == "ltrim" else "\\s+$"
            return ast.Call("replace_first", (args[0], ast.Lit(pattern), ast.Lit("")))
        if name in ("max", "min"):
            need(2)
            out = args[0]
            for arg in args[1:]:
                out = ast.Call("if", (ast.Binary(">=" if name == "max" else "<=", out, arg),
                                      out, arg))
            return out
        if name == "substr":
            need(2, 3)
            start = args[1]
            if isinstance(start, ast.Lit) and isinstance(start.value, int):
                start = ast.Lit(start.value - 1 if start.value > 0 else start.value)
            else:
                start = ast.Binary("-", start, ast.Lit(1))
            self.owner.notes.note("`substr` counts from 1 in SPL and from 0 in Trailgrep; the "
                                  "start was moved by one.")
            return ast.Call("substr", (args[0], start) + tuple(args[2:]))
        if name == "relative_time":
            need(2, 2)
            offset = args[1].value if isinstance(args[1], ast.Lit) else None
            match = _RELATIVE.match(offset) if isinstance(offset, str) else None
            if match is None or match.group(3).lower() not in _UNITS:
                raise Unsupported("`relative_time()` with %s" % (
                    "the offset %r" % offset if isinstance(offset, str) else "a computed offset"),
                    _EVAL_HINTS[name])
            seconds = int(match.group(2)) * _UNITS[match.group(3).lower()]
            return self._binary(match.group(1), args[0], ast.Lit(seconds))
        if name in _SAME_FUNCTIONS:
            target, low, high = _SAME_FUNCTIONS[name]
            need(low, high)
            if name in ("match", "replace"):
                self._regex_argument(name, args[1])
            if target == "json_extract" and isinstance(args[1], ast.Lit) \
                    and isinstance(args[1].value, str):
                path = re.sub(r"\{([0-9]+)\}", r".\1", args[1].value)
                if "{" in path:
                    raise Unsupported("`%s()` with the path %r" % (name, args[1].value),
                                      "Name one list item by its number.")
                args = [args[0], ast.Lit(path)]
            if name == "case" and count % 2:
                raise TranslateError("`case()` takes pairs of a condition and a value", pos)
            return ast.Call(target, tuple(args))
        raise Unsupported("the eval function `%s()`" % name, _EVAL_HINTS.get(name))


# --------------------------------------------------------------------------- commands

#: SPL aggregate: Trailgrep aggregate. Percentiles, `first` and `last` are handled in code.
_AGGREGATES = {
    "count": "count", "c": "count", "dc": "dc", "distinct_count": "dc", "estdc": "dc",
    "sum": "sum", "avg": "avg", "mean": "avg", "min": "min", "max": "max", "mode": "mode",
    "stdev": "stdev", "stdevp": "stdev", "var": "var", "varp": "var", "values": "values",
    "list": "values", "earliest": "first", "latest": "last",
}
_PERCENTILE = re.compile(r"(?:perc|p|exactperc|upperperc)([0-9]+(?:\.[0-9]+)?)\Z")
_OPTION = re.compile(r"([A-Za-z_]+)\s*=\s*(\"[^\"]*\"|[^\s,]+)")
_TRUE_WORDS = ("t", "true", "1")


def _strip_quotes(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return _unquote(text[1:-1]) if text[0] == '"' else text[1:-1]
    return text


def _split_commas(text: str, offset: int) -> List[Tuple[str, int]]:
    """Pieces between commas that are outside quotes and parentheses."""
    out: List[Tuple[str, int]] = []
    depth = 0
    start = 0
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((text[start:i], offset + start))
            start = i + 1
        i += 1
    out.append((text[start:], offset + start))
    return out


def _span_text(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


class _Args(object):
    """A cursor over the arguments of one command."""

    def __init__(self, text: str, offset: int):
        self.text = text
        self.offset = offset
        self.pos = 0

    def fail(self, message: str, pos: Optional[int] = None) -> TranslateError:
        return TranslateError(message, self.offset + (self.pos if pos is None else pos))

    def skip(self) -> None:
        while self.pos < len(self.text) and (self.text[self.pos].isspace()
                                             or self.text[self.pos] == ","):
            self.pos += 1

    def done(self) -> bool:
        self.skip()
        return self.pos >= len(self.text)

    def keyword(self, *words: str) -> Optional[str]:
        self.skip()
        for word in words:
            end = self.pos + len(word)
            if self.text[self.pos:end].lower() == word and (
                    end >= len(self.text) or not (self.text[end].isalnum()
                                                  or self.text[end] in "_(=.")):
                self.pos = end
                return word
        return None

    def option(self, names: Sequence[str]) -> Optional[Tuple[str, str]]:
        self.skip()
        match = _OPTION.match(self.text, self.pos)
        if match is None or match.group(1).lower() not in names:
            return None
        self.pos = match.end()
        return match.group(1).lower(), _strip_quotes(match.group(2))

    def integer(self) -> Optional[int]:
        self.skip()
        match = re.compile(r"[0-9]+(?![^\s,])").match(self.text, self.pos)
        if match is None:
            return None
        self.pos = match.end()
        return int(match.group(0))

    def group(self) -> str:
        """The text inside the parentheses that open at the cursor."""
        start = self.pos
        depth = 0
        quote = ""
        i = start
        while i < len(self.text):
            ch = self.text[i]
            if quote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
            elif ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    self.pos = i + 1
                    return self.text[start + 1:i]
            i += 1
        raise self.fail("a `(` is never closed", start)

    def name(self) -> str:
        """A field or column name: a quoted string, or a run that may carry one
        parenthesised part, as in `sum(bytes)`."""
        self.skip()
        start = self.pos
        text = self.text
        if start < len(text) and text[start] in "\"'":
            end = start + 1
            while end < len(text) and text[end] != text[start]:
                end += 2 if text[end] == "\\" else 1
            if end >= len(text):
                raise self.fail("a quote is never closed", start)
            self.pos = end + 1
            return _strip_quotes(text[start:end + 1])
        i = start
        while i < len(text) and not text[i].isspace() and text[i] not in ",()=":
            i += 1
        self.pos = i
        if i < len(text) and text[i] == "(" and i > start:
            self.group()
        if self.pos == start:
            raise self.fail("expected a field name")
        return text[start:self.pos]


class _Spl(object):
    """One SPL search on its way to a query."""

    def __init__(self, text: str, case_sensitive: bool = False, level: int = 0):
        self.text = text
        self.case_sensitive = case_sensitive
        self.level = level
        self.notes = Notes()
        #: SPL column name -> Trailgrep column name, for names the two languages give differently.
        self.columns: Dict[str, str] = {}
        self.stages: List[Any] = []
        self.cond: Cond = build.TRUE
        self.start: Optional[str] = None
        self.end: Optional[str] = None
        self.table = False

    # ------------------------------------------------------------------ names and values

    def column(self, name: str, raw_ok: bool = False) -> str:
        name = name.strip()
        if name in self.columns:
            return self.columns[name]
        if "{}" in name:
            name = name.replace("{}", "")
            self.notes.note(ARRAY_NOTE)
        if name == "sourcetype":
            return "_type"
        if name == "index":
            return "_index"
        if name in _DATE_FIELDS:
            self.notes.warn(DATE_FIELD_NOTE % name)
        if name == "_raw" and not raw_ok:
            raise Unsupported("the field `_raw`", "Trailgrep does not keep the raw text of an "
                              "event; name the field that holds the text.")
        if not name:
            raise TranslateError("an empty field name")
        return name

    def source_type(self, text: str) -> str:
        mapped = SOURCETYPES.get(text.lower())
        if mapped is not None:
            if mapped != text:
                self.notes.note("The source type `%s` is `%s` in Trailgrep." % (text, mapped))
            return mapped
        if "*" not in text and not build.known_source(text):
            self.notes.warn("The source type `%s` was kept as written; check that it is the "
                            "`_type` your data has." % text)
        return text

    def time_bound(self, name: str, value: str) -> None:
        if name.startswith("_index"):
            self.notes.warn("`%s=` filters on the time of indexing, which has no equivalent; "
                            "it was dropped." % name)
            return
        converted = _time_bound(value)
        if converted is None:
            self.notes.warn(
                "`%s=%s` was not converted: only `now`, plain offsets such as `-24h`, epoch "
                "seconds and RFC 3339 times are. Pass `start` and `end` beside the query."
                % (name, value))
            return
        if name == "earliest":
            self.start = converted
        else:
            self.end = converted
        self.notes.note("`earliest=` and `latest=` are not part of a Trailgrep query: pass them "
                        "beside it as `start` and `end`.")

    def subsearch(self, inner: str, offset: int) -> Cond:
        table = re.match(
            r"\s*\|?\s*inputlookup\s+(\"[^\"]+\"|\S+)\s*\|\s*(?:fields|table)\s+(\S+)\s*"
            r"(?:\|\s*rename\s+(\S+)\s+(?i:as)\s+(\S+)\s*)?\Z", inner)
        if table is not None:
            name = re.sub(r"\.csv\Z", "", _strip_quotes(table.group(1)))
            column = _strip_quotes(table.group(2))
            field = column
            if table.group(3) is not None and _strip_quotes(table.group(3)) == column:
                field = _strip_quotes(table.group(4))
            self.notes.note("`inputlookup %s` became `lookuptable(\"%s\")`: upload the table "
                            "under that name." % (_strip_quotes(table.group(1)), name))
            return Cond(ast.InSet(self.column(field), ast.LookupTable(name, column)), True, None)
        if self.level >= 2:
            raise Unsupported("subsearches nested three deep",
                              "Bind the inner result with `let` and use `in $name`.")
        sub = _Spl(inner, self.case_sensitive, self.level + 1)
        query = sub.run()
        if sub.notes.unsupported:
            raise Unsupported("a subsearch that uses %s" % "; ".join(sub.notes.unsupported))
        last = query.stages[-1] if query.stages else None
        if not (isinstance(last, ast.Fields) and not last.drop and len(last.names) == 1):
            raise Unsupported(
                "a subsearch that does not end in `| fields <one field>`",
                "End it with `| fields <field>` so that it reads as `field in {{ ... }}`.")
        for note in sub.notes.notes:
            self.notes.note(note)
        for warning in sub.notes.warnings:
            self.notes.warn(warning)
        field = last.names[0]
        self.notes.note(
            "The subsearch became a subquery: `%s in {{ ... }}` is true when the field equals "
            "one of the values it returns, compared exactly, with at most 10,000 values."
            % field)
        return Cond(ast.InSet(field, sub.as_table(query)), True, None)

    def as_table(self, query: ast.Query) -> ast.Subquery:
        """This search as a subquery, with its own time range when it had one."""
        bounds = []
        for bound in (self.start, self.end):
            if bound == "now":
                bound = None
            if bound is not None and not re.match(r"[+-][0-9]+[smhdw]\Z", bound):
                self.notes.warn("The time range of a subsearch (`%s`) was not kept; a subquery "
                                "searches the range of the main query." % bound)
                bound = None
            bounds.append(bound)
        return ast.Subquery(query, bounds[0], bounds[1])

    # ------------------------------------------------------------------ driving

    @staticmethod
    def _split_command(segment: str, offset: int) -> Tuple[str, str, int]:
        lead = len(segment) - len(segment.lstrip())
        macro = re.match(r"`\s*([^`(]*)[^`]*`?", segment[lead:])
        if macro is not None:
            # A macro stands where a command would; it is reported under its own name.
            return _MACRO + macro.group(1).strip(), "", offset + lead + macro.end()
        match = re.match(r"[A-Za-z_]+", segment[lead:])
        if match is None:
            raise TranslateError("expected a command name after `|`", offset + lead)
        end = lead + match.end()
        return match.group(0).lower(), segment[end:], offset + end

    def run(self) -> ast.Query:
        segments = split_pipeline(self.text)
        head, offset = segments[0]
        commands = segments[1:]
        if not head.strip() and commands:
            name, rest, rest_at = self._split_command(commands[0][0], commands[0][1])
            if name.startswith(_MACRO):
                self._command(name)
            if name != "search":
                raise Unsupported("a search that starts with `| %s`" % name,
                                  UNSUPPORTED_COMMANDS.get(name, "A Trailgrep query starts with "
                                                           "a filter on events."))
            # `| search ...` at the start is the search itself.
            head, offset, commands = rest, rest_at, commands[1:]
        lead = len(head) - len(head.lstrip())
        if re.match(r"search(?![^\s(\"])", head[lead:]):
            lead += len("search")
        self.cond = _Search(self, head[lead:], offset + lead).parse()
        for number, (segment, at) in enumerate(commands):
            name, rest, rest_at = self._split_command(segment, at)
            try:
                self._command(name)(_Args(rest, rest_at))
            except Unsupported as err:
                self.notes.missing(str(err))
                later = [self._split_command(text, pos)[0] for text, pos in commands[number + 1:]]
                for other in later:
                    try:
                        self._command(other)
                    except Unsupported as other_err:
                        self.notes.missing(str(other_err))
                macro = name.startswith(_MACRO)
                self.notes.warn(
                    "The query stops before %s: %s left out."
                    % ("the macro `%s`" % name[len(_MACRO):] if macro else "`| %s`" % name,
                       ("that macro was" if macro else "that command was") if not later else
                       "it and the %d after it were" % len(later) if macro else
                       "that command and the %d after it were" % len(later)))
                break
        cond, patterns = build.split_indexes(self.cond)
        return build.finish(cond, (), self.stages, patterns, self.notes.notes)

    def _command(self, name: str) -> Any:
        if name.startswith(_MACRO):
            raise Unsupported("the macro `%s`" % name[len(_MACRO):], _MACRO_HINT)
        handler = getattr(self, "_cmd_" + name, None)
        if handler is None:
            raise Unsupported("the command `%s`" % name, UNSUPPORTED_COMMANDS.get(
                name, "The stages are %s." % _STAGE_NAMES))
        return handler

    def _names(self, args: _Args, raw_ok: bool = False) -> List[str]:
        names = []
        while not args.done():
            if args.text[args.pos] in "()=":
                raise args.fail("unexpected `%s`" % args.text[args.pos])
            names.append(self.column(args.name(), raw_ok))
        return names

    def _where(self, cond: Cond) -> None:
        if cond.expr is None:
            raise Unsupported("a field wildcard or a subsearch in `search` after other commands",
                              "Name the field.")
        for note in cond.notes:
            self.notes.note(note)
        self.stages.append(ast.Where(cond.expr))

    # ------------------------------------------------------------------ filtering commands

    def _cmd_search(self, args: _Args) -> None:
        cond = _Search(self, args.text, args.offset, rows=bool(self.stages)).parse()
        if self.stages:
            self._where(cond)
        else:
            self.cond = build.all_of([self.cond, cond])

    def _cmd_where(self, args: _Args) -> None:
        self.stages.append(ast.Where(_Eval(self, args.text, args.offset).parse()))

    def _cmd_regex(self, args: _Args) -> None:
        match = re.match(r'\s*(?:([^\s=!"]+)\s*(!?=)\s*)?"((?:[^"\\]|\\.)*)"\s*\Z', args.text)
        if match is None:
            raise args.fail("expected `regex field=\"pattern\"`")
        if match.group(1) is None:
            raise Unsupported("`regex` without a field", "Trailgrep does not keep the raw text of "
                              "an event; name the field: `where match(field, /.../)`.")
        pattern = match.group(3).replace('\\"', '"')
        _check_regex(pattern, "regex")
        expr: Any = ast.Call("match", (ast.Col(self.column(match.group(1))),
                                       ast.Regex(pattern, "")))
        if match.group(2) == "!=":
            expr = ast.Unary("not", expr)
        self.stages.append(ast.Where(expr))

    def _cmd_dedup(self, args: _Args) -> None:
        count = args.integer()
        if count not in (None, 1):
            raise Unsupported("`dedup %d`" % count, "`dedup` keeps one row for each key.")
        names: List[str] = []
        while not args.done():
            option = args.option(("keepevents", "keepempty", "consecutive"))
            if option is not None:
                if option[1].lower() in _TRUE_WORDS:
                    raise Unsupported("`dedup %s=true`" % option[0])
                continue
            if args.keyword("sortby"):
                raise Unsupported("`dedup ... sortby`", "Put `sort` before `dedup`.")
            names.append(self.column(args.name()))
        if not names:
            raise args.fail("`dedup` needs a field name")
        present = build.all_of([build.exists(name) for name in names])
        if self.stages:
            self.stages.append(ast.Where(present.expr))
        else:
            self.cond = build.all_of([self.cond, present])
        self.notes.note("SPL `dedup` drops events that lack the field, so a test that the "
                        "field exists was added.")
        self.stages.append(ast.Dedup(tuple(names)))

    def _cmd_head(self, args: _Args) -> None:
        count = 10
        option = args.option(("limit", "null", "keeplast"))
        if option is not None and option[0] != "limit":
            raise Unsupported("`head %s=`" % option[0])
        if option is not None:
            if not option[1].isdigit():
                raise args.fail("`limit=` takes a whole number")
            count = int(option[1])
        elif not args.done():
            number = args.integer()
            if number is None:
                raise Unsupported("`head` with a condition",
                                  "Use `where` for the condition and `head <n>` for the count.")
            count = number
        if not args.done():
            raise args.fail("unexpected text after `head`")
        self.stages.append(ast.Head(count))

    def _cmd_tail(self, args: _Args) -> None:
        count = args.integer()
        if not args.done():
            raise args.fail("unexpected text after `tail`")
        self.notes.note("SPL returns the rows of `tail` in reverse order; Trailgrep keeps them in "
                        "the order they had.")
        self.stages.append(ast.Tail(10 if count is None else count))

    def _cmd_sort(self, args: _Args) -> None:
        limit: Optional[int] = None
        option = args.option(("limit",))
        if option is not None:
            if not option[1].isdigit():
                raise args.fail("`limit=` takes a whole number")
            limit = int(option[1])
        else:
            limit = args.integer()
        keys: List[ast.SortKey] = []
        while not args.done():
            sign = args.text[args.pos]
            if sign in "+-":
                args.pos += 1
            name = args.name()
            if name.lower() in ("desc", "d") and keys and args.done() and sign not in "+-":
                keys = [ast.SortKey(key.column, not key.descending) for key in keys]
                break
            wrapped = re.match(r"(?i)(?:num|str|ip|auto)\((.*)\)\Z", name)
            if wrapped is not None:
                name = _strip_quotes(wrapped.group(1))
            keys.append(ast.SortKey(self.column(name), sign == "-"))
        if not keys:
            raise args.fail("`sort` needs a field name")
        self.stages.append(ast.Sort(tuple(keys)))
        if limit:
            self.stages.append(ast.Head(limit))

    # ------------------------------------------------------------------ columns

    def _listed(self, args: _Args, command: str) -> List[str]:
        names = [name for name in self._names(args, True) if name != "_raw"]
        if any("*" in name for name in names):
            raise Unsupported("a wildcard in `%s`" % command, "List the columns by name.")
        return names

    def _cmd_fields(self, args: _Args) -> None:
        args.skip()
        sign = args.text[args.pos:args.pos + 1]
        if sign in ("+", "-"):
            args.pos += 1
        if args.done():
            raise args.fail("`fields` needs a field name")
        names = self._listed(args, "fields")
        if names:
            self.stages.append(ast.Fields(tuple(names), sign == "-"))

    def _cmd_table(self, args: _Args) -> None:
        names = self._listed(args, "table")
        if not names:
            raise args.fail("`table` needs a column name")
        self.stages.append(ast.Fields(tuple(names), False))

    def _cmd_rename(self, args: _Args) -> None:
        pairs: List[Tuple[str, str]] = []
        while not args.done():
            old = args.name()
            if not args.keyword("as"):
                raise args.fail("expected `as` after `rename %s`" % old)
            new = args.name()
            if "*" in old or "*" in new:
                raise Unsupported("a wildcard in `rename`", "Rename the columns one by one.")
            pairs.append((self.column(old), new))
        if not pairs:
            raise args.fail("`rename` needs `old as new`")
        for _old, new in pairs:
            self.columns[new] = new
        self.stages.append(ast.Rename(tuple(pairs)))

    def _cmd_eval(self, args: _Args) -> None:
        for piece, at in _split_commas(args.text, args.offset):
            match = re.match(r"\s*(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s=]+)\s*=(?!=)", piece)
            if match is None:
                raise TranslateError("expected `name = expression` after `eval`", at)
            name = _strip_quotes(match.group(1))
            expr = _Eval(self, piece[match.end():], at + match.end()).parse()
            self.columns[name] = name
            self.stages.append(ast.Eval(name, expr))

    def _cmd_fillnull(self, args: _Args) -> None:
        option = args.option(("value",))
        text = option[1] if option is not None else "0"
        names = self._names(args)
        if not names:
            raise Unsupported("`fillnull` without a field list", "Name the columns to fill.")
        number = build.parse_number(text) if _NUMBER.match(text) else None
        fill = ast.Lit(text if number is None else number)
        for name in names:
            self.stages.append(ast.Eval(name, ast.Call("coalesce", (ast.Col(name), fill))))

    def _cmd_rex(self, args: _Args) -> None:
        field: Optional[str] = None
        while True:
            option = args.option(("field", "max_match", "mode", "offset_field"))
            if option is None:
                break
            if option[0] == "field":
                field = option[1]
            elif option[0] == "mode":
                raise Unsupported("`rex mode=%s`" % option[1],
                                  "Use `eval field = replace(field, \"regex\", \"text\")`.")
            else:
                self.notes.note("`rex %s=` was dropped: `rex` reads the first match." % option[0])
        args.skip()
        match = re.compile(r'"((?:[^"\\]|\\.)*)"\s*\Z').match(args.text, args.pos)
        if match is None:
            raise args.fail("expected a regular expression in double quotes after `rex`")
        if field is None:
            raise Unsupported("`rex` without `field=`", "Trailgrep does not keep the raw text of an "
                              "event; name the field to read, as in `rex message \"...\"`.")
        pattern = match.group(1).replace('\\"', '"')
        if not _check_regex(pattern, "rex").groupindex:
            raise Unsupported("`rex` with no named group", "Name a group: `(?<name>...)`.")
        self.stages.append(ast.Rex(self.column(field), pattern))

    def _cmd_spath(self, args: _Args) -> None:
        options: Dict[str, str] = {}
        while True:
            option = args.option(("input", "output", "path"))
            if option is None:
                break
            options[option[0]] = option[1]
        if not args.done() and "path" not in options:
            options["path"] = args.name()
        if "path" not in options:
            self.notes.note("`spath` was left out: JSON events are already split into fields.")
            return
        if "input" not in options:
            raise Unsupported("`spath path=` without `input=`", "JSON events are already split "
                              "into fields; use the dotted field name directly.")
        path = re.sub(r"\{([0-9]+)\}", r".\1", options["path"])
        if "{" in path:
            raise Unsupported("`spath` over every item of a list")
        self.stages.append(ast.Eval(options.get("output", options["path"]), ast.Call(
            "json_extract", (ast.Col(self.column(options["input"])), ast.Lit(path)))))

    def _cmd_iplocation(self, args: _Args) -> None:
        self.notes.note(
            "`iplocation` was left out: Trailgrep has no GeoIP command. With enrichment on at "
            "ingest the country is in `ecs.source.geo.country_iso_code`; otherwise add the "
            "columns with `lookup` and a table keyed by network.")

    def _cmd_bin(self, args: _Args) -> None:
        span = field = alias = None
        while not args.done():
            option = args.option(("span", "bins", "minspan", "start", "end", "aligntime"))
            if option is not None:
                if option[0] != "span":
                    raise Unsupported("`bin %s=`" % option[0], "Give the size: `span=5m`.")
                span = option[1]
            elif args.keyword("as"):
                alias = args.name()
            else:
                field = args.name()
        if field != "_time" or span is None:
            what = ("`bin` without a field" if field is None
                    else "`bin _time` without `span=`" if field == "_time"
                    else "`bin` on `%s`" % field)
            raise Unsupported(what, "`bin _time span=<n>` is converted; for a number use "
                              "`eval bucket = floor(x / 10) * 10`.")
        self.stages.append(ast.Eval(alias or "_time", ast.Call(
            "time_bucket", (ast.Col("_time"), ast.Lit(_span_text(_span_seconds(span)))))))

    _cmd_bucket = _cmd_bin

    def _cmd_lookup(self, args: _Args) -> None:
        while args.option(("local", "update", "event_time_field")) is not None:
            pass
        table = re.sub(r"\.csv\Z", "", args.name())
        key = args.name()
        column = self.column(args.name()) if args.keyword("as") else None
        kind = args.keyword("outputnew", "output")
        if kind is None and not args.done():
            raise Unsupported("`lookup` on more than one key", "Join on one column; build a "
                              "combined key with `eval` first.")
        output: List[str] = []
        renames: List[Tuple[str, str]] = []
        while not args.done():
            name = args.name()
            output.append(name)
            if args.keyword("as"):
                renames.append((name, args.name()))
        if kind is not None and not output:
            raise args.fail("expected a column name after `%s`" % kind.upper())
        if kind == "outputnew":
            self.notes.note("`OUTPUTNEW` keeps a value the event already has; `lookup` in "
                            "Trailgrep replaces it.")
        self.notes.note("`lookup %s` reads the lookup table of that name; upload it first."
                        % table)
        self.stages.append(ast.Lookup(table, key, column if column != key else None,
                                      tuple(output)))
        if renames:
            self.stages.append(ast.Rename(tuple(renames)))

    def _cmd_join(self, args: _Args) -> None:
        kind = "inner"
        while True:
            option = args.option(("type", "max", "usetime", "earlier", "overwrite", "left",
                                  "right", "where"))
            if option is None:
                break
            if option[0] == "type":
                kind = {"inner": "inner", "left": "left", "outer": "left"}.get(option[1].lower())
                if kind is None:
                    raise args.fail("`join type=` takes inner, left or outer")
            elif option[0] == "max" and option[1] != "1":
                raise Unsupported("`join max=%s`" % option[1],
                                  "`join` adds the first matching row.")
            elif option[0] in ("left", "right", "where"):
                raise Unsupported("`join` with `%s=`" % option[0])
        fields: List[str] = []
        while not args.done() and args.text[args.pos] != "[":
            fields.append(self.column(args.name()))
        inner = args.text[args.pos:].strip()
        if not (inner.startswith("[") and inner.endswith("]")):
            raise args.fail("expected a subsearch in `[ ]` after `join`")
        if len(fields) != 1:
            raise Unsupported("`join` on %d fields" % len(fields), "Join on one column; build "
                              "a combined key with `eval` first.")
        if self.level >= 2:
            raise Unsupported("subsearches nested three deep")
        sub = _Spl(inner[1:-1], self.case_sensitive, self.level + 1)
        query = sub.run()
        if sub.notes.unsupported:
            raise Unsupported("a `join` subsearch that uses %s" % "; ".join(sub.notes.unsupported))
        for note in sub.notes.notes:
            self.notes.note(note)
        for warning in sub.notes.warnings:
            self.notes.warn(warning)
        self.stages.append(ast.Join(kind, sub.as_table(query), fields[0], fields[0]))

    # ------------------------------------------------------------------ aggregating commands

    def _aggregate(self, args: _Args, taken: List[str], renames: Dict[str, str]) -> ast.Agg:
        args.skip()
        start = args.pos
        match = _NAME.match(args.text, args.pos)
        if match is None:
            raise args.fail("expected an aggregate such as `count` or `sum(bytes)`")
        func = match.group(0).lower()
        args.pos = match.end()
        inner: Optional[str] = None
        inner_at = args.offset + args.pos + 1
        if args.text.startswith("(", args.pos):
            inner = args.group()
        written = "".join(args.text[start:args.pos].split())
        alias = args.name() if args.keyword("as") else None

        field: Optional[str] = None
        expr: Any = None
        wrapped = re.match(r"\s*eval\s*\(", inner or "")
        if wrapped is not None and inner is not None and inner.rstrip().endswith(")"):
            body = inner.rstrip()[wrapped.end():-1]
            expr = _Eval(self, body, inner_at + wrapped.end()).parse()
        elif inner is not None and inner.strip() not in ("", "*"):
            field = self.column(_strip_quotes(inner))
        percent: Optional[float] = None
        percentile = _PERCENTILE.match(func)
        if func == "median":
            target, percent = "percentile", 50.0
        elif percentile is not None:
            target, percent = "percentile", float(percentile.group(1))
            if percent > 100:
                raise args.fail("a percentile is a number from 0 to 100", start)
        elif func in ("first", "last"):
            # SPL reads events newest first; Trailgrep names these two by event time.
            target = func if self.table else ("last" if func == "first" else "first")
            if not self.table:
                self.notes.note("SPL `first()` is the newest event and `last()` the oldest; "
                                "Trailgrep names them by time, so the two were swapped.")
        elif func in _AGGREGATES:
            target = _AGGREGATES[func]
        else:
            raise Unsupported("the aggregate `%s()`" % func, "The aggregates are count, dc, "
                              "sum, avg, min, max, percentiles, stdev, var, mode, values, "
                              "first and last.")
        if func in ("list", "estdc", "stdevp", "varp"):
            self.notes.note({
                "list": "`list()` became `values()`, which keeps each distinct value once.",
                "estdc": "`estdc()` became `dc()`.",
                "stdevp": "`stdevp()` became `stdev()`, the sample standard deviation.",
                "varp": "`varp()` became `var()`, the sample variance.",
            }[func])
        if field == "_time" and func in ("min", "max", "earliest", "latest"):
            target, field = ("earliest" if func in ("min", "earliest") else "latest"), None
        elif target != "count" and field is None and expr is None:
            raise args.fail("`%s` needs a field" % func, start)
        agg = build.aggregate(target, field, percent, alias, (), expr, taken)
        if alias is None and written != agg.alias:
            renames[written] = agg.alias
        return agg

    def _aggregates(self, args: _Args, stops: Sequence[str],
                    options: Sequence[str] = ()) -> Tuple[List[ast.Agg], Dict[str, str],
                                                           Optional[str], Dict[str, str]]:
        aggs: List[ast.Agg] = []
        taken: List[str] = []
        renames: Dict[str, str] = {}
        found: Dict[str, str] = {}
        stop: Optional[str] = None
        while not args.done():
            option = args.option(options) if options else None
            if option is not None:
                found[option[0]] = option[1]
                continue
            stop = args.keyword(*stops)
            if stop is not None:
                break
            aggs.append(self._aggregate(args, taken, renames))
        if not aggs:
            raise args.fail("expected an aggregate such as `count` or `sum(bytes)`")
        return aggs, renames, stop, found

    def _tabled(self, renames: Dict[str, str]) -> None:
        self.table = True
        self.columns = dict(renames)
        if renames:
            self.notes.note(
                "Without `as`, SPL names an aggregate column like `sum(bytes)`; Trailgrep names "
                "it `sum_bytes`. Later uses of %s were renamed to match."
                % ", ".join("`%s`" % name for name in sorted(renames)))

    def _cmd_stats(self, args: _Args) -> None:
        aggs, renames, stop, _found = self._aggregates(args, ("by",))
        by: List[str] = []
        span: Optional[str] = None
        while stop and not args.done():
            option = args.option(("span",))
            if option is not None:
                span = option[1]
                continue
            if args.text[args.pos] in "()=":
                raise args.fail("unexpected `%s`" % args.text[args.pos])
            by.append(self.column(args.name()))
        if stop and not by:
            raise args.fail("`by` needs a field name")
        if span is not None:
            if "_time" not in by:
                raise Unsupported("`stats ... by <field> span=`",
                                  "A span applies to `_time`: `stats ... by _time span=5m`, "
                                  "or bucket a number with `eval` first.")
            # `by _time span=5m` groups on the start of each time bucket.
            self.stages.append(ast.Eval("_time", ast.Call(
                "time_bucket", (ast.Col("_time"), ast.Lit(_span_text(_span_seconds(span)))))))
        self.stages.append(ast.Stats(tuple(aggs), tuple(by)))
        self._tabled(renames)

    def _cmd_chart(self, args: _Args) -> None:
        aggs, renames, stop, found = self._aggregates(
            args, ("over", "by"), ("limit", "span", "useother", "usenull", "cont"))
        by: List[str] = []
        if stop == "over":
            by.append(self.column(args.name()))
            if args.keyword("by"):
                by.extend(self._names(args))
                if len(by) < 2:
                    raise args.fail("`by` needs a field name")
        elif stop == "by":
            by = self._names(args)
            if not by:
                raise args.fail("`by` needs a field name")
        if "span" in found:
            raise Unsupported("`chart span=`", "Use `timechart span=...` for time buckets.")
        if len(by) > 1:
            self.notes.note("SPL `chart` makes one column for each value of the second field; "
                            "the result here has one row for each pair.")
        self.stages.append(ast.Stats(tuple(aggs), tuple(by)))
        self._tabled(renames)

    def _cmd_timechart(self, args: _Args) -> None:
        names = ("span", "bins", "limit", "useother", "usenull", "cont", "minspan", "partial",
                 "fixedrange", "otherstr", "nullstr")
        aggs, renames, stop, found = self._aggregates(args, ("by",), names)
        by: Optional[str] = None
        if stop:
            by = self.column(args.name())
            while not args.done():
                option = args.option(names)
                if option is None:
                    raise Unsupported("`timechart` split by more than one field",
                                      "`timechart` takes one `by` field.")
                found[option[0]] = option[1]
        if "span" in found:
            seconds = _span_seconds(found.pop("span"))
        else:
            seconds = 3600
            self.notes.warn("`timechart` had no `span=`: SPL picks one from the time range, "
                            "Trailgrep needs it written. `span=1h` was used; change it to suit.")
        if found:
            self.notes.note("`timechart` options with no equivalent were dropped: %s."
                            % ", ".join(sorted(found)))
        self.stages.append(ast.Timechart(seconds, tuple(aggs), by))
        self._tabled(renames)

    def _cmd_top(self, args: _Args, rare: bool = False) -> None:
        command = "rare" if rare else "top"
        count = 10
        count_field = "count"
        percent_field = "percent"
        percent = True
        fields: List[str] = []
        while not args.done():
            option = args.option(("limit", "countfield", "percentfield", "showcount",
                                  "showperc", "useother", "otherstr"))
            if option is not None:
                if option[0] == "limit":
                    if not option[1].isdigit():
                        raise args.fail("`limit=` takes a whole number")
                    count = int(option[1])
                elif option[0] == "countfield":
                    count_field = option[1]
                elif option[0] == "percentfield":
                    percent_field = option[1]
                elif option[0] == "showperc":
                    percent = option[1].lower() in _TRUE_WORDS
                continue
            if args.keyword("by"):
                raise Unsupported("`%s ... by`" % command, "Use `stats count() by <group>, "
                                  "<field>` and `sort -count`.")
            number = args.integer() if not fields else None
            if number is not None:
                count = number
            else:
                fields.append(self.column(args.name()))
        if not fields:
            raise args.fail("`%s` needs a field name" % command)
        if count == 0:
            # `limit=0` asks for every value, which `top` (at most its n rows) cannot give.
            self.stages.append(ast.Stats((build.aggregate("count"),), tuple(fields)))
            self.stages.append(ast.Sort((ast.SortKey("count", not rare),)))
            if percent:
                self.notes.note("`%s limit=0` became `stats` and `sort`, which has no "
                                "`percent` column." % command)
        else:
            self.stages.append(ast.Top(count, tuple(fields), rare))
            if not percent:
                self.stages.append(ast.Fields(("percent",), True))
            elif percent_field != "percent":
                self.stages.append(ast.Rename((("percent", percent_field),)))
        if count_field != "count":
            self.stages.append(ast.Rename((("count", count_field),)))
        self._tabled({})

    def _cmd_rare(self, args: _Args) -> None:
        self._cmd_top(args, True)


# --------------------------------------------------------------------------- helpers


def _check_regex(pattern: str, where: str) -> Any:
    try:
        return re.compile(re.sub(r"\(\?<(?![=!])", "(?P<", pattern))
    except (re.error, RecursionError, OverflowError) as err:
        raise Unsupported("the regular expression %r in `%s` does not compile here: %s"
                          % (pattern, where, err))


def _span_seconds(text: str) -> int:
    match = _SPAN.match(text.strip())
    if match is None or match.group(2).lower() not in _UNITS or int(match.group(1)) < 1:
        raise Unsupported("`span=%s`" % text,
                          "A span is a whole number of seconds, minutes, hours or days.")
    return int(match.group(1)) * _UNITS[match.group(2).lower()]


def _time_bound(value: str) -> Optional[str]:
    """An SPL time modifier in the form the query API takes as `start` or `end`."""
    value = value.strip()
    if value.lower() == "now":
        return "now"
    match = _RELATIVE.match(value)
    if match is not None and match.group(3).lower() in _UNITS:
        seconds = int(match.group(2)) * _UNITS[match.group(3).lower()]
        return match.group(1) + _span_text(seconds)
    if re.match(r"[0-9]+(\.[0-9]+)?\Z", value):
        return value
    try:
        from ..core.timeutil import parse_rfc3339
        parse_rfc3339(value)
    except ValueError:
        return None
    return value


def translate_spl(text: str, case_sensitive: bool = False) -> Translation:
    """Translate one SPL search. Raises TranslateError when the text cannot be read.

    The result has `query=None` when the search itself (the part before the first `|`)
    uses something with no equivalent; otherwise `query` holds everything up to the first
    command that could not be translated, and `unsupported` names what was left out.
    """
    if not isinstance(text, str) or not text.strip():
        raise TranslateError("there is no SPL to translate")
    spl = _Spl(text, case_sensitive)
    query: Optional[str] = None
    try:
        query = build.render(spl.run())
        parse(query)
    except Unsupported as err:
        spl.notes.missing(str(err))
        query = None
    except QueryError as err:
        raise TranslateError("the translation does not parse as a query: %s" % err)
    return Translation("spl", query, notes=spl.notes.notes, warnings=spl.notes.warnings,
                       unsupported=spl.notes.unsupported,
                       earliest=spl.start if query is not None else None,
                       latest=spl.end if query is not None else None)
