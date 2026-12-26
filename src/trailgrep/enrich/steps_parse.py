"""Steps that turn one text field into fields: `parse_kv`, `parse_regex`, `parse_csv`,
`parse_url`, `parse_xml`. (`parse_grok` is in grok.py; syslog, CEF and LEEF in
steps_logs.py.)

Every parse step takes the same four options:

    field           the text field to read
    target          where the parsed fields go; the top level of the event when omitted
    overwrite       replace fields the event already has (default false: they win)
    remove_source   remove `field` after a successful parse (default false)

Text that does not parse leaves the event exactly as it was.
"""

from __future__ import annotations

import csv
import re
import urllib.parse
import xml.etree.ElementTree as ElementTree
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event, TransformError, get_path, merge_into, pop_path

Step = Callable[[Event, Dict[str, Any]], Any]
OUTPUT_OPTIONS = ("field", "target", "overwrite", "remove_source")
_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")


class Output(object):
    """The options every parse step shares, and the code that writes the result."""

    def __init__(self, spec: Dict[str, Any], require_target: bool = False) -> None:
        self.field = opt.source_path(spec, "field")
        if require_target:
            self.target: Optional[Tuple[str, ...]] = opt.target_path(spec, "target")
        else:
            self.target = opt.optional_target(spec, "target")
        self.overwrite = opt.boolean(spec, "overwrite", False)
        self.remove_source = opt.boolean(spec, "remove_source", False)

    def text(self, event: Event) -> Optional[str]:
        """The field's value when it is non-empty text."""
        value = get_path(event, self.field)
        return value if type(value) is str and value else None

    def write(self, event: Event, values: Dict[str, Any]) -> None:
        if not values:
            return
        if self.remove_source:
            pop_path(event, self.field)
        if self.target is None:
            # A parsed name may not shadow a reserved field: `_x` becomes `src_x`,
            # the same rule ingest applies to source keys.
            values = {("src" + key if key[:1] == "_" else key): value
                      for key, value in values.items()}
            merge_into(event, (), values, self.overwrite)
        else:
            merge_into(event, self.target, values, self.overwrite)


def add_value(out: Dict[str, Any], key: str, value: Any) -> None:
    """Store a value; a key seen again collects its values in a list."""
    current = out.get(key)
    if current is None:
        out[key] = value
    elif type(current) is list:
        current.append(value)
    else:
        out[key] = [current, value]


# -- parse_kv ------------------------------------------------------------------------


def split_outside_quotes(text: str, separator: Optional[str]) -> List[str]:
    """Split at a separator (runs of whitespace when None), not inside quotes."""
    parts: List[str] = []
    start = 0
    quote = ""
    index = 0
    size = len(text)
    width = len(separator) if separator else 1
    while index < size:
        ch = text[index]
        if quote:
            if ch == "\\" and index + 1 < size:
                index += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif (ch.isspace() if separator is None else text.startswith(separator, index)):
            if index > start:
                parts.append(text[start:index])
            index += width
            start = index
            continue
        index += 1
    if start < size:
        parts.append(text[start:])
    return parts


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        quote = value[0]
        return value[1:-1].replace("\\" + quote, quote).replace("\\\\", "\\")
    return value


def parse_kv(text: str, pair_separator: Optional[str] = None, value_separator: str = "=",
             max_pairs: int = 1000) -> Dict[str, Any]:
    """`a=1 b="two words"` -> `{"a": "1", "b": "two words"}`. Values are text."""
    out: Dict[str, Any] = {}
    count = 0
    for chunk in split_outside_quotes(text, pair_separator):
        key, found, value = chunk.partition(value_separator)
        key = _unquote(key.strip())
        if not found or not key:
            continue  # a bare word between pairs
        add_value(out, key, _unquote(value.strip()))
        count += 1
        if count >= max_pairs:
            break
    return out


def build_parse_kv(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("pair_separator", "value_separator", "prefix",
                                              "max_pairs"))
    output = Output(spec)
    pair_separator = None
    if spec.get("pair_separator") is not None:
        pair_separator = opt.text(spec, "pair_separator")
        if not pair_separator.strip():
            pair_separator = None  # any whitespace
    value_separator = opt.text(spec, "value_separator", "=")
    if pair_separator is not None and value_separator == pair_separator:
        raise TransformError("'value_separator' and 'pair_separator' must differ")
    prefix = opt.text(spec, "prefix", "", allow_empty=True)
    max_pairs = opt.integer(spec, "max_pairs", 1000, minimum=1, maximum=100000)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            values = parse_kv(text, pair_separator, value_separator, max_pairs)
            if prefix:
                values = {prefix + key: value for key, value in values.items()}
            output.write(event, values)
        return event

    return step


# -- parse_regex ---------------------------------------------------------------------

#: `parse_regex` and `parse_grok` leave longer text unparsed unless `max_chars` says
#: otherwise. Python's regular expressions backtrack, so the time one pattern takes can
#: grow with the square of the text length; a limit on the length is what bounds it.
DEFAULT_PATTERN_CHARS = 8192
MAX_PATTERN_CHARS = 1 << 20


def pattern_chars(spec: Dict[str, Any]) -> int:
    return opt.integer(spec, "max_chars", DEFAULT_PATTERN_CHARS, minimum=1,
                       maximum=MAX_PATTERN_CHARS)


def named_pattern(source: Any, option: str) -> "re.Pattern[str]":
    """Compile a pattern that must have named groups. `(?<name>...)` is accepted too."""
    if not isinstance(source, str) or not source:
        raise TransformError("%r must be a regular expression with named groups, not %r"
                             % (option, source))
    try:
        pattern = re.compile(_NAMED_GROUP.sub("(?P<", source))
    except re.error as err:
        raise TransformError("%r: invalid regular expression %r: %s" % (option, source, err))
    if not pattern.groupindex:
        raise TransformError("%r: the regular expression %r has no named group; write "
                             "(?P<name>...) around what to keep" % (option, source))
    return pattern


def build_parse_regex(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("pattern", "patterns", "max_chars"))
    output = Output(spec)
    max_chars = pattern_chars(spec)
    sources: List[Any] = []
    if "pattern" in spec:
        sources.append(spec["pattern"])
    if "patterns" in spec:
        more = spec["patterns"]
        if not isinstance(more, (list, tuple)) or not more:
            raise TransformError("'patterns' must be a list of regular expressions")
        sources.extend(more)
    if not sources:
        raise TransformError("missing 'pattern'")
    patterns = [named_pattern(source, "pattern") for source in sources]

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is None or len(text) > max_chars:
            return event
        for pattern in patterns:
            match = pattern.search(text)
            if match is not None:
                output.write(event, {name: value for name, value in match.groupdict().items()
                                     if value is not None})
                break
        return event

    return step


# -- parse_csv -----------------------------------------------------------------------


def build_parse_csv(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("columns", "delimiter", "quote", "trim"))
    output = Output(spec)
    columns = opt.text_list(spec, "columns")
    if len(set(columns)) != len(columns):
        raise TransformError("'columns' names a column twice")
    delimiter = opt.text(spec, "delimiter", ",")
    quote = opt.text(spec, "quote", '"')
    if len(delimiter) != 1 or len(quote) != 1 or delimiter == quote:
        raise TransformError("'delimiter' and 'quote' must be single, different characters")
    trim = opt.boolean(spec, "trim", True)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is None:
            return event
        try:
            cells = next(csv.reader([text], delimiter=delimiter, quotechar=quote), [])
        except (csv.Error, StopIteration):
            return event
        values = {}
        for name, cell in zip(columns, cells):
            if trim:
                cell = cell.strip()
            if cell != "":
                values[name] = cell
        output.write(event, values)
        return event

    return step


# -- parse_url -----------------------------------------------------------------------

_EXTENSION = re.compile(r"\.([A-Za-z0-9]{1,10})$")
# Text without a scheme that starts with a host: a dotted name, `[ipv6]`, or `name:port`.
_HOST_FIRST = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+"
                         r"|[A-Za-z0-9_-]+(?=:\d))(?::\d+)?(?:[/?#]|$)")
MAX_URL_PARAMS = 100


def parse_url(text: str) -> Dict[str, Any]:
    """Split a URL into `scheme`, `domain`, `port`, `path`, `query`, `fragment`,
    `username`, `extension` and `params`. A password in the URL is never copied."""
    text = text.strip()
    if not text or len(text) > 65536 or any(ch.isspace() for ch in text):
        return {}
    candidate = text
    if "://" not in text and _HOST_FIRST.match(text):
        candidate = "//" + text  # `example.com/path` has no scheme: read the host anyway
    try:
        parts = urllib.parse.urlsplit(candidate)
        host = parts.hostname
        port = parts.port
        username = parts.username
    except ValueError:
        return {}
    out: Dict[str, Any] = {}
    if parts.scheme:
        out["scheme"] = parts.scheme.lower()
    if host:
        out["domain"] = host
    if port is not None:
        out["port"] = port
    if username:
        out["username"] = urllib.parse.unquote(username)
    if parts.path:
        out["path"] = parts.path
        found = _EXTENSION.search(parts.path.rsplit("/", 1)[-1])
        if found and "/" in parts.path:
            out["extension"] = found.group(1).lower()
    if parts.query:
        out["query"] = parts.query
        params: Dict[str, Any] = {}
        try:
            pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True,
                                           max_num_fields=MAX_URL_PARAMS)
        except ValueError:
            pairs = []
        for key, value in pairs:
            if key:
                add_value(params, key, value)
        if params:
            out["params"] = params
    if parts.fragment:
        out["fragment"] = parts.fragment
    if not host and not parts.scheme and not text.startswith(("/", "?", "#")):
        return {}
    return out


def build_parse_url(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS)
    output = Output(spec, require_target=True)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            output.write(event, parse_url(text))
        return event

    return step


# -- parse_xml -----------------------------------------------------------------------

# A document type declaration is the only place an XML document can define entities,
# and entities are what the "billion laughs" and external-entity attacks are made of.
# Event XML never has one, so any text that carries one is not parsed at all.
_DOCTYPE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
DEFAULT_XML_BYTES = 1024 * 1024
DEFAULT_XML_DEPTH = 64


class _TooDeep(Exception):
    pass


def _local(tag: Any) -> str:
    """An element or attribute name without its `{namespace}`."""
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if tag[:1] == "{" else tag


def element_value(element: Any, named_data: bool, depth: int, max_depth: int) -> Any:
    """An element as a value: text for a leaf, an object for anything with attributes or
    children. Repeated children become a list. Empty elements give an empty string,
    which the caller leaves out."""
    if depth > max_depth:
        raise _TooDeep()
    out: Dict[str, Any] = {}
    for key, value in element.attrib.items():
        if value != "":
            out[_local(key)] = value
    for child in element:
        name = _local(child.tag)
        if not name:
            continue  # a comment or a processing instruction
        if named_data and name == "Data" and "Name" in child.attrib and len(child) == 0:
            # Windows event XML: <Data Name="TargetUserName">alice</Data>
            value = (child.text or "").strip()
            if value != "":
                add_value(out, child.attrib["Name"], value)
            continue
        value = element_value(child, named_data, depth + 1, max_depth)
        if value != "" and value != {}:
            add_value(out, name, value)
    text = (element.text or "").strip()
    if not out:
        return text
    if text:
        out["text"] = text
    return out


def parse_xml(text: str, named_data: bool = True, max_bytes: int = DEFAULT_XML_BYTES,
              max_depth: int = DEFAULT_XML_DEPTH) -> Dict[str, Any]:
    """Parse an XML document into `{root name: value}`; `{}` when it cannot be used.

    Documents with a DOCTYPE or an entity declaration are refused, so no entity is ever
    expanded and nothing outside the text is read.
    """
    if len(text) > max_bytes or "<" not in text or _DOCTYPE.search(text):
        return {}
    try:
        root = ElementTree.fromstring(text)
        value = element_value(root, named_data, 1, max_depth)
    except (ElementTree.ParseError, _TooDeep, ValueError, RecursionError, MemoryError):
        return {}
    name = _local(root.tag)
    if not name or value == "" or value == {}:
        return {}
    return {name: value}


def build_parse_xml(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("named_data", "max_bytes", "max_depth"))
    output = Output(spec)
    named_data = opt.boolean(spec, "named_data", True)
    max_bytes = opt.integer(spec, "max_bytes", DEFAULT_XML_BYTES, minimum=1,
                            maximum=64 * 1024 * 1024)
    max_depth = opt.integer(spec, "max_depth", DEFAULT_XML_DEPTH, minimum=1, maximum=200)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            output.write(event, parse_xml(text, named_data, max_bytes, max_depth))
        return event

    return step


BUILDERS = {
    "parse_kv": build_parse_kv, "parse_regex": build_parse_regex,
    "parse_csv": build_parse_csv, "parse_url": build_parse_url, "parse_xml": build_parse_xml,
}
