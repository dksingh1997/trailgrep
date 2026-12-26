"""`parse_grok`: named, reusable patterns for parsing text.

A grok pattern is a regular expression in which `%{NAME}` stands for a pattern from the
table below, `%{NAME:field}` also stores what it matched in `field`, and
`%{NAME:field:int}` or `%{NAME:field:float}` stores it as a number:

    %{IP:client} %{WORD:method} %{URIPATH:path} %{NUMBER:status:int} %{NUMBER:took:float}

The built-in set is small on purpose: addresses, numbers, words, quoted strings,
timestamps and the common web and syslog line formats. Add your own with the step's
`definitions` option.

WORD, INT, POSINT, NUMBER, HOSTNAME, EMAILADDRESS and URI match only where such a token
can begin, that is, not in the middle of a run of the characters they are made of.
Without that rule one long run of `a.a.a.` or of digits costs time that grows with the
square of its length, because the search would try the whole run again from every
position in it. Text longer than the step's `max_chars` is left unparsed for the same
reason: patterns you write yourself, and NOTSPACE, DATA or URIPATH in front of something
that is not there, can still be quadratic. Starting a pattern with `^` avoids that.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event, TransformError
from .steps_parse import OUTPUT_OPTIONS, Output, pattern_chars

Step = Callable[[Event, Dict[str, Any]], Any]

_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
# Loose on purpose: anything made of hex groups and colons with at least two colons,
# optionally ending in a dotted IPv4. A step that needs a strict check converts after.
_IPV6 = r"(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|" + _IPV4 + r")?(?:%[0-9A-Za-z]+)?"

#: The built-in patterns. A pattern may use the ones above it with %{NAME}.
PATTERNS: Dict[str, str] = {
    # numbers and words
    "INT": r"(?<!\d)[+-]?\d+",
    "POSINT": r"(?<!\d)\d+",
    "NUMBER": r"(?<!\d)[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?",
    "WORD": r"\b\w+",
    "NOTSPACE": r"\S+",
    "SPACE": r"\s*",
    "DATA": r".*?",
    "GREEDYDATA": r".*",
    "QUOTEDSTRING": r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'",
    "QS": r"%{QUOTEDSTRING}",
    "UUID": r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}",
    "LOGLEVEL": r"(?i:trace|debug|info(?:rmation)?|notice|warn(?:ing)?|err(?:or)?|crit(?:ical)?"
                r"|alert|fatal|severe|emerg(?:ency)?)",
    # network
    "IPV4": _IPV4,
    "IPV6": _IPV6,
    "IP": r"(?:" + _IPV4 + r"|" + _IPV6 + r")",
    "MAC": r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
    "HOSTNAME": r"(?<![A-Za-z0-9_.-])[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})"
                r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}))*\.?",
    "IPORHOST": r"(?:%{IP}|%{HOSTNAME})",
    "HOSTPORT": r"%{IPORHOST}:%{POSINT}",
    "USERNAME": r"[A-Za-z0-9._@-]+",
    "PROG": r"[^\s\[\]:]{1,128}",
    "USER": r"%{USERNAME}",
    "EMAILADDRESS": r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
    "URIPATH": r"/[^\s?#]*",
    "URIPARAM": r"\?[^\s#]*",
    "URIPATHPARAM": r"%{URIPATH}(?:%{URIPARAM})?",
    "URI": r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://\S+",
    "PATH": r"(?:/[^\s/]+)+/?|[A-Za-z]:\\(?:[^\s\\]+\\?)+",
    # time
    "YEAR": r"\d{4}",
    "MONTHNUM": r"(?:0?[1-9]|1[0-2])",
    "MONTHDAY": r"(?:0?[1-9]|[12]\d|3[01])",
    "MONTH": r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?"
             r"|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)",
    "DAY": r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*",
    "HOUR": r"(?:[01]?\d|2[0-3])",
    "MINUTE": r"[0-5]\d",
    "SECOND": r"(?:[0-5]\d|60)(?:[.,]\d+)?",
    "TIME": r"%{HOUR}:%{MINUTE}:%{SECOND}",
    "ISO8601_TIMEZONE": r"(?:Z|[+-]%{HOUR}(?::?%{MINUTE})?)",
    "TIMESTAMP_ISO8601": r"%{YEAR}-%{MONTHNUM}-%{MONTHDAY}[T ]%{HOUR}:%{MINUTE}(?::%{SECOND})?"
                         r"%{ISO8601_TIMEZONE}?",
    "HTTPDATE": r"%{MONTHDAY}/%{MONTH}/%{YEAR}:%{TIME} [+-]\d{4}",
    "SYSLOGTIMESTAMP": r"%{MONTH} +%{MONTHDAY} %{TIME}",
    "DATESTAMP_RFC2822": r"%{DAY}, %{MONTHDAY} %{MONTH} %{YEAR} %{TIME} (?:[+-]\d{4}|[A-Z]{2,4})",
    "EPOCH": r"\d{10}(?:\.\d+)?|\d{13}",
    # whole lines
    "COMMONAPACHELOG": r"%{IPORHOST:client} %{NOTSPACE:ident} %{NOTSPACE:user} "
                       r"\[%{HTTPDATE:timestamp}\] "
                       r"\"(?:%{WORD:method} %{NOTSPACE:request}(?: HTTP/%{NUMBER:http_version})?"
                       r"|%{DATA:raw_request})\" %{INT:status:int} (?:%{INT:bytes:int}|-)",
    "COMBINEDAPACHELOG": r"%{COMMONAPACHELOG} \"%{DATA:referrer}\" \"%{DATA:user_agent}\"",
    "COMMONLOG": r"%{COMMONAPACHELOG}",
    "COMBINEDLOG": r"%{COMBINEDAPACHELOG}",
    "NGINXACCESS": r"%{COMBINEDAPACHELOG}(?: \"%{DATA:forwarded_for}\")?",
    "SYSLOGLINE": r"%{SYSLOGTIMESTAMP:timestamp} %{IPORHOST:hostname} "
                  r"%{PROG:program}(?:\[%{POSINT:pid:int}\])?: "
                  r"%{GREEDYDATA:message}",
}

_REFERENCE = re.compile(r"%\{([A-Za-z0-9_]+)(?::([A-Za-z0-9_.@-]+))?(?::([A-Za-z]+))?\}")
_TYPES = {"int": int, "float": float, "string": None, "str": None}
MAX_EXPANSION = 20000
MAX_REFERENCE_DEPTH = 10


def compile_grok(source: Any, definitions: Optional[Dict[str, str]] = None,
                 option: str = "pattern") -> Tuple["re.Pattern[str]", Dict[str, Any]]:
    """Expand a grok pattern into a regular expression.

    Returns `(compiled pattern, {group name: (field name, converter or None)})`. Field
    names may be dotted, which a regex group name cannot be, so groups get generated
    names and this mapping leads back to the field.
    """
    if not isinstance(source, str) or not source:
        raise TransformError("%r must be a grok pattern such as %%{IP:client}, not %r"
                             % (option, source))
    table = dict(PATTERNS)
    for name, body in (definitions or {}).items():
        if not isinstance(name, str) or not re.match(r"^[A-Za-z0-9_]+$", name) \
                or not isinstance(body, str) or not body:
            raise TransformError("'definitions' must map pattern names (letters, digits, _) "
                                 "to regular expressions; %r is not usable" % (name,))
        table[name] = body
    groups: Dict[str, Any] = {}

    def expand(text: str, depth: int, capture: bool) -> str:
        if depth > MAX_REFERENCE_DEPTH:
            raise TransformError("%r: patterns refer to each other more than %d deep"
                                 % (option, MAX_REFERENCE_DEPTH))

        def replace(match: "re.Match[str]") -> str:
            name, field, kind = match.group(1), match.group(2), match.group(3)
            body = table.get(name)
            if body is None:
                raise TransformError("%r: unknown grok pattern %%{%s}" % (option, name))
            if kind is not None and kind.lower() not in _TYPES:
                raise TransformError("%r: unknown type %r in %s (use int or float)"
                                     % (option, kind, match.group(0)))
            inner = expand(body, depth + 1, capture)
            if field is None or not capture:
                return "(?:%s)" % (inner,)
            group = "g%d" % (len(groups),)
            groups[group] = (field, _TYPES[kind.lower()] if kind else None)
            return "(?P<%s>%s)" % (group, inner)

        out = _REFERENCE.sub(replace, text)
        if len(out) > MAX_EXPANSION:
            raise TransformError("%r: the pattern expands to more than %d characters"
                                 % (option, MAX_EXPANSION))
        return out

    expanded = expand(source, 0, True)
    if "%{" in expanded:
        raise TransformError("%r: malformed %%{...} reference in %r" % (option, source))
    try:
        pattern = re.compile(expanded)
    except re.error as err:
        raise TransformError("%r: the pattern %r is not a valid regular expression: %s"
                             % (option, source, err))
    if not groups and not pattern.groupindex:
        raise TransformError("%r: the pattern %r keeps nothing; name a field, for example "
                             "%%{IP:client}" % (option, source))
    return pattern, groups


def grok_match(pattern: "re.Pattern[str]", groups: Dict[str, Any],
               text: str) -> Optional[Dict[str, Any]]:
    """Match text and return the nested fields, or None when it does not match."""
    match = pattern.search(text)
    if match is None:
        return None
    out: Dict[str, Any] = {}
    for group, value in match.groupdict().items():
        if value is None:
            continue
        field, convert = groups.get(group, (group, None))
        if convert is not None:
            try:
                value = convert(value)
            except (ValueError, OverflowError):
                pass  # keep the text
        node = out
        parts = field.split(".")
        for part in parts[:-1]:
            child = node.get(part)
            if type(child) is not dict:
                child = node[part] = {}
            node = child
        node.setdefault(parts[-1], value)
    return out


def build_parse_grok(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("pattern", "patterns", "definitions",
                                              "max_chars"))
    output = Output(spec)
    max_chars = pattern_chars(spec)
    definitions = spec.get("definitions")
    if definitions is not None and not isinstance(definitions, dict):
        raise TransformError("'definitions' must map pattern names to regular expressions")
    sources: List[Any] = []
    if "pattern" in spec:
        sources.append(spec["pattern"])
    if "patterns" in spec:
        more = spec["patterns"]
        if not isinstance(more, (list, tuple)) or not more:
            raise TransformError("'patterns' must be a list of grok patterns")
        sources.extend(more)
    if not sources:
        raise TransformError("missing 'pattern'")
    compiled = [compile_grok(source, definitions) for source in sources]

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is None or len(text) > max_chars:
            return event
        for pattern, groups in compiled:
            values = grok_match(pattern, groups, text)
            if values is not None:
                output.write(event, values)
                break
        return event

    return step


BUILDERS = {"parse_grok": build_parse_grok}
