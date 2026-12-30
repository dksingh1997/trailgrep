"""Helpers shared by the source modules.

The leading underscore keeps `load_builtin` from treating this module as a source.
Source events are untrusted and often partial, so every helper here returns None (or an
empty container) on a missing value or a value of the wrong type instead of raising.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

Event = Dict[str, Any]

# The normalized fields of docs/spec/event-model.md, section 4, as paths below `ecs`.
SPEC_FIELDS = frozenset((
    "event.action", "event.outcome", "event.provider",
    "user.name", "user.id", "user.email", "user.target.name",
    "source.ip", "source.geo.country_iso_code", "user_agent.original",
    "cloud.provider", "cloud.account.id", "cloud.region",
    "resource.name", "resource.type", "error.code", "error.message",
))
# Elastic Common Schema fields for the far end of a connection, the name queried and the
# request made. They are part of the section 4 table too; the two sets are kept apart
# only because tests written before the table grew import both names.
NETWORK_FIELDS = frozenset((
    "source.port", "destination.ip", "destination.port", "network.transport",
    "dns.question.name", "dns.question.type", "dns.response_code",
    "url.domain", "url.path", "http.request.method", "http.response.status_code",
))

# Fields that entity pages read and that the section 4 table does not list yet: the
# key or token a call was made with, the port of a requested URL, and every address an
# event names (the first is `source.ip`).
ENTITY_FIELDS = frozenset(("user.access_key.id", "url.port", "related.ip"))
# Every path a source may write below `ecs`.
ALLOWED_FIELDS = SPEC_FIELDS | NETWORK_FIELDS | ENTITY_FIELDS

SUCCESS = "success"
FAILURE = "failure"
UNKNOWN = "unknown"

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_INT = re.compile(r"^-?\d{1,18}$")
_IPV4_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$")
_IPV6_PORT = re.compile(r"^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$")
_COUNTRY = re.compile(r"^[A-Za-z]{2}$")

# IANA protocol numbers seen in flow logs.
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "ipv6-icmp"}
# DNS response codes and record types, for sources that log them as numbers.
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
              5: "REFUSED"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS",
             255: "ANY"}


def dig(obj: Any, *path: Any) -> Any:
    """Follow keys (and integer list indexes) into nested data.

    Returns None as soon as a step is missing or the value has the wrong shape.
    """
    for step in path:
        if isinstance(step, int) and not isinstance(step, bool):
            if isinstance(obj, (list, tuple)) and -len(obj) <= step < len(obj):
                obj = obj[step]
            else:
                return None
        elif isinstance(obj, dict):
            obj = obj.get(step)
        else:
            return None
    return obj


def as_dict(value: Any) -> Dict[str, Any]:
    """The value when it is an object, otherwise an empty one."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> List[Any]:
    """The value when it is an array, otherwise an empty list."""
    return list(value) if isinstance(value, (list, tuple)) else []


def text(value: Any) -> Optional[str]:
    """A non-empty string for a string or a number; None for anything else."""
    if type(value) is str:  # nearly every call; the rest is for the other kinds
        return value.strip() or None
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.strip()
        return value or None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return repr(value) if value == value and abs(value) != float("inf") else None
    return None


def first(*values: Any) -> Optional[str]:
    """The first value that `text` accepts."""
    for value in values:
        found = text(value)
        if found is not None:
            return found
    return None


def integer(value: Any) -> Optional[int]:
    """An int for an int, a whole float or a string of digits; None otherwise."""
    if type(value) is int:
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str) and _INT.match(value.strip()):
        return int(value.strip())
    return None


def ip(value: Any) -> Optional[str]:
    """A canonical IP address string, or None when the value is not an address.

    Accepts `198.51.100.7:443` and `[2001:db8::1]:443` by dropping the port. Rejects the
    host names and placeholders (`AWS Internal`, `private`) that some sources put in
    their client-address field.
    """
    found = text(value)
    if found is None:
        return None
    return _canonical_ip(found)


@functools.lru_cache(maxsize=65536)
def _canonical_ip(found: str) -> Optional[str]:
    """`ip` for a stripped string. Logs repeat a small set of addresses, and parsing
    one is slow, so the answers are remembered."""
    match = _IPV4_PORT.match(found) or _IPV6_PORT.match(found)
    if match:
        found = match.group(1)
    try:
        return str(ipaddress.ip_address(found))
    except ValueError:
        return None


def email(value: Any) -> Optional[str]:
    """The value when it looks like an email address, otherwise None."""
    found = text(value)
    if found is not None and _EMAIL.match(found):
        return found
    return None


def country(value: Any) -> Optional[str]:
    """An upper-case two-letter country code, or None."""
    found = text(value)
    if found is not None and _COUNTRY.match(found):
        return found.upper()
    return None


from ._countries import country_code  # noqa: E402,F401 - names and three letters too


def outcome(ok: Optional[bool]) -> str:
    """`success` for True, `failure` for False, `unknown` for None."""
    if ok is None:
        return UNKNOWN
    return SUCCESS if ok else FAILURE


def status_outcome(code: Any) -> Optional[str]:
    """Outcome of an HTTP-style status code: below 400 succeeds, 400 and above fails."""
    number = integer(code)
    if number is None:
        return None
    return SUCCESS if number < 400 else FAILURE


def protocol_name(value: Any) -> Optional[str]:
    """`tcp` for 6, `udp` for 17 and so on; other numbers and names pass through."""
    number = integer(value)
    if number is not None:
        return PROTOCOLS.get(number, str(number))
    found = text(value)
    return found.lower() if found else None


def dns_name(value: Any) -> Optional[str]:
    """A queried name in lower case and without the trailing root dot. Names in the
    DNS do not depend on case, so `WWW.Example.COM.` and `www.example.com` are one
    name; the field the source wrote keeps its own spelling."""
    found = text(value)
    if found is None:
        return None
    found = found.lower()
    return found.rstrip(".") or found


def ips(values: Any) -> Optional[List[str]]:
    """Every valid address of a list, in order and without repeats; None when there is
    none. A single value counts as a list of one."""
    found: List[str] = []
    for value in (values if isinstance(values, (list, tuple)) else [values]):
        address = ip(value)
        if address is not None and address not in found:
            found.append(address)
    return found or None


def tail(value: Any, separator: str = "/") -> Optional[str]:
    """The last part of a path-like id: `.../keys/abc123` gives `abc123`."""
    found = text(value)
    if found is None:
        return None
    return found.rsplit(separator, 1)[-1] or None


def ecs(fields: Dict[str, Any]) -> Dict[str, Any]:
    """Build the nested `ecs` object from dotted paths, leaving out empty values.

    `ecs({"event.action": "x", "user.name": None})` gives `{"event": {"action": "x"}}`.
    """
    out: Dict[str, Any] = {}
    for path, value in fields.items():
        if value is None or value == "":
            continue
        try:
            parents, leaf = _PATH_PARTS[path]
        except KeyError:
            parts = path.split(".")
            parents, leaf = _PATH_PARTS[path] = (tuple(parts[:-1]), parts[-1])
        node = out
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = value
    return out


#: Dotted paths already split by `ecs`. The paths are the few hundred spec fields the
#: source modules write, so this stays small.
_PATH_PARTS: Dict[str, Any] = {}


def safe(normalize: Callable[[Event], Event]) -> Callable[[Event], Event]:
    """Wrap a normalize function so that it can never raise.

    The source modules are written to cope with any shape of input on their own; this
    wrapper is the last line of defense, so that one strange event cannot stop an ingest
    batch. The undecorated function stays reachable as `__wrapped__` for tests.
    """

    @functools.wraps(normalize)
    def wrapper(event: Any) -> Event:
        if not isinstance(event, dict):
            return {}
        try:
            result = normalize(event)
        except Exception:  # noqa: BLE001 - by contract normalize must not raise
            return {}
        return result if isinstance(result, dict) else {}

    return wrapper


# -- line-oriented formats -------------------------------------------------------------

# Keys under which a text reader may hand over a raw line.
LINE_KEYS = ("message", "line", "raw", "text")
_MONTHS = {name: number for number, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_CLF_TIME = re.compile(r"^\[?(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})"
                       r"(?: ([+-])(\d{2}):?(\d{2}))?\]?$")
# A field of a space-separated log line: [bracketed], "quoted" or a bare word. A quote
# inside a quoted field counts as text unless a space or the end of the line follows.
_FIELD = re.compile(r'\[([^\]]*)\]|"((?:[^"\\]|\\.|"(?! |$))*)"(?= |$)|(\S+)')
_HEADER_WORD = re.compile(r"^[a-z][a-z0-9-]*$")
_REQUEST = re.compile(r"^([A-Za-z]+) (\S+)(?: (\S+))?$")
_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@?#]*@)?(\[[^\]]+\]|[^/:?#]*)(?::\d*)?"
                  r"([^?#]*)")


def line_of(event: Any) -> Optional[str]:
    """The raw line of a record that a text reader produced, or None."""
    if isinstance(event, dict):
        for key in LINE_KEYS:
            if isinstance(event.get(key), str):
                return event[key]
    return None


#: `trailgrep.core.jsondepth.loads`, once it has been needed. The parsers import `core`
#: only inside a function.
_loads: Optional[Callable[[str], Any]] = None


def json_object(value: Any) -> Optional[Dict[str, Any]]:
    """The object a string of JSON holds, or None when it is anything else: text that
    is not JSON, JSON that is not an object, and JSON nested deeper than
    `TRAILGREP_JSON_MAX_DEPTH` (or than the decoder goes)."""
    global _loads
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not (value.startswith("{") and value.endswith("}")):
        return None
    if _loads is None:
        from trailgrep.core.jsondepth import loads
        _loads = loads
    try:
        found = _loads(value)
    except (ValueError, RecursionError):
        return None
    return found if isinstance(found, dict) else None


def utc_text(when: datetime) -> str:
    """An aware datetime as RFC 3339 in UTC, with a fraction only when there is one."""
    when = when.astimezone(timezone.utc)
    base = when.isoformat(timespec="seconds")[:19]
    if when.microsecond:
        return "%s.%06dZ" % (base, when.microsecond)
    return base + "Z"


def make_time(year: Any, month: Any, day: Any, hour: Any = 0, minute: Any = 0,
              second: Any = 0, micro: int = 0, offset_minutes: int = 0) -> Optional[str]:
    """RFC 3339 UTC text for calendar parts, or None when they are not a real time."""
    try:
        zone = timezone(timedelta(minutes=offset_minutes))
        return utc_text(datetime(int(year), int(month), int(day), int(hour), int(minute),
                                 min(int(second), 59), micro, tzinfo=zone))
    except (ValueError, TypeError, OverflowError):
        return None


def month_number(name: Any) -> Optional[int]:
    """1 to 12 for an English month name or its three-letter form."""
    return _MONTHS.get(name[:3].lower()) if isinstance(name, str) else None


def clf_time(value: Any) -> Optional[str]:
    """RFC 3339 UTC text for a Common Log Format time, `06/Feb/2019:00:00:38 +0000`.

    The square brackets are optional. A time without an offset is taken as UTC.
    """
    match = _CLF_TIME.match(value.strip()) if isinstance(value, str) else None
    if not match:
        return None
    day, month, year, hour, minute, second, sign, zone_hours, zone_minutes = match.groups()
    offset = 0
    if sign:
        offset = (int(zone_hours) * 60 + int(zone_minutes)) * (1 if sign == "+" else -1)
    return make_time(year, month_number(month) or 0, day, hour, minute, second, 0, offset)


def split_fields(line: Any) -> List[str]:
    """Split a space-separated log line, keeping `"quoted text"` and `[bracketed text]` whole.

    The quotes and brackets are removed. Never raises; a line that is not text gives [].
    """
    if not isinstance(line, str):
        return []
    out = []
    for bracketed, quoted, bare in _FIELD.findall(line):
        out.append(bracketed or quoted or bare)
    return out


def named_fields(names: Sequence[str], values: Sequence[str],
                 numeric: Sequence[str] = ()) -> Dict[str, Any]:
    """Pair field names with values. `-` and empty values are left out; `numeric` become ints."""
    out: Dict[str, Any] = {}
    for name, value in zip(names, values):
        if value == "-" or value == "":
            continue
        if name in numeric:
            number = integer(value)
            out[name] = number if number is not None else value
        else:
            out[name] = value
    return out


def host_port(value: Any) -> Tuple[Optional[str], Optional[int]]:
    """`("198.51.100.7", 443)` for `198.51.100.7:443` or `[2001:db8::1]:443`."""
    found = text(value)
    if found is None:
        return None, None
    address = ip(found)
    port = None
    if address is not None and ":" in found:
        tail = found.rsplit(":", 1)[1]
        if found.startswith("[") or found.count(":") == 1:
            port = integer(tail)
    return address, port


def domain_port(value: Any) -> Tuple[Optional[str], Optional[int]]:
    """The host of a `Host` header and its port, when it names one.

    `app.example.com:8080` gives `("app.example.com", 8080)`, `198.51.100.25:8080` gives
    `("198.51.100.25", 8080)`, `[2001:db8::1]:8443` gives `("2001:db8::1", 8443)`, and a
    host without a port (a bare IPv6 address too) gives the host and None. Host names do
    not depend on case, so the host is given in lower case.
    """
    found = text(value)
    if found is None:
        return None, None
    found = found.lower()
    if found.startswith("["):
        host, _, rest = found[1:].partition("]")
        port = integer(rest[1:]) if rest.startswith(":") else None
        return host or None, port
    if found.count(":") == 1:
        host, _, digits = found.partition(":")
        port = integer(digits)
        if port is not None and 0 <= port <= 65535:
            return host or None, port
    return found, None


def request_parts(value: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Method, target and protocol of an HTTP request line such as `GET /a?b=1 HTTP/1.1`."""
    match = _REQUEST.match(value.strip()) if isinstance(value, str) else None
    if not match:
        return None, None, None
    return match.group(1).upper(), match.group(2), match.group(3)


def url_parts(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Host name and path of a URL or of a request target. The query string is dropped.

    `https://app.example.com:443/a/b?c=1` gives `("app.example.com", "/a/b")` and a bare
    `/a/b?c=1` gives `(None, "/a/b")`.
    """
    found = text(value)
    if found is None:
        return None, None
    match = _URL.match(found)
    if match:
        return match.group(1).strip("[]") or None, match.group(2) or None
    if found.startswith("/"):
        return None, re.split(r"[?#]", found, 1)[0]
    return None, None


class HeaderedLines(object):
    """Line parser for space-separated logs whose first line names the fields.

    AWS flow logs written to S3 start with a header such as `version account-id ...`;
    a custom log format changes both the header and the order of the values. One
    instance reads one file: it starts with `default_fields` and switches to the names of
    a header line when it sees one.
    """

    def __init__(self, default_fields: Sequence[str], numeric: Sequence[str] = (),
                 known: Sequence[str] = ()):
        """known: field names, one of which a header line must contain. Defaults to
        `default_fields`. It keeps a stray line of plain words from being read as a header.
        """
        self.fields = tuple(default_fields)
        self.numeric = frozenset(numeric)
        self.known = frozenset(known or default_fields)

    def __call__(self, line: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(line, str):
            return None
        parts = line.split()
        if not parts:
            return None
        if (all(_HEADER_WORD.match(part) for part in parts)
                and any(part in self.known for part in parts)):
            self.fields = tuple(parts)
            return None
        if len(parts) != len(self.fields):
            return {"message": line}
        return named_fields(self.fields, parts, self.numeric) or {"message": line}


def extend(base: Dict[str, Any], fields: Dict[str, Any]) -> Dict[str, Any]:
    """A copy of a nested `ecs` object with more dotted paths set. Empty values are skipped.

    `extend({"event": {"action": "get"}}, {"cloud.provider": "aws"})` keeps the action and
    adds the provider. Used by a source that wraps another source's events.
    """
    out: Dict[str, Any] = {}
    for key, value in base.items():
        out[key] = extend(value, {}) if isinstance(value, dict) else value
    for path, value in fields.items():
        if value is None or value == "":
            continue
        node = out
        parts = path.split(".")
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                child = node[part] = {}
            node = child
        node[parts[-1]] = value
    return out
