"""Steps for three line formats that security devices send: `parse_syslog` (RFC 5424 and
the older RFC 3164 form), `parse_cef` (ArcSight Common Event Format) and `parse_leef`
(IBM QRadar Log Event Extended Format, 1.0 and 2.0).

They take the options every parse step takes (`field`, `target`, `overwrite`,
`remove_source`; see steps_parse.py). A line that is not in the format leaves the event
as it was.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import fields as opt
from .fields import Event
from .steps_parse import OUTPUT_OPTIONS, Output
from .timestamps import parse_timestamp, parse_zone

Step = Callable[[Event, Dict[str, Any]], Any]

# -- syslog --------------------------------------------------------------------------

FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
              "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2",
              "local3", "local4", "local5", "local6", "local7")
SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")

_PRI = re.compile(r"^<(\d{1,3})>")
_RFC5424 = re.compile(r"^(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) ")
_BSD_TIME = re.compile(r"^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}:\d{2}:\d{2})(?:\.\d+)? ")
_ISO_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+) ")
_TAG = re.compile(r"^([^\s\[:]{1,64})(?:\[([^\]]{0,64})\])?: ?")
_HOST = re.compile(r"^(\S+) ")
_SD_NAME = re.compile(r"[^\s=\]\"]+")


def _structured_data(text: str, pos: int) -> Optional[Tuple[Dict[str, Any], int]]:
    """Read `[id key="value" ...][id2 ...]` at `pos`. Returns the elements and the offset
    after them, or None when the text is not well-formed structured data."""
    out: Dict[str, Any] = {}
    size = len(text)
    while pos < size and text[pos] == "[":
        match = _SD_NAME.match(text, pos + 1)
        if not match:
            return None
        params: Dict[str, str] = {}
        out[match.group(0)] = params
        pos = match.end()
        while True:
            if pos >= size:
                return None
            if text[pos] == "]":
                pos += 1
                break
            if text[pos] != " ":
                return None
            name = _SD_NAME.match(text, pos + 1)
            if not name or text[name.end():name.end() + 2] != '="':
                return None
            pos = name.end() + 2
            value: List[str] = []
            while True:
                if pos >= size:
                    return None
                ch = text[pos]
                if ch == "\\" and pos + 1 < size and text[pos + 1] in '"\\]':
                    value.append(text[pos + 1])
                    pos += 2
                elif ch == '"':
                    pos += 1
                    break
                else:
                    value.append(ch)
                    pos += 1
            params.setdefault(name.group(0), "".join(value))
    return out, pos


def parse_syslog(text: str, zone: Any = None) -> Dict[str, Any]:
    """Parse one syslog line. Returns `{}` when the line is not syslog.

    Fields: `priority`, `facility`, `facility_name`, `severity`, `severity_name`,
    `version` (RFC 5424 only), `timestamp` (RFC 3339 UTC when it could be read, else as
    written), `hostname`, `appname`, `procid`, `msgid`, `structured_data`, `message`.
    """
    out: Dict[str, Any] = {}
    pri = _PRI.match(text)
    rest = text
    if pri:
        priority = int(pri.group(1))
        if priority > 191:
            return {}
        out["priority"] = priority
        out["facility"] = priority >> 3
        out["severity"] = priority & 7
        out["facility_name"] = FACILITIES[priority >> 3]
        out["severity_name"] = SEVERITIES[priority & 7]
        rest = text[pri.end():]
    modern = _RFC5424.match(rest) if pri else None
    if modern and modern.group(1) != "0" and (modern.group(2) == "-"
                                              or _ISO_TIME.match(modern.group(2) + " ")):
        out["version"] = int(modern.group(1))
        names = ("timestamp", "hostname", "appname", "procid", "msgid")
        for name, value in zip(names, modern.groups()[1:]):
            if value != "-":
                out[name] = value
        if "timestamp" in out:
            out["timestamp"] = parse_timestamp(out["timestamp"]) or out["timestamp"]
        pos = modern.end()
        if rest.startswith("-", pos):
            pos += 1
        else:
            found = _structured_data(rest, pos)
            if found is None:
                return {}
            if found[0]:
                out["structured_data"] = found[0]
            pos = found[1]
        message = rest[pos + 1:] if rest.startswith(" ", pos) else rest[pos:]
        if message.startswith("\ufeff"):
            message = message[1:]
        if message:
            out["message"] = message
        return out
    # RFC 3164: "Mmm dd hh:mm:ss host tag[pid]: message", or an ISO time in its place.
    stamp = _BSD_TIME.match(rest)
    if stamp:
        written = "%s %s %s" % stamp.groups()
        out["timestamp"] = parse_timestamp(written, None, "%b %d %H:%M:%S", zone) or written
        rest = rest[stamp.end():]
    else:
        stamp = _ISO_TIME.match(rest)
        if stamp:
            out["timestamp"] = parse_timestamp(stamp.group(1)) or stamp.group(1)
            rest = rest[stamp.end():]
    if stamp:
        host = _HOST.match(rest)
        if host and not host.group(1).endswith(":"):
            out["hostname"] = host.group(1)
            rest = rest[host.end():]
    elif not pri:
        return {}  # no priority and no timestamp: nothing says this is syslog
    tag = _TAG.match(rest)
    if tag:
        out["appname"] = tag.group(1)
        if tag.group(2):
            out["procid"] = tag.group(2)
        rest = rest[tag.end():]
    if rest:
        out["message"] = rest
    return out


def build_parse_syslog(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("timezone",))
    output = Output(spec)
    zone = None if spec.get("timezone") is None else parse_zone(spec["timezone"])

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            output.write(event, parse_syslog(text, zone))
        return event

    return step


# -- CEF -----------------------------------------------------------------------------

_CEF_START = re.compile(r"CEF:(\d+)\|")
_EXTENSION_KEY = re.compile(r"(?:^|(?<=\s))([A-Za-z0-9_.\[\]-]+)=")
_CEF_HEADER = ("device_vendor", "device_product", "device_version", "device_event_class_id",
               "name", "severity")
_EXTENSION_ESCAPE = re.compile(r"\\(.)")
_ESCAPED = {"n": "\n", "r": "\r", "t": "\t"}


def _split_header(text: str, pos: int, count: int) -> Optional[Tuple[List[str], int]]:
    """Read `count` fields that end in an unescaped `|`. `\\|` and `\\\\` are escapes."""
    out: List[str] = []
    current: List[str] = []
    size = len(text)
    while pos < size and len(out) < count:
        ch = text[pos]
        if ch == "\\" and pos + 1 < size and text[pos + 1] in "|\\":
            current.append(text[pos + 1])
            pos += 2
            continue
        if ch == "|":
            out.append("".join(current))
            current = []
        else:
            current.append(ch)
        pos += 1
    if len(out) < count:
        return None
    return out, pos


def _unescape(value: str) -> str:
    if "\\" not in value:
        return value
    return _EXTENSION_ESCAPE.sub(lambda match: _ESCAPED.get(match.group(1), match.group(1)),
                                 value)


def key_value_tail(text: str) -> Dict[str, str]:
    """`a=1 b=two words c=3`: a value runs to the next ` key=` or the end of the text."""
    out: Dict[str, str] = {}
    keys = list(_EXTENSION_KEY.finditer(text))
    for index, match in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(text)
        value = _unescape(text[match.end():end].strip())
        out.setdefault(match.group(1), value)
    return out


def parse_cef(text: str, labels: bool = True) -> Dict[str, Any]:
    """Parse a CEF line (anything before `CEF:`, such as a syslog header, is skipped).

    Returns `version`, the six header fields and `extensions`. With `labels`, a pair
    such as `cs1Label=Rule cs1=block-all` is also stored as `Rule: block-all`.
    """
    start = _CEF_START.search(text)
    if not start:
        return {}
    header = _split_header(text, start.end(), 6)
    if header is None:
        # The extension is optional, and then the severity has no closing `|`.
        header = _split_header(text + "|", start.end(), 6)
        if header is None:
            return {}
    out: Dict[str, Any] = {"version": int(start.group(1))}
    for name, value in zip(_CEF_HEADER, header[0]):
        if value != "":
            out[name] = value.strip()
    extensions: Dict[str, Any] = key_value_tail(text[header[1]:])
    if labels:
        for key in [key for key in extensions if key.endswith("Label")]:
            base = key[:-5]
            label = extensions[key]
            if base in extensions and label and label not in extensions:
                extensions[label] = extensions[base]
    extensions = {key: value for key, value in extensions.items() if value != ""}
    if extensions:
        out["extensions"] = extensions
    return out


def build_parse_cef(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS + ("labels",))
    output = Output(spec)
    labels = opt.boolean(spec, "labels", True)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            output.write(event, parse_cef(text, labels))
        return event

    return step


# -- LEEF ----------------------------------------------------------------------------

_LEEF_START = re.compile(r"LEEF:(\d+(?:\.\d+)?)\|")
_LEEF_HEADER = ("vendor", "product", "product_version", "event_id")
_HEX_DELIMITER = re.compile(r"^(?:0x|x)([0-9A-Fa-f]{2})$")


def parse_leef(text: str) -> Dict[str, Any]:
    """Parse a LEEF 1.0 or 2.0 line. Returns `version`, `vendor`, `product`,
    `product_version`, `event_id` and `attributes`.

    LEEF 1.0 separates attributes with a tab. LEEF 2.0 names its separator in a sixth
    header field, as one character or as hex (`x09`, `0x5E`).
    """
    start = _LEEF_START.search(text)
    if not start:
        return {}
    header = _split_header(text, start.end(), 4)
    if header is None:
        header = _split_header(text + "|", start.end(), 4)
        if header is None:
            return {}
    out: Dict[str, Any] = {"version": start.group(1)}
    for name, value in zip(_LEEF_HEADER, header[0]):
        if value != "":
            out[name] = value.strip()
    rest = text[header[1]:]
    delimiter = "\t"
    if start.group(1).startswith("2"):
        field, bar, after = rest.partition("|")
        if bar:
            hexed = _HEX_DELIMITER.match(field)
            if hexed:
                delimiter, rest = chr(int(hexed.group(1), 16)), after
            elif len(field) == 1:
                delimiter, rest = field, after
            elif field == "":
                rest = after
    attributes: Dict[str, Any] = {}
    if delimiter in rest:
        for pair in rest.split(delimiter):
            key, found, value = pair.partition("=")
            key = key.strip()
            if found and key:
                attributes.setdefault(key, value.strip())
    else:
        # One attribute, or a sender that used spaces where the format wants tabs.
        attributes = key_value_tail(rest.strip())
    attributes = {key: value for key, value in attributes.items() if value != ""}
    if attributes:
        out["attributes"] = attributes
    return out


def build_parse_leef(spec: Dict[str, Any], context: Any) -> Step:
    opt.check_options(spec, OUTPUT_OPTIONS)
    output = Output(spec)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        text = output.text(event)
        if text is not None:
            output.write(event, parse_leef(text))
        return event

    return step


BUILDERS = {"parse_syslog": build_parse_syslog, "parse_cef": build_parse_cef,
            "parse_leef": build_parse_leef}
