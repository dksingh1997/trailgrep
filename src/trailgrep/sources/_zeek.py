"""Shared parts of the Zeek sources.

Zeek writes one log per protocol, named after its "path": `conn.log`, `dns.log`,
`http.log`, `ssl.log`, `notice.log`. A log is either JSON, one object per line, or
tab-separated text that starts with header lines:

    #separator \\x09
    #set_separator	,
    #empty_field	(empty)
    #unset_field	-
    #path	conn
    #fields	ts	uid	id.orig_h	...
    #types	time	string	addr	...

`TsvLines` reads both. It follows the header of the file it is given, so it must be made
anew for every file (`SourceType.line_parser`).
Format: https://docs.zeek.org/en/master/log-formats.html
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from ._common import (FAILURE, SUCCESS, UNKNOWN, dig, dns_name, domain_port, ecs, first,
                      integer, ip, json_object, line_of, protocol_name, safe,
                      status_outcome, text, url_parts)

_HEX = re.compile(r"\\x([0-9a-fA-F]{2})")
_CONTAINER = re.compile(r"^(?:set|vector)\[(.+)\]$")
_INTEGERS = frozenset(("count", "int", "port"))
_FLOATS = frozenset(("time", "interval", "double"))

# Header of the logs for which the Zeek documentation prints one. A data line that
# arrives without its header (a file cut in pieces, or the stateless parser) is read
# with these when the number of columns matches.
DEFAULT_HEADERS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "conn": (
        ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
         "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig", "local_resp",
         "missed_bytes", "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
         "tunnel_parents", "ip_proto"),
        ("time", "string", "addr", "port", "addr", "port", "enum", "string", "interval",
         "count", "count", "string", "bool", "bool", "count", "string", "count", "count",
         "count", "count", "set[string]", "count"),
    ),
    "notice": (
        ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "fuid",
         "file_mime_type", "file_desc", "proto", "note", "msg", "sub", "src", "dst", "p", "n",
         "peer_descr", "actions", "email-dest", "suppress_for", "dropped",
         "remote_location.country_code", "remote_location.region", "remote_location.city",
         "remote_location.latitude", "remote_location.longitude"),
        ("time", "string", "addr", "port", "addr", "port", "string", "string", "string",
         "enum", "enum", "string", "string", "addr", "addr", "port", "count", "string",
         "set[enum]", "set[string]", "interval", "bool", "string", "string", "string",
         "double", "double"),
    ),
}

# More column sets for files without a header, chosen by the number of columns. Public
# captures are often published this way: the header is cut off and only the data lines
# remain. Each log has the columns of Bro 2.x and those of current Zeek.
_DNS_HEAD = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
             "trans_id")
_DNS_HEAD_TYPES = ("time", "string", "addr", "port", "addr", "port", "enum", "count")
_DNS_TAIL = ("query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
             "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected")
_DNS_TAIL_TYPES = ("string", "count", "string", "count", "string", "count", "string", "bool",
                   "bool", "bool", "bool", "count", "vector[string]", "vector[interval]",
                   "bool")
_HTTP_HEAD = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "trans_depth",
              "method", "host", "uri", "referrer")
_HTTP_HEAD_TYPES = ("time", "string", "addr", "port", "addr", "port", "count", "string",
                    "string", "string", "string")
_HTTP_MID = ("request_body_len", "response_body_len", "status_code", "status_msg",
             "info_code", "info_msg")
_HTTP_MID_TYPES = ("count", "count", "count", "string", "count", "string")
HEADER_VARIANTS: Dict[str, Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...]] = {
    "dns": (
        (_DNS_HEAD + _DNS_TAIL, _DNS_HEAD_TYPES + _DNS_TAIL_TYPES),
        (_DNS_HEAD + ("rtt",) + _DNS_TAIL, _DNS_HEAD_TYPES + ("interval",) + _DNS_TAIL_TYPES),
    ),
    "http": (
        (_HTTP_HEAD + ("user_agent",) + _HTTP_MID
         + ("filename", "tags", "username", "password", "proxied", "orig_fuids",
            "orig_mime_types", "resp_fuids", "resp_mime_types"),
         _HTTP_HEAD_TYPES + ("string",) + _HTTP_MID_TYPES
         + ("string", "set[enum]", "string", "string", "set[string]", "vector[string]",
            "vector[string]", "vector[string]", "vector[string]")),
        (_HTTP_HEAD + ("version", "user_agent", "origin") + _HTTP_MID
         + ("tags", "username", "password", "proxied", "orig_fuids", "orig_filenames",
            "orig_mime_types", "resp_fuids", "resp_filenames", "resp_mime_types"),
         _HTTP_HEAD_TYPES + ("string", "string", "string") + _HTTP_MID_TYPES
         + ("set[enum]", "string", "string", "set[string]", "vector[string]",
            "vector[string]", "vector[string]", "vector[string]", "vector[string]",
            "vector[string]")),
    ),
}


def default_header(path: Optional[str], columns: int
                   ) -> Optional[Tuple[Tuple[str, ...], Tuple[str, ...]]]:
    """The documented column names and types of a log with this many columns, or None."""
    if path in DEFAULT_HEADERS:
        names, kinds = DEFAULT_HEADERS[path]
        if columns == len(names):
            return names, kinds
        # Zeek 7.0 and earlier have no `ip_proto` column at the end of conn.log.
        if path == "conn" and columns == len(names) - 1:
            return names[:columns], kinds[:columns]
    for names, kinds in HEADER_VARIANTS.get(path or "", ()):
        if columns == len(names):
            return names, kinds
    return None


# conn_state values: https://docs.zeek.org/en/master/logs/conn.html
_ESTABLISHED = frozenset(("SF", "S1", "S2", "S3", "RSTO", "RSTR"))
_REFUSED = frozenset(("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"))


def _unescape(value: str) -> str:
    return _HEX.sub(lambda match: chr(int(match.group(1), 16)), value)


def _scalar(value: str, kind: str) -> Any:
    try:
        if kind in _INTEGERS:
            return int(value)
        if kind in _FLOATS:
            return float(value)
    except ValueError:
        return value
    if kind == "bool":
        return {"T": True, "F": False}.get(value, value)
    return _unescape(value)


def _to_int(value: str) -> Any:
    try:
        return int(value)
    except ValueError:
        return value


def _to_float(value: str) -> Any:
    try:
        return float(value)
    except ValueError:
        return value


def _to_bool(value: str) -> Any:
    return True if value == "T" else False if value == "F" else value


def _to_text(value: str) -> str:
    # Few values carry a `\xNN` escape; look before paying for the substitution.
    return _unescape(value) if "\\x" in value else value


def _converter(kind: str) -> Callable[[str], Any]:
    """What `_scalar` does for one type, chosen once per column instead of per value."""
    if kind in _INTEGERS:
        return _to_int
    if kind in _FLOATS:
        return _to_float
    if kind == "bool":
        return _to_bool
    return _to_text


def _columns(fields: List[str], types: Optional[List[str]]
             ) -> List[Tuple[str, Callable[[str], Any], bool]]:
    """Per column: its name, the conversion of one value, and whether the column holds
    a set or a vector."""
    if types is None or len(types) != len(fields):
        types = ["string"] * len(fields)
    plan = []
    for name, kind in zip(fields, types):
        container = _CONTAINER.match(kind)
        plan.append((name, _converter(container.group(1) if container else kind),
                     container is not None))
    return plan


class TsvLines(object):
    """Parser for the lines of one Zeek log file, JSON or tab-separated."""

    def __init__(self, path: Optional[str] = None, path_key: str = "_path") -> None:
        self.path = path
        # The key the log's name is written to. Zeek's JSON writer calls it `_path`;
        # ingest renames such keys to `src_path`, which costs a copy of every event,
        # so the parser ingest uses writes `src_path` itself.
        self.path_key = path_key
        self.separator = "\t"
        self.set_separator = ","
        self.empty_field = "(empty)"
        self.unset_field = "-"
        self.fields: Optional[List[str]] = None
        self.types: Optional[List[str]] = None
        # The columns of a line with a given number of values; None when a line of
        # that length cannot be read. Emptied by every header line.
        self._plans: Dict[int, Any] = {}

    def __call__(self, line: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(line, str):
            return None
        line = line.rstrip("\r\n")
        if not line.strip():
            return None
        try:
            return self._parse(line)
        except Exception:  # noqa: BLE001 - a bad line must not stop the file
            return {"message": line}

    def _parse(self, line: str) -> Optional[Dict[str, Any]]:
        if line.lstrip().startswith("{"):
            return json_object(line) or {"message": line}
        if line.startswith("#"):
            self._header(line)
            return None
        values = line.split(self.separator)
        try:
            plan = self._plans[len(values)]
        except KeyError:
            plan = self._plans[len(values)] = self._columns_for(len(values))
        if plan is None:
            return {"message": line}
        unset, empty = self.unset_field, self.empty_field
        event: Dict[str, Any] = {}
        for (name, convert, many), value in zip(plan, values):
            if value == unset:
                continue
            if many:
                event[name] = [] if value == empty else [
                    convert(item) for item in value.split(self.set_separator)]
            elif value == empty:
                event[name] = ""
            else:
                event[name] = convert(value)
        if not event:
            return {"message": line}
        if self.path:
            event.setdefault(self.path_key, self.path)
        return event

    def _columns_for(self, count: int) -> Any:
        """The columns of a line with `count` values: from the file's own header, else
        from the documented layout of the log. None when neither fits."""
        fields, types = self.fields, self.types
        if fields is None:
            known = default_header(self.path, count)
            if known is not None:
                fields, types = list(known[0]), list(known[1])
        if fields is None or len(fields) != count:
            return None
        return _columns(fields, types)

    def _header(self, line: str) -> None:
        self._plans = {}
        if line.startswith("#separator"):
            value = _unescape(line[len("#separator"):].strip())
            if value:
                self.separator = value
            return
        parts = line[1:].split(self.separator)
        if len(parts) < 2:
            parts = line[1:].split()  # a header whose tabs were turned into spaces
        if len(parts) < 2:
            return
        name, values = parts[0].strip(), parts[1:]
        if name == "fields":
            self.fields = values
        elif name == "types":
            self.types = values
        elif name == "path":
            self.path = values[0].strip()
        elif name == "set_separator":
            self.set_separator = values[0]
        elif name == "empty_field":
            self.empty_field = values[0]
        elif name == "unset_field":
            self.unset_field = values[0]


def line_parser(path: str) -> Callable[[], TsvLines]:
    """Factory of per-file parsers for the log named `path`."""
    def make() -> TsvLines:
        return TsvLines(path, path_key="src_path")
    return make


def parse_line(path: str) -> Callable[[Any], Optional[Dict[str, Any]]]:
    """Stateless parser: JSON lines, and tab-separated lines with the default columns."""
    def parse(line: Any) -> Optional[Dict[str, Any]]:
        return TsvLines(path)(line)
    return parse


def _kind(event: Dict[str, Any], default: str) -> str:
    # Ingest renames source keys that start with `_`, so `_path` arrives as `src_path`.
    path = first(event.get("_path"), event.get("src_path"))
    if path:
        return path
    if "note" in event:
        return "notice"
    if "query" in event or "qtype_name" in event or "rcode_name" in event:
        return "dns"
    if "method" in event or "uri" in event or "status_code" in event:
        return "http"
    if "server_name" in event or "cipher" in event or "established" in event:
        return "ssl"
    if "conn_state" in event or "history" in event:
        return "conn"
    return default


def _conn(event: Dict[str, Any]) -> Dict[str, Any]:
    state = text(event.get("conn_state"))
    outcome = None
    if state in _ESTABLISHED:
        outcome = SUCCESS
    elif state in _REFUSED:
        outcome = FAILURE
    elif state:
        outcome = UNKNOWN
    return {
        "event.action": first(event.get("service"), "connection"),
        "event.outcome": outcome,
        "error.code": state if outcome == FAILURE else None,
    }


def _dns(event: Dict[str, Any]) -> Dict[str, Any]:
    name = dns_name(event.get("query"))
    rcode = text(event.get("rcode_name"))
    outcome = None
    if rcode:
        outcome = SUCCESS if rcode.upper() == "NOERROR" else FAILURE
    elif event.get("rejected") is True:
        outcome = FAILURE
    return {
        "event.action": "dns.query" if name else None,
        "event.outcome": outcome,
        "dns.question.name": name,
        "dns.question.type": text(event.get("qtype_name")),
        "dns.response_code": rcode.upper() if rcode else None,
        "resource.name": name,
        "resource.type": "domain" if name else None,
        "error.code": rcode.upper() if rcode and outcome == FAILURE else None,
    }


def _http(event: Dict[str, Any]) -> Dict[str, Any]:
    status = integer(event.get("status_code"))
    outcome = status_outcome(status)
    method = text(event.get("method"))
    # The Host header as the client sent it can carry a port; the domain is the host.
    host, port = domain_port(event.get("host"))
    return {
        "event.action": method,
        "event.outcome": outcome,
        "user.name": text(event.get("username")),
        "user_agent.original": text(event.get("user_agent")),
        "url.domain": host,
        "url.port": port,
        "url.path": url_parts(event.get("uri"))[1],
        "http.request.method": method,
        "http.response.status_code": status,
        "resource.name": host,
        "resource.type": "host" if host else None,
        "error.code": text(status) if outcome == FAILURE else None,
        "error.message": text(event.get("status_msg")) if outcome == FAILURE else None,
    }


def _ssl(event: Dict[str, Any]) -> Dict[str, Any]:
    name = text(event.get("server_name"))
    established = event.get("established")
    outcome = None
    if isinstance(established, bool):
        outcome = SUCCESS if established else FAILURE
    validation = text(event.get("validation_status"))
    return {
        "event.action": "tls.handshake",
        "event.outcome": outcome,
        "url.domain": name,
        "resource.name": name,
        "resource.type": "host" if name else None,
        "error.message": validation if validation and validation != "ok" else None,
    }


def _notice(event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "event.action": text(event.get("note")),
        # `dropped` says that the notice made Zeek block the address.
        "event.outcome": FAILURE if event.get("dropped") is True else None,
        "source.ip": ip(event.get("src")),
        "destination.ip": ip(event.get("dst")),
        "destination.port": integer(event.get("p")),
    }


_KINDS = {"conn": _conn, "dns": _dns, "http": _http, "ssl": _ssl, "notice": _notice}


_ENDPOINT_KEYS = {(side, part): ("id.%s_%s" % (side, part), "%s_%s" % (side, part))
                  for side in ("orig", "resp") for part in ("h", "p")}


def _endpoint(event: Dict[str, Any], side: str, part: str) -> Any:
    flat, nested = _ENDPOINT_KEYS[(side, part)]
    found = text(event.get(flat))
    if found is not None:
        return found
    inner = event.get("id")   # the JSON writer nests the connection tuple
    return text(inner.get(nested)) if isinstance(inner, dict) else None


def normalizer(default: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Normalizer for the log named `default`; other Zeek logs are recognized too."""
    @safe
    def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
        if not ("ts" in event or "uid" in event or "_path" in event
                or "src_path" in event):
            # A line that the line parser has not been run on yet.
            parsed = TsvLines(default)(line_of(event))
            if not parsed or ("ts" not in parsed and "uid" not in parsed):
                return {}
            event = parsed
        fields: Dict[str, Any] = {
            "event.provider": "zeek",
            "source.ip": ip(_endpoint(event, "orig", "h")),
            "source.port": integer(_endpoint(event, "orig", "p")),
            "destination.ip": ip(_endpoint(event, "resp", "h")),
            "destination.port": integer(_endpoint(event, "resp", "p")),
            "network.transport": protocol_name(event.get("proto")),
        }
        handler = _KINDS.get(_kind(event, default))
        if handler is not None:
            for key, value in handler(event).items():
                if value is not None:
                    fields[key] = value
        return ecs(fields)
    return normalize


def key_regex(path: str) -> str:
    """Zeek names files `<path>.log` live and `<path>.<from>-<to>.log.gz` once rotated."""
    return r"(^|/)%s(\.[^/]*)?\.log(\.gz|\.zst)?$" % re.escape(path)


def setup(path: str, source: str, what: str) -> str:
    return """\
1. Zeek writes `%(path)s.log` in its log directory and rotates it every hour into a
   dated folder as `%(path)s.<from>-<to>.log.gz`. %(what)s
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `%(source)s` with the bucket and the prefix. The
   default key pattern picks the `%(path)s` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.
""" % {"path": path, "source": source, "what": what}
