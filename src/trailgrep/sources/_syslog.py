"""Shared parts of the syslog sources: RFC 3164 (BSD) and RFC 5424 lines.

    <34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8
    <34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed ...

Both parsers give the same field names: `priority`, `facility`, `severity`, `timestamp`,
`hostname`, `appname`, `procid`, `message`, and for RFC 5424 also `version`, `msgid` and
`structured_data`.
RFC 3164: https://www.rfc-editor.org/rfc/rfc3164  RFC 5424: https://www.rfc-editor.org/rfc/rfc5424
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from ._common import (FAILURE, SUCCESS, ecs, integer, ip, line_of, make_time, month_number,
                      safe, text)

FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp",
              "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1",
              "local2", "local3", "local4", "local5", "local6", "local7")
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

_RFC5424 = re.compile(r"^<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) (.*)$", re.S)
_SD_ELEMENT = re.compile(r'\[([^ =\]"]+)((?: +[^ =\]"]+="(?:[^"\\]|\\.)*")*) *\]')
_SD_PARAM = re.compile(r'([^ =\]"]+)="((?:[^"\\]|\\.)*)"')
_SD_ESCAPE = re.compile(r'\\(["\\\]])')
_ISO_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
                       r"(?:[Zz]|[+-]\d{2}:?\d{2})?$")
_RFC3164 = re.compile(
    r"^(?:<(\d{1,3})>)?"
    r"(?:([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})|(\d{4}-\d{2}-\d{2}[Tt]\S+))"
    r" (\S+)(?: (.*))?$", re.S)
_TAG = re.compile(r"^([^\s\[\]:]{1,64})(?:\[([^\]]{0,64})\])?:(?: |$)")

_SSH = re.compile(r"^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
_SSH_INVALID = re.compile(r"^Invalid user (\S*) from (\S+)(?: port (\d+))?")
_SUDO = re.compile(r"^\s*(\S+) : (.*)$")
_SU_FAILED = re.compile(r"^'su (\S+)' failed for (\S+)")
_PAM_FAILURE = re.compile(r"^pam_\w+\(([^:)]+):auth\): authentication failure;(.*)$")
_PAM_USER = re.compile(r"(?:^| )user=(\S+)")
_PAM_HOST = re.compile(r"(?:^| )rhost=(\S+)")


def _priority(value: str) -> Dict[str, Any]:
    number = int(value)
    if number > 191:
        return {"priority": number}
    return {"priority": number, "facility": FACILITIES[number >> 3],
            "severity": SEVERITIES[number & 7]}


def _structured(rest: str) -> Optional[Tuple[Dict[str, Any], str]]:
    """Structured data at the start of `rest` and what follows it; None when malformed."""
    if rest.startswith("-"):
        return {}, rest[1:]
    data: Dict[str, Any] = {}
    position = 0
    while position < len(rest) and rest[position] == "[":
        element = _SD_ELEMENT.match(rest, position)
        if element is None:
            return None
        data[element.group(1)] = {
            name: _SD_ESCAPE.sub(r"\1", value)
            for name, value in _SD_PARAM.findall(element.group(2))}
        position = element.end()
    if not data:
        return None
    return data, rest[position:]


def parse_5424(line: Any) -> Optional[Dict[str, Any]]:
    """Fields of an RFC 5424 line, or None when the line is something else."""
    match = _RFC5424.match(line) if isinstance(line, str) else None
    if match is None:
        return None
    priority, version, when, host, app, process, msgid, rest = match.groups()
    found = _structured(rest)
    if found is None:
        return None
    data, message = found
    if message and not message.startswith(" "):
        return None
    event = _priority(priority)
    event["version"] = int(version)
    for name, value in (("timestamp", when), ("hostname", host), ("appname", app),
                        ("procid", process), ("msgid", msgid)):
        if value != "-":
            event[name] = value
    if data:
        event["structured_data"] = data
    message = message[1:].lstrip("\ufeff") if message else ""
    if message:
        event["message"] = message
    return event


def clock() -> datetime:
    """The current time. `docgen` swaps this for a fixed time so its pages repeat."""
    return datetime.now(timezone.utc)


def _year(month: int, day: int, now: datetime) -> int:
    """RFC 3164 times have no year: take the latest one that is not in the future."""
    for year in range(now.year, now.year - 9, -1):
        try:
            when = datetime(year, month, day, tzinfo=timezone.utc)
        except ValueError:  # 29 February outside a leap year
            continue
        if when <= now + timedelta(days=1):
            return year
    return now.year


def parse_3164(line: Any, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """Fields of an RFC 3164 line, or None when the line is something else.

    The `<priority>` is optional because files written by a syslog daemon leave it out.
    A time without a year or zone is read as UTC, in the latest year that does not put
    it after `now`. A full RFC 3339 time in its place is accepted as well.
    """
    match = _RFC3164.match(line) if isinstance(line, str) else None
    if match is None:
        return None
    priority, month_name, day, hour, minute, second, iso, host, rest = match.groups()
    if iso is not None:
        if not _ISO_TIME.match(iso):
            return None
        when: Optional[str] = iso
    else:
        month = month_number(month_name)
        if month is None:
            return None
        if now is None:
            now = clock()
        when = make_time(_year(month, int(day), now), month, day, hour, minute, second)
        if when is None:
            return None
    event: Dict[str, Any] = _priority(priority) if priority is not None else {}
    event["timestamp"] = when
    rest = rest or ""
    if host.endswith(":"):
        # No host name: the tag follows the time directly.
        rest, host = ("%s %s" % (host, rest)).rstrip(), ""
    if host:
        event["hostname"] = host
    tag = _TAG.match(rest)
    if tag is not None:
        event["appname"] = tag.group(1)
        if tag.group(2):
            event["procid"] = tag.group(2)
        rest = rest[tag.end():]
    if rest:
        event["message"] = rest
    return event


def _line_parser(order: Tuple[Callable[[Any], Optional[Dict[str, Any]]], ...]
                 ) -> Callable[[Any], Optional[Dict[str, Any]]]:
    def parse(line: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(line, str):
            return None
        line = line.rstrip("\r\n")
        if not line.strip():
            return None
        for parser in order:
            try:
                event = parser(line)
            except Exception:  # noqa: BLE001 - a bad line must not stop the file
                event = None
            if event:
                return event
        return {"message": line}
    return parse


# Each source tries its own format first and falls back to the other one, because relays
# often mix both in one stream.
parse_line_3164 = _line_parser((parse_3164, parse_5424))
parse_line_5424 = _line_parser((parse_5424, parse_3164))


def _auth(app: str, message: str) -> Dict[str, Any]:
    """What the well-known authentication messages of sshd, sudo and su say."""
    if app == "sshd":
        match = _SSH.match(message)
        if match:
            ok = match.group(1) == "Accepted"
            return {"event.action": "ssh.login", "event.outcome": SUCCESS if ok else FAILURE,
                    "user.name": match.group(3), "source.ip": ip(match.group(4)),
                    "source.port": integer(match.group(5)),
                    "error.code": None if ok else "Failed " + match.group(2)}
        match = _SSH_INVALID.match(message)
        if match:
            return {"event.action": "ssh.login", "event.outcome": FAILURE,
                    "user.name": text(match.group(1)), "source.ip": ip(match.group(2)),
                    "source.port": integer(match.group(3)), "error.code": "Invalid user"}
    if app == "sudo":
        match = _SUDO.match(message)
        if match:
            parts = [part.strip() for part in match.group(2).split(" ; ")]
            values = dict(part.split("=", 1) for part in parts if "=" in part)
            reasons = [part for part in parts if "=" not in part]
            return {"event.action": "sudo.command",
                    "event.outcome": FAILURE if reasons else SUCCESS,
                    "user.name": match.group(1), "user.target.name": text(values.get("USER")),
                    "error.message": reasons[0] if reasons else None}
    if app == "su":
        match = _SU_FAILED.match(message)
        if match:
            return {"event.action": "su", "event.outcome": FAILURE,
                    "user.name": match.group(2), "user.target.name": match.group(1)}
    match = _PAM_FAILURE.match(message)
    if match:
        user = _PAM_USER.search(match.group(2))
        host = _PAM_HOST.search(match.group(2))
        service = "ssh" if match.group(1) == "sshd" else match.group(1)
        return {"event.action": "%s.login" % service, "event.outcome": FAILURE,
                "user.name": user.group(1) if user else None,
                "source.ip": ip(host.group(1)) if host else None,
                "error.code": "authentication failure"}
    return {}


def normalizer(parse: Callable[[Any], Optional[Dict[str, Any]]]
               ) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Normalizer for parsed syslog records, and for lines `parse` has not seen yet."""
    @safe
    def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
        if not any(key in event for key in ("hostname", "appname", "priority", "timestamp")):
            parsed = parse(line_of(event))
            if not parsed or "timestamp" not in parsed:
                return {}
            event = parsed
        app = text(event.get("appname"))
        message = text(event.get("message")) or ""
        host = text(event.get("hostname"))
        fields: Dict[str, Any] = {
            "event.action": app,
            "event.provider": "syslog",
            "resource.name": host,
            "resource.type": "host" if host else None,
        }
        fields.update(_auth(app or "", message))
        if fields.get("event.outcome") == FAILURE and not fields.get("error.message"):
            fields["error.message"] = message[:300] or None
        return ecs(fields)
    return normalize


SETUP_SHIPPING = """\
3. Ship the file to S3 with the log forwarder you already run, or have the forwarder
   post the lines to a Trailgrep push receiver. Keep one message per line.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source (or a push receiver) of type `%(source)s`.
6. Trailgrep fills `ecs` user, address and outcome fields for the login messages of
   `sshd`, `sudo`, `su` and PAM. Every other message keeps its text in `message` and
   is found with a full-text search.
"""
