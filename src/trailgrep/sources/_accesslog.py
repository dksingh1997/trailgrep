"""The Common and Combined Log Formats, shared by the web server sources.

    198.51.100.24 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.gif HTTP/1.0" 200 2326
        "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"

Common Log Format ends after the response size; the combined format adds the referrer
and the user agent. Apache's `vhost_combined` puts `host:port` in front. Both servers let
an administrator add more fields at the end; those are kept in `extra`.

The leading underscore keeps `load_builtin` from treating this module as a source.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ._common import (clf_time, ecs, email, integer, ip, line_of, request_parts, split_fields,
                      status_outcome, text, url_parts)

_STATUS = re.compile(r"^[1-5]\d\d$")
_VHOST = re.compile(r"^([A-Za-z0-9._-]+):(\d{1,5})$")


def parse_combined(line: Any) -> Optional[Dict[str, Any]]:
    """Split one access log line into named fields.

    The names are the nginx variable names, used for Apache lines as well: `remote_addr`,
    `remote_user`, `time_local`, `request`, `status`, `body_bytes_sent`, `http_referer`
    and `http_user_agent`. Added to them are `timestamp` (the time as RFC 3339),
    `request_method`, `request_uri` and `server_protocol` from the request line, and
    `server_name` and `server_port` when the line starts with a virtual host.

    Returns None for a blank line and `{"message": line}` for a line in another format.
    """
    if not isinstance(line, str) or not line.strip():
        return None
    parts = split_fields(line)
    out: Dict[str, Any] = {}
    vhost = _VHOST.match(parts[0]) if parts else None
    if vhost and len(parts) > 7 and clf_time(parts[4]):
        out["server_name"], out["server_port"] = vhost.group(1), int(vhost.group(2))
        parts = parts[1:]
    stamp = clf_time(parts[3]) if len(parts) > 3 else None
    if len(parts) < 7 or stamp is None or not _STATUS.match(parts[5]):
        return {"message": line}
    out["remote_addr"] = parts[0]
    if parts[2] not in ("-", ""):
        out["remote_user"] = parts[2]
    out["time_local"] = parts[3]
    out["timestamp"] = stamp
    out["request"] = parts[4]
    method, target, protocol = request_parts(parts[4])
    if method:
        out["request_method"] = method
        out["request_uri"] = target
    if protocol:
        out["server_protocol"] = protocol
    out["status"] = int(parts[5])
    size = integer(parts[6])
    if size is not None:
        out["body_bytes_sent"] = size
    for name, index in (("http_referer", 7), ("http_user_agent", 8)):
        if len(parts) > index and parts[index] not in ("-", ""):
            out[name] = parts[index]
    if len(parts) > 9:
        out["extra"] = parts[9:]
    return out


def normalize_access(event: Dict[str, Any], provider: str) -> Dict[str, Any]:
    """Map one access log record, parsed or still a raw line, to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None and "status" not in event:
        fields = parse_combined(line) or {}
    status = integer(fields.get("status"))
    if status is None:
        return {}
    outcome = status_outcome(status)
    method = text(fields.get("request_method"))
    user = text(fields.get("remote_user"))
    host = text(fields.get("server_name"))
    return ecs({
        "event.action": method,
        "event.outcome": outcome,
        "event.provider": provider,
        "user.name": user,
        "user.email": email(user),
        "source.ip": ip(fields.get("remote_addr")),
        "user_agent.original": text(fields.get("http_user_agent")),
        "url.domain": host,
        "url.path": url_parts(fields.get("request_uri"))[1],
        "http.request.method": method,
        "http.response.status_code": status,
        "resource.name": host,
        "resource.type": "host" if host else None,
        "error.code": text(status) if outcome == "failure" else None,
    })


SETUP_SHIPPING = """\
{first}. Ship the access log to S3 with the log forwarder you already run (Fluent Bit,
   Vector, the CloudWatch agent with a Firehose subscription, or a `logrotate` hook that
   copies rotated files). Send the lines unchanged, one request per line.
{second}. In Trailgrep add an S3 source of type `{source}` with the bucket and the prefix the
   forwarder writes to.
{third}. Extra fields that you added to the end of the log format are kept in `extra`, in
   order. If you log JSON instead, use the `custom:json` source type.
"""
