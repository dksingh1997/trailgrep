"""Fastly CDN request logs from real-time log streaming (`fastly:http`).

Fastly writes whatever format string the logging endpoint is given. This source reads the
JSON format that Fastly's S3 endpoint guide suggests (`timestamp`, `client_ip`, `host`,
`url`, `request_method`, `response_status`, ...) and Fastly's default format, which is
the Common Log Format.

Format: https://www.fastly.com/documentation/guides/integrations/logging-endpoints/log-streaming-amazon-s3/
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._accesslog import normalize_access, parse_combined
from ._common import (country_code, ecs, integer, ip, json_object, line_of, safe,
                      status_outcome, text, url_parts)


def parse_line(line: Any) -> Optional[Dict[str, Any]]:
    """A JSON line as its object; a Common Log Format line as named fields."""
    return json_object(line) or parse_combined(line)


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one request to the `ecs` object."""
    fields = event
    line = line_of(event)
    if line is not None and "response_status" not in event:
        fields = parse_line(line) or {}
    if "response_status" not in fields:
        return normalize_access(fields, "fastly")
    status = integer(fields.get("response_status"))
    outcome = status_outcome(status)
    method = text(fields.get("request_method"))
    host = text(fields.get("host"))
    state = text(fields.get("response_state"))
    return ecs({
        "event.action": method,
        "event.outcome": outcome,
        "event.provider": "fastly",
        "source.ip": ip(fields.get("client_ip")),
        "source.geo.country_iso_code": country_code(fields.get("geo_country")),
        "user_agent.original": text(fields.get("request_user_agent")),
        "url.domain": host,
        "url.path": url_parts(fields.get("url"))[1],
        "http.request.method": method,
        "http.response.status_code": status,
        "resource.name": host,
        "resource.type": "host" if host else None,
        # `response_state` says how Fastly handled the request, for example ERROR or HIT.
        "error.code": (state if state and state.upper().startswith("ERROR") else text(status))
                      if outcome == "failure" else None,
    })


SETUP = """\
1. In the Fastly control panel open the service, choose **Logging > Create endpoint**
   and pick **Amazon S3**.
2. Paste the JSON format string from Fastly's Amazon S3 logging guide into **Log
   format**. It produces one JSON object per request with `timestamp`, `client_ip`,
   `host`, `url`, `request_method`, `response_status` and more. Add any other VCL
   variables you need as extra keys.
3. Enter the bucket name, a path such as `/fastly/`, and an IAM role (or access key)
   that may call `s3:PutObject` on that path. Set **Compression** to Gzip.
4. Activate the new service version. Fastly writes a file about once an hour by
   default; shorten **Period** for fresher logs.
5. In Trailgrep add an S3 source of type `fastly:http` with the bucket and the path.
6. If you keep Fastly's default log format, the lines are in Common Log Format and are
   parsed as such, without the host name or the user agent.
"""

# Records produced by the example format string of the Fastly guide above; the last one is
# Fastly's default (Common Log Format) line.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": '{"timestamp":"2026-12-20T11:15:00+0000","client_ip":"198.51.100.24",'
                   '"geo_country":"ireland","geo_city":"dublin","host":"www.example.com",'
                   '"url":"/assets/app.js?v=412","request_method":"GET",'
                   '"request_protocol":"HTTP/2","request_referer":"https://www.example.com/",'
                   '"request_user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",'
                   '"response_state":"HIT","response_status":200,"response_reason":"OK",'
                   '"response_body_size":48213,"fastly_server":"cache-dub4332-DUB",'
                   '"fastly_is_edge":true}'
    },
    {
        "message": '{"timestamp":"2026-12-20T11:15:07+0000","client_ip":"203.0.113.80",'
                   '"geo_country":"netherlands","geo_city":"amsterdam",'
                   '"host":"www.example.com","url":"/admin/config.php","request_method":"GET",'
                   '"request_protocol":"HTTP/1.1","request_referer":"",'
                   '"request_user_agent":"python-requests/2.31.0","response_state":"ERROR",'
                   '"response_status":503,"response_reason":"backend read error",'
                   '"response_body_size":449,"fastly_server":"cache-ams21054-AMS",'
                   '"fastly_is_edge":true}'
    },
    {
        "message": '203.0.113.80 "-" "-" [20/Dec/2026:11:15:09 +0000] "GET /admin HTTP/1.1" '
                   '403 1234'
    },
)

SOURCE = register(SourceType(
    id="fastly:http",
    title="Fastly request logs",
    category="network",
    connection=("s3", "push"),
    default_format="text",
    default_compression="auto",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    parse_line=parse_line,
))
