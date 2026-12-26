"""Ready-to-paste sender settings for an HTTP push connection.

Given the public URL of the Trailgrep server, the receiver id and the token, this builds
the settings for curl, Fluent Bit, Vector, a generic webhook form and Splunk
HEC-compatible forwarders. The token is known only at the moment a connection is
created or its token is rotated; afterwards the snippets carry a placeholder.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from urllib.parse import urlsplit

TOKEN_PLACEHOLDER = "<the token shown when this connection was created>"
DEFAULT_PUBLIC_URL = "http://127.0.0.1:8280"


def receiver_path(receiver_id: str) -> str:
    return "/v1/collect/http/%s" % (receiver_id,)


def sender_settings(public_url: Optional[str], receiver_id: str,
                    token: Optional[str] = None) -> Dict[str, Any]:
    """Endpoint addresses and one snippet per sender.

    Returns `url` (the JSON endpoint), `hec_url` and `hec_raw_url` (the Splunk
    HEC-compatible endpoints), `token_included` and `senders`: a dict with `curl`,
    `fluent_bit`, `vector`, `webhook` and `splunk_hec`, each `{"title", "language",
    "text"}` except `webhook`, which is a dict of form fields.
    """
    base = (public_url or DEFAULT_PUBLIC_URL).rstrip("/")
    parts = urlsplit(base)
    tls = parts.scheme == "https"
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if tls else 80)
    path = receiver_path(receiver_id)
    url = base + path
    shown = token or TOKEN_PLACEHOLDER
    curl = "\n".join([
        "curl -sS -X POST '%s' \\" % (url,),
        "  -H 'Authorization: Bearer %s' \\" % (shown,),
        "  -H 'Content-Type: application/x-ndjson' \\",
        "  --data-binary '{\"message\":\"hello from curl\",\"user\":\"alice\"}'",
    ])
    fluent_bit = "\n".join([
        "[OUTPUT]",
        "    Name             http",
        "    Match            *",
        "    Host             %s" % (host,),
        "    Port             %d" % (port,),
        "    URI              %s" % (path,),
        "    Format           json_lines",
        "    Json_date_key    timestamp",
        "    Json_date_format iso8601",
        "    Header           Authorization Bearer %s" % (shown,),
        "    Compress         gzip",
        "    tls              %s" % ("On" if tls else "Off",),
    ])
    vector = "\n".join([
        "[sinks.trailgrep]",
        'type = "http"',
        'inputs = ["<your source or transform>"]',
        'uri = "%s"' % (url,),
        'method = "post"',
        'compression = "gzip"',
        'encoding.codec = "json"',
        'framing.method = "newline_delimited"',
        'auth.strategy = "bearer"',
        'auth.token = "%s"' % (shown,),
    ])
    hec = "\n".join([
        "curl -sS '%s/services/collector/event' \\" % (base,),
        "  -H 'Authorization: Splunk %s' \\" % (shown,),
        "  -d '{\"event\": {\"message\": \"hello from an HEC sender\"}}'",
    ])
    return {
        "url": url,
        "hec_url": base + "/services/collector/event",
        "hec_raw_url": base + "/services/collector/raw",
        "token_included": token is not None,
        "limits": {"max_body_bytes": MAX_BODY_BYTES, "max_events": MAX_EVENTS,
                   "max_event_bytes": MAX_EVENT_BYTES},
        "senders": {
            "curl": {"title": "curl", "language": "sh", "text": curl},
            "fluent_bit": {"title": "Fluent Bit", "language": "ini", "text": fluent_bit},
            "vector": {"title": "Vector", "language": "toml", "text": vector},
            "webhook": {
                "title": "Generic webhook",
                "url": url, "method": "POST",
                "headers": {"Authorization": "Bearer %s" % (shown,),
                            "Content-Type": "application/json"},
                "alternative_header": {"X-Trailgrep-Token": shown},
                "body": "One JSON object, a JSON array of objects, or one JSON object per "
                        "line. gzip is accepted with Content-Encoding: gzip.",
            },
            "splunk_hec": {
                "title": "Splunk HEC-compatible senders (Cribl, Fluent Bit splunk output, "
                         "Vector splunk_hec_logs, Splunk forwarders)",
                "language": "sh", "text": hec,
                "url": base + "/services/collector/event", "token": shown,
            },
        },
    }


#: Limits of one push request, after decompression. Shown in the settings and enforced
#: by the receivers.
MAX_BODY_BYTES = 32 * 1024 * 1024
MAX_EVENTS = 50000
MAX_EVENT_BYTES = 1024 * 1024

__all__ = ["DEFAULT_PUBLIC_URL", "MAX_BODY_BYTES", "MAX_EVENTS", "MAX_EVENT_BYTES",
           "TOKEN_PLACEHOLDER", "receiver_path", "sender_settings"]
