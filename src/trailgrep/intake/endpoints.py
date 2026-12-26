"""The front doors, and what to paste into each forwarder to use them.

    GET /v1/intake/endpoints

One entry per door: the JSON push and the Splunk HEC receivers that were there before,
and the three this package adds (OTLP, the Elasticsearch-compatible endpoint, syslog).
Each has its URL and a list of snippets, `{"id", "title", "language", "text"}`, one per
forwarder.

Placeholders. A snippet is text to paste, with three things left to fill in:

    <host>          where senders reach Trailgrep. Taken from the `public_url` setting,
                    so it is only a placeholder when that is not known
    <receiver_id>   the receiver of a push connection (`receiver.id`); filled in when
                    the caller names one with `?receiver_id=`
    <token>         the receiver's token. It is never filled in: only its hash is
                    stored, so the server could not show it if it wanted to

The same snippets are in docs/site/ingestion/forwarders/, and a test keeps the two
alike. The option names were read from each tool's source or documentation; none of
the snippets was run against the tool itself.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from trailgrep.connections.senders import (MAX_BODY_BYTES, MAX_EVENT_BYTES, MAX_EVENTS,
                                        sender_settings)

HOST = "<host>"
RECEIVER = "<receiver_id>"
TOKEN = "<token>"
PLACEHOLDERS = {"host": HOST, "receiver_id": RECEIVER, "token": TOKEN}
INPUTS = "<your source or transform>"
DEFAULT_SYSLOG_PORT = 5514
#: The user name the Elasticsearch-style snippets send. Only the password (the token)
#: is checked, so any name works.
USER = "trailgrep"


def _snippet(ident: str, title: str, language: str, lines: List[str],
             note: Optional[str] = None) -> Dict[str, Any]:
    made: Dict[str, Any] = {"id": ident, "title": title, "language": language,
                            "text": "\n".join(lines)}
    if note:
        made["note"] = note
    return made


class _Where(object):
    """Where senders reach the server, taken apart once."""

    def __init__(self, public_url: Optional[str]):
        self.base = (public_url or "http://%s:8280" % (HOST,)).rstrip("/")
        parts = urlsplit(self.base)
        self.tls = parts.scheme == "https"
        self.host = parts.hostname or HOST
        try:
            port = parts.port
        except ValueError:
            port = None
        self.port = port or (443 if self.tls else 80)
        self.on = "On" if self.tls else "Off"


# -- OTLP -------------------------------------------------------------------------------


def otlp_door(where: _Where, receiver_id: str) -> Dict[str, Any]:
    path = "/v1/collect/otlp/%s/v1/logs" % (receiver_id,)
    url = where.base + path
    collector = [
        "receivers:",
        "  otlp:",
        "    protocols:",
        "      grpc:",
        "      http:",
        "",
        "exporters:",
        "  otlphttp/trailgrep:",
        "    logs_endpoint: \"%s\"" % (url,),
        "    encoding: proto",
        "    compression: gzip",
        "    headers:",
        "      Authorization: \"Bearer %s\"" % (TOKEN,),
        "",
        "service:",
        "  pipelines:",
        "    logs:",
        "      receivers: [otlp]",
        "      exporters: [otlphttp/trailgrep]",
    ]
    fluent_bit = [
        "[OUTPUT]",
        "    Name                 opentelemetry",
        "    Match                *",
        "    Host                 %s" % (where.host,),
        "    Port                 %d" % (where.port,),
        "    Logs_uri             %s" % (path,),
        "    Header               Authorization Bearer %s" % (TOKEN,),
        "    Compress             gzip",
        "    Log_response_payload True",
        "    Tls                  %s" % (where.on,),
    ]
    vector = [
        "[sinks.trailgrep_otlp]",
        'type = "opentelemetry"',
        'inputs = ["<your opentelemetry source>.logs"]',
        "",
        "[sinks.trailgrep_otlp.protocol]",
        'type = "http"',
        'uri = "%s"' % (url,),
        'method = "post"',
        'encoding.codec = "json"',
        'framing.method = "newline_delimited"',
        "batch.max_events = 1",
        'auth.strategy = "bearer"',
        'auth.token = "%s"' % (TOKEN,),
        "",
        "[sinks.trailgrep_otlp.protocol.request.headers]",
        'content-type = "application/json"',
    ]
    curl = [
        "curl -sS -X POST '%s' \\" % (url,),
        "  -H 'Authorization: Bearer %s' \\" % (TOKEN,),
        "  -H 'Content-Type: application/json' \\",
        "  -d '{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\","
        "\"value\":{\"stringValue\":\"checkout\"}}]},\"scopeLogs\":[{\"logRecords\":[{"
        "\"timeUnixNano\":\"1798106400000000000\",\"severityText\":\"INFO\","
        "\"body\":{\"stringValue\":\"hello from curl\"}}]}]}]}'",
    ]
    return {
        "id": "otlp",
        "title": "OpenTelemetry (OTLP/HTTP logs)",
        "summary": "One event per log record. Protobuf or JSON, each may be gzip.",
        "method": "POST",
        "url": url,
        "url_template": "%s/v1/collect/otlp/%s/v1/logs" % (where.base, RECEIVER),
        "content_types": ["application/x-protobuf", "application/json"],
        "auth": ["Authorization: Bearer %s" % (TOKEN,), "X-Trailgrep-Token: %s" % (TOKEN,)],
        "source_type": "custom:json",
        "snippets": [
            _snippet("otel_collector", "OpenTelemetry Collector (otlphttp exporter)",
                     "yaml", collector,
                     "Collectors from 2026 on call this exporter otlp_http and keep "
                     "otlphttp as an older name; both take the same settings."),
            _snippet("fluent_bit", "Fluent Bit (opentelemetry output)", "ini", fluent_bit),
            _snippet("vector", "Vector (opentelemetry sink)", "toml", vector,
                     "For events that reached Vector through its opentelemetry source: "
                     "the sink passes OTLP on and does not build it from other events. "
                     "For anything else use Vector's http or elasticsearch sink."),
            _snippet("curl", "curl", "sh", curl),
        ],
    }


# -- Elasticsearch-compatible -----------------------------------------------------------


def elastic_door(where: _Where, receiver_id: str) -> Dict[str, Any]:
    path = "/v1/collect/elastic/%s" % (receiver_id,)
    url = where.base + path
    origin = "%s://%s:%d" % ("https" if where.tls else "http", where.host, where.port)
    filebeat = [
        "output.elasticsearch:",
        "  hosts: [\"%s\"]" % (origin,),
        "  path: \"%s\"" % (path,),
        "  api_key: \"%s:%s\"" % (USER, TOKEN),
        "",
        "setup.template.enabled: false",
        "setup.ilm.enabled: false",
    ]
    logstash = [
        "output {",
        "  elasticsearch {",
        "    hosts => [\"%s\"]" % (url,),
        "    user => \"%s\"" % (USER,),
        "    password => \"%s\"" % (TOKEN,),
        "    data_stream => \"false\"",
        "    manage_template => false",
        "    ilm_enabled => false",
        "  }",
        "}",
    ]
    fluent_bit = [
        "[OUTPUT]",
        "    Name               es",
        "    Match              *",
        "    Host               %s" % (where.host,),
        "    Port               %d" % (where.port,),
        "    Path               %s" % (path,),
        "    HTTP_User          %s" % (USER,),
        "    HTTP_Passwd        %s" % (TOKEN,),
        "    Index              logs",
        "    Suppress_Type_Name On",
        "    Compress           gzip",
        "    Tls                %s" % (where.on,),
    ]
    vector = [
        "[sinks.trailgrep_es]",
        'type = "elasticsearch"',
        'inputs = ["%s"]' % (INPUTS,),
        'endpoints = ["%s"]' % (url,),
        'mode = "bulk"',
        'compression = "gzip"',
        'bulk.index = "logs"',
        'auth.strategy = "basic"',
        'auth.user = "%s"' % (USER,),
        'auth.password = "%s"' % (TOKEN,),
    ]
    curl = [
        "printf '%s\\n' '{\"index\":{\"_index\":\"logs\"}}' \\",
        "    '{\"message\":\"hello from curl\",\"user\":\"alice\"}' \\",
        "  | curl -sS -X POST '%s/_bulk' \\" % (url,),
        "      -H 'Authorization: Bearer %s' \\" % (TOKEN,),
        "      -H 'Content-Type: application/x-ndjson' \\",
        "      --data-binary @-",
    ]
    return {
        "id": "elastic",
        "title": "Elasticsearch bulk-compatible",
        "summary": "For tools whose only output is Elasticsearch. Takes index and create "
                   "actions; the index name is kept on the event as elastic.index and "
                   "does not choose where the event goes.",
        "method": "POST",
        "url": url,
        "url_template": "%s/v1/collect/elastic/%s" % (where.base, RECEIVER),
        "bulk_url": url + "/_bulk",
        "content_types": ["application/x-ndjson", "application/json"],
        "auth": ["Authorization: ApiKey base64(<any id>:%s)" % (TOKEN,),
                 "Authorization: Basic base64(<any user>:%s)" % (TOKEN,),
                 "Authorization: Bearer %s" % (TOKEN,)],
        "source_type": "custom:json",
        "snippets": [
            _snippet("filebeat", "Filebeat and the other Beats (elasticsearch output)",
                     "yaml", filebeat,
                     "The two setup lines stop the Beat from loading an index template "
                     "and a lifecycle policy, which mean nothing here."),
            _snippet("logstash", "Logstash (elasticsearch output)", "logstash", logstash),
            _snippet("fluent_bit", "Fluent Bit (es output)", "ini", fluent_bit),
            _snippet("vector", "Vector (elasticsearch sink)", "toml", vector),
            _snippet("curl", "curl", "sh", curl),
        ],
    }


# -- syslog -----------------------------------------------------------------------------


def syslog_door(where: _Where, protocol: str = "tcp", port: int = DEFAULT_SYSLOG_PORT,
                listener_id: Optional[str] = None) -> Dict[str, Any]:
    host = where.host
    secure = protocol == "tls"
    transport = "udp" if protocol == "udp" else "tcp"
    rsyslog = ["# /etc/rsyslog.d/60-trailgrep.conf"]
    if secure:
        rsyslog.append("global(DefaultNetstreamDriverCAFile="
                       "\"/etc/ssl/certs/ca-certificates.crt\")")
    if protocol == "udp":
        rsyslog += [
            "action(type=\"omfwd\" target=\"%s\" port=\"%d\" protocol=\"udp\"" % (host, port),
            "       template=\"RSYSLOG_SyslogProtocol23Format\")",
        ]
    else:
        rsyslog += [
            "action(type=\"omfwd\" target=\"%s\" port=\"%d\" protocol=\"tcp\"" % (host, port),
            "       TCP_Framing=\"octet-counted\"",
        ]
        if secure:
            rsyslog += [
                "       StreamDriver=\"gtls\" StreamDriverMode=\"1\"",
                "       StreamDriverAuthMode=\"x509/name\"",
                "       StreamDriverPermittedPeers=\"%s\"" % (host,),
            ]
        rsyslog += [
            "       template=\"RSYSLOG_SyslogProtocol23Format\"",
            "       queue.type=\"LinkedList\" queue.size=\"10000\"",
            "       action.resumeRetryCount=\"-1\")",
        ]
    syslog_ng = [
        "destination d_trailgrep {",
        "  syslog(\"%s\" transport(\"%s\") port(%d)%s);"
        % (host, protocol, port,
           " tls(ca-file(\"/etc/ssl/certs/ca-certificates.crt\"))" if secure else ""),
        "};",
        "log { source(s_src); destination(d_trailgrep); };",
    ]
    fluent_bit = [
        "[OUTPUT]",
        "    Name               syslog",
        "    Match              *",
        "    Host               %s" % (host,),
        "    Port               %d" % (port,),
        "    Mode               %s" % (protocol,),
        "    Syslog_Format      rfc5424",
        "    Syslog_Message_Key log",
    ]
    if secure:
        fluent_bit.append("    Tls                On")
    vector = [
        "[sinks.trailgrep_syslog]",
        'type = "socket"',
        'inputs = ["%s"]' % (INPUTS,),
        'mode = "%s"' % (transport,),
        'address = "%s:%d"' % (host, port),
        'encoding.codec = "text"',
    ]
    if transport == "tcp":
        vector.append('framing.method = "newline_delimited"')
    if secure:
        vector.append("tls.enabled = true")
    if protocol == "udp":
        test = ["echo '<134>1 2026-12-24T10:00:00Z web-1 app 4242 - - hello over syslog' \\",
                "  | nc -u -w1 %s %d" % (host, port)]
    elif secure:
        test = ["echo '<134>1 2026-12-24T10:00:00Z web-1 app 4242 - - hello over syslog' \\",
                "  | openssl s_client -quiet -connect %s:%d" % (host, port)]
    else:
        test = ["echo '<134>1 2026-12-24T10:00:00Z web-1 app 4242 - - hello over syslog' \\",
                "  | nc -w1 %s %d" % (host, port)]
    return {
        "id": "syslog",
        "title": "Syslog (UDP, TCP, TLS)",
        "summary": "A listener takes RFC 3164 and RFC 5424 lines and hands them to the "
                   "receiver it is bound to; that connection's source type parses them. "
                   "Create one with POST /v1/intake/listeners.",
        "protocol": protocol,
        "address": "%s:%d" % (host, port),
        "address_template": "%s:<port>" % (HOST,),
        "listener_id": listener_id,
        "manage": "/v1/intake/listeners",
        "auth": ["none on the wire: limit who may send with the listener's `allow` list, "
                 "and use protocol tls where the network is not yours"],
        "source_type": "syslog:rfc5424 or syslog:rfc3164",
        "snippets": [
            _snippet("rsyslog", "rsyslog (omfwd)", "rsyslog", rsyslog),
            _snippet("syslog_ng", "syslog-ng (syslog destination)", "syslog-ng", syslog_ng,
                     "s_src is the name of the local source in Debian's default "
                     "configuration; other systems call it s_sys or s_local."),
            _snippet("fluent_bit", "Fluent Bit (syslog output)", "ini", fluent_bit),
            _snippet("vector", "Vector (socket sink)", "toml", vector,
                     "The text codec sends each event's message as one line."),
            _snippet("test", "A test line from a shell", "sh", test),
        ],
    }


# -- the doors that were there before ---------------------------------------------------


def http_door(where: _Where, receiver_id: str) -> Dict[str, Any]:
    known = sender_settings(where.base, receiver_id, TOKEN)
    senders = known["senders"]
    return {
        "id": "http",
        "title": "HTTP push (JSON)",
        "summary": "One JSON object, an array of objects, or one object per line.",
        "method": "POST",
        "url": known["url"],
        "url_template": "%s/v1/collect/http/%s" % (where.base, RECEIVER),
        "content_types": ["application/json", "application/x-ndjson"],
        "auth": ["Authorization: Bearer %s" % (TOKEN,), "X-Trailgrep-Token: %s" % (TOKEN,)],
        "source_type": "the connection's own",
        "snippets": [
            _snippet("curl", "curl", "sh", senders["curl"]["text"].split("\n")),
            _snippet("fluent_bit", "Fluent Bit (http output)", "ini",
                     senders["fluent_bit"]["text"].split("\n")),
            _snippet("vector", "Vector (http sink)", "toml",
                     senders["vector"]["text"].split("\n")),
        ],
    }


def hec_door(where: _Where) -> Dict[str, Any]:
    base = where.base
    curl = [
        "curl -sS '%s/services/collector/event' \\" % (base,),
        "  -H 'Authorization: Splunk %s' \\" % (TOKEN,),
        "  -d '{\"event\": {\"message\": \"hello from an HEC sender\"}}'",
    ]
    fluent_bit = [
        "[OUTPUT]",
        "    Name            splunk",
        "    Match           *",
        "    Host            %s" % (where.host,),
        "    Port            %d" % (where.port,),
        "    Splunk_Token    %s" % (TOKEN,),
        "    Splunk_Send_Raw Off",
        "    Tls             %s" % (where.on,),
    ]
    vector = [
        "[sinks.trailgrep_hec]",
        'type = "splunk_hec_logs"',
        'inputs = ["%s"]' % (INPUTS,),
        'endpoint = "%s"' % (base,),
        'default_token = "%s"' % (TOKEN,),
        'encoding.codec = "json"',
    ]
    return {
        "id": "splunk_hec",
        "title": "Splunk HEC-compatible",
        "summary": "For anything that already sends to a Splunk HTTP Event Collector. The "
                   "token alone finds the receiver, so the URL has no receiver id.",
        "method": "POST",
        "url": base + "/services/collector/event",
        "url_template": "%s/services/collector/event" % (base,),
        "raw_url": base + "/services/collector/raw",
        "health_url": base + "/services/collector/health",
        "content_types": ["application/json", "text/plain"],
        "auth": ["Authorization: Splunk %s" % (TOKEN,)],
        "source_type": "the connection's own",
        "snippets": [
            _snippet("curl", "curl, and any HEC client", "sh", curl,
                     "An HEC client needs two things: the URL above and the token."),
            _snippet("fluent_bit", "Fluent Bit (splunk output)", "ini", fluent_bit),
            _snippet("vector", "Vector (splunk_hec_logs sink)", "toml", vector),
        ],
    }


# -- the catalogue ----------------------------------------------------------------------


def catalog(public_url: Optional[str] = None, receiver_id: Optional[str] = None,
            listener: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Every door with its snippets, as `GET /v1/intake/endpoints` returns it.

    public_url: where senders reach the server; None leaves `<host>` in the text.
    receiver_id: fills the receiver in; None leaves `<receiver_id>`.
    listener: a stored syslog listener; its protocol and port go into the syslog
        snippets. None shows TCP on the usual unprivileged port.
    """
    where = _Where(public_url)
    receiver = receiver_id or RECEIVER
    if listener:
        syslog = syslog_door(where, str(listener.get("protocol") or "tcp"),
                             int(listener.get("port") or DEFAULT_SYSLOG_PORT),
                             listener.get("id"))
    else:
        syslog = syslog_door(where)
    return {
        "items": [http_door(where, receiver), hec_door(where), otlp_door(where, receiver),
                  elastic_door(where, receiver), syslog],
        "next": None,
        "base_url": where.base,
        "receiver_id": receiver_id,
        "placeholders": dict(PLACEHOLDERS),
        "limits": {"max_body_bytes": MAX_BODY_BYTES, "max_events": MAX_EVENTS,
                   "max_event_bytes": MAX_EVENT_BYTES},
    }


__all__ = ["DEFAULT_SYSLOG_PORT", "HOST", "PLACEHOLDERS", "RECEIVER", "TOKEN", "catalog",
           "elastic_door", "hec_door", "http_door", "otlp_door", "syslog_door"]
