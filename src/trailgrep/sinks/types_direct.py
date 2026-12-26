"""Sinks that do not speak HTTP: email (SMTP), object storage and syslog/CEF."""

import hashlib
import re
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import formatdate, parseaddr
from typing import Any, Dict, List

from . import escape, kinds
from .base import SinkType, clip, detection_view, register
from .errors import SinkConfigError
from .model import (SEVERITY_COLOR, SEVERITY_LABEL, Field, Outcome, Request, Response,
                    compact_json)
from .tmpl_filters import parse_time
from .types_chat import context_line, link_buttons
from .types_webhook import event_name, machine_payload

_ADDRESS = re.compile(r"^[^@\s<>,;:\"]+@[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?$")
_KEY_PART = re.compile(r"[^A-Za-z0-9._\-]")
_TOKEN = re.compile(r"[^\x21-\x7e]")
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
CEF_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}


def _address(value: str, field: str) -> str:
    name, address = parseaddr(value)
    if not _ADDRESS.match(address) or any(char in value for char in "\r\n"):
        raise SinkConfigError("%s is not an email address" % field, field)
    return address


class EmailSink(SinkType):
    name = "email"
    label = "Email"
    summary = "Sends a plain-text and HTML email through an SMTP server."
    kind = "smtp"
    fields = [
        Field("smtp_host", "host", required=True, help="SMTP server host name."),
        Field("smtp_port", "integer", default=587, help="SMTP server port."),
        Field("from", "string", required=True,
              help="Sender: an address, or a name followed by the address in angle brackets."),
        Field("to", "list", required=True, help="Recipient addresses."),
        Field("cc", "list", help="Copy recipients."),
        Field("username", "string", help="SMTP user name, when the server needs a login."),
        Field("password", "secret", secret=True, help="SMTP password."),
        Field("security", "enum", default="starttls", choices=["starttls", "tls", "none"],
              help="starttls upgrades the connection, tls connects encrypted (port 465), "
                   "none sends in the clear and needs allow_http on the sink."),
        Field("subject_prefix", "string", default="[Trailgrep]",
              help="Text put in front of every subject."),
        Field("reply_to", "string", help="Reply-To address."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"smtp_host": "smtp.example.com", "smtp_port": 587,
                "from": "Trailgrep <alerts@example.com>", "to": ["secops@example.com"],
                "username": "alerts@example.com", "password": "example-password"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not 1 <= config.get("smtp_port", 587) <= 65535:
            raise SinkConfigError("smtp_port must be between 1 and 65535", "smtp_port")
        _address(config["from"], "from")
        for field in ("to", "cc"):
            for value in config.get(field) or []:
                _address(value, field)
        if len(config["to"]) + len(config.get("cc") or []) > 50:
            raise SinkConfigError("an email sink may have at most 50 recipients", "to")
        if config.get("reply_to"):
            _address(config["reply_to"], "reply_to")
        if bool(config.get("username")) != bool(config.get("password")):
            raise SinkConfigError("username and password must be set together", "username")
        if config.get("security") == "none":
            if not allow_http:
                raise SinkConfigError("security: none sends mail unencrypted; set allow_http on "
                                      "the sink to permit it", "security")
            if config.get("username"):
                raise SinkConfigError("a login cannot be sent over an unencrypted connection",
                                      "security")

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        over = rendered.overrides
        severity = SEVERITY_LABEL[rendered.severity]
        prefix = config.get("subject_prefix", "[Trailgrep]")
        subject = clip(escape.one_line("%s %s" % (prefix, kinds.headline(
            detection, rendered.severity,
            str(over.get("subject") or rendered.title)))).strip(), 250)
        facts = []  # type: List[Any]
        for fact in context_line(detection, rendered):
            label, _sep, value = fact.partition(": ")
            facts.append((label if value else "Time", value or label))
        facts.extend((item["label"], clip(item["value"], 4000)) for item in rendered.fields[:50])
        buttons = link_buttons(rendered, 8)

        text = [rendered.title, "", rendered.rich.truncated(50000).to_plain(), ""]
        text.extend("%s: %s" % (label, value) for label, value in facts)
        if buttons:
            text.append("")
            text.extend("%s: %s" % (button["label"], button["url"]) for button in buttons)

        color = "#2F9E44" if rendered.action == "resolve" else SEVERITY_COLOR[rendered.severity]
        rows = "".join(
            '<tr><td style="padding:4px 12px 4px 0;color:#5B6B7B;vertical-align:top">%s</td>'
            '<td style="padding:4px 0;white-space:pre-wrap">%s</td></tr>'
            % (escape.html(str(label)), escape.html(str(value)) or "-")
            for label, value in facts)
        links = " &nbsp; ".join('<a href="%s" style="color:#1C64F2">%s</a>'
                                % (escape.html(button["url"]), escape.html(button["label"]))
                                for button in buttons)
        html = (
            '<!DOCTYPE html><html><body style="margin:0;font-family:Helvetica,Arial,sans-serif;'
            'font-size:14px;color:#1F2933">'
            '<div style="border-left:6px solid %s;padding:12px 16px">'
            '<div style="font-size:12px;font-weight:bold;color:%s">%s</div>'
            '<h2 style="margin:4px 0 12px 0;font-size:18px">%s</h2>%s'
            '<table style="border-collapse:collapse;margin:12px 0">%s</table>'
            '%s</div></body></html>'
        ) % (color, color, escape.html(kinds.badge(detection, rendered.severity)),
             escape.html(rendered.title),
             rendered.rich.truncated(50000).to_html(), rows,
             '<p style="margin:12px 0 0 0">%s</p>' % links if links else "")

        sender = _address(config["from"], "from")
        recipients = [_address(value, "to") for value in config["to"]]
        copies = [_address(value, "cc") for value in config.get("cc") or []]
        message = EmailMessage(policy=SMTP_POLICY)
        message["Subject"] = subject
        message["From"] = config["from"]
        message["To"] = ", ".join(recipients)
        if copies:
            message["Cc"] = ", ".join(copies)
        if config.get("reply_to"):
            message["Reply-To"] = config["reply_to"]
        unique = hashlib.sha256(("%s/%s" % (detection.get("detection_id") or subject,
                                            rendered.action)).encode("utf-8")).hexdigest()
        message["Message-ID"] = "<%s@%s>" % (unique[:32], sender.rsplit("@", 1)[1])
        message["X-Trailgrep-Event"] = event_name(detection, rendered)
        message["Auto-Submitted"] = "auto-generated"
        message.set_content("\n".join(text).strip() + "\n")
        message.add_alternative(html, subtype="html")
        message.set_boundary("trailgrep-%s" % unique[32:56])
        scheme = "smtps" if config.get("security") == "tls" else "smtp"
        return Request(
            method="SMTP", kind="smtp",
            url="%s://%s:%d" % (scheme, config["smtp_host"], config.get("smtp_port", 587)),
            headers={"Subject": subject, "From": config["from"], "To": message["To"]},
            body=message.as_bytes(),
            meta={"host": config["smtp_host"], "port": config.get("smtp_port", 587),
                  "security": config.get("security") or "starttls",
                  "username": config.get("username"), "password": config.get("password"),
                  "envelope_from": sender, "recipients": recipients + copies})

    def sign(self, request: Request, config: Dict[str, Any], now: float) -> Request:
        """Add the Date header, which is the send time."""
        date = ("Date: %s\r\n" % formatdate(now, usegmt=True)).encode("ascii")
        return Request(method=request.method, url=request.url, headers=request.headers,
                       body=date + request.body, kind=request.kind, timeout=request.timeout,
                       meta=request.meta)

    def interpret(self, response: Response) -> Outcome:
        """Read an SMTP reply code: 2xx is accepted, 4xx is temporary, 5xx is final."""
        code = response.status
        if 200 <= code < 300:
            return Outcome(True)
        return Outcome(False, 400 <= code < 500, "SMTP %d" % code)


_STORE_URL = re.compile(r"^(?:s3|gs|az)://[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9](?:/[^\s?#]*)?$")


class ObjectStoreSink(SinkType):
    name = "objstore"
    label = "Object storage"
    summary = "Writes alerts as JSON lines to object storage."
    kind = "objstore"
    supports_resolve = True
    fields = [
        Field("url", "string",
              help="s3://bucket/prefix, gs://bucket/prefix or az://container/prefix. Leave "
                   "empty to use the server's own object store (TRAILGREP_OBJSTORE_URL)."),
        Field("prefix", "string", default="alerts", help="Key prefix inside the store."),
        Field("layout", "enum", default="object", choices=["object", "hourly"],
              help="object writes one new object per delivery. hourly appends to one file "
                   "per hour by reading and rewriting it, which is only safe with a single "
                   "writer."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"url": "s3://example-security-archive/trailgrep", "prefix": "alerts"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        url = config.get("url")
        if url and not _STORE_URL.match(url):
            # A file:// URL chosen through the API would let its author write anywhere
            # the server can, so local folders are reachable only as the server's own
            # store. Options after a "?" are refused as well: `endpoint` would point the
            # storage client at any host, and `role_arn` or `profile` at other credentials.
            raise SinkConfigError("url must be s3://, gs:// or az:// followed by a bucket "
                                  "and an optional prefix, with no options; leave it empty "
                                  "to use the server's own object store", "url")
        prefix = config.get("prefix", "alerts")
        if prefix.startswith("/") or ".." in prefix.split("/") or "\\" in prefix:
            raise SinkConfigError("prefix must be a relative key prefix", "prefix")

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        try:
            moment = parse_time(detection.get("_time"))
            folder = moment.strftime("%Y/%m/%d/%H")
        except (ValueError, TypeError, OverflowError):
            folder = "undated"
        prefix = (config.get("prefix") or "alerts").strip("/")
        hourly = config.get("layout") == "hourly"
        if hourly:
            key = "%s/%s.ndjson" % (prefix, folder)
        else:
            name = _KEY_PART.sub("_", str(detection.get("detection_id") or "alert"))
            key = "%s/%s/%s-%s.ndjson" % (prefix, folder, name, rendered.action)
        records = detection.get("detections") if detection.get("digest") else None
        if records:
            meta = machine_payload(detection, rendered)["trailgrep"]
            lines = [compact_json(dict(detection_view(item), trailgrep=dict(meta, title=str(
                item.get("title") or "")))) for item in records]
        else:
            lines = [compact_json(machine_payload(detection, rendered))]
        return Request(method="APPEND" if hourly else "PUT", kind="objstore",
                       url="objstore://%s" % key, headers={"Content-Type": "application/x-ndjson"},
                       body=b"\n".join(lines) + b"\n",
                       meta={"store_url": config.get("url"), "key": key, "append": hourly})


class SyslogSink(SinkType):
    name = "syslog"
    label = "Syslog / CEF"
    summary = "Sends each alert as an RFC 5424 syslog message, in CEF or JSON."
    kind = "socket"
    supports_resolve = True
    fields = [
        Field("host", "host", required=True, help="Syslog receiver host name or address."),
        Field("port", "integer", default=514, help="Receiver port (6514 is usual for tls)."),
        Field("protocol", "enum", default="udp", choices=["udp", "tcp", "tls"],
              help="udp sends one datagram per alert; tcp and tls keep delivery reliable."),
        Field("format", "enum", default="cef", choices=["cef", "json"],
              help="Message body: ArcSight Common Event Format, or the detection as JSON."),
        Field("facility", "integer", default=4,
              help="Syslog facility number, 0 to 23. 4 is security/authorization."),
        Field("app_name", "string", default="trailgrep", help="APP-NAME field."),
        Field("hostname", "string", default="trailgrep", help="HOSTNAME field."),
        Field("framing", "enum", default="octet", choices=["octet", "newline"],
              help="How messages are separated on tcp and tls (RFC 6587)."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"host": "syslog.example.com", "port": 6514, "protocol": "tls"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not 1 <= config.get("port", 514) <= 65535:
            raise SinkConfigError("port must be between 1 and 65535", "port")
        if not 0 <= config.get("facility", 4) <= 23:
            raise SinkConfigError("facility must be between 0 and 23", "facility")

    def cef(self, detection: Dict[str, Any], rendered: Any) -> str:
        """One CEF:0 record. Header fields and extension values are escaped as CEF asks."""
        extension = [("externalId", detection.get("detection_id")),
                     ("act", rendered.action),
                     ("cnt", detection.get("count")),
                     ("cat", ",".join(str(tag) for tag in detection.get("tags") or [])),
                     ("msg", clip(rendered.rich.to_plain(), 1000))]
        try:
            extension.append(("rt", int(parse_time(detection.get("_time")).timestamp() * 1000)))
        except (ValueError, TypeError, OverflowError):
            pass
        link_name = kinds.link_noun(detection, rendered.link).lower() + "Url"   # alertUrl
        custom = [(kinds.name_label(detection), detection.get("rule_name")),
                  ("group", "; ".join("%s=%s" % (key, value) for key, value in
                                      sorted((detection.get("group") or {}).items()))),
                  (link_name, rendered.link), ("runbook", rendered.runbook),
                  ("fields", "; ".join("%s: %s" % (item["label"], item["value"])
                                       for item in rendered.fields))]
        for index, (label, value) in enumerate(custom, 1):
            if value:
                extension.append(("cs%dLabel" % index, label))
                extension.append(("cs%d" % index, clip(str(value), 500)))
        header = "CEF:0|Trailgrep|Trailgrep|1|%s|%s|%d|" % (
            escape.cef_header(clip(str(detection.get("rule_id") or "trailgrep"), 255)),
            escape.cef_header(clip(rendered.title, 500)), CEF_SEVERITY[rendered.severity])
        return header + " ".join("%s=%s" % (key, escape.cef_value(str(value)))
                                 for key, value in extension if value not in (None, ""))

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        if config.get("format") == "json":
            payload = machine_payload(detection, rendered)
            body = compact_json(payload).decode("utf-8")
            if len(body) > 60000:
                payload = dict(payload, samples=[], truncated=True)
                payload.pop("detections", None)
                body = compact_json(payload).decode("utf-8")
        else:
            body = self.cef(detection, rendered)
        priority = config.get("facility", 4) * 8 + SYSLOG_SEVERITY[rendered.severity]
        try:
            stamp = parse_time(detection.get("_time")).strftime("%Y-%m-%dT%H:%M:%S.") + \
                "%03dZ" % (parse_time(detection.get("_time")).microsecond // 1000)
        except (ValueError, TypeError, OverflowError):
            stamp = "-"
        line = "<%d>1 %s %s %s - %s - %s" % (
            priority, stamp,
            _TOKEN.sub("_", clip(config.get("hostname") or "trailgrep", 255, "")) or "-",
            _TOKEN.sub("_", clip(config.get("app_name") or "trailgrep", 48, "")) or "-",
            kinds.syslog_id(detection, rendered.action),
            body.replace("\r", " ").replace("\n", " "))
        data = line.encode("utf-8")
        protocol = config.get("protocol") or "udp"
        if protocol != "udp":
            if (config.get("framing") or "octet") == "octet":
                data = str(len(data)).encode("ascii") + b" " + data
            else:
                data += b"\n"
        port = config.get("port", 514)
        return Request(method=protocol.upper(), kind="socket",
                       url="%s://%s:%d" % ("syslog+tls" if protocol == "tls" else protocol,
                                           config["host"], port),
                       body=data, meta={"host": config["host"], "port": port,
                                        "protocol": protocol})


register(EmailSink())
register(ObjectStoreSink())
register(SyslogSink())
