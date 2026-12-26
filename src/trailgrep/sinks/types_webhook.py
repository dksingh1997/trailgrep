"""Webhook-style sinks: the generic webhook, Tines, Torq and Splunk HEC."""

import hashlib
import hmac
import re
from typing import Any, Dict, Optional

from . import kinds
from .base import USER_AGENT, SinkType, check_headers, detection_view, register
from .errors import SinkConfigError, TemplateError
from .model import Field, Request, compact_json
from .template import validate_template
from .tmpl_filters import parse_time

SIGNATURE_HEADER = "X-Trailgrep-Signature"
TIMESTAMP_HEADER = "X-Trailgrep-Timestamp"
SIGNATURE_TOLERANCE = 300  # seconds a receiver should accept on either side of its clock
_HEADER_NAME = re.compile(r"^[A-Za-z0-9\-]{1,64}$")


def sign_body(secret: str, timestamp: int, body: bytes) -> str:
    """`v1=<hex>`: HMAC-SHA256 over `<timestamp>.<body>` with the shared secret.

    The timestamp is inside the signed text, so an attacker who records a request cannot
    replay it later with a fresh timestamp.
    """
    message = str(int(timestamp)).encode("ascii") + b"." + body
    return "v1=" + hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, timestamp: Any, signature: Any, now: float,
                     tolerance: int = SIGNATURE_TOLERANCE) -> bool:
    """What a receiver does: check the age of the timestamp, then the signature.

    Returns False for a missing, malformed, stale or wrong signature. The comparison
    takes the same time whatever the input.
    """
    try:
        sent = int(str(timestamp).strip())
    except (TypeError, ValueError):
        return False
    if abs(float(now) - sent) > tolerance:
        return False
    if not isinstance(signature, str):
        return False
    return hmac.compare_digest(sign_body(secret, sent, body).encode("ascii"),
                               signature.strip().encode("ascii", "replace"))


def event_name(detection: Dict[str, Any], rendered: Any) -> str:
    """`alert.triggered`, `alert.resolved`, ...; `report.ready` for a report's summary and
    `playbook.message` for what a playbook step sends."""
    return kinds.event_name(detection, rendered.action)


def machine_payload(detection: Dict[str, Any], rendered: Any) -> Dict[str, Any]:
    """The detection record plus a `trailgrep` object describing this delivery. A report or
    a playbook message is no detection: it is sent as `kinds.record_view` describes, and
    its link is named for what it opens (`report_url`, `run_url`)."""
    payload = kinds.record_view(detection)
    if payload is None:
        payload = detection_view(detection)
    meta = {"event": event_name(detection, rendered), "version": 1, "title": rendered.title,
            "text": rendered.rich.truncated(8000).to_plain()}  # type: Dict[str, Any]
    if rendered.link:
        meta[kinds.link_key(detection, rendered.link)] = rendered.link
    if rendered.runbook:
        meta["runbook"] = rendered.runbook
    payload["trailgrep"] = meta
    return payload


class WebhookSink(SinkType):
    name = "webhook"
    label = "Webhook"
    summary = "Sends the detection as JSON to any HTTPS endpoint, optionally signed."
    supports_resolve = True
    idempotency_header = "Idempotency-Key"
    payload_field = "body_template"
    fields = [
        Field("url", "url", required=True, help="Endpoint that accepts a JSON request body."),
        Field("method", "enum", default="POST", choices=["POST", "PUT"],
              help="HTTP method."),
        Field("headers", "map",
              help="Extra request headers, for example an Authorization header. Values are "
                   "stored as secrets."),
        Field("hmac_secret", "secret", secret=True,
              help="When set, each request carries a timestamp header and an HMAC-SHA256 "
                   "signature header."),
        Field("signature_header", "string", default=SIGNATURE_HEADER,
              help="Name of the signature header."),
        Field("body_template", "text",
              help="A JSON template for the request body. Default: the detection record."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"url": "https://hooks.example.com/trailgrep", "hmac_secret": "example-signing-secret"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if "headers" in config:
            config["headers"] = check_headers(config["headers"])
        header = config.get("signature_header")
        if header and not _HEADER_NAME.match(header):
            raise SinkConfigError("signature_header must be a plain header name",
                                  "signature_header")
        template = config.get(self.payload_field) if self.payload_field else None
        if template:
            try:
                validate_template(template)
            except TemplateError as err:
                raise SinkConfigError("body_template: %s" % err, "body_template")

    def secrets(self, config: Dict[str, Any]) -> list:
        # `signature_header` holds the name of a header, not a credential.
        found = SinkType.secrets(self, dict(config, signature_header=None))
        # A custom header may carry a credential under any name; hide every value.
        found.extend(str(value) for value in (config.get("headers") or {}).values())
        return found

    def target(self, config: Dict[str, Any]) -> str:
        return config["url"]

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT,
                   "X-Trailgrep-Event": event_name(detection, rendered)}
        headers.update(config.get("headers") or {})
        if rendered.payload is not None:
            body = rendered.payload.encode("utf-8")
        else:
            body = compact_json(machine_payload(detection, rendered))
        return Request(method=config.get("method") or "POST", url=self.target(config),
                       headers=headers, body=body)

    def sign(self, request: Request, config: Dict[str, Any], now: float) -> Request:
        """Add the timestamp and signature headers. Called once per attempt, so a retry
        carries a fresh timestamp."""
        secret = config.get("hmac_secret")
        if not secret:
            return request
        timestamp = int(now)
        headers = dict(request.headers)
        headers[TIMESTAMP_HEADER] = str(timestamp)
        headers[config.get("signature_header") or SIGNATURE_HEADER] = sign_body(
            secret, timestamp, request.body)
        return Request(method=request.method, url=request.url, headers=headers,
                       body=request.body, kind=request.kind, timeout=request.timeout,
                       meta=request.meta)


class TinesSink(WebhookSink):
    name = "tines"
    label = "Tines"
    summary = "Sends the detection to a Tines webhook action."
    secret_url = True
    payload_field = None  # type: Optional[str]
    fields = [
        Field("webhook_url", "url", required=True, secret=True,
              help="URL of a Webhook action in your Tines story. The URL contains its secret."),
        Field("hmac_secret", "secret", secret=True,
              help="Optional. Adds the Trailgrep signature headers for a story that checks them."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"webhook_url": "https://example-tenant.tines.com/webhook/"
                               "0123456789abcdef0123456789abcdef/fedcba9876543210fedcba9876543210"}

    def target(self, config: Dict[str, Any]) -> str:
        return config["webhook_url"]


class TorqSink(WebhookSink):
    name = "torq"
    label = "Torq"
    summary = "Sends the detection to a Torq webhook trigger."
    secret_url = True
    payload_field = None  # type: Optional[str]
    fields = [
        Field("webhook_url", "url", required=True, secret=True,
              help="URL of a webhook integration in Torq."),
        Field("headers", "map",
              help="Extra request headers, for example the authentication header your Torq "
                   "webhook requires. Values are stored as secrets."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"webhook_url": "https://hooks.torq.io/v1/webhooks/"
                               "00000000-0000-0000-0000-000000000000"}

    def target(self, config: Dict[str, Any]) -> str:
        return config["webhook_url"]


class SplunkHecSink(SinkType):
    name = "splunk_hec"
    label = "Splunk HEC"
    summary = "Sends the detection as an event to a Splunk HTTP Event Collector."
    supports_resolve = True
    fields = [
        Field("url", "url", required=True,
              help="Base URL of the collector, for example https://splunk.example.com:8088."),
        Field("token", "secret", required=True, secret=True, help="HEC token."),
        Field("index", "string", help="Target index. Default: the token's default index."),
        Field("source", "string", default="trailgrep", help="Value of the source field."),
        Field("sourcetype", "string", default="trailgrep:detection",
              help="Value of the sourcetype field."),
        Field("host", "string", default="trailgrep", help="Value of the host field."),
    ]
    _PATH = "/services/collector/event"

    def example_config(self) -> Dict[str, Any]:
        return {"url": "https://splunk.example.com:8088",
                "token": "00000000-0000-0000-0000-000000000000"}

    def endpoint(self, config: Dict[str, Any]) -> str:
        base = config["url"].rstrip("/")
        for suffix in (self._PATH, "/services/collector"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
        return base + self._PATH

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        event = {"host": config.get("host") or "trailgrep",
                 "source": config.get("source") or "trailgrep",
                 "sourcetype": config.get("sourcetype") or "trailgrep:detection",
                 "event": machine_payload(detection, rendered)}  # type: Dict[str, Any]
        try:
            event["time"] = round(parse_time(detection.get("_time")).timestamp(), 3)
        except (ValueError, TypeError, OverflowError):
            pass
        if config.get("index"):
            event["index"] = config["index"]
        return self.json_request(self.endpoint(config), event,
                                 {"Authorization": "Splunk %s" % config["token"]})


register(WebhookSink())
register(TinesSink())
register(TorqSink())
register(SplunkHecSink())
