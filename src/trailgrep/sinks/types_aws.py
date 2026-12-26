"""Amazon SNS sink, with AWS Signature Version 4 implemented from `hmac` and `hashlib`."""

import hashlib
import hmac
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlsplit

from . import escape, kinds
from .base import USER_AGENT, SinkType, clip, register
from .errors import SinkConfigError
from .model import Field, Outcome, Request, Response, compact_json
from .types_webhook import event_name, machine_payload

_TOPIC_ARN = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):sns:([a-z0-9\-]+):(\d{12}):"
                        r"([A-Za-z0-9_\-]{1,256}(?:\.fifo)?)$")
_SPACES = re.compile(r"\s+")
_THROTTLE = ("Throttling", "ThrottlingException", "ThrottledException", "RequestThrottled",
             "ServiceUnavailable", "InternalFailure", "InternalError", "KMSThrottling")
ALGORITHM = "AWS4-HMAC-SHA256"


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret_key: str, date: str, region: str, service: str) -> bytes:
    """Derive the SigV4 signing key for one day, region and service."""
    key = _hmac(("AWS4" + secret_key).encode("utf-8"), date)
    key = _hmac(key, region)
    key = _hmac(key, service)
    return _hmac(key, "aws4_request")


def canonical_request(method: str, url: str, headers: Dict[str, str], body: bytes) \
        -> Tuple[str, str]:
    """Return (canonical request, signed header list) for the headers given.

    `headers` must already include `host` and `x-amz-date`. Every header passed is signed.
    """
    parts = urlsplit(url)
    path = quote(parts.path or "/", safe="/-_.~")
    pairs = sorted((quote(key, safe="-_.~"), quote(value, safe="-_.~"))
                   for key, value in parse_qsl(parts.query, keep_blank_values=True))
    query = "&".join("%s=%s" % pair for pair in pairs)
    lowered = sorted((name.lower(), _SPACES.sub(" ", str(value).strip()))
                     for name, value in headers.items())
    canonical_headers = "".join("%s:%s\n" % pair for pair in lowered)
    signed = ";".join(name for name, _value in lowered)
    payload_hash = hashlib.sha256(body).hexdigest()
    return "\n".join([method.upper(), path, query, canonical_headers, signed,
                      payload_hash]), signed


def sigv4_authorization(method: str, url: str, headers: Dict[str, str], body: bytes,
                        access_key: str, secret_key: str, region: str, service: str,
                        amz_date: str) -> str:
    """The value of the Authorization header for a request signed with SigV4.

    `amz_date` is `YYYYMMDDTHHMMSSZ` and must equal the `x-amz-date` header.
    """
    date = amz_date[:8]
    scope = "%s/%s/%s/aws4_request" % (date, region, service)
    request, signed = canonical_request(method, url, headers, body)
    to_sign = "\n".join([ALGORITHM, amz_date, scope,
                         hashlib.sha256(request.encode("utf-8")).hexdigest()])
    signature = hmac.new(signing_key(secret_key, date, region, service),
                         to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        ALGORITHM, access_key, scope, signed, signature)


def form_encode(pairs: List[Tuple[str, str]]) -> bytes:
    """`application/x-www-form-urlencoded` with RFC 3986 escaping, as AWS query APIs expect."""
    return "&".join("%s=%s" % (quote(key, safe="-_.~"), quote(value, safe="-_.~"))
                    for key, value in pairs).encode("ascii")


class SnsSink(SinkType):
    name = "sns"
    label = "Amazon SNS"
    summary = "Publishes the detection to an SNS topic."
    supports_resolve = True
    fields = [
        Field("topic_arn", "string", required=True,
              help="ARN of the topic, for example arn:aws:sns:us-east-1:111122223333:alerts."),
        Field("access_key_id", "string", required=True, help="Access key ID."),
        Field("secret_access_key", "secret", required=True, secret=True,
              help="Secret access key of a principal allowed to call sns:Publish."),
        Field("session_token", "secret", secret=True,
              help="Session token, when the keys are temporary."),
        Field("message_format", "enum", default="json", choices=["json", "text"],
              help="json sends the detection record; text sends a readable summary."),
        Field("endpoint_url", "url",
              help="SNS endpoint. Default: the regional endpoint taken from the topic ARN."),
    ]

    def example_config(self) -> Dict[str, Any]:
        return {"topic_arn": "arn:aws:sns:us-east-1:111122223333:trailgrep-alerts",
                "access_key_id": "AKIDEXAMPLE",
                "secret_access_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        if not _TOPIC_ARN.match(config["topic_arn"]):
            raise SinkConfigError("topic_arn is not an SNS topic ARN", "topic_arn")
        if any(char.isspace() for char in config["access_key_id"]):
            raise SinkConfigError("access_key_id must not contain spaces", "access_key_id")

    @staticmethod
    def region_of(config: Dict[str, Any]) -> Tuple[str, str]:
        match = _TOPIC_ARN.match(config["topic_arn"])
        partition, region = match.group(1), match.group(2)  # type: ignore
        suffix = "amazonaws.com.cn" if partition == "aws-cn" else "amazonaws.com"
        return region, "https://sns.%s.%s/" % (region, suffix)

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        _region, endpoint = self.region_of(config)
        url = config.get("endpoint_url") or endpoint
        if config.get("message_format") == "text":
            lines = [rendered.title, "", rendered.rich.truncated(20000).to_plain(), ""]
            lines.extend("%s: %s" % (item["label"], item["value"]) for item in rendered.fields)
            for label, link in [(kinds.link_noun(detection, rendered.link), rendered.link),
                                ("Runbook", rendered.runbook)] \
                    + [(item["label"], item["url"]) for item in rendered.actions]:
                if link:
                    lines.append("%s: %s" % (label, link))
            message = "\n".join(lines).strip()
        else:
            message = compact_json(machine_payload(detection, rendered)).decode("utf-8")
        if len(message.encode("utf-8")) > 250000:  # SNS accepts at most 256 KB
            trimmed = dict(machine_payload(detection, rendered), samples=[], truncated=True)
            trimmed.pop("detections", None)
            message = compact_json(trimmed).decode("utf-8")
        subject = escape.one_line(rendered.title).encode("ascii", "replace").decode("ascii")
        pairs = [
            ("Action", "Publish"),
            ("Version", "2010-03-31"),
            ("TopicArn", config["topic_arn"]),
            ("Subject", clip(subject, 100) or "Trailgrep alert"),
            ("Message", message),
        ]
        attributes = [("event", event_name(detection, rendered)), ("severity", rendered.severity),
                      ("rule_id", str(detection.get("rule_id") or ""))]
        if rendered.kind == kinds.REPORT:
            attributes = attributes[:1]          # a report has no severity and no rule
        elif rendered.kind in (kinds.PLAYBOOK, kinds.CASE):
            attributes = attributes[:2]          # a playbook or case message has no rule
        index = 0
        for name, value in attributes:
            if not value:
                continue
            index += 1
            prefix = "MessageAttributes.entry.%d." % index
            pairs.extend([(prefix + "Name", name), (prefix + "Value.DataType", "String"),
                          (prefix + "Value.StringValue", clip(value, 256, ""))])
        if config["topic_arn"].endswith(".fifo"):
            unique = "%s/%s" % (detection.get("detection_id") or "", rendered.action)
            pairs.append(("MessageGroupId", clip(str(detection.get("rule_id") or "trailgrep"),
                                                 128, "")))
            pairs.append(("MessageDeduplicationId",
                          hashlib.sha256(unique.encode("utf-8")).hexdigest()))
        return Request(method="POST", url=url, body=form_encode(pairs), headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "User-Agent": USER_AGENT})

    def sign(self, request: Request, config: Dict[str, Any], now: float) -> Request:
        """Add `X-Amz-Date` and the SigV4 `Authorization` header for the time `now`."""
        region, _endpoint = self.region_of(config)
        amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
        parts = urlsplit(request.url)
        host = parts.hostname or ""
        if parts.port and parts.port not in (80, 443):
            host = "%s:%d" % (host, parts.port)
        signed = {"content-type": request.headers["Content-Type"], "host": host,
                  "x-amz-date": amz_date}
        headers = dict(request.headers)
        headers["X-Amz-Date"] = amz_date
        if config.get("session_token"):
            signed["x-amz-security-token"] = config["session_token"]
            headers["X-Amz-Security-Token"] = config["session_token"]
        headers["Authorization"] = sigv4_authorization(
            request.method, request.url, signed, request.body, config["access_key_id"],
            config["secret_access_key"], region, "sns", amz_date)
        return Request(method=request.method, url=request.url, headers=headers,
                       body=request.body, kind=request.kind, timeout=request.timeout,
                       meta=request.meta)

    def interpret(self, response: Response) -> Outcome:
        outcome = SinkType.interpret(self, response)
        if outcome.ok or outcome.retryable:
            return outcome
        # AWS query APIs report throttling with a 400 and an error code in the XML body.
        code = _error_code(response.text)
        if code in _THROTTLE:
            return Outcome(False, True, "SNS error: %s" % code)
        return Outcome(False, False, "SNS error: %s" % code if code else outcome.error)


def _error_code(body: str) -> Optional[str]:
    match = re.search(r"<Code>([A-Za-z0-9.]{1,80})</Code>", body or "")
    return match.group(1) if match else None


register(SnsSink())
