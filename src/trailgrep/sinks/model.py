"""Shared data shapes: requests, responses, config fields, severities, the sample detection."""

import dataclasses
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_LABEL = {"info": "Info", "low": "Low", "medium": "Medium", "high": "High",
                  "critical": "Critical"}
# One colour per severity, used by every sink that can show one.
SEVERITY_COLOR = {"info": "#5B6B7B", "low": "#2F80ED", "medium": "#E2A400", "high": "#E8590C",
                  "critical": "#C92A2A"}


def severity_rank(severity: Any) -> int:
    """0 for info up to 4 for critical. An unknown severity ranks as info."""
    text = str(severity or "").strip().lower()
    return SEVERITIES.index(text) if text in SEVERITIES else 0


def normal_severity(severity: Any) -> str:
    return SEVERITIES[severity_rank(severity)]


def as_dict(value: Any) -> Dict[str, Any]:
    """A detection, rule or sink as a plain dict, whatever class the caller uses."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if hasattr(value, "__dict__"):
        return {key: item for key, item in vars(value).items() if not key.startswith("_")}
    raise TypeError("expected a dict or an object with to_dict(), got %s" % type(value).__name__)


def normal_detection(detection: Any) -> Dict[str, Any]:
    """A copy of a detection whose standard keys have the types the sinks rely on.

    A well-formed record comes back unchanged. A wrongly typed value is replaced by an
    empty one instead of raising, because an alert with one odd field must still go out.
    """
    record = dict(as_dict(detection))
    tags = record.get("tags")
    if isinstance(tags, str):
        record["tags"] = [tags]
    elif isinstance(tags, (list, tuple)):
        record["tags"] = [str(tag) for tag in tags
                          if isinstance(tag, (str, int, float)) and not isinstance(tag, bool)]
    elif "tags" in record:
        record["tags"] = []
    if "group" in record and not isinstance(record["group"], dict):
        record["group"] = {}
    for key in ("samples", "rows", "fields", "alerts", "detections"):
        if key in record:
            value = record[key]
            record[key] = [item for item in value if isinstance(item, dict)] \
                if isinstance(value, (list, tuple)) else []
    if "count" in record:
        count = record["count"]
        if isinstance(count, bool) or not isinstance(count, (int, float)):
            try:
                record["count"] = int(str(count).strip())
            except ValueError:
                del record["count"]
    for key in ("title", "detection_id", "rule_id", "rule_name", "status", "description"):
        if key in record and not isinstance(record[key], str):
            value = record[key]
            record[key] = "" if value is None or isinstance(value, (list, dict)) else str(value)
    return record


@dataclass
class Request(object):
    """One outbound message, fully built and not yet sent.

    kind is "http", "smtp", "socket" or "objstore"; the transport dispatches on it.
    `meta` carries what a non-HTTP transport needs (recipients, framing) and is never
    logged.
    """

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    kind: str = "http"
    timeout: float = 10.0
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def __repr__(self) -> str:
        # A request can carry credentials in its URL, headers, body and meta, so the
        # text form names only its shape. It is safe in a traceback or a log line.
        scheme = self.url.split("://", 1)[0] if "://" in self.url else ""
        return "Request(method=%r, kind=%r, scheme=%r, headers=%r, body=<%d bytes>)" % (
            self.method, self.kind, scheme, sorted(self.headers), len(self.body))


@dataclass
class Response(object):
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> Optional[str]:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace") if isinstance(self.body, bytes) \
            else str(self.body)


@dataclass
class Outcome(object):
    """What a response means: delivered, worth retrying, or a permanent failure."""

    ok: bool
    retryable: bool = False
    error: Optional[str] = None


@dataclass
class Field(object):
    """One setting of a sink type, as the UI needs it to draw a form."""

    name: str
    type: str = "string"  # string | text | url | secret | integer | boolean | enum | map | list
    required: bool = False
    secret: bool = False
    help: str = ""
    default: Any = None
    choices: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {"name": self.name, "type": self.type, "required": self.required,
               "secret": self.secret, "help": self.help}  # type: Dict[str, Any]
        if self.default is not None:
            out["default"] = self.default
        if self.choices:
            out["choices"] = list(self.choices)
        return out


def compact_json(value: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8")


def sample_detection() -> Dict[str, Any]:
    """A fixed, synthetic detection used by previews, tests and docs."""
    return {
        "_time": "2026-12-20T10:05:00.000Z",
        "_type": "trailgrep:detection",
        "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "rule_id": "aws.iam.access-key-created-for-another-user",
        "rule_name": "IAM access key created for another user",
        "severity": "high",
        "status": "active",
        "tags": ["attack.persistence", "attack.t1098.001"],
        "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
        "window_start": "2026-12-20T10:00:00.000Z",
        "window_end": "2026-12-20T10:05:00.000Z",
        "count": 1,
        "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
        "fields": [{"label": "Source IP", "value": "198.51.100.7"}],
        "samples": [{
            "_time": "2026-12-20T10:01:00.000Z",
            "_type": "aws:cloudtrail",
            "eventName": "CreateAccessKey",
            "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"},
            "requestParameters": {"userName": "deploy-bot"},
            "sourceIPAddress": "198.51.100.7",
        }],
        "mode": "stream",
        "latency_ms": 840,
    }


def sample_rule() -> Dict[str, Any]:
    """The rule that produced `sample_detection()`."""
    return {
        "id": "aws.iam.access-key-created-for-another-user",
        "name": "IAM access key created for another user",
        "description": "A principal created an access key for a different IAM user, a common "
                       "persistence step.",
        "severity": "high",
        "window": "5m",
        "tags": ["attack.persistence", "attack.t1098.001"],
        "alert": {
            "title": "Access key created for {{ requestParameters.userName }} by "
                     "{{ userIdentity.arn }}",
            "fields": [{"label": "Source IP", "value": "{{ sourceIPAddress }}"}],
            "runbook": "https://example.com/runbooks/iam-keys",
        },
    }
