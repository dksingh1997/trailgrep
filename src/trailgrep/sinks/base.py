"""The sink type base class and the registry of sink types."""

import fnmatch
import hashlib
import re
from typing import Any, Dict, List, Optional

from .errors import SinkConfigError, UnknownSinkType
from .model import Field, Outcome, Request, Response, as_dict, compact_json
from .redact import collect_secrets
from .urlcheck import check_host, check_url

USER_AGENT = "trailgrep-sinks/1"
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~\-]+$")
_FORBIDDEN_HEADERS = ("host", "content-length", "transfer-encoding", "connection", "upgrade",
                      "te", "trailer", "expect")
RETRYABLE_STATUS = (408, 425, 429)


def clip(text: Any, limit: int, mark: str = "...") -> str:
    """`text` cut to at most `limit` characters, ending in `mark` when something was cut."""
    text = "" if text is None else str(text)
    if len(text) <= limit:
        return text
    if limit <= len(mark):
        return text[:limit]
    return text[: limit - len(mark)] + mark


def check_headers(headers: Any, field: str = "headers") -> Dict[str, str]:
    """Validate a map of custom HTTP headers. Values may not contain line breaks, which
    is what stops a header value from adding a second header."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise SinkConfigError("%s must be a map of header name to value" % field, field)
    out = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME.match(name):
            raise SinkConfigError("%s has a name that is not a valid HTTP header name" % field,
                                  field)
        if name.lower() in _FORBIDDEN_HEADERS:
            raise SinkConfigError("%s may not set the %s header" % (field, name), field)
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise SinkConfigError("the value of header %s must be text" % name, field)
        value = str(value)
        if any(char in value for char in "\r\n\x00"):
            raise SinkConfigError("the value of header %s contains a line break" % name, field)
        out[name] = value
    return out


class SinkType(object):
    """One kind of alert destination.

    Subclasses set `name`, `label`, `fields` and implement `build_request`. Everything
    here is pure: nothing touches the network, so a request can be built and compared in
    a test.
    """

    name = ""
    label = ""
    summary = ""
    kind = "http"               # which transport sends the request
    supports_resolve = False    # can tell the destination an alert is closed
    secret_url = False          # the request URL is itself a credential
    idempotency_header = None   # type: Optional[str]
    payload_field = None        # type: Optional[str]  # config key holding a JSON body template
    default_title = None        # type: Optional[str]
    default_body = None         # type: Optional[str]
    fields = []                 # type: List[Field]

    # ------------------------------------------------------------------- description

    def schema(self) -> Dict[str, Any]:
        """What the UI needs to draw this sink's form."""
        return {"type": self.name, "label": self.label, "summary": self.summary,
                "transport": self.kind, "supports_resolve": self.supports_resolve,
                "fields": [item.to_dict() for item in self.fields]}

    def secret_fields(self) -> List[str]:
        return [item.name for item in self.fields if item.secret]

    def secrets(self, config: Dict[str, Any]) -> List[str]:
        """Every secret value in `config`, for the redactor."""
        return collect_secrets(config, self.secret_fields())

    def example_config(self) -> Dict[str, Any]:
        """A complete, obviously fake config, for previews and docs."""
        raise NotImplementedError

    def public_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """`config` as the API may return it: secret fields are replaced by a marker."""
        from .redact import MASK, Redactor

        hidden = set(self.secret_fields())
        out = {}
        for key, value in (config or {}).items():
            if key in hidden:
                out[key] = MASK if value not in (None, "") else value
            else:
                out[key] = Redactor(()).value(value)
        return out

    # ------------------------------------------------------------------- validation

    def validate(self, config: Any, allow_private: bool = False,
                 allow_http: bool = False) -> Dict[str, Any]:
        """Check `config` and return it with defaults filled in.

        Raises SinkConfigError naming the field. The message never contains a value.
        """
        if not isinstance(config, dict):
            raise SinkConfigError("the config of a %s sink must be an object" % self.name)
        known = {item.name: item for item in self.fields}
        for key in config:
            if key not in known:
                raise SinkConfigError("unknown setting %r for a %s sink (known: %s)"
                                      % (key, self.name, ", ".join(sorted(known))), str(key))
        out = {}  # type: Dict[str, Any]
        for item in self.fields:
            value = config.get(item.name)
            if value is None or value == "" or value == [] or value == {}:
                if item.required:
                    raise SinkConfigError("%s is required for a %s sink" % (item.name, self.name),
                                          item.name)
                if item.default is not None:
                    out[item.name] = item.default
                continue
            out[item.name] = self._check_field(item, value, allow_private, allow_http)
        self.check(out, allow_private, allow_http)
        return out

    def _check_field(self, item: Field, value: Any, allow_private: bool,
                     allow_http: bool) -> Any:
        name = item.name
        if item.type in ("string", "text", "secret", "url", "enum", "host"):
            if not isinstance(value, str):
                raise SinkConfigError("%s must be text" % name, name)
            if item.type != "text" and any(char in value for char in "\r\n\x00"):
                raise SinkConfigError("%s must not contain a line break" % name, name)
            if item.type == "url":
                check_url(value, allow_private, allow_http, what=name)
            elif item.type == "host":
                check_host(value, allow_private, what=name)
            elif item.type == "enum" and value not in (item.choices or []):
                raise SinkConfigError("%s must be one of: %s"
                                      % (name, ", ".join(item.choices or [])), name)
            return value.strip() if item.type in ("url", "host") else value
        if item.type == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise SinkConfigError("%s must be a whole number" % name, name)
            return value
        if item.type == "boolean":
            if not isinstance(value, bool):
                raise SinkConfigError("%s must be true or false" % name, name)
            return value
        if item.type == "map":
            if not isinstance(value, dict):
                raise SinkConfigError("%s must be a map" % name, name)
            return dict(value)
        if item.type == "list":
            if isinstance(value, str):
                value = [part.strip() for part in value.split(",") if part.strip()]
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise SinkConfigError("%s must be a list of text values" % name, name)
            return list(value)
        raise SinkConfigError("%s has an unknown field type" % name, name)

    def check(self, config: Dict[str, Any], allow_private: bool, allow_http: bool) -> None:
        """Extra checks for a subclass. `config` already has defaults filled in."""

    # ------------------------------------------------------------------- requests

    def build_request(self, detection: Dict[str, Any], config: Dict[str, Any],
                      rendered: Any) -> Request:
        """Build the message for one alert. Pure: no clock, no network, no randomness."""
        raise NotImplementedError

    def sign(self, request: Request, config: Dict[str, Any], now: float) -> Request:
        """Add whatever depends on the send time (a signature, a date header).

        The delivery engine calls this once per attempt with the current time, so a
        retry is signed afresh. Pure given `now`. The default changes nothing.
        """
        return request

    def interpret(self, response: Response) -> Outcome:
        """Decide what a response means. The default reads the HTTP status only."""
        status = response.status
        if 200 <= status < 300:
            return Outcome(True)
        if status in RETRYABLE_STATUS or status >= 500:
            return Outcome(False, True, "HTTP %d" % status)
        return Outcome(False, False, "HTTP %d" % status)

    def json_request(self, url: str, payload: Any, headers: Optional[Dict[str, str]] = None,
                     method: str = "POST") -> Request:
        merged = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        merged.update(headers or {})
        return Request(method=method, url=url, headers=merged, body=compact_json(payload))


_REGISTRY = {}  # type: Dict[str, SinkType]


def register(sink_type: SinkType) -> SinkType:
    if not sink_type.name:
        raise ValueError("a sink type needs a name")
    _REGISTRY[sink_type.name] = sink_type
    return sink_type


def get_sink_type(name: Any) -> SinkType:
    """The sink type registered as `name`. Raises UnknownSinkType."""
    found = _REGISTRY.get(str(name or "").strip().lower())
    if found is None:
        raise UnknownSinkType("unknown sink type %r (known: %s)"
                              % (name, ", ".join(sorted(_REGISTRY))), "type")
    return found


def list_sink_types() -> List[SinkType]:
    """Every registered sink type, in name order. `schema()` on each gives the UI form."""
    return [_REGISTRY[name] for name in sorted(_REGISTRY)]


def sink_schemas() -> List[Dict[str, Any]]:
    return [sink_type.schema() for sink_type in list_sink_types()]


def detection_view(detection: Any) -> Dict[str, Any]:
    """The detection as sent to machine destinations: the record, minus internal keys."""
    record = dict(as_dict(detection))
    for key in ("alert", "_sink_state"):
        record.pop(key, None)
    return record


def matches_any(value: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def dedup_key(detection: Any) -> str:
    """The Trailgrep dedup key of a detection: the rule id plus its group value.

    Destinations that group repeats (PagerDuty, Opsgenie) receive this, and a resolve
    sends the same key so it closes the incident the trigger opened.
    """
    record = as_dict(detection)
    explicit = record.get("dedup_key")
    if isinstance(explicit, str) and explicit.strip():
        return clip(explicit.strip(), 255, "")
    rule_id = str(record.get("rule_id") or record.get("detection_id") or "trailgrep")
    group = record.get("group")
    if not group:
        return clip(rule_id, 255, "")
    digest = hashlib.sha256(compact_json(group)).hexdigest()[:16]
    return "%s:%s" % (clip(rule_id, 238, ""), digest)
