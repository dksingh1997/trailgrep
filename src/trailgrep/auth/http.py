"""The HTTP request and response shapes used by injected transports.

A transport is any callable that takes an `HttpRequest` and returns an object with
`status` (int) and `body` (bytes or text). The attribute names match
`trailgrep.collect.transport`, so `trailgrep.collect.transport.urllib_transport` can be passed
as the real transport, and tests pass a fake.
"""

import json
from typing import Any, Callable, Dict, Optional

MAX_RESPONSE_BYTES = 1024 * 1024


class HttpRequest:
    __slots__ = ("method", "url", "headers", "body", "timeout", "stream_seconds")

    def __init__(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                 body: Optional[bytes] = None, timeout: float = 10.0):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.body = body
        self.timeout = timeout
        self.stream_seconds = None


class HttpResponse:
    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, body: Any = b"", headers: Optional[Dict[str, str]] = None):
        self.status = status
        self.headers = headers or {}
        self.body = body


Transport = Callable[[HttpRequest], Any]


def response_json(response: Any) -> Any:
    """The response body parsed as JSON. Raises ValueError when it is not JSON or is
    larger than 1 MB."""
    body = getattr(response, "body", b"")
    if isinstance(body, str):
        body = body.encode("utf-8")
    if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("response body is missing or too large")
    return json.loads(bytes(body).decode("utf-8"))
