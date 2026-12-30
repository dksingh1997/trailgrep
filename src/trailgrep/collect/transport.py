"""HTTP plumbing for collectors: a request, a response and the default transport.

A transport is any callable that takes a `Request` and returns a `Response`. Collectors
never open connections themselves, so tests pass a fake transport and no test touches
the network. The default, `checked_transport`, uses only the standard library: it
resolves the host, refuses private, local and cloud metadata addresses unless the
connection allows them, and connects to the address it checked (`safeurl.py`).
`urllib_transport` is the plain one without those checks, for callers whose URL does
not come from a user of the API.
"""

from __future__ import annotations

import http.client
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from trailgrep.core import jsondepth, jsonnumber

from . import safeurl
from .errors import TransportError, UrlRefused

# Upper bound on a response body, so a misbehaving endpoint cannot exhaust memory.
MAX_BODY_BYTES = 256 * 1024 * 1024


@dataclass
class Request:
    """One HTTP request.

    stream_seconds: set for an endpoint that never ends its response (an event stream).
        The transport then reads lines for at most this long and returns what arrived.
    allow_private, allow_http: what the connection's settings permit: an address on a
        private network, and plain http. `Collector.send` sets both from the config.
    """

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    timeout: float = 30.0
    stream_seconds: Optional[float] = None
    allow_private: bool = False
    allow_http: bool = False


@dataclass
class Response:
    """One HTTP response. Header names are lower-case."""

    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> Optional[str]:
        """A header value by case-insensitive name, or None."""
        return self.headers.get(name.lower())

    def text(self) -> str:
        """The body decoded as UTF-8, with undecodable bytes replaced."""
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        """The body parsed as JSON. Raises ValueError when it is not JSON, or is JSON
        nested deeper than `jsondepth.MAX_DEPTH` (or than the decoder goes): a caller
        that answers a body it cannot read answers that one the same way. A reply
        holds events: a whole number beyond the largest float is null in it, as in an
        event that is pushed, and its digits are not read (`jsonnumber.loads`)."""
        try:
            return jsondepth.loads(self.body.decode("utf-8"), None, jsonnumber.loads)
        except RecursionError:
            raise ValueError("the JSON body is nested too deep to read")


Transport = Callable[[Request], Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, so credentials in headers are never sent to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _lower_headers(headers: Any) -> Dict[str, str]:
    return {str(name).lower(): str(value) for name, value in (headers.items() if headers else [])}


def _read_stream(response: Any, seconds: float) -> bytes:
    """Read complete lines from an endless response until the time is up."""
    deadline = time.monotonic() + seconds
    lines = []
    size = 0
    try:
        while time.monotonic() < deadline and size < MAX_BODY_BYTES:
            line = response.readline()
            if not line:
                break
            lines.append(line)
            size += len(line)
    except (socket.timeout, TimeoutError):
        pass  # a quiet stream is normal; keep what was read
    return b"".join(lines)


def urllib_transport(request: Request) -> Response:
    """Send a request with urllib and return the response, whatever its status.

    Error statuses come back as a `Response`, not an exception, so the collector can
    read rate-limit headers. Redirects are not followed. Raises TransportError when no
    response arrives at all.
    """
    outgoing = urllib.request.Request(
        request.url, data=request.body, headers=request.headers, method=request.method)
    try:
        with _OPENER.open(outgoing, timeout=request.timeout) as response:
            if request.stream_seconds is not None:
                body = _read_stream(response, request.stream_seconds)
            else:
                body = response.read(MAX_BODY_BYTES)
            return Response(response.status, _lower_headers(response.headers), body)
    except urllib.error.HTTPError as err:
        try:
            body = err.read(1024 * 1024)
        except (OSError, ValueError, AttributeError):
            body = b""  # an error response without a readable body
        return Response(err.code, _lower_headers(err.headers), body)
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise TransportError(
            "%s %s failed: %s" % (request.method, strip_query(request.url), reason))


def strip_query(url: str) -> str:
    """The URL without its query string, for log and error messages."""
    return url.split("?", 1)[0]


class CheckedTransport(object):
    """Sends a collector's request to an address that passed the checks of `safeurl`.

    resolver: `(host, port) -> [addresses]`; the system resolver when omitted.
    connection_factory: `(scheme, host, port, address, timeout) -> connection`.
    proxies: `(scheme, host) -> proxy URL or None`; the environment's when omitted.
    proxied: the transport used when a proxy makes the connection; `urllib_transport`
        when omitted. Tests replace all four.

    Raises UrlRefused (never retried) for a URL that may not be reached, TransportError
    when no response arrives or the name does not resolve. Error statuses come back as
    a `Response`. Redirects are not followed, so a credential is never sent on to
    another host.
    """

    def __init__(self, resolver: Any = None, connection_factory: Any = None,
                 proxies: Any = None, proxied: Optional[Transport] = None) -> None:
        self.resolver = resolver
        self.connection_factory = connection_factory
        self.proxies = proxies
        self.proxied = proxied

    def __call__(self, request: Request) -> Response:
        try:
            scheme, host, port, address = safeurl.plan(
                request.url, bool(getattr(request, "allow_private", False)),
                bool(getattr(request, "allow_http", False)), "connection",
                self.resolver, self.proxies)
        except safeurl.Unresolved as err:
            # A name that does not resolve is a network failure like any other: the
            # collector tries again, and the check reports it as unreachable.
            raise TransportError("%s %s failed: %s" % (
                request.method, strip_query(request.url), str(err).rstrip(".")))
        except safeurl.Refused as err:
            raise UrlRefused(str(err))
        if address is None:
            return (self.proxied or urllib_transport)(request)
        try:
            reply = safeurl.send(scheme, host, port, address, request.method, request.url,
                                 request.headers, request.body, request.timeout,
                                 MAX_BODY_BYTES, request.stream_seconds,
                                 self.connection_factory)
        except (OSError, http.client.HTTPException) as err:
            raise TransportError("%s %s failed: %s" % (
                request.method, strip_query(request.url), safeurl.why(err)))
        return Response(reply.status, reply.headers, reply.body[:MAX_BODY_BYTES])


#: The default transport of collectors.
checked_transport = CheckedTransport()
