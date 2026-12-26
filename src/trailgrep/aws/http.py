"""HTTP plumbing for the cloud clients: a request, a response and the default transport.

A transport is any callable that takes a `Request` and returns a `Response`, the same
pattern as `trailgrep.collect.transport`. The difference is that a response here can carry
an open stream instead of a body held in memory, so a large object is never read whole.
Tests pass a fake transport; no test opens a connection.
"""

from __future__ import annotations

import io
import socket
import urllib.error
import urllib.request
from typing import Any, BinaryIO, Callable, Dict, Optional, Union

# Upper bound on a response that is read into memory (XML and JSON replies, never objects).
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024

Body = Union[bytes, BinaryIO, None]


class TransportError(Exception):
    """No HTTP response arrived: DNS, connection, TLS or timeout failure.

    The message names the host and the cause, never a query string or a header.
    """


class Request(object):
    """One HTTP request.

    body: bytes, or a seekable binary stream together with `content_length`.
    """

    def __init__(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                 body: Body = None, timeout: float = 60.0,
                 content_length: Optional[int] = None):
        self.method = method
        self.url = url
        self.headers = dict(headers or {})
        self.body = body
        self.timeout = timeout
        self.content_length = content_length

    def __repr__(self) -> str:
        # Headers hold signatures and tokens, and the query can hold a presigned
        # signature, so neither is shown.
        return "Request(%s %s)" % (self.method, strip_query(self.url))


class Response(object):
    """One HTTP response. Header names are lower-case.

    Give either `body` (bytes) or `stream` (an open binary stream). `read()` returns the
    whole body; `stream` reads it piece by piece.
    """

    def __init__(self, status: int, headers: Optional[Dict[str, str]] = None,
                 body: bytes = b"", stream: Optional[BinaryIO] = None):
        self.status = status
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self._body: Optional[bytes] = None if stream is not None else body
        self._stream = stream

    def __repr__(self) -> str:
        return "Response(%d)" % (self.status,)

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """A header value by case-insensitive name."""
        return self.headers.get(name.lower(), default)

    @property
    def stream(self) -> BinaryIO:
        """The body as a binary stream."""
        if self._stream is None:
            self._stream = io.BytesIO(self._body or b"")
        return self._stream

    def read(self, limit: int = MAX_DOCUMENT_BYTES) -> bytes:
        """The whole body, read once and then remembered. Closes the stream."""
        if self._body is None:
            try:
                data = self.stream.read(limit + 1)
            finally:
                self.close()
            if len(data) > limit:
                raise TransportError("response body is larger than %d bytes" % (limit,))
            self._body = data
        return self._body

    def close(self) -> None:
        """Release the connection. Safe to call twice."""
        if self._stream is not None:
            try:
                self._stream.close()
            except OSError:
                pass


Transport = Callable[[Request], Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, so a signed request is never replayed against another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
# Metadata endpoints are link-local; a proxy from the environment must not be used.
_DIRECT_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def _lower(headers: Any) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers.items() if headers else [])}


def _send(opener: Any, request: Request) -> Response:
    headers = dict(request.headers)
    data: Any = request.body
    if data is not None and not isinstance(data, (bytes, bytearray)):
        if request.content_length is None:
            raise TransportError("a stream body needs content_length")
        headers["Content-Length"] = str(request.content_length)
    outgoing = urllib.request.Request(request.url, data=data, headers=headers,
                                      method=request.method)
    try:
        response = opener.open(outgoing, timeout=request.timeout)
        return Response(response.status, _lower(response.headers), stream=response)
    except urllib.error.HTTPError as err:
        # An error status still has headers and a body the caller wants to read.
        return Response(err.code, _lower(err.headers), stream=err)
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise TransportError("%s %s failed: %s" % (
            request.method, strip_query(request.url), reason))


def urllib_transport(request: Request) -> Response:
    """Send a request with urllib. Error statuses come back as a `Response`.

    Redirects are not followed. Raises TransportError when no response arrives.
    """
    return _send(_OPENER, request)


def direct_transport(request: Request) -> Response:
    """Like `urllib_transport`, but ignores proxy settings. For metadata endpoints."""
    return _send(_DIRECT_OPENER, request)


def strip_query(url: str) -> str:
    """The URL without its query string, for log and error messages."""
    return url.split("?", 1)[0]


__all__ = ["MAX_DOCUMENT_BYTES", "Request", "Response", "Transport", "TransportError",
           "direct_transport", "strip_query", "urllib_transport"]
