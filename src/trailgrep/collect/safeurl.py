"""Checked outbound HTTP for collectors and threat-intelligence feeds.

A collector's base URL (GitHub Enterprise, GitLab self-managed, a console host) and a
feed's URL are typed in by a user of the API, and Trailgrep then connects to them from
inside your network. Without checks that user could point one at a cloud metadata
service or an internal admin page and read the answer in a test result or an error.

The rules are those of `trailgrep.sinks.urlcheck`, which this module calls:

- https only, unless the connection or feed sets `allow_http`;
- no user name or password in the URL;
- no loopback, link-local, private, carrier-grade NAT, multicast or reserved address,
  and no local name (`localhost`, `*.internal`, a name without a dot), unless the
  connection or feed sets `allow_private`;
- never a cloud metadata address, whatever is set;
- the host is checked as written and again after it is resolved, every address the
  name resolves to must pass, and the connection is then made to the address that was
  checked, so DNS cannot give a different answer between the check and the connect.

    scheme, host, port, address = plan(url)        # raises Refused
    reply = send(scheme, host, port, address, "GET", url)

When the environment sets an outbound proxy for the URL, the proxy makes the
connection and resolves the name, so the address cannot be pinned: `plan` then
returns None for the address after checking the name as written and what it resolves
to here (a name only the proxy can resolve is let through), and the caller sends the
request through the proxy. In that setup the proxy's own rules decide what is reachable.

Tests pass a `resolver` (`(host, port) -> [addresses]`) and a `connection_factory`
(`(scheme, host, port, address, timeout) -> connection`), so nothing here needs a
network to be tested.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from trailgrep.sinks.errors import UrlNotAllowed
from trailgrep.sinks.urlcheck import check_url, literal_ip, resolve_checked

Resolver = Callable[[str, int], List[str]]
Proxies = Callable[[str, str], Optional[str]]

USER_AGENT = "trailgrep-collect/1"
MAX_BODY_BYTES = 256 * 1024 * 1024
_OWNERS = {"connection": "in the connection's settings", "feed": "on the feed"}


class Refused(Exception):
    """The URL may not be reached. The message never repeats the URL."""


class Unresolved(Refused):
    """The host name does not resolve. A DNS failure, which may pass, not a refusal."""


class Reply(object):
    """What came back: `status`, `headers` (names in lower case) and `body`."""

    def __init__(self, status: int, headers: Dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


def _reword(err: UrlNotAllowed, owner: str) -> Refused:
    """The sink owner's message, said about a connection or a feed."""
    text = str(err)
    place = _OWNERS.get(owner, _OWNERS["connection"])
    text = text.replace("on the sink", place).replace(
        "which a sink may never reach", "which Trailgrep never connects to")
    kind = Unresolved if "does not resolve" in text else Refused
    return kind(text[:1].upper() + text[1:] + ".")


def check(url: str, allow_private: bool = False, allow_http: bool = False,
          owner: str = "connection") -> Tuple[str, str, int]:
    """Check a URL as written, without resolving it. Returns (scheme, host, port)."""
    try:
        return check_url(url, allow_private=allow_private, allow_http=allow_http, what="URL")
    except UrlNotAllowed as err:
        raise _reword(err, owner)


def environment_proxy(scheme: str, host: str) -> Optional[str]:
    """The proxy the environment sets for this scheme and host, or None."""
    try:
        found = urllib.request.getproxies().get(scheme)
        if found and not urllib.request.proxy_bypass(host):
            return str(found)
    except Exception:  # noqa: BLE001 - a broken proxy setting means no proxy
        return None
    return None


def plan(url: str, allow_private: bool = False, allow_http: bool = False,
         owner: str = "connection", resolver: Optional[Resolver] = None,
         proxies: Optional[Proxies] = None) -> Tuple[str, str, int, Optional[str]]:
    """Check a URL and return `(scheme, host, port, address to connect to)`.

    The address is None when the environment's proxy makes the connection (see the
    module text). Raises Refused.
    """
    scheme, host, port = check(url, allow_private, allow_http, owner)
    proxied = (proxies or environment_proxy)(scheme, host) is not None
    try:
        address = resolve_checked(host, port, allow_private, resolver, what="URL")
    except UrlNotAllowed as err:
        if proxied and "does not resolve" in str(err) and literal_ip(host) is None:
            return scheme, host, port, None
        raise _reword(err, owner)
    return scheme, host, port, (None if proxied else address)


# -- the connection ----------------------------------------------------------------------

_TLS = None  # type: Optional[ssl.SSLContext]


def _tls() -> ssl.SSLContext:
    global _TLS
    if _TLS is None:
        _TLS = ssl.create_default_context()
    return _TLS


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a fixed address while sending the original Host header."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        http.client.HTTPConnection.__init__(self, host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """As above, with the certificate checked against the original host name."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        http.client.HTTPSConnection.__init__(self, host, port, timeout=timeout, context=_tls())
        self._address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = _tls().wrap_socket(raw, server_hostname=self.host)


def open_connection(scheme: str, host: str, port: int, address: str, timeout: float) -> Any:
    """The real connection: to `address`, speaking to `host`."""
    if scheme == "https":
        return _PinnedHTTPSConnection(host, port, address, timeout)
    return _PinnedHTTPConnection(host, port, address, timeout)


def _read_stream(answer: Any, seconds: float, limit: int) -> bytes:
    """Read complete lines from an endless response until the time is up."""
    deadline = time.monotonic() + seconds
    lines = []
    size = 0
    try:
        while time.monotonic() < deadline and size < limit:
            line = answer.readline()
            if not line:
                break
            lines.append(line)
            size += len(line)
    except (socket.timeout, TimeoutError):
        pass  # a quiet stream is normal; keep what was read
    return b"".join(lines)


def why(err: BaseException) -> str:
    """A short reason for a failed request, without the URL or anything that was sent."""
    if isinstance(err, (socket.timeout, TimeoutError)):
        return "timed out"
    if isinstance(err, ssl.SSLCertVerificationError):
        return "the server's certificate could not be verified (%s)" % (
            getattr(err, "verify_message", "") or "not trusted",)
    reason = getattr(err, "strerror", None) or getattr(err, "reason", None) or ""
    name = type(err).__name__
    return "%s: %s" % (name, reason) if reason else name


def send(scheme: str, host: str, port: int, address: str, method: str, url: str,
         headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None,
         timeout: float = 30.0, max_bytes: int = MAX_BODY_BYTES,
         stream_seconds: Optional[float] = None,
         connection_factory: Optional[Callable[..., Any]] = None) -> Reply:
    """Send one request to the checked `address` and return the reply, whatever its
    status. Redirects are not followed. Raises OSError or `http.client.HTTPException`
    when no reply arrives. The body is cut at `max_bytes + 1`, so the caller can tell
    an answer that is too long."""
    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    outgoing = {str(name): str(value) for name, value in (headers or {}).items()}
    present = {name.lower() for name in outgoing}
    if "user-agent" not in present:
        outgoing["User-Agent"] = USER_AGENT
    if body is not None and "content-type" not in present:
        outgoing["Content-Type"] = "application/x-www-form-urlencoded"  # as urllib does
    if "connection" not in present:
        outgoing["Connection"] = "close"
    connection = (connection_factory or open_connection)(scheme, host, port, address, timeout)
    try:
        connection.request(method, target, body=body, headers=outgoing)
        answer = connection.getresponse()
        if stream_seconds is not None:
            data = _read_stream(answer, stream_seconds, max_bytes)
        else:
            data = answer.read(max_bytes + 1)
        found = {}  # type: Dict[str, str]
        for name, value in answer.getheaders():
            key = str(name).lower()
            found[key] = "%s, %s" % (found[key], value) if key in found else str(value)
        return Reply(int(answer.status), found, data or b"")
    finally:
        try:
            connection.close()
        except Exception:  # noqa: BLE001 - nothing to do about a failed close
            pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects, so the caller can check where each one leads."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_PROXY_OPENER = None  # type: Any


def send_through_proxy(method: str, url: str, headers: Optional[Dict[str, str]] = None,
                       body: Optional[bytes] = None, timeout: float = 30.0,
                       max_bytes: int = MAX_BODY_BYTES) -> Reply:
    """Send one request with urllib, which uses the environment's proxy. For a URL that
    `plan` answered None for. Redirects are not followed; an error status is a reply.
    Raises OSError when no reply arrives."""
    global _PROXY_OPENER
    if _PROXY_OPENER is None:
        _PROXY_OPENER = urllib.request.build_opener(_NoRedirect)
    outgoing = urllib.request.Request(url, data=body, headers=dict(headers or {}),
                                      method=method)

    def lowered(found: Any) -> Dict[str, str]:
        return {str(name).lower(): str(value)
                for name, value in (found.items() if found else [])}
    try:
        with _PROXY_OPENER.open(outgoing, timeout=timeout) as answer:
            return Reply(int(answer.status), lowered(answer.headers),
                         answer.read(max_bytes + 1))
    except urllib.error.HTTPError as err:
        try:
            data = err.read(1024 * 1024)
        except (OSError, ValueError, AttributeError):
            data = b""  # an error response without a readable body
        return Reply(int(err.code), lowered(err.headers), data)


__all__ = ["MAX_BODY_BYTES", "Refused", "Reply", "USER_AGENT", "Unresolved", "check",
           "environment_proxy", "open_connection", "plan", "send", "send_through_proxy",
           "why"]
