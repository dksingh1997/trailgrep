"""Tables that are fetched from an HTTPS URL on a schedule.

A table's metadata may carry

    "refresh": {"url": "https://example.com/assets.csv", "every": "24h", "format": "csv"}

`every` is `<n>m`, `<n>h` or `<n>d`, at least 5 minutes. `format` is `csv`, `jsonl`, `json`
or one of the cloud range formats of `trailgrep.lookups.cloud_ranges`; when left out the body
is recognised by its content type and first character.

The service never opens a connection itself. It calls a transport: any callable that
takes a `Request` and returns an object with `status`, `headers` and `body`. Tests pass a
fake; `default_transport()` is the real one (standard library, redirects not followed).

Only `https://` URLs are fetched, and not from a private, loopback or link-local
address, a cloud metadata service or a local name. That is checked twice:

- `check_url(url)` looks at the URL as written, when the table is saved and again
  before every fetch. An address may be spelled any way the C library reads
  (`127.1`, `2130706433`, `0x7f.0.0.1`, an IPv4 address inside an IPv6 one).
- The default transport resolves the host name right before it connects, refuses the
  fetch when any address the name has is one of the above, and connects to the address
  it checked, not to the name again. A name that answered with a public address when
  the table was saved and with `169.254.169.254` later is therefore refused, and DNS
  cannot change its answer between the check and the connection. The TLS certificate
  is still verified against the name.

`check_url(url, resolver=...)` does the second check on request, for a caller that
wants the answer before fetching. Request headers cannot be set, because the lookup
table metadata is not a place to keep a secret; a table behind a login is uploaded
through the API instead.
"""

import http.client
import re
import socket
import ssl
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from trailgrep.enrich.cidr import is_reserved, parse_ip
from trailgrep.sinks import urlcheck
from trailgrep.sinks.errors import UrlNotAllowed

from .cloud_ranges import FORMATS as CLOUD_FORMATS
from .errors import LookupsError
from .formats import FORMATS as BODY_FORMATS

MIN_EVERY_SECONDS = 300
DEFAULT_EVERY = "24h"
TIMEOUT_SECONDS = 120.0
#: The most the default transport reads of one answer. Above the largest table
#: (`trailgrep.lookups.formats.MAX_BYTES`), so that the size check, not a cut, refuses it.
MAX_FETCH_BYTES = 256 * 1024 * 1024
#: `resolver(host, port)` returns every address of a host name, as text.
Resolver = Callable[[str, int], List[str]]
_EVERY = re.compile(r"^([1-9][0-9]{0,5})([mhd])$")
_UNIT = {"m": 60, "h": 3600, "d": 86400}
_LOCAL_NAMES = ("localhost", "localhost.localdomain")
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal")
CONFIG_KEYS = ("url", "every", "format")
STATE_KEYS = ("last_run_at", "last_status", "last_error", "next_run_at", "etag")


class Request(object):
    """One HTTP request for a transport: `method`, `url`, `headers`, `body`, `timeout`."""

    def __init__(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                 body: Optional[bytes] = None, timeout: float = TIMEOUT_SECONDS) -> None:
        self.method = method
        self.url = url
        self.headers = dict(headers or {})
        self.body = body
        self.timeout = timeout

    def __repr__(self) -> str:
        return "Request(%s %s)" % (self.method, self.url)


class Response(object):
    """One HTTP response: `status`, `headers` (names in lower case) and `body` (bytes)."""

    def __init__(self, status: int, body: bytes = b"",
                 headers: Optional[Dict[str, str]] = None) -> None:
        self.status = int(status)
        self.body = body
        self.headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}


Transport = Callable[[Request], Any]


class _PinnedConnection(http.client.HTTPSConnection):
    """An HTTPS connection to one address that was checked, with the certificate
    verified against the host name of the URL."""

    def __init__(self, host: str, port: int, address: str, timeout: float,
                 context: ssl.SSLContext) -> None:
        http.client.HTTPSConnection.__init__(self, host, port, timeout=timeout,
                                             context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)


def _connect(host: str, port: int, address: str, timeout: float) -> Any:
    return _PinnedConnection(host, port, address, timeout, ssl.create_default_context())


def checked_address(url: str, resolver: Optional[Resolver] = None) -> str:
    """The address to connect to for `url`: the host is resolved and every address it
    has must be public. Raises LookupsError (400) otherwise, also when the name does not
    resolve. The caller connects to the address returned, not to the name."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port or 443
    except ValueError:
        raise LookupsError.invalid("The refresh URL has a port that is not a number.",
                                   field="refresh.url")
    try:
        return urlcheck.resolve_checked(host, port, False, resolver, "refresh URL")
    except UrlNotAllowed as err:
        text = str(getattr(err, "message", None) or err)
        if "does not resolve" in text or "not an address" in text:
            raise LookupsError.invalid(
                "The host of the refresh URL (%s) does not resolve to an address." % host,
                field="refresh.url")
        raise _local(host, resolved=True)


def default_transport(resolver: Optional[Resolver] = None,
                      connect: Optional[Callable[..., Any]] = None,
                      max_bytes: int = MAX_FETCH_BYTES) -> Transport:
    """The transport that talks to the network, with the standard library.

    Right before connecting it resolves the host, refuses a private, loopback,
    link-local or metadata address, and connects to the address it checked. Redirects
    are not followed: a 3xx comes back as it is and the fetch fails. `resolver` and
    `connect(host, port, address, timeout)` are for tests.
    """
    opener = connect or _connect

    def send(request: Request) -> Response:
        url = check_url(request.url)
        address = checked_address(url, resolver)
        parts = urllib.parse.urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        connection = opener(parts.hostname, parts.port or 443, address, request.timeout)
        try:
            connection.request(request.method, target, body=request.body,
                               headers=dict(request.headers))
            answer = connection.getresponse()
            body = answer.read(max_bytes + 1)
            return Response(answer.status, body, dict(answer.getheaders()))
        except (OSError, http.client.HTTPException) as err:
            reason = getattr(err, "strerror", None) or getattr(err, "reason", None) or ""
            raise LookupsError(502, "refresh_failed",
                               "The table could not be fetched from %s: %s%s."
                               % (url.split("?", 1)[0], type(err).__name__,
                                  ": %s" % reason if reason else ""))
        finally:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass

    return send


def every_seconds(every: Any) -> int:
    match = _EVERY.match(every) if isinstance(every, str) else None
    seconds = int(match.group(1)) * _UNIT[match.group(2)] if match else 0
    if seconds < MIN_EVERY_SECONDS:
        raise LookupsError.invalid(
            "The refresh schedule `every` is a number and a unit, such as 30m, 6h or 1d, and "
            "at least 5m. %r is not." % (every,), field="refresh.every")
    return seconds


def _local(host: str, resolved: bool = False) -> LookupsError:
    return LookupsError.invalid(
        "The refresh URL %s a private or local address (%s). Use a public https:// address."
        % ("resolves to" if resolved else "points at", host), field="refresh.url")


def check_url(url: Any, resolver: Optional[Resolver] = None) -> str:
    """Refuse a URL the service must not fetch. Returns the URL.

    Without `resolver` the URL is judged as written: no lookup is made, so a table can
    be saved while its host is unreachable. With one (`urlcheck.system_resolver` for
    the real thing) the host is resolved as well and every address it has must be
    public. The default transport does that itself at connect time.
    """
    if not isinstance(url, str) or not url.strip():
        raise LookupsError.invalid("A refresh needs a url that starts with https://.",
                                   field="refresh.url")
    url = url.strip()
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() != "https" or not host:
        raise LookupsError.invalid("Only https:// URLs are fetched for a lookup table. %r is "
                                   "not one." % (url,), field="refresh.url")
    if parts.username or parts.password:
        raise LookupsError.invalid("Do not put a user name or password in the refresh URL; "
                                   "it would be stored in plain text.", field="refresh.url")
    address = parse_ip(host)
    local = host in _LOCAL_NAMES or host.endswith(_LOCAL_SUFFIXES)
    if address is not None and is_reserved(address[0], address[1], documentation=False):
        local = True
    if not local:
        # The spellings `parse_ip` does not read (`127.1`, `0x7f.0.0.1`, an IPv4 address
        # inside an IPv6 one), the metadata services and names without a dot.
        try:
            urlcheck.check_host(host, False, "refresh URL")
        except UrlNotAllowed:
            local = True
    if local:
        raise _local(host)
    if resolver is not None:
        checked_address(url, resolver)
    return url


def check_config(value: Any) -> Optional[Dict[str, Any]]:
    """Validate the `refresh` object a caller sent. None or `{}` switches refresh off."""
    if value is None or value == {} or value is False:
        return None
    if not isinstance(value, dict):
        raise LookupsError.invalid("`refresh` must be an object with url and every.",
                                   field="refresh")
    unknown = [key for key in value if key not in CONFIG_KEYS + STATE_KEYS]
    if unknown:
        raise LookupsError.invalid("`refresh` has no option %s. Its options are url, every "
                                   "and format." % ", ".join(sorted(unknown)), field="refresh")
    config = {"url": check_url(value.get("url")),
              "every": value.get("every") or DEFAULT_EVERY}  # type: Dict[str, Any]
    every_seconds(config["every"])
    chosen = value.get("format")
    if chosen:
        if chosen not in BODY_FORMATS + CLOUD_FORMATS:
            raise LookupsError.invalid(
                "The refresh format must be one of: %s." % ", ".join(BODY_FORMATS + CLOUD_FORMATS),
                field="refresh.format")
        config["format"] = chosen
    return config
