"""Transports: how the client's requests reach the API.

A transport is a callable:

    transport(method, path, query, body, headers) -> (status, headers, body bytes)

`method` is an HTTP method, `path` starts with `/` and has no query string, `query` is a
mapping of parameter name to a value or a list of values (or None), `body` is a JSON
value, raw `bytes` for an upload, or None, and `headers` is a mapping. The answer is the
status, the response headers with lower-case names, and the whole body. A response that
sets several cookies has them in one `set-cookie` value, one per line.

Two transports are here. `UrllibTransport` talks to a running server over HTTP.
`LocalTransport` hands the request to an app in this process, so the same client works
on a data directory with no server running. Tests pass their own callable.

A body that ends before it is whole is never returned. The server sends a download such
as an export in pieces and has said what the file holds before the first one; when it
cannot go on, it ends the transfer part way. Both transports raise an `ApiError` with
the code `incomplete_response` then, so half a file is not taken for the file.
"""

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .errors import ApiError

__all__ = ["Transport", "UrllibTransport", "LocalTransport", "encode_query"]

Transport = Callable[[str, str, Optional[Mapping[str, Any]], Any, Mapping[str, str]],
                     Tuple[int, Dict[str, str], bytes]]

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

#: What `ApiError.message` says for a body that broke off: how much arrived, then why
#: (in process) or what to do (over HTTP, where only the server's log has the reason).
INCOMPLETE = "The response ended before it was whole%s, so none of it is kept. %s"
INCOMPLETE_HTTP = ("Run the request again. If an export ends this way again, the server could "
                   "not read every matching event, and its log says why: narrow the time "
                   "range or add a filter.")


def encode_query(query: Optional[Mapping[str, Any]]) -> str:
    """`{"status": ["open", "closed"], "limit": 5, "q": None}` becomes
    `status=open&status=closed&limit=5`.

    None is left out, True and False become `true` and `false`, a list repeats the name.
    """
    pairs: List[Tuple[str, str]] = []
    for name, value in (query or {}).items():
        values = value if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if item is None:
                continue
            if isinstance(item, bool):
                item = "true" if item else "false"
            pairs.append((str(name), str(item)))
    return urllib.parse.urlencode(pairs)


def _body_bytes(body: Any, headers: Dict[str, str]) -> Optional[bytes]:
    if body is None:
        return None
    if isinstance(body, (bytes, bytearray)):
        headers.setdefault("content-type", "application/octet-stream")
        return bytes(body)
    headers.setdefault("content-type", "application/json")
    return json.dumps(body).encode("utf-8")


def _lower(headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
    return {str(name).lower(): str(value) for name, value in (headers or {}).items()}


def _gathered(pairs: Any) -> Dict[str, str]:
    """Response headers as a dict with lower-case names. A header sent more than once
    keeps its last value, except `set-cookie`, whose values are joined with a line
    break: each one is a cookie of its own."""
    found = {}  # type: Dict[str, str]
    for name, value in pairs or ():
        name = str(name).lower()
        if name == "set-cookie" and name in found:
            found[name] += "\n" + str(value)
        else:
            found[name] = str(value)
    return found


class UrllibTransport(object):
    """HTTP with the standard library.

    base_url: where the server is, for example `http://127.0.0.1:8280`.
    timeout: seconds to wait for a response.
    opener: a stand-in for `urllib.request.urlopen`, for tests.
    """

    def __init__(self, base_url: str, timeout: float = 60.0, opener: Any = None):
        text = str(base_url or "").strip().rstrip("/")
        parts = urllib.parse.urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("the API URL must look like http://127.0.0.1:8280, not %r"
                             % (base_url,))
        self.base_url = text
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen

    def __call__(self, method: str, path: str, query: Optional[Mapping[str, Any]],
                 body: Any, headers: Mapping[str, str]) -> Tuple[int, Dict[str, str], bytes]:
        sent = _lower(headers)
        data = _body_bytes(body, sent)
        url = self.base_url + path
        encoded = encode_query(query)
        if encoded:
            url += "?" + encoded
        request = urllib.request.Request(url, data=data, method=method.upper(), headers=sent)
        try:
            with self._open(request, timeout=self.timeout) as response:
                return response.status, _gathered(response.headers.items()), response.read()
        except http.client.IncompleteRead as err:
            raise ApiError(0, "incomplete_response", INCOMPLETE % (
                " (%d bytes arrived)" % len(err.partial or b""), INCOMPLETE_HTTP))
        except urllib.error.HTTPError as err:
            return err.code, _gathered(err.headers.items() if err.headers else ()), err.read()
        except urllib.error.URLError as err:
            raise ApiError(0, "unreachable", "Cannot reach the server at %s: %s. Check the "
                           "URL and that the server is running." % (self.base_url, err.reason))
        except OSError as err:
            raise ApiError(0, "unreachable", "Cannot reach the server at %s: %s. Check the "
                           "URL and that the server is running."
                           % (self.base_url, err.strerror or err))


class LocalTransport(object):
    """Sends each request through an app's router in this process.

    app: a `trailgrep.server.App` (or anything with `router`, `access`, `log` and the rest
        of the app contract in docs/spec/server.md).
    principal: who the requests run as. The default is the system principal, which has
        every permission and no data scope: whoever can open the data directory already
        holds everything in it.
    authenticate: True hands each request to `app.handle`, which reads the credentials
        the client sent (an API key, or the session of `Client.login`) as the server
        does, and `principal` is not used. This is how a user signs in on a data
        directory, for the routes that act on the caller's own account.

    No socket is opened. Without `authenticate` nothing is authenticated, and a write
    that succeeds is recorded in the audit log under the route's action name, as the
    server does.
    """

    def __init__(self, app: Any, principal: Any = None, authenticate: bool = False):
        self.app = app
        self.authenticate = bool(authenticate)
        if principal is None and not self.authenticate:
            from trailgrep.auth import Principal
            principal = Principal.system()
        self.principal = principal

    def __call__(self, method: str, path: str, query: Optional[Mapping[str, Any]],
                 body: Any, headers: Mapping[str, str]) -> Tuple[int, Dict[str, str], bytes]:
        from trailgrep.api.http import Request
        from trailgrep.api.router import dispatch

        sent = _lower(headers)
        if not self.authenticate and not self._public(method, path):
            sent.pop("authorization", None)  # the principal is set here, not by a key
        data = _body_bytes(body, sent)
        encoded = encode_query(query)
        url = path + ("?" + encoded if encoded else "")
        request = Request.build(method, url, body=data, headers=sent)
        if self.authenticate:
            response = self.app.handle(request)
        else:
            request.principal = self.principal
            request.access = self.app.access.context(self.principal)
            response = dispatch(self.app, self.app.router, request,
                                getattr(self.app, "log", None))
            self._audit(request, response)
        found = _gathered(response.headers)
        if response.content_type:
            found.setdefault("content-type", response.content_type)
        try:
            data = response.data()
        except Exception as err:  # noqa: BLE001 - a streamed body that failed part way
            if not response.streamed:
                raise
            reason = str(err).strip() or type(err).__name__
            raise ApiError(0, "incomplete_response", INCOMPLETE % (
                "", reason if reason.endswith(".") else reason + "."))
        return response.status, found, data

    def _public(self, method: str, path: str) -> bool:
        """True for a route that does not sign the caller in (a push receiver, for one).
        What such a request carries as `Authorization` is the route's own token, for
        example a receiver token from `Client.push`, so it is passed on."""
        try:
            route, _ = self.app.router.match(method, path)
        except Exception:  # noqa: BLE001 - no such route: the dispatch says so
            return False
        return not getattr(route, "auth", True)

    def _audit(self, request: Any, response: Any) -> None:
        """Record a successful write the handler did not record itself."""
        route = getattr(request, "route", None)
        action = getattr(route, "audit", None)
        if not action or request.method in SAFE_METHODS or response.status >= 400 \
                or getattr(request, "audited", False):
            return
        audit = getattr(self.app, "audit", None)
        if not callable(audit):
            return
        target = request.params.get("id") or request.params.get("name")
        try:
            audit(request, action, target, {"status": response.status, "via": "local"})
        except Exception:  # noqa: BLE001 - an audit line must never fail the call
            pass
