"""Request, Response and ApiError: the values every API handler works with.

Nothing here opens a socket. `trailgrep.server` turns a socket request into a `Request` and
writes a `Response` back; tests build a `Request` directly with `Request.build`.
See docs/spec/server.md.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from trailgrep.core import jsondepth, jsonnumber

__all__ = ["ApiError", "Request", "Response", "MAX_BODY_BYTES", "human_size"]

MAX_BODY_BYTES = 32 * 1024 * 1024
_TRUE = frozenset(("1", "true", "yes", "on"))
_FALSE = frozenset(("0", "false", "no", "off", ""))


class ApiError(Exception):
    """An error the caller should see: `{"error": {"code", "message", ...}}`."""

    def __init__(self, status: int, code: str, message: str, **details: Any):
        Exception.__init__(self, message)
        self.status = int(status)
        self.code = code
        self.message = message
        self.details = details
        # Both capacity rejections and per-caller rate limits include a wait
        # in the JSON error. Expose that same hint to HTTP retry clients.
        retry = details.get("retry_after")
        if isinstance(retry, int) and not isinstance(retry, bool) and retry > 0:
            self.retry_after = retry

    def to_dict(self) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": self.code, "message": self.message}
        for name, value in self.details.items():
            if value is not None:
                error[name] = value
        return {"error": error}

    @classmethod
    def bad_request(cls, message: str, code: str = "invalid_request", **details: Any) -> "ApiError":
        return cls(400, code, message, **details)

    @classmethod
    def unauthenticated(cls, message: str = "Sign in or send an API key.") -> "ApiError":
        return cls(401, "unauthenticated", message)

    @classmethod
    def forbidden(cls, message: str = "Your role does not allow this.", **details: Any) -> "ApiError":
        return cls(403, "forbidden", message, **details)

    @classmethod
    def not_found(cls, what: str = "resource") -> "ApiError":
        return cls(404, "not_found", "No such %s." % what)

    @classmethod
    def conflict(cls, message: str, code: str = "conflict", **details: Any) -> "ApiError":
        return cls(409, code, message, **details)

    @classmethod
    def unavailable(cls, message: str, code: str = "unavailable") -> "ApiError":
        return cls(503, code, message)

    @classmethod
    def too_large(cls, limit: int, what: str = "this endpoint") -> "ApiError":
        """413 for a request body over `limit` bytes. The message names the limit."""
        return cls(413, "body_too_large",
                   "The request body is larger than the %s %s accepts. Send less in one "
                   "request." % (human_size(limit), what), limit_bytes=int(limit))

    @classmethod
    def rate_limited(cls, retry_after: int, limit: int, bucket: str = "api") -> "ApiError":
        """429 for a caller that reached its rate limit. `retry_after` is in seconds."""
        err = cls(429, "rate_limited",
                  "Too many requests: the limit is %d per minute. Wait %d second%s and "
                  "try again." % (limit, retry_after, "" if retry_after == 1 else "s"),
                  retry_after=int(retry_after), limit=int(limit), bucket=bucket)
        return err


def human_size(count: int) -> str:
    """`33554432` is `32 MB`: a size limit in the words an error message uses."""
    if count >= 1024 * 1024:
        return "%d MB" % (count // (1024 * 1024))
    if count >= 1024:
        return "%d KB" % (count // 1024)
    return "%d bytes" % count


_TOO_DEEP = "The %s body is nested too deep to read. Send a flatter document."


class Request(object):
    """One API request.

    `path` is the raw request path, still percent-encoded; path parameters are decoded
    when the route is matched. `headers` keys are lower-case. `query` holds the first value of each query parameter,
    `query_all` every value. `params` are the path parameters of the matched route.
    `principal` and `access` are set by the app before the handler runs; `access` is a
    `trailgrep.auth.Access` (`access.allowed(permission, resource)`, `access.scope`).
    """

    def __init__(self, method: str, path: str, query: Optional[Dict[str, List[str]]] = None,
                 headers: Optional[Dict[str, str]] = None, body: bytes = b"",
                 remote_ip: Optional[str] = None):
        self.method = method.upper()
        self.path = path
        self.query_all: Dict[str, List[str]] = dict(query or {})
        self.query: Dict[str, str] = {k: v[0] for k, v in self.query_all.items() if v}
        self.headers: Dict[str, str] = {k.lower(): v for k, v in (headers or {}).items()}
        self.body = body or b""
        self.remote_ip = remote_ip
        self.params: Dict[str, str] = {}
        self.principal: Any = None
        self.access: Any = None
        self.route: Any = None
        self.source = "api"  # "api", "app" (browser session) or "mcp"; used for usage records
        self.request_id: Optional[str] = None
        #: True until `App.handle` takes the request: it was dispatched inside this
        #: process (the command line on a data directory, a test), not sent to the server.
        self.in_process = True
        self._json: Any = _UNSET

    # -- construction ------------------------------------------------------------

    @classmethod
    def build(cls, method: str, url: str, json_body: Any = None, body: Optional[bytes] = None,
              headers: Optional[Dict[str, str]] = None, principal: Any = None,
              access: Any = None, remote_ip: Optional[str] = "127.0.0.1") -> "Request":
        """Make a request from a URL such as `/v1/rules?status=active`. For tests and for
        in-process callers (the CLI's local mode, the MCP server)."""
        parts = urllib.parse.urlsplit(url)
        hdrs = dict(headers or {})
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("content-type", "application/json")
        request = cls(method, parts.path,
                      urllib.parse.parse_qs(parts.query, keep_blank_values=True),
                      hdrs, body or b"", remote_ip)
        request.principal = principal
        request.access = access
        return request

    # -- headers -----------------------------------------------------------------

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";", 1)[0].strip().lower()

    @property
    def cookies(self) -> Dict[str, str]:
        found: Dict[str, str] = {}
        for part in (self.header("cookie") or "").split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name:
                found[name] = value.strip().strip('"')
        return found

    def bearer(self) -> Optional[str]:
        """The token of an `Authorization: Bearer` (or `Splunk`) header, if any."""
        scheme, _, token = (self.header("authorization") or "").strip().partition(" ")
        if scheme.lower() in ("bearer", "splunk") and token.strip():
            return token.strip()
        return None

    # -- body --------------------------------------------------------------------

    def text(self) -> str:
        try:
            return self.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ApiError.bad_request("The request body is not valid UTF-8.")

    def json(self, required: bool = True) -> Any:
        """The parsed body. JSON by default; YAML when the content type says so.
        Raises a 400 `ApiError` for a missing or malformed body."""
        if self._json is not _UNSET:
            return self._json
        raw = self.body.strip()
        if not raw:
            if required:
                raise ApiError.bad_request("This request needs a JSON body.")
            self._json = None
            return None
        if self.content_type in ("application/yaml", "application/x-yaml", "text/yaml"):
            import yaml

            from trailgrep.core import yamlnumber
            try:
                # `yamlnumber`: PyYAML reads a whole number of any length with `int()`.
                # A long one is refused unread, as in a JSON body.
                self._json = yamlnumber.safe_load(self.text())
            except yaml.YAMLError as err:
                raise ApiError.bad_request("The YAML body does not parse: %s" % (err,))
            except RecursionError:
                raise ApiError.bad_request(_TOO_DEEP % "YAML")
            self._whole_text(b"\\" in raw, "YAML")
            return self._json
        try:
            self._json = jsondepth.loads(self.text())
        except jsonnumber.TooLarge as err:
            # The decoder did not read the digits: a million of them take seconds on
            # Python 3.9, with every other thread of the server waiting, and this is
            # read for callers that have not signed in.
            raise ApiError.bad_request("The JSON body holds %s. Send it as text, in "
                                       "quotes, if it is not a number." % (err,))
        except ValueError as err:
            raise ApiError.bad_request("The JSON body does not parse: %s" % (err,))
        except RecursionError:
            # Not a ValueError: without this a few hundred kilobytes of "[" is a 500
            # and a trace in the log on every route that reads a body, sign-in included.
            # Raised by the decoder for a body deeper than it goes, and as
            # `jsondepth.TooDeep` for one deeper than `TRAILGREP_JSON_MAX_DEPTH`, so
            # that the same body is refused on every Python.
            raise ApiError.bad_request(_TOO_DEEP % "JSON")
        self._whole_text(b"\\u" in raw, "JSON")
        return self._json

    def _whole_text(self, escapes: bool, kind: str) -> None:
        """Refuse a body with half of a surrogate pair (`"\\ud83d"`: what is left of an
        emoji that was cut in the middle). It is not text: UTF-8 cannot hold it, so a name
        saved with it could not be written back in any answer. Only an escape can make
        one (the body itself is UTF-8), so a body without escapes is not looked at."""
        if not escapes:
            return
        try:
            json.dumps(self._json, ensure_ascii=False, default=str).encode("utf-8")
        except UnicodeEncodeError:
            self._json = _UNSET
            raise ApiError.bad_request(_HALF_PAIR % kind)
        except (TypeError, ValueError, RecursionError):
            pass        # not for this check to judge; the handler reads the value

    def json_object(self, required: bool = True) -> Dict[str, Any]:
        """The parsed body, which must be an object. An absent optional body is `{}`."""
        value = self.json(required)
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ApiError.bad_request("The request body must be a JSON object.")
        return value

    # -- query string ------------------------------------------------------------

    def str_query(self, name: str, default: Optional[str] = None) -> Optional[str]:
        value = self.query.get(name)
        return default if value is None or value == "" else value

    def int_query(self, name: str, default: Optional[int] = None,
                  minimum: Optional[int] = None, maximum: Optional[int] = None) -> Optional[int]:
        raw = self.query.get(name)
        if raw is None or raw == "":
            return default
        try:
            value = int(raw)
        except ValueError:
            raise ApiError.bad_request("`%s` must be a whole number." % name, field=name)
        if minimum is not None and value < minimum:
            raise ApiError.bad_request("`%s` must be at least %d." % (name, minimum), field=name)
        if maximum is not None and value > maximum:
            value = maximum
        return value

    def bool_query(self, name: str, default: bool = False) -> bool:
        raw = self.query.get(name)
        if raw is None:
            return default
        lowered = raw.strip().lower()
        if lowered in _TRUE:
            return True
        if lowered in _FALSE:
            return False
        raise ApiError.bad_request("`%s` must be true or false." % name, field=name)

    def list_query(self, name: str) -> List[str]:
        """Values of a repeated or comma-separated parameter, blanks removed."""
        found: List[str] = []
        for raw in self.query_all.get(name, []):
            found.extend(part.strip() for part in raw.split(",") if part.strip())
        return found


_UNSET = object()
Body = Union[bytes, Iterable[bytes]]
_HALF_PAIR = ("The %s body holds half of a surrogate pair (an escape from `\\ud800` to "
              "`\\udfff` without its other half), which is not text. Send the whole "
              "character, or leave it out.")


def utf8(text: str) -> bytes:
    """The bytes of an answer body, for any text: this cannot fail.

    Half of a surrogate pair is text that UTF-8 cannot hold. A stored event or name may
    hold one (a line of a file, a record written before request bodies were checked),
    and an answer that failed on it could not list, search or remove what holds it. It
    is written as its escape, `\\ud83d`: inside a JSON string that is the same text
    again for the reader, and in CSV or plain text it shows what is there."""
    return text.encode("utf-8", "backslashreplace")


class Response(object):
    """What a handler returns when it needs more than "200 with this JSON".

    `body` is bytes, or an iterable of bytes for a streamed download.
    """

    def __init__(self, status: int = 200, body: Body = b"",
                 content_type: Optional[str] = "application/json",
                 headers: Optional[List[Tuple[str, str]]] = None):
        self.status = int(status)
        self.body = body
        self.content_type = content_type
        self.headers: List[Tuple[str, str]] = list(headers or [])

    @property
    def streamed(self) -> bool:
        return not isinstance(self.body, (bytes, bytearray))

    @classmethod
    def json(cls, value: Any, status: int = 200,
             headers: Optional[List[Tuple[str, str]]] = None) -> "Response":
        body = utf8(json.dumps(value, separators=(",", ":"), ensure_ascii=False,
                               default=_json_default))
        return cls(status, body, "application/json", headers)

    @classmethod
    def created(cls, value: Any, location: Optional[str] = None) -> "Response":
        return cls.json(value, 201, [("Location", location)] if location else None)

    @classmethod
    def empty(cls, status: int = 204) -> "Response":
        return cls(status, b"", None)

    @classmethod
    def text(cls, value: str, status: int = 200, content_type: str = "text/plain; charset=utf-8",
             headers: Optional[List[Tuple[str, str]]] = None) -> "Response":
        return cls(status, utf8(value), content_type, headers)

    @classmethod
    def stream(cls, chunks: Iterable[bytes], content_type: str,
               filename: Optional[str] = None) -> "Response":
        headers = []
        if filename:
            safe = "".join(ch for ch in filename if ch.isalnum() or ch in "._-") or "download"
            headers.append(("Content-Disposition", 'attachment; filename="%s"' % safe))
        return cls(200, chunks, content_type, headers)

    @classmethod
    def redirect(cls, location: str, status: int = 302) -> "Response":
        return cls(status, b"", None, [("Location", location)])

    @classmethod
    def error(cls, err: Any) -> "Response":
        """From an `ApiError` or any exception with `status` and `to_dict()`."""
        response = cls.json(err.to_dict(), getattr(err, "status", 500))
        retry = getattr(err, "retry_after", None)
        if retry:
            response.headers.append(("Retry-After", str(int(retry))))
        return response

    def set_cookie(self, name: str, value: str, max_age: Optional[int] = None,
                   http_only: bool = True, secure: bool = False, same_site: str = "Lax",
                   path: str = "/") -> None:
        parts = ["%s=%s" % (name, value), "Path=%s" % path, "SameSite=%s" % same_site]
        if max_age is not None:
            parts.append("Max-Age=%d" % int(max_age))
        if http_only:
            parts.append("HttpOnly")
        if secure:
            parts.append("Secure")
        self.headers.append(("Set-Cookie", "; ".join(parts)))

    def data(self) -> bytes:
        """The whole body as bytes (joins a streamed body). For tests."""
        if self.streamed:
            return b"".join(self.body)  # type: ignore[arg-type]
        return bytes(self.body)  # type: ignore[arg-type]

    def json_body(self) -> Any:
        raw = self.data()
        return json.loads(raw) if raw else None


def _json_default(value: Any) -> Any:
    if isinstance(value, (set, frozenset, tuple)):
        return sorted(value) if isinstance(value, (set, frozenset)) else list(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    raise TypeError("%s is not JSON serialisable" % type(value).__name__)
