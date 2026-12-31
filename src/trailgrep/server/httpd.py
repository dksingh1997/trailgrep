"""The socket adapter: `http.server.ThreadingHTTPServer` in front of `App.handle`.

    serve(app)                               # binds config["listen"] and runs until stopped

All logic lives in functions that take and return plain values, so tests exercise it
without a socket:

    gateway = Gateway(app)
    response = gateway.respond("POST", "/v1/query", headers, io.BytesIO(body), "198.51.100.7")
    head, chunks, close = wire(response, "POST")

`Gateway.respond` reads the body (size limit, chunked and gzip request bodies), sends API
paths to the app and everything else to the static files, and compresses large JSON when
the caller accepts gzip. `wire` turns a `Response` into the bytes for the socket: status
line, headers, and the body as is, chunked for a streamed body, or absent for HEAD.

The size limit is the route's own (`App.body_limit`): the route is matched before the
body is read, so an upload route can take more than the general limit and nothing over a
route's limit is ever read into memory.

With `tls_cert` and `tls_key` set the server speaks HTTPS (`trailgrep.server.tls`). The
handshake is done on the connection's own thread with the request timeout, so a caller
that connects and says nothing holds one thread for that long and not the listener.
"""

import contextlib
import gzip
import http
import http.server
import select
import signal
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import zlib
from email.utils import formatdate
from typing import Any, BinaryIO, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError, Request, Response

from .app import API_HEADERS, HSTS, App
from .context import source_of
from .config import split_listen
from .static import StaticFiles, is_api_path
from .tls import make_context

__all__ = ["Gateway", "wire", "read_body", "split_target", "client_ip", "maybe_gzip",
           "access_line", "make_server", "serve", "Handler", "handshake"]

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_COMPRESSIBLE = ("application/json", "application/scim+json", "application/x-ndjson",
                 "application/manifest+json", "text/", "image/svg+xml")
_NO_BODY = (204, 304)
_READ_CHUNK = 64 * 1024
_MAX_CHUNK_LINE = 1024
#: Bytes of a gzip request body handed to zlib at a time (see `_inflate`).
_INFLATE_SLICE = 4096


# --------------------------------------------------------------------------- reading


def split_target(target: str) -> Tuple[str, Dict[str, List[str]]]:
    """The request target as (path, query parameters). The path stays percent-encoded."""
    if not isinstance(target, str) or not target:
        raise ApiError.bad_request("The request has no path.")
    if "://" in target.split("?", 1)[0]:
        parts = urllib.parse.urlsplit(target)  # absolute form, as a proxy sends it
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if not target.startswith("/") or "\x00" in target or len(target) > 8192:
        raise ApiError.bad_request("The request path is not valid.")
    path, _, query = target.partition("?")
    try:
        params = urllib.parse.parse_qs(query, keep_blank_values=True, max_num_fields=500)
    except ValueError:
        raise ApiError.bad_request("The query string has too many parameters.")
    return path, params


def client_ip(peer: Optional[str], headers: Mapping[str, str], trust_proxy: bool) -> Optional[str]:
    """The caller's address. `X-Forwarded-For` is believed only behind a trusted proxy,
    and then its last entry: the one the proxy itself added."""
    if trust_proxy:
        forwarded = [part.strip() for part in (headers.get("x-forwarded-for") or "").split(",")
                     if part.strip()]
        if forwarded:
            return forwarded[-1][:64]
    return peer


def _too_large(limit: int) -> ApiError:
    return ApiError.too_large(limit)


def _read_exact(rfile: BinaryIO, count: int) -> bytes:
    parts = []
    left = count
    while left > 0:
        chunk = rfile.read(min(left, _READ_CHUNK))
        if not chunk:
            raise ApiError.bad_request("The request body ended before its stated length.")
        parts.append(chunk)
        left -= len(chunk)
    return b"".join(parts)


def _read_chunked(rfile: BinaryIO, limit: int) -> bytes:
    parts = []
    total = 0
    while True:
        line = rfile.readline(_MAX_CHUNK_LINE + 1)
        if not line or len(line) > _MAX_CHUNK_LINE:
            raise ApiError.bad_request("The chunked request body is malformed.")
        try:
            size = int(line.split(b";", 1)[0].strip() or b"x", 16)
        except ValueError:
            raise ApiError.bad_request("The chunked request body is malformed.")
        if size < 0:
            raise ApiError.bad_request("The chunked request body is malformed.")
        if size == 0:
            while True:  # trailers, up to the blank line
                trailer = rfile.readline(_MAX_CHUNK_LINE + 1)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    return b"".join(parts)
        total += size
        if total > limit:
            raise _too_large(limit)
        parts.append(_read_exact(rfile, size))
        rfile.readline(_MAX_CHUNK_LINE + 1)  # the line end after the chunk data


def _inflate(data: bytes, limit: int) -> bytes:
    """A gzip request body as plain bytes, at most `limit` of them.

    A gzip body may hold several members one after the other (concatenated gzip is
    legal, and some shippers send it): every member is inflated and the results are
    joined. A body that ends before its last member does was cut off on the way and is
    refused, and so is anything after a member that is not another member. Raises
    `ApiError` 400 or 413.

    The input is fed in slices of `_INFLATE_SLICE` bytes. zlib copies what follows the
    end of a member each time a member ends, so handing it the whole body would cost
    members times bytes, and this runs before the caller is known. Fed in slices, a
    body of very many tiny members costs no more than its size.
    """
    if not data:
        return data  # nothing was sent, so nothing was cut off
    view = memoryview(data)
    size = len(data)
    parts = []  # type: List[bytes]
    total = place = 0
    carried = b""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        while True:
            if carried:  # what followed the end of the member before this one
                piece, carried = memoryview(carried), b""
            elif place < size:
                piece = view[place:place + _INFLATE_SLICE]
                place += _INFLATE_SLICE
            else:
                break
            plain = inflater.decompress(piece, limit + 1 - total)
            total += len(plain)
            if total > limit:
                raise _too_large(limit)
            if plain:
                parts.append(plain)
            if inflater.eof:
                carried = inflater.unused_data
                if carried or place < size:
                    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    except zlib.error:
        raise ApiError.bad_request("The gzip request body does not decompress.")
    if not inflater.eof:
        raise ApiError.bad_request(
            "The gzip request body ends before its data does, so it was cut off on the "
            "way. Send the request again.")
    return b"".join(parts)


def read_body(rfile: Optional[BinaryIO], headers: Mapping[str, str], limit: int) -> bytes:
    """Read a request body of at most `limit` bytes (after decompression, too).

    A gzip body is inflated here, once, every member of it, and the header stays on the
    request. A handler that takes files as they are (`trailgrep.connections.receivers`)
    therefore judges what it got by its first bytes and not by the header.

    Raises `ApiError`: 400 for a malformed length or body and for a gzip body that does
    not decompress or was cut off, 413 when it is too large, 415 for a content encoding
    other than gzip.
    """
    if rfile is None:
        return b""
    encoding = (headers.get("transfer-encoding") or "").strip().lower()
    if encoding:
        if encoding != "chunked":
            raise ApiError.bad_request("Only chunked transfer encoding is supported.")
        data = _read_chunked(rfile, limit)
    else:
        stated = (headers.get("content-length") or "").strip()
        if not stated:
            return b""
        if not stated.isdigit():
            raise ApiError.bad_request("Content-Length must be a whole number.")
        length = int(stated)
        if length > limit:
            raise _too_large(limit)
        data = _read_exact(rfile, length)
    coding = (headers.get("content-encoding") or "identity").strip().lower()
    if coding in ("", "identity"):
        return data
    if coding not in ("gzip", "x-gzip"):
        raise ApiError(415, "unsupported_encoding",
                       "Content-Encoding %s is not supported. Send the body as is or with "
                       "gzip." % coding)
    return _inflate(data, limit)


# --------------------------------------------------------------------------- writing


def _header(response: Response, name: str) -> Optional[str]:
    wanted = name.lower()
    for key, value in response.headers:
        if key.lower() == wanted:
            return value
    return None


def _accepts_gzip(accept_encoding: Optional[str]) -> bool:
    for part in (accept_encoding or "").split(","):
        name, _, params = part.strip().partition(";")
        if name.strip().lower() in ("gzip", "*"):
            quality = params.strip().lower().replace(" ", "")
            return not (quality.startswith("q=") and _zero(quality[2:]))
    return False


def _zero(text: str) -> bool:
    try:
        return float(text) == 0.0
    except ValueError:
        return False


def maybe_gzip(response: Response, accept_encoding: Optional[str],
               min_bytes: int = 1024) -> Response:
    """Compress the body in place when it is large, compressible and gzip is accepted."""
    kind = (response.content_type or "").lower()
    if response.streamed or response.status in _NO_BODY or not kind.startswith(_COMPRESSIBLE):
        return response
    if _header(response, "content-encoding"):
        return response
    body = bytes(response.body)  # type: ignore[arg-type]
    if len(body) < min_bytes:
        return response
    if not any(name.lower() == "vary" for name, _ in response.headers):
        response.headers.append(("Vary", "Accept-Encoding"))
    if not _accepts_gzip(accept_encoding):
        return response
    packed = gzip.compress(body, 6, mtime=0)
    if len(packed) < len(body):
        response.body = packed
        response.headers.append(("Content-Encoding", "gzip"))
    return response


def _clean(text: Any) -> str:
    """A header name or value without line breaks, so nothing can add a header."""
    return str(text).replace("\r", " ").replace("\n", " ")


def _chunks(body: Iterable[bytes]) -> Iterator[bytes]:
    for piece in body:
        if piece:
            data = piece if isinstance(piece, (bytes, bytearray)) else str(piece).encode(
                "utf-8", "backslashreplace")
            yield b"%x\r\n" % len(data) + bytes(data) + b"\r\n"
    yield b"0\r\n\r\n"


def wire(response: Response, method: str = "GET", http11: bool = True,
         now: Optional[float] = None) -> Tuple[bytes, Iterable[bytes], bool]:
    """(head, body pieces, close the connection afterwards) for a response.

    HEAD gets the headers of the GET response and no body. A streamed body is sent
    chunked on HTTP/1.1; on HTTP/1.0 it ends when the connection closes.
    """
    status = response.status
    try:
        phrase = http.HTTPStatus(status).phrase
    except ValueError:
        phrase = "Status"
    close = any(name.lower() == "connection" and value.lower() == "close"
                for name, value in response.headers)
    headers = [(name, value) for name, value in response.headers
               if name.lower() not in ("connection", "transfer-encoding", "date", "server")]
    has_type = any(name.lower() == "content-type" for name, _ in headers)
    has_length = any(name.lower() == "content-length" for name, _ in headers)
    no_body = status in _NO_BODY or 100 <= status < 200
    body = []  # type: Iterable[bytes]
    if no_body:
        headers = [(name, value) for name, value in headers
                   if name.lower() != "content-length"]
    else:
        if response.content_type and not has_type:
            headers.append(("Content-Type", response.content_type))
        if not response.streamed:
            data = bytes(response.body)  # type: ignore[arg-type]
            if not has_length:
                headers.append(("Content-Length", str(len(data))))
            body = [data] if data else []
        elif has_length:
            body = response.body  # type: ignore[assignment]
        elif http11:
            headers.append(("Transfer-Encoding", "chunked"))
            body = _chunks(response.body)  # type: ignore[arg-type]
        else:
            close = True
            body = response.body  # type: ignore[assignment]
    if method.upper() == "HEAD":
        body = []
    headers.append(("Date", formatdate(time.time() if now is None else now, usegmt=True)))
    headers.append(("Server", "Trailgrep"))
    headers.append(("Connection", "close" if close or not http11 else "keep-alive"))
    lines = ["%s %d %s" % ("HTTP/1.1" if http11 else "HTTP/1.0", status, phrase)]
    lines.extend("%s: %s" % (_clean(name), _clean(value)) for name, value in headers)
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head, body, close or not http11


def access_line(ip: Optional[str], method: str, path: str, status: int, sent: int,
                seconds: float, user: Optional[str] = None,
                request_id: Optional[str] = None) -> str:
    """One access log line. The query string is left out: it can carry tokens."""
    shown = _clean(path.split("?", 1)[0])[:200]
    return "%s %s %s %d %dB %dms user=%s id=%s" % (
        ip or "-", method, shown, status, sent, int(round(seconds * 1000)), user or "-",
        request_id or "-")


def access_fields(ip: Optional[str], method: Optional[str], path: Optional[str],
                  status: int, sent: int, seconds: float, response: Any = None
                  ) -> Dict[str, Any]:
    """The keys of the JSON form of an access line. In that form the message is the
    word `request`: the caller is an id in `actor`, not a name in the text."""
    return {"level": "error" if status >= 500 else "info", "json_msg": "request",
            "method": method or "-", "path": path or "-", "status": status,
            "ms": seconds * 1000.0, "bytes": sent, "ip": ip,
            "request_id": getattr(response, "log_id", None),
            "actor": getattr(response, "log_actor", None),
            "source": getattr(response, "log_source", None)}


# --------------------------------------------------------------------------- gateway


def _disconnected(sock: socket.socket) -> bool:
    """Poll without consuming the next pipelined request or changing socket timeouts."""
    try:
        if sock.fileno() < 0:
            return True
        tls = isinstance(sock, ssl.SSLSocket)
        if hasattr(select, "poll"):
            # poll also handles descriptors above FD_SETSIZE. A TLS socket cannot
            # be peeked, so only check its transport for hangup and errors.
            poll = select.poll()
            errors = select.POLLHUP | select.POLLERR | getattr(select, "POLLRDHUP", 0)
            poll.register(sock, errors if tls else errors | select.POLLIN)
            events = poll.poll(0)
            if not events:
                return False
            if events[0][1] & (errors | select.POLLNVAL):
                return True
        elif tls or not select.select([sock], [], [], 0)[0]:
            return False
        return not sock.recv(1, socket.MSG_PEEK)
    except (BlockingIOError, InterruptedError):
        return False
    except ValueError:
        # select() may have a smaller descriptor table than the process.
        return sock.fileno() < 0
    except OSError:
        return True


def _watch_disconnect(sock: socket.socket) -> Callable[[], bool]:
    """Bound socket polls on hot loops. The execution deadline is checked separately."""
    next_poll = 0.0
    gone = False

    def check() -> bool:
        nonlocal next_poll, gone
        now = time.monotonic()
        if not gone and now >= next_poll:
            next_poll = now + 0.05
            gone = _disconnected(sock)
        return gone

    return check


class Gateway(object):
    """Everything between the socket and the app, with no socket in it."""

    def __init__(self, app: App, static: Optional[StaticFiles] = None):
        self.app = app
        self.static = static or StaticFiles(app.config.get("web_dir"))
        self.max_body = int(app.config["max_body_bytes"])
        self.gzip_min = int(app.config["gzip_min_bytes"])
        self.timeout = float(app.config["request_timeout"])
        self.trust_proxy = bool(app.config["trust_proxy"])
        self.access_log = bool(app.config["access_log"])
        self.secure = bool(getattr(app.config, "secure", False))

    def body_limit(self, method: str, path: str) -> int:
        """The most bytes to read for this request: the limit of the route it matches,
        or the general one when it matches none (the app then answers 404 or 405)."""
        limit = getattr(self.app, "body_limit", None)
        if not callable(limit):
            return self.max_body
        try:
            route, _ = self.app.router.match(method, path)
        except ApiError:
            route = None
        return int(limit(route))

    def _refuse(self, err: ApiError) -> Response:
        """An error found before the app saw the request. The body may be unread, so the
        connection is closed after the answer."""
        response = Response.error(err)
        response.headers.extend(API_HEADERS)
        if self.secure:
            response.headers.append(("Strict-Transport-Security", HSTS))
        response.headers.append(("Connection", "close"))
        return response

    def respond(self, method: str, target: str, headers: Mapping[str, str],
                rfile: Optional[BinaryIO] = None, peer: Optional[str] = None,
                cancelled: Optional[Callable[[], bool]] = None) -> Response:
        """The response for one request. Never raises."""
        lowered = {str(key).lower(): value for key, value in headers.items()}
        try:
            path, query = split_target(target)
        except ApiError as err:
            return self._refuse(err)
        method = method.upper()
        if not is_api_path(path):
            began = time.monotonic()
            response = self.static.serve(method, path, lowered)
            if self.secure:
                response.headers.append(("Strict-Transport-Security", HSTS))
            if (lowered.get("content-length") or "0").strip() not in ("", "0") \
                    or lowered.get("transfer-encoding"):
                response.headers.append(("Connection", "close"))  # a body nobody read
            observe = getattr(self.app, "observe_request", None)
            if callable(observe):
                observe(method, "static", response.status, time.monotonic() - began)
        else:
            try:
                body = read_body(rfile, lowered, self.body_limit(method, path))
            except ApiError as err:
                observe = getattr(self.app, "observe_request", None)
                if callable(observe):
                    observe(method, "unread", err.status, 0.0)
                return self._refuse(err)
            request = Request(method, path, query, lowered, body,
                              client_ip(peer, lowered, self.trust_proxy))
            request.cancelled = cancelled
            response = self.app.handle(request)
            principal = request.principal
            response.log_user = getattr(principal, "username", None)  # type: ignore[attr-defined]
            response.log_id = request.request_id  # type: ignore[attr-defined]
            # For a JSON log line: the caller's id (never the name) and the source.
            response.log_actor = getattr(principal, "id", None)  # type: ignore[attr-defined]
            response.log_source = source_of(request)  # type: ignore[attr-defined]
        try:
            return maybe_gzip(response, lowered.get("accept-encoding"), self.gzip_min)
        except Exception as err:  # noqa: BLE001 - send it uncompressed instead
            self.app.log("could not compress a response: %s: %s" % (type(err).__name__, err))
            return response


# --------------------------------------------------------------------------- socket


def _collect_headers(message: Any) -> Dict[str, str]:
    """Request headers as one lower-case mapping; repeated headers are joined."""
    found = {}  # type: Dict[str, str]
    for name in set(key.lower() for key in message.keys()):
        values = message.get_all(name) or []
        found[name] = ("; " if name == "cookie" else ", ").join(values)
    return found


def _reset(connection: Any) -> None:
    """Close a connection so that the other side sees a failure, not an orderly end.

    A streamed body that fails part way must not look whole. On HTTP/1.1 it is sent in
    chunks, and one that lacks its last chunk is a failed transfer to every client. On
    HTTP/1.0 there are no chunks: the body ends where the connection ends, so an orderly
    close after half a file reads as the whole file. A proxy that speaks HTTP/1.0 to the
    server (nginx does unless `proxy_http_version 1.1` is set) would then finish its own
    response properly. With a linger time of zero the close sends a reset instead: the
    client, or the proxy, sees an error.
    """
    try:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        connection.close()  # the reset goes out when the handler lets go of the socket
    except (AttributeError, OSError, ValueError):
        pass


class _BodyFailed(Exception):
    """The body of a response raised while its next piece was made. `cause` is what it
    raised."""

    def __init__(self, cause: BaseException) -> None:
        Exception.__init__(self, str(cause))
        self.cause = cause


def _pieces(body: Iterable[bytes]) -> Iterator[bytes]:
    """The pieces of a body, with an error of the body told apart from an error of the
    connection.

    A body that reads its next page can fail with an `OSError` (too many open files, an
    input/output error, a refused connection to a bucket or a search node), and so can
    the write to a caller that went away. Only the place tells them apart: what is
    raised while the next piece is made is the body's, and comes out as `_BodyFailed`.
    """
    source = iter(body)
    while True:
        try:
            piece = next(source)
        except StopIteration:
            return
        except Exception as err:  # noqa: BLE001 - whatever the body raised
            raise _BodyFailed(err)
        yield piece


class Handler(http.server.BaseHTTPRequestHandler):
    """One connection. All decisions are made by `Gateway.respond` and `wire`."""

    protocol_version = "HTTP/1.1"
    server_version = "Trailgrep"
    sys_version = ""
    gateway = None  # type: Gateway

    def setup(self) -> None:
        self.timeout = self.gateway.timeout  # socket timeout for reads and writes
        http.server.BaseHTTPRequestHandler.setup(self)

    def handle(self) -> None:
        peer = self.client_address[0] if self.client_address else None
        if not handshake(self.connection, self.gateway.app.log, peer):
            self.close_connection = True
            return
        http.server.BaseHTTPRequestHandler.handle(self)

    def _serve(self) -> None:
        began = time.time()
        gateway = self.gateway
        peer = self.client_address[0] if self.client_address else None
        sent = 0
        status = 0
        response = None
        try:
            response = gateway.respond(self.command, self.path, _collect_headers(self.headers),
                                       self.rfile, peer, _watch_disconnect(self.connection))
            status = response.status
            if (self.headers.get("Connection") or "").strip().lower() == "close":
                response.headers.append(("Connection", "close"))  # the caller asked for it
            head, body, close = wire(response, self.command,
                                     self.request_version != "HTTP/1.0")
            if close:
                self.close_connection = True
            self.wfile.write(head)
            for piece in _pieces(body):
                self.wfile.write(piece)
                sent += len(piece)
                if response.streamed:
                    self.wfile.flush()
            self.wfile.flush()
        except _BodyFailed as failed:  # a streamed body failed part way
            self._failed_while_sending(peer, failed.cause)
        except (socket.timeout, ConnectionError, BrokenPipeError, OSError) as err:
            self.close_connection = True  # the caller went away or was too slow
            status = status or 499
            gateway.app.log("connection from %s ended early: %s" % (peer, type(err).__name__))
        except Exception as err:  # noqa: BLE001 - the answer could not be made or framed
            self._failed_while_sending(peer, err)
        if gateway.access_log:
            took = time.time() - began
            gateway.app.log(
                access_line(peer, self.command or "-", self.path or "-", status, sent, took,
                            getattr(response, "log_user", None),
                            getattr(response, "log_id", None)),
                **access_fields(peer, self.command, self.path, status, sent, took, response))

    def _failed_while_sending(self, peer: Optional[str], err: BaseException) -> None:
        """The answer failed after its headers may have gone out: the transfer must not
        end as a whole one. See `_reset`."""
        self.close_connection = True
        if self.request_version == "HTTP/1.0":
            _reset(self.connection)  # no chunks to leave unfinished: see `_reset`
        self.gateway.app.log("response to %s failed while sending: %s: %s"
                             % (peer, type(err).__name__, err))

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _serve

    def send_error(self, code: int, message: Optional[str] = None,
                   explain: Optional[str] = None) -> None:
        """Malformed requests and unknown methods, answered in the API's error format."""
        names = {400: "invalid_request", 408: "timeout", 414: "uri_too_long",
                 431: "headers_too_large", 501: "method_not_allowed", 505: "bad_version"}
        text = {501: "This method is not supported.", 408: "The request took too long."}.get(
            code, "The request could not be read: %s." % (message or "bad request"))
        response = Response.error(ApiError(405 if code == 501 else code,
                                           names.get(code, "invalid_request"), text))
        response.headers.extend(API_HEADERS)
        response.headers.append(("Connection", "close"))
        head, body, _ = wire(response, self.command or "GET")
        self.close_connection = True
        try:
            self.wfile.write(head)
            for piece in body:
                self.wfile.write(piece)
            self.wfile.flush()
        except OSError:
            pass

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        pass  # `_serve` writes the access line

    def log_message(self, format: str, *args: Any) -> None:
        self.gateway.app.log("httpd: " + (format % args))


def handshake(connection: Any, log: Any = None, peer: Optional[str] = None) -> bool:
    """Finish the TLS handshake of an accepted connection. True when the connection can
    be read (always for plain HTTP). A caller that speaks no TLS, offers only old
    protocol versions or goes silent is logged in one line and dropped."""
    shake = getattr(connection, "do_handshake", None)
    if not callable(shake):
        return True
    try:
        shake()
        return True
    except (ssl.SSLError, OSError) as err:  # socket.timeout is an OSError
        if log is not None:
            reason = getattr(err, "reason", None) or type(err).__name__
            log("TLS handshake with %s failed: %s" % (peer or "-", reason))
        return False


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128
    tls_context = None  # type: Any

    def get_request(self) -> Any:
        """Accept a connection. With TLS the socket is wrapped here and the handshake
        is left to the handler's thread."""
        connection, address = self.socket.accept()
        if self.tls_context is not None:
            connection = self.tls_context.wrap_socket(
                connection, server_side=True, do_handshake_on_connect=False)
        return connection, address


class _Server6(_Server):
    address_family = socket.AF_INET6


def tls_context(app: App, factory: Any = None) -> Any:
    """The TLS context for this app's settings, or None when it serves plain HTTP.
    Raises `trailgrep.server.tls.TlsError` for a pair that cannot be used."""
    pair = getattr(app.config, "tls", None)
    if not pair:
        return None
    return make_context(pair[0], pair[1], factory)


def make_server(app: App, host: Optional[str] = None, port: Optional[int] = None,
                static: Optional[StaticFiles] = None,
                server_class: Any = None) -> http.server.ThreadingHTTPServer:
    """Bind the listening socket. Raises OSError when the address cannot be bound and
    `TlsError` (before binding) when the certificate and key cannot be used.

    server_class: a stand-in for the socket server, for tests.
    """
    listen_host, listen_port = split_listen(app.config["listen"])
    host = listen_host if host is None else host
    port = listen_port if port is None else port
    context = tls_context(app)
    gateway = Gateway(app, static)
    handler = type("TrailgrepHandler", (Handler,), {"gateway": gateway})
    if server_class is None:
        server_class = _Server6 if ":" in host else _Server
    server = server_class((host, port), handler)
    server.tls_context = context
    return server


class _Terminate(object):
    """What SIGTERM does while the server serves: the same as Ctrl-C, once.

    `systemctl stop`, `docker stop` and a Kubernetes pod that is deleted all send
    SIGTERM. Left alone it ends the process on the spot: nothing is flushed, no service
    is stopped, and the worker lease stays behind, so the next process waits out its
    timeout as a standby. Raised as `KeyboardInterrupt` in the main thread it ends
    `serve_forever` instead and the clean stop runs. A second SIGTERM while that stop is
    under way is ignored, so the stop is not cut short.
    """

    def __init__(self) -> None:
        self.stopping = False

    def __call__(self, signum: Any = None, frame: Any = None) -> None:
        if not self.stopping:
            self.stopping = True
            raise KeyboardInterrupt()


@contextlib.contextmanager
def stop_on_terminate() -> Iterator[_Terminate]:
    """Handle SIGTERM as a request to stop, for as long as the block runs. Only the main
    thread can install a signal handler; anywhere else nothing changes."""
    handler = _Terminate()
    previous = None  # type: Any
    installed = False
    if threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGTERM"):
        try:
            previous = signal.signal(signal.SIGTERM, handler)
            installed = True
        except (ValueError, OSError):       # not allowed here: SIGTERM stays as it was
            installed = False
    try:
        yield handler
    finally:
        if installed:
            try:
                signal.signal(signal.SIGTERM, previous if previous is not None
                              else signal.SIG_DFL)
            except (ValueError, OSError):
                pass


def serve(app: App, ready: Any = None, server: Any = None) -> None:
    """Start the app's services and scheduler, then serve until interrupted: Ctrl-C or
    SIGTERM. Either way the listening socket is closed and the app is stopped, which
    flushes what is waiting, stops the services and gives up the worker lease.

    server: a stand-in for the socket server, for tests.
    """
    if server is None:
        server = make_server(app)
    with stop_on_terminate() as terminate:
        try:
            app.start()
            if ready is not None:
                ready(server)
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
        finally:
            terminate.stopping = True       # from here on a second SIGTERM changes nothing
            server.server_close()
            app.stop()
