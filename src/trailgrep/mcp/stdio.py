"""The stdio transport: `trailgrep mcp`.

    main(["--api-url", "https://trailgrep.example.com", "--api-key", "tgk_..."])

An MCP client starts `trailgrep mcp` as a subprocess and exchanges JSON-RPC messages with
it, one per line, over stdin and stdout. This process holds no data and no permissions
of its own: it forwards each message to the API server's `/mcp` endpoint with the API
key, so the key's role decides what the agent can do and every call is audited there.

    StdioServer(handler, stdin, stdout).run()      # the line loop
    HttpBridge(url, key).handle(line)              # one message forwarded over HTTP
    InProcess(server, request).handle(line)        # the same against an McpServer here

Framing follows the specification: one message per line, no embedded newlines, nothing
on stdout that is not a message; diagnostics go to stderr. Requests run on worker
threads so a `notifications/cancelled` for a request in flight is read while it runs;
the response of a cancelled request is not written. The handshake `initialize` is the
one request answered before the next line is read, so that what it agrees holds for the
requests after it. End of input is the signal to exit.

`--http HOST:PORT` serves the same bridge over HTTP on a local port for clients that
only speak streamable HTTP. It forwards each POST to the API server with the client's
own `Authorization` header.
"""

import argparse
import json
import os
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import jsonrpc
from .http import NAME_SOURCES, encode_header_value
from .jsonrpc import dumps
from .server import META_VERSION

__all__ = ["StdioServer", "HttpBridge", "InProcess", "HttpProxy", "main", "DEFAULT_API_URL"]

DEFAULT_API_URL = "http://127.0.0.1:8280"
TIMEOUT_SECONDS = 120.0
Post = Callable[[str, bytes, Dict[str, str], float], Tuple[int, Dict[str, str], bytes]]


class StdioServer(object):
    """Reads messages from `reader`, one per line, and writes replies to `writer`.

    `handler(line)` returns the reply as a dict, or None for no reply. With `workers`
    above zero, requests run on that many threads and replies are written as they
    finish; with zero, everything runs in order on the calling thread.
    """

    def __init__(self, handler: Callable[[str], Optional[Dict[str, Any]]], reader: Any,
                 writer: Any, workers: int = 4,
                 log: Optional[Callable[[str], None]] = None):
        self.handler = handler
        self.reader = reader
        self.writer = writer
        self.workers = workers
        self._log = log or (lambda message: None)
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._running = set()  # type: set
        self._cancelled = set()  # type: set

    def _write(self, reply: Dict[str, Any]) -> None:
        line = dumps(reply)
        with self._write_lock:
            self.writer.write(line + "\n")
            flush = getattr(self.writer, "flush", None)
            if callable(flush):
                flush()

    def _run(self, line: str, request_id: Any) -> None:
        try:
            reply = self.handler(line)
        except Exception as err:  # noqa: BLE001 - the loop must survive any handler fault
            self._log("mcp stdio: %s: %s" % (type(err).__name__, err))
            reply = None if request_id is None else jsonrpc.error(
                request_id, jsonrpc.INTERNAL_ERROR,
                "Internal error: the request could not be completed")
        dropped = False
        if request_id is not None:
            with self._state_lock:
                self._running.discard(request_id)
                if request_id in self._cancelled:
                    self._cancelled.discard(request_id)
                    dropped = True
        if reply is not None and not dropped:
            self._write(reply)

    def _peek(self, line: str) -> Tuple[Optional[str], Any, Any]:
        """`(method, id, cancelled id)` of a line, without judging it."""
        try:
            message = json.loads(line)
        except ValueError:
            return None, None, None
        if not isinstance(message, dict):
            return None, None, None
        method = message.get("method")
        request_id = message.get("id")
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
            request_id = None
        target = None
        if method == "notifications/cancelled" and isinstance(message.get("params"), dict):
            target = message["params"].get("requestId")
        return method if isinstance(method, str) else None, request_id, target

    def run(self) -> None:
        pool = ThreadPoolExecutor(max_workers=self.workers) if self.workers > 0 else None
        try:
            for raw in self.reader:
                line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
                line = line.strip()
                if not line:
                    continue
                method, request_id, target = self._peek(line)
                if target is not None:
                    with self._state_lock:
                        if target in self._running:
                            self._cancelled.add(target)
                if request_id is not None and method is not None:
                    with self._state_lock:
                        self._running.add(request_id)
                    # The handshake is answered before the next line is read. What it
                    # agrees (the revision the bridge then sends as a header) has to
                    # hold for every request after it, also for a client that writes
                    # its first lines all at once. It may not be cancelled either, so
                    # nothing is lost by not reading on while it runs.
                    if pool is not None and method != "initialize":
                        pool.submit(self._run, line, request_id)
                        continue
                self._run(line, request_id if method is not None else None)
        finally:
            if pool is not None:
                pool.shutdown(wait=True)


class InProcess(object):
    """Messages handled by an `McpServer` in this process, as one fixed caller."""

    def __init__(self, server: Any, request_factory: Callable[[], Any]):
        self.server = server
        self.request_factory = request_factory

    def handle(self, line: str) -> Optional[Dict[str, Any]]:
        return self.server.handle_text(line, self.request_factory(), connection=self)


def _urllib_post(url: str, body: bytes, headers: Dict[str, str], timeout: float
                 ) -> Tuple[int, Dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()) if err.headers else {}, err.read()


def _endpoint(api_url: str) -> str:
    parts = urllib.parse.urlsplit(api_url.strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("the API URL must start with http:// or https://, not %r" % api_url)
    path = parts.path.rstrip("/")
    if not path.endswith("/mcp"):
        path += "/mcp"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _api_error(status: int, body: bytes, request_id: Any) -> Dict[str, Any]:
    """A JSON-RPC error for an HTTP answer that carried none (401, 403, a proxy page)."""
    message = "the server answered HTTP %d" % status
    try:
        parsed = json.loads(body.decode("utf-8"))
        detail = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(detail, dict) and isinstance(detail.get("message"), str):
            message = detail["message"]
    except (ValueError, UnicodeDecodeError):
        pass
    if status == 401:
        message = "Not authenticated: %s Check the API key (TRAILGREP_API_KEY)." % message
    elif status == 403:
        message = "Forbidden: %s The key needs a role with agents:use." % message
    code = status if status in (401, 403, 404, 429) else jsonrpc.INTERNAL_ERROR
    return jsonrpc.error(request_id, code, message)


class HttpBridge(object):
    """Forwards one message to the API server's MCP endpoint and returns the reply."""

    def __init__(self, api_url: str, api_key: str, post: Optional[Post] = None,
                 timeout: float = TIMEOUT_SECONDS):
        self.url = _endpoint(api_url)
        self.api_key = api_key
        self.post = post or _urllib_post
        self.timeout = timeout
        #: The revision a handshake client agreed with the server; sent as a header.
        self.negotiated = None  # type: Optional[str]

    def headers(self, message: Any) -> Dict[str, str]:
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream",
                   "User-Agent": "trailgrep-mcp-stdio"}
        if self.api_key:
            headers["Authorization"] = "Bearer %s" % self.api_key
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            return headers
        method = message["method"]
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        version = meta.get(META_VERSION)
        if isinstance(version, str):
            headers["MCP-Protocol-Version"] = version
            headers["Mcp-Method"] = method
            source = NAME_SOURCES.get(method)
            if source and isinstance(params.get(source), str):
                headers["Mcp-Name"] = encode_header_value(params[source])
        elif self.negotiated and method != "initialize":
            headers["MCP-Protocol-Version"] = self.negotiated
        return headers

    def handle(self, line: str) -> Optional[Dict[str, Any]]:
        try:
            message = json.loads(line)
        except ValueError as err:
            return jsonrpc.error(None, jsonrpc.PARSE_ERROR, "Parse error: %s" % (err,))
        request_id = message.get("id") if isinstance(message, dict) else None
        is_request = isinstance(message, dict) and "method" in message and "id" in message
        try:
            status, _, body = self.post(self.url, line.encode("utf-8"), self.headers(message),
                                        self.timeout)
        except Exception as err:  # noqa: BLE001 - network, TLS, timeout
            if not is_request:
                return None
            return jsonrpc.error(request_id, jsonrpc.INTERNAL_ERROR,
                                 "Could not reach the Trailgrep server at %s: %s"
                                 % (self.url, err))
        if not is_request or status == 202 or not body:
            if is_request and status >= 400:
                return _api_error(status, body, request_id)
            return None
        try:
            reply = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return _api_error(status, body, request_id)
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            return _api_error(status, body, request_id)
        if isinstance(message, dict) and message.get("method") == "initialize":
            result = reply.get("result")
            if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
                self.negotiated = result["protocolVersion"]
        return reply


class HttpProxy(object):
    """`trailgrep mcp --http`: answers one local HTTP request by forwarding it to the API
    server. The client's own `Authorization` header is passed on; without one, the key
    this process was started with is used."""

    _FORWARD = ("authorization", "content-type", "accept", "mcp-protocol-version",
                "mcp-method", "mcp-name")

    def __init__(self, api_url: str, api_key: Optional[str] = None,
                 post: Optional[Post] = None, timeout: float = TIMEOUT_SECONDS,
                 listen_host: str = "127.0.0.1"):
        self.url = _endpoint(api_url)
        self.api_key = api_key
        self.post = post or _urllib_post
        self.timeout = timeout
        self.listen_host = listen_host

    def _origin_ok(self, headers: Dict[str, str]) -> bool:
        origin = headers.get("origin")
        if not origin:
            return True
        try:
            parts = urllib.parse.urlsplit(origin.strip().lower())
        except ValueError:
            return False
        return parts.netloc == (headers.get("host") or "").strip().lower() \
            and parts.scheme in ("http", "https")

    def respond(self, method: str, headers: Dict[str, str], body: bytes
                ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """`(status, headers, body)` for one request. Header names are lower-case."""
        json_type = [("Content-Type", "application/json")]
        if not self._origin_ok(headers):
            return 403, json_type, dumps(jsonrpc.error(
                None, 403, "Forbidden: this Origin may not call the MCP endpoint")).encode()
        if method != "POST":
            return 405, json_type + [("Allow", "POST")], dumps(jsonrpc.error(
                None, jsonrpc.INVALID_REQUEST, "Method not allowed: send each JSON-RPC "
                "message as an HTTP POST")).encode()
        forward = {name: value for name, value in headers.items() if name in self._FORWARD}
        if "authorization" not in forward and self.api_key:
            forward["authorization"] = "Bearer %s" % self.api_key
        try:
            status, _, reply = self.post(self.url, body, forward, self.timeout)
        except Exception as err:  # noqa: BLE001
            return 502, json_type, dumps(jsonrpc.error(
                None, jsonrpc.INTERNAL_ERROR, "Could not reach the Trailgrep server at %s: %s"
                % (self.url, err))).encode()
        return status, (json_type if reply else []), reply


def serve_http(listen: str, proxy: HttpProxy) -> None:  # pragma: no cover - needs a socket
    """Serve `proxy` on `HOST:PORT` until interrupted."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    host, _, port = listen.rpartition(":")
    host = host or "127.0.0.1"

    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if 0 < length <= jsonrpc.MAX_MESSAGE_BYTES else b""
            headers = {name.lower(): value for name, value in self.headers.items()}
            status, out_headers, reply = proxy.respond(self.command, headers, body)
            self.send_response(status)
            for name, value in out_headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_POST = do_GET = do_DELETE = _answer

        def log_message(self, *args: Any) -> None:
            return

    ThreadingHTTPServer((host, int(port)), Handler).serve_forever()


def main(argv: Optional[List[str]] = None, stdin: Any = None, stdout: Any = None,
         stderr: Any = None, environ: Optional[Dict[str, str]] = None,
         post: Optional[Post] = None) -> int:
    """Run `trailgrep mcp`. Returns the process exit status."""
    env = os.environ if environ is None else environ
    err = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(
        prog="trailgrep mcp", description="Run the MCP server for AI agents. It forwards "
        "each message to the API server with your API key.")
    parser.add_argument("--stdio", action="store_true",
                        help="talk over stdin and stdout (the default)")
    parser.add_argument("--http", metavar="HOST:PORT",
                        help="serve streamable HTTP on a local port instead")
    parser.add_argument("--api-url", default=env.get("TRAILGREP_API_URL") or DEFAULT_API_URL)
    parser.add_argument("--api-key", default=env.get("TRAILGREP_API_KEY"))
    try:
        options = parser.parse_args(argv)
    except SystemExit as exit_:
        return int(exit_.code or 0)
    try:
        if options.http:
            serve_http(options.http, HttpProxy(options.api_url, options.api_key, post))
            return 0
        if not options.api_key:
            err.write("trailgrep mcp: no API key. Set TRAILGREP_API_KEY or pass --api-key. Create "
                      "a key with the role `agent` in Settings, API keys.\n")
            return 2
        bridge = HttpBridge(options.api_url, options.api_key, post)
    except ValueError as problem:
        err.write("trailgrep mcp: %s\n" % problem)
        return 2
    reader = stdin if stdin is not None else sys.stdin
    writer = stdout if stdout is not None else sys.stdout
    StdioServer(bridge.handle, reader, writer,
                log=lambda message: err.write(message + "\n")).run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
