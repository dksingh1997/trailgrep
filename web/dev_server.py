"""Development server for the Trailgrep web app. Standard library only, Python 3.9.

    python3 web/dev_server.py --port 8290 --demo               the app with the real server, in process
    python3 web/dev_server.py --port 8290 --demo --first-run   start at the first-run setup
    python3 web/dev_server.py --port 8290 --mock               the app with the mock API (fixtures)
    python3 web/dev_server.py --port 8290 --api http://127.0.0.1:8280   proxy /v1 to a real API

It serves the static files in `web/` and answers `/v1/*` in one of three ways, so the
browser always talks to one origin:

  --demo  the real API server (`trailgrep.server.App`) in this process, over a temporary
          data directory and the in-memory engine, seeded with a small data set (see
          mockgen/realapp.py). Sign-in, cookies, the CSRF check, permissions and the
          audit log are the server's own. Nothing is kept when the process ends.
  --mock  the fixtures in `web/mock/` (see mock_api.py). No server code runs.
  --api   forwards to an API server that is already running.

Every response carries a strict Content-Security-Policy.

`handle_request` is a pure function of the request; tests call it without a socket.
"""

import argparse
import os
import posixpath
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple  # noqa: F401 (used in type comments)
from urllib.parse import parse_qsl, unquote, urlsplit

WEB_ROOT = os.path.dirname(os.path.abspath(__file__))
if WEB_ROOT not in sys.path:
    sys.path.insert(0, WEB_ROOT)

from mock_api import MockApi, Response, error  # noqa: E402

# No inline scripts or styles, nothing from another origin, no framing, no plugins.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SECURITY_HEADERS = [
    ("Content-Security-Policy", CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cache-Control", "no-store"),
]
# Only these kinds of file are served. Python, fixtures and notes are not.
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}
PRIVATE_DIRS = ("mock", "mockgen", "__pycache__")
MAX_BODY = 5 * 1024 * 1024
FORWARD_REQUEST_HEADERS = ("accept", "authorization", "content-type", "cookie", "x-csrf-token")
FORWARD_RESPONSE_HEADERS = ("content-disposition", "location", "set-cookie", "www-authenticate")

Transport = Callable[[str, str, Dict[str, str], bytes], Tuple[int, List[Tuple[str, str]], bytes]]


class App(object):
    """What the server answers with: the real server in process (`demo`), a mock API, a
    proxy to a real one, or none of them."""

    def __init__(self, root=WEB_ROOT, mock=None, api_url=None, transport=None, demo=None):
        # type: (str, Optional[MockApi], Optional[str], Optional[Transport], Any) -> None
        self.root = os.path.realpath(root)
        self.mock = mock
        self.api_url = api_url.rstrip("/") if api_url else None
        self.transport = transport or http_transport
        self.demo = demo  # mockgen.realapp.Demo


def http_transport(method, url, headers, body):
    # type: (str, str, Dict[str, str], bytes) -> Tuple[int, List[Tuple[str, str]], bytes]
    """Send one request to the API server. Replaced by a fake in tests."""
    request = urllib.request.Request(url, data=body if method not in ("GET", "HEAD") else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:
            return reply.status, list(reply.getheaders()), reply.read()
    except urllib.error.HTTPError as exc:
        return exc.code, list(exc.headers.items()), exc.read()


def text_response(status, text):
    # type: (int, str) -> Response
    return Response(status, text.encode("utf-8"), "text/plain; charset=utf-8")


def resolve_static(root, url_path):
    # type: (str, str) -> Optional[str]
    """The file a URL path names, or None when it must not be served.

    Refuses anything outside `root`, hidden files, private directories and every
    extension that is not in CONTENT_TYPES.
    """
    path = unquote(url_path)
    if "\x00" in path or "\\" in path:
        return None
    if path.endswith("/"):
        path += "index.html"
    parts = [p for p in posixpath.normpath(path).split("/") if p]
    if not parts or any(p.startswith(".") for p in parts) or parts[0] in PRIVATE_DIRS:
        return None
    if os.path.splitext(parts[-1])[1].lower() not in CONTENT_TYPES:
        return None
    target = os.path.realpath(os.path.join(root, *parts))
    if target != root and not target.startswith(root + os.sep):
        return None  # a symbolic link or an encoded ".." that leads out of the root
    return target if os.path.isfile(target) else None


def serve_static(app, method, path):
    # type: (App, str, str) -> Response
    if method not in ("GET", "HEAD"):
        return text_response(405, "Only GET and HEAD are allowed here.\n")
    target = resolve_static(app.root, path)
    if target is None:
        return text_response(404, "Not found.\n")
    with open(target, "rb") as handle:
        data = handle.read()
    return Response(200, data, CONTENT_TYPES[os.path.splitext(target)[1].lower()])


def proxy(app, method, target, headers, body):
    # type: (App, str, str, Dict[str, str], bytes) -> Response
    forward = dict((k, v) for k, v in headers.items() if k.lower() in FORWARD_REQUEST_HEADERS)
    try:
        status, reply_headers, data = app.transport(method, app.api_url + target, forward, body)
    except (OSError, urllib.error.URLError) as exc:
        return error(502, "api_unreachable", "The API server at %s did not answer (%s). Start it, or run this server with --mock." % (
            app.api_url, getattr(exc, "reason", exc)))
    content_type = next((v for k, v in reply_headers if k.lower() == "content-type"), "application/json; charset=utf-8")
    return Response(status, data, content_type, [(k, v) for k, v in reply_headers if k.lower() in FORWARD_RESPONSE_HEADERS])


def in_process(app, method, target, headers, body):
    # type: (App, str, str, Dict[str, str], bytes) -> Response
    """Hand the request to the real server app. Its own headers come back as they are
    (cookies, request id, the API's security headers); only the framing is ours."""
    status, reply_headers, data, content_type = app.demo.handle(method, target, headers, body)
    kept = [(k, v) for k, v in reply_headers if k.lower() not in ("content-type", "content-length", "connection")]
    return Response(status, data, content_type, kept)


def handle_request(app, method, target, headers=None, body=b""):
    # type: (App, str, str, Optional[Dict[str, str]], bytes) -> Response
    """One request in, one Response out, security headers included."""
    headers = headers or {}
    method = method.upper()
    parts = urlsplit(target)
    path = parts.path or "/"
    if path == "/healthz":
        response = text_response(200, "ok\n")
    elif path == "/v1" or path.startswith("/v1/"):
        if len(body) > MAX_BODY:
            response = error(413, "too_large", "The request body is larger than 5 MB.")
        elif app.demo is not None:
            response = in_process(app, method, target, headers, body)
        elif app.mock is not None:
            response = app.mock.handle(method, path, dict(parse_qsl(parts.query, keep_blank_values=True)), headers, body)
        elif app.api_url:
            response = proxy(app, method, target, headers, body)
        else:
            response = error(503, "no_api", "No API is configured. Start this server with --demo, --mock or --api URL.")
    else:
        response = serve_static(app, method, path)
    if method == "HEAD":
        response.body = b""
    names = set(k.lower() for k, _ in response.headers)
    response.headers += [(k, v) for k, v in SECURITY_HEADERS if k.lower() not in names]
    return response


#: The admin API key `--demo --first-run --setup-state key` starts the server with.
SETUP_KEY = "tgk_0123456789abcdef0123456789abcdef"


def make_demo(first_run=False, live=False, now=None, admin_key=None, fallback=True):
    # type: (bool, bool, Optional[float], Optional[str], bool) -> Any
    """The real server app over a temporary data directory, seeded (mockgen/realapp.py).
    `now` is the moment the data ends: this moment unless given. `admin_key`, with
    `first_run`, starts the server with that admin API key, so setup asks for it.
    `fallback=False` makes a demo package that cannot be loaded an error instead of a
    reason for the small seeding (the web tests ask for that)."""
    import time
    from mockgen import realapp
    return realapp.build(now=time.time() if now is None else now, first_run=first_run, live=live, admin_key=admin_key,
                         fallback=fallback)


def demo_notes(demo):
    # type: (Any) -> List[str]
    """What to tell the person who started the demo: what is in it and how to sign in."""
    from mockgen import realapp
    seeded = demo.seeded
    if demo.first_run:
        return ["  An empty workspace with no administrator yet: the app opens at first-run setup."]
    lines = ["  Data from %s%s" % (seeded.get("by"), " (%s)" % seeded["why"] if seeded.get("why") else ""),
             "  %d events of %d source types in %s" % (seeded.get("events", 0), len(seeded.get("source_types") or []),
                                                     ", ".join(seeded.get("indexes") or [])),
             "  %d rules, %d alerts, %d cases" % (seeded.get("rules", 0), seeded.get("alerts", 0), seeded.get("cases", 0))]
    lines.append("  Sign in with the password %s as:" % realapp.PASSWORD)
    for role in ("admin", "detection_engineer", "analyst", "reader", "ingest"):
        lines.append("    %-22s %s" % (realapp.PEOPLE[role][0], role))
    return lines


def make_handler(app):
    # type: (App) -> Any
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "trailgrep-dev"

        def _serve(self):
            # type: () -> None
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > MAX_BODY:
                body = b"x" * (MAX_BODY + 1)  # refused by handle_request without reading it
                self.close_connection = True
            else:
                body = self.rfile.read(length) if length > 0 else b""
            response = handle_request(app, self.command, self.path, dict(self.headers.items()), body)
            self.send_response(response.status)
            for key, value in response.headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response.body)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        def log_message(self, fmt, *args):
            # type: (str, *Any) -> None
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    return Handler


def main(argv=None):
    # type: (Optional[List[str]]) -> int
    parser = argparse.ArgumentParser(description="Serve the Trailgrep web app for development.")
    parser.add_argument("--port", type=int, default=8290)
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
    parser.add_argument("--demo", action="store_true", help="answer /v1 with the real server, in this process, over throwaway demo data")
    parser.add_argument("--mock", action="store_true", help="answer /v1 from the fixtures in web/mock/")
    parser.add_argument("--first-run", action="store_true", help="with --demo or --mock: start with no administrator, to see the setup flow")
    parser.add_argument("--setup-state", choices=("local", "key", "remote"), default="local",
                        help="with --first-run: 'key' makes setup ask for the admin API key (with --mock it is the one in "
                             "web/mock/_first_run.json; with --demo it is 'tgk_0123456789abcdef0123456789abcdef'); 'remote' (with --mock) "
                             "acts as a server that takes setup only from its own machine")
    parser.add_argument("--api", metavar="URL", help="forward /v1 to this API server instead")
    args = parser.parse_args(argv)
    if sum(1 for chosen in (args.demo, args.mock, args.api) if chosen) > 1:
        parser.error("Choose one of --demo, --mock and --api.")
    mock = MockApi(os.path.join(WEB_ROOT, "mock"), first_run=args.setup_state if args.first_run else False) if args.mock else None
    demo = make_demo(first_run=args.first_run, live=True, admin_key=SETUP_KEY if args.first_run and args.setup_state == "key" else None) if args.demo else None
    app = App(mock=mock, api_url=args.api, demo=demo)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(app))
    mode = "the real server over demo data" if demo else "mock API" if mock else ("API at %s" % args.api if args.api else "no API (static files only)")
    print("Trailgrep web app: http://%s:%d/  (%s)" % (args.host, args.port, mode))
    if demo is not None:
        for line in demo_notes(demo):
            print(line)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
        if demo is not None:
            demo.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
