"""`--serve`: a small preview server on top of `http.server`.

It serves the output folder under the base URL and answers unknown paths with the built
404 page. For local preview only.
"""

import http.server
import os
import posixpath
import sys
import urllib.parse
from typing import Optional, Tuple


def locate(out: str, base: str, request_path: str) -> Tuple[int, Optional[str]]:
    """Map a request path to (status, file). The file is None when there is nothing to
    send; a 301 means "add a trailing slash"."""
    path = urllib.parse.unquote(request_path.split("?", 1)[0].split("#", 1)[0])
    if not path.startswith("/"):
        path = "/" + path
    if path + "/" == base:
        return 301, None
    not_found = os.path.join(out, "404.html")
    missing = (404, not_found if os.path.isfile(not_found) else None)
    if not path.startswith(base):
        return missing
    relative = posixpath.normpath("/" + path[len(base):]).lstrip("/")
    if relative.startswith(".."):
        return missing
    target = os.path.join(out, *relative.split("/")) if relative else out
    if os.path.isdir(target):
        if not path.endswith("/"):
            return 301, None
        target = os.path.join(target, "index.html")
    if os.path.isfile(target):
        return 200, target
    return missing


class Handler(http.server.SimpleHTTPRequestHandler):
    out = ""
    base = "/"

    def send_head(self):  # type: ignore[no-untyped-def]
        status, target = locate(self.out, self.base, self.path)
        if status == 301:
            self.send_response(301)
            self.send_header("Location", self.path.split("?", 1)[0] + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if target is None:
            self.send_error(404, "Not found")
            return None
        handle = open(target, "rb")
        size = os.fstat(handle.fileno()).st_size
        self.send_response(status)
        self.send_header("Content-Type", self.guess_type(target))
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return handle


def run(out: str, host: str, port: int, base: str) -> int:
    Handler.out = os.path.abspath(out)
    Handler.base = base
    try:
        server = http.server.ThreadingHTTPServer((host, port), Handler)
    except OSError as exc:
        sys.stderr.write("Cannot listen on %s:%d: %s\n" % (host, port, exc))
        return 1
    print("Serving %s at http://%s:%d%s (Ctrl+C to stop)" % (out, host, port, base))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
