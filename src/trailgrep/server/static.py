"""Static files for the web app, as pure functions over a folder.

    files = StaticFiles("/path/to/web")
    response = files.serve("GET", "/styles/base.css", {"if-none-match": '"..."'})

Rules:

- Only GET and HEAD. Only files inside the folder: `..`, encoded separators, hidden
  files, NUL bytes and links that leave the folder are refused. Only the file types a web
  app needs are served, so sources and notes that sit in the same folder are not.
- A path with no file extension that matches no file gets `index.html`, so a deep link
  opens the app. A missing `.js` or `.css` is a plain 404, never HTML.
- No build step means file names do not change when their content does. Every file is
  therefore sent with `Cache-Control: no-cache` and an `ETag`: the browser asks each time
  and gets `304 Not Modified` when nothing changed.
"""

import os
import urllib.parse
from email.utils import formatdate
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from trailgrep.api import Response

__all__ = ["StaticFiles", "CONTENT_TYPES", "APP_CSP", "is_api_path"]

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".map": "application/json",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".txt": "text/plain; charset=utf-8",
    ".webmanifest": "application/manifest+json",
}
#: Folders inside the web folder that belong to development, not to the product.
PRIVATE_FOLDERS = ("mock", "node_modules", "tests")
#: The policy the web app runs under: its own files only, no inline script or style.
APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
           "font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; "
           "form-action 'self'; frame-ancestors 'none'")
API_PREFIXES = ("/v1/", "/scim/", "/services/", "/mcp/")
API_EXACT = ("/healthz", "/readyz", "/metrics", "/v1", "/mcp", "/scim", "/services")
STREAM_ABOVE = 8 * 1024 * 1024
CHUNK = 64 * 1024


def is_api_path(path: str) -> bool:
    """True for paths the API answers; everything else is the web app."""
    return path in API_EXACT or path.startswith(API_PREFIXES)


def _headers(extra: Iterable[Tuple[str, str]] = ()) -> List[Tuple[str, str]]:
    headers = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
               ("Referrer-Policy", "same-origin"), ("Content-Security-Policy", APP_CSP),
               ("Cross-Origin-Opener-Policy", "same-origin")]
    headers.extend(extra)
    return headers


def _plain(status: int, message: str, extra: Iterable[Tuple[str, str]] = ()) -> Response:
    return Response(status, (message + "\n").encode("utf-8"), "text/plain; charset=utf-8",
                    _headers(list(extra) + [("Cache-Control", "no-store")]))


def _read_chunks(path: str) -> Iterable[bytes]:
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                return
            yield chunk


class StaticFiles(object):
    """Serves one folder. `root` None means no web app is installed."""

    def __init__(self, root: Optional[str], index: str = "index.html"):
        self.root = os.path.realpath(root) if root else None
        self.index = index

    def segments(self, url_path: str) -> Optional[List[str]]:
        """The path as folder and file names, or None when the path is refused: `..`,
        hidden names, NUL, a backslash, bad or double percent-encoding, a private folder."""
        raw = url_path.split("?", 1)[0].split("#", 1)[0]
        try:
            decoded = urllib.parse.unquote(raw, errors="strict")
        except UnicodeDecodeError:
            return None
        if "\x00" in decoded or "\\" in decoded or "%" in decoded:
            return None
        parts = [part for part in decoded.split("/") if part]
        for part in parts:
            if part.startswith("."):
                return None  # "..", "." and hidden files
        if parts and parts[0] in PRIVATE_FOLDERS:
            return None
        return parts

    def resolve(self, url_path: str) -> Optional[str]:
        """The file a URL path names, or None when it must not or cannot be served."""
        if not self.root:
            return None
        parts = self.segments(url_path)
        if parts is None:
            return None
        if not parts:
            parts = [self.index]
        extension = os.path.splitext(parts[-1])[1].lower()
        if extension not in CONTENT_TYPES:
            return None
        candidate = os.path.realpath(os.path.join(self.root, *parts))
        if candidate != self.root and not candidate.startswith(self.root + os.sep):
            return None  # a link that leaves the folder
        return candidate if os.path.isfile(candidate) else None

    def serve(self, method: str, url_path: str,
              headers: Optional[Mapping[str, str]] = None) -> Response:
        """The response for a request outside the API."""
        method = method.upper()
        if method not in ("GET", "HEAD"):
            return _plain(405, "Only GET and HEAD are supported here.", [("Allow", "GET, HEAD")])
        if not self.root:
            return _plain(404, "The web app is not installed on this server. "
                               "The API is under /v1.")
        path = self.resolve(url_path)
        if path is None:
            parts = self.segments(url_path)
            if parts is None or (parts and "." in parts[-1]):
                return _plain(404, "No such file.")  # refused, or a missing asset
            path = self.resolve("/" + self.index)  # a deep link: let the app route it
            if path is None:
                return _plain(404, "No such file.")
        try:
            info = os.stat(path)
        except OSError:
            return _plain(404, "No such file.")
        etag = '"%x-%x"' % (info.st_size, info.st_mtime_ns)
        common = [("ETag", etag), ("Last-Modified", formatdate(info.st_mtime, usegmt=True)),
                  ("Cache-Control", "no-cache")]
        sent = _lower(headers).get("if-none-match")
        if sent and etag in [item.strip().replace("W/", "") for item in sent.split(",")]:
            return Response(304, b"", None, _headers(common))
        content_type = CONTENT_TYPES[os.path.splitext(path)[1].lower()]
        if info.st_size > STREAM_ABOVE:
            body = _read_chunks(path)  # type: object
            common.append(("Content-Length", str(info.st_size)))
        else:
            try:
                with open(path, "rb") as handle:
                    body = handle.read()
            except OSError:
                return _plain(404, "No such file.")
        return Response(200, body, content_type, _headers(common))  # type: ignore[arg-type]


def _lower(headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
    return {str(key).lower(): value for key, value in (headers or {}).items()}
