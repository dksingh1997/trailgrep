"""URL handling.

Inside the generator every page and asset is named by its *site path*: a path relative to
the site root with no leading slash. A page's site path ends in `/` (`docs/query/syntax/`,
or the empty string for the home page) and is written to `<path>index.html`. Everything
else (`assets/site.css`, `404.html`) is a file path.

`Urls.href` turns a site path into what goes in an `href`. In the default mode that is the
base URL plus the site path. In relative mode it is a relative path with an explicit
`index.html`, so the built site can be opened straight from disk.
"""

import posixpath
import re
from typing import Dict, Optional, Tuple

SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def out_file(site_path: str) -> str:
    """The file a site path is written to."""
    if site_path == "" or site_path.endswith("/"):
        return site_path + "index.html"
    return site_path


def split_target(target: str) -> Tuple[str, str]:
    """Split `path?query#fragment` into (path, fragment). The query is dropped."""
    path, _, fragment = target.partition("#")
    path = path.split("?", 1)[0]
    return path, fragment


class Urls(object):
    def __init__(self, base_url: str = "/", relative: bool = False, site_url: str = "") -> None:
        base_url = base_url.strip() or "/"
        origin = ""
        match = re.match(r"^(https?://[^/]+)(/.*)?$", base_url)
        if match:
            origin = match.group(1)
            base_url = match.group(2) or "/"
        if not base_url.startswith("/"):
            base_url = "/" + base_url
        if not base_url.endswith("/"):
            base_url += "/"
        self.base = base_url
        self.relative = relative
        self.origin = (site_url.strip().rstrip("/") or origin)
        self.versions = {}  # type: Dict[str, str]  # asset site path -> content hash

    def href(self, target: str, current: str) -> str:
        """The href for site path `target` (may carry `#fragment`) on page `current`."""
        path, fragment = split_target(target)
        version = self.versions.get(path)
        suffix = ("?v=" + version if version else "") + ("#" + fragment if fragment else "")
        if not self.relative:
            return self.base + path + suffix
        start = posixpath.dirname(out_file(current))
        relative = posixpath.relpath(out_file(path), start or ".")
        return relative + suffix

    def root(self, current: str) -> str:
        """Prefix that turns a site path into a URL from page `current` (for scripts)."""
        if not self.relative:
            return self.base
        depth = out_file(current).count("/")
        return "../" * depth if depth else "./"

    def resolve(self, href: str, current: str) -> Optional[str]:
        """The inverse of `href`: the site path an internal href points at, with its
        fragment, or None when the href leaves the site (another scheme or host)."""
        if SCHEME_RE.match(href) or href.startswith("//"):
            if self.origin and href.startswith(self.origin + self.base):
                href = href[len(self.origin):]
            else:
                return None
        path, fragment = split_target(href)
        tail = "#" + fragment if fragment else ""
        if path == "":
            return current + tail
        if path.startswith("/"):
            if not path.startswith(self.base):
                if path + "/" == self.base:
                    return tail
                return "\x00outside" + tail  # an absolute path outside the base URL
            site_path = path[len(self.base):]
        else:
            start = posixpath.dirname(out_file(current))
            joined = posixpath.normpath(posixpath.join(start, path))
            if joined == ".":
                joined = ""
            if joined.startswith(".."):
                return "\x00outside" + tail
            site_path = joined + ("/" if path.endswith("/") and joined else "")
        if site_path.endswith("index.html"):
            site_path = site_path[:-len("index.html")]
        return site_path + tail

    def absolute(self, site_path: str) -> str:
        """Full URL for the sitemap. Without a known origin this is only a path."""
        return self.origin + self.base + site_path
