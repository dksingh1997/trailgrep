"""STIX 2.1 indicators and a TAXII 2.1 client.

STIX indicators carry a pattern such as

    [ipv4-addr:value = '198.51.100.7' OR domain-name:value IN ('a.example.com', 'b.example.com')]

`pattern_values` pulls the plain observable values out of a pattern: IPv4 and IPv6
addresses and networks, domain names, URLs, email addresses and file hashes, compared
with `=`, `IN` or `ISSUBSET`. It does not evaluate the pattern: `AND`, `FOLLOWEDBY`, `MATCHES`,
`LIKE` and time qualifiers are not interpreted, so an indicator that means "this hash
AND that file name" contributes its hash on its own.

`TaxiiClient` reads collections from a TAXII 2.1 server (OASIS TAXII 2.1, sections 4
and 5): discovery, API root, collections, and objects with `added_after`, `limit` and
`next` paging. All requests go through the transport it is given.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote, urlencode

from trailgrep.core import jsondepth, jsonnumber

from .indicators import Indicator, _text, make
from .timestamps import parse_timestamp

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
DEFAULT_PAGE_SIZE = 1000
DEFAULT_MAX_PAGES = 200

# object-type:path  =|IN  'value' | ('a', 'b')
_COMPARISON = re.compile(
    r"([a-z0-9][a-z0-9-]*):((?:[A-Za-z0-9_\-\[\]*]+|'[^']*'|\"[^\"]*\")"
    r"(?:\.(?:[A-Za-z0-9_\-\[\]*]+|'[^']*'|\"[^\"]*\"))*)\s*"
    r"(=|IN|ISSUBSET)\s*"
    r"(\((?:\s*'(?:[^'\\]|\\.)*'\s*,?)+\)|'(?:[^'\\]|\\.)*')", re.IGNORECASE)
_STRING = re.compile(r"'((?:[^'\\]|\\.)*)'")
_HASH_NAMES = {"md5": "md5", "sha1": "sha1", "sha-1": "sha1", "sha256": "sha256",
               "sha-256": "sha256", "sha512": "sha512", "sha-512": "sha512"}
_VALUE_PATHS = {
    ("ipv4-addr", "value"): "ip", ("ipv6-addr", "value"): "ip", ("domain-name", "value"): "domain",
    ("url", "value"): "url", ("email-addr", "value"): "email",
    ("network-traffic", "src_ref.value"): "ip", ("network-traffic", "dst_ref.value"): "ip",
    ("email-message", "sender_ref.value"): "email", ("email-message", "from_ref.value"): "email",
}


def pattern_values(pattern: Any) -> List[Tuple[str, str]]:
    """The `(type, value)` pairs a STIX pattern names. Unknown object paths are skipped."""
    if not isinstance(pattern, str) or len(pattern) > 1000000:
        return []
    out: List[Tuple[str, str]] = []
    for match in _COMPARISON.finditer(pattern):
        kind, path = match.group(1).lower(), match.group(2)
        wanted = _VALUE_PATHS.get((kind, path))
        if wanted is None and kind in ("file", "artifact") and path.startswith("hashes."):
            wanted = _HASH_NAMES.get(path[7:].strip("'\"").lower())
        if wanted is None:
            continue
        for text in _STRING.findall(match.group(4)):
            value = text.replace("\\'", "'").replace("\\\\", "\\")
            if value and (wanted, value) not in out:
                out.append((wanted, value))
    return out


def indicator_objects(document: Any) -> Iterator[Dict[str, Any]]:
    """The `indicator` objects of a STIX bundle, a TAXII envelope or a bare list."""
    if isinstance(document, dict):
        objects = document.get("objects")
        if objects is None and document.get("type") == "indicator":
            objects = [document]
    else:
        objects = document
    for item in objects if isinstance(objects, list) else []:
        if isinstance(item, dict) and item.get("type") == "indicator":
            yield item


def stix_indicators(objects: Any, now: Optional[str] = None) -> Iterator[Indicator]:
    """Indicators from STIX 2.1 indicator objects.

    Skipped: revoked indicators, indicators whose `valid_until` is before `now` (RFC
    3339), and patterns that are not in the STIX pattern language (`pattern_type`).
    `first_seen` is `valid_from` (or `created`), `last_seen` is `modified` (or
    `created`), tags are `indicator_types` and `labels`.
    """
    for item in indicator_objects(objects):
        if item.get("revoked") is True:
            continue
        if str(item.get("pattern_type") or "stix").lower() != "stix":
            continue
        until = parse_timestamp(item.get("valid_until"))
        if now is not None and until is not None and until <= now:
            continue
        tags: List[Any] = []
        for name in ("indicator_types", "labels"):
            values = item.get(name)
            if isinstance(values, list):
                tags.extend(values)
        first = item.get("valid_from") or item.get("created")
        last = item.get("modified") or item.get("created")
        for kind, value in pattern_values(item.get("pattern")):
            found = make(value, kind, first, last, item.get("confidence"), tags, defanged=False)
            if found is not None:
                yield found


def parse_stix(data: Any, now: Optional[str] = None) -> Iterator[Indicator]:
    """A STIX 2.1 bundle (`{"type": "bundle", "objects": [...]}`) as bytes or text."""
    try:
        document = jsondepth.loads(_text(data), None, jsonnumber.loads)
    except (ValueError, RecursionError):
        return
    for found in stix_indicators(document, now):
        yield found


class TaxiiError(Exception):
    """The server did not answer a TAXII request as the protocol says it should."""


class TaxiiClient(object):
    """Reads STIX objects from a TAXII 2.1 server.

    api_root: the API root URL, for example `https://taxii.example.com/api1/`.
    request: `request(url, headers) -> (status, headers, body bytes)`; `threatintel`
        wraps a transport in this shape and adds authentication.
    page_size: the `limit` sent with each objects request.
    max_pages: stop after this many pages, so a server that always says `more` cannot
        keep a refresh running forever.
    """

    def __init__(self, api_root: str, request: Callable[[str, Dict[str, str]], Tuple[int, Any,
                                                                                    bytes]],
                 page_size: int = DEFAULT_PAGE_SIZE, max_pages: int = DEFAULT_MAX_PAGES) -> None:
        self.api_root = api_root if api_root.endswith("/") else api_root + "/"
        self._request = request
        self.page_size = page_size
        self.max_pages = max_pages

    def _get(self, url: str) -> Dict[str, Any]:
        status, _, body = self._request(url, {"Accept": TAXII_MEDIA_TYPE})
        if status != 200:
            raise TaxiiError("TAXII server answered %s for %s" % (status, url))
        try:
            document = jsondepth.loads(_text(body) or "{}", None, jsonnumber.loads)
        except (ValueError, RecursionError) as err:
            raise TaxiiError("TAXII server sent invalid JSON for %s: %s" % (url, err))
        if not isinstance(document, dict):
            raise TaxiiError("TAXII server sent a JSON %s, not an object, for %s"
                             % (type(document).__name__, url))
        return document

    def discovery(self, url: str) -> Dict[str, Any]:
        """The discovery document (`/taxii2/`): `title`, `default`, `api_roots`."""
        return self._get(url)

    def api_root_information(self) -> Dict[str, Any]:
        """`title`, `versions` and `max_content_length` of the API root."""
        return self._get(self.api_root)

    def collections(self) -> List[Dict[str, Any]]:
        """The collections of the API root: `id`, `title`, `can_read`, `media_types`."""
        found = self._get(self.api_root + "collections/").get("collections")
        return [item for item in found if isinstance(item, dict)] if isinstance(found, list) \
            else []

    def collection_id(self, name: str) -> str:
        """The id of a collection given its id or its title."""
        collections = self.collections()
        for item in collections:
            if item.get("id") == name:
                return name
        for item in collections:
            if item.get("title") == name:
                return str(item.get("id"))
        raise TaxiiError("the TAXII server has no collection %r (it has: %s)" % (
            name, ", ".join(str(item.get("title") or item.get("id")) for item in collections)
            or "none"))

    def objects(self, collection: str, added_after: Optional[str] = None,
                types: Optional[List[str]] = None) -> Iterator[Dict[str, Any]]:
        """Every object of a collection, following `more` and `next` across pages.

        added_after: only objects added to the collection after this RFC 3339 time.
        types: only these STIX object types (`match[type]`), for example `["indicator"]`.
        """
        base = "%scollections/%s/objects/" % (self.api_root, quote(collection, safe=""))
        following: Optional[str] = None
        for _ in range(self.max_pages):
            query: List[Tuple[str, str]] = [("limit", str(self.page_size))]
            if added_after:
                query.append(("added_after", added_after))
            if types:
                query.append(("match[type]", ",".join(types)))
            if following is not None:
                query.append(("next", following))
            envelope = self._get(base + "?" + urlencode(query))
            objects = envelope.get("objects")
            for item in objects if isinstance(objects, list) else []:
                if isinstance(item, dict):
                    yield item
            following = envelope.get("next")
            if not envelope.get("more") or not isinstance(following, str) or not following:
                return
        raise TaxiiError("the TAXII collection %s has more than %d pages of %d objects; "
                         "narrow it with added_after" % (collection, self.max_pages,
                                                         self.page_size))
