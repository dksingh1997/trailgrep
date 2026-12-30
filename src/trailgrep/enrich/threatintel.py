"""Threat intelligence feeds: fetch a feed, turn it into a lookup table, keep it fresh.

    from trailgrep.enrich.threatintel import FEEDS, refresh

    result = refresh("feodo_tracker")            # fetches, writes the table `feodo_tracker`
    result = refresh(FEEDS["cisa_kev"], transport=my_transport, now="2026-12-20T10:00:00Z")

A feed table has the columns `indicator`, `type`, `source`, `first_seen`, `last_seen`,
`confidence`, `tags`, keyed by `indicator` with key type `cidr`, so one table can hold
addresses, networks, domains, URLs and hashes. The `threat_intel` transform step
matches event fields against such tables at ingest, and `lookuptable("name")` uses the
same table in a query.

Built-in feeds are limited to those whose published terms allow anyone to use the
data, including commercially. Each definition records the licence and where it is
stated. Anything else is defined by you with `Feed(...)`, in one of the generic
formats: `plain`, `csv`, `misp`, `stix` and `taxii`.

Nothing here opens a connection on its own: `refresh` sends every request through the
transport it is given, a function from `Request` to `Response`. `urllib_transport()`
is the real one.

A feed's URL is typed in by a user, and the server then fetches it from inside your
network. So a feed is fetched over https only, and never from a private, local or
cloud metadata address, unless the feed says `allow_http` or `allow_private`; the
real transport resolves the name, checks every address it resolves to and connects to
the one it checked (`trailgrep.collect.safeurl`). A redirect is followed at most five
times, each hop is checked the same way, and a hop to another host gets none of the
feed's own headers, because they may carry a key.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import http.client
import io
import re
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin

from trailgrep.collect import safeurl
from trailgrep.core import UTC, TimeError, parse_time, to_rfc3339

from . import indicators as ind
from .stix import TaxiiClient, TaxiiError, parse_stix, stix_indicators
from .tables import (LookupTableChanged, LookupTableError, LookupTableMissing,
                     LookupTableStore, Table, TableInfo, default_store)

COLUMNS = ("indicator", "type", "source", "first_seen", "last_seen", "confidence", "tags")
FORMATS = ("plain", "csv", "feodo", "tor_exits", "cisa_kev", "misp", "stix", "taxii")
DEFAULT_EXPIRE_SECONDS = 30 * 86400
MAX_INDICATORS = 5000000
MAX_RESPONSE_BYTES = 512 * 1024 * 1024
MAX_REDIRECTS = 5
USER_AGENT = "trailgrep-threat-intel/1"
# What a redirect to another host is sent with: nothing the feed's owner typed in.
_KEPT_ON_REDIRECT = ("user-agent", "accept", "accept-encoding")
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_LISTED = re.compile(r"href=\"(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2})\"")


class FeedError(Exception):
    """A feed could not be fetched or is defined wrongly. The table is left as it was."""


class Request(object):
    """One HTTP request: `url`, `method`, `headers` (a dict) and `body` (bytes or None).
    `allow_private` and `allow_http` say what the feed permits (see the module text)."""

    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None, method: str = "GET",
                 body: Optional[bytes] = None, allow_private: bool = False,
                 allow_http: bool = False, shown: Optional[Callable[[str], str]] = None) -> None:
        self.url = url
        self.method = method
        self.headers = dict(headers or {})
        self.body = body
        self.allow_private = allow_private
        self.allow_http = allow_http
        #: How a URL of this request is written in an error text: hidden, and with what a
        #: `${NAME}` stood for put back as the placeholder. A transport that names a URL
        #: in an error calls it.
        self.shown = shown or _hide

    def __repr__(self) -> str:
        return "Request(%s %s)" % (self.method, self.shown(self.url))


class Response(object):
    """One HTTP response: `status`, `headers` (names in lower case) and `body` (bytes)."""

    def __init__(self, status: int, body: bytes = b"",
                 headers: Optional[Dict[str, str]] = None) -> None:
        self.status = status
        self.body = body
        self.headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}


Transport = Callable[[Request], Response]


def urllib_transport(timeout: float = 60.0, max_bytes: int = MAX_RESPONSE_BYTES,
                     resolver: Any = None, connection_factory: Any = None,
                     proxies: Any = None, proxied: Any = None) -> Transport:
    """The transport that really talks to the network.

    Each URL, and each URL a redirect leads to, is checked and resolved by
    `trailgrep.collect.safeurl` and the connection goes to the address that passed. The
    last four arguments replace the resolver, the connection, the proxy lookup and the
    sender used behind a proxy; tests pass them.
    """

    def send(request: Request) -> Response:
        url, method, body = request.url, request.method, request.body
        headers = dict(request.headers)
        shown = getattr(request, "shown", None) or _hide
        allow_private = bool(getattr(request, "allow_private", False))
        allow_http = bool(getattr(request, "allow_http", False))
        origin = None
        for hop in range(MAX_REDIRECTS + 1):
            try:
                scheme, host, port, address = safeurl.plan(
                    url, allow_private, allow_http, "feed", resolver, proxies)
            except safeurl.Refused as err:
                raise FeedError("%s%s" % (
                    "a redirect led somewhere that may not be fetched: " if hop else "", err))
            if origin is None:
                origin = (scheme, host.lower(), port)
            elif (scheme, host.lower(), port) != origin:
                headers = {name: value for name, value in headers.items()
                           if name.lower() in _KEPT_ON_REDIRECT}
            try:
                if address is None:
                    reply = (proxied or safeurl.send_through_proxy)(
                        method, url, headers, body, timeout, max_bytes)
                else:
                    reply = safeurl.send(scheme, host, port, address, method, url, headers,
                                         body, timeout, max_bytes, None, connection_factory)
            except (OSError, http.client.HTTPException) as err:
                raise FeedError("cannot fetch %s: %s" % (shown(url), safeurl.why(err)))
            location = reply.headers.get("location")
            if reply.status in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                if reply.status == 303 or (reply.status in (301, 302) and method != "GET"):
                    method, body = "GET", None
                continue
            if len(reply.body) > max_bytes:
                raise FeedError("%s sent more than %d bytes" % (shown(url), max_bytes))
            return Response(reply.status, reply.body, reply.headers)
        raise FeedError("%s redirected more than %d times" % (shown(request.url), MAX_REDIRECTS))

    return send


class Feed(object):
    """One feed: where it is, how to read it and under which terms it may be used.

    name: identifies the feed; also the lookup table's name unless `table` is set.
    url: the file to fetch; for `taxii` the API root; for `misp` the feed's base URL.
        `${NAME}` in the URL, a header value, the user name, the password or the token
        is replaced by that environment variable when the feed is fetched, so secrets
        stay out of the definition. Only a variable that a secret reference `env:NAME`
        may read is read (`trailgrep.store.secrets.SecretPolicy`).
    format: one of `FORMATS`.
    source: written to the `source` column of every indicator.
    licence, terms_url: the terms the data is published under and where they are
        stated. Recorded in the table's metadata.
    interval_seconds: how often the feed should be refreshed.
    expire_after_seconds: an indicator the feed no longer lists is dropped once its
        `last_seen` is older than this. None keeps delisted indicators for ever.
    max_age_seconds: also drop listed indicators whose `last_seen` is older than this.
    headers: extra request headers. username/password: HTTP basic authentication.
        bearer_token: an `Authorization: Bearer` header.
    options: format-specific settings (see `refresh`).
    allow_http: fetch over plain http. Without it only https is fetched.
    allow_private: the feed is served from your own network (a MISP or TAXII server
        on a private address). Without it a private, loopback or link-local address
        and a local name are refused. A cloud metadata address is refused always.
    """

    FIELDS = ("name", "title", "url", "format", "source", "licence", "terms_url", "table",
              "interval_seconds", "expire_after_seconds", "max_age_seconds", "headers",
              "username", "password", "bearer_token", "options", "allow_private",
              "allow_http")

    def __init__(self, name: str, url: str, format: str, source: Optional[str] = None,
                 title: str = "", licence: str = "", terms_url: str = "",
                 table: Optional[str] = None, interval_seconds: int = 3600,
                 expire_after_seconds: Optional[int] = DEFAULT_EXPIRE_SECONDS,
                 max_age_seconds: Optional[int] = None,
                 headers: Optional[Dict[str, str]] = None, username: Optional[str] = None,
                 password: Optional[str] = None, bearer_token: Optional[str] = None,
                 options: Optional[Dict[str, Any]] = None, allow_private: bool = False,
                 allow_http: bool = False) -> None:
        if not isinstance(name, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", name):
            raise FeedError("invalid feed name %r: use letters, digits, '_' and '-'" % (name,))
        if format not in FORMATS:
            raise FeedError("feed %s: unknown format %r (use one of %s)"
                            % (name, format, ", ".join(FORMATS)))
        if not isinstance(url, str) or not url.lower().startswith(("https://", "http://")):
            raise FeedError("feed %s: 'url' must be an https URL" % (name,))
        for label, value in (("allow_private", allow_private), ("allow_http", allow_http)):
            if not isinstance(value, bool):
                raise FeedError("feed %s: %r must be true or false" % (name, label))
        if url.lower().startswith("http://") and not allow_http:
            raise FeedError("feed %s: 'url' uses plain http, which anyone on the way can "
                            "change; use https, or add allow_http: true to the feed to "
                            "fetch it anyway" % (name,))
        for label, value in (("interval_seconds", interval_seconds),
                             ("expire_after_seconds", expire_after_seconds),
                             ("max_age_seconds", max_age_seconds)):
            if value is not None and (type(value) is not int or value < 0):
                raise FeedError("feed %s: %r must be a whole number of seconds" % (name, label))
        if options is not None and not isinstance(options, dict):
            raise FeedError("feed %s: 'options' must be an object" % (name,))
        self.name = name
        self.title = title or name
        self.url = url
        self.format = format
        self.source = source or name
        self.licence = licence
        self.terms_url = terms_url
        self.table = table or name
        self.interval_seconds = interval_seconds
        self.expire_after_seconds = expire_after_seconds
        self.max_age_seconds = max_age_seconds
        self.headers = dict(headers or {})
        self.username = username
        self.password = password
        self.bearer_token = bearer_token
        self.options = dict(options or {})
        self.allow_private = allow_private
        self.allow_http = allow_http
        if format == "csv" and not (isinstance(self.options.get("mapping"), dict)
                                    and self.options["mapping"].get("indicator")):
            raise FeedError("feed %s: a csv feed needs options.mapping.indicator, the name of "
                            "the column that holds the indicator" % (name,))
        if format == "taxii" and not self.options.get("collection"):
            raise FeedError("feed %s: a taxii feed needs options.collection, the id or title "
                            "of the collection to read" % (name,))

    @classmethod
    def from_dict(cls, values: Dict[str, Any]) -> "Feed":
        """Build a feed from a config object. Unknown keys are refused."""
        if not isinstance(values, dict):
            raise FeedError("a feed definition must be an object")
        unknown = sorted(set(values) - set(cls.FIELDS))
        if unknown:
            raise FeedError("feed definition: unknown key %r (the keys are %s)"
                            % (unknown[0], ", ".join(cls.FIELDS)))
        for required in ("name", "url", "format"):
            if required not in values:
                raise FeedError("feed definition: missing %r" % (required,))
        return cls(**values)

    def to_dict(self) -> Dict[str, Any]:
        """The definition as written, placeholders and all. Passwords and tokens that
        were given directly are replaced by `***`."""
        out = {name: getattr(self, name) for name in self.FIELDS}
        for secret in ("password", "bearer_token"):
            if out[secret] and not _ENV.search(out[secret]):
                out[secret] = "***"
        out["headers"] = {key: (value if _ENV.search(value) or key.lower() in (
            "accept", "user-agent", "content-type") else "***")
            for key, value in self.headers.items()}
        return out


#: The day the terms of the built-in feeds were last read at their `terms_url`.
TERMS_READ_ON = "2026-12-24"

#: The built-in feeds. Terms were read on 2026-12-24; read them again before you rely
#: on a feed, because publishers change their terms.
FEEDS: Dict[str, Feed] = {
    "feodo_tracker": Feed(
        name="feodo_tracker",
        title="abuse.ch Feodo Tracker: botnet command-and-control servers",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        format="feodo", source="abuse.ch Feodo Tracker",
        licence="CC0 (abuse.ch Terms of Use, section 3.4: free for commercial and "
                "non-commercial purposes)",
        terms_url="https://abuse.ch/terms-of-use/",
        interval_seconds=3600, expire_after_seconds=30 * 86400),
    "tor_exit_nodes": Feed(
        name="tor_exit_nodes",
        title="Tor Project: exit relay addresses",
        url="https://collector.torproject.org/recent/exit-lists/",
        format="tor_exits", source="Tor Project exit list",
        licence="CC0 (Tor Metrics: data is freely available under a CC0 no copyright "
                "declaration)",
        terms_url="https://metrics.torproject.org/about.html",
        interval_seconds=3600, expire_after_seconds=7 * 86400,
        options={"latest_from_listing": True}),
    "cisa_kev": Feed(
        name="cisa_kev",
        title="CISA Known Exploited Vulnerabilities catalog",
        url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        format="cisa_kev", source="CISA KEV",
        licence="CC0 1.0 Universal",
        terms_url="https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
        interval_seconds=86400, expire_after_seconds=None),
}


Secrets = Callable[[str], str]


def placeholders(feed: Feed) -> List[Tuple[str, str]]:
    """Every `${NAME}` a feed asks to have filled in from the environment, as
    `(where it is written, NAME)`, in the order a fetch reads them. These are the only
    places a fetch fills in."""
    places = [("URL", feed.url)]
    places.extend(("header %s" % (key,), str(value)) for key, value in feed.headers.items())
    places.extend([("token", feed.bearer_token), ("user name", feed.username),
                   ("password", feed.password)])
    return [(where, name) for where, text in places if isinstance(text, str)
            for name in _ENV.findall(text)]


def default_secrets() -> Secrets:
    """How a `${NAME}` is read when the caller hands nothing in: the way a secret
    reference `env:NAME` is, under the limits of this process's environment
    (`TRAILGREP_SECRET_ENV_ALLOW`). The rule is the store's; there is no other one here."""
    from trailgrep.store.secrets import ENV_PREFIX, SecretPolicy
    policy = SecretPolicy.from_env()
    return lambda name: policy.resolve(ENV_PREFIX + name)


class _Filled(object):
    """What the `${NAME}`s of one feed stand for, read before anything is sent.

    A name that may not be read, or that is not set, stops the fetch here: no request
    goes out. The values are kept so that no error text carries one (`scrub`)."""

    def __init__(self, feed: Feed, secrets: Optional[Secrets]) -> None:
        self.values: Dict[str, str] = {}
        read = secrets or default_secrets()
        for where, name in placeholders(feed):
            if name in self.values:
                continue
            try:
                value = read(name)
            except Exception as err:  # noqa: BLE001 - the policy's refusal, in its words
                raise FeedError(
                    "feed %s: nothing was fetched, because its %s names ${%s}: %s. Allow "
                    "the name, or change the feed" % (feed.name, where, name,
                                                      str(err).rstrip(".")))
            if not isinstance(value, str) or not value:
                raise FeedError("feed %s: nothing was fetched, because its %s names ${%s}: "
                                "the environment variable %s is not set"
                                % (feed.name, where, name, name))
            self.values[name] = value

    def expand(self, text: str) -> str:
        """`text` with each `${NAME}` replaced by what it stands for."""
        return _ENV.sub(lambda match: self.values[match.group(1)], text)

    def scrub(self, text: str) -> str:
        """`text` with every value put back as its placeholder, the longest first."""
        for name, value in sorted(self.values.items(), key=lambda pair: -len(pair[1])):
            for spelled in (value, repr(value)[1:-1]):
                text = text.replace(spelled, "${%s}" % (name,))
        return text

    def shown(self, url: str) -> str:
        """A URL for an error text: placeholders as written, the rest hidden."""
        return _hide(self.scrub(url))


class _Session(object):
    """Sends a feed's requests: adds its headers and authentication, checks the status."""

    def __init__(self, feed: Feed, transport: Transport, filled: _Filled) -> None:
        self.feed = feed
        self.transport = transport
        self.shown = filled.shown
        headers = {"User-Agent": USER_AGENT}
        for key, value in feed.headers.items():
            headers[str(key)] = filled.expand(str(value))
        if feed.bearer_token:
            headers["Authorization"] = "Bearer " + filled.expand(feed.bearer_token)
        elif feed.username is not None:
            pair = "%s:%s" % (filled.expand(feed.username), filled.expand(feed.password or ""))
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode("utf-8")).decode()
        self.headers = headers

    def send(self, url: str, extra: Optional[Dict[str, str]] = None) -> Response:
        headers = dict(self.headers)
        headers.update(extra or {})
        feed = self.feed
        try:
            # As written, before anything is sent; the real transport checks again
            # after it has resolved the name.
            safeurl.check(url, feed.allow_private, feed.allow_http, "feed")
        except safeurl.Refused as err:
            raise FeedError("feed %s: %s is not fetched. %s" % (feed.name, self.shown(url), err))
        try:
            response = self.transport(Request(url, headers, allow_private=feed.allow_private,
                                              allow_http=feed.allow_http, shown=self.shown))
        except FeedError as err:
            text = str(err)
            raise FeedError(text if text.startswith("feed ") else
                            "feed %s: %s" % (feed.name, text))
        except Exception as err:  # noqa: BLE001 - whatever a transport raises is a failed fetch
            raise FeedError("feed %s: cannot fetch %s: %s: %s"
                            % (self.feed.name, self.shown(url), type(err).__name__, err))
        if not isinstance(response, Response):
            raise FeedError("feed %s: the transport returned %r, not a Response"
                            % (self.feed.name, type(response).__name__))
        return response

    def get(self, url: str, extra: Optional[Dict[str, str]] = None) -> Response:
        response = self.send(url, extra)
        if response.status != 200 and not (response.status == 304 and extra):
            raise FeedError("feed %s: %s answered HTTP %s"
                            % (self.feed.name, self.shown(url), response.status))
        return response

    def taxii(self, url: str, headers: Dict[str, str]) -> Tuple[int, Any, bytes]:
        response = self.send(url, headers)
        return response.status, response.headers, response.body


def _hide(url: str) -> str:
    """A URL fit for an error message: without its query string or any long key in it.
    A `${NAME}` stays as it is written: a name is not a secret."""
    return re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z0-9_-]{24,}",
                  lambda match: match.group(0) if match.group(0)[0] == "$" else "***",
                  url.split("?", 1)[0])


# -- fetching ------------------------------------------------------------------------

_NOT_MODIFIED = object()


def _fetch(feed: Feed, transport: Transport, now: str, previous: Dict[str, Any],
           secrets: Optional[Secrets] = None) -> Tuple[Any, Dict[str, Any]]:
    """Fetch and parse a feed. Returns `(indicators or _NOT_MODIFIED, facts to record)`.

    What a `${NAME}` stood for goes out in the request it was written for and nowhere
    else: every error that leaves here names the placeholder in its place."""
    filled = _Filled(feed, secrets)
    try:
        return _fetch_filled(feed, transport, now, previous, filled)
    except FeedError as err:
        raise FeedError(filled.scrub(str(err))) from None
    except Exception as err:  # noqa: BLE001 - only one that would spell a value out
        text = "%s: %s" % (type(err).__name__, err)
        if filled.scrub(text) == text:
            raise
        raise FeedError("feed %s: %s" % (feed.name, filled.scrub(text))) from None


def _fetch_filled(feed: Feed, transport: Transport, now: str, previous: Dict[str, Any],
                  filled: _Filled) -> Tuple[Any, Dict[str, Any]]:
    session = _Session(feed, transport, filled)
    url = filled.expand(feed.url)
    options = feed.options
    facts: Dict[str, Any] = {}
    if feed.format == "taxii":
        client = TaxiiClient(url, session.taxii,
                             int(options.get("page_size") or 1000),
                             int(options.get("max_pages") or 200))
        added_after = options.get("added_after")
        if options.get("incremental") and previous.get("fetched_at"):
            added_after = previous["fetched_at"]
        try:
            collection = client.collection_id(str(options["collection"]))
            objects = list(client.objects(collection, added_after, ["indicator"]))
        except TaxiiError as err:
            raise FeedError("feed %s: %s" % (feed.name, err))
        facts["collection"] = collection
        return list(stix_indicators(objects, now)), facts
    if feed.format == "misp":
        base = url if url.endswith("/") else url + "/"
        manifest = session.get(base + "manifest.json").body
        events = ind.misp_manifest_events(manifest, int(options.get("max_events") or 50))
        found: List[ind.Indicator] = []
        for uuid in events:
            body = session.get(base + uuid + ".json").body
            found.extend(ind.parse_misp_event(body, bool(options.get("only_ids", True))))
        facts["events"] = len(events)
        return found, facts
    if options.get("latest_from_listing"):
        # The URL is a directory of files named by time; the newest one is the feed.
        listing = session.get(url).body.decode("utf-8", "replace")
        names = _LISTED.findall(listing)
        if not names:
            raise FeedError("feed %s: no dated file is listed at %s"
                            % (feed.name, session.shown(url)))
        url = urljoin(url if url.endswith("/") else url + "/", max(names))
        facts["file"] = max(names)
        if previous.get("file") == facts["file"]:
            return _NOT_MODIFIED, facts
    conditional = {}
    if previous.get("etag") and previous.get("url") == feed.url:
        conditional["If-None-Match"] = previous["etag"]
    response = session.get(url, conditional or None)
    if response.status == 304:
        return _NOT_MODIFIED, facts
    if response.headers.get("etag"):
        facts["etag"] = response.headers["etag"]
    body = response.body
    if feed.format == "feodo":
        return list(ind.parse_feodo(body)), facts
    if feed.format == "tor_exits":
        return list(ind.parse_tor_exits(body)), facts
    if feed.format == "cisa_kev":
        return list(ind.parse_cisa_kev(body)), facts
    if feed.format == "stix":
        return list(parse_stix(body, now)), facts
    if feed.format == "csv":
        return list(ind.parse_csv(
            body, options["mapping"], options.get("columns"),
            str(options.get("delimiter") or ","), str(options.get("comment", "#")),
            options.get("default_type"), options.get("type_map"), options.get("tags") or ())), facts
    return list(ind.parse_plain(body, options.get("default_type"),
                                options.get("tags") or ())), facts


# -- merging with what the table already holds ---------------------------------------


def _seconds(text: Any) -> Optional[float]:
    try:
        return parse_time(text).timestamp() if text else None
    except (TimeError, ValueError, OverflowError, TypeError):
        return None


def merge(existing: Dict[str, Dict[str, str]], fetched: Iterable[ind.Indicator], source: str,
          now: str, expire_after: Optional[int],
          max_age: Optional[int] = None) -> Tuple[Dict[str, Dict[str, str]], Dict[str, int]]:
    """Combine a fetch with the rows the table already has.

    - A listed indicator keeps its earliest `first_seen` and gets the feed's `last_seen`,
      or `now` when the feed gives none.
    - An indicator the feed no longer lists stays until its `last_seen` is older than
      `expire_after` seconds, then it is dropped. None means it never is.
    - With `max_age`, listed indicators older than that are dropped as well.

    Returns `(rows by indicator, counts)`; rows are table rows, so `tags` is text.
    """
    rows: Dict[str, Dict[str, str]] = {}
    counts = {"fetched": 0, "added": 0, "updated": 0, "kept": 0, "expired": 0}
    for item in fetched:
        counts["fetched"] += 1
        key = item["indicator"]
        tags = list(item.get("tags") or [])
        row = rows.get(key)
        if row is None:
            old = existing.get(key)
            first = item.get("first_seen") or now
            last = item.get("last_seen") or now
            if old is not None:
                counts["updated"] += 1
                if old.get("first_seen") and old["first_seen"] < first:
                    first = old["first_seen"]
                if old.get("last_seen") and old["last_seen"] > last:
                    last = old["last_seen"]
            else:
                counts["added"] += 1
            rows[key] = {"indicator": key, "type": item["type"], "source": source,
                         "first_seen": first, "last_seen": last,
                         "confidence": item.get("confidence") or "",
                         "tags": ",".join(ind.clean_tags(tags))}
            continue
        # The feed lists the indicator more than once: keep the widest view of it.
        if item.get("first_seen") and item["first_seen"] < row["first_seen"]:
            row["first_seen"] = item["first_seen"]
        if item.get("last_seen") and item["last_seen"] > row["last_seen"]:
            row["last_seen"] = item["last_seen"]
        if item.get("confidence") and int(item["confidence"]) > int(row["confidence"] or -1):
            row["confidence"] = item["confidence"]
        row["tags"] = ",".join(ind.clean_tags(row["tags"].split(",") + tags))
    current = _seconds(now) or 0.0
    for key, old in existing.items():
        if key in rows:
            continue
        seen = _seconds(old.get("last_seen"))
        if expire_after is None or (seen is not None and current - seen <= expire_after):
            rows[key] = {name: old.get(name, "") for name in COLUMNS}
            counts["kept"] += 1
        else:
            counts["expired"] += 1
    if max_age is not None:
        for key in [key for key, row in rows.items()
                    if (_seconds(row["last_seen"]) or 0.0) < current - max_age]:
            del rows[key]
            counts["expired"] += 1
    return rows, counts


def count_types(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """How many indicators of each type (`ip`, `cidr`, `domain`, `url`, a hash, ...)."""
    found: Dict[str, int] = {}
    for row in rows:
        kind = str(row.get("type") or "other")
        found[kind] = found.get(kind, 0) + 1
    return dict(sorted(found.items()))


def fetch(feed: Feed, transport: Optional[Transport] = None, now: Any = None,
          secrets: Optional[Secrets] = None) -> List[ind.Indicator]:
    """Fetch and parse a feed without writing anything: what a refresh would read.
    `secrets` as for `refresh`. Raises FeedError."""
    try:
        when = datetime.now(UTC) if now is None else parse_time(now)
    except TimeError as err:
        raise FeedError("'now' is not a time: %s" % (err,))
    found, _facts = _fetch(feed, transport or urllib_transport(), to_rfc3339(when), {},
                           secrets)
    return list(found)


def table_bytes(rows: Dict[str, Dict[str, str]]) -> bytes:
    """The table file: a CSV with the feed columns, sorted so equal content is equal bytes."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    for key in sorted(rows):
        writer.writerow([rows[key].get(name, "") for name in COLUMNS])
    return out.getvalue().encode("utf-8")


class RefreshResult(object):
    """What a refresh did: `table`, `changed`, `not_modified`, and the counts `fetched`,
    `added`, `updated`, `kept` (delisted but not yet stale), `expired` and `total`."""

    def __init__(self, table: str, changed: bool, not_modified: bool = False,
                 counts: Optional[Dict[str, int]] = None, total: int = 0,
                 info: Optional[TableInfo] = None) -> None:
        counts = counts or {}
        self.table = table
        self.changed = changed
        self.not_modified = not_modified
        self.fetched = counts.get("fetched", 0)
        self.added = counts.get("added", 0)
        self.updated = counts.get("updated", 0)
        self.kept = counts.get("kept", 0)
        self.expired = counts.get("expired", 0)
        self.total = total
        self.info = info

    def to_dict(self) -> Dict[str, Any]:
        return {name: getattr(self, name) for name in (
            "table", "changed", "not_modified", "fetched", "added", "updated", "kept",
            "expired", "total")}

    def __repr__(self) -> str:
        return "RefreshResult(%s)" % (", ".join("%s=%r" % pair for pair in
                                                self.to_dict().items()),)


def refresh(feed: Any, transport: Optional[Transport] = None, now: Any = None,
            store: Optional[LookupTableStore] = None,
            secrets: Optional[Secrets] = None) -> RefreshResult:
    """Fetch a feed and write its lookup table.

    feed: a `Feed` or the name of a built-in one.
    transport: `Request -> Response`; the real network when omitted.
    now: the refresh time (anything `parse_time` reads); the current time when omitted.
    store: where the table goes; the default store when omitted.
    secrets: reads the variable a `${NAME}` names (`name -> value`) and raises when it
        may not be read; `default_secrets()` when omitted. A server hands in the
        policy of its store, so that one rule decides for references and placeholders.

    Raises FeedError when the feed cannot be fetched. The table is replaced atomically
    and only after the whole feed was read, so a failed refresh changes nothing.
    """
    if isinstance(feed, str):
        if feed not in FEEDS:
            raise FeedError("no built-in feed named %r (the built-in feeds are %s)"
                            % (feed, ", ".join(sorted(FEEDS))))
        feed = FEEDS[feed]
    if not isinstance(feed, Feed):
        raise FeedError("give a Feed or the name of a built-in feed")
    transport = transport or urllib_transport()
    store = store or default_store()
    try:
        when = datetime.now(UTC) if now is None else parse_time(now)
    except TimeError as err:
        raise FeedError("'now' is not a time: %s" % (err,))
    now_text = to_rfc3339(when)
    table = _own_table(feed, store)
    fetched, facts = _fetch(feed, transport, now_text,
                            table.info.extra if table is not None else {}, secrets)
    if fetched is _NOT_MODIFIED:
        return RefreshResult(feed.table, False, True, total=len(_by_indicator(table)))
    if len(fetched) > MAX_INDICATORS:
        raise FeedError("feed %s lists more than %d indicators" % (feed.name, MAX_INDICATORS))
    while True:
        rows, counts = merge(_by_indicator(table), fetched, feed.source, now_text,
                             feed.expire_after_seconds, feed.max_age_seconds)
        extra = {"feed": feed.name, "source": feed.source, "url": feed.url,
                 "format": feed.format, "licence": feed.licence, "terms_url": feed.terms_url,
                 "fetched_at": now_text, "counts": counts,
                 "by_type": count_types(rows.values())}
        extra.update(facts)
        data = table_bytes(rows)
        changed = not (table is not None
                       and table.info.checksum == hashlib.sha256(data).hexdigest())
        try:
            # Over the table the rows were merged into, and over no other one.
            info = store.put(feed.table, data, kind="csv", key_column="indicator",
                             key_type="cidr", description=feed.title, extra=extra, now=when,
                             replaces=table.info.version if table is not None else None)
        except LookupTableChanged:
            # Another writer replaced, deleted or made the table while the feed was
            # fetched and merged: rows added through the API, another refresh of this
            # feed. The feed is merged into what is there now and is not fetched again.
            table = _own_table(feed, store)
            continue
        except LookupTableError as err:
            raise FeedError("feed %s: %s" % (feed.name, err))
        return RefreshResult(feed.table, changed, False, counts, len(rows), info)


def _own_table(feed: Feed, store: LookupTableStore) -> Optional[Table]:
    """The feed's table as it is now, loaded, so that its metadata and its rows are of
    one version; None when there is none.

    It is one look, not a question whether the table is there and then a look: the
    table can be deleted between the two. A table that is there and cannot be read
    stays an error, and so does a table that this feed did not write.
    """
    try:
        info: Optional[TableInfo] = store.info(feed.table)
    except LookupTableError:
        return None
    table: Optional[Table] = None
    if info.extra.get("feed") == feed.name:
        try:
            table = store.get(feed.table)
        except LookupTableMissing:
            return None         # deleted this instant: the feed starts from nothing
        info = table.info
    if info.extra.get("feed") != feed.name:
        raise FeedError("feed %s: the lookup table %s exists and was not written by this "
                        "feed; choose another table name" % (feed.name, feed.table))
    return table


def _by_indicator(table: Optional[Table]) -> Dict[str, Dict[str, str]]:
    """The rows of a feed's table by their indicator; none for no table."""
    found: Dict[str, Dict[str, str]] = {}
    for row in (table.rows() if table is not None else ()):
        if row.get("indicator"):
            found[row["indicator"]] = row
    return found


def is_due(feed: Feed, store: LookupTableStore, now: Any = None) -> bool:
    """True when the feed was never fetched or its interval has passed since the last fetch."""
    try:
        info = store.info(feed.table)
    except LookupTableError:
        return True
    last = _seconds(info.extra.get("fetched_at"))
    current = (datetime.now(UTC) if now is None else parse_time(now)).timestamp()
    return last is None or current - last >= feed.interval_seconds


def refresh_due(feeds: Iterable[Feed], transport: Optional[Transport] = None, now: Any = None,
                store: Optional[LookupTableStore] = None,
                secrets: Optional[Secrets] = None) -> Dict[str, Any]:
    """Refresh every feed whose interval has passed. One failing feed does not stop the
    others. Returns `{feed name: RefreshResult or FeedError}` for the feeds it tried."""
    store = store or default_store()
    out: Dict[str, Any] = {}
    for feed in feeds:
        if not is_due(feed, store, now):
            continue
        try:
            out[feed.name] = refresh(feed, transport, now, store, secrets)
        except FeedError as err:
            out[feed.name] = err
    return out
