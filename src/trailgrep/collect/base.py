"""Collector base classes.

A collector polls one vendor API for one source type. The contract is small:

    events, cursor = collector.poll(cursor)

- `cursor` is None on the first poll, otherwise the value the previous poll returned.
  It is a JSON-serialisable dict and is opaque to the caller. It never holds secrets.
- Delivery is at-least-once. The caller must store the events first and the cursor
  second; if it crashes in between, the next poll reads those events again.
- Each poll re-reads a small overlap window before the newest event it has seen, to
  catch events the vendor published late. Events already delivered from that window
  are remembered in the cursor and dropped, so the overlap rarely causes duplicates.
- A poll that fails before reading anything raises a `CollectorError` and the caller
  keeps its old cursor. A poll that fails part-way returns what it has, with a cursor
  that resumes from there, and records the failure in `collector.errors`.

All HTTP goes through the injected transport (see `transport.py`).
"""

from __future__ import annotations

import email.utils
import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from trailgrep.core.timeutil import TimeError, UTC, from_epoch, parse_rfc3339, to_rfc3339

from . import safeurl
from .errors import (AuthError, CollectorError, ConfigError, HttpError, RateLimited,
                     TransportError, UrlRefused)
from .transport import Request, Response, Transport, checked_transport, strip_query

Event = Dict[str, Any]
Cursor = Dict[str, Any]

_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$")
_NUMBER = re.compile(r"^\d+(\.\d+)?$")
_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="?([^";,]+)"?')
# Settings every collector reads besides its own fields. Both are off unless an
# administrator turns them on for one connection (the API asks for `settings:write`).
NETWORK_FLAGS = ("allow_private", "allow_http")
# A saved page token that the vendor no longer accepts comes back as one of these.
_STALE_PAGE_STATUSES = (400, 404, 410)


@dataclass(frozen=True)
class ConfigField:
    """One setting a collector needs. `secret` fields must be stored encrypted and never
    shown again or logged."""

    name: str
    label: str
    secret: bool = False
    required: bool = True
    default: Any = None
    help: str = ""


LOOKBACK = ConfigField(
    "lookback_hours", "First poll looks back (hours)", required=False, default=24,
    help="How much history to read the first time. Later polls continue from the cursor.")


def clean_host(value: Any, field_name: str) -> str:
    """Return a bare lower-case host name; accepts and strips `https://` and a trailing `/`."""
    host = str(value).strip()
    if host.lower().startswith("https://"):
        host = host[len("https://"):]
    host = host.rstrip("/")
    if not _HOST.match(host):
        raise ConfigError("%s must be a host name such as example.com, without a path" % field_name)
    return host.lower()


def clean_base_url(value: Any, field_name: str) -> str:
    """Return an `https://host[/path]` base URL without a trailing slash."""
    url = str(value).strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.query or parts.fragment:
        raise ConfigError("%s must be a URL such as https://api.example.com" % field_name)
    return url


def to_datetime(value: Any) -> Optional[datetime]:
    """Parse an RFC 3339 string or an epoch number (seconds or milliseconds); None if neither."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            return from_epoch(value)
        if isinstance(value, str):
            text = value.strip()
            return from_epoch(float(text)) if _NUMBER.match(text) else parse_rfc3339(text)
    except TimeError:
        return None
    return None


def millis(value: datetime) -> int:
    """Epoch milliseconds of a datetime."""
    return int(round(value.timestamp() * 1000))


def next_link(response: Response) -> Optional[str]:
    """The `rel="next"` URL of an RFC 8288 `Link` header, or None."""
    for url, rel in _LINK.findall(response.header("link") or ""):
        if rel.strip().lower() == "next":
            return url
    return None


def json_body(response: Response) -> Any:
    """Decode a JSON response body. Raises CollectorError when it is not JSON."""
    try:
        return response.json()
    except ValueError:
        raise CollectorError("HTTP %d response is not JSON" % response.status)


class ContentIds:
    """Ids for records that carry none: a digest of the record's content.

    Two identical records in one answer are told apart by a running number, so both get
    through. Call `reset` at the start of every query (a request without a page token),
    so that a record read again by a later query gets the same id as before.
    """

    def __init__(self) -> None:
        self._copies: Dict[str, int] = {}

    def reset(self) -> None:
        """Start numbering identical records from zero again."""
        self._copies = {}

    def of(self, event: Any) -> Optional[str]:
        """The id of one record; None when the record cannot be serialised."""
        try:
            text = json.dumps(event, sort_keys=True, default=str)
        except (TypeError, ValueError):
            return None
        digest = hashlib.sha1(text.encode("utf-8")).hexdigest()[:24]
        copy = self._copies.get(digest, 0)
        self._copies[digest] = copy + 1
        return "%s#%d" % (digest, copy)


class Collector:
    """Base class for all collectors. Subclasses set the class attributes and write `poll`.

    source_type: the `_type` of the events this collector returns.
    config_fields: the settings it needs; `secret=True` marks credentials.
    """

    source_type = ""
    title = ""
    config_fields: Tuple[ConfigField, ...] = ()

    request_timeout = 30.0
    max_retries = 3          # extra attempts per request after the first
    max_wait = 60.0          # longest pause the collector sits out inside one poll
    backoff_seconds = 2.0    # first pause when the vendor gives no retry-after; doubles
    # Headers that carry the epoch second at which a rate limit resets.
    rate_limit_reset_headers: Tuple[str, ...] = ()

    def __init__(self, config: Dict[str, Any], transport: Optional[Transport] = None,
                 clock: Optional[Callable[[], float]] = None,
                 sleep: Optional[Callable[[float], None]] = None,
                 token_provider: Optional[Callable[[], str]] = None):
        """
        config: values for `config_fields`.
        transport: callable `Request -> Response`; `checked_transport` when omitted.
        clock, sleep: `time.time` and `time.sleep` replacements, for tests.
        token_provider: returns a ready access token, for collectors that do not hold
            long-lived credentials themselves.
        """
        self.config = self.validate_config(config)
        # `allow_private`: the vendor's API is on a private network (a self-managed
        # GitLab, a GitHub Enterprise Server). `allow_http`: it has no TLS.
        self.allow_private = flag_on(config, "allow_private")
        self.allow_http = flag_on(config, "allow_http")
        self.transport = transport or checked_transport
        self.clock = clock or time.time
        self.sleep = sleep or time.sleep
        self.token_provider = token_provider
        self.errors: List[CollectorError] = []
        hours = self.config.get("lookback_hours")
        try:
            hours = 24.0 if hours is None else max(0.0, float(hours))
        except (TypeError, ValueError):
            raise ConfigError("lookback_hours must be a number")
        self.lookback_seconds = hours * 3600.0
        self.configure()

    def configure(self) -> None:
        """Hook for subclasses: check config values and derive URLs. Raises ConfigError."""

    # -- configuration ------------------------------------------------------------------

    @classmethod
    def config_schema(cls) -> List[Dict[str, Any]]:
        """The config fields as plain dicts, for an API or a settings form."""
        return [
            {"name": f.name, "label": f.label, "secret": f.secret, "required": f.required,
             "default": f.default, "help": f.help}
            for f in cls.config_fields
        ]

    @classmethod
    def secret_fields(cls) -> List[str]:
        """Names of the config fields that hold credentials."""
        return [f.name for f in cls.config_fields if f.secret]

    @classmethod
    def validate_config(cls, config: Any) -> Dict[str, Any]:
        """Apply defaults and check required fields. Raises ConfigError naming what is missing."""
        if not isinstance(config, dict):
            raise ConfigError("%s: config must be an object" % cls.source_type)
        out: Dict[str, Any] = {}
        missing = []
        for spec in cls.config_fields:
            value = config.get(spec.name)
            if isinstance(value, str):
                value = value.strip()
            if value is None or value == "":
                if spec.required:
                    missing.append(spec.name)
                value = spec.default
            out[spec.name] = value
        if missing:
            raise ConfigError("%s: missing config field(s): %s"
                              % (cls.source_type, ", ".join(missing)))
        return out

    # -- polling ------------------------------------------------------------------------

    def poll(self, cursor: Optional[Cursor] = None) -> Tuple[List[Event], Cursor]:
        """Return `(new events, new cursor)`. See the module docstring for the contract."""
        raise NotImplementedError

    def now(self) -> datetime:
        """The current time from the injected clock."""
        return datetime.fromtimestamp(self.clock(), UTC)

    # -- HTTP ---------------------------------------------------------------------------

    def is_rate_limited(self, response: Response) -> bool:
        """True when a response means "slow down". Vendors that use 403 for this override it."""
        return response.status == 429

    def retry_after(self, response: Response) -> Optional[float]:
        """Seconds the vendor asks us to wait, from `Retry-After` or a reset header."""
        now = self.clock()
        value = (response.header("retry-after") or "").strip()
        if value:
            try:
                return max(0.0, float(value))
            except ValueError:
                pass
            try:
                when = email.utils.parsedate_to_datetime(value)
                if when.tzinfo is None:
                    when = when.replace(tzinfo=UTC)
                return max(0.0, when.timestamp() - now)
            except (TypeError, ValueError, IndexError):
                pass
        for name in self.rate_limit_reset_headers:
            value = (response.header(name) or "").strip()
            try:
                return max(0.0, float(value) - now)
            except ValueError:
                continue
        return None

    def send(self, request: Request) -> Response:
        """Send one request and return a successful response.

        Retries network failures, 5xx answers and rate limits, pausing with the injected
        `sleep`. A rate limit whose wait is longer than `max_wait` is not sat out: it
        raises `RateLimited` with the wait, so the scheduler can come back later.
        Raises AuthError on 401 and 403, HttpError on any other error status.
        """
        self._check_url(request.url)
        request.allow_private, request.allow_http = self.allow_private, self.allow_http
        where = "%s %s" % (request.method, strip_query(request.url))
        attempt = 0
        while True:
            attempt += 1
            pause = min(self.backoff_seconds * (2 ** (attempt - 1)), self.max_wait)
            try:
                response = self.transport(request)
            except TransportError:
                if attempt > self.max_retries:
                    raise
                self.sleep(pause)
                continue
            if self.is_rate_limited(response):
                wait = self.retry_after(response)
                if attempt > self.max_retries or (wait is not None and wait > self.max_wait):
                    raise RateLimited(response.status, "rate limited on %s" % where, wait)
                self.sleep(max(wait, 1.0) if wait is not None else pause)
                continue
            if response.status >= 500:
                if attempt > self.max_retries:
                    raise HttpError(response.status, "%s: %s" % (where, self._detail(response)))
                self.sleep(pause)
                continue
            if response.status in (401, 403):
                raise AuthError(response.status, "%s: %s" % (where, self._detail(response)))
            if response.status >= 300:
                raise HttpError(response.status, "%s: %s" % (where, self._detail(response)))
            return response

    def secret_values(self) -> List[str]:
        """Every credential this collector holds, so error text can be cleared of them."""
        return [str(self.config[name]) for name in self.secret_fields()
                if self.config.get(name) not in (None, "")]

    def redact(self, text: str) -> str:
        """`text` with any credential replaced, for vendors that echo one in an error body."""
        for secret in self.secret_values():
            if len(secret) >= 4:
                text = text.replace(secret, "[redacted]")
        return text

    def _detail(self, response: Response) -> str:
        return self.redact(_snippet(response))

    def same_site(self, url: Any, base_url: str) -> str:
        """Return `url` when it points at the host of `base_url`; raise otherwise.

        Guards links that come from a response or a stored cursor, so a credential is
        never sent to a host the configuration did not name.
        """
        if not isinstance(url, str) or (urlsplit(url).hostname or "").lower() != (
                urlsplit(base_url).hostname or "").lower():
            raise CollectorError("%s: refusing to follow a link to another host" % self.source_type)
        return url

    def _check_url(self, url: str) -> None:
        """Refuse a URL as written: plain http, a private or local address, a cloud
        metadata address. The transport checks again after resolving the name."""
        try:
            safeurl.check(url, self.allow_private, self.allow_http, "connection")
        except safeurl.Refused as err:
            raise UrlRefused("refusing to send a request to %s: %s"
                             % (_place(url), str(err).rstrip(".")))


def flag_on(config: Any, name: str) -> bool:
    """A yes/no setting: true only for `true` (or the text "true", "yes", "1", "on")."""
    value = config.get(name) if isinstance(config, dict) else None
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "on")
    return value is True


def _place(url: str) -> str:
    """The scheme and host of a URL, for an error message: no path, query or password."""
    try:
        parts = urlsplit(url)
        return "%s://%s" % (parts.scheme, parts.hostname or "")
    except ValueError:
        return "that URL"


def _snippet(response: Response) -> str:
    """The start of an error body, on one line, for an error message."""
    return " ".join(response.text()[:200].split()) or "(empty body)"


# -- cursor helpers ----------------------------------------------------------------------


def _stored_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return parse_rfc3339(value)
    except TimeError:
        return None


def _load_seen(value: Any) -> Dict[str, int]:
    seen: Dict[str, int] = {}
    if isinstance(value, list):
        for entry in value:
            if (isinstance(entry, (list, tuple)) and len(entry) == 2
                    and isinstance(entry[0], int) and isinstance(entry[1], str)):
                seen[entry[1]] = entry[0]
    return seen


def _dump_seen(seen: Dict[str, int], since: datetime, limit: int) -> List[List[Any]]:
    floor = millis(since)
    kept = sorted((when, ident) for ident, when in seen.items() if when >= floor)
    return [[when, ident] for when, ident in kept[-limit:]]


def _is_stale_page(err: CollectorError) -> bool:
    """True when the first request of a resumed query failed because of its page token:
    the vendor rejected it, or the collector itself refused to use it."""
    if isinstance(err, HttpError):
        return err.status in _STALE_PAGE_STATUSES
    return not isinstance(err, TransportError)


def load_streams(cursor: Any) -> Dict[str, Any]:
    """The per-stream states of a cursor; an empty dict for None or anything unexpected."""
    if isinstance(cursor, dict) and isinstance(cursor.get("streams"), dict):
        return dict(cursor["streams"])
    return {}


class WindowCollector(Collector):
    """A collector for APIs that answer "events since T", one page at a time.

    Subclasses describe the API with four small methods; this class owns paging, the
    overlap window, duplicate suppression and the cursor.

    The cursor keeps, for each stream:
      since   lower time bound of the next query, already moved back by the overlap
      seen    `[epoch ms, id]` of events delivered at or after `since`
      resume  only while a query is unfinished: its next page token, its upper bound
              and the newest event time it has seen so far

    ascending: True when the API returns oldest first. Then `since` may advance after
        every page. For newest-first APIs it advances only when a query is read to its
        end, because the unread pages hold the older events.
    max_window_seconds: for vendors that refuse a query longer than this. The collector
        then walks from `since` to now in windows of at most this length.
    max_age_seconds: for vendors that refuse a start time older than this. Events the
        vendor no longer serves cannot be read, so a collector that was stopped for
        longer than this has a gap.
    """

    ascending = True
    overlap_seconds = 120.0
    lag_seconds = 0.0             # query up to `now - lag` for vendors that publish late
    max_window_seconds: Optional[float] = None
    max_age_seconds: Optional[float] = None
    idle_window_seconds = 7 * 86400.0  # with no events at all, never ask further back than this
    max_pages = 20                # pages read in one poll; the rest wait for the next poll
    max_seen = 5000               # ids remembered per stream

    # -- what a subclass provides -------------------------------------------------------

    def streams(self) -> List[str]:
        """Names of the independent feeds to poll, each with its own cursor state."""
        return ["events"]

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        """The request for one page. `page` is None for the first page of a query."""
        raise NotImplementedError

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        """Return `(events, next page token)`; the token is None on the last page."""
        raise NotImplementedError

    def event_id(self, event: Event) -> Optional[str]:
        """A stable id for duplicate suppression, or None to always deliver the event."""
        return None

    def event_time(self, event: Event) -> Optional[datetime]:
        """The event's time, which moves the cursor; None leaves the cursor alone."""
        return None

    def expand(self, stream: str, item: Event) -> List[Event]:
        """The events that one listed item stands for; the item itself by default.

        For APIs that list packages of events (a content blob, an export file), fetch
        the package here. `event_id` and `event_time` then describe the package, and a
        package counts as delivered only when this returns. If it raises a
        `CollectorError` the poll stops there and the cursor does not move past the
        package, so the next poll lists and fetches it again.
        """
        return [item]

    # -- polling ------------------------------------------------------------------------

    def poll(self, cursor: Optional[Cursor] = None) -> Tuple[List[Event], Cursor]:
        """Poll every stream once. See the module docstring for the contract."""
        self.errors = []
        states = load_streams(cursor)
        events: List[Event] = []
        for stream in self.streams():
            found, states[stream], carry_on = self._poll_stream(stream, states.get(stream))
            events.extend(found)
            if not carry_on:
                break
        if self.errors and not events:
            raise self.errors[0]
        return events, {"version": 1, "streams": states}

    def _window_end(self, since: datetime, fresh_until: datetime) -> datetime:
        """The upper bound of a query that starts at `since`."""
        if self.max_window_seconds is None:
            return fresh_until
        return min(fresh_until, since + timedelta(seconds=self.max_window_seconds))

    def _poll_stream(self, stream: str, saved: Any) -> Tuple[List[Event], Dict[str, Any], bool]:
        """Read one stream. Returns `(events, new state, whether to try the next stream)`."""
        now = self.now()
        saved = saved if isinstance(saved, dict) else {}
        since = _stored_time(saved.get("since")) or now - timedelta(seconds=self.lookback_seconds)
        if self.max_age_seconds is not None:
            since = max(since, now - timedelta(seconds=self.max_age_seconds))
        seen = _load_seen(saved.get("seen"))
        fresh_until = now - timedelta(seconds=self.lag_seconds)
        until, page, newest = self._window_end(since, fresh_until), None, None
        resume = saved.get("resume")
        if isinstance(resume, dict) and resume.get("page") is not None:
            page = resume["page"]
            until = _stored_time(resume.get("until")) or fresh_until
            newest = _stored_time(resume.get("newest"))
        resumed = page is not None

        events: List[Event] = []
        pages = 0
        finished = False
        carry_on = True
        held = False  # an item could not be expanded: the lower bound must not pass it
        while pages < self.max_pages:
            try:
                response = self.send(self.build_request(stream, since, until, page))
                items, next_page = self.parse_page(stream, response)
            except CollectorError as err:
                if resumed and pages == 0 and _is_stale_page(err):
                    # The saved page token is no longer valid. Start the window again;
                    # `seen` drops what was already delivered.
                    resumed = False
                    until, page, newest = self._window_end(since, fresh_until), None, None
                    continue
                self.errors.append(err)
                carry_on = not isinstance(err, (RateLimited, AuthError, TransportError))
                break
            pages += 1
            for item in items:
                if not isinstance(item, dict):
                    continue
                when = self.event_time(item)
                ident = self.event_id(item)
                if ident is not None and ident in seen:
                    if when is not None and (newest is None or when > newest):
                        newest = when
                    continue
                try:
                    found = self.expand(stream, item)
                except CollectorError as err:
                    self.errors.append(err)
                    carry_on = not isinstance(err, (RateLimited, AuthError, TransportError))
                    held = True
                    break
                if when is not None and (newest is None or when > newest):
                    newest = when
                if ident is not None:
                    seen[ident] = millis(when if when is not None else now)
                events.extend(found)
            if held:
                page = None  # read this window again; `seen` drops what was delivered
                break
            page = next_page
            if page is None:
                if self.max_window_seconds is None or until >= fresh_until:
                    finished = True
                    break
                # A window cut short by `max_window_seconds` lies wholly in the past and
                # has been read to its end: carry on with the next one.
                edge = until - timedelta(seconds=self.overlap_seconds)
                since = edge if edge > since else until
                until = self._window_end(since, fresh_until)

        new_since = since
        if newest is not None and (finished or self.ascending) and not held:
            new_since = max(new_since, newest - timedelta(seconds=self.overlap_seconds))
        if finished:
            new_since = max(new_since, until - timedelta(seconds=self.idle_window_seconds))
        state: Dict[str, Any] = {
            "since": to_rfc3339(new_since),
            "seen": _dump_seen(seen, new_since, self.max_seen),
        }
        if not finished and page is not None:
            state["resume"] = {
                "page": page,
                "until": to_rfc3339(until),
                "newest": to_rfc3339(newest) if newest is not None else None,
            }
        return events, state, carry_on
