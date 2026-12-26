"""1Password Events API collector (`1password:events`).

BETA: written from 1Password's public Events API reference and tested only against a
fake transport. It has not been run against a live 1Password account.

API: `POST <base>/api/v2/signinattempts`, `/api/v2/itemusages` and `/api/v2/auditevents`
with a bearer token. The first request sends `{"limit": N, "start_time": <time>}`; every
later one sends `{"cursor": <cursor>}`. The answer is `{"cursor", "has_more", "items"}`.

Unlike the time-window collectors, 1Password hands out a durable cursor that marks an
exact position in the feed, so the collector stores that and asks for "everything after
it". The time of the newest event is kept as well: if 1Password ever rejects the stored
cursor, the feed restarts from that time minus a small overlap, which can repeat a few
events but cannot skip any.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core.timeutil import to_rfc3339

from .base import (LOOKBACK, Collector, ConfigField, Cursor, Event, clean_base_url, json_body,
                   load_streams, to_datetime)
from .errors import AuthError, CollectorError, ConfigError, HttpError, RateLimited, TransportError
from .transport import Request

FEEDS = {
    "signinattempts": "/api/v2/signinattempts",
    "itemusages": "/api/v2/itemusages",
    "auditevents": "/api/v2/auditevents",
}


class OnePasswordEventsCollector(Collector):
    """Polls the sign-in attempt, item usage and audit event feeds."""

    source_type = "1password:events"
    title = "1Password events"
    config_fields = (
        ConfigField("base_url", "Events API URL", required=False,
                    default="https://events.1password.com",
                    help="`https://events.1password.com`, `.ca`, `.eu` or "
                         "`https://events.ent.1password.com`."),
        ConfigField("token", "Bearer token", secret=True),
        ConfigField("feeds", "Feeds", required=False, default=",".join(FEEDS),
                    help="Comma-separated: signinattempts, itemusages, auditevents."),
        LOOKBACK,
    )
    overlap_seconds = 120.0
    page_size = 1000
    max_pages = 20

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")
        feeds = self.config["feeds"]
        if isinstance(feeds, str):
            feeds = feeds.split(",")
        self.feeds = [str(name).strip() for name in feeds if str(name).strip()]
        unknown = [name for name in self.feeds if name not in FEEDS]
        if unknown or not self.feeds:
            raise ConfigError("feeds must be chosen from: %s" % ", ".join(FEEDS))

    def poll(self, cursor: Optional[Cursor] = None) -> Tuple[List[Event], Cursor]:
        """Poll each configured feed once. See `base.py` for the contract."""
        self.errors = []
        states = load_streams(cursor)
        events: List[Event] = []
        for feed in self.feeds:
            found, states[feed], carry_on = self._poll_feed(feed, states.get(feed))
            events.extend(found)
            if not carry_on:
                break
        if self.errors and not events:
            raise self.errors[0]
        return events, {"version": 1, "streams": states}

    def _request(self, feed: str, body: Dict[str, Any]) -> Request:
        headers = {"Authorization": "Bearer %s" % self.config["token"],
                   "Content-Type": "application/json", "Accept": "application/json"}
        return Request("POST", self.base_url + FEEDS[feed], headers,
                       json.dumps(body).encode("utf-8"), timeout=self.request_timeout)

    def _start_body(self, last: Optional[datetime]) -> Dict[str, Any]:
        if last is not None:
            start = last - timedelta(seconds=self.overlap_seconds)
        else:
            start = self.now() - timedelta(seconds=self.lookback_seconds)
        return {"limit": self.page_size, "start_time": to_rfc3339(start)}

    def _poll_feed(self, feed: str, saved: Any) -> Tuple[List[Event], Dict[str, Any], bool]:
        saved = saved if isinstance(saved, dict) else {}
        position = saved.get("cursor") if isinstance(saved.get("cursor"), str) else None
        last = to_datetime(saved.get("last"))
        events: List[Event] = []
        carry_on = True
        for page in range(self.max_pages):
            body = {"cursor": position} if position else self._start_body(last)
            try:
                answer = json_body(self.send(self._request(feed, body)))
            except CollectorError as err:
                if (position and page == 0 and isinstance(err, HttpError)
                        and err.status in (400, 404, 410)):
                    position = None  # the stored cursor was rejected: restart from `last`
                    continue
                self.errors.append(err)
                carry_on = not isinstance(err, (RateLimited, AuthError, TransportError))
                break
            if not isinstance(answer, dict):
                self.errors.append(CollectorError("1Password %s: unexpected response" % feed))
                break
            items = answer.get("items")
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict):
                    continue
                when = to_datetime(item.get("timestamp"))
                if when is not None and (last is None or when > last):
                    last = when
                events.append(item)
            if isinstance(answer.get("cursor"), str) and answer["cursor"]:
                position = answer["cursor"]
            if not answer.get("has_more"):
                break
        state: Dict[str, Any] = {}
        if position:
            state["cursor"] = position
        if last is not None:
            state["last"] = to_rfc3339(last)
        return events, state, carry_on
