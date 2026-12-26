"""Sublime Security collectors: audit log (`sublime:audit`) and flagged message groups
(`sublime:messages`).

Documentation:
https://docs.sublime.security/reference/authentication
https://docs.sublime.security/reference/listeventsinauditlog
https://docs.sublime.security/reference/getmessagegroupsiemsummary

BETA: written from Sublime Security's public API reference and tested only against a
fake transport. Neither collector has been run against a live Sublime deployment.

Both use `Authorization: Bearer <API key>` against the base URL of the deployment
(`https://platform.sublime.security` for Sublime Cloud).

Audit log: `GET /v0/audit-log/events` with `created_at[gte]` (inclusive),
`created_at[lt]` (exclusive), `limit` (at most 500) and `offset`. The answer is
`{"events": [...], "count": N, "total": N}`.

Message events: Sublime's per-message event feed is an export to S3, not an API. What
the API offers for a SIEM is `GET /v0/message-groups/siem-summary`: one reduced record
per flagged message group, newest first, with `timestamp__gte`, `timestamp__lt`,
`limit` (at most 1000) and `cursor`. A group is delivered again whenever a new message
joins it, because its newest-message time (`last_seen`) is the sort key. When the
answer says `truncated`, the remainder is read with a lower `timestamp__lt`, as the
reference describes.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, clean_base_url, json_body, to_datetime
from .errors import CollectorError
from .transport import Request, Response

_BASE = ConfigField("base_url", "Sublime URL", required=False,
                    default="https://platform.sublime.security",
                    help="The base URL of your deployment; change it for a regional or "
                         "self-hosted Sublime.")
_KEY = ConfigField("api_key", "API key", secret=True,
                   help="Created under Automate > API by a user with a read-only role.")


class _SublimeCollector(WindowCollector):
    """Shared configuration and headers."""

    config_fields = (_BASE, _KEY, LOOKBACK)
    ascending = False

    def configure(self) -> None:
        self.base_url = clean_base_url(self.config["base_url"], "base_url")

    def _get(self, path: str, query: Dict[str, str]) -> Request:
        headers = {"Authorization": "Bearer %s" % self.config["api_key"],
                   "Accept": "application/json"}
        return Request("GET", "%s%s?%s" % (self.base_url, path, urlencode(query)), headers,
                       timeout=self.request_timeout)


class SublimeAuditCollector(_SublimeCollector):
    """Polls the Sublime audit log, one time window per query, paged by offset."""

    source_type = "sublime:audit"
    title = "Sublime Security audit log"
    page_size = 500

    def configure(self) -> None:
        _SublimeCollector.configure(self)
        self._offset = 0

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        if page is not None and (isinstance(page, bool) or not isinstance(page, int) or page < 0):
            raise CollectorError("sublime:audit: the saved page position is not usable")
        self._offset = page or 0
        return self._get("/v0/audit-log/events", {
            "created_at[gte]": to_rfc3339(since), "created_at[lt]": to_rfc3339(until),
            "limit": str(self.page_size), "offset": str(self._offset)})

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        events = body.get("events") if isinstance(body, dict) else None
        items = events if isinstance(events, list) else []
        more = len(items) >= self.page_size
        return items, (self._offset + len(items) if more else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("created_at"))


class SublimeMessagesCollector(_SublimeCollector):
    """Polls the SIEM summary of flagged message groups, newest first."""

    source_type = "sublime:messages"
    title = "Sublime Security flagged message groups"
    page_size = 1000

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"type": "flagged", "timestamp__gte": to_rfc3339(since),
                 "timestamp__lt": to_rfc3339(until), "limit": str(self.page_size)}
        if page is not None:
            if not isinstance(page, dict):
                raise CollectorError("sublime:messages: the saved page position is not usable")
            before = to_datetime(page.get("before"))
            if before is not None:
                query["timestamp__lt"] = to_rfc3339(min(before, until))
            if isinstance(page.get("cursor"), str) and page["cursor"]:
                query["cursor"] = page["cursor"]
            elif before is None:
                raise CollectorError("sublime:messages: the saved page position is not usable")
        self._before = query["timestamp__lt"]
        return self._get("/v0/message-groups/siem-summary", query)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        groups = body.get("message_groups")
        items = groups if isinstance(groups, list) else []
        cursor = body.get("cursor")
        if isinstance(cursor, str) and cursor:
            return items, {"cursor": cursor, "before": self._before}
        if body.get("truncated") is True:
            # The crawl budget ran out before the window did. Ask again for everything
            # up to and including the oldest time returned; repeats are dropped by id.
            times = [self.event_time(item) for item in items if isinstance(item, dict)]
            times = [when for when in times if when is not None]
            if times:
                edge = to_rfc3339(min(times) + timedelta(milliseconds=1))
                if edge < self._before:
                    return items, {"before": edge}
        return items, None

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        if not isinstance(ident, str) or not ident:
            return None
        return "%s/%s" % (ident, event.get("last_seen"))

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("last_seen"))
