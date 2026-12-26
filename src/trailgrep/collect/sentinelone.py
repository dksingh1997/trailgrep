"""SentinelOne collectors: activities (`sentinelone:activities`) and threats
(`sentinelone:threats`).

BETA: written from SentinelOne's public API reference and tested only against a fake
transport. Neither collector has been run against a live SentinelOne console.

API: `GET https://<console>/web/api/v2.1/activities` and `.../web/api/v2.1/threats`
with `createdAt__gte`, `sortBy=createdAt`, `sortOrder=asc`, `limit=1000` and `cursor`,
and `Authorization: ApiToken <token>`. The answer is `{"data": [...], "pagination":
{"nextCursor": ...}}`; `nextCursor` is null on the last page.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from trailgrep.core.timeutil import to_rfc3339

from .base import LOOKBACK, ConfigField, WindowCollector, clean_host, json_body, to_datetime
from .transport import Request, Response


class _SentinelOneCollector(WindowCollector):
    """Shared paging for the two endpoints."""

    config_fields = (
        ConfigField("console_host", "Console host name",
                    help="For example `example.sentinelone.net`."),
        ConfigField("api_token", "API token", secret=True,
                    help="From a service user with the Viewer role."),
        LOOKBACK,
    )
    page_size = 1000
    path = ""

    def configure(self) -> None:
        self.base_url = "https://" + clean_host(self.config["console_host"], "console_host")

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"createdAt__gte": to_rfc3339(since), "sortBy": "createdAt", "sortOrder": "asc",
                 "limit": str(self.page_size)}
        if page is not None:
            query["cursor"] = str(page)
        headers = {"Authorization": "ApiToken %s" % self.config["api_token"],
                   "Accept": "application/json"}
        return Request("GET", "%s%s?%s" % (self.base_url, self.path, urlencode(query)), headers,
                       timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        data = body.get("data")
        pagination = body.get("pagination")
        token = pagination.get("nextCursor") if isinstance(pagination, dict) else None
        return (data if isinstance(data, list) else []), (token if token else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        if isinstance(ident, bool) or not isinstance(ident, (str, int)):
            return None
        return str(ident) or None


class SentinelOneActivitiesCollector(_SentinelOneCollector):
    """Polls console activities."""

    source_type = "sentinelone:activities"
    title = "SentinelOne activities"
    path = "/web/api/v2.1/activities"

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        return to_datetime(event.get("createdAt"))


class SentinelOneThreatsCollector(_SentinelOneCollector):
    """Polls threats, each once, by creation time."""

    source_type = "sentinelone:threats"
    title = "SentinelOne threats"
    path = "/web/api/v2.1/threats"

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        info = event.get("threatInfo")
        created = info.get("createdAt") if isinstance(info, dict) else None
        return to_datetime(created) or to_datetime(event.get("createdAt"))
