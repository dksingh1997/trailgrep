"""Atlassian organisation events collector (`atlassian:audit`).

BETA: written from Atlassian's public Admin API reference and tested only against a
fake transport. It has not been run against a live Atlassian organisation.

API: `GET https://api.atlassian.com/admin/v1/orgs/<org id>/events` with `from` and `to`
in epoch milliseconds and `cursor`, and an organisation API key as the bearer token.
Events come newest first under `data`; the cursor for the next page is in `meta.next`
(and inside the `links.next` URL).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from .base import LOOKBACK, ConfigField, WindowCollector, json_body, millis, to_datetime
from .transport import Request, Response

BASE_URL = "https://api.atlassian.com"


class AtlassianAuditCollector(WindowCollector):
    """Polls the audit events of one Atlassian organisation."""

    source_type = "atlassian:audit"
    title = "Atlassian organisation audit log"
    config_fields = (
        ConfigField("org_id", "Organisation ID"),
        ConfigField("api_key", "API key", secret=True,
                    help="Created at admin.atlassian.com under Settings > API keys."),
        LOOKBACK,
    )
    ascending = False

    def build_request(self, stream: str, since: datetime, until: datetime, page: Any) -> Request:
        query = {"from": str(millis(since)), "to": str(millis(until))}
        if page is not None:
            query["cursor"] = str(page)
        url = "%s/admin/v1/orgs/%s/events?%s" % (
            BASE_URL, quote(str(self.config["org_id"]), safe=""), urlencode(query))
        headers = {"Authorization": "Bearer %s" % self.config["api_key"],
                   "Accept": "application/json"}
        return Request("GET", url, headers, timeout=self.request_timeout)

    def parse_page(self, stream: str, response: Response) -> Tuple[List[Any], Any]:
        body = json_body(response)
        if not isinstance(body, dict):
            return [], None
        data = body.get("data")
        meta = body.get("meta")
        token = meta.get("next") if isinstance(meta, dict) else None
        if not token:
            links = body.get("links")
            link = links.get("next") if isinstance(links, dict) else None
            if isinstance(link, str):
                token = (parse_qs(urlsplit(link).query).get("cursor") or [None])[0]
        return (data if isinstance(data, list) else []), (token if token else None)

    def event_id(self, event: Dict[str, Any]) -> Optional[str]:
        ident = event.get("id")
        return ident if isinstance(ident, str) and ident else None

    def event_time(self, event: Dict[str, Any]) -> Optional[datetime]:
        attributes = event.get("attributes")
        return to_datetime(attributes.get("time")) if isinstance(attributes, dict) else None
